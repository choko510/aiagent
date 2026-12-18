"""Operator commands: create per-process DB logins, provision tenant/user/workspace/API token, bump the restore
incarnation after a restore, retention GC, initialize/reseal external Memory tombstones. Run with the migration-owner DSN only.

python -m aiagent_core.admin logins            (passwords from AIAGENT_LOGIN_<ROLE>_PASSWORD_FILE)
python -m aiagent_core.admin tenant            (prints a fresh API token once; only its SHA-256 is stored)
python -m aiagent_core.admin bootstrap         (idempotent first-time admin tenant + short-lived setup token)
python -m aiagent_core.admin restore-bump      (after PITR / failover: invalidates claims, pointers, permits)
python -m aiagent_core.admin quarantine-restore (after DB restore: pause queues, clear leases, mark SENDING->UNKNOWN)
python -m aiagent_core.admin adopt-runs        (after operator checks: adopt runs to current incarnation & resume)
python -m aiagent_core.admin gc --days 30
python -m aiagent_core.admin memory-tombstone-init (once, before Memory APIs are enabled)
python -m aiagent_core.admin memory-tombstone-reseal (after inspecting a valid log with a stale/missing seal)
python -m aiagent_core.admin memory-reconcile   (after restore-bump/adopt-runs: external tombstone replay)
python -m aiagent_core.admin erasure-tombstone-init (initialize empty gen-0 external erasure tombstone log)
python -m aiagent_core.admin erasure-reconcile  (re-apply external erasure tombstones after restore)
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_bytes
from psycopg import sql

from .config import secret
from .db import connect

GROUPS = {
    "api": "aiagent_api",
    "runtime": "aiagent_runtime",
    "checkpointer": "aiagent_checkpointer",
    "model_gateway": "aiagent_model_gateway",
    "tool_gateway": "aiagent_tool_gateway",
    "relay": "aiagent_relay",
    "sentinel": "aiagent_sentinel",
    "ops": "aiagent_ops",
}


def create_logins(owner_dsn: str, passwords: dict[str, str], *, prefix: str = "aiagent_login_") -> dict[str, str]:
    """One LOGIN role per process, member of exactly one group. search_path pinned per role."""
    out = {}
    with connect(owner_dsn) as c:
        for short, group in GROUPS.items():
            if short not in passwords:
                continue
            login = f"{prefix}{short}"
            exists = c.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (login,)).fetchone()
            verb = sql.SQL("ALTER") if exists else sql.SQL("CREATE")
            c.execute(
                sql.SQL("{} ROLE {} LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD {}").format(
                    verb, sql.Identifier(login), sql.Literal(passwords[short])
                )
            )
            c.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(group), sql.Identifier(login)))
            path = "lg_checkpoint" if short == "checkpointer" else "agent"
            c.execute(sql.SQL("ALTER ROLE {} SET search_path = {}").format(sql.Identifier(login), sql.Identifier(path)))
            out[short] = login
    return out


def _insert_api_credential(
    c: Any,
    *,
    tenant_id: str,
    user_id: str,
    workspace_id: str,
    ttl_seconds: int | None = None,
) -> tuple[str, str | None]:
    if ttl_seconds is not None and not (60 <= ttl_seconds <= 31_536_000):
        raise ValueError("ttl_seconds must be between 60 and 31536000")
    token = "aiag_" + secrets.token_urlsafe(32)
    token_sha = sha256_bytes(token.encode("utf-8"))
    if ttl_seconds is None:
        c.execute(
            "INSERT INTO agent.api_credentials(token_sha256, tenant_id, user_id, workspace_id) VALUES (%s,%s,%s,%s)",
            (token_sha, tenant_id, user_id, workspace_id),
        )
        return token, None
    row = c.execute(
        "INSERT INTO agent.api_credentials(token_sha256, tenant_id, user_id, workspace_id, expires_at)"
        " VALUES (%s,%s,%s,%s, now() + make_interval(secs => %s)) RETURNING expires_at",
        (token_sha, tenant_id, user_id, workspace_id, ttl_seconds),
    ).fetchone()
    expires_at = row["expires_at"].isoformat() if row is not None and row["expires_at"] is not None else None
    return token, expires_at


def provision_tenant(
    owner_dsn: str,
    *,
    role_code: str = "member",
    token_ttl_seconds: int | None = None,
) -> dict[str, Any]:
    if role_code not in ("member", "admin"):
        raise ValueError("role_code must be 'member' or 'admin'")
    t, u, w = uuid7(), uuid7(), uuid7()
    with connect(owner_dsn) as c, c.transaction():
        c.execute("INSERT INTO agent.tenants(id) VALUES (%s)", (t,))
        c.execute("INSERT INTO agent.users(id) VALUES (%s)", (u,))
        c.execute(
            "INSERT INTO agent.tenant_memberships(tenant_id, user_id, role_code) VALUES (%s,%s,%s)",
            (t, u, role_code),
        )
        c.execute("INSERT INTO agent.workspaces(tenant_id, id, owner_user_id) VALUES (%s,%s,%s)", (t, w, u))
        token, expires_at = _insert_api_credential(
            c,
            tenant_id=t,
            user_id=u,
            workspace_id=w,
            ttl_seconds=token_ttl_seconds,
        )
    out: dict[str, Any] = {"tenantId": t, "userId": u, "workspaceId": w, "roleCode": role_code, "token": token}
    if expires_at is not None:
        out["expiresAt"] = expires_at
    return out


def bootstrap_initial_tenant(owner_dsn: str, *, token_ttl_seconds: int = 900) -> dict[str, Any]:
    """Idempotently provision the initial admin tenant/owner/workspace with a short-lived setup token.

    Re-running never rotates keys or creates duplicate tenants/owners.
    """
    if not (60 <= token_ttl_seconds <= 86400):
        raise ValueError("setup token_ttl_seconds must be between 60 and 86400")
    with connect(owner_dsn) as c, c.transaction():
        c.execute("SELECT pg_advisory_xact_lock(73163, 1)")
        existing = c.execute(
            "SELECT t.id AS tenant_id, m.user_id, w.id AS workspace_id"
            " FROM agent.tenants t"
            " LEFT JOIN agent.tenant_memberships m ON m.tenant_id = t.id AND m.disabled_at IS NULL"
            " LEFT JOIN agent.workspaces w ON w.tenant_id = t.id AND w.owner_user_id = m.user_id"
            " ORDER BY t.created_at ASC LIMIT 1"
        ).fetchone()
        if existing is not None:
            return {
                "initialized": False,
                "alreadyExists": True,
                "tenantId": str(existing["tenant_id"]),
                "userId": str(existing["user_id"]) if existing["user_id"] else None,
                "workspaceId": str(existing["workspace_id"]) if existing["workspace_id"] else None,
            }
        t, u, w = uuid7(), uuid7(), uuid7()
        c.execute("INSERT INTO agent.tenants(id) VALUES (%s)", (t,))
        c.execute("INSERT INTO agent.users(id) VALUES (%s)", (u,))
        c.execute(
            "INSERT INTO agent.tenant_memberships(tenant_id, user_id, role_code) VALUES (%s,%s,'admin')",
            (t, u),
        )
        c.execute("INSERT INTO agent.workspaces(tenant_id, id, owner_user_id) VALUES (%s,%s,%s)", (t, w, u))
        token, expires_at = _insert_api_credential(
            c,
            tenant_id=t,
            user_id=u,
            workspace_id=w,
            ttl_seconds=token_ttl_seconds,
        )
        return {
            "initialized": True,
            "alreadyExists": False,
            "tenantId": t,
            "userId": u,
            "workspaceId": w,
            "roleCode": "admin",
            "token": token,
            "expiresAt": expires_at,
        }


def issue_api_token(
    owner_dsn: str,
    *,
    tenant_id: str,
    user_id: str,
    workspace_id: str,
    ttl_seconds: int | None = None,
) -> dict[str, Any]:
    with connect(owner_dsn) as c, c.transaction():
        row = c.execute(
            "SELECT 1 FROM agent.workspaces w"
            " JOIN agent.tenant_memberships m ON m.tenant_id = w.tenant_id AND m.user_id = w.owner_user_id"
            " JOIN agent.tenants t ON t.id = w.tenant_id"
            " JOIN agent.users u ON u.id = w.owner_user_id"
            " WHERE w.tenant_id=%s AND w.id=%s AND w.owner_user_id=%s"
            "   AND w.disabled_at IS NULL AND m.disabled_at IS NULL AND t.disabled_at IS NULL AND u.disabled_at IS NULL",
            (tenant_id, workspace_id, user_id),
        ).fetchone()
        if row is None:
            raise ValueError("active tenant/user/workspace scope not found")
        token, expires_at = _insert_api_credential(
            c,
            tenant_id=tenant_id,
            user_id=user_id,
            workspace_id=workspace_id,
            ttl_seconds=ttl_seconds,
        )
    out: dict[str, Any] = {"tenantId": tenant_id, "userId": user_id, "workspaceId": workspace_id, "token": token}
    if expires_at is not None:
        out["expiresAt"] = expires_at
    return out


def revoke_api_token_sha256(owner_dsn: str, token_sha256: str) -> bool:
    if len(token_sha256) != 64:
        raise ValueError("token_sha256 must be 64 hex characters")
    with connect(owner_dsn) as c, c.transaction():
        cur = c.execute(
            "UPDATE agent.api_credentials SET revoked_at = now() WHERE token_sha256 = %s AND revoked_at IS NULL",
            (token_sha256.lower(),),
        )
        return cur.rowcount == 1


def add_user(owner_dsn: str, tenant_id: str) -> dict[str, Any]:
    """Second owner in the same tenant (owner isolation tests / multi-user tenants)."""
    u, w = uuid7(), uuid7()
    token = "aiag_" + secrets.token_urlsafe(32)
    with connect(owner_dsn) as c, c.transaction():
        c.execute("INSERT INTO agent.users(id) VALUES (%s)", (u,))
        c.execute("INSERT INTO agent.tenant_memberships(tenant_id, user_id) VALUES (%s,%s)", (tenant_id, u))
        c.execute("INSERT INTO agent.workspaces(tenant_id, id, owner_user_id) VALUES (%s,%s,%s)", (tenant_id, w, u))
        c.execute(
            "INSERT INTO agent.api_credentials(token_sha256, tenant_id, user_id, workspace_id) VALUES (%s,%s,%s,%s)",
            (sha256_bytes(token.encode()), tenant_id, u, w),
        )
    return {"tenantId": tenant_id, "userId": u, "workspaceId": w, "token": token}


def restore_bump(owner_dsn: str) -> int:
    """After PITR/failover: new incarnation; queue dispatch paused until an operator verifies and unpauses."""
    with connect(owner_dsn) as c, c.transaction():
        row = c.execute(
            "UPDATE agent.schema_control SET restore_incarnation = restore_incarnation + 1, dispatch_paused = true,"
            " changed_at = now() RETURNING restore_incarnation"
        ).fetchone()
        c.execute("UPDATE agent.egress_permits SET revoked_at = now() WHERE revoked_at IS NULL")
        c.execute("UPDATE queue.queues SET paused = true, updated_at = now()")
    assert row is not None
    return int(row["restore_incarnation"])


def quarantine_after_restore(owner_dsn: str) -> dict[str, int]:
    """Quarantine a freshly restored database: bump incarnation, pause queues, revoke permits, clear leases,
    and convert any SENDING intents/effects into UNKNOWN for explicit reconciliation."""
    with connect(owner_dsn) as c, c.transaction():
        row = c.execute(
            "UPDATE agent.schema_control SET restore_incarnation = restore_incarnation + 1, dispatch_paused = true,"
            " changed_at = now() RETURNING restore_incarnation"
        ).fetchone()
        assert row is not None
        incarnation = int(row["restore_incarnation"])
        c.execute("UPDATE agent.egress_permits SET revoked_at = now() WHERE revoked_at IS NULL")
        c.execute("UPDATE queue.queues SET paused = true, updated_at = now()")
        jobs_cur = c.execute(
            "UPDATE queue.jobs SET status='READY', locked_by=NULL, locked_until=NULL, updated_at=now()"
            " WHERE status='CLAIMED'"
        )
        intents_cur = c.execute(
            "UPDATE agent.tool_intents SET status_code='UNKNOWN', updated_at=now() WHERE status_code='SENDING'"
        )
        effects_cur = c.execute(
            "UPDATE agent.side_effect_records SET outcome_code='UNKNOWN', updated_at=now() WHERE outcome_code='SENDING'"
        )
        leases_cur = c.execute(
            "UPDATE agent.runs SET lease_expires_at = NULL, lease_owner_ref = NULL, framework_ref = NULL,"
            " updated_at = now() WHERE lease_expires_at IS NOT NULL OR lease_owner_ref IS NOT NULL"
        )
        runs_cur = c.execute(
            "UPDATE agent.runs r SET status_code = CASE"
            " WHEN EXISTS (SELECT 1 FROM agent.tool_intents i WHERE i.tenant_id = r.tenant_id"
            " AND i.run_id = r.id AND i.status_code = 'UNKNOWN') THEN 'WAITING_RECONCILIATION'"
            " ELSE 'PAUSED' END,"
            " updated_at = now()"
            " WHERE r.status_code IN ('CLAIMED', 'RUNNING', 'CANCELLING')"
        )
        c.execute(
            "UPDATE agent.tasks t SET status_code = r.status_code, updated_at = now()"
            " FROM agent.runs r"
            " WHERE t.tenant_id = r.tenant_id AND t.active_run_id = r.id"
            " AND t.status_code IN ('RUNNING', 'CANCELLING')"
            " AND r.status_code IN ('PAUSED', 'WAITING_RECONCILIATION')"
        )
    return {
        "incarnation": incarnation,
        "clearedJobs": jobs_cur.rowcount,
        "unknownIntents": intents_cur.rowcount,
        "unknownEffects": effects_cur.rowcount,
        "clearedLeases": leases_cur.rowcount,
        "pausedRuns": runs_cur.rowcount,
    }


def assert_erasure_reconciliation_complete(owner_dsn: str) -> dict[str, Any]:
    """Fail-closed quarantine gate: refuse resuming dispatch or services until erasure reconciliation is complete.

    Checks `agent.privacy_restore_state` for the current `restore_incarnation` and verifies no unresolved
    `RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT` rows remain in `agent.privacy_jobs`.
    """
    with connect(owner_dsn) as c:
        sc = c.execute("SELECT restore_incarnation FROM agent.schema_control LIMIT 1").fetchone()
        incarnation = int(sc["restore_incarnation"]) if sc and sc.get("restore_incarnation") is not None else 1

        has_state_tbl = (c.execute("SELECT to_regclass('agent.privacy_restore_state') AS t").fetchone() or {}).get(
            "t"
        ) is not None
        state_status = "not_applicable"
        ext_gen = 0

        if has_state_tbl:
            row = c.execute(
                """
                SELECT status, external_generation, tombstone_chain_head,
                       tombstones_processed, conflict_count, reconciled_at
                FROM agent.privacy_restore_state
                WHERE restore_incarnation = %s
                """,
                (incarnation,),
            ).fetchone()
            if row is not None:
                state_status = str(row["status"])
                ext_gen = int(row["external_generation"])
                conflict_count = int(row["conflict_count"])
                if state_status != "reconciled" or conflict_count > 0:
                    raise RuntimeError(
                        f"erasure reconciliation incomplete for restore_incarnation={incarnation}: "
                        f"status={state_status!r}, conflict_count={conflict_count}"
                    )
            else:
                is_prod = os.environ.get("AIAGENT_PROFILE", "").strip().lower() == "production"
                has_tombstone_env = bool(os.environ.get("AIAGENT_ERASURE_TOMBSTONE_LOG", "").strip())
                if incarnation > 1 and (is_prod or has_tombstone_env):
                    raise RuntimeError(
                        f"erasure reconciliation state missing for restore_incarnation={incarnation}; "
                        "run `aiagent-ops erasure-reconcile` or `aiagent-admin erasure-reconcile` first"
                    )

        has_jobs_tbl = (c.execute("SELECT to_regclass('agent.privacy_jobs') AS t").fetchone() or {}).get(
            "t"
        ) is not None
        if has_jobs_tbl:
            tenants = c.execute("SELECT id FROM agent.tenants").fetchall()
            conflict_jobs = 0
            for trow in tenants:
                tid = str(trow["id"])
                with c.transaction():
                    c.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tid,))
                    cnt_row = c.execute(
                        """
                        SELECT count(*) AS cnt
                        FROM agent.privacy_jobs
                        WHERE tenant_id = %s
                          AND error_code = 'RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT'
                        """,
                        (tid,),
                    ).fetchone()
                    conflict_jobs += int(cnt_row["cnt"]) if cnt_row else 0
            if conflict_jobs > 0:
                raise RuntimeError(
                    f"erasure reconciliation blocked: {conflict_jobs} unresolved "
                    "RESTORE_TOMBSTONE_LEGAL_HOLD_CONFLICT job(s) in agent.privacy_jobs"
                )

    return {
        "ok": True,
        "incarnation": incarnation,
        "status": state_status,
        "externalGeneration": ext_gen,
    }


def adopt_runs_after_restore(owner_dsn: str) -> int:
    """Operator step after verifying a restore: non-terminal runs move to the new incarnation with their lease
    cleared; SENDING tool effects become UNKNOWN (they may or may not have happened) and are never auto-resent."""
    assert_erasure_reconciliation_complete(owner_dsn)
    with connect(owner_dsn) as c, c.transaction():
        c.execute("UPDATE agent.tool_intents SET status_code='UNKNOWN', updated_at=now() WHERE status_code='SENDING'")
        c.execute(
            "UPDATE agent.side_effect_records SET outcome_code='UNKNOWN', updated_at=now() WHERE outcome_code='SENDING'"
        )
        cur = c.execute(
            "UPDATE agent.runs r SET restore_incarnation = s.restore_incarnation, lease_expires_at = NULL,"
            " framework_ref = NULL FROM agent.schema_control s WHERE r.status_code NOT IN"
            " ('SUCCEEDED','PARTIAL','FAILED','CANCELLED','EXPIRED','BUDGET_EXHAUSTED')"
        )
        c.execute("UPDATE agent.schema_control SET dispatch_paused = false, changed_at = now()")
        c.execute("UPDATE queue.queues SET paused = false, updated_at = now()")
        return cur.rowcount


def gc(owner_dsn: str, days: int) -> dict[str, int]:
    with connect(owner_dsn) as c:
        a = c.execute("SELECT lg_checkpoint.gc(make_interval(days => %s)) AS n", (days,)).fetchone()
        b = c.execute("SELECT agent.gc_terminal_runs(make_interval(days => %s)) AS n", (days,)).fetchone()
        expired = c.execute("SELECT agent.gc_expired_context_artifacts() AS n").fetchone()
        orphans = c.execute(
            "SELECT agent.gc_orphan_context_artifacts(make_interval(days => %s)) AS n", (days,)
        ).fetchone()
    assert a is not None and b is not None and expired is not None and orphans is not None
    return {
        "framework_threads": int(a["n"]),
        "stream_chunks": int(b["n"]),
        "context_expired": int(expired["n"]),
        "context_orphans": int(orphans["n"]),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aiagent-admin")
    ap.add_argument(
        "cmd",
        choices=[
            "logins",
            "tenant",
            "bootstrap",
            "issue-token",
            "revoke-token",
            "restore-bump",
            "quarantine-restore",
            "adopt-runs",
            "gc",
            "memory-tombstone-init",
            "memory-tombstone-reseal",
            "memory-reconcile",
            "erasure-tombstone-init",
            "erasure-reconcile",
            "reset-password",
        ],
    )
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--ttl-seconds", type=int, default=None)
    ap.add_argument("--tenant-id", default=None)
    ap.add_argument("--user-id", default=None)
    ap.add_argument("--workspace-id", default=None)
    ap.add_argument("--token-sha256", default=None)
    ap.add_argument("--stdin", action="store_true", help="Read raw token from stdin to compute SHA-256")
    ap.add_argument("--tombstone-log-path", type=Path, default=None)
    ap.add_argument("--tombstone-hmac-key-file", type=Path, default=None)
    ap.add_argument("--blob-root", type=Path, default=None)
    ap.add_argument("--username", default=None)
    ap.add_argument("--password-file", type=Path, default=None)
    ap.add_argument("--no-force-change", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "erasure-tombstone-init":
        from . import privacy as _privacy

        eff_log = a.tombstone_log_path or _privacy._resolve_tombstone_log_path()
        if eff_log is None:
            print(
                "erasure-tombstone-init requires --tombstone-log-path or AIAGENT_ERASURE_TOMBSTONE_LOG",
                file=sys.stderr,
            )
            return 2
        eff_key: str | None = None
        if a.tombstone_hmac_key_file is not None:
            eff_key = a.tombstone_hmac_key_file.read_text(encoding="utf-8").strip()
        res = _privacy.ErasureTombstoneLog(eff_log, hmac_key=eff_key).initialize()
        print(
            f"external erasure tombstone log initialized: path={res['path']} "
            f"generation={res['generation']} already_initialized={res['alreadyInitialized']}"
        )
        return 0

    s = secret("AIAGENT_MIGRATE_DSN")
    assert s is not None
    dsn = s.reveal()
    if a.cmd == "logins":
        pw: dict[str, str] = {}
        pw_file = os.environ.get("AIAGENT_LOGIN_PASSWORDS_FILE")
        if pw_file:
            for raw_line in Path(pw_file).read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, val = line.split("=", 1)
                k = k.strip()
                val = val.strip().strip("'\"")
                for short in GROUPS:
                    if k == f"AIAGENT_LOGIN_{short.upper()}_PASSWORD" and val:
                        pw[short] = val
        for short in GROUPS:
            if short not in pw:
                v = secret(f"AIAGENT_LOGIN_{short.upper()}_PASSWORD", required=False)
                if v is not None:
                    pw[short] = v.reveal()
        print("logins:", ", ".join(create_logins(dsn, pw).values()))
    elif a.cmd == "tenant":
        r = provision_tenant(dsn, token_ttl_seconds=a.ttl_seconds)
        print(f"tenant={r['tenantId']} user={r['userId']} workspace={r['workspaceId']}")
        print(f"token={r['token']}  (shown once)")
    elif a.cmd == "bootstrap":
        ttl = 900 if a.ttl_seconds is None else a.ttl_seconds
        r = bootstrap_initial_tenant(dsn, token_ttl_seconds=ttl)
        if r["alreadyExists"]:
            print(f"already initialized: tenant={r['tenantId']} workspace={r['workspaceId']}")
        else:
            print(f"tenant={r['tenantId']} user={r['userId']} workspace={r['workspaceId']} role={r['roleCode']}")
            print(f"token={r['token']}  (shown once, expires={r['expiresAt']})")
    elif a.cmd == "issue-token":
        if not (a.tenant_id and a.user_id and a.workspace_id):
            print("issue-token requires --tenant-id, --user-id, and --workspace-id", file=sys.stderr)
            return 2
        r = issue_api_token(
            dsn,
            tenant_id=a.tenant_id,
            user_id=a.user_id,
            workspace_id=a.workspace_id,
            ttl_seconds=a.ttl_seconds,
        )
        print(f"token={r['token']}  (shown once)")
    elif a.cmd == "revoke-token":
        token_sha = a.token_sha256
        if a.stdin:
            raw = sys.stdin.read().strip()
            if not raw:
                print("empty token on stdin", file=sys.stderr)
                return 2
            token_sha = sha256_bytes(raw.encode("utf-8"))
        if not token_sha:
            print("revoke-token requires --token-sha256 or --stdin", file=sys.stderr)
            return 2
        revoked = revoke_api_token_sha256(dsn, token_sha)
        print("revoked:", revoked)
    elif a.cmd == "restore-bump":
        print("restore_incarnation:", restore_bump(dsn))
    elif a.cmd == "quarantine-restore":
        print("quarantined:", quarantine_after_restore(dsn))
    elif a.cmd == "adopt-runs":
        print("adopted runs:", adopt_runs_after_restore(dsn))
    elif a.cmd == "memory-tombstone-init":
        from .memory_tombstones import log_from_env

        log_from_env(require_initialized=False).initialize()
        print("external Memory tombstone log initialized at generation 0")
    elif a.cmd == "memory-tombstone-reseal":
        from .memory_tombstones import log_from_env

        generation, _ = log_from_env(require_initialized=False).reseal_validated()
        print(f"external Memory tombstone head resealed at generation {generation}")
    elif a.cmd == "memory-reconcile":
        from .memory_restore import reconcile_owner
        from .memory_tombstones import log_from_env

        report = reconcile_owner(dsn, log_from_env(), reconciled_by=os.environ.get("AIAGENT_OPERATOR", "operator"))
        print(
            f"memory reconciled: incarnation={report.incarnation} generation={report.generation}"
            f" replayed={report.replayed} reflected={report.reflected}"
        )
    elif a.cmd == "erasure-reconcile":
        from . import privacy as _privacy

        eff_key = None
        if a.tombstone_hmac_key_file is not None:
            eff_key = a.tombstone_hmac_key_file.read_text(encoding="utf-8").strip()
        is_prod = os.environ.get("AIAGENT_PROFILE", "").strip().lower() == "production"
        erasure_report = _privacy.reapply_erasure_tombstones(
            dsn,
            tombstone_log_path=a.tombstone_log_path,
            hmac_key=eff_key,
            blob_root=a.blob_root,
            require_log=is_prod
            or a.tombstone_log_path is not None
            or bool(os.environ.get("AIAGENT_ERASURE_TOMBSTONE_LOG", "").strip()),
            reconciled_by=os.environ.get("AIAGENT_OPERATOR", "operator"),
        )
        print(
            f"erasure reconciled={erasure_report['reconciled']} status={erasure_report['status']} "
            f"incarnation={erasure_report.get('restoreIncarnation')} generation={erasure_report.get('externalGeneration')} "
            f"processed={erasure_report['tombstonesProcessed']} conflicts={erasure_report['skippedLegalHoldCount']}"
        )
        return 0 if erasure_report["reconciled"] else 2
    elif a.cmd == "reset-password":
        from .password_auth import PasswordValidationError, hash_password, validate_password, validate_username

        try:
            uname = validate_username(a.username)
            if a.password_file is not None:
                raw_pw = a.password_file.read_text(encoding="utf-8").rstrip("\r\n")
            elif a.stdin:
                raw_pw = sys.stdin.read().rstrip("\r\n")
            else:
                raise SystemExit("reset-password requires --password-file or --stdin (never pass secrets in argv)")
            valid_pw = validate_password(raw_pw)
        except PasswordValidationError as exc:
            raise SystemExit(f"{exc.code}: {exc.message}") from None

        pw_hash = hash_password(valid_pw)
        with connect(dsn) as c, c.transaction():
            row = c.execute(
                """
                SELECT c.tenant_id, c.user_id,
                       (m.disabled_at IS NOT NULL OR u.disabled_at IS NOT NULL) AS disabled
                  FROM agent.user_password_credentials c
                  JOIN agent.tenant_memberships m ON m.tenant_id = c.tenant_id AND m.user_id = c.user_id
                  JOIN agent.users u ON u.id = c.user_id
                 WHERE c.username_norm = %s AND c.revoked_at IS NULL
                 LIMIT 1
                """,
                (uname.lower(),),
            ).fetchone()
            if row is None:
                raise SystemExit(f"user not found: {uname}")
            ok = c.execute(
                "SELECT agent.ops_reset_user_password(%s, %s, %s, %s, %s) AS ok",
                (row["tenant_id"], row["user_id"], pw_hash, not a.no_force_change, True),
            ).fetchone()
        if not ok or not ok["ok"]:
            raise SystemExit(f"failed to reset password for {uname}")
        disabled_note = " (WARNING: account is currently disabled)" if row.get("disabled") else ""
        print(
            f"password reset for username={uname} force_change={not a.no_force_change} "
            f"revoked_sessions_and_api_tokens=True{disabled_note}"
        )
    else:
        print(gc(dsn, a.days))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
