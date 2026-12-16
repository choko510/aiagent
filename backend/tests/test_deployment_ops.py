"""W4-AI-01 acceptance tests (DEP-T01 .. DEP-T04) against real PostgreSQL 16 and real HTTP/FastAPI boundaries."""

from __future__ import annotations

import http.server
import json
import secrets
import shutil
import socketserver
import threading
from pathlib import Path
from typing import Any

import pytest
from aiagent_api.app import create_app
from aiagent_core import admin, commands, config, control, memory_tombstones, migrate, ops
from aiagent_core.commands import Scope
from aiagent_core.db import Database, connect
from aiagent_domain import uuid7
from conftest import PG, _with_db, drop_database, make_database
from fastapi.testclient import TestClient

pytestmark = pytest.mark.pg

REPO_ROOT = Path(__file__).resolve().parents[2]


def _write_fake_secrets(sec_dir: Path, owner_dsn: str, *, include_provider: bool = False) -> None:
    sec_dir.mkdir(parents=True, exist_ok=True)
    for name in ops.REQUIRED_PROD_SECRET_FILES:
        if name == "login_passwords.env":
            lines = [f"AIAGENT_LOGIN_{short.upper()}_PASSWORD=pw_{short}_1234" for short in admin.GROUPS]
            (sec_dir / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
        elif name.endswith("_dsn"):
            (sec_dir / name).write_text(owner_dsn, encoding="utf-8")
        elif name.endswith("_keys"):
            key_hex = "11" * 32
            (sec_dir / name).write_text(json.dumps({"active": "k1", "keys": {"k1": key_hex}}), encoding="utf-8")
        elif name in ("model_gateway_rpc_keys", "tool_gateway_rpc_keys", "sentinel_rpc_keys"):
            (sec_dir / name).write_text(
                f"runtime={'22' * 32},api={'33' * 32},tool_gateway={'44' * 32}", encoding="utf-8"
            )
        elif name == "egress_static_tokens":
            (sec_dir / name).write_text(f"model_gateway={'55' * 32}", encoding="utf-8")
        else:
            (sec_dir / name).write_text("66" * 32, encoding="utf-8")
    if include_provider:
        (sec_dir / "anthropic_api_key").write_text("sk-ant-test-fixture-key-value", encoding="utf-8")


def test_dep_t01_clean_dev_install_login_task_restart_and_idempotency(tmp_path: Path) -> None:
    """DEP-T01: clean dev install -> Web login -> task create -> stop/restart -> read result -> idempotent rerun."""
    assert PG
    db_name = f"aiagent_dep01_{secrets.token_hex(4)}"
    with connect(PG) as c:
        c.execute(f'CREATE DATABASE "{db_name}"')
    owner_dsn = _with_db(PG, db_name)
    try:
        sec_dir = tmp_path / "secrets"
        web_dist = tmp_path / "web-dist"
        web_dist.mkdir(parents=True)
        (web_dist / "index.html").write_text(
            "<!doctype html><html><body>aiagent console</body></html>", encoding="utf-8"
        )
        tomb_dir = tmp_path / "memory-tombstones"
        tomb_log = tomb_dir / "memory.jsonl"
        tomb_key = "aa" * 32
        token_file = tmp_path / "setup-token.txt"
        audit_log = tmp_path / "ops-audit.jsonl"

        paths = ops.DeployPaths(
            repo_root=REPO_ROOT,
            compose_file=REPO_ROOT / "deploy" / "compose" / "compose.yaml",
            compose_dev_file=REPO_ROOT / "deploy" / "compose" / "compose.dev.yaml",
            secrets_dir=sec_dir,
            egress_file=REPO_ROOT / "deploy" / "compose" / "egress.json.example",
            egress_dev_file=REPO_ROOT / "deploy" / "compose" / "egress.dev.json",
            isolation_file=tmp_path / "missing-isolation.json",
            web_dist_dir=web_dist,
            audit_log_file=audit_log,
        )

        # 1. plan is strictly read-only on an empty DB.
        planned = ops.plan(paths, profile="development", owner_dsn=owner_dsn)
        assert planned["readOnly"] is True
        assert planned["isProduction"] is False
        assert "NOT equivalent to production" in planned["environmentLabel"]
        assert not sec_dir.exists()
        with connect(owner_dsn) as c:
            assert c.execute("SELECT to_regclass('agent.tenants') AS t").fetchone()["t"] is None

        # 2. install without explicit ack fails closed.
        with pytest.raises(ops.OpsError, match="acknowledgement"):
            ops.install(paths, profile="development", ack=False, owner_dsn=owner_dsn)

        # Prepare deterministic dev secrets (mirroring gen-secrets.sh when running inside pytest).
        _write_fake_secrets(sec_dir, owner_dsn)
        before_migrate_dsn = (sec_dir / "migrate_dsn").read_text(encoding="utf-8")

        # 3. Clean dev install: migrate up + logins + tombstone init + bootstrap initial admin tenant & short token.
        res1 = ops.install(
            paths,
            profile="development",
            ack=True,
            owner_dsn=owner_dsn,
            setup_token_ttl_seconds=900,
            token_out_file=token_file,
            tombstone_log_path=tomb_log,
            tombstone_hmac_key_hex=tomb_key,
        )
        assert res1["ok"] is True
        assert res1["isProduction"] is False
        boot1 = res1["steps"]["database"]["bootstrap"]
        assert boot1["initialized"] is True and boot1["alreadyExists"] is False
        assert boot1["roleCode"] == "admin"
        assert token_file.is_file()
        token = token_file.read_text(encoding="utf-8").strip()
        assert token.startswith("aiag_")
        # Audit log must never contain the token or DSN password.
        audit_text = audit_log.read_text(encoding="utf-8")
        assert token not in audit_text
        assert "pw@" not in audit_text

        # Build per-process login DSN for API (same least-privilege login created by install).
        pw_map = ops._parse_login_passwords_env(sec_dir / "login_passwords.env")
        api_dsn = _with_db(PG, db_name, "aiagent_login_api", pw_map["api"])

        # 4. Web UI delivery + login (/v1/auth/session) + Task creation + stop.
        db1 = Database(api_dsn, max_size=4)
        created_task_id: str
        saved_cookies: dict[str, str]
        try:
            app1 = create_app(db1, web_dist_dir=web_dist)
            with TestClient(app1) as client1:
                index_resp = client1.get("/")
                assert index_resp.status_code == 200 and "aiagent console" in index_resp.text

                login_resp = client1.post("/v1/auth/session", json={"token": token})
                assert login_resp.status_code == 201, login_resp.text
                login_body = login_resp.json()
                assert login_body["authenticated"] is True
                csrf = login_body["csrfToken"]

                # Cookie-authenticated POST without CSRF must be rejected.
                no_csrf = client1.post("/v1/tasks", json={"schemaVersion": "1.0", "goal": "blocked without csrf"})
                assert no_csrf.status_code == 403

                created = client1.post(
                    "/v1/tasks",
                    headers={"x-csrf-token": csrf},
                    json={"schemaVersion": "1.0", "goal": "Verify persistent task across restart"},
                )
                assert created.status_code == 201, created.text
                created_task_id = created.json()["taskId"]
                saved_cookies = dict(client1.cookies)
        finally:
            db1.close()

        # 5. Idempotent re-run of install must preserve existing secrets, tenant, and tasks.
        res2 = ops.install(
            paths,
            profile="development",
            ack=True,
            owner_dsn=owner_dsn,
            setup_token_ttl_seconds=900,
            token_out_file=token_file,
            tombstone_log_path=tomb_log,
            tombstone_hmac_key_hex=tomb_key,
        )
        assert res2["ok"] is True
        boot2 = res2["steps"]["database"]["bootstrap"]
        assert boot2["initialized"] is False and boot2["alreadyExists"] is True
        assert boot2["tenantId"] == boot1["tenantId"]
        assert (sec_dir / "migrate_dsn").read_text(encoding="utf-8") == before_migrate_dsn
        assert token_file.read_text(encoding="utf-8").strip() == token  # unchanged

        # 6. Restart API process (fresh Database + fresh create_app) and view task using existing session.
        db2 = Database(api_dsn, max_size=4)
        try:
            app2 = create_app(db2, web_dist_dir=web_dist)
            with TestClient(app2) as client2:
                client2.cookies.update(saved_cookies)
                sess = client2.get("/v1/auth/session")
                assert sess.status_code == 200 and sess.json()["authenticated"] is True
                fetched = client2.get(f"/v1/tasks/{created_task_id}")
                assert fetched.status_code == 200
                assert fetched.json()["id"] == created_task_id
        finally:
            db2.close()
    finally:
        drop_database(db_name)


def test_dep_t02_schema_upgrade_fail_closed_and_backup_restore_incarnation(tmp_path: Path) -> None:
    """DEP-T02: next-version disposable upgrade, fail-closed migration, backup/restore + quarantine + incarnation."""
    paths = ops.DeployPaths.from_repo(REPO_ROOT, secrets_dir=tmp_path / "sec", audit_log_file=tmp_path / "audit.jsonl")

    # Part A: Current schema -> next-version forward upgrade + broken migration rollback & fail-closed compatibility.
    next_version = migrate.APP_SCHEMA_VERSION + 1
    marker_name = f"{next_version:04d}_wave4_test_marker"
    env_up = make_database("aiagent_upg")
    try:
        mdir = tmp_path / "migrations_ok"
        shutil.copytree(migrate.default_dir(), mdir)
        (mdir / f"{marker_name}.up.sql").write_text(
            "CREATE TABLE agent.wave4_upgrade_probe (id integer PRIMARY KEY);\n",
            encoding="utf-8",
        )
        dry = ops.upgrade(paths, env_up.owner, mode="rolling", dry_run=True, migrations_dir=mdir)
        assert dry["dryRun"] is True and dry["pending"] == [marker_name]
        assert dry["readyToStartServices"] is False

        done = ops.upgrade(paths, env_up.owner, mode="rolling", dry_run=False, migrations_dir=mdir)
        assert done["applied"] == [next_version] and done["readyToStartServices"] is True
        with connect(env_up.owner) as c:
            assert c.execute("SELECT to_regclass('agent.wave4_upgrade_probe') AS t").fetchone()["t"] is not None
    finally:
        drop_database(env_up.name)

    env_fail = make_database("aiagent_upfail")
    try:
        mdir_bad = tmp_path / "migrations_bad"
        shutil.copytree(migrate.default_dir(), mdir_bad)
        (mdir_bad / f"{next_version:04d}_broken.up.sql").write_text(
            "CREATE TABLE agent.half_applied(x int);\nSELECT * FROM nonexistent_table_xyz;\n",
            encoding="utf-8",
        )
        with pytest.raises(ops.OpsError, match="services MUST NOT start"):
            ops.upgrade(paths, env_fail.owner, mode="offline", dry_run=False, migrations_dir=mdir_bad)
        with connect(env_fail.owner) as c:
            assert c.execute("SELECT to_regclass('agent.half_applied') AS t").fetchone()["t"] is None
            ver = c.execute("SELECT schema_version FROM agent.schema_control").fetchone()["schema_version"]
            assert ver == migrate.APP_SCHEMA_VERSION
    finally:
        drop_database(env_fail.name)

    # Part B: Backup (DB + encrypted artifact + key ref, secret-free) -> tamper refusal -> isolated restore + quarantine.
    env_src = make_database("aiagent_baksrc")
    assert PG
    restore_db_name = "aiagent_hv_restored_quarantine"
    with connect(PG) as c:
        c.execute(f'DROP DATABASE IF EXISTS "{restore_db_name}" WITH (FORCE)')
        c.execute(f'CREATE DATABASE "{restore_db_name}"')
    target_dsn = _with_db(PG, restore_db_name)

    try:
        t = admin.provision_tenant(env_src.owner)
        api_db = env_src.db("api", max_size=2)
        rt_db = env_src.db("runtime", max_size=2)
        try:
            ids = commands.submit_task(
                api_db, Scope(t["tenantId"], t["userId"], t["workspaceId"]), "backup restore test"
            )
            control.claim_run(rt_db, t["tenantId"], ids["runId"], "old-worker")
        finally:
            api_db.close()
            rt_db.close()
        task_id = ids["taskId"]
        run_id = ids["runId"]
        intent_id = uuid7()
        with connect(env_src.owner) as c, c.transaction():
            c.execute(
                "INSERT INTO agent.tool_intents(tenant_id, id, task_id, run_id, tool_key, invocation_key,"
                " request_sha256, safe_arguments_json, risk_class, goal_revision, status_code)"
                " VALUES (%s,%s,%s,%s,'send_message','inv1',repeat('a',64),'{}'::jsonb,'external_irreversible',1,'SENDING')",
                (t["tenantId"], intent_id, task_id, run_id),
            )
            c.execute(
                "INSERT INTO agent.side_effect_records(tenant_id, id, tool_intent_id, effect_key, request_sha256,"
                " outcome_code, attempt_fence) VALUES (%s,%s,%s,'eff1',repeat('a',64),'SENDING',1)",
                (t["tenantId"], uuid7(), intent_id),
            )
            c.execute(
                "INSERT INTO agent.egress_permits(tenant_id, id, tool_intent_id, run_id, run_lease_epoch,"
                " scheme, host, port, method, expires_at) VALUES (%s,%s,%s,%s,1,'https','example.com',443,'POST',"
                " now() + interval '5 minutes')",
                (t["tenantId"], uuid7(), intent_id, run_id),
            )

        tomb_dir = tmp_path / "src_tombstones"
        tomb_key = tmp_path / "tombstone.key"
        tomb_key.write_text("cc" * 32, encoding="utf-8")
        memory_tombstones.TombstoneLog(tomb_dir / "memory.jsonl", integrity_key=b"\xcc" * 32).initialize()

        backup_dir = tmp_path / "backup_bundle"
        bak = ops.backup(
            paths,
            env_src.owner,
            backup_dir,
            artifact_dirs={"memory_tombstones": tomb_dir},
            key_ref_files={"memory_tombstone_hmac_key": tomb_key},
            db_format="logical",
        )
        assert bak["backupSucceeded"] is True and bak["restoreVerified"] is False
        manifest_raw = (backup_dir / "manifest.json").read_text(encoding="utf-8")
        assert ("cc" * 32) not in manifest_raw
        assert t["token"] not in manifest_raw

        # Tamper detection fails closed.
        tampered_dir = tmp_path / "tampered_bundle"
        shutil.copytree(backup_dir, tampered_dir)
        (tampered_dir / "artifacts" / "memory_tombstones" / "memory.jsonl").write_text("tampered\n", encoding="utf-8")
        with pytest.raises(ops.OpsError, match="artifact checksum mismatch"):
            ops.restore(paths, tampered_dir, target_dsn=target_dsn, ack_isolated_target=True)

        # Unacknowledged restore is refused.
        with pytest.raises(ops.OpsError, match="ack-isolated-target"):
            ops.restore(paths, backup_dir, target_dsn=target_dsn, ack_isolated_target=False)

        # Valid isolated restore succeeds and forces quarantine.
        art_out = tmp_path / "restored_artifacts"
        restored = ops.restore(
            paths,
            backup_dir,
            target_dsn=target_dsn,
            artifact_restore_dir=art_out,
            ack_isolated_target=True,
        )
        assert restored["restoreSucceeded"] is True
        assert restored["quarantined"] is True
        assert restored["dispatchPaused"] is True
        assert restored["incarnation"] == 2
        assert restored["unknownEffectsCount"] == 1
        assert (art_out / "memory_tombstones" / "memory.jsonl").is_file()

        # Verify restored DB quarantine state directly via read-only SQL.
        import psycopg
        from psycopg.rows import dict_row

        with psycopg.connect(
            target_dsn,
            row_factory=dict_row,
            options="-c default_transaction_read_only=on -c statement_timeout=5000",
        ) as rc:
            sc = rc.execute(
                "SELECT restore_incarnation, dispatch_paused FROM agent.schema_control WHERE singleton"
            ).fetchone()
            assert sc is not None
            assert int(sc["restore_incarnation"]) == 2
            assert sc["dispatch_paused"] is True
            expected_counts = {
                "SELECT count(*) AS n FROM queue.queues WHERE paused IS NOT TRUE": 0,
                "SELECT count(*) AS n FROM agent.egress_permits WHERE revoked_at IS NULL": 0,
                "SELECT count(*) AS n FROM agent.tool_intents WHERE status_code='SENDING'": 0,
                "SELECT count(*) AS n FROM agent.side_effect_records WHERE outcome_code='SENDING'": 0,
                "SELECT count(*) AS n FROM agent.runs WHERE lease_expires_at > now()": 0,
                (
                    "SELECT count(*) AS n FROM agent.runs"
                    " WHERE status_code IN ('CLAIMED','RUNNING','CANCELLING')"
                    " AND (lease_expires_at IS NULL OR lease_expires_at <= now())"
                ): 0,
                "SELECT count(*) AS n FROM agent.side_effect_records WHERE outcome_code='UNKNOWN'": 1,
            }
            for sql, expected in expected_counts.items():
                row = rc.execute(sql).fetchone()
                assert row is not None and int(row["n"]) == expected, (sql, row)
    finally:
        drop_database(env_src.name)
        drop_database(restore_db_name)


def test_dep_t03_production_fail_closed_and_dev_never_labeled_production(tmp_path: Path) -> None:
    """DEP-T03: missing production attestation/secret/provider refuses startup; dev is never labeled production."""
    sec_dir = tmp_path / "sec"
    iso_file = tmp_path / "isolation.json"
    egress_file = tmp_path / "egress.json"
    egress_file.write_text(
        (REPO_ROOT / "deploy" / "compose" / "egress.json.example").read_text(encoding="utf-8"), encoding="utf-8"
    )

    paths = ops.DeployPaths(
        repo_root=REPO_ROOT,
        compose_file=REPO_ROOT / "deploy" / "compose" / "compose.yaml",
        compose_dev_file=REPO_ROOT / "deploy" / "compose" / "compose.dev.yaml",
        secrets_dir=sec_dir,
        egress_file=egress_file,
        egress_dev_file=REPO_ROOT / "deploy" / "compose" / "egress.dev.json",
        isolation_file=iso_file,
        web_dist_dir=tmp_path / "web-dist",
        audit_log_file=tmp_path / "audit.jsonl",
    )

    # 1. Development profile never claims production.
    dev_status = ops.status(paths, profile="development", service_targets=())
    assert dev_status["isProduction"] is False
    assert dev_status["profile"] == "development"
    assert "NOT equivalent to production" in dev_status["environmentLabel"]

    # 2. Missing attestation fails closed in production.
    _write_fake_secrets(sec_dir, "postgresql://u:p@127.0.0.1:5432/db", include_provider=True)
    with pytest.raises(ops.OpsError, match="isolation attestation"):
        ops.verify_production_preflight(paths)

    # 3. Incomplete attestation fails closed.
    iso_file.write_text(
        json.dumps(
            {
                "trusted_control_vm": True,
                "untrusted_execution_vm_separate_kernel": True,
                "egress_only_via_sentinel": True,
                "no_docker_socket": False,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ops.OpsError, match="no_docker_socket"):
        ops.verify_production_preflight(paths)

    # Complete attestation.
    iso_file.write_text(json.dumps({k: True for k in config.REQUIRED_ATTESTATION}), encoding="utf-8")

    # 4. Missing real model provider fails closed.
    (sec_dir / "anthropic_api_key").unlink()
    with pytest.raises(ops.OpsError, match="FakeModel-only"):
        ops.verify_production_preflight(paths)

    # 5. Missing/empty required secret file fails closed.
    (sec_dir / "anthropic_api_key").write_text("sk-ant-fixture", encoding="utf-8")
    (sec_dir / "sentinel_permit_key").write_text("", encoding="utf-8")
    with pytest.raises(ops.OpsError, match="sentinel_permit_key"):
        ops.verify_production_preflight(paths)

    # 6. Complete production configuration passes preflight.
    (sec_dir / "sentinel_permit_key").write_text("77" * 32, encoding="utf-8")
    ok_res = ops.verify_production_preflight(paths)
    assert ok_res["ok"] is True

    # 7. Hard-off features remain disabled in production feature evaluation even if env flags are forced on.
    feats = {
        f["feature"]: f
        for f in ops.evaluate_features(
            "production",
            {
                "AIAGENT_MEMORY_SEMANTIC_ENABLED": "1",
                "AIAGENT_MEMORY_AUTOSAVE_ENABLED": "1",
                "AIAGENT_WATCH_AUTO_DISPATCH_ENABLED": "1",
                "AIAGENT_EVENT_INGESTION_ENABLED": "1",
                "AIAGENT_DEVICE_ENABLED": "1",
            },
            paths=paths,
        )
    }
    for fname in ("semantic_memory", "semantic_autosave", "watch_auto_dispatch", "event_ingestion", "device_relay"):
        assert feats[fname]["enabled"] is False
        assert feats[fname]["state"] == "DISABLED"
        assert feats[fname]["authorizesExecution"] is False


def test_dep_t04_status_reports_stopped_dependencies_unwired_features_and_missing_kvm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DEP-T04: status reports stopped/degraded dependencies, unwired features, and KVM host block safely."""

    class ReadyHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                body = json.dumps({"status": "alive", "service": "model_gateway"}).encode()
                self.send_response(200)
            elif self.path == "/readyz":
                body = json.dumps({"ready": True, "checks": {"database": "ok", "providers": "anthropic:ok"}}).encode()
                self.send_response(200)
            else:
                body = b"{}"
                self.send_response(404)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    class DegradedHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                body = json.dumps({"status": "alive", "service": "runtime"}).encode()
                self.send_response(200)
            else:
                body = json.dumps({"ready": False, "checks": {"resources": "MEMORY_HIGH"}}).encode()
                self.send_response(503)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    srv_ok = socketserver.TCPServer(("127.0.0.1", 0), ReadyHandler)
    srv_deg = socketserver.TCPServer(("127.0.0.1", 0), DegradedHandler)
    # Grab a closed port for unreachable simulation.
    srv_closed = socketserver.TCPServer(("127.0.0.1", 0), ReadyHandler)
    closed_port = srv_closed.server_address[1]
    srv_closed.server_close()

    t1 = threading.Thread(target=srv_ok.serve_forever, daemon=True)
    t2 = threading.Thread(target=srv_deg.serve_forever, daemon=True)
    t1.start()
    t2.start()
    try:
        paths = ops.DeployPaths.from_repo(
            REPO_ROOT, secrets_dir=tmp_path / "sec", isolation_file=tmp_path / "missing.json"
        )
        st = ops.status(
            paths,
            profile="development",
            service_targets=(
                ("model_gateway", f"http://127.0.0.1:{srv_ok.server_address[1]}"),
                ("runtime", f"http://127.0.0.1:{srv_deg.server_address[1]}"),
                ("api", f"http://127.0.0.1:{closed_port}"),
            ),
            env={"AIAGENT_MCP_ENABLED": "1", "MCP_ADAPTER_ENABLED": "0"},
        )
        assert st["services"]["model_gateway"]["state"] == "READY"
        assert st["dependencies"]["providers"]["gatewayCheck"] == "anthropic:ok"
        assert st["services"]["runtime"]["state"] == "DEGRADED"
        assert st["dependencies"]["resources"]["runtimeCheck"] == "MEMORY_HIGH"
        assert st["services"]["api"]["state"] == "UNREACHABLE"
        assert st["dependencies"]["database"]["ready"] is False
        assert st["authorizesExecution"] is False
        feats = {f["feature"]: f for f in st["features"]}
        assert feats["mcp_adapter"]["state"] == "UNWIRED"
        assert feats["mcp_adapter"]["reason"] == "MCP_ADAPTER_ENABLED_REQUIRED"
        assert feats["web_console_dist"]["state"] in ("UNWIRED", "READY_DEV")
    finally:
        srv_ok.shutdown()
        srv_ok.server_close()
        srv_deg.shutdown()
        srv_deg.server_close()

    # Without KVM, production doctor reports error safely without executing host changes.
    monkeypatch.setattr(ops.platform, "system", lambda: "Linux")
    monkeypatch.setattr(ops, "_read_cpu_virtualization", lambda: (False, "missing"))
    monkeypatch.setattr(ops, "_kvm_device_exists", lambda: False)
    doc = ops.doctor(
        ops.DeployPaths.from_repo(REPO_ROOT, secrets_dir=tmp_path / "sec", isolation_file=tmp_path / "missing.json"),
        profile="production",
    )
    assert doc["ok"] is False
    checks = {c["name"]: c for c in doc["checks"]}
    assert checks["kvm_device"]["ok"] is False
    assert "BLOCKED_HOST_UNAVAILABLE" in checks["kvm_device"]["detail"]


def test_cli_entrypoint_and_admin_token_lifecycle(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify ops CLI wrapper (--dsn-file, plan/doctor/status) and admin token issue/revoke without secret args."""
    from aiagent_domain.canonical import sha256_bytes

    env_cli = make_database("aiagent_cli")
    try:
        dsn_file = tmp_path / "migrate.dsn"
        dsn_file.write_text(env_cli.owner, encoding="utf-8")

        rc = ops.main(
            [
                "--repo-root",
                str(REPO_ROOT),
                "--secrets-dir",
                str(tmp_path / "sec"),
                "--isolation-file",
                str(tmp_path / "missing.json"),
                "--dsn-file",
                str(dsn_file),
                "--profile",
                "development",
                "--json",
                "plan",
            ]
        )
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["kind"] == "ops_plan" and out["isProduction"] is False

        # Production start via CLI refuses when attestation/secrets are missing.
        rc_prod = ops.main(
            [
                "--repo-root",
                str(REPO_ROOT),
                "--secrets-dir",
                str(tmp_path / "sec"),
                "--isolation-file",
                str(tmp_path / "missing.json"),
                "--profile",
                "production",
                "start",
            ]
        )
        assert rc_prod == 2
        assert "production preflight failed" in capsys.readouterr().err

        # Admin token bootstrap, issue, and SHA-256 revoke lifecycle.
        boot = admin.bootstrap_initial_tenant(env_cli.owner, token_ttl_seconds=300)
        assert boot["initialized"] is True and boot["roleCode"] == "admin"
        issued = admin.issue_api_token(
            env_cli.owner,
            tenant_id=boot["tenantId"],
            user_id=boot["userId"],
            workspace_id=boot["workspaceId"],
            ttl_seconds=600,
        )
        tok_sha = sha256_bytes(issued["token"].encode("utf-8"))
        assert admin.revoke_api_token_sha256(env_cli.owner, tok_sha) is True
        assert admin.revoke_api_token_sha256(env_cli.owner, tok_sha) is False
        with connect(env_cli.owner) as c:
            row = c.execute("SELECT * FROM agent.resolve_api_token(%s)", (tok_sha,)).fetchone()
            assert row is None
    finally:
        drop_database(env_cli.name)


def test_hotfix_verify_attestation_file_and_drift_schedule_cli(tmp_path: Path) -> None:
    """Verify file-only bindingVerification flag and separated drift/renewal schedule generation."""
    att_file = tmp_path / "isolation.json"
    att_file.write_text('{"mode": "docker", "attestationPhase": "REVOKED", "revoked": true}', encoding="utf-8")
    ver = ops.verify_attestation_file(att_file)
    assert ver["complete"] is False
    assert ver["bindingVerification"]["fieldPresenceVerified"] is False
    assert ver["bindingVerification"]["liveEnvironmentMatched"] is False
    assert ver["bindingVerification"]["verificationScope"] == "file_only"

    paths = ops.DeployPaths.from_repo(REPO_ROOT, secrets_dir=tmp_path / "sec", audit_log_file=tmp_path / "audit.jsonl")
    sched = ops.generate_renewal_schedule(paths, fmt="all", interval_hours=6, drift_interval_minutes=1)
    assert sched["ok"] is True
    assert sched["driftIntervalMinutes"] == 1
    assert sched["intervalHours"] == 6
    assert "attest-drift-check" in sched["snippets"]["cron"]["driftEntry"]
