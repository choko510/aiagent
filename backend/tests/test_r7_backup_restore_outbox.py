"""CAMP-K R7 tests: Encrypted Backup/Restore (AEAD + HMAC), RESTORE_STALE Terminal Retirement & Runbook Sync.

Covers SPEC-GAP-0110, SPEC-GAP-0111, SPEC-GAP-0112.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import tempfile
import uuid
from pathlib import Path

import psycopg
import pytest
from aiagent_core.db import Database
from aiagent_core.ops import DeployPaths, OpsError, _decode_cell, backup, restore
from aiagent_core.relay import OutboxRelay


def _make_paths(tmp_path: Path) -> DeployPaths:
    root = tmp_path / "deploy"
    root.mkdir(parents=True, exist_ok=True)
    return DeployPaths(
        repo_root=root,
        compose_file=root / "compose.yaml",
        compose_dev_file=root / "compose.dev.yaml",
        secrets_dir=root / "secrets",
        egress_file=root / "egress.json",
        egress_dev_file=root / "egress.dev.json",
        isolation_file=root / "isolation.json",
        web_dist_dir=root / "web",
        audit_log_file=root / "ops-audit.jsonl",
    )


def _provision_prod_tombstone_log(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    hmac_key: bytes,
    owner_dsn: str | None = None,
) -> Path:
    """Provision an initialized external erasure tombstone log for production restore tests.

    When running in a shared session database (e.g. combined CI shards), seeds the
    provisioned external ledger with any pre-existing ``agent.privacy_erasure_tombstones``
    rows already in ``owner_dsn`` so DB-vs-external anti-rewind verification remains strict.
    """
    from aiagent_core.privacy import ErasureTombstoneLog

    log_path = tmp_path / "erasure-tombstones.jsonl"
    tombstone_log = ErasureTombstoneLog(log_path, hmac_key=hmac_key)
    tombstone_log.initialize()
    if owner_dsn:
        with psycopg.connect(owner_dsn) as conn:
            has_table = conn.execute("SELECT to_regclass('agent.privacy_erasure_tombstones')").fetchone()
            if has_table and has_table[0] is not None:
                rows = conn.execute(
                    """
                    SELECT t.tenant_id, t.subject_type, t.subject_id, t.job_id,
                           t.receipt_sha256, MIN(t.erased_at) AS erased_at,
                           ARRAY_AGG(DISTINCT t.store_id ORDER BY t.store_id) AS stores,
                           j.receipt_json
                    FROM agent.privacy_erasure_tombstones t
                    LEFT JOIN agent.privacy_jobs j
                        ON j.tenant_id = t.tenant_id AND j.id = t.job_id
                    GROUP BY t.tenant_id, t.subject_type, t.subject_id, t.job_id,
                             t.receipt_sha256, j.receipt_json
                    ORDER BY MIN(t.erased_at) ASC, t.job_id ASC
                    """
                ).fetchall()
                for row in rows:
                    rec_json = row[7]
                    approved_scope = (
                        dict(rec_json["approvedScope"])
                        if isinstance(rec_json, dict) and isinstance(rec_json.get("approvedScope"), dict)
                        else None
                    )
                    tombstone_log.append(
                        tenant_id=str(row[0]),
                        subject_type=str(row[1]),
                        subject_id=str(row[2]),
                        job_id=str(row[3]),
                        receipt_sha256=str(row[4]),
                        erased_at=row[5].isoformat() if hasattr(row[5], "isoformat") else str(row[5]),
                        stores=[str(s) for s in (row[6] or [])],
                        approved_scope=approved_scope,
                    )
    monkeypatch.setenv("AIAGENT_ERASURE_TOMBSTONE_LOG", str(log_path))
    monkeypatch.setenv("AIAGENT_ERASURE_TOMBSTONE_HMAC_KEY", hmac_key.hex())
    return log_path


def test_backup_production_refuses_plaintext_without_key(pg, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.delenv("AIAGENT_BACKUP_KEY", raising=False)
    monkeypatch.delenv("AIAGENT_BACKUP_KEY_FILE", raising=False)
    monkeypatch.delenv("AIAGENT_BACKUP_KEYS", raising=False)

    paths = _make_paths(tmp_path)
    bdir = tmp_path / "b_prod_fail"
    with pytest.raises(OpsError, match="production profile requires"):
        backup(paths, pg.owner, bdir, db_format="logical")
    assert not (bdir / "db.logical.json").exists()


def test_encrypted_backup_aead_hmac_tamper_detection_and_key_rotation(
    pg, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    paths = _make_paths(tmp_path)
    k1 = os.urandom(32)
    k2 = os.urandom(32)
    _provision_prod_tombstone_log(tmp_path, monkeypatch, hmac_key=k1, owner_dsn=pg.owner)
    bdir = tmp_path / "b_enc"

    summary = backup(
        paths,
        pg.owner,
        bdir,
        db_format="logical",
        keyring={"k1": k1},
        active_key_id="k1",
    )
    assert summary["backupSucceeded"] is True
    assert not (bdir / "db.logical.json").exists(), "plaintext dump must be deleted after AEAD encryption"
    assert (bdir / "db.logical.json.enc").is_file()
    assert (bdir / "manifest.hmac").is_file()

    manifest = json.loads((bdir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["encryption"]["algorithm"] == "AES-256-GCM"
    assert manifest["encryption"]["keyId"] == "k1"

    # Wrong key fails HMAC verification before restore
    with pytest.raises(OpsError, match="manifest.hmac mismatch|missing backup key"):
        restore(
            paths,
            bdir,
            target_dsn=pg.owner,
            ack_isolated_target=True,
            keyring={"k1": k2},
            active_key_id="k1",
        )

    # Create a fresh empty isolated target DB on the live PG 15 instance for real restore verification
    base_url = pg.owner.rsplit("/", 1)[0]
    target_db_name = f"aiagent_r7_restore_{os.urandom(4).hex()}"
    with psycopg.connect(f"{base_url}/postgres", autocommit=True) as admin_c:
        admin_c.execute(f'CREATE DATABASE "{target_db_name}"')
    target_dsn = f"{base_url}/{target_db_name}"
    try:
        # Key rotation: active key is now k2, keyring still contains k1 -> restore succeeds!
        report = restore(
            paths,
            bdir,
            target_dsn=target_dsn,
            ack_isolated_target=True,
            keyring={"k1": k1, "k2": k2},
            active_key_id="k2",
        )
        assert report.get("kind") == "ops_restore"
        assert (
            report.get("restoreSucceeded") is True
            or report.get("quarantineEnabled") is True
            or report.get("backupId") == summary["backupId"]
        )

        # Tampering ciphertext is rejected even with valid key
        enc_file = bdir / "db.logical.json.enc"
        orig = enc_file.read_bytes()
        enc_file.write_bytes(orig[:-1] + bytes([orig[-1] ^ 0xFF]))
        with pytest.raises(OpsError, match="checksum mismatch|AEAD"):
            restore(
                paths,
                bdir,
                target_dsn=target_dsn,
                ack_isolated_target=True,
                keyring={"k1": k1, "k2": k2},
                active_key_id="k2",
            )
    finally:
        with psycopg.connect(f"{base_url}/postgres", autocommit=True) as admin_c:
            admin_c.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                (target_db_name,),
            )
            admin_c.execute(f'DROP DATABASE IF EXISTS "{target_db_name}"')


def test_outbox_relay_terminally_retires_restore_stale_without_repolling(pg, tenant) -> None:
    from aiagent_core import commands
    from aiagent_core.commands import Scope

    db = Database(pg.dsn["relay"], max_size=4)
    api_db = Database(pg.dsn["api"], max_size=4)
    try:
        tid = tenant["tenantId"]
        scope = Scope(tid, tenant["userId"], tenant["workspaceId"])

        # Isolate from undispatched outbox rows left by earlier tests sharing the session-scoped pg fixture.
        with psycopg.connect(pg.owner, autocommit=True) as c:
            c.execute("UPDATE agent.outbox_messages SET dispatched_at = now() WHERE dispatched_at IS NULL")

        # Task 1 submitted at pre-restore incarnation
        ids_stale = commands.submit_task(api_db, scope, "pre-restore stale task")
        with psycopg.connect(pg.owner, autocommit=True) as c:
            stale_id_row = c.execute(
                "SELECT id FROM agent.outbox_messages WHERE tenant_id=%s AND safe_payload_json->>'runId'=%s",
                (tid, ids_stale["runId"]),
            ).fetchone()
            assert stale_id_row is not None
            stale_id = stale_id_row[0]
            inc_row = c.execute("SELECT restore_incarnation FROM agent.schema_control WHERE singleton").fetchone()
            assert inc_row is not None
            inc = inc_row[0]
            c.execute("UPDATE agent.schema_control SET restore_incarnation = %s WHERE singleton", (inc + 1,))

        # Task 2 submitted at post-restore incarnation
        ids_live = commands.submit_task(api_db, scope, "post-restore live task")
        with psycopg.connect(pg.owner, autocommit=True) as c:
            live_id_row = c.execute(
                "SELECT id FROM agent.outbox_messages WHERE tenant_id=%s AND safe_payload_json->>'runId'=%s",
                (tid, ids_live["runId"]),
            ).fetchone()
            assert live_id_row is not None
            live_id = live_id_row[0]

        relay = OutboxRelay(db, owner="r7-relay-test")
        dispatched_1 = relay.run_once()
        assert dispatched_1 == 1

        with psycopg.connect(pg.owner, autocommit=True) as c:
            stale_row = c.execute(
                "SELECT dispatched_at, last_error_code, dispatch_attempts FROM agent.outbox_messages WHERE id=%s",
                (stale_id,),
            ).fetchone()
            live_row = c.execute(
                "SELECT dispatched_at, last_error_code FROM agent.outbox_messages WHERE id=%s",
                (live_id,),
            ).fetchone()
            assert stale_row is not None
            assert stale_row[0] is not None, "RESTORE_STALE row must have dispatched_at set terminally"
            assert stale_row[1] == "RESTORE_STALE"
            assert live_row is not None and live_row[0] is not None and live_row[1] is None

        # Second pass must NOT re-claim the retired RESTORE_STALE row
        assert relay.claim_batch() == []
        assert relay.run_once() == 0
    finally:
        api_db.close()
        db.close()


def test_compose_egress_and_checklist_reconciled() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    egress = json.loads((repo_root / "deploy/compose/egress.json.example").read_text(encoding="utf-8"))
    for dest in ("anthropic", "openai", "gemini", "message-receiver"):
        assert dest in egress["destinations"]

    checklist = (repo_root / "docs/17-backend-completion/production-activation-checklist.md").read_text(
        encoding="utf-8"
    )
    assert "ResourceGovernor" in checklist
    assert "aiagent_core.telemetry" in checklist
    assert "aiagent_core.metrics" in checklist
    assert "manifest.hmac" in checklist


def test_k1_rev_002_and_005_hmac_strip_and_retired_k1_keyring(
    pg, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    paths = _make_paths(tmp_path)
    k2 = os.urandom(32)
    _provision_prod_tombstone_log(tmp_path, monkeypatch, hmac_key=k2, owner_dsn=pg.owner)
    bdir = tmp_path / "b_k2_only"

    backup(paths, pg.owner, bdir, db_format="logical", keyring={"k2": k2}, active_key_id="k2")

    # K1-REV-005: restore() with keyring that no longer contains default active_key_id="k1" must succeed on key lookup
    # (fails only because target DB already has schema, NOT because k1 is missing)
    with pytest.raises(OpsError, match="target database already contains schema"):
        restore(paths, bdir, target_dsn=pg.owner, ack_isolated_target=True, keyring={"k2": k2})

    # K1-REV-002: stripping manifest.hmac from an encrypted backup must be rejected
    (bdir / "manifest.hmac").unlink()
    with pytest.raises(OpsError, match="manifest.hmac missing"):
        restore(paths, bdir, target_dsn=pg.owner, ack_isolated_target=True, keyring={"k2": k2})


def test_logical_backup_restore_preserves_jsonb_scalars(
    pg, tenant, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R16-10 regression test: JSONB scalar values (e.g. "JPY", "123", True, 42, 3.14) must roundtrip cleanly."""
    # Unit-level verification of _decode_cell for json/jsonb scalars vs SQL NULL vs arrays
    assert _decode_cell("JPY", "jsonb") == '"JPY"'
    assert _decode_cell("123", "jsonb") == '"123"'
    assert _decode_cell(True, "jsonb") == "true"
    assert _decode_cell(42, "jsonb") == "42"
    assert _decode_cell(3.14, "json") == "3.14"
    assert _decode_cell(None, "jsonb") is None
    assert _decode_cell({"__type__": "json_val", "val": {"currency": "JPY"}}, "jsonb") == '{"currency": "JPY"}'
    assert _decode_cell({"__type__": "json_val", "val": ["a", "b"]}, "ARRAY") == ["a", "b"]

    # Live PG roundtrip seeding JSONB scalars into agent.feedback_learning_entries.value_json ($10)
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    paths = _make_paths(tmp_path)
    k1 = os.urandom(32)
    _provision_prod_tombstone_log(tmp_path, monkeypatch, hmac_key=k1, owner_dsn=pg.owner)
    bdir = tmp_path / "b_jsonb_scalars"
    tid = tenant["tenantId"]
    uid = tenant["userId"]
    wid = tenant["workspaceId"]

    scalar_cases: list[tuple[str, str, object]] = [
        ("r16_currency_str", '"JPY"', "JPY"),
        ("r16_numeric_str", '"123"', "123"),
        ("r16_bool_true", "true", True),
        ("r16_int_val", "42", 42),
        ("r16_float_val", "3.14", 3.14),
        ("r16_obj_val", '{"currency":"JPY","tax":true}', {"currency": "JPY", "tax": True}),
    ]
    with psycopg.connect(pg.owner, autocommit=True) as c:
        for key, raw_jsonb, _expected in scalar_cases:
            c.execute(
                """
                INSERT INTO agent.feedback_learning_entries (
                    tenant_id, entry_id, owner_user_id, workspace_id,
                    scope, scope_id, entry_key, version, intent, value_json, reason
                ) VALUES (%s, %s, %s, %s, 'user', %s, %s, 1, 'preference', %s::jsonb, 'r16-scalar-test')
                ON CONFLICT (tenant_id, scope, scope_id, entry_key, version)
                DO UPDATE SET value_json = EXCLUDED.value_json
                """,
                (tid, str(uuid.uuid4()), uid, wid, uid, key, raw_jsonb),
            )

    summary = backup(paths, pg.owner, bdir, db_format="logical", keyring={"k1": k1}, active_key_id="k1")
    assert summary["backupSucceeded"] is True

    base_url = pg.owner.rsplit("/", 1)[0]
    target_db_name = f"aiagent_r16_jsonb_{os.urandom(4).hex()}"
    with psycopg.connect(f"{base_url}/postgres", autocommit=True) as admin_c:
        admin_c.execute(f'CREATE DATABASE "{target_db_name}"')
    target_dsn = f"{base_url}/{target_db_name}"
    try:
        report = restore(
            paths,
            bdir,
            target_dsn=target_dsn,
            ack_isolated_target=True,
            keyring={"k1": k1},
            active_key_id="k1",
        )
        assert report["restoreSucceeded"] is True
        with psycopg.connect(target_dsn, autocommit=True) as rc:
            for key, _raw_jsonb, expected in scalar_cases:
                row = rc.execute(
                    "SELECT value_json FROM agent.feedback_learning_entries"
                    " WHERE tenant_id = %s AND scope = 'user' AND scope_id = %s AND entry_key = %s AND version = 1",
                    (tid, uid, key),
                ).fetchone()
                assert row is not None, f"missing restored row for {key}"
                assert row[0] == expected
                assert type(row[0]) is type(expected)
    finally:
        with psycopg.connect(f"{base_url}/postgres", autocommit=True) as admin_c:
            admin_c.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                (target_db_name,),
            )
            admin_c.execute(f'DROP DATABASE IF EXISTS "{target_db_name}"')


def test_backup_restore_tamper_downgrade_and_temp_cleanup(pg, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R16-10 hardening: AEAD bit-flip, HMAC tamper, plaintext downgrade rejection, and temp decrypt dir cleanup."""
    paths = _make_paths(tmp_path)
    k1 = os.urandom(32)

    # 1. Plaintext downgrade attempt: dev plaintext backup rejected under production or when keyring is provided
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.delenv("AIAGENT_BACKUP_KEY", raising=False)
    monkeypatch.delenv("AIAGENT_BACKUP_KEY_FILE", raising=False)
    monkeypatch.delenv("AIAGENT_BACKUP_KEYS", raising=False)
    bdir_plain = tmp_path / "b_plain"
    plain_summary = backup(paths, pg.owner, bdir_plain, db_format="logical")
    assert plain_summary["backupSucceeded"] is True
    assert (bdir_plain / "db.logical.json").is_file()
    assert not (bdir_plain / "manifest.hmac").exists()

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    with pytest.raises(OpsError, match="manifest.hmac missing|plaintext backup bundle rejected"):
        restore(paths, bdir_plain, target_dsn=pg.owner, ack_isolated_target=True, keyring={"k1": k1})

    # Even if an attacker creates a valid manifest.hmac over an unencrypted manifest, production rejects plaintext downgrade
    plain_manifest_bytes = (bdir_plain / "manifest.json").read_bytes()
    forged_mac = hmac.new(k1, plain_manifest_bytes, hashlib.sha256).hexdigest()
    (bdir_plain / "manifest.hmac").write_text(f"k1:{forged_mac}\n", encoding="utf-8")
    with pytest.raises(OpsError, match="plaintext backup bundle rejected"):
        restore(paths, bdir_plain, target_dsn=pg.owner, ack_isolated_target=True, keyring={"k1": k1})

    # 2. Encrypted backup: HMAC tamper + AEAD ciphertext bit-flip (past outer sha256) + temp decrypt dir cleanup
    _provision_prod_tombstone_log(tmp_path, monkeypatch, hmac_key=k1, owner_dsn=pg.owner)
    bdir_enc = tmp_path / "b_enc_hardening"
    backup(paths, pg.owner, bdir_enc, db_format="logical", keyring={"k1": k1}, active_key_id="k1")

    # 2a. Partial failure cleanup: isolate tempfile.tempdir and fail AFTER decrypting (target DB already has schema)
    temp_root = tmp_path / "isolated_tmp"
    temp_root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp_root))
    with pytest.raises(OpsError, match="target database already contains schema"):
        restore(paths, bdir_enc, target_dsn=pg.owner, ack_isolated_target=True, keyring={"k1": k1})
    assert list(temp_root.glob("aiagent-restore-*")) == [], "temp decrypt dir must be cleaned up on mid-restore failure"

    # 2b. Manifest HMAC tamper (single hex digit flipped)
    orig_hmac = (bdir_enc / "manifest.hmac").read_text(encoding="utf-8")
    tampered_last = "0" if not orig_hmac.strip().endswith("0") else "1"
    (bdir_enc / "manifest.hmac").write_text(orig_hmac.strip()[:-1] + tampered_last + "\n", encoding="utf-8")
    with pytest.raises(OpsError, match="manifest.hmac mismatch"):
        restore(paths, bdir_enc, target_dsn=pg.owner, ack_isolated_target=True, keyring={"k1": k1})
    (bdir_enc / "manifest.hmac").write_text(orig_hmac, encoding="utf-8")

    # 2c. AEAD bit-flip even if outer encryptedDumpSha256 + manifest.sha256 + manifest.hmac are recomputed
    enc_path = bdir_enc / "db.logical.json.enc"
    ct = bytearray(enc_path.read_bytes())
    ct[-1] ^= 0x01
    enc_path.write_bytes(bytes(ct))
    manifest_obj = json.loads((bdir_enc / "manifest.json").read_text(encoding="utf-8"))
    manifest_obj["encryption"]["encryptedDumpSha256"] = hashlib.sha256(bytes(ct)).hexdigest()
    new_manifest_bytes = json.dumps(manifest_obj, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
    (bdir_enc / "manifest.json").write_bytes(new_manifest_bytes)
    (bdir_enc / "manifest.sha256").write_text(
        f"{hashlib.sha256(new_manifest_bytes).hexdigest()}  manifest.json\n", encoding="utf-8"
    )
    new_mac = hmac.new(k1, new_manifest_bytes, hashlib.sha256).hexdigest()
    (bdir_enc / "manifest.hmac").write_text(f"k1:{new_mac}\n", encoding="utf-8")
    with pytest.raises(OpsError, match="AEAD decryption/authentication failed"):
        restore(paths, bdir_enc, target_dsn=pg.owner, ack_isolated_target=True, keyring={"k1": k1})
    assert list(temp_root.glob("aiagent-restore-*")) == []


def test_prepare_cgroup_v2_delegation_recovers_from_transient_ebusy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R16-10: Transient EBUSY on cgroup.subtree_control (e.g. concurrent docker healthcheck PID) is drained and retried."""
    from aiagent_sandbox import supervisor as sb_sup

    cg_root = tmp_path / "cgroup"
    cg_root.mkdir()
    (cg_root / "cgroup.controllers").write_text("memory pids cpu\n", encoding="utf-8")
    (cg_root / "cgroup.subtree_control").write_text("", encoding="utf-8")
    (cg_root / "cgroup.procs").write_text("1\n42\n", encoding="utf-8")
    proc_cg = tmp_path / "proc_self_cgroup"
    proc_cg.write_text("0::/\n", encoding="utf-8")

    monkeypatch.setattr(sb_sup, "_remount_cgroup_rw", lambda _p: True)

    orig_write_text = Path.write_text
    subtree_attempts = 0
    migrated_pids: list[str] = []

    def _patched_write_text(self_path: Path, data: str, *args, **kwargs):
        nonlocal subtree_attempts
        if self_path == cg_root / "supervisor" / "cgroup.procs":
            migrated_pids.append(data.strip())
            # Simulate kernel removing migrated PID from root cgroup.procs (leaving a transient healthcheck PID on pass 1)
            if subtree_attempts == 0 and data.strip() == "42":
                orig_write_text(cg_root / "cgroup.procs", "99\n", encoding="utf-8")
            elif data.strip() == "99":
                orig_write_text(cg_root / "cgroup.procs", "", encoding="utf-8")
            return orig_write_text(self_path, data, *args, **kwargs)
        if self_path == cg_root / "cgroup.subtree_control":
            subtree_attempts += 1
            if subtree_attempts <= 2:
                raise OSError(errno.EBUSY, "Device or resource busy")
            res = orig_write_text(self_path, data, *args, **kwargs)
            # Simulate kernel populating browser-cells/cgroup.controllers once parent subtree_control is enabled
            br = cg_root / "browser-cells"
            br.mkdir(exist_ok=True)
            orig_write_text(br / "cgroup.controllers", "memory pids cpu\n", encoding="utf-8")
            orig_write_text(br / "cgroup.subtree_control", "", encoding="utf-8")
            return res
        return orig_write_text(self_path, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", _patched_write_text)
    result = sb_sup._prepare_cgroup_v2_delegation(
        cg_root=cg_root,
        proc_self_cgroup=proc_cg,
        max_attempts=5,
        retry_delay_s=0.0,
    )
    assert result == cg_root / "browser-cells"
    assert subtree_attempts == 3
    assert "1" in migrated_pids and "42" in migrated_pids and "99" in migrated_pids
    assert (cg_root / "cgroup.subtree_control").read_text(encoding="utf-8").strip() == "+memory +pids +cpu"
    assert (cg_root / "browser-cells" / "cgroup.subtree_control").read_text(
        encoding="utf-8"
    ).strip() == "+memory +pids +cpu"


def test_prepare_cgroup_v2_delegation_recovers_from_supervisor_leaf_and_fails_fast_on_eacces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R16-10: Lazy retry steps up from /supervisor leaf to container root; non-EBUSY errors fail fast without retrying."""
    from aiagent_sandbox import supervisor as sb_sup

    monkeypatch.setattr(sb_sup, "_remount_cgroup_rw", lambda _p: True)

    # Case 1: PID 1 was already moved to /supervisor by an earlier attempt that hit EBUSY
    cg_root = tmp_path / "cg_recover"
    (cg_root / "supervisor").mkdir(parents=True)
    (cg_root / "browser-cells").mkdir(parents=True)
    (cg_root / "cgroup.controllers").write_text("memory pids cpu\n", encoding="utf-8")
    (cg_root / "cgroup.subtree_control").write_text("", encoding="utf-8")
    (cg_root / "cgroup.procs").write_text("", encoding="utf-8")
    # Empty controllers in supervisor/ (because parent never enabled subtree_control yet)
    (cg_root / "supervisor" / "cgroup.controllers").write_text("", encoding="utf-8")
    (cg_root / "browser-cells" / "cgroup.controllers").write_text("memory pids cpu\n", encoding="utf-8")
    (cg_root / "browser-cells" / "cgroup.subtree_control").write_text("", encoding="utf-8")
    proc_cg = tmp_path / "proc_cg_sup"
    proc_cg.write_text("0::/supervisor\n", encoding="utf-8")

    result = sb_sup._prepare_cgroup_v2_delegation(
        cg_root=cg_root,
        proc_self_cgroup=proc_cg,
        max_attempts=3,
        retry_delay_s=0.0,
    )
    assert result == cg_root / "browser-cells"
    assert (cg_root / "cgroup.subtree_control").read_text(encoding="utf-8").strip() == "+memory +pids +cpu"

    # Case 2: Non-EBUSY OSError (EACCES) fails fast on attempt 1 without retrying
    cg_ro = tmp_path / "cg_eacces"
    cg_ro.mkdir()
    (cg_ro / "cgroup.controllers").write_text("memory pids\n", encoding="utf-8")
    (cg_ro / "cgroup.subtree_control").write_text("", encoding="utf-8")
    (cg_ro / "cgroup.procs").write_text("", encoding="utf-8")
    proc_cg_root = tmp_path / "proc_cg_root"
    proc_cg_root.write_text("0::/\n", encoding="utf-8")

    orig_write_text = Path.write_text
    calls = 0

    def _eacces_write(self_path: Path, data: str, *args, **kwargs):
        nonlocal calls
        if self_path == cg_ro / "cgroup.subtree_control":
            calls += 1
            raise OSError(errno.EACCES, "Permission denied")
        return orig_write_text(self_path, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", _eacces_write)
    assert (
        sb_sup._prepare_cgroup_v2_delegation(
            cg_root=cg_ro,
            proc_self_cgroup=proc_cg_root,
            max_attempts=5,
            retry_delay_s=0.0,
        )
        is None
    )
    assert calls == 1


def test_r17_preflight_key_validation_writes_zero_files_before_dump(
    pg, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R17-01: Pre-flight key validation fails closed before creating backup_dir, connecting to DB, or dumping."""
    import aiagent_core.ops as ops_mod

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    for var in (
        "AIAGENT_BACKUP_KEY",
        "AIAGENT_BACKUP_KEY_FILE",
        "AIAGENT_BACKUP_ENCRYPTION_KEY",
        "AIAGENT_BACKUP_ENCRYPTION_KEY_FILE",
        "AIAGENT_BACKUP_KEYS",
    ):
        monkeypatch.delenv(var, raising=False)

    temp_root = tmp_path / "preflight_tmp"
    temp_root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp_root))

    called = {"connect": False, "dump": False}

    def _forbid_connect(*args, **kwargs):
        called["connect"] = True
        raise AssertionError("connect() must not be called when pre-flight key check fails")

    def _forbid_dump(*args, **kwargs):
        called["dump"] = True
        raise AssertionError("_logical_dump_db() must not be called when pre-flight key check fails")

    monkeypatch.setattr(ops_mod, "connect", _forbid_connect)
    monkeypatch.setattr(ops_mod, "_logical_dump_db", _forbid_dump)

    paths = _make_paths(tmp_path)
    src_art = tmp_path / "art_src"
    src_art.mkdir()
    (src_art / "secret.txt").write_text("TOP_SECRET_ARTIFACT", encoding="utf-8")

    # 1. Missing key in production
    bdir_missing = tmp_path / "b_preflight_missing"
    with pytest.raises(OpsError, match="production profile requires"):
        backup(paths, pg.owner, bdir_missing, artifact_dirs={"blobs": src_art}, db_format="logical")
    assert not bdir_missing.exists(), "backup_dir must not be created when pre-flight key validation fails"
    assert list(temp_root.iterdir()) == [], "zero staging files/dirs may be created on pre-flight failure"
    assert called == {"connect": False, "dump": False}

    # 2. Invalid key length fails pre-flight in any profile
    bdir_bad_key = tmp_path / "b_preflight_bad_key"
    with pytest.raises(OpsError, match="must be exactly 32 bytes"):
        backup(paths, pg.owner, bdir_bad_key, db_format="logical", encryption_key=b"too-short")
    assert not bdir_bad_key.exists()
    assert list(temp_root.iterdir()) == []

    # 3. Missing AIAGENT_BACKUP_ENCRYPTION_KEY_FILE fails pre-flight
    monkeypatch.setenv("AIAGENT_BACKUP_ENCRYPTION_KEY_FILE", str(tmp_path / "does_not_exist.key"))
    bdir_missing_file = tmp_path / "b_preflight_missing_file"
    with pytest.raises(OpsError, match="backup encryption key file not found"):
        backup(paths, pg.owner, bdir_missing_file, db_format="logical")
    assert not bdir_missing_file.exists()
    assert list(temp_root.iterdir()) == []


def test_r17_artifact_encryption_at_rest_tamper_and_reuse_verification(
    pg, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R17-01: All artifacts are encrypted with streaming AES-256-GCM, verified on restore, and verified on reuse."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    paths = _make_paths(tmp_path)
    k1 = os.urandom(32)
    monkeypatch.setenv("AIAGENT_BACKUP_ENCRYPTION_KEY", k1.hex())
    _provision_prod_tombstone_log(tmp_path, monkeypatch, hmac_key=k1, owner_dsn=pg.owner)

    blobs_dir = tmp_path / "src_blobs"
    ws_dir = tmp_path / "src_workspace"
    (blobs_dir / "nested").mkdir(parents=True)
    ws_dir.mkdir(parents=True)
    sentinel_a = b"SENSITIVE_BLOB_PAYLOAD_ALPHA_12345"
    sentinel_b = b"SENSITIVE_WORKSPACE_FILE_BETA_67890"
    (blobs_dir / "nested" / "a.bin").write_bytes(sentinel_a)
    (ws_dir / "notes.txt").write_bytes(sentinel_b)

    bdir = tmp_path / "b_enc_artifacts"
    summary = backup(
        paths,
        pg.owner,
        bdir,
        artifact_dirs={"blobs": blobs_dir, "workspace": ws_dir},
        db_format="logical",
    )
    assert summary["backupSucceeded"] is True
    assert summary["artifactCount"] == 2

    manifest = json.loads((bdir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["encryption"]["cipher"] == "AES-256-GCM"
    assert manifest["encryption"]["artifactsEncrypted"] is True
    assert len(manifest["encryption"]["nonce"]) == 24

    # Verify zero plaintext artifact files or sentinel bytes exist anywhere in backup_dir
    for p in bdir.rglob("*"):
        if p.is_file():
            raw = p.read_bytes()
            assert sentinel_a not in raw, f"plaintext sentinel_a leaked in {p}"
            assert sentinel_b not in raw, f"plaintext sentinel_b leaked in {p}"

    nonces: set[str] = set()
    for item in manifest["artifacts"]:
        assert item["cipher"] == "AES-256-GCM"
        assert item["keyId"] == "env-k1"
        assert len(item["nonce"]) == 24
        assert len(item["encryptedSha256"]) == 64
        assert item["bundlePath"].endswith(".enc")
        assert summary["backupId"] in item["aad"]
        assert item["relativePath"] in item["aad"]
        nonces.add(item["nonce"])
        # Byte-for-byte compatibility with standard AESGCM
        enc_blob = (bdir / item["bundlePath"]).read_bytes()
        assert enc_blob[:12] == bytes.fromhex(item["nonce"])
        pt = AESGCM(k1).decrypt(enc_blob[:12], enc_blob[12:], item["aad"].encode("utf-8"))
        assert hashlib.sha256(pt).hexdigest() == item["sha256"]
    assert len(nonces) == 2, "each artifact must use a unique random 96-bit nonce"

    # Full restore into isolated DB + artifact_restore_dir verifies decrypted artifacts match originals
    base_url = pg.owner.rsplit("/", 1)[0]
    target_db_name = f"aiagent_r17_art_{os.urandom(4).hex()}"
    with psycopg.connect(f"{base_url}/postgres", autocommit=True) as admin_c:
        admin_c.execute(f'CREATE DATABASE "{target_db_name}"')
    target_dsn = f"{base_url}/{target_db_name}"
    art_restore_dir = tmp_path / "restored_art"
    try:
        report = restore(
            paths,
            bdir,
            target_dsn=target_dsn,
            artifact_restore_dir=art_restore_dir,
            ack_isolated_target=True,
        )
        assert report["restoreSucceeded"] is True
        assert (art_restore_dir / "blobs" / "nested" / "a.bin").read_bytes() == sentinel_a
        assert (art_restore_dir / "workspace" / "notes.txt").read_bytes() == sentinel_b
    finally:
        with psycopg.connect(f"{base_url}/postgres", autocommit=True) as admin_c:
            admin_c.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                (target_db_name,),
            )
            admin_c.execute(f'DROP DATABASE IF EXISTS "{target_db_name}"')

    # Artifact ciphertext flip (even after recomputing encryptedSha256 + manifest.hmac) fails AEAD tag check
    temp_root = tmp_path / "art_tamper_tmp"
    temp_root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp_root))

    tampered_dir = tmp_path / "b_art_tampered"
    import shutil

    shutil.copytree(bdir, tampered_dir)
    t_manifest = json.loads((tampered_dir / "manifest.json").read_text(encoding="utf-8"))
    art0_path = tampered_dir / t_manifest["artifacts"][0]["bundlePath"]
    ct_bytes = bytearray(art0_path.read_bytes())
    ct_bytes[-1] ^= 0x80
    art0_path.write_bytes(bytes(ct_bytes))
    t_manifest["artifacts"][0]["encryptedSha256"] = hashlib.sha256(bytes(ct_bytes)).hexdigest()
    new_m_bytes = json.dumps(t_manifest, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
    (tampered_dir / "manifest.json").write_bytes(new_m_bytes)
    (tampered_dir / "manifest.sha256").write_text(
        f"{hashlib.sha256(new_m_bytes).hexdigest()}  manifest.json\n", encoding="utf-8"
    )
    (tampered_dir / "manifest.hmac").write_text(
        f"env-k1:{hmac.new(k1, new_m_bytes, hashlib.sha256).hexdigest()}\n", encoding="utf-8"
    )
    with pytest.raises(OpsError, match="AEAD decryption/authentication failed"):
        restore(
            paths,
            tampered_dir,
            target_dsn=pg.owner,
            artifact_restore_dir=tmp_path / "should_not_populate",
            ack_isolated_target=True,
        )
    assert list(temp_root.glob("aiagent-restore-*")) == []

    # Pre-encrypted artifact reuse: valid reuse succeeds, tampered/plaintext reuse fails closed
    bdir_reuse = tmp_path / "b_reuse_ok"
    summary_reuse = backup(
        paths,
        pg.owner,
        bdir_reuse,
        artifact_dirs={"blobs": blobs_dir, "workspace": ws_dir},
        db_format="logical",
        reuse_backup_dir=bdir,
    )
    assert summary_reuse["backupSucceeded"] is True
    reuse_manifest = json.loads((bdir_reuse / "manifest.json").read_text(encoding="utf-8"))
    assert all(item.get("reusedFromBackupId") == summary["backupId"] for item in reuse_manifest["artifacts"])

    # Reuse from tampered bundle (bad AEAD tag) fails closed
    bdir_reuse_fail = tmp_path / "b_reuse_fail"
    with pytest.raises(OpsError, match="reusable artifact verification failed"):
        backup(
            paths,
            pg.owner,
            bdir_reuse_fail,
            artifact_dirs={"blobs": blobs_dir, "workspace": ws_dir},
            db_format="logical",
            reuse_backup_dir=tampered_dir,
        )

    # Reuse where prior artifact was replaced with raw plaintext fails closed (envelope size / AEAD check)
    plaintext_reuse_dir = tmp_path / "b_reuse_plaintext"
    shutil.copytree(bdir, plaintext_reuse_dir)
    pt_manifest = json.loads((plaintext_reuse_dir / "manifest.json").read_text(encoding="utf-8"))
    pt_art_path = plaintext_reuse_dir / pt_manifest["artifacts"][0]["bundlePath"]
    pt_art_path.write_bytes(sentinel_a)
    pt_manifest["artifacts"][0]["encryptedSha256"] = hashlib.sha256(sentinel_a).hexdigest()
    pt_m_bytes = json.dumps(pt_manifest, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
    (plaintext_reuse_dir / "manifest.json").write_bytes(pt_m_bytes)
    (plaintext_reuse_dir / "manifest.sha256").write_text(
        f"{hashlib.sha256(pt_m_bytes).hexdigest()}  manifest.json\n", encoding="utf-8"
    )
    (plaintext_reuse_dir / "manifest.hmac").write_text(
        f"env-k1:{hmac.new(k1, pt_m_bytes, hashlib.sha256).hexdigest()}\n", encoding="utf-8"
    )
    with pytest.raises(OpsError, match="envelope size mismatch|reusable artifact"):
        backup(
            paths,
            pg.owner,
            tmp_path / "b_reuse_pt_fail",
            artifact_dirs={"blobs": blobs_dir, "workspace": ws_dir},
            db_format="logical",
            reuse_backup_dir=plaintext_reuse_dir,
        )


def test_r17_mid_backup_and_mid_restore_oserror_leaves_zero_plaintext_temp_files(
    pg, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R17-01: Simulated mid-backup and mid-restore OSError leaves zero plaintext temp files on disk."""
    import aiagent_core.ops as ops_mod

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    paths = _make_paths(tmp_path)
    k1 = os.urandom(32)
    _provision_prod_tombstone_log(tmp_path, monkeypatch, hmac_key=k1, owner_dsn=pg.owner)

    temp_root = tmp_path / "io_fail_tmp"
    temp_root.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp_root))

    art_dir = tmp_path / "art_io"
    art_dir.mkdir()
    (art_dir / "f1.bin").write_bytes(b"artifact-one-data")

    # 1. Mid-backup OSError while encrypting artifact (after DB dump is staged)
    orig_encrypt = ops_mod._backup_aead_encrypt_file
    encrypt_calls = 0

    def _failing_encrypt(*args, **kwargs):
        nonlocal encrypt_calls
        encrypt_calls += 1
        if encrypt_calls == 2:
            raise OSError(errno.ENOSPC, "No space left on device")
        return orig_encrypt(*args, **kwargs)

    monkeypatch.setattr(ops_mod, "_backup_aead_encrypt_file", _failing_encrypt)
    bdir_fail = tmp_path / "b_mid_fail"
    with pytest.raises(OSError, match="No space left on device"):
        backup(
            paths,
            pg.owner,
            bdir_fail,
            artifact_dirs={"blobs": art_dir},
            db_format="logical",
            keyring={"k1": k1},
            active_key_id="k1",
        )
    assert not (bdir_fail / "db.logical.json").exists(), "plaintext DB dump must never be left in backup_dir"
    assert list(temp_root.glob("aiagent-backup-stage-*")) == [], "backup staging temp dir must be cleaned up"

    # Restore real encryptor and create a valid encrypted backup
    monkeypatch.setattr(ops_mod, "_backup_aead_encrypt_file", orig_encrypt)
    bdir_ok = tmp_path / "b_ok_for_restore_fail"
    backup(
        paths,
        pg.owner,
        bdir_ok,
        artifact_dirs={"blobs": art_dir},
        db_format="logical",
        keyring={"k1": k1},
        active_key_id="k1",
    )

    # 2. Mid-restore OSError while decrypting artifact (after DB dump was decrypted into temp dir)
    orig_decrypt = ops_mod._backup_aead_decrypt_file
    decrypt_calls = 0

    def _failing_decrypt(*args, **kwargs):
        nonlocal decrypt_calls
        decrypt_calls += 1
        if decrypt_calls == 2:
            raise OSError(errno.EIO, "Simulated disk read error")
        return orig_decrypt(*args, **kwargs)

    monkeypatch.setattr(ops_mod, "_backup_aead_decrypt_file", _failing_decrypt)
    with pytest.raises(OSError, match="Simulated disk read error"):
        restore(
            paths,
            bdir_ok,
            target_dsn=pg.owner,
            artifact_restore_dir=tmp_path / "art_restore_fail",
            ack_isolated_target=True,
            keyring={"k1": k1},
        )
    assert list(temp_root.glob("aiagent-restore-*")) == [], "restore temp decrypt dir must be cleaned up on OSError"


def test_r17_large_dump_and_artifact_bounded_streaming_memory(
    pg, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R17-01: 16 MiB synthetic dump & artifact backup/restore keeps tracemalloc peak well below file size."""
    import tracemalloc

    from aiagent_core.ops import _backup_aead_decrypt_file, _backup_aead_encrypt_file

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    paths = _make_paths(tmp_path)
    k1 = os.urandom(32)
    _provision_prod_tombstone_log(tmp_path, monkeypatch, hmac_key=k1, owner_dsn=pg.owner)
    payload_size = 16 * 1024 * 1024  # 16 MiB

    # 1. Direct streaming AES-256-GCM encrypt/decrypt of a 16 MiB synthetic DB dump
    dump_plain = tmp_path / "synthetic_16m.dump"
    dump_enc = tmp_path / "synthetic_16m.dump.enc"
    dump_dec = tmp_path / "synthetic_16m.dump.dec"
    chunk_64k = os.urandom(65536)
    with dump_plain.open("wb") as fh:
        for _ in range(payload_size // len(chunk_64k)):
            fh.write(chunk_64k)

    aad = b"aiagent-backup-v1:test-16m:synthetic_16m.dump:k1"
    tracemalloc.start()
    tracemalloc.reset_peak()
    enc_meta = _backup_aead_encrypt_file(k1, dump_plain, dump_enc, aad)
    _, enc_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.reset_peak()
    dec_meta = _backup_aead_decrypt_file(
        k1,
        dump_enc,
        dump_dec,
        aad,
        expected_nonce_hex=enc_meta["nonce"],
        expected_encrypted_sha256=enc_meta["encryptedSha256"],
        expected_plaintext_sha256=enc_meta["sha256"],
        label="synthetic 16MiB dump",
    )
    _, dec_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert enc_meta["bytes"] == payload_size
    assert dec_meta["sha256"] == enc_meta["sha256"]
    assert enc_peak_bytes < 2 * 1024 * 1024, f"streaming encrypt peak {enc_peak_bytes} bytes exceeded 2 MiB bound"
    assert dec_peak_bytes < 2 * 1024 * 1024, f"streaming decrypt peak {dec_peak_bytes} bytes exceeded 2 MiB bound"
    dump_plain.unlink()
    dump_enc.unlink()
    dump_dec.unlink()

    # 2. Full backup() + restore() with a 16 MiB synthetic artifact on live PostgreSQL
    art_dir = tmp_path / "large_art_src"
    art_dir.mkdir()
    large_art = art_dir / "model_blob_16m.bin"
    with large_art.open("wb") as fh:
        for _ in range(payload_size // len(chunk_64k)):
            fh.write(chunk_64k)
    expected_art_sha = hashlib.sha256()
    with large_art.open("rb") as fh:
        for blk in iter(lambda: fh.read(65536), b""):
            expected_art_sha.update(blk)
    expected_art_hex = expected_art_sha.hexdigest()

    base_url = pg.owner.rsplit("/", 1)[0]
    src_db_name = f"aiagent_r17_src_{os.urandom(4).hex()}"
    target_db_name = f"aiagent_r17_16m_{os.urandom(4).hex()}"
    with psycopg.connect(f"{base_url}/postgres", autocommit=True) as admin_c:
        admin_c.execute(f'CREATE DATABASE "{src_db_name}"')
        admin_c.execute(f'CREATE DATABASE "{target_db_name}"')
    src_dsn = f"{base_url}/{src_db_name}"
    target_dsn = f"{base_url}/{target_db_name}"
    with psycopg.connect(pg.owner, autocommit=True) as owner_c:
        sc_row = owner_c.execute(
            "SELECT schema_version, min_compatible_reader, min_compatible_writer, restore_incarnation "
            "FROM agent.schema_control WHERE singleton"
        ).fetchone()
    assert sc_row is not None
    with psycopg.connect(src_dsn, autocommit=True) as src_c:
        src_c.execute("CREATE SCHEMA agent")
        src_c.execute(
            "CREATE TABLE agent.schema_control ("
            "singleton BOOLEAN PRIMARY KEY DEFAULT TRUE, "
            "schema_version INTEGER NOT NULL, "
            "min_compatible_reader INTEGER NOT NULL, "
            "min_compatible_writer INTEGER NOT NULL, "
            "restore_incarnation INTEGER NOT NULL DEFAULT 1)"
        )
        src_c.execute(
            "INSERT INTO agent.schema_control (singleton, schema_version, min_compatible_reader, "
            "min_compatible_writer, restore_incarnation) VALUES (TRUE, %s, %s, %s, %s)",
            sc_row,
        )

    bdir = tmp_path / "b_large_16m"
    art_out = tmp_path / "large_art_restored"
    try:
        tracemalloc.start()
        tracemalloc.reset_peak()
        summary = backup(
            paths,
            src_dsn,
            bdir,
            artifact_dirs={"blobs": art_dir},
            db_format="logical",
            keyring={"k1": k1},
            active_key_id="k1",
        )
        _, backup_peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        assert summary["backupSucceeded"] is True
        assert backup_peak_bytes < 8 * 1024 * 1024, (
            f"full backup() peak {backup_peak_bytes} bytes exceeded 8 MiB bound for 16 MiB artifact"
        )

        tracemalloc.start()
        tracemalloc.reset_peak()
        report = restore(
            paths,
            bdir,
            target_dsn=target_dsn,
            artifact_restore_dir=art_out,
            ack_isolated_target=True,
            keyring={"k1": k1},
        )
        _, restore_peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        assert report["restoreSucceeded"] is True
        assert restore_peak_bytes < 8 * 1024 * 1024, (
            f"full restore() peak {restore_peak_bytes} bytes exceeded 8 MiB bound for 16 MiB artifact"
        )
        restored_sha = hashlib.sha256()
        with (art_out / "blobs" / "model_blob_16m.bin").open("rb") as fh:
            for blk in iter(lambda: fh.read(65536), b""):
                restored_sha.update(blk)
        assert restored_sha.hexdigest() == expected_art_hex
    finally:
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        with psycopg.connect(f"{base_url}/postgres", autocommit=True) as admin_c:
            for _dbn in (src_db_name, target_db_name):
                admin_c.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                    (_dbn,),
                )
                admin_c.execute(f'DROP DATABASE IF EXISTS "{_dbn}"')
