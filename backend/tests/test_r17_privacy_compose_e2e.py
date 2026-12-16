"""CAMP-K R17-02: Privacy Shared Storage & Production Composition E2E & Verification Tests.

Verifies:
1. Canonical shared storage root resolution precedence & fail-closed production rejection of
   unset or `/tmp` / ephemeral temp paths (`aiagent_core.privacy_storage`).
2. Production fail-closed guards on both `create_app()` (HTTP 503) and `RuntimeWorker`
   (`PrivacyStorageUnconfiguredError`).
3. Live PG15 cross-process shared-storage lifecycle (least-privilege `api` + `runtime` roles
   under FORCE RLS):
   API queues async DSAR export -> separate Worker processes & writes gzip JSONL -> API downloads ->
   simulated API + Worker restart -> API re-downloads byte-identical artifact -> unexpired artifact
   protected from GC -> expired GC unlinks file & subsequent download returns HTTP 410.
4. Path-traversal & symlink containment in `gc_expired_privacy_exports()`.
5. Production Compose (`deploy/compose/compose.yaml`), overlay (`compose.dev.yaml`),
   and `deploy/docker/Dockerfile` volume/env/permission parity.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from aiagent_api.app import create_app
from aiagent_core import admin
from aiagent_core.db import Database
from aiagent_core.privacy_storage import (
    DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR,
    EXPORT_SUBDIR_NAME,
    PrivacyStorageUnconfiguredError,
    gc_expired_privacy_exports,
    is_ephemeral_temp_path,
    require_privacy_storage_root,
    resolve_privacy_storage_root,
)
from aiagent_domain import uuid7
from aiagent_runtime.worker import RuntimeWorker
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_DIR = REPO_ROOT / "deploy" / "compose"
DOCKERFILE = REPO_ROOT / "deploy" / "docker" / "Dockerfile"


class _ComposeLoader(yaml.SafeLoader):
    pass


_ComposeLoader.add_constructor(
    "!reset",
    lambda loader, node: loader.construct_sequence(node) if isinstance(node, yaml.SequenceNode) else None,
)
_ComposeLoader.add_constructor(
    "!override",
    lambda loader, node: (
        loader.construct_sequence(node) if isinstance(node, yaml.SequenceNode) else loader.construct_scalar(node)
    ),
)


def _load_compose(path: Path) -> dict[str, Any]:
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_ComposeLoader)
    assert isinstance(doc, dict)
    return doc


def _parse_volume_entry(entry: str) -> tuple[str, str, str]:
    """Parse 'source:target[:mode]' into (source, target, mode)."""
    parts = entry.split(":")
    assert len(parts) >= 2, f"malformed volume mount: {entry!r}"
    source, target = parts[0], parts[1]
    mode = parts[2] if len(parts) >= 3 else "rw"
    return source, target, mode


def _seed_user_message(db: Database, *, tenant_id: str, user_id: str, workspace_id: str, text: str) -> str:
    space_id = str(uuid7())
    channel_id = str(uuid7())
    msg_id = str(uuid7())
    now_ts = datetime.now(UTC)
    with db.tx(tenant=tenant_id) as conn:
        conn.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (user_id,))
        conn.execute(
            """
            INSERT INTO agent.ui_spaces (id, tenant_id, owner_user_id, workspace_id, kind, name, created_at, updated_at)
            VALUES (%s, %s, %s, %s, 'space', 'R17 Test Space', %s, %s)
            """,
            (space_id, tenant_id, user_id, workspace_id, now_ts, now_ts),
        )
        conn.execute(
            """
            INSERT INTO agent.ui_channels (
                id, space_id, tenant_id, owner_user_id, workspace_id, kind, name, created_at, updated_at
            ) VALUES (%s, %s, %s, %s, %s, 'main', 'general', %s, %s)
            """,
            (channel_id, space_id, tenant_id, user_id, workspace_id, now_ts, now_ts),
        )
        conn.execute(
            """
            INSERT INTO agent.ui_messages (
                id, space_id, channel_id, tenant_id, owner_user_id, workspace_id, role, content, created_at
            ) VALUES (%s, %s, %s, %s, %s, %s, 'user', %s, %s)
            """,
            (msg_id, space_id, channel_id, tenant_id, user_id, workspace_id, text, now_ts),
        )
    return msg_id


# ---------------------------------------------------------------------------
# 1. Unit tests: canonical precedence & production fail-closed validation
# ---------------------------------------------------------------------------


def test_resolve_privacy_storage_root_canonical_precedence(tmp_path: Path) -> None:
    d_priv = tmp_path / "priv"
    d_mm = tmp_path / "mm"
    d_blob = tmp_path / "blob"
    d_fb = tmp_path / "fallback"

    env_all = {
        "AIAGENT_PRIVACY_STORAGE_DIR": str(d_priv),
        "AIAGENT_MULTIMODAL_BLOB_DIR": str(d_mm),
        "AIAGENT_BLOB_DIR": str(d_blob),
    }
    assert resolve_privacy_storage_root(env_all, profile="test", fallback_blob_root=d_fb) == d_priv.resolve()

    env_mm = {
        "AIAGENT_MULTIMODAL_BLOB_DIR": str(d_mm),
        "AIAGENT_BLOB_DIR": str(d_blob),
    }
    assert resolve_privacy_storage_root(env_mm, profile="test", fallback_blob_root=d_fb) == d_mm.resolve()

    env_blob = {"AIAGENT_BLOB_DIR": str(d_blob)}
    assert resolve_privacy_storage_root(env_blob, profile="test", fallback_blob_root=d_fb) == d_blob.resolve()

    assert resolve_privacy_storage_root({}, profile="test", fallback_blob_root=d_fb) == d_fb.resolve()
    assert resolve_privacy_storage_root({}, profile="test", fallback_blob_root=None) is None


@pytest.mark.parametrize(
    "bad_env",
    [
        {},
        {"AIAGENT_PRIVACY_STORAGE_DIR": ""},
        {"AIAGENT_PRIVACY_STORAGE_DIR": "/tmp"},
        {"AIAGENT_PRIVACY_STORAGE_DIR": "/tmp/aiagent-privacy"},
        {"AIAGENT_PRIVACY_STORAGE_DIR": str(Path(tempfile.gettempdir()) / "ephemeral")},
        {"AIAGENT_MULTIMODAL_BLOB_DIR": "/var/tmp/blobs"},
        {"AIAGENT_BLOB_DIR": "/dev/shm/blobs"},
    ],
)
def test_production_profile_rejects_unset_or_ephemeral_temp_fail_closed(bad_env: dict[str, str]) -> None:
    assert resolve_privacy_storage_root(bad_env, profile="production") is None
    with pytest.raises(PrivacyStorageUnconfiguredError):
        resolve_privacy_storage_root(bad_env, profile="production", strict=True)
    with pytest.raises(PrivacyStorageUnconfiguredError):
        require_privacy_storage_root(bad_env, profile="production")


def test_production_profile_accepts_persistent_non_tmp_path() -> None:
    resolved = resolve_privacy_storage_root(
        {"AIAGENT_PRIVACY_STORAGE_DIR": DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR},
        profile="production",
        strict=True,
    )
    assert resolved == Path(DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR).resolve()
    assert not is_ephemeral_temp_path(DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR)


# ---------------------------------------------------------------------------
# 2. Production fail-closed wiring on API (`create_app`) & Worker (`RuntimeWorker`)
# ---------------------------------------------------------------------------


def test_production_api_and_worker_fail_closed_when_storage_unset_or_tmp(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    for var in (
        "AIAGENT_PRIVACY_STORAGE_DIR",
        "AIAGENT_MULTIMODAL_BLOB_DIR",
        "AIAGENT_BLOB_DIR",
        "AIAGENT_PRIVACY_BLOB_ROOT",
        "AIAGENT_MMI_BLOB_ROOT",
    ):
        monkeypatch.delenv(var, raising=False)

    # Case A: unset in production
    app_unset = create_app(db=object(), storage_key_ring=object())  # type: ignore[arg-type]
    assert app_unset.state.privacy_storage_root is None
    with TestClient(app_unset) as client:
        resp = client.post("/v1/privacy/dsar/export", json={"subjectType": "user", "asyncMode": True})
        assert resp.status_code == 503
        assert resp.json()["detail"]["error"] == "PRIVACY_STORAGE_UNCONFIGURED"

    worker_unset = RuntimeWorker(object(), runtime=None, worker_id="prod-unset")  # type: ignore[arg-type]
    assert worker_unset.privacy_storage_root is None
    with pytest.raises(PrivacyStorageUnconfiguredError):
        worker_unset.run_scheduled_privacy_maintenance()

    # Case B: pointing to /tmp in production (pytest tmp_path lives under /tmp)
    monkeypatch.setenv("AIAGENT_PRIVACY_STORAGE_DIR", str(tmp_path))
    app_tmp = create_app(db=object(), storage_key_ring=object())  # type: ignore[arg-type]
    assert app_tmp.state.privacy_storage_root is None
    with TestClient(app_tmp) as client:
        resp = client.post("/v1/privacy/dsar/export", json={"subjectType": "user", "asyncMode": True})
        assert resp.status_code == 503
        assert resp.json()["detail"]["error"] == "PRIVACY_STORAGE_UNCONFIGURED"

    worker_tmp = RuntimeWorker(object(), runtime=None, worker_id="prod-tmp")  # type: ignore[arg-type]
    assert worker_tmp.privacy_storage_root is None
    with pytest.raises(PrivacyStorageUnconfiguredError):
        worker_tmp.run_scheduled_privacy_maintenance()
    with pytest.raises(PrivacyStorageUnconfiguredError):
        worker_tmp.run_scheduled_privacy_maintenance(blob_root=tmp_path)


# ---------------------------------------------------------------------------
# 3. Live PG15 cross-process shared-storage E2E + restart + expired GC + traversal guard
# ---------------------------------------------------------------------------


def test_live_pg15_shared_storage_cross_process_restart_and_expired_gc(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shared_storage = tmp_path / "shared-privacy-volume"
    shared_storage.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AIAGENT_PRIVACY_STORAGE_DIR", str(shared_storage))
    for other_var in (
        "AIAGENT_MULTIMODAL_BLOB_DIR",
        "AIAGENT_BLOB_DIR",
        "AIAGENT_PRIVACY_BLOB_ROOT",
        "AIAGENT_MMI_BLOB_ROOT",
    ):
        monkeypatch.delenv(other_var, raising=False)

    tenant = admin.provision_tenant(pg.owner)
    headers = {"Authorization": f"Bearer {tenant['token']}"}
    _seed_user_message(
        dbs["api"],
        tenant_id=tenant["tenantId"],
        user_id=tenant["userId"],
        workspace_id=tenant["workspaceId"],
        text="R17-02 cross-container shared volume DSAR payload",
    )

    # --- Process generation 1: API queues async DSAR export, separate Worker processes it ---
    app_v1 = create_app(db=dbs["api"])
    worker_v1 = RuntimeWorker(dbs["runtime"], runtime=None, worker_id="r17-worker-v1")  # type: ignore[arg-type]
    assert app_v1.state.privacy_storage_root == shared_storage.resolve()
    assert worker_v1.privacy_storage_root == shared_storage.resolve()

    with TestClient(app_v1) as client_v1:
        q_resp = client_v1.post(
            "/v1/privacy/dsar/export",
            headers=headers,
            json={"subjectType": "user", "asyncMode": True},
        )
        assert q_resp.status_code == 200, q_resp.text
        q_body = q_resp.json()
        job_id = q_body["jobId"]
        assert q_body["status"] == "queued"

        # Separate worker instance processes the queued DSAR export into the shared directory
        maint_1 = worker_v1.run_scheduled_privacy_maintenance(batch_limit=100, max_items=20)
        assert maint_1["errors"] == 0
        assert maint_1["dsarProcessed"] >= 1
        assert maint_1["expiredArtifactsDeleted"] == 0

        expected_artifact = shared_storage.resolve() / EXPORT_SUBDIR_NAME / tenant["tenantId"] / f"{job_id}.jsonl.gz"
        assert expected_artifact.is_file()

        # API downloads the artifact written by the separate Worker
        dl_1 = client_v1.get(f"/v1/privacy/dsar/{job_id}/download", headers=headers)
        assert dl_1.status_code == 200, dl_1.text
        body_1 = dl_1.content
        sha_1 = hashlib.sha256(body_1).hexdigest()
        assert dl_1.headers["x-artifact-sha256"] == sha_1

        lines = [json.loads(ln) for ln in gzip.decompress(body_1).decode("utf-8").splitlines() if ln.strip()]
        assert lines[0]["type"] == "header"
        assert lines[0]["jobId"] == job_id
        assert any(
            ln.get("type") == "record" and "R17-02 cross-container shared volume DSAR payload" in json.dumps(ln)
            for ln in lines
        )

    # --- Simulate full API + Worker restart (brand new instances sharing same persistent dir & PG15) ---
    app_v2 = create_app(db=dbs["api"])
    worker_v2 = RuntimeWorker(dbs["runtime"], runtime=None, worker_id="r17-worker-v2")  # type: ignore[arg-type]
    assert app_v2.state.privacy_storage_root == shared_storage.resolve()
    assert worker_v2.privacy_storage_root == shared_storage.resolve()

    with TestClient(app_v2) as client_v2:
        # Unexpired artifact must survive restart AND not be deleted by GC
        maint_unexpired = worker_v2.run_scheduled_privacy_maintenance(batch_limit=100, max_items=20)
        assert maint_unexpired["errors"] == 0
        assert maint_unexpired["expiredArtifactsDeleted"] == 0
        assert expected_artifact.is_file()

        dl_2 = client_v2.get(f"/v1/privacy/dsar/{job_id}/download", headers=headers)
        assert dl_2.status_code == 200, dl_2.text
        assert dl_2.content == body_1
        assert hashlib.sha256(dl_2.content).hexdigest() == sha_1

        # Advance expiry in PostgreSQL -> Worker GC removes expired file -> subsequent download returns 410
        expired_ts = datetime.now(UTC) - timedelta(hours=2)
        with dbs["owner"].tx() as conn:
            conn.execute(
                "UPDATE agent.privacy_jobs SET artifact_expires_at = %s WHERE tenant_id = %s AND id = %s",
                (expired_ts, tenant["tenantId"], job_id),
            )

        maint_expired = worker_v2.run_scheduled_privacy_maintenance(batch_limit=100, max_items=20)
        assert maint_expired["errors"] == 0
        assert maint_expired["expiredArtifactsDeleted"] == 1
        assert maint_expired["expiredJobsCollected"] == 1
        assert not expected_artifact.exists()

        # Idempotent second GC run does not error or re-delete
        maint_idempotent = worker_v2.run_scheduled_privacy_maintenance(batch_limit=100, max_items=20)
        assert maint_idempotent["errors"] == 0
        assert maint_idempotent["expiredArtifactsDeleted"] == 0
        assert maint_idempotent["expiredJobsCollected"] == 0

        # Subsequent download returns HTTP 410 DSAR_ARTIFACT_EXPIRED
        dl_expired = client_v2.get(f"/v1/privacy/dsar/{job_id}/download", headers=headers)
        assert dl_expired.status_code == 410, dl_expired.text
        assert dl_expired.json()["detail"]["error"] == "DSAR_ARTIFACT_EXPIRED"

        # Job receipt records GC timestamp cleanly
        job_resp = client_v2.get(f"/v1/privacy/jobs/{job_id}", headers=headers)
        assert job_resp.status_code == 200
        receipt = job_resp.json()["job"]["receipt"]
        assert receipt.get("artifactGcRemovedFile") is True
        assert receipt.get("artifactGarbageCollectedAt")


def test_gc_expired_privacy_exports_blocks_path_traversal_and_symlinks(
    pg: Any,
    dbs: dict[str, Database],
    tmp_path: Path,
) -> None:
    shared_storage = tmp_path / "storage"
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir(parents=True, exist_ok=True)
    victim_file = outside_dir / "do-not-delete.txt"
    victim_file.write_text("protected", encoding="utf-8")

    tenant = admin.provision_tenant(pg.owner)
    export_tenant_dir = shared_storage / EXPORT_SUBDIR_NAME / tenant["tenantId"]
    export_tenant_dir.mkdir(parents=True, exist_ok=True)
    escape_symlink = export_tenant_dir / "escape.jsonl.gz"
    escape_symlink.symlink_to(victim_file)

    job_traversal = str(uuid7())
    job_symlink = str(uuid7())
    expired_ts = datetime.now(UTC) - timedelta(hours=3)

    with dbs["owner"].tx() as conn:
        for jid, path_str in (
            (job_traversal, str(export_tenant_dir / ".." / ".." / ".." / "outside" / "do-not-delete.txt")),
            (job_symlink, str(escape_symlink)),
        ):
            conn.execute(
                """
                INSERT INTO agent.privacy_jobs (
                    id, tenant_id, workspace_id, kind, subject_type, subject_id, status,
                    artifact_path, artifact_expires_at, created_by
                ) VALUES (%s, %s, %s, 'dsar_export', 'user', %s, 'completed', %s, %s, %s)
                """,
                (
                    jid,
                    tenant["tenantId"],
                    tenant["workspaceId"],
                    tenant["userId"],
                    path_str,
                    expired_ts,
                    tenant["userId"],
                ),
            )

    stats = gc_expired_privacy_exports(dbs["runtime"], shared_storage)
    assert stats["errors"] == 0
    assert stats["filesDeleted"] == 0
    assert stats["rejectedTraversal"] == 2
    assert stats["jobsUpdated"] == 2
    assert victim_file.is_file()
    assert victim_file.read_text(encoding="utf-8") == "protected"


# ---------------------------------------------------------------------------
# 4. Production Compose YAML, overlay, and Dockerfile parity verification
# ---------------------------------------------------------------------------


def test_compose_yaml_privacy_shared_volume_and_env_parity() -> None:
    doc = _load_compose(COMPOSE_DIR / "compose.yaml")

    # Top-level named volume exists
    volumes = doc.get("volumes") or {}
    assert "privacy_storage" in volumes

    services = doc["services"]
    api_svc = services["api"]
    worker_svc = services["runtime"]

    # Both api and runtime run non-root 10001:10001 with read_only rootfs
    for name, svc in (("api", api_svc), ("runtime", worker_svc)):
        assert svc.get("user") == "10001:10001", f"{name} must run as non-root 10001:10001"
        assert svc.get("read_only") is True, f"{name} must keep read_only: true"

    # Matching env vars on BOTH api and runtime (not /tmp)
    api_env = api_svc["environment"]
    worker_env = worker_svc["environment"]
    assert api_env["AIAGENT_PRIVACY_STORAGE_DIR"] == DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR
    assert worker_env["AIAGENT_PRIVACY_STORAGE_DIR"] == DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR
    assert api_env["AIAGENT_BLOB_DIR"] == DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR
    assert worker_env["AIAGENT_BLOB_DIR"] == DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR
    assert not is_ephemeral_temp_path(api_env["AIAGENT_PRIVACY_STORAGE_DIR"])

    # Exact same named volume mounted rw at exact same path on BOTH api and runtime
    api_mounts = [_parse_volume_entry(v) for v in api_svc["volumes"]]
    worker_mounts = [_parse_volume_entry(v) for v in worker_svc["volumes"]]
    api_priv = [m for m in api_mounts if m[0] == "privacy_storage"]
    worker_priv = [m for m in worker_mounts if m[0] == "privacy_storage"]
    assert api_priv == [("privacy_storage", DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR, "rw")]
    assert worker_priv == [("privacy_storage", DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR, "rw")]

    # Dev overlay also preserves parity
    for overlay_name in ("compose.dev.yaml",):
        ov = _load_compose(COMPOSE_DIR / overlay_name)
        for svc_name in ("api", "runtime"):
            ov_mounts = [_parse_volume_entry(v) for v in ov["services"][svc_name]["volumes"]]
            assert ("privacy_storage", DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR, "rw") in ov_mounts, (
                f"{overlay_name} {svc_name} missing privacy_storage rw mount"
            )

    # Dockerfile pre-creates mountpoint owned by 10001:10001 so named volume init is writable non-root
    df_text = DOCKERFILE.read_text(encoding="utf-8")
    assert "install -d -o 10001 -g 10001 -m 0750" in df_text
    assert DEFAULT_COMPOSE_PRIVACY_STORAGE_DIR in df_text
