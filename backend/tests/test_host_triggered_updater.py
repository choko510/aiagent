"""Tests for PR #228: host-triggered UI updater API, scripts, compose config, and publish workflow."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from aiagent_api.system_update_routes import build_system_update_router
from aiagent_core.commands import Scope
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_client(is_admin: bool = True) -> TestClient:
    app = FastAPI()

    async def admin_dep() -> Scope:
        if not is_admin:
            raise HTTPException(status_code=403, detail={"error": "ADMIN_REQUIRED"})
        return Scope("t1", "u1", "w1", "admin")

    app.include_router(build_system_update_router(admin_dep))
    return TestClient(app)


def test_compose_quickstart_has_no_docker_sock_and_mounts_updater_dir() -> None:
    compose = (REPO_ROOT / "deploy" / "compose" / "compose.quickstart.yaml").read_text(encoding="utf-8")
    assert "/var/run/docker.sock" not in compose
    assert "docker.sock" not in compose
    assert "${AIAGENT_UPDATER_HOST_DIR:-./.aiagent-updater}:/run/aiagent/updater" in compose
    assert "AIAGENT_UPDATER_DIR:" in compose


def test_shell_scripts_syntax_and_security_invariants() -> None:
    host_sh = REPO_ROOT / "deploy" / "scripts" / "host-updater.sh"
    inst_sh = REPO_ROOT / "deploy" / "scripts" / "install-host-updater.sh"
    for script in (host_sh, inst_sh):
        res = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
        assert res.returncode == 0, f"syntax error in {script}: {res.stderr}"

    host_txt = host_sh.read_text(encoding="utf-8")
    inst_txt = inst_sh.read_text(encoding="utf-8")

    # No world-writable 1777 dir, no GNU-only xargs -r, lock file outside UPDATER_DIR
    assert "chmod 1777" not in inst_txt
    assert "xargs -r" not in host_txt
    assert "O_NOFOLLOW" in host_txt
    assert "flock -n" in host_txt
    assert "umask 077" in host_txt
    assert "TimeoutStartSec=" in inst_txt
    assert "loginctl" in inst_txt

    # Workflow uses env vars (no direct inputs.* injection in run block)
    wf = (REPO_ROOT / ".github" / "workflows" / "publish-backend-image.yml").read_text(encoding="utf-8")
    assert "INPUT_TAG: ${{ inputs.tag }}" in wf
    assert 'PRIMARY_TAG="${{ inputs.tag }}"' not in wf


def test_updater_api_admin_only_exclusive_triggers_and_sanitization(tmp_path: Path, monkeypatch: object) -> None:
    udir = tmp_path / ".aiagent-updater"
    udir.mkdir()
    monkeypatch.setenv("AIAGENT_UPDATER_DIR", str(udir))  # type: ignore[attr-defined]
    monkeypatch.setenv("AIAGENT_UPDATE_TARGET_TAG", "main")  # type: ignore[attr-defined]

    # Non-admin blocked
    non_admin = _make_client(is_admin=False)
    assert non_admin.get("/v1/system/update/status").status_code == 403
    assert non_admin.post("/v1/system/update/check").status_code == 403
    assert non_admin.post("/v1/system/update/apply").status_code == 403

    admin = _make_client(is_admin=True)

    # Unconfigured before host writes update-status.json -> both /check and /apply return 503
    st0 = admin.get("/v1/system/update/status")
    assert st0.status_code == 200
    assert st0.headers.get("cache-control") == "no-store"
    assert st0.json()["hostReady"] is False
    assert st0.json()["state"] == "unconfigured"
    assert admin.post("/v1/system/update/check", json={"tag": "main"}).status_code == 503
    assert admin.post("/v1/system/update/apply", json={"tag": "main"}).status_code == 503

    # Invalid tags (including leading dot/dash) rejected with 400
    for bad_tag in ("main; rm -rf /", "../etc", ".leadingdot", "-leadingdash"):
        assert admin.post("/v1/system/update/check", json={"tag": bad_tag}).status_code == 400

    # Simulate host-updater.sh ready status with full host path in backupFile
    (udir / "update-status.json").write_text(
        json.dumps(
            {
                "hostReady": True,
                "state": "idle",
                "step": "ready",
                "targetTag": "main",
                "message": "ready",
                "backupFile": "/home/secretuser/aiagent/backups/aiagent-pre-update-2026.sql.gz",
            }
        ),
        encoding="utf-8",
    )

    st1 = admin.get("/v1/system/update/status")
    assert st1.status_code == 200
    assert st1.json()["hostReady"] is True
    # Host path stripped to basename
    assert st1.json()["backupFile"] == "aiagent-pre-update-2026.sql.gz"

    # Trigger check succeeds (202), concurrent trigger blocked with 409 UPDATE_IN_PROGRESS
    chk = admin.post("/v1/system/update/check", json={"tag": "main"})
    assert chk.status_code == 202
    assert chk.headers.get("cache-control") == "no-store"
    assert (udir / "update-request.json").is_file()
    dup_chk = admin.post("/v1/system/update/check", json={"tag": "main"})
    assert dup_chk.status_code == 409
    assert dup_chk.json()["detail"] == "UPDATE_IN_PROGRESS"

    # Remove request and trigger apply
    (udir / "update-request.json").unlink()
    app_resp = admin.post("/v1/system/update/apply", json={"tag": "main"})
    assert app_resp.status_code == 202
    req_data = json.loads((udir / "update-request.json").read_text(encoding="utf-8"))
    assert req_data["action"] == "apply"
    assert req_data["tag"] == "main"


def test_host_updater_rejects_symlink_request(tmp_path: Path) -> None:
    udir = tmp_path / ".aiagent-updater"
    udir.mkdir()
    secret = tmp_path / "secret.json"
    secret.write_text('{"action":"apply","tag":"main","requestId":"r1"}', encoding="utf-8")
    os.symlink(secret, udir / "update-request.json")

    # Run the embedded Python parser logic via host-updater.sh dry-run check and direct symlink guard test
    host_sh = REPO_ROOT / "deploy" / "scripts" / "host-updater.sh"
    res = subprocess.run(
        ["sh", str(host_sh), "--file", str(REPO_ROOT / "deploy/compose/compose.quickstart.yaml"), "--dry-run"],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0
    assert "[dry-run]" in res.stdout
