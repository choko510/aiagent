"""Tests for PR 2: publish-backend-image workflow, host-updater scripts, and system update API."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
import yaml
from aiagent_api.system_update_routes import build_system_update_router
from aiagent_core.commands import Scope
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_publish_backend_image_workflow_valid() -> None:
    wf_path = REPO_ROOT / ".github" / "workflows" / "publish-backend-image.yml"
    data = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    on_cfg = data.get("on", data.get(True))
    assert "push" in on_cfg
    assert "main" in on_cfg["push"]["branches"]
    assert "workflow_dispatch" in on_cfg
    assert data["permissions"]["packages"] == "write"
    job = data["jobs"]["publish-unified-image"]
    build_step = next(s for s in job["steps"] if s.get("uses", "").startswith("docker/build-push-action"))
    assert build_step["with"]["file"] == "deploy/docker/Dockerfile"
    assert build_step["with"]["target"] == "unified"
    assert build_step["with"]["push"] is True


def test_host_updater_scripts_syntax_and_dry_run(tmp_path: Path) -> None:
    for name in ("host-updater.sh", "install-host-updater.sh"):
        script = REPO_ROOT / "deploy" / "scripts" / name
        assert script.is_file()
        syn = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True, check=False)
        assert syn.returncode == 0, f"{name}: {syn.stderr}"

    compose_copy = tmp_path / "compose.quickstart.yaml"
    compose_copy.write_text("services: {}\n", encoding="utf-8")
    (tmp_path / ".env").write_text("TAG=main\nAIAGENT_PORT=18080\n", encoding="utf-8")

    host_script = REPO_ROOT / "deploy" / "scripts" / "host-updater.sh"
    res = subprocess.run(
        ["sh", str(host_script), "--file", str(compose_copy), "--check", "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert "tag=main" in res.stdout
    assert "http://127.0.0.1:18080/readyz" in res.stdout


def test_compose_quickstart_mounts_updater_dir_without_extra_containers() -> None:
    data = yaml.safe_load((REPO_ROOT / "deploy" / "compose" / "compose.quickstart.yaml").read_text(encoding="utf-8"))
    services = data["services"]
    # Zero extra containers added; no docker.sock mounted anywhere.
    assert "updater" not in services
    assert set(services.keys()) == {
        "init",
        "postgres",
        "migrate",
        "api",
        "edge",
        "relay",
        "runtime",
        "model-gateway",
        "tool-gateway",
        "sentinel",
        "cell",
    }
    for name, svc in services.items():
        for vol in svc.get("volumes", []):
            assert "docker.sock" not in str(vol), f"docker.sock must not be mounted in {name}"
    assert any("/run/aiagent/updater" in str(v) for v in services["api"]["volumes"])


def test_system_update_routes_rbac_and_trigger_flow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_UPDATER_DIR", str(tmp_path))
    monkeypatch.setenv("AIAGENT_UPDATE_TARGET_TAG", "main")

    state = {"s": Scope("t1", "u-member", "w1", "member")}
    app = FastAPI()

    async def admin_dep() -> Scope:
        if not state["s"].is_admin:
            raise HTTPException(status_code=403, detail={"error": "ADMIN_REQUIRED"})
        return state["s"]

    app.include_router(build_system_update_router(admin_dep))
    client = TestClient(app)

    # Member is denied across all update endpoints
    assert client.get("/v1/system/update/status").status_code == 403
    assert client.post("/v1/system/update/check", json={}).status_code == 403
    assert client.post("/v1/system/update/apply", json={}).status_code == 403

    # Admin sees unconfigured until host watcher writes update-status.json
    state["s"] = Scope("t1", "u-admin", "w1", "admin")
    st0 = client.get("/v1/system/update/status")
    assert st0.status_code == 200
    assert st0.json()["hostReady"] is False
    assert st0.json()["state"] == "unconfigured"
    assert client.post("/v1/system/update/apply", json={}).status_code == 503

    # Invalid tag rejected
    assert client.post("/v1/system/update/check", json={"tag": "bad;rm -rf /"}).status_code == 400

    # Host writes ready status -> admin can trigger check & apply
    (tmp_path / "update-status.json").write_text(
        json.dumps(
            {
                "hostReady": True,
                "state": "idle",
                "step": "checked",
                "targetTag": "main",
                "updateAvailable": True,
                "message": "Update available",
            }
        ),
        encoding="utf-8",
    )
    chk = client.post("/v1/system/update/check", json={"tag": "main"})
    assert chk.status_code == 202
    assert chk.json()["state"] == "checking"
    req_data = json.loads((tmp_path / "update-request.json").read_text(encoding="utf-8"))
    assert req_data["action"] == "check"
    assert req_data["tag"] == "main"

    app_res = client.post("/v1/system/update/apply", json={"tag": "main"})
    assert app_res.status_code == 202
    assert app_res.json()["state"] == "updating"
    # Concurrent apply is blocked with 409
    assert client.post("/v1/system/update/apply", json={"tag": "main"}).status_code == 409
