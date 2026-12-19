"""Unit tests for /v1/embedding/models FastAPI routes (RBAC, download, activate, delete)."""

from __future__ import annotations

import hashlib
import io
import time
from pathlib import Path
from typing import Any

from aiagent_api.embedding_routes import build_embedding_router
from aiagent_core.commands import Scope
from aiagent_gateways.local_embedding_manager import (
    EmbeddingModelFileSpec,
    EmbeddingModelManifest,
    LocalEmbeddingModelManager,
)
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient


def _build_test_app(
    tmp_path: Path, *, is_admin: bool = True, offline_mode: bool = False, mark_downloading: bool = False
) -> tuple[FastAPI, str]:
    onnx_bytes = b"ONNX-TEST-DATA"
    data_bytes = b"WEIGHTS-TEST-DATA" * 16
    tok_bytes = b'{"version":"1.0"}'
    payloads = {
        "https://huggingface.co/onnx-community/test/resolve/r1/onnx/model_q4.onnx": onnx_bytes,
        "https://huggingface.co/onnx-community/test/resolve/r1/onnx/model_q4.onnx_data": data_bytes,
        "https://huggingface.co/onnx-community/test/resolve/r1/tokenizer.json": tok_bytes,
    }
    model_id = "harrier-oss-v1-0.6b-q4"
    manifest = EmbeddingModelManifest(
        model_id=model_id,
        display_name="Harrier Q4",
        description="Lightweight Q4",
        precision="q4",
        dimensions=1024,
        pooling="last_token",
        onnx_file="model_q4.onnx",
        repo_id="onnx-community/test",
        revision="r1",
        license="MIT",
        recommended_for="16GB RAM",
        files=(
            EmbeddingModelFileSpec(
                filename="model_q4.onnx",
                url="https://huggingface.co/onnx-community/test/resolve/r1/onnx/model_q4.onnx",
                size_bytes=len(onnx_bytes),
                sha256=hashlib.sha256(onnx_bytes).hexdigest(),
            ),
            EmbeddingModelFileSpec(
                filename="model_q4.onnx_data",
                url="https://huggingface.co/onnx-community/test/resolve/r1/onnx/model_q4.onnx_data",
                size_bytes=len(data_bytes),
                sha256=hashlib.sha256(data_bytes).hexdigest(),
            ),
            EmbeddingModelFileSpec(
                filename="tokenizer.json",
                url="https://huggingface.co/onnx-community/test/resolve/r1/tokenizer.json",
                size_bytes=len(tok_bytes),
                sha256=hashlib.sha256(tok_bytes).hexdigest(),
            ),
        ),
    )
    mgr = LocalEmbeddingModelManager(
        tmp_path / "embedding-cache",
        offline_mode=offline_mode,
        manifests={model_id: manifest},
        opener=lambda u: io.BytesIO(payloads[u]),
    )
    if mark_downloading:
        mgr._set_progress(
            model_id,
            state="downloading",
            downloaded_bytes=10,
            total_bytes=manifest.total_size_bytes,
            current_file="model_q4.onnx",
        )

    def fake_scope() -> Scope:
        return Scope(tenant_id="t1", user_id="u1", workspace_id="w1", role_code="admin" if is_admin else "member")

    def fake_admin() -> Scope:
        s = fake_scope()
        if not s.is_admin:
            raise HTTPException(status_code=403, detail={"error": "ADMIN_REQUIRED"})
        return s

    app = FastAPI()
    app.include_router(build_embedding_router(fake_scope, fake_admin, manager=mgr))
    return app, model_id


def test_admin_can_list_download_activate_and_delete_model(tmp_path: Path) -> None:
    app, model_id = _build_test_app(tmp_path, is_admin=True)
    with TestClient(app) as client:
        r0 = client.get("/v1/embedding/models")
        assert r0.status_code == 200
        assert r0.headers.get("cache-control") == "no-store"
        body0: dict[str, Any] = r0.json()
        assert body0["canManage"] is True
        assert body0["models"][0]["installed"] is False

        r_dl = client.post(f"/v1/embedding/models/{model_id}/download")
        assert r_dl.status_code in {200, 202}

        # Poll until background download finishes
        installed = False
        for _ in range(40):
            st = client.get("/v1/embedding/models").json()
            if st["models"][0]["installed"]:
                installed = True
                break
            time.sleep(0.05)
        assert installed is True

        r_act = client.post(f"/v1/embedding/models/{model_id}/activate")
        assert r_act.status_code == 200
        assert r_act.json()["activeModelId"] == model_id

        r_del = client.delete(f"/v1/embedding/models/{model_id}")
        assert r_del.status_code == 200
        assert r_del.json()["deleted"] is True
        assert r_del.json()["models"][0]["installed"] is False


def test_member_can_read_status_but_cannot_mutate(tmp_path: Path) -> None:
    app, model_id = _build_test_app(tmp_path, is_admin=False)
    with TestClient(app) as client:
        r0 = client.get("/v1/embedding/models")
        assert r0.status_code == 200
        assert r0.json()["canManage"] is False
        assert r0.json()["cacheDir"] == ""

        assert client.post(f"/v1/embedding/models/{model_id}/download").status_code == 403
        assert client.post(f"/v1/embedding/models/{model_id}/activate").status_code == 403
        assert client.delete(f"/v1/embedding/models/{model_id}").status_code == 403


def test_offline_mode_download_returns_503(tmp_path: Path) -> None:
    app, model_id = _build_test_app(tmp_path, is_admin=True, offline_mode=True)
    with TestClient(app) as client:
        r = client.post(f"/v1/embedding/models/{model_id}/download")
        assert r.status_code == 503
        assert r.json()["detail"]["error"] == "OFFLINE_MODEL_MISSING"


def test_activate_uninstalled_returns_409_and_delete_while_downloading_returns_409(tmp_path: Path) -> None:
    app, model_id = _build_test_app(tmp_path / "a", is_admin=True)
    with TestClient(app) as client:
        r_act = client.post(f"/v1/embedding/models/{model_id}/activate")
        assert r_act.status_code == 409
        assert r_act.json()["detail"]["error"] == "MODEL_NOT_INSTALLED"

    app_busy, busy_model_id = _build_test_app(tmp_path / "b", is_admin=True, mark_downloading=True)
    with TestClient(app_busy) as client:
        r_del = client.delete(f"/v1/embedding/models/{busy_model_id}")
        assert r_del.status_code == 409
        assert r_del.json()["detail"]["error"] == "DOWNLOAD_IN_PROGRESS"
