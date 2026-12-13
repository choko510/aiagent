"""FastAPI routes & Tool Gateway executor integration tests for AI-02 Artifact Generation."""

from __future__ import annotations

from pathlib import Path

import pytest
from aiagent_api.artifact_gen_routes import build_artifact_gen_router
from aiagent_artifact_generation.store import InMemoryArtifactGenStore
from aiagent_core.commands import Scope
from aiagent_gateways.artifact_gen_executor import ArtifactGenToolExecutor
from aiagent_gateways.executors import ExecutorFailed
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient


def _make_test_app(
    tmp_path: Path,
    *,
    profile: str = "test",
) -> TestClient:
    store = InMemoryArtifactGenStore()
    app = FastAPI()

    async def auth_scope(x_test_user: str | None = Header(default="u1")) -> Scope:
        if x_test_user == "u1":
            return Scope(
                tenant_id="01940000-0000-7000-8000-000000000001",
                user_id="01940000-0000-7000-8000-000000000101",
                workspace_id="01940000-0000-7000-8000-000000000201",
            )
        if x_test_user == "u2":
            return Scope(
                tenant_id="01940000-0000-7000-8000-000000000001",
                user_id="01940000-0000-7000-8000-000000000102",
                workspace_id="01940000-0000-7000-8000-000000000202",
            )
        raise HTTPException(401, "unauthenticated")

    router = build_artifact_gen_router(
        lambda: None,
        auth_scope,
        blob_root=tmp_path / "api_blobs",
        store=store,
        profile=profile,
    )
    app.include_router(router)
    return TestClient(app)


def test_api_flag_off_and_production_fail_closed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("AIAGENT_ARTIFACT_GEN_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_ARTIFACT_GEN_ATTESTED_WORKER", raising=False)
    client_off = _make_test_app(tmp_path, profile="development")

    caps = client_off.get("/v1/artifacts/generated/capabilities")
    assert caps.status_code == 200
    assert caps.json()["enabled"] is False
    assert caps.json()["reason"] == "ARTGEN_DISABLED"

    denied = client_off.get("/v1/artifacts/generated")
    assert denied.status_code == 503
    assert denied.json()["detail"]["error"] == "ARTGEN_DISABLED"

    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "1")
    client_prod = _make_test_app(tmp_path / "prod", profile="production")
    caps_prod = client_prod.get("/v1/artifacts/generated/capabilities")
    assert caps_prod.status_code == 200
    assert caps_prod.json()["enabled"] is False
    assert caps_prod.json()["reason"] == "ARTGEN_PRODUCTION_DISABLED"
    assert client_prod.get("/v1/artifacts/generated").status_code == 503


def test_api_end_to_end_generate_preview_download_revise_and_owner_fencing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_KEY", "22" * 32)
    client = _make_test_app(tmp_path, profile="test")

    caps = client.get("/v1/artifacts/generated/capabilities")
    assert caps.status_code == 200
    assert caps.json()["enabled"] is True
    assert caps.json()["encryptedAtRest"] is True

    create_res = client.post(
        "/v1/artifacts/generated",
        headers={"X-Test-User": "u1"},
        json={
            "schemaVersion": "1.0",
            "format": "pptx",
            "fileName": "提案資料.pptx",
            "plan": {
                "title": "提案資料",
                "aspectRatio": "16:9",
                "slides": [
                    {"layout": "title", "title": "表紙"},
                    {"layout": "title_content", "title": "課題", "bullets": ["手作業削減"]},
                    {"layout": "title_content", "title": "結論v1", "bullets": ["初版"]},
                ],
            },
        },
    )
    assert create_res.status_code == 201, create_res.text
    v1 = create_res.json()["artifact"]
    v1_id = v1["artifactId"]
    assert v1["version"] == 1

    # Owner u2 cannot read, preview, download, revise, or delete u1's artifact (404).
    assert client.get(f"/v1/artifacts/generated/{v1_id}", headers={"X-Test-User": "u2"}).status_code == 404
    assert client.get(f"/v1/artifacts/generated/{v1_id}/preview", headers={"X-Test-User": "u2"}).status_code == 404
    assert client.get(f"/v1/artifacts/generated/{v1_id}/download", headers={"X-Test-User": "u2"}).status_code == 404
    assert (
        client.post(
            f"/v1/artifacts/generated/{v1_id}/revise",
            headers={"X-Test-User": "u2"},
            json={"title": "Hijack"},
        ).status_code
        == 404
    )
    assert client.delete(f"/v1/artifacts/generated/{v1_id}", headers={"X-Test-User": "u2"}).status_code == 404

    # Revise slide 3 for u1 -> v2
    rev_res = client.post(
        f"/v1/artifacts/generated/{v1_id}/revise",
        headers={"X-Test-User": "u1"},
        json={
            "slideUpdates": [
                {
                    "slideNumber": 3,
                    "slide": {"layout": "title_content", "title": "結論v2", "bullets": ["改訂"]},
                }
            ]
        },
    )
    assert rev_res.status_code == 201
    v2_id = rev_res.json()["artifact"]["artifactId"]
    assert rev_res.json()["artifact"]["version"] == 2
    assert rev_res.json()["artifact"]["parentArtifactId"] == v1_id

    # Visual preview reflects real raster QA capability (soffice+pdftoppm when installed)
    vis = client.get(f"/v1/artifacts/generated/{v2_id}/preview?mode=visual", headers={"X-Test-User": "u1"})
    assert vis.status_code == 200
    if vis.json()["inspection"]["visualQaPerformed"]:
        assert vis.json()["preview"]["available"] is True
    else:
        assert vis.json()["preview"]["available"] is False
        assert vis.json()["preview"]["reason"] == "OFFICE_RASTER_PREVIEW_UNAVAILABLE"

    # Authenticated download returns valid PPTX bytes with nosniff + sandbox CSP
    dl = client.get(f"/v1/artifacts/generated/{v2_id}/download", headers={"X-Test-User": "u1"})
    assert dl.status_code == 200
    assert dl.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in dl.headers["content-security-policy"]
    assert dl.content[:2] == b"PK"

    # Revoke v1 -> v1 becomes gone (410) while v2 remains downloadable
    del_res = client.delete(f"/v1/artifacts/generated/{v1_id}", headers={"X-Test-User": "u1"})
    assert del_res.status_code == 200
    assert client.get(f"/v1/artifacts/generated/{v1_id}/download", headers={"X-Test-User": "u1"}).status_code == 410
    assert client.get(f"/v1/artifacts/generated/{v2_id}/download", headers={"X-Test-User": "u1"}).status_code == 200


@pytest.mark.asyncio
async def test_gateway_executor_requires_enabled_and_admission_context(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIAGENT_ARTIFACT_GEN_ENABLED", raising=False)
    ex = ArtifactGenToolExecutor(db=None)  # type: ignore[arg-type]
    with pytest.raises(ExecutorFailed, match="no admission context"):
        await ex.execute("ek1", {}, None)

    ex.context["ek1"] = {
        "tenant_id": "t",
        "owner_user_id": "u",
        "task_id": "tk",
        "run_id": "rn",
        "lease_epoch": 1,
        "goal_revision": 1,
        "worker_ref": "w",
        "restore_incarnation": 1,
    }
    with pytest.raises(ExecutorFailed, match="ARTGEN_DISABLED"):
        await ex.execute("ek1", {"format": "html", "fileName": "a.html", "plan": {}}, None)


@pytest.mark.asyncio
async def test_api_capabilities_and_gateway_reconcile_lost_ack(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from contextlib import contextmanager
    from typing import Any

    from aiagent_artifact_generation.contracts import GenerationLimits
    from aiagent_artifact_generation.service import ArtifactGenerationService
    from aiagent_artifact_generation.store import (
        ArtifactGenBlobStore,
        InMemoryAdmittedImageResolver,
    )
    from aiagent_artifact_generation.worker import SubprocessArtifactWorker

    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ALLOW_IN_DEV", "1")
    client = _make_test_app(tmp_path, profile="development")
    cap = client.get("/v1/artifacts/generated/capabilities")
    assert cap.status_code == 200
    body = cap.json()
    assert body["enabled"] is True
    assert body["visualQaPerformed"] is bool(body["visualQaCapabilities"]["pdftoppmAvailable"])
    assert body["metadataEncryptionSupported"] is True
    assert body["deckBackends"]["active"] == "python-pptx"

    # Gateway executor Lost ACK reconciliation via query().
    tenant_id = "01940000-0000-7000-8000-000000000001"
    owner_id = "01940000-0000-7000-8000-000000000101"
    workspace_id = "01940000-0000-7000-8000-000000000201"
    intent_id = "01940000-0000-7000-8000-000000000999"

    class _FakeCursor:
        def __init__(self, args_json: dict[str, Any]) -> None:
            self._args_json = args_json
            self._row: dict[str, Any] | None = None

        def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakeCursor:
            del params
            if "FROM agent.tasks" in sql:
                self._row = {"workspace_id": workspace_id}
            elif "FROM agent.tool_intents" in sql:
                self._row = {
                    "safe_arguments_json": self._args_json,
                    "task_id": "01940000-0000-7000-8000-000000000301",
                    "run_id": "01940000-0000-7000-8000-000000000401",
                    "owner_user_id": owner_id,
                    "workspace_id": workspace_id,
                }
            else:
                self._row = {"ok": 1}
            return self

        def fetchone(self) -> dict[str, Any] | None:
            return self._row

    class _FakeDb:
        def __init__(self, args_json: dict[str, Any]) -> None:
            self._args_json = args_json

        @contextmanager
        def tx(self, tenant: str | None = None):  # type: ignore[no-untyped-def]
            del tenant
            yield _FakeCursor(self._args_json)

    monkeypatch.setattr("aiagent_core.control.check_current", lambda *a, **k: None)
    monkeypatch.setattr("aiagent_core.control.scope_active", lambda *a, **k: True)

    store = InMemoryArtifactGenStore()
    blobs = ArtifactGenBlobStore(tmp_path / "gw_blobs", max_file_bytes=GenerationLimits().max_output_bytes)
    svc = ArtifactGenerationService(
        store=store, blobs=blobs, worker=SubprocessArtifactWorker(), image_resolver=InMemoryAdmittedImageResolver()
    )
    args = {
        "format": "html",
        "fileName": "reconcile.html",
        "plan": {"title": "Reconcile OK", "sections": [{"heading": "H", "paragraphs": ["Body"]}]},
        "idempotencyKey": "gw-reconcile-1",
    }
    fake_db = _FakeDb(args)
    ex = ArtifactGenToolExecutor(db=fake_db, service=svc)  # type: ignore[arg-type]
    effect_key = f"{tenant_id}:{intent_id}"
    ex.context[effect_key] = {
        "tenant_id": tenant_id,
        "owner_user_id": owner_id,
        "task_id": "01940000-0000-7000-8000-000000000301",
        "run_id": "01940000-0000-7000-8000-000000000401",
        "lease_epoch": 1,
        "goal_revision": 1,
        "worker_ref": "w1",
        "restore_incarnation": 0,
    }
    res = await ex.execute(effect_key, args, None)
    assert res["receipt"].startswith("artgen:")

    # Simulate Lost ACK where gateway must reconcile via query(effect_key) without re-running worker.
    queried = await ex.query(effect_key, None)
    assert queried is not None
    assert queried["sent"] is True
    assert queried["receipt"] == res["receipt"]
    assert set(queried["artifactResult"]) == {"artifact", "manifest", "inspection"}
    assert queried["artifactResult"]["artifact"]["artifactId"] == res["artifact"]["artifactId"]

    # Stopped / paused / fenced Run must not publish or leave blobs behind.
    from aiagent_core import control

    monkeypatch.setattr(
        "aiagent_core.control.check_current",
        lambda *a, **k: (_ for _ in ()).throw(control.ControlError("CANCELLED", "run stopped")),
    )
    stopped_key = f"{tenant_id}:stopped"
    ex.context[stopped_key] = dict(ex.context[effect_key])
    with pytest.raises(ExecutorFailed, match="CONTROL"):
        await ex.execute(
            stopped_key,
            {
                "format": "html",
                "fileName": "stopped.html",
                "plan": {"title": "Stopped", "sections": [{"heading": "H", "paragraphs": ["No"]}]},
                "idempotencyKey": "gw-stopped-1",
            },
            None,
        )
