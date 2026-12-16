"""SPEC-GAP-0092: Verify single-source-of-truth unification between aiagent_marketplace and aiagent_api.marketplace_routes."""

from __future__ import annotations

import importlib
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from aiagent_api import marketplace_routes as mr
from aiagent_core import marketplace_catalog as canonical
from fastapi.testclient import TestClient


class _StubTransport:
    def __init__(self, responses: dict[tuple[str, str], dict[str, Any]]) -> None:
        self._responses = responses

    async def get(self, source: str, path: str, params: Mapping[str, Any]) -> dict[str, Any]:
        del params
        if (source, path) not in self._responses:
            raise canonical.CatalogError("ITEM_NOT_FOUND", 404)
        return self._responses[(source, path)]


def test_marketplace_routes_reuses_canonical_catalog_symbols() -> None:
    assert mr.MarketplaceCatalogError is canonical.CatalogError
    assert mr.CachedCatalogTransport is canonical.CachedJSONTransport
    assert issubclass(mr.MarketplaceCatalogService, canonical.CatalogService)
    assert mr.CATALOG_BASE_URLS == canonical.BASE_URLS
    assert mr._catalog_id is canonical._catalog_id
    assert mr._read_id is canonical._read_id


@pytest.mark.asyncio
async def test_canonical_service_readonly_vs_live_install_mode_parity() -> None:
    mcp_payload = {
        "servers": [
            {
                "server": {
                    "name": "acme/docs-mcp",
                    "title": "Acme Docs MCP",
                    "description": "Search docs over streamable HTTP",
                    "version": "1.2.0",
                    "remotes": [{"type": "streamable-http", "url": "https://mcp.acme.example/sse"}],
                },
                "_meta": {
                    "io.modelcontextprotocol.registry/official": {
                        "status": "active",
                        "isLatest": True,
                    }
                },
            }
        ],
        "metadata": {},
    }
    clawhub_payload = {
        "items": [
            {
                "slug": "doc-summarizer",
                "displayName": "Doc Summarizer",
                "summary": "Summarizes technical docs",
                "owner": {"handle": "acme-dev", "id": "pub-42"},
                "latestVersion": {"version": "0.9.1"},
            }
        ],
    }
    transport = _StubTransport(
        {
            ("mcp", "/v0.1/servers"): mcp_payload,
            ("clawhub", "/api/v1/skills"): clawhub_payload,
        }
    )

    readonly_svc = canonical.CatalogService(transport)
    live_svc = mr.MarketplaceCatalogService(transport)

    ro_res = await readonly_svc.list_items(limit=10)
    live_res = await live_svc.list_items(limit=10)

    assert [i["id"] for i in ro_res["items"]] == [i["id"] for i in live_res["items"]]
    assert len(live_res["items"]) == 2

    # Standalone MKT-1 remains read-only
    assert all(i["installable"] is False for i in ro_res["items"])
    # Integrated live service enables installable + provenance metadata
    mcp_live = next(i for i in live_res["items"] if i["source"] == "mcp")
    skill_live = next(i for i in live_res["items"] if i["source"] == "clawhub")
    assert mcp_live["installable"] is True
    assert mcp_live["endpointUrl"] == "https://mcp.acme.example/sse"
    assert mcp_live["provenance"]["source"] == "mcp"
    assert skill_live["installable"] is True
    assert skill_live["publisherId"] == "pub-42"
    assert skill_live["provenance"]["source"] == "clawhub"


def test_standalone_marketplace_catalog_reexports_core_canonical(monkeypatch: pytest.MonkeyPatch) -> None:
    """Standalone aiagent_marketplace.catalog is a thin re-export wrapper over aiagent_core.marketplace_catalog."""
    repo_root = Path(__file__).resolve().parents[2]
    marketplace_src = repo_root / "backend/marketplace/src"
    if str(marketplace_src) not in sys.path:
        monkeypatch.syspath_prepend(str(marketplace_src))

    standalone_cat_path = marketplace_src / "aiagent_marketplace/catalog.py"
    lines = standalone_cat_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) < 60, f"Expected thin wrapper, got {len(lines)} lines"

    import aiagent_marketplace.catalog as standalone_catalog

    assert standalone_catalog.CatalogService is canonical.CatalogService
    assert standalone_catalog.CatalogError is canonical.CatalogError
    assert standalone_catalog.CachedJSONTransport is canonical.CachedJSONTransport
    assert standalone_catalog.FixedSourceHTTP is canonical.FixedSourceHTTP


def test_standalone_marketplace_app_starts_and_responds(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify standalone aiagent_marketplace.app boots cleanly in dev mode and answers /health."""
    repo_root = Path(__file__).resolve().parents[2]
    marketplace_src = repo_root / "backend/marketplace/src"
    if str(marketplace_src) not in sys.path:
        monkeypatch.syspath_prepend(str(marketplace_src))

    token = "test-standalone-marketplace-token-1234567890"
    monkeypatch.setenv("AIAGENT_MARKETPLACE_DEV_MODE", "1")
    monkeypatch.setenv("AIAGENT_MARKETPLACE_DEV_TOKEN", token)
    sys.modules.pop("aiagent_marketplace.app", None)
    app_mod = importlib.import_module("aiagent_marketplace.app")
    app = app_mod.create_development_app()

    with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000)) as client:
        unauth = client.get("/health")
        assert unauth.status_code == 401
        ok = client.get("/health", headers={"Authorization": f"Bearer {token}"})
        assert ok.status_code == 200
        assert ok.json() == {"status": "development-only"}
