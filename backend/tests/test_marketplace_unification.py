"""SPEC-GAP-0092: Verify single-source-of-truth unification between aiagent_marketplace and aiagent_api.marketplace_routes."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest
from aiagent_api import marketplace_routes as mr
from aiagent_core import marketplace_catalog as canonical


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


def test_standalone_marketplace_catalog_matches_core_canonical() -> None:
    """Standalone backend/marketplace/ catalog stays byte-identical to packaged aiagent_core.marketplace_catalog."""
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[2]
    core_cat = (repo_root / "backend/packages/core/src/aiagent_core/marketplace_catalog.py").read_text(encoding="utf-8")
    standalone_cat = (repo_root / "backend/marketplace/src/aiagent_marketplace/catalog.py").read_text(encoding="utf-8")
    assert core_cat == standalone_cat
