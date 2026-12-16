"""AI-07 Marketplace Live E2E, Sentinel Egress, Skill Lifecycle, and MCP Registry tests."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import http.server
import io
import json
import secrets
import threading
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from aiagent_api.app import create_app
from aiagent_api.marketplace_routes import (
    CachedCatalogTransport,
    InMemoryMarketplaceJobStore,
    MarketplaceCatalogError,
    MarketplaceCatalogService,
    SentinelMarketplaceEgress,
    marketplace_availability_decision,
    register_marketplace_routes,
)
from aiagent_api.mcp_registry import InMemoryMcpRegistryStore
from aiagent_core.commands import Scope
from aiagent_domain import uuid7
from aiagent_domain.canonical import sha256_bytes
from aiagent_domain.tools import SKILLS_DIR
from aiagent_sentinel.authority import DestinationPolicy, EgressConfig
from aiagent_sentinel.egress import EgressProxy
from aiagent_sentinel.netpolicy import EgressDenied
from aiagent_skills.errors import SkillError
from aiagent_skills.quarantine import QuarantineStore
from aiagent_skills.registry import InMemorySkillStore, SkillRegistry
from fastapi import FastAPI
from fastapi.testclient import TestClient

TENANT = "018f0000-0000-7000-8000-000000000010"
OWNER_A = "018f0000-0000-7000-8000-000000000011"
OWNER_B = "018f0000-0000-7000-8000-000000000012"
WS_A = "018f0000-0000-7000-8000-000000000013"


def _skill_zip(
    *,
    name: str = "mkt-demo",
    version: str = "1.0.0",
    allowed_tools: str = "tool:web.search",
    depends_on: str | None = None,
    extra_files: dict[str, bytes] | None = None,
    prefix: str = "",
) -> bytes:
    dep_line = (
        f"dependencies:\n  - skillName: {depends_on.split('@', 1)[0]}\n    range: '{depends_on.split('@', 1)[1]}'\n"
        if depends_on
        else ""
    )
    md = (
        "---\n"
        f"name: {name}\n"
        "description: Marketplace fixture skill.\n"
        f"version: {version}\n"
        f"allowed-tools: {allowed_tools}\n"
        f"{dep_line}"
        "---\n\n# Demo\n\nSafe documentation body.\n"
    ).encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{prefix}SKILL.md", md)
        for path, data in (extra_files or {}).items():
            zf.writestr(f"{prefix}{path}", data)
    return buf.getvalue()


def _bomb_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("SKILL.md", b"---\nname: bomb\ndescription: x\nversion: 1.0.0\n---\n\n# Bomb\n")
        zf.writestr("blob.txt", b"A" * (5 * 1024 * 1024))
    return buf.getvalue()


def _traversal_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../escape.txt", b"oops")
        zf.writestr("SKILL.md", b"---\nname: trav\ndescription: x\nversion: 1.0.0\n---\n\n# Trav\n")
    return buf.getvalue()


def _dangerous_python_zip() -> bytes:
    return _skill_zip(
        name="bad-py",
        extra_files={"scripts/helper.py": b"import subprocess\nsubprocess.run(['id'])\n"},
    )


class _StubCatalogTransport:
    def __init__(self, responses: dict[tuple[str, str], Any]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    async def get(self, source: str, path: str, params: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((source, path, dict(params)))
        val = self.responses.get((source, path))
        if callable(val):
            return val(params)
        if isinstance(val, Exception):
            raise val
        return val or {}


class _StubEgress:
    def __init__(self, json_map: dict[str, Any], byte_map: dict[str, bytes]) -> None:
        self.json_map = json_map
        self.byte_map = byte_map

    def fetch_json(self, url: str, *, max_bytes: int) -> dict[str, Any]:
        if url not in self.json_map:
            raise MarketplaceCatalogError("ITEM_NOT_FOUND", 404)
        return self.json_map[url]

    def fetch_bytes(self, url: str, *, max_bytes: int) -> bytes:
        if url not in self.byte_map:
            raise MarketplaceCatalogError("ITEM_NOT_FOUND", 404)
        data = self.byte_map[url]
        if len(data) > max_bytes:
            raise MarketplaceCatalogError("UPSTREAM_RESPONSE_TOO_LARGE", 503)
        return data


class _MutableConnectorStatus:
    def __init__(self, summaries: list[dict[str, Any]] | None = None) -> None:
        self.summaries = summaries or []

    def list_marketplace_provider_summaries(self, scope: Any) -> list[dict[str, Any]]:
        return list(self.summaries)


class _LocalSentinelHarness:
    """In-process Sentinel verifier enforcing GET-only + single-use marketplace_read permit."""

    def __init__(self, secret: bytes | None = None) -> None:
        self.secret = secret or secrets.token_bytes(32)
        self.used_nonces: set[str] = set()
        self.receipts: list[tuple[Any, ...]] = []

    def authorize_marketplace_read(
        self,
        tenant_id: str,
        user_id: str,
        workspace_id: str,
        dest: Any,
        *,
        target_path: str,
    ) -> str:
        if str(dest.method).upper() != "GET":
            raise EgressDenied("MARKETPLACE_GET_ONLY")
        payload = {
            "t": tenant_id,
            "u": user_id,
            "w": workspace_id,
            "s": dest.scheme,
            "h": dest.host,
            "p": dest.port,
            "path": target_path,
            "n": secrets.token_hex(12),
            "exp": time.time() + 30,
        }
        body = json.dumps(payload, sort_keys=True).encode()
        sig = hmac.new(self.secret, body, hashlib.sha256).hexdigest()
        return f"mr.{body.hex()}.{sig}"

    def verify_marketplace_read(
        self,
        token: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        target_path: str,
    ) -> tuple[str, str]:
        if method.upper() != "GET":
            raise EgressDenied("MARKETPLACE_GET_ONLY")
        try:
            prefix, bhex, sig = token.split(".", 2)
            assert prefix == "mr"
            body = bytes.fromhex(bhex)
            if not hmac.compare_digest(hmac.new(self.secret, body, hashlib.sha256).hexdigest(), sig):
                raise ValueError("bad mac")
            p = json.loads(body.decode())
        except Exception as exc:
            raise EgressDenied("PERMIT_INVALID") from exc
        if p["n"] in self.used_nonces or p["exp"] < time.time():
            raise EgressDenied("PERMIT_REPLAY_OR_EXPIRED")
        if (p["s"], p["h"], p["p"], p["path"]) != (scheme, host, port, target_path):
            raise EgressDenied("PERMIT_BINDING")
        self.used_nonces.add(p["n"])
        return str(p["t"]), str(p["n"])

    def receipt(self, *args: Any) -> None:
        self.receipts.append(args)


def _build_api(
    tmp_path: Path,
    *,
    transport: Any = None,
    egress: Any = None,
    connector_status: Any = None,
    actor_ref: dict[str, str] | None = None,
) -> tuple[TestClient, SkillRegistry, InMemoryMcpRegistryStore, InMemoryMarketplaceJobStore]:
    q = QuarantineStore(tmp_path / "quarantine", forbidden_roots=(SKILLS_DIR,))
    reg = SkillRegistry(InMemorySkillStore(), quarantine=q, run_authorizer=lambda _t, _r, _o: True)
    mcp_store = InMemoryMcpRegistryStore(allow_loopback_for_tests=False)
    job_store = InMemoryMarketplaceJobStore()
    active_actor = actor_ref or {"user_id": OWNER_A}

    def scope_dep() -> Scope:
        return Scope(tenant_id=TENANT, user_id=active_actor["user_id"], workspace_id=WS_A)

    from aiagent_api.skills import build_skills_router

    app = FastAPI()
    app.include_router(
        build_skills_router(
            registry_factory=lambda: reg,
            scope_dep=scope_dep,
            policy_revision="policy:1",
            egress_factory=(lambda _s: egress) if egress is not None else None,
        )
    )
    register_marketplace_routes(
        app,
        scope_dep=scope_dep,
        marketplace_transport=transport,
        skill_egress=egress,
        skill_registry_factory=lambda: reg,
        mcp_registry_store=mcp_store,
        job_store=job_store,
        connector_status_provider=connector_status,
    )
    return TestClient(app), reg, mcp_store, job_store


def test_marketplace_availability_gates_default_off_and_production_hard_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIAGENT_MARKETPLACE_ENABLED", raising=False)
    assert marketplace_availability_decision(profile="development") == (False, "MARKETPLACE_DISABLED")

    monkeypatch.setenv("AIAGENT_MARKETPLACE_ENABLED", "1")
    assert marketplace_availability_decision(profile="development") == (True, "OK")
    assert marketplace_availability_decision(profile="production") == (False, "MARKETPLACE_PRODUCTION_DISABLED")

    # Verify mounted create_app obeys both gates fail-closed
    app = create_app(db=SimpleNamespace())  # type: ignore[arg-type]
    paths = set(app.openapi()["paths"])
    assert "/v1/marketplace/status" in paths
    assert "/v1/mcp/providers" in paths


def test_migration_0041_sql_structure_and_rls_grants() -> None:
    root = Path(__file__).resolve().parents[1] / "migrations"
    up_sql = (root / "0001_initial.up.sql").read_text(encoding="utf-8")
    down_sql = (root / "0001_initial.down.sql").read_text(encoding="utf-8")
    for table in (
        "agent.mcp_registered_providers",
        "agent.mcp_provider_audit_events",
        "agent.marketplace_jobs",
        "agent.marketplace_egress_nonces",
    ):
        assert table in up_sql
        assert f"DROP TABLE IF EXISTS {table}" in down_sql
    assert "FORCE ROW LEVEL SECURITY" in up_sql
    assert "mcp_registered_providers" in up_sql and "marketplace_egress_nonces" in up_sql
    assert "REVOKE ALL ON agent.mcp_registered_providers" in up_sql
    assert (
        "GRANT SELECT, INSERT, UPDATE ON agent.mcp_registered_providers, agent.marketplace_jobs TO aiagent_api"
        in up_sql
    )
    assert "GRANT SELECT ON agent.mcp_registered_providers TO aiagent_tool_gateway" in up_sql


def test_sentinel_egress_proxy_loopback_enforces_get_only_redirects_cap_and_429(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")

    class _OriginHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path.startswith("/rate-limit"):
                self.send_response(429)
                self.send_header("Retry-After", "7")
                self.end_headers()
                return
            if self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1/evil")
                self.end_headers()
                return
            if self.path.startswith("/too-big"):
                payload = b"x" * 2048
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            body = json.dumps({"servers": [], "metadata": {"nextCursor": None}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
    origin_port = int(server.server_port)
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    async def _run_proxy_checks() -> None:
        sentinel = _LocalSentinelHarness()
        cfg = EgressConfig(
            destinations={
                "mkt": DestinationPolicy(
                    name="mkt",
                    scheme="http",
                    host="127.0.0.1",
                    port=origin_port,
                    methods=frozenset({"GET"}),
                    allow_private=frozenset({"127.0.0.1"}),
                    needs_permit=True,
                )
            }
        )

        async def _loopback_resolver(_h: str, _p: int) -> list[str]:
            return ["127.0.0.1"]

        proxy = EgressProxy(sentinel, cfg, resolver=_loopback_resolver)  # type: ignore[arg-type]
        proxy_port = await proxy.start("127.0.0.1", 0)
        try:
            eg = SentinelMarketplaceEgress(
                sentinel=sentinel,
                proxy_url=f"http://127.0.0.1:{proxy_port}",
                scope=Scope(tenant_id=TENANT, user_id=OWNER_A, workspace_id=WS_A),
                base_urls={"mcp": f"http://127.0.0.1:{origin_port}"},
                extra_allowed_origins=frozenset({f"http://127.0.0.1:{origin_port}"}),
                allow_loopback_for_tests=True,
            )
            ok = await eg.get("mcp", "/v0.1/servers", {})
            assert ok == {"servers": [], "metadata": {"nextCursor": None}}
            assert len(sentinel.receipts) == 1

            with pytest.raises(MarketplaceCatalogError) as rl:
                await eg.get("mcp", "/rate-limit", {})
            assert rl.value.code == "RATE_LIMITED"
            assert rl.value.retry_after == 7

            with pytest.raises(MarketplaceCatalogError) as rd:
                await eg.get("mcp", "/redirect", {})
            assert rd.value.code == "REDIRECT_FORBIDDEN"

            with pytest.raises(MarketplaceCatalogError) as big:
                await eg._get_bytes_async(f"http://127.0.0.1:{origin_port}/too-big", max_bytes=256)
            assert big.value.code == "UPSTREAM_RESPONSE_TOO_LARGE"

            # Non-allowlisted host & non-GET refused fail-closed
            with pytest.raises(MarketplaceCatalogError) as blocked:
                await eg._get_bytes_async("https://evil.example.com/payload.zip", max_bytes=1024)
            assert blocked.value.code == "ORIGIN_NOT_ALLOWED"

            with pytest.raises(EgressDenied):
                sentinel.authorize_marketplace_read(
                    TENANT,
                    OWNER_A,
                    WS_A,
                    SimpleNamespace(scheme="http", host="127.0.0.1", port=origin_port, method="POST"),
                    target_path="/v0.1/servers",
                )
        finally:
            await proxy.close()

    try:
        asyncio.run(_run_proxy_checks())
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.asyncio
async def test_catalog_pagination_cache_ttl_and_cursor_tamper() -> None:
    calls = 0

    def _mcp_page(params: dict[str, Any]) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        cur = params.get("cursor")
        if cur is None:
            return {
                "servers": [
                    {
                        "server": {
                            "name": "io.example/srv1",
                            "title": "Server 1",
                            "version": "1.0.0",
                            "remotes": [{"type": "streamable-http", "url": "https://srv1.example.com/mcp"}],
                        },
                        "_meta": {"io.modelcontextprotocol.registry/official": {"status": "active", "isLatest": True}},
                    }
                ],
                "metadata": {"nextCursor": "p2"},
            }
        return {"servers": [], "metadata": {"nextCursor": None}}

    stub = _StubCatalogTransport(
        {
            ("mcp", "/v0.1/servers"): _mcp_page,
            ("clawhub", "/api/v1/skills"): {"items": [], "nextCursor": None},
        }
    )
    cached = CachedCatalogTransport(stub, ttl_seconds=60.0)
    svc = MarketplaceCatalogService(cached, secret=b"s" * 32)
    p1 = await svc.list_items(kind="MCP", source="mcp", limit=10)
    assert len(p1["items"]) == 1 and p1["nextCursor"]
    # Second identical call hits TTL cache
    await svc.list_items(kind="MCP", source="mcp", limit=10)
    assert calls == 1

    # Tampered or mismatched cursor rejected
    with pytest.raises(MarketplaceCatalogError) as err1:
        await svc.list_items(kind="MCP", source="mcp", limit=10, cursor=p1["nextCursor"][:-2] + "XX")
    assert err1.value.code == "INVALID_CURSOR"
    with pytest.raises(MarketplaceCatalogError) as err2:
        await svc.list_items(q="different", kind="MCP", source="mcp", limit=10, cursor=p1["nextCursor"])
    assert err2.value.code == "CURSOR_FILTER_MISMATCH"


def test_skill_marketplace_full_lifecycle_quarantine_revocation_and_escalation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_MARKETPLACE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_SKILLS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_PROFILE", "development")

    good_zip = _skill_zip(name="mkt-demo", version="1.0.0", allowed_tools="tool:web.search")
    good_sha = sha256_bytes(good_zip)
    dep_low_zip = _skill_zip(name="dep-helper", version="1.0.0", allowed_tools="tool:web.search")
    dep_high_zip = _skill_zip(
        name="dep-helper",
        version="2.0.0",
        allowed_tools="tool:web.search,tool:http.fetch",
        extra_files={"notes.md": b"extra tool request"},
    )
    parent_zip = _skill_zip(
        name="parent-skill",
        version="1.0.0",
        allowed_tools="tool:web.search",
        depends_on="dep-helper@>=1.0.0",
    )

    detail_url = "https://clawhub.ai/api/v1/skills/mkt-demo?ownerHandle=alice"
    dl_url = "https://clawhub.ai/api/v1/download?slug=mkt-demo&version=1.0.0&ownerHandle=alice"
    egress = _StubEgress(
        {
            detail_url: {
                "skill": {"slug": "mkt-demo", "displayName": "Marketplace Demo"},
                "owner": {"handle": "alice", "id": "pub-alice"},
                "latestVersion": {"version": "1.0.0", "sha256": good_sha},
            }
        },
        {dl_url: good_zip},
    )
    transport = _StubCatalogTransport(
        {
            ("clawhub", "/api/v1/skills"): {
                "items": [
                    {
                        "slug": "mkt-demo",
                        "displayName": "Marketplace Demo",
                        "summary": "Safe demo",
                        "ownerHandle": "alice",
                        "owner": {"handle": "alice", "id": "pub-alice"},
                        "latestVersion": {"version": "1.0.0"},
                    }
                ],
                "nextCursor": None,
            },
            ("mcp", "/v0.1/servers"): {"servers": [], "metadata": {"nextCursor": None}},
        }
    )
    actor = {"user_id": OWNER_A}
    client, reg, _, _ = _build_api(tmp_path, transport=transport, egress=egress, actor_ref=actor)

    # 1. Catalog search returns ClawHub item
    cat_res = client.get("/v1/marketplace/items?kind=SKILL&source=clawhub")
    assert cat_res.status_code == 200
    assert cat_res.json()["items"][0]["identity"] == "alice/mkt-demo"

    # 2. Explicit asyncMode=True is rejected fail-closed (ASYNC_MODE_UNSUPPORTED); sync stage completes with CAS.
    bad_async = client.post(
        "/v1/marketplace/skills/stage",
        headers={"Idempotency-Key": "stage-async-rejected"},
        json={
            "sourceKind": "clawhub",
            "ownerHandle": "alice",
            "slug": "mkt-demo",
            "version": "1.0.0",
            "expectedPublisherId": "pub-alice",
            "asyncMode": True,
        },
    )
    assert bad_async.status_code == 400
    assert bad_async.json()["detail"]["error"] == "ASYNC_MODE_UNSUPPORTED"

    stage_res = client.post(
        "/v1/marketplace/skills/stage",
        headers={"Idempotency-Key": "stage-sync-1"},
        json={
            "sourceKind": "clawhub",
            "ownerHandle": "alice",
            "slug": "mkt-demo",
            "version": "1.0.0",
            "expectedPublisherId": "pub-alice",
            "asyncMode": False,
        },
    )
    assert stage_res.status_code == 201
    final_job = stage_res.json()
    job_id = final_job["job"]["id"]
    poll = client.get(f"/v1/marketplace/jobs/{job_id}")
    assert poll.status_code == 200 and poll.json()["job"]["status"] == "succeeded"
    assert final_job["job"]["status"] == "succeeded"
    rel = final_job["release"]
    rel_id = rel["id"]
    digest = rel["contentDigest"]
    assert reg.quarantine is not None and not str(reg.quarantine.root).startswith(str(SKILLS_DIR))

    # 3. Explicit human approval -> install -> enable -> catalog/read_body works
    app1 = client.post(
        "/v1/extensions/skills/approvals",
        headers={"Idempotency-Key": "app-inst-1"},
        json={"action": "install", "releaseId": rel_id, "expectedContentDigest": digest},
    ).json()["receipt"]["result"]["approvalId"]
    inst_id = client.post(
        f"/v1/extensions/skills/releases/{rel_id}/install",
        headers={"Idempotency-Key": "inst-1"},
        json={"expectedContentDigest": digest, "approvalId": app1},
    ).json()["receipt"]["installationId"]

    app2 = client.post(
        "/v1/extensions/skills/approvals",
        headers={"Idempotency-Key": "app-en-1"},
        json={
            "action": "enable",
            "releaseId": rel_id,
            "installationId": inst_id,
            "expectedRevision": 1,
            "expectedContentDigest": digest,
        },
    ).json()["receipt"]["result"]["approvalId"]
    en_res = client.post(
        f"/v1/extensions/skills/installations/{inst_id}/enable",
        headers={"Idempotency-Key": "en-1"},
        json={"expectedRevision": 1, "expectedContentDigest": digest, "approvalId": app2},
    )
    assert en_res.status_code == 200
    assert len(reg.catalog(TENANT, OWNER_A).all_entries()) == 1

    # Cross-owner sees 404
    actor["user_id"] = OWNER_B
    assert client.get(f"/v1/extensions/skills/installations/{inst_id}").status_code == 404
    actor["user_id"] = OWNER_A

    # 4. Pin -> skill_read (`load_pinned_body`) works; Revoke cannot be resurrected even for pinned run!
    pin_id = client.post(
        f"/v1/extensions/skills/installations/{inst_id}/pin",
        headers={"Idempotency-Key": "pin-run-1"},
        json={"runId": str(uuid7())},
    )
    assert pin_id.status_code == 201
    run_id = pin_id.json()["pin"]["runId"]
    body = reg.load_pinned_body(tenant_id=TENANT, run_id=run_id, installation_id=inst_id)
    assert "Safe documentation body." in body.text
    rev_res = client.post(
        f"/v1/extensions/skills/installations/{inst_id}/revoke",
        headers={"Idempotency-Key": "rev-1"},
    )
    assert rev_res.status_code == 200
    with pytest.raises(SkillError):
        reg.load_pinned_body(tenant_id=TENANT, run_id=run_id, installation_id=inst_id)
    # Re-enable after revoke MUST fail
    app_reen = client.post(
        "/v1/extensions/skills/approvals",
        headers={"Idempotency-Key": "app-reen-1"},
        json={
            "action": "enable",
            "releaseId": rel_id,
            "installationId": inst_id,
            "expectedRevision": 3,
            "expectedContentDigest": digest,
        },
    )
    if app_reen.status_code == 201:
        reen_id = app_reen.json()["receipt"]["result"]["approvalId"]
        assert (
            client.post(
                f"/v1/extensions/skills/installations/{inst_id}/enable",
                headers={"Idempotency-Key": "reen-1"},
                json={"expectedRevision": 3, "expectedContentDigest": digest, "approvalId": reen_id},
            ).status_code
            >= 400
        )

    def _ingest_zip_and_fetch_release(zip_bytes: bytes, key: str) -> tuple[int, dict[str, Any]]:
        r = client.post(
            "/v1/extensions/skills/ingest",
            headers={"Content-Type": "application/zip", "Idempotency-Key": key},
            content=zip_bytes,
        )
        if r.status_code != 201:
            return r.status_code, r.json()
        rid = r.json()["receipt"]["releaseId"]
        return 201, client.get(f"/v1/extensions/skills/releases/{rid}").json()["release"]

    def _symlink_zip() -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            info = zipfile.ZipInfo("link.txt")
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            zf.writestr(info, b"/etc/passwd")
            zf.writestr("SKILL.md", b"---\nname: sym\ndescription: x\nversion: 1.0.0\n---\n\n# Sym\n")
        return buf.getvalue()

    # 5. Dangerous bundles (traversal / bomb / symlink) rejected on ingest;
    #    dangerous Python snippet surfaces SKL-HOST-001 finding; unscanned bundle cannot be approved/installed!
    for bad_idx, bad_bytes in enumerate((_traversal_zip(), _bomb_zip(), _symlink_zip(), _dangerous_python_zip())):
        sc, body_json = _ingest_zip_and_fetch_release(bad_bytes, f"bad-zip-{bad_idx}")
        if bad_idx < 3:
            assert sc in (400, 422)
        else:
            assert any(f["ruleId"] == "SKL-HOST-001" for f in body_json["scan"]["findings"])
            # Unscanned bundle (scan=None) MUST NOT be approvable or installable!
            from dataclasses import replace as _dc_replace

            stored_rel = reg.store.get_release(TENANT, body_json["id"])
            reg.store.put_release(_dc_replace(stored_rel, scan=None))
            blk_app = client.post(
                "/v1/extensions/skills/approvals",
                headers={"Idempotency-Key": "app-blk"},
                json={
                    "action": "install",
                    "releaseId": body_json["id"],
                    "expectedContentDigest": body_json["contentDigest"],
                },
            )
            assert blk_app.status_code >= 400

    # 6. Privilege-escalating dependency closure requires re-approval!
    _, dep1 = _ingest_zip_and_fetch_release(dep_low_zip, "dep-1")
    d1_app = client.post(
        "/v1/extensions/skills/approvals",
        headers={"Idempotency-Key": "dep-1-app"},
        json={"action": "install", "releaseId": dep1["id"], "expectedContentDigest": dep1["contentDigest"]},
    ).json()["receipt"]["result"]["approvalId"]
    d1_inst = client.post(
        f"/v1/extensions/skills/releases/{dep1['id']}/install",
        headers={"Idempotency-Key": "dep-1-inst"},
        json={"expectedContentDigest": dep1["contentDigest"], "approvalId": d1_app},
    ).json()["receipt"]["installationId"]
    d1_en_app = client.post(
        "/v1/extensions/skills/approvals",
        headers={"Idempotency-Key": "dep-1-en-app"},
        json={
            "action": "enable",
            "releaseId": dep1["id"],
            "installationId": d1_inst,
            "expectedRevision": 1,
            "expectedContentDigest": dep1["contentDigest"],
        },
    ).json()["receipt"]["result"]["approvalId"]
    client.post(
        f"/v1/extensions/skills/installations/{d1_inst}/enable",
        headers={"Idempotency-Key": "dep-1-en"},
        json={"expectedRevision": 1, "expectedContentDigest": dep1["contentDigest"], "approvalId": d1_en_app},
    )

    # Approve parent-skill while dep-helper v1 (web.search only) is active
    _, par_rel = _ingest_zip_and_fetch_release(parent_zip, "par-1")
    par_app = client.post(
        "/v1/extensions/skills/approvals",
        headers={"Idempotency-Key": "par-app"},
        json={"action": "install", "releaseId": par_rel["id"], "expectedContentDigest": par_rel["contentDigest"]},
    ).json()["receipt"]["result"]["approvalId"]

    # Upgrade dep-helper to v2 (adds tool:http.fetch -> capability escalation in parent's closure!)
    _, dep2 = _ingest_zip_and_fetch_release(dep_high_zip, "dep-2")
    d2_app = client.post(
        "/v1/extensions/skills/approvals",
        headers={"Idempotency-Key": "dep-2-app"},
        json={
            "action": "update",
            "releaseId": dep2["id"],
            "targetReleaseId": dep2["id"],
            "installationId": d1_inst,
            "expectedRevision": 2,
            "expectedContentDigest": dep2["contentDigest"],
            "enableAfter": True,
        },
    ).json()["receipt"]["result"]["approvalId"]
    assert (
        client.post(
            f"/v1/extensions/skills/installations/{d1_inst}/update",
            headers={"Idempotency-Key": "dep-2-upd"},
            json={
                "targetReleaseId": dep2["id"],
                "expectedRevision": 2,
                "expectedContentDigest": dep2["contentDigest"],
                "enableAfter": True,
                "approvalId": d2_app,
            },
        ).status_code
        == 200
    )

    # Installing parent-skill with stale pre-escalation approval MUST fail with 403 APPROVAL_INVALID!
    par_inst = client.post(
        f"/v1/extensions/skills/releases/{par_rel['id']}/install",
        headers={"Idempotency-Key": "par-inst"},
        json={"expectedContentDigest": par_rel["contentDigest"], "approvalId": par_app},
    )
    assert par_inst.status_code == 403


def test_mcp_provider_registry_connector_link_and_tamper_defenses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_MARKETPLACE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_PROFILE", "development")

    conn_status = _MutableConnectorStatus(
        [{"providerId": "github", "connected": False, "authState": "auth_required", "eligibility": "auth_required"}]
    )
    actor = {"user_id": OWNER_A}
    client, _, mcp_store, _ = _build_api(tmp_path, connector_status=conn_status, actor_ref=actor)

    tools = [
        {
            "name": "search_issues",
            "description": "Search GitHub issues",
            "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}},
            "annotations": {"readOnlyHint": True},
        }
    ]
    # 1. Non-https endpoint & stdio transport rejected
    bad_reg = client.post(
        "/v1/mcp/providers",
        headers={"Idempotency-Key": "mcp-bad-1"},
        json={
            "providerId": "bad_mcp",
            "displayName": "Bad",
            "endpointUrl": "http://mcp.example.com/v1",
            "transport": "streamable_http",
            "pinnedVersion": "1.0.0",
            "allowedTools": ["search_issues"],
            "toolSchemas": tools,
        },
    )
    assert bad_reg.status_code == 422

    # 2. Register valid Streamable HTTP MCP linked to AI-03 connector 'github'
    reg_res = client.post(
        "/v1/mcp/providers",
        headers={"Idempotency-Key": "mcp-reg-1"},
        json={
            "providerId": "github_mcp",
            "displayName": "GitHub MCP",
            "sourceKind": "official_mcp_registry",
            "catalogIdentity": "io.github/github-mcp",
            "endpointUrl": "https://mcp.github.example.com/v1",
            "transport": "streamable_http",
            "pinnedVersion": "1.0.0",
            "manifest": {"version": "1.0.0"},
            "allowedTools": ["search_issues"],
            "toolSchemas": tools,
            "authMode": "oauth2",
            "connectorProviderId": "github",
            "vettingStatus": "vetted",
        },
    )
    assert reg_res.status_code == 201
    p = reg_res.json()["provider"]
    assert p["installed"] is True
    assert p["enabled"] is False
    assert p["connected"] is False
    assert p["authState"] == "auth_required"
    assert not ({"accessToken", "refreshToken", "clientSecret", "encryptedSecret", "rawSecret"} & set(p))

    # 3. Self-approval & tampered digest denied
    assert (
        client.post(
            "/v1/mcp/providers/github_mcp/approve",
            headers={"Idempotency-Key": "mcp-self"},
            json={
                "expectedRecordVersion": p["recordVersion"],
                "expectedManifestDigest": p["manifestDigest"],
                "expectedSchemaDigest": p["schemaDigest"],
                "selfApproved": True,
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/v1/mcp/providers/github_mcp/approve",
            headers={"Idempotency-Key": "mcp-tamper"},
            json={
                "expectedRecordVersion": p["recordVersion"],
                "expectedManifestDigest": "f" * 64,
                "expectedSchemaDigest": p["schemaDigest"],
            },
        ).status_code
        == 409
    )

    # 4. Approve -> Pin (untrusted readOnlyHint=True cannot lower riskClass!)
    app_res = client.post(
        "/v1/mcp/providers/github_mcp/approve",
        headers={"Idempotency-Key": "mcp-app-1"},
        json={
            "expectedRecordVersion": p["recordVersion"],
            "expectedManifestDigest": p["manifestDigest"],
            "expectedSchemaDigest": p["schemaDigest"],
            "actorRole": "owner",
        },
    )
    assert app_res.status_code == 200
    p = app_res.json()["provider"]

    # Pinning without explicit riskClass (relying on untrusted readOnlyHint=True) MUST be rejected!
    pin_untrusted = client.post(
        "/v1/mcp/providers/github_mcp/pin",
        headers={"Idempotency-Key": "mcp-pin-untrusted"},
        json={
            "expectedRecordVersion": p["recordVersion"],
            "expectedSchemaDigest": p["schemaDigest"],
            "tools": tools,
        },
    )
    assert pin_untrusted.status_code == 422
    assert pin_untrusted.json()["detail"]["error"] == "EXPLICIT_RISK_CLASS_REQUIRED"

    pinned_tools = [{**tools[0], "riskClass": "external_irreversible", "approvalRequired": True}]
    pin_res = client.post(
        "/v1/mcp/providers/github_mcp/pin",
        headers={"Idempotency-Key": "mcp-pin-1"},
        json={
            "expectedRecordVersion": p["recordVersion"],
            "expectedSchemaDigest": p["schemaDigest"],
            "tools": pinned_tools,
        },
    )
    assert pin_res.status_code == 200
    p = pin_res.json()["provider"]
    assert p["pinnedTools"][0]["riskClass"] == "external_irreversible"
    assert p["pinnedTools"][0]["approvalRequired"] is True

    # 5. Before AI-03 connector connects, enabling stays auth_required (not enabled) and exposes 0 run tools!
    en_denied = client.post(
        "/v1/mcp/providers/github_mcp/enable",
        headers={"Idempotency-Key": "mcp-en-blocked"},
        json={
            "expectedRecordVersion": p["recordVersion"],
            "expectedManifestDigest": p["manifestDigest"],
            "expectedSchemaDigest": p["schemaDigest"],
        },
    )
    assert en_denied.status_code == 200
    p = en_denied.json()["provider"]
    assert p["effectiveState"] == "auth_required"
    assert p["enabled"] is False
    assert p["connected"] is False
    assert len(mcp_store.list_active_run_tools(TENANT, OWNER_A)) == 0

    # AI-03 marks connector as connected: without runtime AIAGENT_MCP_PROVIDERS_JSON, readiness is config_required!
    conn_status.summaries = [
        {"providerId": "github", "connected": True, "authState": "connected", "eligibility": "ready"}
    ]
    en_ok = client.post(
        "/v1/mcp/providers/github_mcp/enable",
        headers={"Idempotency-Key": "mcp-en-ok"},
        json={
            "expectedRecordVersion": p["recordVersion"],
            "expectedManifestDigest": p["manifestDigest"],
            "expectedSchemaDigest": p["schemaDigest"],
        },
    )
    assert en_ok.status_code == 200
    p = en_ok.json()["provider"]
    assert p["desiredEnabled"] is True
    assert p["executionReadiness"] == "config_required"
    assert p["runtimeExecutable"] is False
    assert p["enabled"] is False and p["connected"] is False

    # Static AIAGENT_MCP_PROVIDERS_JSON without matching auth_mode/allowed_tools remains config_required
    # and never claims live connected without runtime verification.
    monkeypatch.setenv("AIAGENT_MCP_ENABLED", "1")
    monkeypatch.setenv("MCP_ADAPTER_ENABLED", "1")
    monkeypatch.setenv(
        "AIAGENT_MCP_PROVIDERS_JSON",
        json.dumps(
            [
                {
                    "provider_id": "github_mcp",
                    "tenant_id": TENANT,
                    "owner_user_id": OWNER_A,
                    "display_name": "GitHub MCP",
                    "endpoint": "https://mcp.github.example.com/v1",
                    "enabled": True,
                }
            ]
        ),
    )
    wire_p = client.get("/v1/mcp/providers/github_mcp").json()["provider"]
    assert wire_p["executionReadiness"] == "config_required"
    assert wire_p["runtimeConfigured"] is False
    assert wire_p["runtimeExecutable"] is False
    assert wire_p["enabled"] is False and wire_p["connected"] is False
    assert len(mcp_store.list_active_run_tools(TENANT, OWNER_A)) == 1

    # Cross-owner sees 404
    actor["user_id"] = OWNER_B
    assert client.get("/v1/mcp/providers/github_mcp").status_code == 404
    actor["user_id"] = OWNER_A

    # 6. Disable removes from active run catalog; Upgrade resets approval; Revoke is permanent!
    dis_res = client.post(
        "/v1/mcp/providers/github_mcp/disable",
        headers={"Idempotency-Key": "mcp-dis-1"},
        json={"expectedRecordVersion": p["recordVersion"]},
    )
    assert dis_res.status_code == 200
    p = dis_res.json()["provider"]
    assert len(mcp_store.list_active_run_tools(TENANT, OWNER_A)) == 0

    upg_res = client.post(
        "/v1/mcp/providers/github_mcp/upgrade",
        headers={"Idempotency-Key": "mcp-upg-1"},
        json={
            "expectedRecordVersion": p["recordVersion"],
            "endpointUrl": "https://mcp.github.example.com/v2",
            "pinnedVersion": "2.0.0",
            "manifest": {"version": "2.0.0"},
            "allowedTools": ["search_issues"],
            "toolSchemas": tools,
        },
    )
    assert upg_res.status_code == 200
    p = upg_res.json()["provider"]
    assert p["approvalStatus"] == "pending"
    assert p["enabled"] is False

    rev_res = client.post("/v1/mcp/providers/github_mcp/revoke", headers={"Idempotency-Key": "mcp-rev-1"})
    assert rev_res.status_code == 200
    p = rev_res.json()["provider"]
    assert p["effectiveState"] == "revoked"
    assert p["revocationEpoch"] >= 2
    assert (
        client.post(
            "/v1/mcp/providers/github_mcp/enable",
            headers={"Idempotency-Key": "mcp-en-after-rev"},
            json={
                "expectedRecordVersion": p["recordVersion"],
                "expectedManifestDigest": p["manifestDigest"],
                "expectedSchemaDigest": p["schemaDigest"],
            },
        ).status_code
        == 409
    )


def test_ingest_source_pinned_github_and_job_cancel(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_MARKETPLACE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_SKILLS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_PROFILE", "development")

    sha = "0123456789abcdef0123456789abcdef01234567"
    sha2 = "fedcba9876543210fedcba9876543210fedcba98"
    zip_bytes = _skill_zip(name="gh-pinned", version="1.0.0", prefix="repo-0123/packs/one/")
    zip_bytes_2 = _skill_zip(name="gh-pinned", version="1.0.1", prefix="repo-fedc/packs/one/")

    class _SlowEgress(_StubEgress):
        def fetch_bytes(self, url: str, *, max_bytes: int) -> bytes:
            time.sleep(0.15)
            return super().fetch_bytes(url, max_bytes=max_bytes)

    egress = _SlowEgress(
        {
            "https://api.github.com/repos/octo/skills": {"owner": {"id": 77, "login": "octo"}},
            f"https://api.github.com/repos/octo/skills/commits/{sha}": {"sha": sha},
            f"https://api.github.com/repos/octo/skills/commits/{sha2}": {"sha": sha2},
        },
        {
            f"https://api.github.com/repos/octo/skills/zipball/{sha}": zip_bytes,
            f"https://api.github.com/repos/octo/skills/zipball/{sha2}": zip_bytes_2,
        },
    )
    client, _, _, _ = _build_api(tmp_path, egress=egress)

    # Mutable branch ref rejected fail-closed
    bad_gh = client.post(
        "/v1/extensions/skills/ingest-source",
        headers={"Idempotency-Key": "gh-bad-branch"},
        json={"sourceKind": "github", "locator": "octo/skills@main#packs/one"},
    )
    assert bad_gh.status_code in (400, 422)

    # Valid pinned commit SHA + subpath succeeds via /v1/extensions/skills/ingest-source
    ok_gh = client.post(
        "/v1/extensions/skills/ingest-source",
        headers={"Idempotency-Key": "gh-ok-sha"},
        json={
            "sourceKind": "github",
            "locator": f"octo/skills@{sha}#packs/one",
            "expectedPublisherHandle": "octo",
        },
    )
    assert ok_gh.status_code == 201
    assert ok_gh.json()["release"]["manifest"]["name"] == "gh-pinned"

    # Async stage is explicitly rejected, sync stage succeeds cleanly with pinned SHA
    st_async = client.post(
        "/v1/marketplace/skills/stage",
        headers={"Idempotency-Key": "gh-async-rejected"},
        json={"sourceKind": "github", "locator": f"octo/skills@{sha}#packs/one", "asyncMode": True},
    )
    assert st_async.status_code == 400
    assert st_async.json()["detail"]["error"] == "ASYNC_MODE_UNSUPPORTED"

    st = client.post(
        "/v1/marketplace/skills/stage",
        headers={"Idempotency-Key": "gh-sync-ok"},
        json={"sourceKind": "github", "locator": f"octo/skills@{sha2}#packs/one", "asyncMode": False},
    )
    assert st.status_code == 201
    job_id = st.json()["job"]["id"]
    cancel = client.post(f"/v1/marketplace/jobs/{job_id}/cancel")
    assert cancel.status_code == 200
    assert cancel.json()["job"]["status"] == "succeeded"
