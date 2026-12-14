"""R11 / R14 tests: X-P01 Composition Root, X-P05 ConnectorToolExecutor, and X-P06 Deep Research Integration."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
from aiagent_api.intelligence_routes import build_intelligence_router
from aiagent_connectors.credentials import CredentialVaultCrypto
from aiagent_connectors.x_v2.agent_tools import X_AGENT_TOOL_SPECS
from aiagent_connectors.x_v2.composition import build_x_connector_bundle
from aiagent_connectors.x_v2.contracts import (
    XErrorCode,
    XProviderError,
)
from aiagent_connectors.x_v2.port import OfficialXApiV2Provider
from aiagent_connectors.x_v2.twifork_adapter import TwiForkProvider
from aiagent_connectors.x_v2.twscrape_adapter import TwscrapeProvider
from aiagent_core.control import Claim
from aiagent_domain.tools import TOOLS
from aiagent_gateways.connector_executor import ConnectorToolExecutor
from aiagent_gateways.executors import ExecutorFailed
from aiagent_gateways.intelligence_executor import IntelligenceToolExecutor
from aiagent_intelligence.contracts import Principal
from aiagent_intelligence.service import IntelligenceService
from aiagent_intelligence.store import InMemoryIntelligenceStore
from fastapi import FastAPI
from fastapi.testclient import TestClient


@dataclass
class _MockTransportResponse:
    status_code: int
    body: bytes
    headers: dict[str, str]


class _MockOfficialXTransport:
    """Controlled mock transport simulating ForwardProxyConnectorTransport for Official X API v2."""

    def __init__(self, payload: dict[str, Any], *, status_code: int = 200) -> None:
        self.payload = payload
        self.status_code = status_code
        self.calls: list[dict[str, Any]] = []

    async def send(
        self,
        *,
        method: str,
        target_url: str,
        host_header: str,
        headers: dict[str, str],
        body: bytes | None,
        permit: str | None,
        timeout_s: float,
        max_response_bytes: int,
        expected_origin: str,
        allow_insecure_for_tests: bool = False,
    ) -> _MockTransportResponse:
        self.calls.append(
            {
                "method": method,
                "target_url": target_url,
                "host_header": host_header,
                "has_auth": "Authorization" in headers,
            }
        )
        return _MockTransportResponse(
            status_code=self.status_code,
            body=json.dumps(self.payload).encode("utf-8"),
            headers={"content-type": "application/json"},
        )


def _sample_official_payload() -> dict[str, Any]:
    return {
        "data": [
            {
                "id": "1900000000000009001",
                "author_id": "9007199254740993",
                "text": "Official X API v2 search observation for composition root test.",
                "created_at": "2026-12-10T01:00:00Z",
                "public_metrics": {
                    "like_count": 12,
                    "retweet_count": 3,
                    "reply_count": 1,
                    "quote_count": 0,
                },
            }
        ],
        "meta": {"result_count": 1},
    }


def _test_claim() -> Claim:
    return Claim(
        tenant_id="tenant-r11",
        owner_user_id="owner-r11",
        task_id="task-r11",
        run_id="run-r11",
        lease_epoch=1,
        goal_revision=1,
        worker_ref="worker-r11",
        restore_incarnation=0,
    )


def _test_crypto() -> CredentialVaultCrypto:
    return CredentialVaultCrypto(keys={"k1": b"0" * 32}, active_key_id="k1")


# ---------------------------------------------------------------------------
# 1. X-P01: Composition Root & Provider Registration + Diagnostics + Vault Guard
# ---------------------------------------------------------------------------


def test_composition_bundle_registers_all_three_real_providers_and_diagnostics() -> None:
    # Without transport/permit dependencies: all 3 are REGISTERED, none are AVAILABLE
    bundle_minimal = build_x_connector_bundle(
        profile="test",
        crypto=_test_crypto(),
    )
    assert set(bundle_minimal.registry.list_providers()) == {"twifork", "twscrape", "official_x_api"}
    assert isinstance(bundle_minimal.registry.get("twifork"), TwiForkProvider)
    assert isinstance(bundle_minimal.registry.get("twscrape"), TwscrapeProvider)
    assert isinstance(bundle_minimal.registry.get("official_x_api"), OfficialXApiV2Provider)

    # Default enablement: twifork + official_x_api enabled; twscrape disabled by default
    assert bundle_minimal.registry.is_enabled("tenant-1", "twifork") is True
    assert bundle_minimal.registry.is_enabled("tenant-1", "official_x_api") is True
    assert bundle_minimal.registry.is_enabled("tenant-1", "twscrape") is False

    diag_min = bundle_minimal.diagnostics()
    assert set(diag_min["registered"]) == {"twifork", "twscrape", "official_x_api"}
    assert diag_min["available"] == []
    assert "sentinel_permit_verifier" in diag_min["missing_dependencies"]["twifork"]
    assert "official_api_transport" in diag_min["missing_dependencies"]["official_x_api"]
    assert diag_min["write_controller_wired"] is True
    assert diag_min["monitor_service_wired"] is True

    # With permit verifier + transport + official transport: all 3 become AVAILABLE
    mock_transport = _MockOfficialXTransport(_sample_official_payload())
    bundle_full = build_x_connector_bundle(
        profile="test",
        crypto=_test_crypto(),
        permit_verifier=lambda pid, tid, method, url: True,
        inner_transport_factory=lambda: httpx.MockTransport(lambda req: httpx.Response(200, json={})),
        connector_transport=mock_transport,
        official_token_resolver=lambda ctx: "resolved-oauth2-bearer-secret" if ctx.credential_ref else None,
        permit_issuer=lambda tenant_id, method, host, path: f"permit:{tenant_id}:{method}:{host}",
    )
    diag_full = bundle_full.diagnostics()
    assert set(diag_full["available"]) == {"twifork", "twscrape", "official_x_api"}
    assert diag_full["missing_dependencies"] == {}


def test_production_vault_guard_forbids_ephemeral_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIAGENT_CONNECTOR_KEYS", raising=False)
    monkeypatch.delenv("AIAGENT_CONNECTOR_KEY", raising=False)

    with pytest.raises(XProviderError) as exc_info:
        build_x_connector_bundle(profile="production")
    assert exc_info.value.code == XErrorCode.BLOCKED_POLICY


# ---------------------------------------------------------------------------
# 2. X-P05: ConnectorToolExecutor Discovery, Destination, and Execution
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_connector_tool_executor_discovers_and_executes_x_v2_search(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_CONNECTORS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_PROFILE", "test")

    mock_transport = _MockOfficialXTransport(_sample_official_payload())
    bundle = build_x_connector_bundle(
        profile="test",
        crypto=_test_crypto(),
        permit_verifier=lambda pid, tid, method, url: True,
        connector_transport=mock_transport,
        official_token_resolver=lambda ctx: "resolved-oauth2-bearer-secret" if ctx.credential_ref else None,
        permit_issuer=lambda tenant_id, method, host, path: f"permit:{tenant_id}:{method}:{host}",
        official_api_configured=True,
    )

    from contextlib import contextmanager

    class _FakeRunRowCursor:
        def __init__(self, row: dict[str, object] | None) -> None:
            self._row = row

        def fetchone(self) -> dict[str, object] | None:
            return self._row

        def fetchall(self) -> list[dict[str, object]]:
            return []

    class _FakeRunConn:
        def execute(self, sql: str, params: tuple[object, ...] = ()) -> _FakeRunRowCursor:
            if "to_regclass" in sql:
                return _FakeRunRowCursor({"exists_ok": True, "priv_ok": True})
            if "agent.subagent_delegations" in sql:
                return _FakeRunRowCursor(None)
            if "agent.schema_control" in sql:
                return _FakeRunRowCursor(
                    {
                        "owner_user_id": "owner-r11",
                        "workspace_id": "ws-r11",
                        "goal_revision": 1,
                        "active_run_id": "run-r11",
                        "lease_epoch": 1,
                        "lease_owner_ref": "worker-r11",
                        "lease_valid": True,
                        "restore_incarnation": 1,
                        "cancel_requested": False,
                        "pause_requested": False,
                        "status_code": "RUNNING",
                        "current_incarnation": 1,
                    }
                )
            if "FROM agent.runs" in sql and "SELECT id" in sql:
                return _FakeRunRowCursor({"id": str(params[1]) if len(params) > 1 else "run-r11"})
            if "FROM agent.runs" in sql:
                return _FakeRunRowCursor({"max_cost_micro_usd": 100_000, "spec_budget_micro_usd": None})
            return _FakeRunRowCursor(None)

        @contextmanager
        def transaction(self):
            yield self

    class _FakeRunDB:
        @contextmanager
        def tx(self, tenant: str | None = None):
            del tenant
            yield _FakeRunConn()

    executor = ConnectorToolExecutor(
        db=_FakeRunDB(),  # type: ignore[arg-type]
        crypto=_test_crypto(),
        x_bundle=bundle,
    )

    # Stub DB scope check so we test ConnectorToolExecutor cleanly without Postgres
    from aiagent_connectors.contracts import ConnectorScope

    test_scope = ConnectorScope(
        tenant_id="tenant-r11",
        owner_user_id="owner-r11",
        workspace_id="ws-r11",
    )
    monkeypatch.setattr(executor, "_scope_for_claim", lambda claim: test_scope)

    claim = _test_claim()

    # 1. Discovery via list_run_connectors includes x_v2 with all 8 tools
    discovered = executor.list_run_connectors(claim)
    x_v2_entries = [p for p in discovered if p["providerId"] == "x_v2"]
    assert len(x_v2_entries) == 1
    op_ids = {op["operationId"] for op in x_v2_entries[0]["operations"]}
    assert op_ids == set(X_AGENT_TOOL_SPECS.keys())
    assert len(op_ids) == 8

    # 2. destination_for_tool accepts valid x_v2 op and rejects unknown op
    dest = executor.destination_for_tool(
        "connector_invoke_readonly",
        {"providerId": "x_v2", "operationId": "x.search", "arguments": {"query": "aiagent"}},
        claim=claim,
    )
    assert dest is None  # X v2 enforces SentinelEgressPolicy per request

    with pytest.raises(ExecutorFailed) as bad_op:
        executor.destination_for_tool(
            "connector_invoke_readonly",
            {"providerId": "x_v2", "operationId": "x.nonexistent", "arguments": {}},
            claim=claim,
        )
    assert str(bad_op.value) == "UNSUPPORTED_OPERATION"

    # 3. End-to-end execution through ConnectorToolExecutor -> XAgentToolDispatcher -> XProviderRouter -> OfficialXApiV2Provider
    effect_key = "eff-r11-search"
    executor.context[effect_key] = {
        "tenant_id": claim.tenant_id,
        "owner_user_id": claim.owner_user_id,
        "task_id": claim.task_id,
        "run_id": claim.run_id,
        "lease_epoch": claim.lease_epoch,
        "goal_revision": claim.goal_revision,
        "worker_ref": claim.worker_ref,
        "restore_incarnation": claim.restore_incarnation,
        "intent_id": "intent-1",
        "attempt_id": "attempt-1",
    }
    wire = await executor.execute(
        effect_key,
        {
            "providerId": "x_v2",
            "operationId": "x.search",
            "arguments": {
                "query": "composition root",
                "credential_ref": "oauth2-token-test",
            },
        },
        permit=None,
    )
    assert wire["status"] == "ok"
    assert wire["provider_id"] == "x_v2"
    assert wire["operation_id"] == "x.search"
    assert wire["untrusted_data"] is True
    assert wire["conditions"]["xProviderId"] == "official_x_api"
    assert wire["conditions"]["promptInjectionQuarantined"] is True
    assert len(wire["items"]) == 1
    assert wire["items"][0]["post_id"] == "1900000000000009001"
    assert wire["items"][0]["text"]["untrusted_input"] is True
    assert wire["evidence"]["source_id"] == "x:official_x_api:1900000000000009001"
    assert len(mock_transport.calls) == 1

    # 4. Fail-closed when user consent is False
    with pytest.raises(ExecutorFailed) as blocked:
        await executor.execute(
            effect_key,
            {
                "providerId": "x_v2",
                "operationId": "x.search",
                "arguments": {
                    "query": "composition root",
                    "user_consent_attested": False,
                    "credential_ref": "oauth2-token-test",
                },
            },
            permit=None,
        )
    assert str(blocked.value) == "BLOCKED_POLICY"


# ---------------------------------------------------------------------------
# 3. X-P06: IntelligenceToolExecutor & /v1/intelligence/x-research Integration
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_intelligence_tool_executor_x_deep_research_and_source_record_bridge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_INTELLIGENCE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_PROFILE", "test")

    # Verify ToolSpec exposes x_deep_research
    intel_spec = TOOLS["intelligence_analyze"]
    assert "x_deep_research" in intel_spec.parameters["properties"]["action"]["enum"]

    mock_transport = _MockOfficialXTransport(_sample_official_payload())
    bundle = build_x_connector_bundle(
        profile="test",
        crypto=_test_crypto(),
        permit_verifier=lambda pid, tid, method, url: True,
        connector_transport=mock_transport,
        official_token_resolver=lambda ctx: "resolved-oauth2-bearer-secret" if ctx.credential_ref else None,
        permit_issuer=lambda tenant_id, method, host, path: f"permit:{tenant_id}:{method}:{host}",
    )

    store = InMemoryIntelligenceStore()
    intel_exec = IntelligenceToolExecutor(db=None, store=store, x_router=bundle.router)
    effect_key = "eff-intel-xdr-1"
    intel_exec.context[effect_key] = {
        "tenant_id": "tenant-r11",
        "owner_user_id": "owner-r11",
        "workspace_id": "ws-r11",
    }

    out = await intel_exec.execute(
        effect_key,
        {
            "action": "x_deep_research",
            "xQuery": "composition root",
            "xProvider": "official_x_api",
            "maxCandidates": 10,
            "maxQueries": 1,
            "credentialRef": "oauth2-token-test",
        },
        permit=None,
    )
    assert out["untrustedData"] is True
    assert out["action"] == "x_deep_research"
    report = out["result"]
    assert report["total_post_count"] == 1
    assert report["providers_used"] == ["official_x_api"]
    assert report["untrusted_input"] is True
    assert report["prompt_injection_quarantined"] is True

    # SourceRecord was persisted into IntelligenceStore under the owner's Principal
    principal = Principal(tenant_id="tenant-r11", owner_user_id="owner-r11", workspace_id="ws-r11")
    stored_records = store.list_source_records(principal)
    assert len(stored_records) == 1
    assert stored_records[0].listing_id == "1900000000000009001"
    assert stored_records[0].trust_boundary == "UNTRUSTED_EXTERNAL_DATA"

    # Fail-closed when x_router is missing
    intel_no_x = IntelligenceToolExecutor(db=None, store=store, x_router=None)
    intel_no_x.context["eff-no-x"] = {
        "tenant_id": "tenant-r11",
        "owner_user_id": "owner-r11",
        "workspace_id": "ws-r11",
    }
    with pytest.raises(ExecutorFailed) as no_router:
        await intel_no_x.execute("eff-no-x", {"action": "x_deep_research", "xQuery": "topic"}, permit=None)
    assert str(no_router.value) == "X_RESEARCH_ROUTER_UNCONFIGURED"


def test_intelligence_routes_post_x_research_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_INTELLIGENCE_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_PROFILE", "test")

    mock_transport = _MockOfficialXTransport(_sample_official_payload())
    bundle = build_x_connector_bundle(
        profile="test",
        crypto=_test_crypto(),
        permit_verifier=lambda pid, tid, method, url: True,
        connector_transport=mock_transport,
        official_token_resolver=lambda ctx: "resolved-oauth2-bearer-secret" if ctx.credential_ref else None,
        permit_issuer=lambda tenant_id, method, host, path: f"permit:{tenant_id}:{method}:{host}",
    )
    store = InMemoryIntelligenceStore()
    svc = IntelligenceService(store=store)

    @dataclass
    class _Scope:
        tenant_id: str = "tenant-r11"
        user_id: str = "owner-r11"
        workspace_id: str = "ws-r11"

    app = FastAPI()
    app.include_router(
        build_intelligence_router(
            get_db=lambda: None,
            auth_scope=_Scope,
            profile="test",
            service_factory=lambda: svc,
            x_router=bundle.router,
        )
    )
    client = TestClient(app)

    resp = client.post(
        "/v1/intelligence/x-research",
        json={
            "topic": "composition root",
            "maxQueries": 1,
            "maxTotalPosts": 10,
            "preferredProvider": "official_x_api",
            "writtenPermissionAttested": True,
            "userConsentAttested": True,
            "credentialRef": "oauth2-token-test",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_post_count"] == 1
    assert body["providers_used"] == ["official_x_api"]
    assert body["untrusted_input"] is True

    # Without x_router wired, endpoint fails closed with 503
    app_no_x = FastAPI()
    app_no_x.include_router(
        build_intelligence_router(
            get_db=lambda: None,
            auth_scope=_Scope,
            profile="test",
            service_factory=lambda: svc,
            x_router=None,
        )
    )
    resp_503 = TestClient(app_no_x).post("/v1/intelligence/x-research", json={"topic": "test"})
    assert resp_503.status_code == 503


def test_composition_lazy_loads_unofficial_providers_without_eager_imports() -> None:
    """Startup composition and diagnostics must not eagerly import twikit/js2py or twscrape."""
    import ast
    from pathlib import Path

    x_v2_dir = Path(__file__).resolve().parents[1] / "src" / "aiagent_connectors" / "x_v2"
    for filename in ("__init__.py", "composition.py"):
        tree = ast.parse((x_v2_dir / filename).read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(("twikit", "twscrape")), (
                        f"Eager import in {filename}: {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert not node.module.endswith(("twifork_adapter", "twscrape_adapter")), (
                    f"Eager adapter import in {filename}: {node.module}"
                )

    bundle = build_x_connector_bundle(profile="test")
    assert set(bundle.registry._lazy_factories.keys()) == {"twifork", "twscrape"}
    assert "twifork" not in bundle.registry._providers
    assert "twscrape" not in bundle.registry._providers

    # Metadata & diagnostics calls must not trigger materialization
    diag = bundle.diagnostics()
    assert set(diag["registered"]) == {"twifork", "twscrape", "official_x_api"}
    assert bundle.registry.is_enabled("tenant-lazy", "twifork") is True
    assert bundle.registry.is_enabled("tenant-lazy", "twscrape") is False
    _ = bundle.registry.capability_matrix("tenant-lazy")
    assert "twifork" not in bundle.registry._providers
    assert "twscrape" not in bundle.registry._providers

    # First get() materializes the real providers with identical capability sets
    tf = bundle.registry.get("twifork")
    ts = bundle.registry.get("twscrape")
    assert isinstance(tf, TwiForkProvider)
    assert isinstance(ts, TwscrapeProvider)
    assert set(diag["providers"]["twifork"]["capabilities"]) == {c.value for c in tf.supported_capabilities()}
    assert set(diag["providers"]["twscrape"]["capabilities"]) == {c.value for c in ts.supported_capabilities()}
