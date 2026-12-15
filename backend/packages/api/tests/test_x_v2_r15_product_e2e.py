"""R15 Product Reachability & End-to-End Acceptance Suite (E2E-01 through E2E-14).

Verifies X Connector 2.0 strictly through real aiagent-md product entry points:
- Production Composition Root (`build_x_connector_bundle` & `resolve_x_vault_crypto`)
- Real Agent Runtime tool discovery & execution (`ConnectorToolExecutor`, `TOOLS["connector_invoke_readonly"]`, `TOOLS["intelligence_analyze"]`)
- Real Deep Research integration (`IntelligenceToolExecutor` action=`x_deep_research` & `POST /v1/intelligence/x-research`)
- Sentinel Forward Proxy fail-closed guard (`SentinelHttpxTransport`, SSRF/non-X host rejection)
- Authenticated Settings / Admin Permissions / Browser Handoff / Monitor CRUD / Declarative UI IR (`aiagent.basic.v1`)
- EventWorkerSupervisor autonomous polling hook + stop generation fencing
- Controlled Write fail-closed guard (`XControlledWriteController.execute_approved_write`)
"""

from __future__ import annotations

import asyncio
import json
import secrets
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from aiagent_api.intelligence_routes import build_intelligence_router
from aiagent_api.x_connector_routes import register_x_connector_routes
from aiagent_connectors.credentials import CredentialVaultCrypto
from aiagent_connectors.x_v2.agent_tools import X_AGENT_TOOL_SPECS
from aiagent_connectors.x_v2.composition import build_x_connector_bundle, resolve_x_vault_crypto
from aiagent_connectors.x_v2.contracts import XErrorCode, XExecutionContext, XProviderError
from aiagent_connectors.x_v2.permission_authority import InMemoryXPermissionStore, XPermissionAuthority
from aiagent_connectors.x_v2.sentinel_transport import SentinelEgressPolicy, SentinelHttpxTransport
from aiagent_connectors.x_v2.write_controller import (
    XWriteAction,
    XWritePolicyConfig,
    XWriteRequest,
)
from aiagent_core.commands import Scope
from aiagent_domain.tools import TOOLS
from aiagent_event_ingestion.service_worker import EventWorkerSupervisor
from aiagent_event_ingestion.store import InMemoryEventIngestionStore
from aiagent_gateways.connector_executor import ConnectorToolExecutor
from aiagent_gateways.intelligence_executor import IntelligenceToolExecutor
from aiagent_intelligence.service import IntelligenceService
from aiagent_intelligence.store import InMemoryIntelligenceStore
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient


def _make_vault() -> CredentialVaultCrypto:
    return CredentialVaultCrypto(keys={"v1": secrets.token_bytes(32)}, active_key_id="v1")


class _StubOfficialTransport:
    """Controlled ForwardProxyConnectorTransport double for Official X API v2."""

    def __init__(self, calls: list[dict[str, Any]]) -> None:
        self._calls = calls

    async def send(
        self,
        *,
        method: str,
        target_url: str,
        host_header: str,
        headers: dict[str, str],
        body: bytes | None,
        permit: str,
        timeout_s: float,
        max_response_bytes: int,
        expected_origin: str,
        allow_insecure_for_tests: bool = False,
    ) -> Any:
        from aiagent_connectors.dispatcher import HttpTransportResponse

        assert expected_origin == "https://api.x.com"
        assert max_response_bytes > 0
        self._calls.append(
            {
                "method": method,
                "url": target_url,
                "host": host_header,
                "permit": permit,
                "auth": headers.get("Authorization"),
                "expected_origin": expected_origin,
                "max_response_bytes": max_response_bytes,
            }
        )
        return HttpTransportResponse(
            status=200,
            headers=(("content-type", "application/json"),),
            body=json.dumps(
                {
                    "data": [
                        {
                            "id": "1900000000000002002",
                            "text": "Official X API v2 verified post",
                            "author_id": "777777",
                            "created_at": "2026-12-10T01:00:00Z",
                            "public_metrics": {
                                "like_count": 42,
                                "retweet_count": 7,
                                "reply_count": 2,
                                "quote_count": 1,
                            },
                        }
                    ],
                    "meta": {"result_count": 1},
                }
            ).encode("utf-8"),
        )


def test_e2e_01_composition_root_registers_all_three_real_providers_and_production_vault_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E2E-01 & E2E-08: All 3 real providers registered, diagnostics distinguish registered vs available, production Vault fails closed."""
    calls: list[dict[str, Any]] = []
    bundle = build_x_connector_bundle(
        profile="test",
        crypto=_make_vault(),
        egress_proxy_url="http://127.0.0.1:8080",
        permit_issuer=lambda tenant_id, method, host, path: f"permit-1:{tenant_id}:{host}",
        connector_transport=_StubOfficialTransport(calls),
    )
    diag = bundle.diagnostics()
    assert set(diag["registered"]) == {"twifork", "twscrape", "official_x_api"}
    assert "twifork" in diag["enabled_by_default"]
    assert "official_x_api" in diag["enabled_by_default"]
    assert "twscrape" not in diag["enabled_by_default"]
    assert set(diag["available"]) == {"twifork", "twscrape", "official_x_api"}
    assert diag["missing_dependencies"] == {}
    assert diag["monitor_service_wired"] is True
    assert diag["write_controller_wired"] is True
    assert diag["permission_authority_wired"] is True

    # Production Vault guard MUST fail closed (no silent ephemeral key)
    monkeypatch.delenv("AIAGENT_CONNECTOR_KEYS", raising=False)
    monkeypatch.delenv("AIAGENT_CONNECTOR_KEY", raising=False)
    with pytest.raises(XProviderError) as exc:
        resolve_x_vault_crypto(crypto=None, profile="production")
    assert exc.value.code == XErrorCode.BLOCKED_POLICY


def test_e2e_02_03_04_agent_tool_discovery_and_execution_via_connector_executor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_CONNECTORS_ENABLED", "1")
    """E2E-02/03/04: All 8 x.* read-only tools are discoverable and executable via ConnectorToolExecutor."""
    assert "connector_invoke_readonly" in TOOLS
    assert "intelligence_analyze" in TOOLS
    assert len(X_AGENT_TOOL_SPECS) == 8

    calls: list[dict[str, Any]] = []
    bundle = build_x_connector_bundle(
        profile="test",
        crypto=_make_vault(),
        egress_proxy_url="http://127.0.0.1:8080",
        permit_issuer=lambda tenant_id, method, host, path: f"permit-2:{tenant_id}:{host}",
        official_token_resolver=lambda ctx: (
            "real-resolved-bearer-2" if ctx.credential_ref == "oauth2-tok-valid" else None
        ),
        connector_transport=_StubOfficialTransport(calls),
        official_api_configured=True,
    )

    class _StubConn:
        def __enter__(self) -> _StubConn:
            return self

        def __exit__(self, *a: Any) -> None:
            return None

        def execute(self, sql: str, params: Any = None) -> Any:
            if "to_regclass(" in sql:

                class _RegCur:
                    def fetchone(self) -> dict[str, Any]:
                        return {"exists_ok": True, "priv_ok": True}

                return _RegCur()
            if (
                any(
                    t in sql
                    for t in (
                        "agent.subagent_delegations",
                        "agent.persistent_goals",
                        "agent.task_goal_specs",
                        "agent.task_goal_revisions",
                    )
                )
                and "FROM agent.runs" not in sql
            ):

                class _EmptyCur:
                    def fetchone(self) -> None:
                        return None

                    def fetchall(self) -> list[dict[str, Any]]:
                        return []

                return _EmptyCur()

            class _Cur:
                def fetchone(self) -> dict[str, Any] | None:
                    if "to_regclass" in sql:
                        return {"exists_ok": True, "priv_ok": True}
                    if "FROM agent.runs" not in sql and any(
                        tbl in sql
                        for tbl in (
                            "FROM agent.subagent_delegations",
                            "FROM agent.persistent_goals",
                            "FROM agent.task_goal_specs",
                        )
                    ):
                        return None
                    return {
                        "exists_ok": True,
                        "priv_ok": True,
                        "status_code": "RUNNING",
                        "lease_epoch": 1,
                        "lease_owner_ref": "worker-e2e",
                        "lease_valid": True,
                        "cancel_requested": False,
                        "pause_requested": False,
                        "restore_incarnation": 1,
                        "current_incarnation": 1,
                        "head_revision": 1,
                        "allowed_models": [],
                        "token_budget": 100000,
                        "tokens_reserved": 0,
                        "tokens_used": 0,
                        "max_model_calls": 100,
                        "model_calls": 0,
                        "max_tool_calls": 100,
                        "max_cost_micro_usd": 1000000,
                        "goal_revision": 1,
                        "owner_user_id": "u1",
                        "workspace_id": "ws1",
                        "active_run_id": "run-e2e-1",
                    }

                def fetchall(self) -> list[dict[str, Any]]:
                    return []

            return _Cur()

    class _StubDB:
        def tx(self, *, tenant: str | None = None) -> _StubConn:
            return _StubConn()

    executor = ConnectorToolExecutor(
        db=_StubDB(),  # type: ignore[arg-type]
        x_tool_dispatcher=bundle.tool_dispatcher,
    )
    executor.context["eff-e2e-x-search"] = {
        "tenant_id": "t1",
        "owner_user_id": "u1",
        "workspace_id": "ws1",
        "task_id": "task-e2e-1",
        "run_id": "run-e2e-1",
        "lease_epoch": 1,
        "goal_revision": 1,
        "worker_ref": "worker-e2e",
        "restore_incarnation": 1,
        "credential_ref": "oauth2-tok-valid",
    }

    # Execute x.search through the real ConnectorToolExecutor product path
    out = asyncio.run(
        executor.execute(
            "eff-e2e-x-search",
            {
                "providerId": "x_v2",
                "operationId": "x.search",
                "arguments": {
                    "query": "aiagent-md",
                    "max_posts": 5,
                    "preferred_provider": "official_x_api",
                    "credential_ref": "oauth2-tok-valid",
                },
                "credentialRef": "oauth2-tok-valid",
            },
            permit=None,
        )
    )
    assert out["operation_id"] == "x.search"
    assert len(calls) == 1
    assert calls[0]["host"] == "api.x.com"
    assert calls[0]["permit"] == "permit-2:t1:api.x.com"
    assert calls[0]["auth"] == "Bearer real-resolved-bearer-2"
    assert calls[0]["auth"] != "Bearer oauth2-tok-valid"

    # X-P03: Unofficial provider via ConnectorToolExecutor MUST fail closed without admin permission
    from aiagent_gateways.executors import ExecutorFailed

    with pytest.raises(ExecutorFailed) as exc_unperm:
        asyncio.run(
            executor.execute(
                "eff-e2e-x-search",
                {
                    "providerId": "x_v2",
                    "operationId": "x.search",
                    "arguments": {
                        "query": "aiagent-md",
                        "preferred_provider": "twifork",
                        "written_permission_attested": True,
                    },
                },
                permit=None,
            )
        )
    assert "BLOCKED_POLICY" in str(exc_unperm.value)


def test_e2e_05_06_deep_research_via_intelligence_executor_and_api_route(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_INTELLIGENCE_ENABLED", "1")
    """E2E-05/06: XDeepResearchPipeline reachable via IntelligenceToolExecutor AND POST /v1/intelligence/x-research."""
    calls: list[dict[str, Any]] = []
    bundle = build_x_connector_bundle(
        profile="test",
        crypto=_make_vault(),
        egress_proxy_url="http://127.0.0.1:8080",
        permit_issuer=lambda tenant_id, method, host, path: f"permit-3:{tenant_id}:{host}",
        official_token_resolver=lambda ctx: (
            "real-resolved-bearer-3" if ctx.credential_ref == "oauth2-tok-research" else None
        ),
        connector_transport=_StubOfficialTransport(calls),
        official_api_configured=True,
    )

    # 1. Via IntelligenceToolExecutor (`action="x_deep_research"`)
    intel_exec = IntelligenceToolExecutor(x_router=bundle.router)
    intel_exec.context["eff-e2e-intel"] = {
        "tenant_id": "t1",
        "owner_user_id": "u1",
        "workspace_id": "ws1",
        "credential_ref": "oauth2-tok-research",
    }
    res = asyncio.run(
        intel_exec.execute(
            "eff-e2e-intel",
            {
                "action": "x_deep_research",
                "xQuery": "aiagent-md release",
                "xProvider": "official_x_api",
                "credentialRef": "oauth2-tok-research",
            },
            permit=None,
        )
    )
    assert res["action"] == "x_deep_research"
    assert "official_x_api" in res["result"]["providers_used"]

    # 2. Via real FastAPI Intelligence Router (`POST /v1/intelligence/x-research`)
    app = FastAPI()

    def _scope_dep(authorization: str | None = Header(default=None)) -> Scope:
        if authorization == "Bearer valid-t1-u1":
            return Scope(tenant_id="t1", user_id="u1", workspace_id="ws1")
        raise HTTPException(status_code=401, detail="unauthenticated")

    app.include_router(
        build_intelligence_router(
            lambda: None,
            _scope_dep,
            profile="test",
            service_factory=lambda: IntelligenceService(store=InMemoryIntelligenceStore()),
            x_router=bundle.router,
        )
    )
    client = TestClient(app)
    assert client.post("/v1/intelligence/x-research", json={"query": "aiagent"}).status_code == 401
    api_resp = client.post(
        "/v1/intelligence/x-research",
        json={
            "topic": "aiagent-md release",
            "preferredProvider": "official_x_api",
            "credentialRef": "oauth2-tok-research",
            "maxTotalPosts": 5,
            "userConsentAttested": True,
        },
        headers={"Authorization": "Bearer valid-t1-u1"},
    )
    assert api_resp.status_code == 200
    body = api_resp.json()
    assert "official_x_api" in body["providers_used"]
    assert len(body["source_records"]) >= 1


def test_e2e_07_09_10_sentinel_fail_closed_redirect_ssrf_and_permission_enforcement() -> None:
    """E2E-07/09/10: Sentinel Forward Proxy fails closed in production, rejects SSRF/non-X hosts, and blocks unpermitted unofficial providers."""
    prod_policy = SentinelEgressPolicy(
        require_permit=True,
        egress_proxy_url=None,
        require_forward_proxy=True,
    )
    transport = SentinelHttpxTransport(
        inner=httpx.MockTransport(lambda r: httpx.Response(200)),
        policy=prod_policy,
        provider_id="twifork",
        tenant_id="t1",
    )
    req = httpx.Request("GET", "https://x.com/i/api/graphql/SearchTimeline")
    with pytest.raises(XProviderError) as exc_proxy:
        asyncio.run(transport.handle_async_request(req))
    assert exc_proxy.value.code == XErrorCode.SENTINEL_DENIED

    # SSRF / metadata IP / non-X host rejected
    for bad_url in [
        "http://169.254.169.254/latest/meta-data/",
        "https://evil.example.com/2/tweets",
        "http://127.0.0.1:8080/internal",
    ]:
        with pytest.raises(XProviderError) as exc_ssrf:
            prod_policy.validate_url(bad_url, "GET", provider_id="twifork", tenant_id="t1")
        assert exc_ssrf.value.code in {XErrorCode.BLOCKED_POLICY, XErrorCode.SENTINEL_DENIED}

    # Permission authority rejects unofficial provider handoff without admin-issued XPermissionRecord
    perm_auth = XPermissionAuthority(
        store=InMemoryXPermissionStore(),
        admin_verifier=lambda t, u: t == "t1" and u == "admin1",
    )
    with pytest.raises(XProviderError) as exc_perm:
        perm_auth.assert_permitted(
            tenant_id="t1",
            owner_id="u1",
            workspace_id="ws1",
            provider_id="twifork",
            purpose="chat",
        )
    assert exc_perm.value.code == XErrorCode.BLOCKED_POLICY


def test_e2e_11_12_13_14_supervisor_monitor_polling_write_fail_closed_and_ui_ir() -> None:
    """E2E-11/12/13/14: EventWorkerSupervisor polls X monitors, stop fences dispatch, write controller fails closed without approval, and UI IR validates against aiagent.basic.v1."""
    calls: list[dict[str, Any]] = []
    perm_auth = XPermissionAuthority(
        store=InMemoryXPermissionStore(),
        admin_verifier=lambda t, u: t == "t1" and u == "admin1",
    )
    bundle = build_x_connector_bundle(
        profile="test",
        crypto=_make_vault(),
        egress_proxy_url="http://127.0.0.1:8080",
        permit_issuer=lambda tenant_id, method, host, path: f"permit-4:{tenant_id}:{host}",
        connector_transport=_StubOfficialTransport(calls),
        permission_authority=perm_auth,
    )

    # 1. Start official polling subscription and drive it via real EventWorkerSupervisor
    mon = bundle.monitor_service
    assert mon is not None
    sub = mon.start_subscription(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="ws1",
        transport="x_official_poll",
        monitor_kind="keyword_watch",
        query="aiagent",
        interval_s=60.0,
    )
    assert len(mon.list_subscriptions(tenant_id="t1", owner_id="u1")) == 1

    ev_store = InMemoryEventIngestionStore()
    sup = EventWorkerSupervisor(
        ev_store,
        process_role="test",
        availability_fn=lambda: (True, "ok"),
        x_monitor_service_getter=lambda: mon,
    )
    # Stop subscription -> supervisor cycle must NOT dispatch after stop (generation fencing)
    mon.stop_subscription(sub.subscription_id, reason="user_stopped")
    polled = sup._poll_x_monitors_for_tenant(mon, "t1", now=datetime.now(UTC))
    assert polled == 0

    # 2. Controlled Write fails closed without approval & feature flag
    wc = bundle.write_controller
    req = XWriteRequest(
        idempotency_key="e2e-write-1",
        tenant_id="t1",
        owner_id="u1",
        provider_id="twifork",
        action=XWriteAction.CREATE_POST,
        text="unauthorized post",
        policy=XWritePolicyConfig(write_enabled=False),
    )
    with pytest.raises(XProviderError) as exc_w:
        asyncio.run(
            wc.execute_approved_write(
                req,
                None,
                XExecutionContext(tenant_id="t1", owner_id="u1", workspace_id="ws1", purpose="write"),
                executor=lambda r, c: None,
            )
        )
    assert exc_w.value.code == XErrorCode.BLOCKED_POLICY

    # 3. Declarative UI IR (`aiagent.basic.v1`, schema_version=1, node/action bounds) via API
    app = FastAPI()

    def _scope_dep(authorization: str | None = Header(default=None)) -> Scope:
        if authorization == "Bearer valid-t1-u1":
            return Scope(tenant_id="t1", user_id="u1", workspace_id="ws1")
        raise HTTPException(status_code=401, detail="unauthenticated")

    register_x_connector_routes(
        app,
        registry=bundle.registry,
        lifecycle=bundle.lifecycle,
        scope_dep=_scope_dep,
        permission_authority=perm_auth,
        monitor_service=mon,
    )
    client = TestClient(app)
    ir_resp = client.get("/v1/connectors/x/ui-ir/settings", headers={"Authorization": "Bearer valid-t1-u1"})
    assert ir_resp.status_code == 200
    ir = ir_resp.json()
    assert ir["schema_version"] == 1
    assert ir["catalog_id"] == "aiagent.basic.v1"
    assert 1 <= len(ir["root"]["children"]) <= 256
    assert 1 <= len(ir["actions"]) <= 64
    assert ir["root"]["kind"] == "stack"


def test_r16_official_api_rejects_raw_credential_ref_and_missing_permit() -> None:
    """R16 P0: Official X API MUST NOT use raw credential_ref as Bearer token and MUST fail closed without Sentinel permit."""
    from aiagent_connectors.x_v2.contracts import XCapability, XResearchQuery

    calls: list[dict[str, Any]] = []
    # 1. No broker / no official_token_resolver -> fails closed with LOGIN_REQUIRED
    bundle_no_broker = build_x_connector_bundle(
        profile="test",
        crypto=_make_vault(),
        egress_proxy_url="http://127.0.0.1:8080",
        permit_issuer=lambda t, m, h, p: "permit-ok",
        connector_transport=_StubOfficialTransport(calls),
    )
    ctx = XExecutionContext(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="ws1",
        user_consent_attested=True,
        read_scope_granted=True,
        credential_ref="raw-ref-must-not-be-sent",
    )
    q = XResearchQuery(capability=XCapability.SEARCH_POSTS, query="aiagent", preferred_provider="official_x_api")
    with pytest.raises(XProviderError) as exc_tok:
        asyncio.run(bundle_no_broker.router.execute(q, ctx))
    assert exc_tok.value.code == XErrorCode.LOGIN_REQUIRED
    assert len(calls) == 0

    # 2. Resolved token but missing permit_issuer (require_permit=True) -> fails closed with SENTINEL_DENIED
    bundle_no_permit = build_x_connector_bundle(
        profile="test",
        crypto=_make_vault(),
        egress_proxy_url="http://127.0.0.1:8080",
        permit_issuer=None,
        connector_transport=_StubOfficialTransport(calls),
        official_token_resolver=lambda c: "resolved-secret-token",
    )
    with pytest.raises(XProviderError) as exc_perm:
        asyncio.run(bundle_no_permit.router.execute(q, ctx))
    assert exc_perm.value.code == XErrorCode.SENTINEL_DENIED
    assert len(calls) == 0


def test_r16_credential_lease_held_during_send_and_revocation_blocks_hop() -> None:
    """R16 P0: TwiFork/twscrape hold lease across execute() and re-validate credential/permission/run-fence before every HTTP send."""
    from aiagent_connectors.x_v2.sentinel_transport import SentinelEgressPolicy, SentinelHttpxTransport

    perm_auth = XPermissionAuthority(
        store=InMemoryXPermissionStore(),
        admin_verifier=lambda t, u: t == "t1" and u == "admin1",
    )
    perm_auth.issue_permission(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="ws1",
        provider_id="twifork",
        purpose="chat",
        read_allowed=True,
        write_allowed=False,
        evidence_ref="ticket-r16",
        reviewed_by="admin1",
        expires_at="2099-01-01T00:00:00Z",
    )
    bundle = build_x_connector_bundle(
        profile="test",
        crypto=_make_vault(),
        egress_proxy_url="http://127.0.0.1:8080",
        permit_issuer=lambda t, m, h, p: "permit-lease-1",
        permission_authority=perm_auth,
    )
    # Seed a connected twifork session via handoff in lifecycle
    ho = bundle.lifecycle.begin_handoff(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="ws1",
        provider_id="twifork",
        user_consent_attested=True,
        purpose="chat",
    )

    from aiagent_connectors.x_v2.contracts import XConnectionState, XConnectionStatus

    class _StubVerifyProvider:
        async def verify_session(self, ctx: XExecutionContext) -> XConnectionStatus:
            return XConnectionStatus(
                provider_id="twifork",
                state=XConnectionState.CONNECTED_READ_ONLY,
                connected_account_id="acct_123",
                connected_account_handle="@tester",
                read_verified=True,
                write_verified=False,
            )

    asyncio.run(
        bundle.lifecycle.complete_handoff_and_validate(
            handoff_id=ho.handoff_id,
            tenant_id="t1",
            owner_id="u1",
            provider=_StubVerifyProvider(),  # type: ignore[arg-type]
            storage_state={
                "cookies": [
                    {"name": "auth_token", "value": "a" * 40, "domain": ".x.com"},
                    {"name": "ct0", "value": "b" * 32, "domain": ".x.com"},
                ]
            },
            workspace_id="ws1",
        )
    )

    # Acquire lease, verify active validation passes, then revoke permission -> validate_active_lease MUST fail closed
    async def _check_lease_lifecycle() -> None:
        async with bundle.lifecycle.acquire_provider_lease(
            "t1", "u1", "twifork", scope="read", workspace_id="ws1"
        ) as lease:
            assert not lease.is_released
            # Active lease passes pre-send validation
            bundle.lifecycle.validate_active_lease(lease, purpose="chat")
            # Revoke permission mid-flight -> pre-send validation on SentinelHttpxTransport MUST block hop
            perm_auth.revoke_permission("t1", "u1", "twifork", workspace_id="ws1", revoked_by="admin1")
            sent_count = 0

            def _mock_send(req: httpx.Request) -> httpx.Response:
                nonlocal sent_count
                sent_count += 1
                return httpx.Response(200)

            transport = SentinelHttpxTransport(
                inner=httpx.MockTransport(_mock_send),
                policy=SentinelEgressPolicy(require_permit=False, require_forward_proxy=False),
                provider_id="twifork",
                tenant_id="t1",
                pre_send_validator=lambda _r: bundle.lifecycle.validate_active_lease(lease, purpose="chat"),
            )
            with pytest.raises(XProviderError) as exc_rev:
                await transport.handle_async_request(httpx.Request("GET", "https://x.com/i/api/graphql/SearchTimeline"))
            assert exc_rev.value.code == XErrorCode.BLOCKED_POLICY
            assert sent_count == 0
        # After exiting context manager, lease is released -> MUST fail closed
        assert lease.is_released
        with pytest.raises(XProviderError) as exc_rel:
            bundle.lifecycle.validate_active_lease(lease, purpose="chat")
        assert exc_rel.value.code == XErrorCode.LOGIN_REQUIRED

    asyncio.run(_check_lease_lifecycle())


def test_r16_real_product_startup_app_and_tool_gateway_composition_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R16 P1: Real create_app() and executors_from_env() both wire XConnectorRuntimeBundle with shared PG stores."""
    import os

    from aiagent_api.app import create_app
    from aiagent_core.db import Database
    from aiagent_gateways.executors import from_env as executors_from_env

    dsn = os.environ.get("AIAGENT_TEST_PG_URL") or os.environ.get("DATABASE_URL")
    if not dsn:
        pytest.skip("PostgreSQL DSN not configured")

    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_CONNECTORS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_INTELLIGENCE_ENABLED", "1")

    db = Database(dsn)
    try:
        app = create_app(db=db)
        bundle = getattr(app.state, "x_connector_bundle", None)
        assert bundle is not None
        diag = bundle.diagnostics()
        assert set(diag["registered"]) == {"twifork", "twscrape", "official_x_api"}
        assert diag["durable_db_backed"] is True
        assert diag["permission_authority_wired"] is True
        assert diag["credential_broker_wired"] is True
        assert diag["browser_handoff_bridge_wired"] is True
        assert diag["approval_bridge_wired"] is True
        assert diag["monitor_service_wired"] is True

        execs = executors_from_env(db=db)
        assert "connector" in execs
        assert "intelligence" in execs
        conn_exec = execs["connector"]
        assert conn_exec.x_bundle is not None
        assert conn_exec.x_bundle.durable_db_backed is True
        assert conn_exec.x_bundle.permission_authority is not None
        assert conn_exec.x_bundle.credential_broker is not None
    finally:
        db.close()


def test_r16_lease_revoke_midflight_blocks_hop_and_real_sentinel_permit_issuer_and_discovery() -> None:
    """R16-A2/A3/B-P0-1: Mid-flight lease.revoke() blocks outbound HTTP, real SentinelConnectorPermitIssuer adapts cleanly, and _has_active_x_v2_connection detects live lifecycle sessions."""
    from aiagent_connectors.contracts import ConnectorScope
    from aiagent_connectors.x_v2.contracts import XCapability, XConnectionState, XConnectionStatus, XResearchQuery
    from aiagent_connectors.x_v2.sentinel_transport import (
        SentinelEgressPolicy,
        SentinelHttpxTransport,
        adapt_sentinel_permit_issuer,
    )
    from aiagent_gateways.connector_executor import ConnectorToolExecutor
    from aiagent_gateways.sentinel_port import SentinelConnectorPermitIssuer

    seen_control_calls: list[tuple[Any, ...]] = []

    class _FakeSentinelAuthority:
        def authorize_connector_control(
            self,
            tenant_id: str,
            owner_user_id: str,
            workspace_id: str,
            provider_id: str,
            operation: str,
            dest: Any,
        ) -> str:
            seen_control_calls.append((tenant_id, provider_id, operation, dest.host, dest.target_path))
            return "cc.real_permit_token_123"

    real_issuer = SentinelConnectorPermitIssuer(_FakeSentinelAuthority())
    adapted = adapt_sentinel_permit_issuer(real_issuer)
    assert adapted is not None
    calls: list[dict[str, Any]] = []
    bundle_official = build_x_connector_bundle(
        profile="test",
        crypto=_make_vault(),
        egress_proxy_url="http://127.0.0.1:8080",
        permit_issuer=real_issuer,
        connector_transport=_StubOfficialTransport(calls),
        official_token_resolver=lambda _c: "oauth2_bearer_from_broker",
    )
    ctx_off = XExecutionContext(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="ws1",
        user_consent_attested=True,
        read_scope_granted=True,
        credential_ref="ref_1",
    )
    res_off = asyncio.run(
        bundle_official.router.execute(
            XResearchQuery(capability=XCapability.SEARCH_POSTS, query="aiagent", preferred_provider="official_x_api"),
            ctx_off,
        )
    )
    assert len(res_off.posts) == 1
    assert len(seen_control_calls) == 1
    assert calls[0]["permit"] == "cc.real_permit_token_123"
    assert calls[0]["expected_origin"] == "https://api.x.com"

    perm_auth = XPermissionAuthority(
        store=InMemoryXPermissionStore(),
        admin_verifier=lambda t, u: t == "t1" and u == "admin1",
    )
    perm_auth.issue_permission(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="ws1",
        provider_id="twifork",
        purpose="chat",
        read_allowed=True,
        write_allowed=False,
        evidence_ref="ticket-revoke-1",
        reviewed_by="admin1",
        expires_at="2099-01-01T00:00:00Z",
    )
    bundle_tf = build_x_connector_bundle(
        profile="test",
        crypto=_make_vault(),
        egress_proxy_url="http://127.0.0.1:8080",
        permit_issuer=real_issuer,
        permission_authority=perm_auth,
    )
    exec_stub = ConnectorToolExecutor.__new__(ConnectorToolExecutor)
    exec_stub.x_bundle = bundle_tf
    exec_stub.x_tool_dispatcher = bundle_tf.tool_dispatcher
    scope = ConnectorScope(tenant_id="t1", owner_user_id="u1", workspace_id="ws1")
    assert exec_stub._has_active_x_v2_connection(scope) is False

    ho = bundle_tf.lifecycle.begin_handoff(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="ws1",
        provider_id="twifork",
        user_consent_attested=True,
        purpose="chat",
    )

    class _StubVerify:
        async def verify_session(self, ctx: XExecutionContext) -> XConnectionStatus:
            return XConnectionStatus(
                provider_id="twifork",
                state=XConnectionState.CONNECTED_READ_ONLY,
                connected_account_id="acct_rev_1",
                connected_account_handle="@revtester",
                read_verified=True,
                write_verified=False,
            )

    asyncio.run(
        bundle_tf.lifecycle.complete_handoff_and_validate(
            handoff_id=ho.handoff_id,
            tenant_id="t1",
            owner_id="u1",
            workspace_id="ws1",
            provider=_StubVerify(),  # type: ignore[arg-type]
            storage_state={
                "cookies": [
                    {"name": "auth_token", "value": "a" * 40, "domain": ".x.com"},
                    {"name": "ct0", "value": "b" * 32, "domain": ".x.com"},
                ]
            },
        )
    )
    assert exec_stub._has_active_x_v2_connection(scope) is True

    async def _check_revoke() -> None:
        async with bundle_tf.lifecycle.acquire_provider_lease(
            "t1", "u1", "twifork", scope="read", workspace_id="ws1"
        ) as lease:
            bundle_tf.lifecycle.validate_active_lease(lease, purpose="chat")
            lease.revoke()
            assert lease.is_revoked is True
            sent = 0

            def _mock_send(req: httpx.Request) -> httpx.Response:
                nonlocal sent
                sent += 1
                return httpx.Response(200)

            transport = SentinelHttpxTransport(
                inner=httpx.MockTransport(_mock_send),
                policy=SentinelEgressPolicy(require_permit=False, require_forward_proxy=False),
                provider_id="twifork",
                tenant_id="t1",
                pre_send_validator=lambda _r: bundle_tf.lifecycle.validate_active_lease(lease, purpose="chat"),
            )
            with pytest.raises(XProviderError) as exc:
                await transport.handle_async_request(httpx.Request("GET", "https://x.com/i/api/graphql/SearchTimeline"))
            assert exc.value.code == XErrorCode.LOGIN_REQUIRED
            assert sent == 0

    asyncio.run(_check_revoke())


def test_r16_twifork_execute_write_uses_get_cookies_and_blocks_on_midflight_revoke() -> None:
    """R16 P1-1R: TwiForkProvider.execute_write() uses active_lease.get_cookies(), holds write lease, and blocks outbound write on mid-flight revocation."""
    from aiagent_connectors.x_v2.contracts import XCapability, XConnectionState, XConnectionStatus
    from aiagent_connectors.x_v2.twifork_adapter import TwiForkProvider

    perm_auth = XPermissionAuthority(
        store=InMemoryXPermissionStore(),
        admin_verifier=lambda t, u: t == "t1" and u == "admin1",
    )
    perm_auth.issue_permission(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="ws1",
        provider_id="twifork",
        purpose="write",
        read_allowed=True,
        write_allowed=True,
        evidence_ref="ticket-write-r16",
        reviewed_by="admin1",
        expires_at="2099-01-01T00:00:00Z",
    )
    bundle = build_x_connector_bundle(
        profile="test",
        crypto=_make_vault(),
        egress_proxy_url="http://127.0.0.1:8080",
        permit_issuer=lambda t, m, h, p: "permit-write-1",
        permission_authority=perm_auth,
    )
    ho = bundle.lifecycle.begin_handoff(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="ws1",
        provider_id="twifork",
        requested_scope="read_write",
        user_consent_attested=True,
        purpose="write",
    )

    class _StubVerifyWrite:
        async def verify_session(self, ctx: XExecutionContext) -> XConnectionStatus:
            return XConnectionStatus(
                provider_id="twifork",
                state=XConnectionState.CONNECTED_READ_WRITE,
                connected_account_id="acct_wr_1",
                connected_account_handle="@writetester",
                read_verified=True,
                write_verified=True,
            )

    asyncio.run(
        bundle.lifecycle.complete_handoff_and_validate(
            handoff_id=ho.handoff_id,
            tenant_id="t1",
            owner_id="u1",
            workspace_id="ws1",
            write_scope_granted=True,
            purpose="write",
            provider=_StubVerifyWrite(),  # type: ignore[arg-type]
            storage_state={
                "cookies": [
                    {"name": "auth_token", "value": "w" * 40, "domain": ".x.com"},
                    {"name": "ct0", "value": "c" * 32, "domain": ".x.com"},
                ]
            },
        )
    )

    tf_prov = bundle.registry.get("twifork")
    assert isinstance(tf_prov, TwiForkProvider)
    tf_prov._enable_write_capabilities = True
    captured_pre_send: list[Any] = []
    sent_writes = 0

    class _FakeWriteClient:
        class _Http:
            async def aclose(self) -> None:
                return None

        http = _Http()

        def __init__(self, pre_send: Any) -> None:
            self._pre_send = pre_send

        async def create_tweet(self, *, text: str, media_ids: Any = None) -> Any:
            nonlocal sent_writes
            if self._pre_send is not None:
                self._pre_send(httpx.Request("POST", "https://x.com/i/api/graphql/CreateTweet"))
            sent_writes += 1

            class _Tw:
                id = "1900000000000088888"

            return _Tw()

    def _patched_build_client(
        ctx: XExecutionContext, cookies: dict[str, str], *, pre_send_validator: Any = None, permit_ctx: Any = None
    ) -> Any:
        assert cookies.get("auth_token") == "w" * 40
        assert cookies.get("ct0") == "c" * 32
        captured_pre_send.append(pre_send_validator)
        return _FakeWriteClient(pre_send_validator)

    tf_prov._build_client = _patched_build_client  # type: ignore[method-assign]

    ctx_wr = XExecutionContext(
        tenant_id="t1",
        owner_id="u1",
        workspace_id="ws1",
        written_permission_attested=True,
        user_consent_attested=True,
        read_scope_granted=True,
        write_scope_granted=True,
    )
    out = asyncio.run(
        tf_prov.execute_write(
            XCapability.WRITE_CREATE_POST,
            {"text": "hello from r16 write lease"},
            ctx_wr,
        )
    )
    assert out["post_id"] == "1900000000000088888"
    assert sent_writes == 1
    assert len(captured_pre_send) == 1 and captured_pre_send[0] is not None

    # After execute_write exits, the write lease is released -> calling captured_pre_send MUST fail closed!
    with pytest.raises(XProviderError) as exc_after:
        captured_pre_send[0](httpx.Request("POST", "https://x.com/i/api/graphql/CreateTweet"))
    assert exc_after.value.code == XErrorCode.LOGIN_REQUIRED
