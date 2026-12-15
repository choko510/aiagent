"""API route, RBAC/owner-isolation, and ConnectorToolExecutor tests (AI-05)."""

from __future__ import annotations

import json
from typing import Any

import pytest
from aiagent_api.app import create_app
from aiagent_connectors.adapters import make_https_json_manifest
from aiagent_connectors.contracts import ConnectorError, ConnectorScope, CredentialAccessError, RateLimitSpec
from aiagent_connectors.credentials import CredentialVaultCrypto, OAuthPkceFlowManager
from aiagent_connectors.dispatcher import HttpTransportResponse
from aiagent_connectors.service import ConnectorService
from aiagent_connectors.store import InMemoryConnectorStore
from aiagent_core.control import Claim
from aiagent_domain.canonical import sha256_bytes
from aiagent_gateways.connector_executor import ConnectorToolExecutor
from aiagent_gateways.executors import Destination, ExecutorFailed, ExecutorUnknown
from fastapi.testclient import TestClient

TENANT_ID = "01940000-0000-7000-8000-000000000001"
OWNER_A = "01940000-0000-7000-8000-000000000010"
OWNER_B = "01940000-0000-7000-8000-000000000020"
WS_A = "01940000-0000-7000-8000-000000000100"
WS_B = "01940000-0000-7000-8000-000000000200"


class _FakeAuthDb:
    """Minimal DB stub authenticating API bearer tokens for two distinct owners."""

    def __init__(self) -> None:
        self._tokens = {
            sha256_bytes(b"token-owner-a"): {
                "tenant_id": TENANT_ID,
                "user_id": OWNER_A,
                "workspace_id": WS_A,
            },
            sha256_bytes(b"token-owner-b"): {
                "tenant_id": TENANT_ID,
                "user_id": OWNER_B,
                "workspace_id": WS_B,
            },
        }

    def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        if "resolve_api_token" in sql and params:
            return self._tokens.get(params[0])
        return None


class _FakeGatewayDb:
    """Minimal DB stub supporting ConnectorToolExecutor run control + workspace lookup."""

    class _Tx:
        def __init__(self, row_task: dict[str, Any], active: bool = True) -> None:
            self._task = row_task
            self._active = active

        def __enter__(self) -> _FakeGatewayDb._Tx:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        class _Cur:
            def __init__(self, row: dict[str, Any] | None) -> None:
                self._row = row

            def fetchone(self) -> dict[str, Any] | None:
                return self._row

            def fetchall(self) -> list[dict[str, Any]]:
                return [self._row] if self._row is not None else []

        def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakeGatewayDb._Tx._Cur:
            del params
            if "to_regclass" in sql:
                return self._Cur({"exists_ok": True, "priv_ok": True})
            if "FROM agent.runs" in sql and "spec_budget_micro_usd" in sql:
                return self._Cur({"max_cost_micro_usd": 100_000, "spec_budget_micro_usd": None})
            if "FROM agent.runs" in sql:
                return self._Cur(
                    {
                        "id": "01940000-0000-7000-8000-000000000502",
                        "tenant_id": TENANT_ID,
                        "task_id": "01940000-0000-7000-8000-000000000501",
                        "workspace_id": WS_A,
                        "owner_user_id": OWNER_A,
                        "active_run_id": "01940000-0000-7000-8000-000000000502",
                        "lease_epoch": 1,
                        "lease_owner_ref": "w1",
                        "lease_valid": True,
                        "goal_revision": 1,
                        "worker_ref": "w1",
                        "restore_incarnation": 0,
                        "current_incarnation": 0,
                        "status_code": "RUNNING",
                        "cancel_requested": False,
                        "pause_requested": False,
                    }
                )
            if "FROM agent.tasks" in sql:
                return self._Cur(self._task if self._active else None)
            if "FROM agent.tenants" in sql or "FROM agent.workspaces" in sql:
                return self._Cur({"?column?": 1} if self._active else None)
            return self._Cur(None)

    def __init__(self, active: bool = True) -> None:
        self._active = active

    def tx(self, *, tenant: str | None = None) -> _Tx:
        del tenant
        return self._Tx({"workspace_id": WS_A}, active=self._active)


class _StubTransport:
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[dict[str, Any]] = []

    async def send(self, **kwargs: Any) -> HttpTransportResponse:
        self.calls.append(kwargs)
        return await self.handler(**kwargs)


def test_connector_api_routes_flag_off_lifecycle_redaction_and_owner_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.delenv("AIAGENT_CONNECTORS_ENABLED", raising=False)

    manifest = make_https_json_manifest(
        provider_id="weather_api",
        display_name="Weather Feed",
        origin="https://api.weather.example.com",
        operation_id="get_forecast",
        path_pattern="/v1/forecast",
        credential_type="api_key",
        scope="weather:read",
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        output_mapping={"items_path": "forecasts"},
    )

    async def _probe_handler(**kwargs: Any) -> HttpTransportResponse:
        assert kwargs["headers"].get("X-Api-Key") == "secret-api-key-12345"
        assert kwargs["permit"] == "api-probe-permit"
        return HttpTransportResponse(status=200, headers=(), body=b'{"forecasts":[{"temp":21}]}')

    transport = _StubTransport(_probe_handler)
    crypto = CredentialVaultCrypto({"k1": b"A" * 32}, "k1")
    store = InMemoryConnectorStore()
    svc = ConnectorService(
        store=store,
        crypto=crypto,
        transport=transport,
        static_manifests=(manifest,),
    )

    app = create_app(
        _FakeAuthDb(),  # type: ignore[arg-type]
        connector_service=svc,
        connector_permit_issuer=lambda dest: "api-probe-permit",
    )
    with TestClient(app) as client:
        hdr_a = {"Authorization": "Bearer token-owner-a"}
        hdr_b = {"Authorization": "Bearer token-owner-b"}

        # Unauthenticated request rejected.
        assert client.get("/v1/connectors/providers").status_code == 401

        # Flag off: list returns enabled=False cleanly; mutations fail closed 503.
        r_off = client.get("/v1/connectors/providers", headers=hdr_a)
        assert r_off.status_code == 200
        assert r_off.json()["enabled"] is False
        assert client.post("/v1/connectors/providers/weather_api/enable", headers=hdr_a).status_code == 503

        # Flag on: full lifecycle + secret isolation + probe + cross-owner denial + revoke.
        monkeypatch.setenv("AIAGENT_CONNECTORS_ENABLED", "1")
        r_list = client.get("/v1/connectors/providers", headers=hdr_a)
        assert r_list.status_code == 200
        assert r_list.json()["enabled"] is True
        assert r_list.json()["providers"][0]["providerId"] == "weather_api"

        staged = client.post("/v1/connectors/manifests/stage", json={"providerId": "weather_api"}, headers=hdr_a)
        assert staged.status_code == 201
        lc = staged.json()["lifecycle"]
        digest = lc["manifest_digest"]

        # Cross-owner B cannot review/touch Owner A's staged manifest.
        assert (
            client.post(
                "/v1/connectors/providers/weather_api/review",
                json={"version": "1.0.0", "approved": True, "expectedDigest": digest},
                headers=hdr_b,
            ).status_code
            == 404
        )

        rev = client.post(
            "/v1/connectors/providers/weather_api/review",
            json={"version": "1.0.0", "approved": True, "expectedDigest": digest},
            headers=hdr_a,
        )
        assert rev.status_code == 200
        rev_num = rev.json()["lifecycle"]["activation_revision"]

        act = client.post(
            "/v1/connectors/providers/weather_api/activate",
            json={"version": "1.0.0", "expectedDigest": digest, "expectedRevision": rev_num},
            headers=hdr_a,
        )
        assert act.status_code == 200
        pub = client.post(
            "/v1/connectors/providers/weather_api/publish",
            json={
                "version": "1.0.0",
                "expectedDigest": digest,
                "expectedRevision": act.json()["lifecycle"]["activation_revision"],
            },
            headers=hdr_a,
        )
        assert pub.status_code == 200
        assert pub.json()["lifecycle"]["stage"] == "published"

        # Bind secret API key: raw key MUST NOT appear in HTTP responses!
        bind = client.post(
            "/v1/connectors/providers/weather_api/credentials",
            json={
                "credentialType": "api_key",
                "apiKey": "secret-api-key-12345",
                "headerName": "X-Api-Key",
                "headerPrefix": "",
                "grantedScopes": ["weather:read"],
            },
            headers=hdr_a,
        )
        assert bind.status_code == 201
        assert "secret-api-key-12345" not in bind.text
        assert bind.json()["connection"]["credential_ref"].startswith("cred_")

        status_a = client.get("/v1/connectors/providers/weather_api", headers=hdr_a)
        assert status_a.status_code == 200
        assert "secret-api-key-12345" not in status_a.text
        assert status_a.json()["provider"]["eligibility"] == "ready"

        # Cross-owner B cannot see Owner A's credential status!
        status_b = client.get("/v1/connectors/providers/weather_api", headers=hdr_b)
        assert status_b.status_code == 200
        assert status_b.json()["provider"]["connection"]["status"] == "disconnected"
        assert status_b.json()["provider"]["connection"]["credentialRef"] is None

        # Live health probe exercises Sentinel permit + transport.
        probe = client.post("/v1/connectors/providers/weather_api/test", json={}, headers=hdr_a)
        assert probe.status_code == 200
        assert probe.json()["ok"] is True

        # Disable and revoke.
        assert client.post("/v1/connectors/providers/weather_api/disable", headers=hdr_a).status_code == 200
        assert client.post("/v1/connectors/providers/weather_api/revoke", json={}, headers=hdr_a).status_code == 200
        after_revoke = client.get("/v1/connectors/providers/weather_api", headers=hdr_a).json()["provider"]
        assert after_revoke["eligibility"] == "auth_revoked"
        assert after_revoke["connection"]["status"] == "revoked"
        # Revoked connector cannot simply be re-enabled without fresh credentials.
        assert client.post("/v1/connectors/providers/weather_api/enable", headers=hdr_a).status_code == 409


@pytest.mark.asyncio
async def test_connector_tool_executor_timeout_size_limit_and_unknown_outcome(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_CONNECTORS_ENABLED", "1")

    scope = ConnectorScope(tenant_id=TENANT_ID, owner_user_id=OWNER_A, workspace_id=WS_A)
    claim = Claim(
        tenant_id=TENANT_ID,
        owner_user_id=OWNER_A,
        task_id="01940000-0000-7000-8000-000000000501",
        run_id="01940000-0000-7000-8000-000000000502",
        lease_epoch=1,
        goal_revision=1,
        worker_ref="w1",
        restore_incarnation=0,
    )

    m = make_https_json_manifest(
        provider_id="exec_feed",
        display_name="Exec Feed",
        origin="https://api.feed.example.com",
        operation_id="fetch_items",
        path_pattern="/items",
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        output_mapping={"items_path": "items"},
        max_items=2,
        rate_limit=RateLimitSpec(max_retries=0),
    )

    mode = "ok"

    async def _send_handler(**kwargs: Any) -> HttpTransportResponse:
        del kwargs
        if mode == "post_send_timeout":
            raise ConnectorError("PROXY_TIMEOUT", "post-send timeout", http_status=504, retryable=False, post_send=True)
        return HttpTransportResponse(
            status=200,
            headers=(),
            body=json.dumps({"items": [{"id": 1}, {"id": 2}, {"id": 3}]}).encode("utf-8"),
        )

    store = InMemoryConnectorStore()
    svc = ConnectorService(store=store, transport=_StubTransport(_send_handler), static_manifests=(m,))
    svc.publish_staged_manifest(scope, "exec_feed", reviewer_id="sec-admin")

    executor = ConnectorToolExecutor(_FakeGatewayDb(), service=svc, store=store, static_manifests=(m,))  # type: ignore[arg-type]

    # destination_for_tool binds exact scheme/host/port/method/target_path.
    args = {"providerId": "exec_feed", "operationId": "fetch_items", "arguments": {}}
    dest = executor.destination_for_tool("connector_invoke_readonly", args, claim=claim)
    assert dest is not None
    assert dest.scheme == "https"
    assert dest.host == "api.feed.example.com"
    assert dest.method == "GET"
    assert dest.target_path == "/items"

    async def _hop_issuer(hop_dest: Destination) -> str:
        assert hop_dest.host == "api.feed.example.com"
        return "hop-permit-1"

    executor.context["eff-1"] = {
        "tenant_id": TENANT_ID,
        "owner_user_id": OWNER_A,
        "task_id": claim.task_id,
        "run_id": claim.run_id,
        "intent_id": "01940000-0000-7000-8000-000000000503",
        "attempt_id": "01940000-0000-7000-8000-000000000504",
        "lease_epoch": 1,
        "goal_revision": 1,
        "worker_ref": "w1",
        "restore_incarnation": 0,
        "permit_issuer": _hop_issuer,
    }

    # max_items=2 cleanly truncates and sets status=partial.
    out = await executor.execute("eff-1", args, "init-permit-1")
    assert out["status"] == "partial"
    assert len(out["items"]) == 2
    assert out["pagination_coverage"]["truncated_reason"] == "MAX_ITEMS_REACHED"

    # Post-send transport timeout raises ExecutorUnknown (ledger UNKNOWN, never blindly retried).
    mode = "post_send_timeout"
    with pytest.raises(ExecutorUnknown, match="PROXY_TIMEOUT"):
        await executor.execute("eff-1", args, "init-permit-2")

    # Missing gateway context fails closed.
    with pytest.raises(ExecutorFailed, match="UNATTESTED_EXECUTION"):
        await executor.execute("eff-missing", args, "init-permit-3")


def test_con01_unwired_permit_issuer_and_con02_oauth_state_key_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_CONNECTORS_ENABLED", "1")
    monkeypatch.delenv("AIAGENT_CONNECTOR_OAUTH_STATE_KEY", raising=False)

    crypto = CredentialVaultCrypto({"k1": b"A" * 32}, "k1")
    store = InMemoryConnectorStore()
    from aiagent_connectors.credentials import VaultConnectorCredentialBroker

    broker = VaultConnectorCredentialBroker(store, crypto)
    # CON-02: Development/production fail closed without AIAGENT_CONNECTOR_OAUTH_STATE_KEY.
    with pytest.raises(CredentialAccessError, match="AIAGENT_CONNECTOR_OAUTH_STATE_KEY"):
        OAuthPkceFlowManager(store, crypto, broker)

    monkeypatch.setenv("AIAGENT_CONNECTOR_OAUTH_STATE_KEY", "77" * 32)
    oauth_ok = OAuthPkceFlowManager(store, crypto, broker)
    assert oauth_ok is not None

    # CON-01: Unwired permit issuer reports oauthEnabled=False and returns 503 on callback/test.
    svc = ConnectorService(store=store, crypto=crypto)
    app = create_app(_FakeAuthDb(), connector_service=svc, connector_permit_issuer=None)  # type: ignore[arg-type]
    with TestClient(app) as client:
        hdr_a = {"Authorization": "Bearer token-owner-a"}
        r_prov = client.get("/v1/connectors/providers", headers=hdr_a)
        assert r_prov.status_code == 200
        assert r_prov.json()["oauthEnabled"] is False
        assert r_prov.json()["oauthDisabledReason"] == "PERMIT_ISSUER_UNWIRED"

        r_start = client.post(
            "/v1/connectors/providers/github/oauth/start",
            headers=hdr_a,
            json={"redirectUri": "https://app.local/cb"},
        )
        assert r_start.status_code == 503
        assert r_start.json()["detail"]["reason"] == "PERMIT_ISSUER_UNWIRED"

        r_cb = client.post(
            "/v1/connectors/providers/github/oauth/callback",
            headers=hdr_a,
            json={"state": "s", "code": "c", "redirectUri": "https://app.local/cb"},
        )
        assert r_cb.status_code == 503
        assert r_cb.json()["detail"]["reason"] == "PERMIT_ISSUER_UNWIRED"

        r_test = client.post("/v1/connectors/providers/github/test", headers=hdr_a, json={})
        assert r_test.status_code == 503
        assert r_test.json()["detail"]["reason"] == "PERMIT_ISSUER_UNWIRED"
