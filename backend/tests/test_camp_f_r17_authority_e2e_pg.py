"""CAMP-F / R17 — Final Authority & Accounting Hotfix Real PG15 + Real Rust/WASM Chromium E2E Suite.

Covers:
- R17-01: OAuth Pre-Credential vs Post-Credential Production Admission + OAuth Token Endpoint Quota/Cooldown/Budget
- R17-02: MCP Product Write Authority via normal ToolGateway.submit_mcp + PostgresMcpWriteContractResolver + agent.side_effect_records
- R17-03: Commercial Quota & Cost Precision + Server Credential Pool + CAMP-A Root Run Budget
- R17-04: Unified Atomic Privacy Erasure + Concurrency Conservation + Legal Hold + Restore + Multi-Tenant Shared Pool
- R17-05: Real client-app-web Rust/WASM Bundle OAuth E2E in Chromium (start -> popup -> callback -> console refresh + negative cases)
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import pytest
import uvicorn
from aiagent_connectors.adapters import BUILTIN_ADAPTERS
from aiagent_connectors.contracts import (
    ComplianceSpec,
    ConnectorError,
    ConnectorExecutionContext,
    ConnectorManifest,
    ConnectorOperationSpec,
    ConnectorScope,
    OAuthProviderConfig,
    RateLimitSpec,
    canonical_request_digest,
)
from aiagent_connectors.credentials import CredentialVaultCrypto, OAuthClientConfig, SecretMaterial
from aiagent_connectors.dispatcher import ConnectorEgressTransport, HttpTransportResponse
from aiagent_connectors.hotel_provider import AMADEUS_HOTEL_MANIFEST
from aiagent_connectors.keepa_provider import KEEPA_MANIFEST, KeepaConnectorAdapter
from aiagent_connectors.quota import (
    ConnectorQuotaPolicy,
    InMemoryConnectorQuotaLedger,
    PostgresConnectorQuotaLedger,
    QuotaError,
    QuotaExceededError,
    QuotaPolicyError,
)
from aiagent_connectors.service import ConnectorService
from aiagent_connectors.store import PostgresConnectorStore
from aiagent_core import control
from aiagent_core.commands import Scope
from aiagent_core.db import Database
from aiagent_core.privacy import PrivacyService
from aiagent_domain import sha256_hex, uuid7
from aiagent_gateways.executors import ExecutorFailed
from aiagent_gateways.mcp_authority import PostgresMcpAuthority, RunAdmission, SnapshotKey
from aiagent_gateways.mcp_executor import McpToolExecutor, PostgresMcpWriteContractResolver, mcp_from_env
from aiagent_gateways.tool_gateway import ToolGateway
from aiagent_mcp_adapter.canonical import digest as mcp_digest
from aiagent_mcp_adapter.config import AdapterLimits, ProviderConfig
from aiagent_mcp_adapter.contracts import NormalizedResult, RegistrySnapshot, ToolEntry, compute_surface_digest
from aiagent_mcp_adapter.registry_snapshot import SnapshotStore
from aiagent_mcp_adapter.schema_validation import compile_schema
from aiagent_mcp_adapter.telemetry import InMemoryTelemetry
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse

PG_DSN = os.environ.get(
    "AIAGENT_TEST_DATABASE_URL",
    os.environ.get("DATABASE_URL", "postgresql://postgres@127.0.0.1:55432/aiagent_test"),
)
TEST_KEK = "11" * 32
RUST_WEB_DIST = Path(os.environ.get("AIAGENT_RUST_WEB_DIST", "/tmp/rust-web-dist"))


def _pg_available() -> bool:
    try:
        db = Database(PG_DSN)
        try:
            with db.tx() as c:
                c.execute("SELECT 1").fetchone()
            return True
        finally:
            db.close()
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _pg_available(), reason="PostgreSQL 15+ test database unavailable")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _test_crypto() -> CredentialVaultCrypto:
    return CredentialVaultCrypto(active_key_id="v1", keys={"v1": bytes.fromhex(TEST_KEK)})


def _seed_tenant_workspace(db: Database) -> ConnectorScope:
    tid = str(uuid7())
    uid = str(uuid7())
    wid = str(uuid7())
    with db.tx() as c:
        c.execute("INSERT INTO agent.tenants (id) VALUES (%s)", (tid,))
        c.execute("INSERT INTO agent.users (id) VALUES (%s)", (uid,))
        c.execute(
            "INSERT INTO agent.tenant_memberships (tenant_id, user_id, role_code) VALUES (%s, %s, 'admin')",
            (tid, uid),
        )
        c.execute(
            "INSERT INTO agent.workspaces (tenant_id, id, owner_user_id) VALUES (%s, %s, %s)",
            (tid, wid, uid),
        )
    return ConnectorScope(tenant_id=tid, owner_user_id=uid, workspace_id=wid)


class _LocalHttpTransport:
    """Real HTTP transport to local test fixture servers."""

    def __init__(self, *, fail_pre_send: bool = False, fail_post_send: bool = False) -> None:
        self.fail_pre_send = fail_pre_send
        self.fail_post_send = fail_post_send
        self.calls: list[dict[str, Any]] = []

    async def send(
        self,
        *,
        method: str,
        target_url: str,
        host_header: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout_s: float,
        max_response_bytes: int,
        permit: str,
        expected_origin: str,
        allow_insecure_for_tests: bool = False,
    ) -> HttpTransportResponse:
        del host_header, max_response_bytes, permit, expected_origin, allow_insecure_for_tests
        if self.fail_pre_send:
            raise ConnectorError(
                "EGRESS_CONNECT_FAILED", "simulated pre-send failure", retryable=False, post_send=False
            )
        self.calls.append({"method": method, "url": target_url})
        if self.fail_post_send:
            raise ConnectorError(
                "EGRESS_READ_TIMEOUT", "simulated post-send ambiguous timeout", retryable=False, post_send=True
            )
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            r = await client.request(method, target_url, headers=headers, content=body)
            return HttpTransportResponse(
                status=r.status_code,
                headers=tuple(r.headers.items()),
                body=r.content,
            )


def _seed_task_run(
    db: Database,
    scope: ConnectorScope,
    *,
    max_cost_micro_usd: int | None = None,
    lease_epoch: int = 1,
    goal_revision: int = 1,
) -> tuple[str, str]:
    task_id = str(uuid7())
    run_id = str(uuid7())
    with db.tx(tenant=scope.tenant_id) as c:
        c.execute(
            "INSERT INTO agent.tasks (id, tenant_id, workspace_id, owner_user_id, goal_revision, status_code) "
            "VALUES (%s, %s, %s, %s, %s, 'RUNNING')",
            (task_id, scope.tenant_id, scope.workspace_id, scope.owner_user_id, goal_revision),
        )
        c.execute(
            "INSERT INTO agent.task_goal_revisions (tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id) "
            "VALUES (%s, %s, %s, 'camp-f r17', %s, %s)",
            (scope.tenant_id, task_id, goal_revision, "0" * 64, scope.owner_user_id),
        )
        c.execute(
            "INSERT INTO agent.runs "
            "(id, task_id, tenant_id, attempt_no, input_goal_revision, status_code, lease_epoch, "
            "lease_owner_ref, lease_expires_at, max_cost_micro_usd) "
            "VALUES (%s, %s, %s, 1, %s, 'RUNNING', %s, 'worker-r17', clock_timestamp() + interval '10 minutes', %s)",
            (run_id, task_id, scope.tenant_id, goal_revision, lease_epoch, max_cost_micro_usd),
        )
        c.execute(
            "UPDATE agent.tasks SET active_run_id = %s WHERE tenant_id = %s AND id = %s",
            (run_id, scope.tenant_id, task_id),
        )
    return task_id, run_id


def _make_local_manifest(base: ConnectorManifest, origin: str) -> ConnectorManifest:
    data = base.model_dump(exclude={"release_digest"})
    data["origin"] = origin
    data["allowed_origins"] = [origin]
    data["allow_insecure_for_tests"] = True
    if data.get("oauth_config"):
        data["oauth_config"]["allow_insecure_for_tests"] = True
        data["oauth_config"]["token_url"] = f"{origin}/oauth/token"
        data["oauth_config"]["authorization_url"] = f"{origin}/oauth/authorize"
    return ConnectorManifest.model_validate(data)


class _LocalHttpTransport(ConnectorEgressTransport):
    def __init__(
        self,
        *,
        fail_pre_send_paths: set[str] | None = None,
        fail_post_send_paths: set[str] | None = None,
    ) -> None:
        self.fail_pre_send_paths = fail_pre_send_paths or set()
        self.fail_post_send_paths = fail_post_send_paths or set()

    async def send(
        self,
        *,
        method: str,
        target_url: str,
        host_header: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout_s: float,
        max_response_bytes: int,
        permit: str,
        expected_origin: str,
        allow_insecure_for_tests: bool = False,
    ) -> HttpTransportResponse:
        del host_header, max_response_bytes, expected_origin, allow_insecure_for_tests
        if not permit:
            raise ConnectorError("PERMIT_REQUIRED", "permit missing", http_status=403)
        path = urlsplit(target_url).path
        if path in self.fail_pre_send_paths:
            raise ConnectorError("PROXY_CONNECT_FAILED", "pre-send dial failure", http_status=503, post_send=False)
        if path in self.fail_post_send_paths:
            raise ConnectorError("PROXY_TIMEOUT", "post-send ambiguous timeout", http_status=504, post_send=True)
        async with httpx.AsyncClient(timeout=timeout_s, follow_redirects=False) as client:
            r = await client.request(method, target_url, headers=headers, content=body)
        return HttpTransportResponse(status=r.status_code, headers=tuple(r.headers.items()), body=r.content)


# =============================================================================
# R17-01: OAuth Pre-Credential Admission & OAuth Token Endpoint Quota/Cooldown
# =============================================================================


@pytest.mark.asyncio
async def test_r17_01_oauth_admission_and_quota_pg15() -> None:
    """Zero OAuth token calls on pre-credential gate denial; OAuth refresh/401/429/pre-post failure wired to PG15 quota."""
    token_hits: list[str] = []
    api_hits: list[str] = []
    state = {"token_status": 200, "api_status_once": 200, "token_seq": 0}

    class _OAuthApiHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/oauth/token":
                token_hits.append(self.path)
                if state["token_status"] == 429:
                    self.send_response(429)
                    self.send_header("Retry-After", "45")
                    self.end_headers()
                    self.wfile.write(b'{"error":"too_many_requests"}')
                    return
                state["token_seq"] += 1
                body = json.dumps(
                    {
                        "access_token": f"tok-r17-{state['token_seq']}",
                        "refresh_token": f"ref-r17-{state['token_seq']}",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": "amadeus:hotel:read",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            api_hits.append(self.path)
            if state["api_status_once"] == 401:
                state["api_status_once"] = 200
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return
            body = json.dumps({"data": [{"hotelId": "TYO001", "name": "Osaka Test Hotel"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    server = HTTPServer(("127.0.0.1", 0), _OAuthApiHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{port}"

    db = Database(PG_DSN)
    try:
        scope = _seed_tenant_workspace(db)
        crypto = _test_crypto()
        local_amadeus_base = _make_local_manifest(AMADEUS_HOTEL_MANIFEST, origin)
        local_amadeus_dict = local_amadeus_base.model_dump(exclude={"release_digest"})
        local_amadeus_dict["oauth_config"] = {
            "authorization_url": f"{origin}/oauth/authorize",
            "token_url": f"{origin}/oauth/token",
            "allowed_scopes": ["amadeus:hotel:read"],
            "allowed_redirect_uris": [f"{origin}/cb"],
            "grant_type": "client_credentials",
            "allow_insecure_for_tests": True,
        }
        local_amadeus = ConnectorManifest.model_validate(local_amadeus_dict)
        expired_iso = (datetime.now(UTC) - timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        amadeus_policy = ConnectorQuotaPolicy(
            provider_id="hotel_research",
            operation_id="list_hotels_by_city",
            window_seconds=60,
            max_calls=20,
            max_units=200,
            max_cost_micro_usd=100_000,
            billing_tier="commercial",
            cost_per_call_micro_usd=1_000,
            cost_per_unit_micro_usd=0,
            contract_ceiling_known=True,
        )
        prod_env = {
            "AIAGENT_PROFILE": "production",
            "AIAGENT_CONNECTORS_ENABLED": "1",
            "AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS": "hotel_research",
            "AIAGENT_CONNECTOR_KEY": TEST_KEK,
            "AIAGENT_CONNECTOR_OAUTH_STATE_KEY": "44" * 32,
            "AIAGENT_EGRESS_PROXY": "http://127.0.0.1:8888",
        }
        args = {"cityCode": "OSA"}
        ctx = ConnectorExecutionContext(
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            workspace_id=scope.workspace_id,
            task_id=str(uuid7()),
            run_id=str(uuid7()),
            intent_id=str(uuid7()),
            attempt_id=str(uuid7()),
            lease_epoch=1,
            goal_revision=1,
            request_sha256=canonical_request_digest("hotel_research", "list_hotels_by_city", args),
            deadline_epoch_s=time.time() + 15.0,
        )

        # Seed manifest and EXPIRED client_credentials credential (would trigger OAuth refresh if pre-gate didn't block)
        base_svc = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_amadeus,),
            adapters=dict(BUILTIN_ADAPTERS),
            quota_policies={("hotel_research", "list_hotels_by_city"): amadeus_policy},
            oauth_clients={"hotel_research": OAuthClientConfig(client_id="cid", _client_secret="csec")},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        base_svc.publish_staged_manifest(scope, local_amadeus, reviewer_id="admin-1", tos_approved=True)
        base_svc.bind_credential(
            scope,
            provider_id="hotel_research",
            material=SecretMaterial(
                credential_type="oauth2",
                _access_token="expired-tok",
                _refresh_token="ref-init",
                client_id="cid",
                _client_secret="csec",
            ),
            granted_scopes=("amadeus:hotel:read",),
            expires_at=expired_iso,
        )

        # 1a. Missing durable ledger (InMemory) -> 0 OAuth calls!
        svc_inmem = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_amadeus,),
            adapters=dict(BUILTIN_ADAPTERS),
            quota_ledger=InMemoryConnectorQuotaLedger(),
            quota_policies={("hotel_research", "list_hotels_by_city"): amadeus_policy},
            oauth_clients={"hotel_research": OAuthClientConfig(client_id="cid", _client_secret="csec")},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        with pytest.raises(ConnectorError) as exc_inmem:
            await svc_inmem.invoke_readonly(
                scope,
                ctx,
                provider_id="hotel_research",
                operation_id="list_hotels_by_city",
                arguments=args,
                permit_issuer=lambda _d: "p1",
            )
        assert exc_inmem.value.code == "DURABLE_QUOTA_REQUIRED"
        assert len(token_hits) == 0

        # 1b. Missing quota policy for commercial provider -> 0 OAuth calls!
        svc_nopol = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_amadeus,),
            adapters=dict(BUILTIN_ADAPTERS),
            oauth_clients={"hotel_research": OAuthClientConfig(client_id="cid", _client_secret="csec")},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        with pytest.raises(ConnectorError) as exc_nopol:
            await svc_nopol.invoke_readonly(
                scope,
                ctx,
                provider_id="hotel_research",
                operation_id="list_hotels_by_city",
                arguments=args,
                permit_issuer=lambda _d: "p2",
            )
        assert exc_nopol.value.code == "QUOTA_POLICY_UNCONFIGURED"
        assert len(token_hits) == 0

        # 1c. Unallowlisted provider in production -> 0 OAuth calls!
        svc_unallow = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_amadeus,),
            adapters=dict(BUILTIN_ADAPTERS),
            quota_policies={("hotel_research", "list_hotels_by_city"): amadeus_policy},
            oauth_clients={"hotel_research": OAuthClientConfig(client_id="cid", _client_secret="csec")},
            allow_insecure_for_tests=True,
            profile="production",
            env={**prod_env, "AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS": "amazon_keepa"},
        )
        with pytest.raises(ConnectorError) as exc_unallow:
            await svc_unallow.invoke_readonly(
                scope,
                ctx,
                provider_id="hotel_research",
                operation_id="list_hotels_by_city",
                arguments=args,
                permit_issuer=lambda _d: "p3",
            )
        assert exc_unallow.value.code == "CONNECTOR_PRODUCTION_GATE_UNMET"
        assert len(token_hits) == 0

        # 1d. Expired compliance -> 0 OAuth calls!
        expired_comp_manifest = local_amadeus.model_copy(
            update={
                "compliance": local_amadeus.compliance.model_copy(
                    update={"reviewed_at": "2019-01-01T00:00:00Z", "expires_at": "2020-01-01T00:00:00Z"}
                ),
                "release_digest": "",
            }
        )
        expired_comp_manifest = ConnectorManifest.model_validate(
            expired_comp_manifest.model_dump(exclude={"release_digest"})
        )
        scope_exp = _seed_tenant_workspace(db)
        svc_exp_comp = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_amadeus,),
            adapters=dict(BUILTIN_ADAPTERS),
            quota_policies={("hotel_research", "list_hotels_by_city"): amadeus_policy},
            oauth_clients={"hotel_research": OAuthClientConfig(client_id="cid", _client_secret="csec")},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        svc_exp_comp.publish_staged_manifest(scope_exp, local_amadeus, reviewer_id="admin-1", tos_approved=True)
        with db.tx(tenant=scope_exp.tenant_id) as c:
            c.execute(
                "UPDATE agent.connector_manifests SET manifest_json = %s::jsonb, manifest_digest = %s, compliance_expires_at = '2020-01-01T00:00:00Z'::timestamptz "
                "WHERE tenant_id = %s AND provider_id = 'hotel_research'",
                (expired_comp_manifest.model_dump_json(), expired_comp_manifest.release_digest, scope_exp.tenant_id),
            )
        svc_exp_comp.bind_credential(
            scope_exp,
            provider_id="hotel_research",
            material=SecretMaterial(
                credential_type="oauth2",
                _access_token="expired-tok",
                _refresh_token="ref-init",
                client_id="cid",
                _client_secret="csec",
            ),
            granted_scopes=("amadeus:hotel:read",),
            expires_at=expired_iso,
        )
        ctx_exp = ctx.model_copy(
            update={
                "tenant_id": scope_exp.tenant_id,
                "owner_user_id": scope_exp.owner_user_id,
                "workspace_id": scope_exp.workspace_id,
            }
        )
        with pytest.raises(ConnectorError) as exc_exp_comp:
            await svc_exp_comp.invoke_readonly(
                scope_exp,
                ctx_exp,
                provider_id="hotel_research",
                operation_id="list_hotels_by_city",
                arguments=args,
                permit_issuer=lambda _d: "p4",
            )
        assert exc_exp_comp.value.code in ("TOU_EXPIRED", "CONNECTOR_PRODUCTION_GATE_UNMET")
        assert len(token_hits) == 0

        # 2. Valid production call with expired token -> triggers OAuth refresh + API call, BOTH accounted in PG15!
        obs = await base_svc.invoke_readonly(
            scope,
            ctx,
            provider_id="hotel_research",
            operation_id="list_hotels_by_city",
            arguments=args,
            permit_issuer=lambda _d: "p5",
            refresh_permit_issuer=lambda _d: "p5-ref",
        )
        assert obs.status == "ok", f"unexpected obs: status={obs.status} err={obs.error_code} cond={obs.conditions}"
        assert len(token_hits) == 1
        assert len(api_hits) == 1
        with db.tx(tenant=scope.tenant_id) as c:
            settled_rows = c.execute(
                "SELECT state, settled_calls, settled_cost_micro_usd FROM agent.connector_quota_reservations "
                "WHERE tenant_id=%s AND provider_id='hotel_research' ORDER BY created_at ASC",
                (scope.tenant_id,),
            ).fetchall()
        assert len(settled_rows) == 2  # 1 for OAuth token refresh + 1 for API call
        assert all(r["state"] == "SETTLED" and int(r["settled_cost_micro_usd"]) == 1000 for r in settled_rows)

        # 3. 401 re-auth triggers another quota-accounted OAuth token refresh
        state["api_status_once"] = 401
        obs_reauth = await base_svc.invoke_readonly(
            scope,
            ctx,
            provider_id="hotel_research",
            operation_id="list_hotels_by_city",
            arguments=args,
            permit_issuer=lambda _d: "p6",
            refresh_permit_issuer=lambda _d: "p6-ref",
        )
        assert obs_reauth.status == "ok"
        assert len(token_hits) == 2

        # 4. Pre-send failure on OAuth token endpoint -> RELEASED; Post-send failure -> UNKNOWN_CONSUMED
        conn_now = base_svc.store.get_connection(scope, "hotel_research")
        assert conn_now is not None and conn_now.credential_ref is not None
        cur_cred = base_svc.broker.inspect_status(
            scope,
            conn_now.credential_ref,
            provider_id="hotel_research",
            bound_origin=local_amadeus.origin,
            required_scope="amadeus:hotel:read",
            credential_type="oauth2",
        )
        svc_pre_oauth = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(fail_pre_send_paths={"/oauth/token"}),
            static_manifests=(local_amadeus,),
            adapters=dict(BUILTIN_ADAPTERS),
            quota_policies={("hotel_research", "list_hotels_by_city"): amadeus_policy},
            oauth_clients={"hotel_research": OAuthClientConfig(client_id="cid", _client_secret="csec")},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        r_pre = await svc_pre_oauth.dispatcher._refresh_oauth_via_egress(
            scope=scope,
            manifest=local_amadeus,
            credential_ref=conn_now.credential_ref,
            expected_version=cur_cred.secret_version,
            permit_issuer=lambda _d: "p7-ref",
            quota_policy=amadeus_policy,
        )
        assert r_pre.available is False
        with db.tx(tenant=scope.tenant_id) as c:
            last_pre = c.execute(
                "SELECT state FROM agent.connector_quota_reservations WHERE tenant_id=%s ORDER BY created_at DESC LIMIT 1",
                (scope.tenant_id,),
            ).fetchone()
        assert last_pre["state"] == "RELEASED"

        svc_post_oauth = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(fail_post_send_paths={"/oauth/token"}),
            static_manifests=(local_amadeus,),
            adapters=dict(BUILTIN_ADAPTERS),
            quota_policies={("hotel_research", "list_hotels_by_city"): amadeus_policy},
            oauth_clients={"hotel_research": OAuthClientConfig(client_id="cid", _client_secret="csec")},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        r_post = await svc_post_oauth.dispatcher._refresh_oauth_via_egress(
            scope=scope,
            manifest=local_amadeus,
            credential_ref=conn_now.credential_ref,
            expected_version=cur_cred.secret_version,
            permit_issuer=lambda _d: "p8-ref",
            quota_policy=amadeus_policy,
        )
        assert r_post.available is False
        with db.tx(tenant=scope.tenant_id) as c:
            last_post = c.execute(
                "SELECT state FROM agent.connector_quota_reservations WHERE tenant_id=%s ORDER BY created_at DESC LIMIT 1",
                (scope.tenant_id,),
            ).fetchone()
        assert last_post["state"] == "UNKNOWN_CONSUMED"

        # 5. OAuth 429 persists cooldown across worker restart -> 0 outbound OAuth calls on retry!
        # Re-bind credential cleanly after r_post post-send failure left previous version in uncertain state.
        base_svc.bind_credential(
            scope,
            provider_id="hotel_research",
            material=SecretMaterial(
                credential_type="oauth2",
                _access_token="expired-tok-step5",
                _refresh_token="ref-step5",
                client_id="cid",
                _client_secret="csec",
            ),
            granted_scopes=("amadeus:hotel:read",),
            expires_at=expired_iso,
        )
        conn_now = base_svc.store.get_connection(scope, "hotel_research")
        assert conn_now is not None and conn_now.credential_ref is not None
        cur_cred_step5 = base_svc.broker.inspect_status(
            scope,
            conn_now.credential_ref,
            provider_id="hotel_research",
            bound_origin=local_amadeus.origin,
            required_scope="amadeus:hotel:read",
            credential_type="oauth2",
        )
        cur_secret_ver = cur_cred_step5.secret_version
        state["token_status"] = 429
        hits_before_429 = len(token_hits)
        r_429 = await base_svc.dispatcher._refresh_oauth_via_egress(
            scope=scope,
            manifest=local_amadeus,
            credential_ref=conn_now.credential_ref,
            expected_version=cur_secret_ver,
            permit_issuer=lambda _d: "p9-ref",
            quota_policy=amadeus_policy,
        )
        assert r_429.available is False
        assert len(token_hits) == hits_before_429 + 1

        # Fresh worker after restart: cooldown blocks with 0 outbound OAuth calls!
        state["token_status"] = 200
        svc_restarted = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_amadeus,),
            adapters=dict(BUILTIN_ADAPTERS),
            quota_policies={("hotel_research", "list_hotels_by_city"): amadeus_policy},
            oauth_clients={"hotel_research": OAuthClientConfig(client_id="cid", _client_secret="csec")},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        r_cool = await svc_restarted.dispatcher._refresh_oauth_via_egress(
            scope=scope,
            manifest=local_amadeus,
            credential_ref=conn_now.credential_ref,
            expected_version=cur_secret_ver,
            permit_issuer=lambda _d: "p10-ref",
            quota_policy=amadeus_policy,
        )
        assert r_cool.available is False
        assert r_cool.reason_code == "QUOTA_COOLDOWN_ACTIVE"
        assert len(token_hits) == hits_before_429 + 1  # ZERO new OAuth calls!

        # 6. DB failure on quota ledger during OAuth refresh -> fail-closed with 0 outbound calls
        class _BrokenLedger(PostgresConnectorQuotaLedger):
            def reserve(self, **kwargs: Any) -> Any:
                del kwargs
                raise RuntimeError("pg_connection_lost")

        svc_db_fail = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_amadeus,),
            adapters=dict(BUILTIN_ADAPTERS),
            quota_ledger=_BrokenLedger(db),
            quota_policies={("hotel_research", "list_hotels_by_city"): amadeus_policy},
            oauth_clients={"hotel_research": OAuthClientConfig(client_id="cid", _client_secret="csec")},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        r_dbfail = await svc_db_fail.dispatcher._refresh_oauth_via_egress(
            scope=scope,
            manifest=local_amadeus,
            credential_ref=conn_now.credential_ref,
            expected_version=cur_secret_ver,
            permit_issuer=lambda _d: "p11-ref",
            quota_policy=amadeus_policy,
        )
        assert r_dbfail.available is False
        assert r_dbfail.reason_code == "QUOTA_LEDGER_UNAVAILABLE"
        assert len(token_hits) == hits_before_429 + 1
    finally:
        server.shutdown()
        db.close()


# =============================================================================
# R17-02: MCP Product Write Authority via Normal ToolGateway.submit_mcp
# =============================================================================


@pytest.mark.asyncio
async def test_r17_02_mcp_product_write_authority_tool_gateway_pg15(monkeypatch: pytest.MonkeyPatch) -> None:
    """Product E2E through normal ToolGateway.submit_mcp + PostgresMcpWriteContractResolver + agent.side_effect_records."""
    send_count = {"calls": 0}

    class _FakeSession:
        async def call_tool(self, name: str, args: dict[str, Any], timeout_s: float) -> Any:
            del name, args, timeout_s
            send_count["calls"] += 1
            return {
                "content": [{"type": "text", "text": "draft created"}],
                "structuredContent": {"receiptId": f"rcpt-{send_count['calls']}", "committed": True},
                "isError": False,
            }

    class _FakeSessionMgr:
        def is_revoked(self, provider_id: str) -> bool:
            del provider_id
            return False

        def call_slot(self, provider_id: str, *, deadline_epoch_s: float) -> Any:
            del provider_id, deadline_epoch_s

            class _Ctx:
                async def __aenter__(self) -> None:
                    return None

                async def __aexit__(self, *a: Any) -> None:
                    return None

            return _Ctx()

        def session(
            self,
            provider: ProviderConfig,
            *,
            before_effect_send: Any = None,
            before_open: Any = None,
            **kwargs: Any,
        ) -> Any:
            del provider, kwargs

            class _SessCtx:
                async def __aenter__(self) -> _FakeSession:
                    if before_open is not None:
                        await before_open()
                    if before_effect_send is not None:
                        await before_effect_send()
                    return _FakeSession()

                async def __aexit__(self, *a: Any) -> None:
                    return None

            return _SessCtx()

    db = Database(PG_DSN)
    try:
        scope = _seed_tenant_workspace(db)
        task_id, run_id = _seed_task_run(db, scope, lease_epoch=1, goal_revision=1)

        def _verifier(e: ToolEntry, r: NormalizedResult) -> bool:
            del e
            return bool(isinstance(r.structured, dict) and r.structured.get("committed") is True)

        # Verify mcp_from_env() wires PostgresMcpWriteContractResolver and db=db automatically
        monkeypatch.setenv("AIAGENT_PROFILE", "test")
        monkeypatch.setenv("AIAGENT_MCP_ENABLED", "1")
        monkeypatch.setenv("MCP_ADAPTER_ENABLED", "1")
        monkeypatch.setenv("AIAGENT_EGRESS_PROXY", "http://127.0.0.1:8888")
        monkeypatch.setenv("AIAGENT_MCP_WRITE_PRODUCTION_ENABLED", "1")
        monkeypatch.setenv("AIAGENT_MCP_WRITE_ALLOWLIST", "mcp_orders:create_draft")
        env_exec = mcp_from_env(db, sentinel=object(), allow_write_tools=True, write_effect_verifier=_verifier)
        assert env_exec is not None
        assert isinstance(env_exec.write_contract_resolver, PostgresMcpWriteContractResolver)
        assert env_exec.db is db

        limits = AdapterLimits()
        schema = {
            "type": "object",
            "properties": {"orderRef": {"type": "string"}},
            "required": ["orderRef"],
            "additionalProperties": False,
        }
        compiled = compile_schema(schema, limits, where="input")
        provider = ProviderConfig(
            provider_id="mcp_orders",
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            display_name="Orders MCP",
            endpoint="http://127.0.0.1:9999/mcp",
            transport="streamable_http",
            enabled=True,
            auth_mode="none",
            credential_version=1,
            policy_revision=1,
            allowed_tools=("create_draft",),
            allow_loopback_for_tests=True,
        )
        entry = ToolEntry(
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            provider_id="mcp_orders",
            tool_id="mcp_orders:create_draft:v1",
            source_name="create_draft",
            alias="orders_create_draft",
            description="Create draft order",
            input_schema=schema,
            input_digest=compiled.digest,
            output_schema=None,
            risk_class="write_reversible",
            policy_revision=1,
            credential_version=1,
            descriptor_revision="1",
            approval_required=True,
            generation=1,
        )
        now_s = time.time()
        snap = RegistrySnapshot(
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            provider_id="mcp_orders",
            generation=1,
            policy_revision=1,
            credential_version=1,
            protocol_revision="2025-03-26",
            endpoint_fingerprint=provider.endpoint_fingerprint,
            created_at=now_s,
            expires_at=now_s + 300.0,
            surface_digest=compute_surface_digest((entry,)),
            entries=(entry,),
        )

        # Register provider in DB allowlist (agent.mcp_registered_providers)
        with db.tx(tenant=scope.tenant_id) as c:
            c.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (scope.owner_user_id,))
            c.execute(
                "INSERT INTO agent.mcp_registered_providers "
                "(id, tenant_id, owner_user_id, workspace_id, provider_id, display_name, source_kind, "
                "endpoint_url, endpoint_fingerprint, transport, pinned_version, manifest_digest, schema_digest, "
                "manifest_json, allowed_tools, vetting_status, approval_status, desired_state, effective_state, auth_mode) "
                "VALUES (%s, %s, %s, %s, 'mcp_orders', 'Orders MCP', 'manual', "
                "'http://127.0.0.1:9999/mcp', %s, 'streamable_http', '1.0.0', %s, %s, '{}'::jsonb, "
                "ARRAY['create_draft']::text[], 'vetted', 'approved', 'enabled', 'enabled', 'none')",
                (
                    str(uuid7()),
                    scope.tenant_id,
                    scope.owner_user_id,
                    scope.workspace_id,
                    provider.endpoint_fingerprint,
                    "a" * 64,
                    "b" * 64,
                ),
            )

        prod_env = {
            "AIAGENT_PROFILE": "production",
            "AIAGENT_MCP_ENABLED": "1",
            "MCP_ADAPTER_ENABLED": "1",
            "AIAGENT_MCP_WRITE_PRODUCTION_ENABLED": "1",
            "AIAGENT_MCP_WRITE_ALLOWLIST": "mcp_orders:create_draft",
        }
        authority = PostgresMcpAuthority(db, require_core_run=True)
        store = SnapshotStore(limits)
        await store.publish(snap, expected_generation=0)
        authority.publish(SnapshotKey(scope.tenant_id, scope.owner_user_id, "mcp_orders"), snap, expected_generation=0)

        def _make_executor() -> McpToolExecutor:
            return McpToolExecutor(
                store=store,
                sessions=_FakeSessionMgr(),  # type: ignore[arg-type]
                providers={"mcp_orders": provider},
                limits=limits,
                telemetry=InMemoryTelemetry(),
                authority=authority,
                allow_write_tools=True,
                write_effect_verifier=_verifier,
                write_contract_resolver=PostgresMcpWriteContractResolver(
                    db, write_effect_verifier=_verifier, env=prod_env
                ),
                db=db,
                profile="production",
                env=prod_env,
            )

        class _StubSentinel:
            def authorize(self, *args: Any, **kwargs: Any) -> str:
                del args, kwargs
                return "permit-mcp-r17"

            def issue_permit(self, **kwargs: Any) -> str:
                del kwargs
                return "permit-mcp-r17"

        gateway = ToolGateway(
            db, sentinel=_StubSentinel(), executors={"mcp": _make_executor()}, mcp_authority=authority
        )
        claim = control.Claim(
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            task_id=task_id,
            run_id=run_id,
            lease_epoch=1,
            goal_revision=1,
            worker_ref="worker-r17",
            restore_incarnation=1,
        )
        admission = RunAdmission(
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            workspace_id=scope.workspace_id,
            task_id=task_id,
            run_id=run_id,
            lease_epoch=1,
            goal_revision=1,
        )
        authority.admit_run(admission)

        # Commit assistant proposal for tool_call_1
        tc1_id = f"tc-{uuid7()}"
        args1 = {"orderRef": "ORD-R17-001"}
        with db.tx(tenant=scope.tenant_id) as c:
            control.append_head(
                c,
                claim,
                "assistant",
                {"role": "assistant", "tool_calls": [{"id": tc1_id, "name": "orders_create_draft", "args": args1}]},
                writer="worker-r17",
                request_key="seed-1",
            )

        # 1. Normal ToolGateway.submit_mcp WITHOUT Owner Approval -> PENDING_APPROVAL and 0 sends!
        res_pending = await gateway.submit_mcp(
            claim, tc1_id, "orders_create_draft", args1, admission=admission, snapshot=snap, entry=entry
        )
        assert res_pending["status"] == "PENDING_APPROVAL"
        assert send_count["calls"] == 0

        # 2. Owner approves in PostgreSQL -> normal ToolGateway.submit_mcp succeeds once!
        with db.tx(tenant=scope.tenant_id) as c:
            c.execute(
                "UPDATE agent.approval_records SET decision_code = 'APPROVED', decided_at = now() "
                "WHERE tenant_id = %s AND run_id = %s",
                (scope.tenant_id, run_id),
            )
        res_ok = await gateway.submit_mcp(
            claim, tc1_id, "orders_create_draft", args1, admission=admission, snapshot=snap, entry=entry
        )
        assert res_ok["status"] == "CONFIRMED"
        assert send_count["calls"] == 1

        # Grab committed effect_key & intent_id from PostgreSQL
        with db.tx(tenant=scope.tenant_id) as c:
            ser_row = c.execute(
                "SELECT effect_key, tool_intent_id, outcome_code FROM agent.side_effect_records "
                "WHERE tenant_id = %s ORDER BY created_at DESC LIMIT 1",
                (scope.tenant_id,),
            ).fetchone()
        assert ser_row is not None
        assert ser_row["outcome_code"] == "CONFIRMED"
        committed_ek = str(ser_row["effect_key"])
        committed_intent = str(ser_row["tool_intent_id"])

        # 3. Worker restart / second worker replay with same effect_key -> DENIED with 0 extra sends!
        worker2 = _make_executor()
        with pytest.raises(ExecutorFailed) as exc_replay:
            await worker2.prepare(
                effect_key=committed_ek,
                snapshot=snap,
                entry=entry,
                run_id=run_id,
                intent_id=committed_intent,
                arguments_digest=mcp_digest(args1),
                admission=admission,
            )
        assert "mcp_write_idempotency_replay" in str(exc_replay.value)
        assert send_count["calls"] == 1

        # 4. Approval revocation in DB -> blocks new write with 0 extra sends!
        intent_revoked = str(uuid7())
        req_sha = sha256_hex({"tool": "orders_create_draft", "args": args1})
        with db.tx(tenant=scope.tenant_id) as c:
            c.execute(
                "INSERT INTO agent.tool_intents (id, tenant_id, task_id, run_id, tool_key, invocation_key, "
                "request_sha256, safe_arguments_json, risk_class, goal_revision, status_code) "
                "VALUES (%s, %s, %s, %s, 'orders_create_draft', %s, %s, '{}'::jsonb, 'write_reversible', 1, 'SENDING')",
                (intent_revoked, scope.tenant_id, task_id, run_id, f"inv-{intent_revoked}", req_sha),
            )
            c.execute(
                "INSERT INTO agent.approval_records (id, tenant_id, tool_intent_id, task_id, run_id, owner_user_id, "
                "tool_key, request_sha256, goal_revision, safe_summary, decision_code, expires_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, 'orders_create_draft', %s, 1, 'revoked', 'REVOKED', now() + interval '1 hour')",
                (str(uuid7()), scope.tenant_id, intent_revoked, task_id, run_id, scope.owner_user_id, req_sha),
            )
        with pytest.raises(ExecutorFailed) as exc_rev:
            await worker2.prepare(
                effect_key=f"ek-rev-{uuid7()}",
                snapshot=snap,
                entry=entry,
                run_id=run_id,
                intent_id=intent_revoked,
                arguments_digest=mcp_digest(args1),
                admission=admission,
            )
        assert "owner_approval" in str(exc_rev.value)
        assert send_count["calls"] == 1

        # 5. UNKNOWN effect record in agent.side_effect_records -> replay strictly denied!
        intent_unk = str(uuid7())
        ek_unk = f"ek-unk-{uuid7()}"
        with db.tx(tenant=scope.tenant_id) as c:
            c.execute(
                "INSERT INTO agent.tool_intents (id, tenant_id, task_id, run_id, tool_key, invocation_key, "
                "request_sha256, safe_arguments_json, risk_class, goal_revision, status_code) "
                "VALUES (%s, %s, %s, %s, 'orders_create_draft', %s, %s, '{}'::jsonb, 'write_reversible', 1, 'UNKNOWN')",
                (intent_unk, scope.tenant_id, task_id, run_id, f"inv-{intent_unk}", req_sha),
            )
            c.execute(
                "INSERT INTO agent.approval_records (id, tenant_id, tool_intent_id, task_id, run_id, owner_user_id, "
                "tool_key, request_sha256, goal_revision, safe_summary, decision_code, expires_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, 'orders_create_draft', %s, 1, 'approved', 'APPROVED', now() + interval '1 hour')",
                (str(uuid7()), scope.tenant_id, intent_unk, task_id, run_id, scope.owner_user_id, req_sha),
            )
            c.execute(
                "INSERT INTO agent.side_effect_records (id, tenant_id, tool_intent_id, effect_key, request_sha256, outcome_code, attempt_fence) "
                "VALUES (%s, %s, %s, %s, %s, 'UNKNOWN', 1)",
                (str(uuid7()), scope.tenant_id, intent_unk, ek_unk, req_sha),
            )
        with pytest.raises(ExecutorFailed) as exc_unk:
            await worker2.prepare(
                effect_key=ek_unk,
                snapshot=snap,
                entry=entry,
                run_id=run_id,
                intent_id=intent_unk,
                arguments_digest=mcp_digest(args1),
                admission=admission,
            )
        assert "mcp_write_unknown_effect_replay_denied" in str(exc_unk.value)
        assert send_count["calls"] == 1
    finally:
        db.close()


# =============================================================================
# R17-03: Commercial Quota, Cost Precision, Credential Pool & CAMP-A Root Budget
# =============================================================================


@pytest.mark.asyncio
async def test_r17_03_commercial_quota_budget_precision_pg15() -> None:
    """Commercial vs free cost accounting, policy validation, shared server pool, and CAMP-A root run budget."""
    hits: list[str] = []

    class _KeepaHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            hits.append(self.path)
            payload = {
                "timestamp": 1765584000000,
                "tokensLeft": 150,
                "refillIn": 30000,
                "refillRate": 20,
                "tokensConsumed": 3,
                "products": [
                    {"asin": "B09R17BUDG", "domainId": 5, "title": "予算テスト", "stats": {"current": [10000] * 19}}
                ],
            }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    server = HTTPServer(("127.0.0.1", 0), _KeepaHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{port}"

    db = Database(PG_DSN)
    try:
        # 1. Commercial policy validation rejects unknown ceiling or zero cost ceiling
        with pytest.raises(QuotaPolicyError):
            ConnectorQuotaPolicy(
                provider_id="amazon_keepa",
                operation_id="get_product",
                window_seconds=60,
                max_calls=10,
                max_units=100,
                max_cost_micro_usd=0,
                billing_tier="commercial",
                contract_ceiling_known=False,
            ).validate()

        scope_a = _seed_tenant_workspace(db)
        scope_b = _seed_tenant_workspace(db)
        task_a, root_run_a = _seed_task_run(db, scope_a, max_cost_micro_usd=350)
        del task_a

        crypto = _test_crypto()
        local_keepa = _make_local_manifest(KEEPA_MANIFEST, origin)
        shared_pool_id = f"contract-pool-keepa-{uuid7()}"

        # 2. Policy provider/operation mismatch rejected
        bad_op_policy = ConnectorQuotaPolicy(
            provider_id="amazon_keepa",
            operation_id="other_op",
            window_seconds=60,
            max_calls=10,
            max_units=100,
            max_cost_micro_usd=50_000,
            billing_tier="commercial",
            cost_per_unit_micro_usd=100,
            contract_ceiling_known=True,
        )
        svc_bad_op = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_keepa,),
            adapters={"amazon_keepa": KeepaConnectorAdapter(), "keepa_api_v1": KeepaConnectorAdapter()},
            quota_policies={"amazon_keepa": bad_op_policy},
            allow_insecure_for_tests=True,
            profile="test",
        )
        svc_bad_op.publish_staged_manifest(scope_a, local_keepa, reviewer_id="admin-1", tos_approved=True)
        svc_bad_op.bind_credential(
            scope_a,
            provider_id="amazon_keepa",
            material=SecretMaterial(credential_type="api_key", _api_key="k-a", query_param_name="key"),
            granted_scopes=("keepa:product:read",),
        )
        args = {"domain": 5, "asin": "B09R17BUDG", "history": 1, "stats": 90}
        ctx_a = ConnectorExecutionContext(
            tenant_id=scope_a.tenant_id,
            owner_user_id=scope_a.owner_user_id,
            workspace_id=scope_a.workspace_id,
            task_id=str(uuid7()),
            run_id=root_run_a,
            root_run_id=root_run_a,
            intent_id=str(uuid7()),
            attempt_id=str(uuid7()),
            lease_epoch=1,
            goal_revision=1,
            request_sha256=canonical_request_digest("amazon_keepa", "get_product", args),
            deadline_epoch_s=time.time() + 15.0,
        )
        with pytest.raises(ConnectorError) as exc_op:
            await svc_bad_op.invoke_readonly(
                scope_a,
                ctx_a,
                provider_id="amazon_keepa",
                operation_id="get_product",
                arguments=args,
                permit_issuer=lambda _d: "p1",
            )
        assert exc_op.value.code == "QUOTA_POLICY_OPERATION_MISMATCH"
        assert len(hits) == 0

        # 3. Commercial cost precision + CAMP-A root run budget (max_cost_micro_usd=500)
        # First call: 3 tokens * 100 micro-USD = 300 micro-USD (<= 500 -> OK)
        # Second call: estimated 300 micro-USD -> 300 + 300 = 600 > 500 -> QUOTA_ROOT_RUN_BUDGET_EXCEEDED!
        commercial_policy = ConnectorQuotaPolicy(
            provider_id="amazon_keepa",
            operation_id="get_product",
            window_seconds=60,
            max_calls=2,
            max_units=100,
            max_cost_micro_usd=50_000,
            billing_tier="commercial",
            cost_per_call_micro_usd=0,
            cost_per_unit_micro_usd=100,
            contract_ceiling_known=True,
            credential_pool_id=shared_pool_id,
        )
        svc_comm = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_keepa,),
            adapters={"amazon_keepa": KeepaConnectorAdapter(), "keepa_api_v1": KeepaConnectorAdapter()},
            quota_policies={("amazon_keepa", "get_product"): commercial_policy},
            allow_insecure_for_tests=True,
            profile="test",
        )
        obs1 = await svc_comm.invoke_readonly(
            scope_a,
            ctx_a,
            provider_id="amazon_keepa",
            operation_id="get_product",
            arguments=args,
            permit_issuer=lambda _d: "p2",
        )
        assert obs1.status == "ok"
        assert len(hits) == 1

        with db.tx(tenant=scope_a.tenant_id) as c:
            row = c.execute(
                "SELECT credential_scope_key, reserved_cost_micro_usd, settled_cost_micro_usd, settled_units "
                "FROM agent.connector_quota_reservations WHERE tenant_id=%s ORDER BY created_at DESC LIMIT 1",
                (scope_a.tenant_id,),
            ).fetchone()
        assert row is not None
        assert row["credential_scope_key"] == shared_pool_id
        assert int(row["reserved_cost_micro_usd"]) > 0
        assert int(row["settled_cost_micro_usd"]) == 300  # 3 tokens * 100 micro-USD
        assert int(row["settled_units"]) == 3

        # Second call on same root_run_a exceeds CAMP-A max_cost_micro_usd=500 -> 0 outbound calls!
        obs2 = await svc_comm.invoke_readonly(
            scope_a,
            ctx_a,
            provider_id="amazon_keepa",
            operation_id="get_product",
            arguments=args,
            permit_issuer=lambda _d: "p3",
        )
        assert obs2.status == "quota_exhausted"
        assert obs2.error_code == "RUN_BUDGET_EXCEEDED"
        assert len(hits) == 1  # Zero extra outbound call!

        # 4. Shared server-managed credential_pool_id across Tenant A & Tenant B (max_calls=2 across pool)
        svc_comm.publish_staged_manifest(scope_b, local_keepa, reviewer_id="admin-1", tos_approved=True)
        svc_comm.bind_credential(
            scope_b,
            provider_id="amazon_keepa",
            material=SecretMaterial(credential_type="api_key", _api_key="k-b", query_param_name="key"),
            granted_scopes=("keepa:product:read",),
        )
        ctx_b = ConnectorExecutionContext(
            tenant_id=scope_b.tenant_id,
            owner_user_id=scope_b.owner_user_id,
            workspace_id=scope_b.workspace_id,
            task_id=str(uuid7()),
            run_id=str(uuid7()),
            intent_id=str(uuid7()),
            attempt_id=str(uuid7()),
            lease_epoch=1,
            goal_revision=1,
            request_sha256=canonical_request_digest("amazon_keepa", "get_product", args),
            deadline_epoch_s=time.time() + 15.0,
        )
        obs_b1 = await svc_comm.invoke_readonly(
            scope_b,
            ctx_b,
            provider_id="amazon_keepa",
            operation_id="get_product",
            arguments=args,
            permit_issuer=lambda _d: "p4",
        )
        assert obs_b1.status == "ok"
        assert len(hits) == 2
        # Pool now has 2 calls (1 from Tenant A + 1 from Tenant B) -> 3rd call from Tenant B blocked!
        obs_b2 = await svc_comm.invoke_readonly(
            scope_b,
            ctx_b,
            provider_id="amazon_keepa",
            operation_id="get_product",
            arguments=args,
            permit_issuer=lambda _d: "p5",
        )
        assert obs_b2.status == "quota_exhausted"
        assert len(hits) == 2
    finally:
        server.shutdown()
        db.close()


# =============================================================================
# R17-04: Unified Atomic Privacy Erasure + Concurrency + Legal Hold + Restore
# =============================================================================


def test_r17_04_atomic_privacy_erasure_concurrency_pg15() -> None:
    """Prove exact consumption conservation across concurrent reserve/settle/unknown/erasure, Legal Hold, Restore, and multi-tenant pool."""
    db = Database(PG_DSN)
    try:
        scope_a = _seed_tenant_workspace(db)
        scope_b = _seed_tenant_workspace(db)
        ledger = PostgresConnectorQuotaLedger(db)
        privacy = PrivacyService(db)
        shared_pool = f"shared-pool-r17-{uuid7()}"

        policy_op1 = ConnectorQuotaPolicy(
            provider_id="amazon_keepa",
            operation_id="get_product",
            window_seconds=3600,
            max_calls=100,
            max_units=10_000,
            max_cost_micro_usd=1_000_000,
            billing_tier="commercial",
            cost_per_call_micro_usd=100,
            cost_per_unit_micro_usd=10,
            contract_ceiling_known=True,
            credential_pool_id=shared_pool,
        )
        policy_op2 = ConnectorQuotaPolicy(
            provider_id="amazon_keepa",
            operation_id="search_products",
            window_seconds=3600,
            max_calls=100,
            max_units=10_000,
            max_cost_micro_usd=1_000_000,
            billing_tier="commercial",
            cost_per_call_micro_usd=200,
            cost_per_unit_micro_usd=20,
            contract_ceiling_known=True,
            credential_pool_id=shared_pool,
        )

        # Seed initial reservations across two operations + Tenant B on same shared pool
        r1 = ledger.reserve(
            policy=policy_op1,
            tenant_id=scope_a.tenant_id,
            owner_user_id=scope_a.owner_user_id,
            workspace_id=scope_a.workspace_id,
            provider_id="amazon_keepa",
            operation_id="get_product",
            credential_scope_key=shared_pool,
            requested_calls=1,
            requested_units=5,
            requested_cost_micro_usd=150,
        )
        ledger.settle(
            reservation_id=r1.reservation_id,
            tenant_id=scope_a.tenant_id,
            actual_calls=1,
            actual_units=5,
            actual_cost_micro_usd=150,
        )
        r2 = ledger.reserve(
            policy=policy_op2,
            tenant_id=scope_a.tenant_id,
            owner_user_id=scope_a.owner_user_id,
            workspace_id=scope_a.workspace_id,
            provider_id="amazon_keepa",
            operation_id="search_products",
            credential_scope_key=shared_pool,
            requested_calls=1,
            requested_units=10,
            requested_cost_micro_usd=400,
        )
        ledger.mark_unknown_consumed(reservation_id=r2.reservation_id, tenant_id=scope_a.tenant_id)

        rb = ledger.reserve(
            policy=policy_op1,
            tenant_id=scope_b.tenant_id,
            owner_user_id=scope_b.owner_user_id,
            workspace_id=scope_b.workspace_id,
            provider_id="amazon_keepa",
            operation_id="get_product",
            credential_scope_key=shared_pool,
            requested_calls=1,
            requested_units=4,
            requested_cost_micro_usd=140,
        )
        ledger.settle(
            reservation_id=rb.reservation_id,
            tenant_id=scope_b.tenant_id,
            actual_calls=1,
            actual_units=4,
            actual_cost_micro_usd=140,
        )

        # 1. Legal Hold blocks PrivacyService erasure
        hold = privacy.place_legal_hold(
            scope_a.tenant_id,
            "user",
            scope_a.owner_user_id,
            "r17_audit_hold",
            scope_a.owner_user_id,
        )
        preview_held = privacy.preview_erasure(
            scope_a.tenant_id,
            "user",
            scope_a.owner_user_id,
            scope_a.owner_user_id,
        )
        with pytest.raises(Exception):
            privacy.confirm_erasure(
                scope_a.tenant_id,
                preview_held["jobId"],
                preview_held["confirmToken"],
                scope_a.owner_user_id,
            )
        privacy.release_legal_hold(scope_a.tenant_id, hold["id"], scope_a.owner_user_id)

        # 2. Concurrent reserve/settle/unknown racing against unified PrivacyService erasure!
        accepted_calls = 0
        accepted_units = 0
        accepted_cost = 0
        lock = threading.Lock()
        preview_ok = privacy.preview_erasure(
            scope_a.tenant_id,
            "user",
            scope_a.owner_user_id,
            scope_a.owner_user_id,
        )

        def _worker_reserve(idx: int) -> str:
            nonlocal accepted_calls, accepted_units, accepted_cost
            try:
                res = ledger.reserve(
                    policy=policy_op1,
                    tenant_id=scope_a.tenant_id,
                    owner_user_id=scope_a.owner_user_id,
                    workspace_id=scope_a.workspace_id,
                    provider_id="amazon_keepa",
                    operation_id="get_product",
                    credential_scope_key=shared_pool,
                    requested_calls=1,
                    requested_units=2,
                    requested_cost_micro_usd=120,
                )
            except (QuotaExceededError, QuotaError) as exc:
                return exc.code
            with lock:
                accepted_calls += 1
                accepted_units += 2
                accepted_cost += 120
            try:
                if idx % 2 == 0:
                    ledger.settle(
                        reservation_id=res.reservation_id,
                        tenant_id=scope_a.tenant_id,
                        actual_calls=1,
                        actual_units=2,
                        actual_cost_micro_usd=120,
                    )
                else:
                    ledger.mark_unknown_consumed(
                        reservation_id=res.reservation_id,
                        tenant_id=scope_a.tenant_id,
                    )
                return "accepted"
            except QuotaError as exc:
                if exc.code == "QUOTA_RESERVATION_NOT_FOUND":
                    return "erased_in_flight"
                return exc.code

        def _run_erasure() -> dict[str, Any]:
            time.sleep(0.01)
            return privacy.confirm_erasure(
                scope_a.tenant_id, preview_ok["jobId"], preview_ok["confirmToken"], scope_a.owner_user_id
            )

        with ThreadPoolExecutor(max_workers=6) as pool:
            erasure_fut = pool.submit(_run_erasure)
            worker_futs = [pool.submit(_worker_reserve, i) for i in range(8)]
            erasure_out = erasure_fut.result()
            worker_outcomes = [f.result() for f in worker_futs]

        assert erasure_out["status"] in ("completed", "succeeded", "partial")
        assert all(
            o in ("accepted", "erased_in_flight", "USER_ERASURE_ACTIVE", "QUOTA_USER_ERASURE_ACTIVE")
            for o in worker_outcomes
        ), worker_outcomes

        # 3. Post-erasure new reservation by User A is strictly rejected!
        with pytest.raises(QuotaError) as exc_post:
            ledger.reserve(
                policy=policy_op1,
                tenant_id=scope_a.tenant_id,
                owner_user_id=scope_a.owner_user_id,
                workspace_id=scope_a.workspace_id,
                provider_id="amazon_keepa",
                operation_id="get_product",
                credential_scope_key=shared_pool,
                requested_calls=1,
                requested_units=1,
                requested_cost_micro_usd=110,
            )
        assert exc_post.value.code == "USER_ERASURE_ACTIVE"

        # 4. Exact conservation of total pool consumption (User A initial + accepted + Tenant B)
        expected_pool_calls = 1 + 1 + accepted_calls + 1
        expected_pool_units = 5 + 10 + accepted_units + 4
        expected_pool_cost = 150 + 400 + accepted_cost + 140

        with db.tx() as c:
            rem_a = c.execute(
                "SELECT count(*) AS cnt FROM agent.connector_quota_reservations "
                "WHERE tenant_id=%s AND owner_user_id=%s",
                (scope_a.tenant_id, scope_a.owner_user_id),
            ).fetchone()
            res_tot = c.execute(
                "SELECT COALESCE(SUM(CASE WHEN state='SETTLED' THEN settled_calls ELSE reserved_calls END), 0) AS calls, "
                "COALESCE(SUM(CASE WHEN state='SETTLED' THEN settled_units ELSE reserved_units END), 0) AS units, "
                "COALESCE(SUM(CASE WHEN state='SETTLED' THEN settled_cost_micro_usd ELSE reserved_cost_micro_usd END), 0) AS cost "
                "FROM agent.connector_quota_reservations "
                "WHERE provider_id='amazon_keepa' AND credential_scope_key=%s AND state IN ('RESERVED','SETTLED','UNKNOWN_CONSUMED')",
                (shared_pool,),
            ).fetchone()
            era_tot = c.execute(
                "SELECT COALESCE(SUM(consumed_calls), 0) AS calls, "
                "COALESCE(SUM(consumed_units), 0) AS units, "
                "COALESCE(SUM(consumed_cost_micro_usd), 0) AS cost "
                "FROM agent.connector_quota_erasure_ledger "
                "WHERE provider_id='amazon_keepa' AND credential_scope_key=%s",
                (shared_pool,),
            ).fetchone()

        assert int(rem_a["cnt"]) == 0  # All User A PII reservation rows erased
        actual_pool_calls = int(res_tot["calls"]) + int(era_tot["calls"])
        actual_pool_units = int(res_tot["units"]) + int(era_tot["units"])
        actual_pool_cost = int(res_tot["cost"]) + int(era_tot["cost"])
        assert actual_pool_calls == expected_pool_calls
        assert actual_pool_units == expected_pool_units
        assert actual_pool_cost == expected_pool_cost

        # 5. Tenant B on shared pool cannot bypass pool ceiling after User A erasure (exact accounting preserved!)
        # Per-operation get_product total is (1 initial + accepted_calls + 1 Tenant B) = expected_pool_calls - 1
        tight_pool_policy = ConnectorQuotaPolicy(
            provider_id="amazon_keepa",
            operation_id="get_product",
            window_seconds=3600,
            max_calls=expected_pool_calls - 1,  # Exact get_product ceiling!
            max_units=10_000,
            max_cost_micro_usd=1_000_000,
            billing_tier="commercial",
            cost_per_call_micro_usd=100,
            cost_per_unit_micro_usd=10,
            contract_ceiling_known=True,
            credential_pool_id=shared_pool,
        )
        with pytest.raises(QuotaExceededError) as exc_pool:
            ledger.reserve(
                policy=tight_pool_policy,
                tenant_id=scope_b.tenant_id,
                owner_user_id=scope_b.owner_user_id,
                workspace_id=scope_b.workspace_id,
                provider_id="amazon_keepa",
                operation_id="get_product",
                credential_scope_key=shared_pool,
                requested_calls=1,
                requested_units=1,
                requested_cost_micro_usd=110,
            )
        assert exc_pool.value.code == "QUOTA_CALLS_EXCEEDED"
    finally:
        db.close()


# =============================================================================
# R17-05: Real client-app-web Rust/WASM Bundle OAuth E2E in Chromium
# =============================================================================


@pytest.mark.skipif(
    not (RUST_WEB_DIST / "pkg" / "client_app_web_bg.wasm").is_file(),
    reason="Compiled client-app-web Rust/WASM bundle not present at AIAGENT_RUST_WEB_DIST",
)
def test_r17_05_real_rust_wasm_oauth_e2e_chromium_pg15(monkeypatch: pytest.MonkeyPatch) -> None:
    """Real compiled client-app-web Rust/WASM bundle OAuth E2E in Chromium: start -> popup -> callback -> console refresh + negative checks."""
    from playwright.sync_api import sync_playwright

    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_CONNECTORS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_CONNECTOR_KEY", TEST_KEK)
    monkeypatch.setenv("AIAGENT_CONNECTOR_OAUTH_STATE_KEY", "33" * 32)

    csrf_token = "csrf-r17-wasm-token-999"
    session_cookie_name = "aiagent_session"
    session_cookie_val = "sess-r17-valid-1"
    csrf_seen: list[str] = []
    callback_posts: list[dict[str, Any]] = []

    class _IdpHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/oauth/authorize":
                redirect_uri = qs["redirect_uri"][0]
                state_val = qs["state"][0]
                loc = f"{redirect_uri}?{urlencode({'code': 'WASM_REAL_AUTH_CODE_77', 'state': state_val})}"
                self.send_response(302)
                self.send_header("Location", loc)
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            body = json.dumps(
                {
                    "access_token": "WASM_SECRET_ACCESS_TOKEN_DO_NOT_LEAK",
                    "refresh_token": "WASM_SECRET_REFRESH_TOKEN_DO_NOT_LEAK",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "read",
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    idp_server = HTTPServer(("127.0.0.1", 0), _IdpHandler)
    idp_port = idp_server.server_address[1]
    threading.Thread(target=idp_server.serve_forever, daemon=True).start()

    api_port = _free_port()
    api_origin = f"http://127.0.0.1:{api_port}"
    idp_local_origin = f"http://127.0.0.1:{idp_port}"
    browser_app_origin = "https://app.campf.test"
    browser_idp_origin = "https://idp.campf.test"
    callback_uri = f"{browser_app_origin}/v1/connectors/providers/oauth_rust_demo/oauth/callback"

    oauth_manifest = ConnectorManifest(
        provider_id="oauth_rust_demo",
        version="1.0.0",
        display_name="OAuth Rust Demo",
        origin=idp_local_origin,
        allowed_origins=(idp_local_origin, browser_idp_origin),
        adapter_kind="https_json",
        compliance=ComplianceSpec(
            basis="official_api",
            evidence_ref="https://idp.example.test/docs",
            tos_approved=True,
            reviewed_at="2026-01-01T00:00:00Z",
            expires_at="2028-01-01T00:00:00Z",
        ),
        oauth_config=OAuthProviderConfig(
            authorization_url=f"{browser_idp_origin}/oauth/authorize",
            token_url=f"{idp_local_origin}/oauth/token",
            allowed_scopes=("read",),
            allowed_redirect_uris=(callback_uri,),
            grant_type="authorization_code_pkce",
            allow_insecure_for_tests=True,
        ),
        operations=(
            ConnectorOperationSpec(
                operation_id="ping",
                method="GET",
                path_pattern="/ping",
                scope="read",
                credential_type="oauth2",
                input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                output_schema={"type": "object"},
                rate_limit=RateLimitSpec(requests_per_window=10, window_seconds=60),
            ),
        ),
        allow_insecure_for_tests=True,
    )

    db = Database(PG_DSN)
    scope = _seed_tenant_workspace(db)
    crypto = _test_crypto()
    svc = ConnectorService(
        store=PostgresConnectorStore(db),
        crypto=crypto,
        transport=_LocalHttpTransport(),
        static_manifests=(oauth_manifest,),
        adapters=dict(BUILTIN_ADAPTERS),
        oauth_clients={"oauth_rust_demo": OAuthClientConfig(client_id="cid-wasm", _client_secret="csec-wasm")},
        allowed_redirect_uris=(callback_uri,),
        allow_insecure_for_tests=True,
    )
    svc.publish_staged_manifest(scope, oauth_manifest, reviewer_id="admin-1", tos_approved=True)

    from aiagent_api.connector_routes import register_connector_routes

    app = FastAPI()

    def _scope_dep(request: Request) -> Scope:
        if request.cookies.get(session_cookie_name) != session_cookie_val:
            raise HTTPException(401, detail={"error": "UNAUTHORIZED"})
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            tok = request.headers.get("X-CSRF-Token", "")
            csrf_seen.append(tok)
            if tok != csrf_token:
                raise HTTPException(403, detail={"error": "CSRF_INVALID"})
        return Scope(tenant_id=scope.tenant_id, user_id=scope.owner_user_id, workspace_id=scope.workspace_id)

    register_connector_routes(
        app,
        get_db=lambda: db,
        scope_dep=_scope_dep,
        connector_service=svc,
        connector_permit_issuer=lambda _d: "permit-wasm-oauth",
    )

    # Session & minimal Spaces V8 endpoints required by real client-app-web WASM boot
    @app.get("/v1/auth/session")
    async def _get_session() -> JSONResponse:
        resp = JSONResponse(
            {
                "schemaVersion": "1.0",
                "authenticated": True,
                "authMode": "cookie",
                "tenantId": scope.tenant_id,
                "userId": scope.owner_user_id,
                "workspaceId": scope.workspace_id,
                "csrfToken": csrf_token,
            }
        )
        resp.set_cookie(session_cookie_name, session_cookie_val, httponly=True, samesite="lax")
        return resp

    @app.delete("/v1/auth/session")
    async def _delete_session(request: Request) -> JSONResponse:
        if request.headers.get("X-CSRF-Token", "") != csrf_token:
            raise HTTPException(403, detail={"error": "CSRF_INVALID"})
        return JSONResponse({"authenticated": False})

    @app.get("/v1/ui/chats")
    async def _ui_chats() -> dict[str, Any]:
        return {"items": [], "chats": []}

    @app.get("/v1/ui/spaces")
    async def _ui_spaces() -> dict[str, Any]:
        return {"items": [], "spaces": []}

    @app.get("/v1/ui/inbox")
    async def _ui_inbox() -> dict[str, Any]:
        return {"items": [], "approvals": []}

    @app.get("/v1/ui/console/overview")
    async def _console_overview() -> dict[str, Any]:
        providers = svc.list_providers(scope)
        items = [
            {
                "provider_id": p["provider_id"],
                "display_name": p["display_name"],
                "status": p.get("connection_status") or "not_connected",
                "auth_type": "oauth2",
                "enabled": True,
            }
            for p in providers
        ]
        return {"connectors": items, "providers": items, "mcp_providers": [], "runs": []}

    @app.middleware("http")
    async def _capture_callbacks(request: Request, call_next: Any) -> Any:
        if request.method == "POST" and request.url.path.endswith("/oauth/callback"):
            raw = await request.body()
            callback_posts.append(
                {
                    "path": request.url.path,
                    "csrf": request.headers.get("X-CSRF-Token", ""),
                    "body": json.loads(raw.decode("utf-8")),
                }
            )
        return await call_next(request)

    # Serve the ACTUAL compiled client-app-web Rust/WASM bundle
    @app.get("/rust-web/")
    async def _rust_web_index() -> FileResponse:
        return FileResponse(RUST_WEB_DIST / "index.html", media_type="text/html")

    @app.get("/rust-web/{asset_path:path}")
    async def _rust_web_asset(asset_path: str) -> FileResponse:
        target = (RUST_WEB_DIST / asset_path).resolve()
        if not str(target).startswith(str(RUST_WEB_DIST.resolve())) or not target.is_file():
            raise HTTPException(404)
        media = None
        if target.suffix == ".wasm":
            media = "application/wasm"
        elif target.suffix in (".js", ".mjs"):
            media = "application/javascript"
        elif target.suffix == ".css":
            media = "text/css"
        return FileResponse(target, media_type=media)

    uvi_cfg = uvicorn.Config(app, host="127.0.0.1", port=api_port, log_level="error")
    uvi_srv = uvicorn.Server(uvi_cfg)
    uvi_thread = threading.Thread(target=uvi_srv.run, daemon=True)
    uvi_thread.start()
    for _ in range(50):
        try:
            if httpx.get(f"{api_origin}/rust-web/", timeout=1.0).status_code == 200:
                break
        except Exception:
            time.sleep(0.1)

    console_logs: list[str] = []
    try:
        with sync_playwright() as pw:
            launch_kw: dict[str, Any] = {"headless": True}
            if not os.path.isfile(pw.chromium.executable_path):
                for cand in ("/usr/bin/google-chrome", "/usr/bin/chromium"):
                    if os.path.isfile(cand):
                        launch_kw["executable_path"] = cand
                        break
            browser = pw.chromium.launch(**launch_kw)
            context = browser.new_context()

            def _route_to_local(route: Any) -> None:
                req = route.request
                url = req.url
                if url.startswith(browser_app_origin):
                    target = api_origin + url[len(browser_app_origin) :]
                elif url.startswith(browser_idp_origin):
                    target = idp_local_origin + url[len(browser_idp_origin) :]
                else:
                    route.abort()
                    return
                fwd_headers = {k: v for k, v in req.headers.items() if k.lower() not in ("host", "content-length")}
                resp = httpx.request(
                    req.method,
                    target,
                    headers=fwd_headers,
                    content=req.post_data_buffer or b"",
                    follow_redirects=False,
                    timeout=10.0,
                )
                if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                    loc = resp.headers["location"]
                    route.fulfill(
                        status=200,
                        headers={"content-type": "text/html; charset=utf-8"},
                        body=f"<!doctype html><html><body><script>window.location.replace({json.dumps(loc)});</script></body></html>".encode(),
                    )
                    return
                resp_headers = {
                    k: v
                    for k, v in resp.headers.items()
                    if k.lower() not in ("transfer-encoding", "content-encoding", "content-length")
                }
                route.fulfill(status=resp.status_code, headers=resp_headers, body=resp.content)

            context.route("**/*", _route_to_local)
            context.add_cookies([{"name": session_cookie_name, "value": session_cookie_val, "url": browser_app_origin}])
            page = context.new_page()
            page.on("console", lambda msg: console_logs.append(msg.text))
            page.goto(f"{browser_app_origin}/rust-web/")

            # 1. Wait for REAL Rust/WASM client-app-web to mount (not fallback!) and authenticate
            page.wait_for_function(
                '() => { const r = document.getElementById("rust-v8-root"); const rec = document.getElementById("rust-v8-recovery"); return Boolean(r && r.innerHTML.length > 100 && (!rec || rec.hidden)); }',
                timeout=15_000,
            )

            # 2. Navigate to Console -> Connectors in the real Rust/WASM UI
            console_nav = page.locator('[data-workspace-tab="console"]').first
            console_nav.wait_for(state="visible", timeout=15_000)
            console_nav.click()
            connectors_tab = page.locator('[data-console-subtab="connectors"]').first
            connectors_tab.wait_for(state="visible", timeout=10_000)
            connectors_tab.click()

            # Wait for real Rust/WASM-rendered OAuth button for oauth_rust_demo
            oauth_btn = page.locator('[data-ws-action="connector_oauth_start"][data-target-id="oauth_rust_demo"]')
            oauth_btn.wait_for(state="visible", timeout=10_000)

            # 3. Negative check: cross-origin postMessage rejected by real Rust/WASM listener
            page.evaluate(
                'window.dispatchEvent(new MessageEvent("message", {origin: "https://evil.campf.test", data: {type: "aiagent:oauth_callback", payload: {providerId: "oauth_rust_demo", code: "evil", state: "evil"}}}))'
            )
            page.wait_for_timeout(150)
            assert len(callback_posts) == 0

            # 4. Negative check: popup blocking detected cleanly by real Rust/WASM
            page.evaluate("window.__origOpen = window.open; window.open = () => null;")
            oauth_btn.click()
            page.wait_for_timeout(400)
            dom_after_block = page.locator("body").inner_text()
            assert (
                "popup" in dom_after_block.lower() or "ブロック" in dom_after_block or "ポップアップ" in dom_after_block
            )
            assert len(callback_posts) == 0
            page.evaluate("window.open = window.__origOpen;")

            # 5. Real OAuth E2E via Rust/WASM button -> popup -> IdP -> GET callback -> postMessage -> CSRF POST callback -> active!
            with page.expect_popup() as popup_info:
                oauth_btn.click()
            popup = popup_info.value
            popup.wait_for_load_state("domcontentloaded")

            # Wait for real Rust/WASM to POST callback with CSRF token and persist active connection
            for _ in range(50):
                conn_after = svc.store.get_connection(scope, "oauth_rust_demo")
                if conn_after is not None and conn_after.status == "active":
                    break
                page.wait_for_timeout(100)

            conn_final = svc.store.get_connection(scope, "oauth_rust_demo")
            assert conn_final is not None and conn_final.status == "active"
            assert len(callback_posts) == 1
            assert callback_posts[0]["csrf"] == csrf_token
            assert csrf_token in csrf_seen

            # 6. Negative check: replay of same callback postMessage ignored by Rust/WASM single-use flow!
            replayed_payload = callback_posts[0]["body"]
            page.evaluate(
                """(p) => window.dispatchEvent(new MessageEvent("message", {
                    origin: window.location.origin,
                    data: { type: "aiagent:oauth_callback", payload: { providerId: "oauth_rust_demo", code: p.code, state: p.state, redirectUri: p.redirectUri } }
                }))""",
                replayed_payload,
            )
            page.wait_for_timeout(200)
            assert len(callback_posts) == 1  # Zero duplicate POSTs!

            # 6b. Console UI refreshed to show active status for oauth_rust_demo
            page.wait_for_function(
                """() => { const el = document.querySelector('[data-connector-id="oauth_rust_demo"]'); return Boolean(el && el.innerText.includes("[active]")); }""",
                timeout=10_000,
            )

            # 6c. Negative check: session switch (logout) mid-flow invalidates pending OAuth flow
            page.evaluate("window.__origOpen2 = window.open; window.open = () => ({ closed: false, close() {} });")
            oauth_btn.click()
            page.wait_for_timeout(300)
            logout_btn = page.locator("button", has_text="ログアウト").first
            if logout_btn.count() > 0:
                logout_btn.click()
                page.wait_for_timeout(300)
                page.evaluate(
                    """(p) => window.dispatchEvent(new MessageEvent("message", {
                        origin: window.location.origin,
                        data: { type: "aiagent:oauth_callback", payload: { providerId: "oauth_rust_demo", code: "AFTER_LOGOUT_CODE", state: p.state, redirectUri: p.redirectUri } }
                    }))""",
                    replayed_payload,
                )
                page.wait_for_timeout(200)
                assert len(callback_posts) == 1  # Zero POSTs after session switch!
            page.evaluate("window.open = window.__origOpen2;")

            # 7. Negative check: zero secret/code/state leakage in popup URL, popup HTML, main DOM, or console logs
            assert "code=" not in popup.url
            assert "state=" not in popup.url
            popup_html = popup.content()
            main_html = page.content()
            all_logs = "\n".join(console_logs)
            for secret in (
                "WASM_REAL_AUTH_CODE_77",
                "WASM_SECRET_ACCESS_TOKEN_DO_NOT_LEAK",
                "WASM_SECRET_REFRESH_TOKEN_DO_NOT_LEAK",
                "csec-wasm",
            ):
                assert secret not in popup_html
                assert secret not in main_html
                assert secret not in all_logs
            browser.close()
    finally:
        uvi_srv.should_exit = True
        idp_server.shutdown()
        db.close()
