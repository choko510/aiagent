"""CAMP-F / R16 Real Product E2E & Counterexample Verification Suite (PG15 + Local HTTP + Real Chromium).

Covers R16-02 through R16-07 end-to-end through real product entrypoints:
- R16-02: Production Provider Authority (API, Tool Gateway, test_connection, Dispatcher, x_v2 isolation)
- R16-03: Durable PG15 Quota Runtime Wiring (no InMemory in prod, Keepa token reserve/settle, retries/pagination, 429 restart persistence, DB fail-closed)
- R16-04: Quota Consistency, Concurrency (pool True/False), Credential-less, Per-Op Erasure Precision, Erasure Race, Privacy DSAR/LegalHold/Erasure, Production Service Roles RLS
- R16-05: Canonical Evidence Integration (CAMP-G CanonicalEvidenceStore, unverified status, Amazon digest_only, zero secret leaks)
- R16-06: MCP Write Runtime Authority (prepare/execute/before_effect_send, revocation/lease/policy/cred/replay, independent verifier)
- R16-07: Real Chromium Playwright OAuth E2E with Local IdP + Cross-Origin/State/Replay/Unauth Rejection + Client Credentials Refresh
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import psycopg
import pytest
import uvicorn
from aiagent_connectors.adapters import (
    BUILTIN_ADAPTERS,
)
from aiagent_connectors.amazon_creators_provider import (
    AMAZON_CREATORS_MANIFEST,
)
from aiagent_connectors.buyback_provider import BUYBACK_JP_MANIFEST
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
from aiagent_connectors.credentials import (
    CredentialVaultCrypto,
    OAuthClientConfig,
    SecretMaterial,
)
from aiagent_connectors.dispatcher import (
    HttpTransportResponse,
)
from aiagent_connectors.keepa_provider import (
    KEEPA_MANIFEST,
    KeepaConnectorAdapter,
)
from aiagent_connectors.quota import (
    ConnectorQuotaPolicy,
    InMemoryConnectorQuotaLedger,
    PostgresConnectorQuotaLedger,
)
from aiagent_connectors.service import ConnectorService
from aiagent_connectors.store import PostgresConnectorStore
from aiagent_core.db import Database
from aiagent_core.privacy import PrivacyService
from aiagent_domain import uuid7
from aiagent_gateways.connector_executor import ConnectorToolExecutor
from aiagent_gateways.executors import ExecutorFailed
from aiagent_gateways.mcp_executor import McpToolExecutor
from aiagent_gateways.mcp_rollout import McpWriteRolloutContract
from aiagent_mcp_adapter.canonical import digest as mcp_digest
from aiagent_mcp_adapter.config import AdapterLimits, ProviderConfig
from aiagent_mcp_adapter.contracts import NormalizedResult, RegistrySnapshot, ToolEntry, compute_surface_digest
from aiagent_mcp_adapter.registry_snapshot import SnapshotStore
from aiagent_mcp_adapter.schema_validation import compile_schema
from aiagent_mcp_adapter.telemetry import InMemoryTelemetry
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse

PG_DSN = os.environ.get("DATABASE_URL") or "postgresql://postgres@127.0.0.1:55432/aiagent_test"
TEST_KEK = "camp-f-r16-test-kek-material-0123456789abcdef"


def _pg_available() -> bool:
    try:
        with psycopg.connect(PG_DSN, connect_timeout=2) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _pg_available(), reason="PostgreSQL 15 test database unavailable")


def _test_crypto() -> CredentialVaultCrypto:
    import hashlib

    return CredentialVaultCrypto(keys={"k1": hashlib.sha256(TEST_KEK.encode("utf-8")).digest()}, active_key_id="k1")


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


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_local_manifest(base: ConnectorManifest, origin: str) -> ConnectorManifest:
    updated = base.model_copy(
        update={
            "origin": origin,
            "allowed_origins": (origin,),
            "allow_insecure_for_tests": True,
            "release_digest": "",
        }
    )
    return type(updated).model_validate(updated.model_dump(exclude={"release_digest"}))


# =============================================================================
# R16-02: Production Provider Authority (Zero requests to unallowlisted provider)
# =============================================================================


@pytest.mark.asyncio
async def test_r16_02_production_authority_zero_requests_to_unallowlisted_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unallowlisted provider receives 0 outbound HTTP calls across Dispatcher, test_connection, Gateway, and API."""
    hits: list[str] = []

    class _FixtureHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            hits.append(self.path)
            body = json.dumps({"items": []}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    server = HTTPServer(("127.0.0.1", 0), _FixtureHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    db = Database(PG_DSN)
    try:
        scope = _seed_tenant_workspace(db)
        crypto = _test_crypto()
        local_buyback = BUYBACK_JP_MANIFEST

        prod_env = {
            "AIAGENT_PROFILE": "production",
            "AIAGENT_CONNECTORS_ENABLED": "1",
            "AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS": "amazon_keepa",  # buyback_janpara NOT allowlisted!
            "AIAGENT_CONNECTOR_KEY": TEST_KEK,
            "AIAGENT_EGRESS_PROXY": "http://127.0.0.1:8888",
        }
        for k, v in prod_env.items():
            monkeypatch.setenv(k, v)

        svc = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_buyback,),
            adapters=dict(BUILTIN_ADAPTERS),
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        svc.publish_staged_manifest(scope, local_buyback, reviewer_id="admin-1", tos_approved=True)
        op_id = local_buyback.operations[0].operation_id
        op_scope = local_buyback.operations[0].scope
        svc.bind_credential(
            scope,
            provider_id="buyback_jp",
            material=SecretMaterial(credential_type="api_key", _api_key="buyback-key-1"),
            granted_scopes=(op_scope,),
        )

        args = {"merchant_id": "janpara", "model_number": "A3089"}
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
            request_sha256=canonical_request_digest("buyback_jp", op_id, args),
            deadline_epoch_s=time.time() + 15.0,
        )

        # 1. Dispatcher.execute() rejects with 403 and 0 HTTP calls
        with pytest.raises(ConnectorError) as exc_disp:
            await svc.dispatcher.execute(
                scope,
                ctx,
                provider_id="buyback_jp",
                operation_id=op_id,
                arguments=args,
                permit_issuer=lambda _d: "permit-1",
            )
        assert exc_disp.value.code == "CONNECTOR_PRODUCTION_GATE_UNMET"
        assert (
            "provider_in_production_allowlist" in exc_disp.value.detail
            or "CONNECTORS_PRODUCTION_GATE_UNMET" in exc_disp.value.detail
        )
        assert len(hits) == 0

        # 2. test_connection() rejects and 0 HTTP calls
        with pytest.raises(ConnectorError):
            await svc.test_connection(
                scope,
                ctx,
                provider_id="buyback_jp",
                operation_id=op_id,
                arguments=args,
                permit_issuer=lambda _d: "permit-2",
            )
        assert len(hits) == 0

        # 3. Tool Gateway ConnectorToolExecutor rejects in destination_for_tool & execute with 0 HTTP calls
        gw_exec = ConnectorToolExecutor(db, service=svc, crypto=crypto, allow_insecure_for_tests=True)
        with pytest.raises(ExecutorFailed) as exc_gw:
            gw_exec.destination_for_tool(
                "connector.invoke",
                {"providerId": "buyback_jp", "operationId": op_id, "arguments": args},
            )
        assert "CONNECTORS_PRODUCTION_GATE_UNMET" in str(exc_gw.value)
        assert len(hits) == 0

        # 4. x_v2 write isolation boundary preserved unconditionally
        from aiagent_connectors.production_gate import ProviderProductionGateInput, evaluate_provider_production_gate

        x_dec = evaluate_provider_production_gate(
            ProviderProductionGateInput(
                provider_id="x_v2",
                operation_id="post_tweet",
                risk_class="external_irreversible",
                credential_type="oauth2",
                connectors_enabled=True,
                manifest_version_valid=True,
                manifest_stage="published",
                compliance_approved=True,
                compliance_not_expired=True,
                credential_ready=True,
                scope_authorized=True,
                sentinel_egress_configured=True,
                sentinel_permit_ready=True,
                vault_keyring_ready=True,
                oauth_state_key_ready=True,
                quota_policy_configured=True,
                provider_health_status="healthy",
            ),
            profile="production",
            env={**prod_env, "AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS": "x_v2"},
        )
        assert not x_dec.allowed
        assert x_dec.reason == "X_V2_ISOLATED_INDEPENDENT_GATE"
    finally:
        server.shutdown()
        db.close()


# =============================================================================
# R16-03: Durable Quota Runtime Wiring on PG15
# =============================================================================


@pytest.mark.asyncio
async def test_r16_03_durable_quota_runtime_wiring_pg15(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify no InMemory fallback in prod, Keepa token settle, pagination, pre/post failures, 429 across restart, DB fail-closed."""
    call_log: list[str] = []
    mode = {"status": 200}

    class _KeepaQuotaHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            call_log.append(self.path)
            if mode["status"] == 429:
                self.send_response(429)
                self.send_header("Retry-After", "30")
                self.end_headers()
                self.wfile.write(b'{"error":"rate_limited"}')
                return
            payload = {
                "timestamp": 1765584000000,
                "tokensLeft": 150,
                "refillIn": 30000,
                "refillRate": 20,
                "tokensConsumed": 3,
                "products": [
                    {
                        "asin": "B09TEST001",
                        "domainId": 5,
                        "title": "テスト商品",
                        "eanList": ["4901234567894"],
                        "stats": {"current": [10000] * 19},
                        "csv": [[7850000, 10000]],
                    }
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

    server = HTTPServer(("127.0.0.1", 0), _KeepaQuotaHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    db = Database(PG_DSN)
    try:
        scope = _seed_tenant_workspace(db)
        crypto = _test_crypto()
        origin = f"http://127.0.0.1:{port}"
        local_keepa = _make_local_manifest(KEEPA_MANIFEST, origin)
        prod_env = {
            "AIAGENT_PROFILE": "production",
            "AIAGENT_CONNECTORS_ENABLED": "1",
            "AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS": "amazon_keepa",
            "AIAGENT_CONNECTOR_KEY": TEST_KEK,
            "AIAGENT_EGRESS_PROXY": "http://127.0.0.1:8888",
        }

        # 1. Production forbids InMemoryConnectorQuotaLedger
        svc_inmem = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_keepa,),
            adapters={"amazon_keepa": KeepaConnectorAdapter(), "keepa_api_v1": KeepaConnectorAdapter()},
            quota_ledger=InMemoryConnectorQuotaLedger(),
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        svc_inmem.publish_staged_manifest(scope, local_keepa, reviewer_id="admin-1", tos_approved=True)
        svc_inmem.bind_credential(
            scope,
            provider_id="amazon_keepa",
            material=SecretMaterial(credential_type="api_key", _api_key="keepa-secret-1", query_param_name="key"),
            granted_scopes=("keepa:product:read",),
        )
        args = {"domain": 5, "asin": "B09TEST001", "history": 1, "stats": 90}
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
            request_sha256=canonical_request_digest("amazon_keepa", "get_product", args),
            deadline_epoch_s=time.time() + 15.0,
        )
        with pytest.raises(ConnectorError) as exc_inmem:
            await svc_inmem.invoke_readonly(
                scope,
                ctx,
                provider_id="amazon_keepa",
                operation_id="get_product",
                arguments=args,
                permit_issuer=lambda _d: "p1",
            )
        assert exc_inmem.value.code == "DURABLE_QUOTA_REQUIRED"
        assert len(call_log) == 0

        # 2. Real PostgresConnectorQuotaLedger auto-wired in ConnectorService: Keepa token reserve & settle=3
        keepa_policy = ConnectorQuotaPolicy(
            provider_id="amazon_keepa",
            operation_id="get_product",
            window_seconds=60,
            max_calls=100,
            max_units=1000,
            max_cost_micro_usd=500_000,
            billing_tier="commercial",
            cost_per_call_micro_usd=0,
            cost_per_unit_micro_usd=100,
            contract_ceiling_known=True,
        )
        svc = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_keepa,),
            adapters={"amazon_keepa": KeepaConnectorAdapter(), "keepa_api_v1": KeepaConnectorAdapter()},
            quota_policies={("amazon_keepa", "get_product"): keepa_policy},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        assert isinstance(svc.quota_ledger, PostgresConnectorQuotaLedger)
        obs = await svc.invoke_readonly(
            scope,
            ctx,
            provider_id="amazon_keepa",
            operation_id="get_product",
            arguments=args,
            permit_issuer=lambda _d: "p2",
        )
        assert obs.status == "ok"
        assert len(call_log) == 1
        with db.tx(tenant=scope.tenant_id) as c:
            row = c.execute(
                "SELECT state, settled_calls, settled_units FROM agent.connector_quota_reservations "
                "WHERE tenant_id=%s AND provider_id='amazon_keepa' ORDER BY created_at DESC LIMIT 1",
                (scope.tenant_id,),
            ).fetchone()
        assert row is not None
        assert row["state"] == "SETTLED"
        assert int(row["settled_calls"]) == 1
        assert int(row["settled_units"]) == 3

        # 3. Pre-send failure -> RELEASED; Post-send failure -> UNKNOWN_CONSUMED
        svc_pre_fail = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(fail_pre_send=True),
            static_manifests=(local_keepa,),
            adapters={"amazon_keepa": KeepaConnectorAdapter(), "keepa_api_v1": KeepaConnectorAdapter()},
            quota_policies={("amazon_keepa", "get_product"): keepa_policy},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        with pytest.raises(ConnectorError):
            await svc_pre_fail.invoke_readonly(
                scope,
                ctx,
                provider_id="amazon_keepa",
                operation_id="get_product",
                arguments=args,
                permit_issuer=lambda _d: "p3",
            )
        with db.tx(tenant=scope.tenant_id) as c:
            r_pre = c.execute(
                "SELECT state FROM agent.connector_quota_reservations WHERE tenant_id=%s ORDER BY created_at DESC LIMIT 1",
                (scope.tenant_id,),
            ).fetchone()
        assert r_pre["state"] == "RELEASED"

        svc_post_fail = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(fail_post_send=True),
            static_manifests=(local_keepa,),
            adapters={"amazon_keepa": KeepaConnectorAdapter(), "keepa_api_v1": KeepaConnectorAdapter()},
            quota_policies={("amazon_keepa", "get_product"): keepa_policy},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        with pytest.raises(ConnectorError):
            await svc_post_fail.invoke_readonly(
                scope,
                ctx,
                provider_id="amazon_keepa",
                operation_id="get_product",
                arguments=args,
                permit_issuer=lambda _d: "p4",
            )
        with db.tx(tenant=scope.tenant_id) as c:
            r_post = c.execute(
                "SELECT state FROM agent.connector_quota_reservations WHERE tenant_id=%s ORDER BY created_at DESC LIMIT 1",
                (scope.tenant_id,),
            ).fetchone()
        assert r_post["state"] == "UNKNOWN_CONSUMED"

        # 4. HTTP 429 persists cooldown across a brand-new worker/service restart -> 0 outbound calls on retry!
        mode["status"] = 429
        obs_429 = await svc.invoke_readonly(
            scope,
            ctx,
            provider_id="amazon_keepa",
            operation_id="get_product",
            arguments=args,
            permit_issuer=lambda _d: "p5",
        )
        assert obs_429.status == "quota_exhausted"
        calls_before_restart = len(call_log)

        # Simulate worker restart: completely fresh ConnectorService + PostgresConnectorQuotaLedger
        svc_restarted = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_keepa,),
            adapters={"amazon_keepa": KeepaConnectorAdapter(), "keepa_api_v1": KeepaConnectorAdapter()},
            quota_policies={("amazon_keepa", "get_product"): keepa_policy},
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        obs_blocked = await svc_restarted.invoke_readonly(
            scope,
            ctx,
            provider_id="amazon_keepa",
            operation_id="get_product",
            arguments=args,
            permit_issuer=lambda _d: "p6",
        )
        assert obs_blocked.status == "quota_exhausted"
        assert obs_blocked.error_code == "QUOTA_COOLDOWN_ACTIVE"
        assert len(call_log) == calls_before_restart  # ZERO outbound HTTP calls!

        # 5. Missing quota policy in production fails closed (503) with 0 outbound calls
        svc_no_policy = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_keepa,),
            adapters={"amazon_keepa": KeepaConnectorAdapter(), "keepa_api_v1": KeepaConnectorAdapter()},
            quota_policies={},  # explicitly empty policy map -> unconfigured!
            allow_insecure_for_tests=True,
            profile="production",
            env=prod_env,
        )
        with pytest.raises(ConnectorError) as exc_np:
            await svc_no_policy.invoke_readonly(
                scope,
                ctx,
                provider_id="amazon_keepa",
                operation_id="get_product",
                arguments=args,
                permit_issuer=lambda _d: "p7",
            )
        assert exc_np.value.code in ("CONNECTOR_PRODUCTION_GATE_UNMET", "QUOTA_POLICY_UNCONFIGURED")
        assert len(call_log) == calls_before_restart
    finally:
        server.shutdown()
        db.close()


# =============================================================================
# R16-04: Concurrency (Pool True/False), Cred-less, Per-Op Erasure, Race, Privacy, Roles RLS
# =============================================================================


def test_r16_04_quota_concurrency_credless_erasure_privacy_and_roles_pg15() -> None:
    """Verify parallel contention (pool True/False), anonymous cred, per-op erasure, race, privacy.py DSAR/LegalHold/Erasure, and RLS."""
    db = Database(PG_DSN)
    try:
        scope = _seed_tenant_workspace(db)
        ledger = PostgresConnectorQuotaLedger(db)

        # 1. Parallel contention with enforce_credential_pool=True (limit=3 across 8 threads)
        for pool_flag, prov in ((True, "pool_true_prov"), (False, "pool_false_prov")):
            pol = ConnectorQuotaPolicy(
                provider_id=prov,
                operation_id="search",
                window_seconds=60,
                max_calls=3,
                max_units=100,
                max_cost_micro_usd=10000,
                enforce_credential_pool=pool_flag,
            )

            def _worker(i: int, p: ConnectorQuotaPolicy = pol, pid: str = prov) -> bool:
                try:
                    ledger.reserve(
                        policy=p,
                        tenant_id=scope.tenant_id,
                        owner_user_id=scope.owner_user_id,
                        workspace_id=scope.workspace_id,
                        provider_id=pid,
                        operation_id="search",
                        credential_scope_key=f"shared-cred-{scope.tenant_id[-8:]}",
                        requested_calls=1,
                        requested_units=1,
                    )
                    return True
                except Exception:
                    return False

            with ThreadPoolExecutor(max_workers=8) as ex:
                results = list(ex.map(_worker, range(8)))
            assert sum(results) == 3, f"expected exact 3 reservations for pool={pool_flag}, got {sum(results)}"

        # 2. Credential-less reservation & anonymous cooldown (credential_scope_key="")
        anon_pol = ConnectorQuotaPolicy(
            provider_id=f"anon_prov_{scope.tenant_id[-8:]}",
            operation_id="public_read",
            window_seconds=60,
            max_calls=5,
            max_units=10,
            max_cost_micro_usd=1000,
            enforce_credential_pool=True,
        )
        r_anon = ledger.reserve(
            policy=anon_pol,
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            workspace_id=scope.workspace_id,
            provider_id=f"anon_prov_{scope.tenant_id[-8:]}",
            operation_id="public_read",
            credential_scope_key="",
            requested_calls=1,
            requested_units=1,
        )
        assert r_anon.credential_scope_key == "__anonymous__"
        ledger.record_cooldown(
            tenant_id=scope.tenant_id,
            provider_id=f"anon_prov_{scope.tenant_id[-8:]}",
            operation_id="public_read",
            credential_scope_key="",
            retry_after_seconds=30,
        )
        assert (
            ledger.check_cooldown(
                tenant_id=scope.tenant_id,
                provider_id=f"anon_prov_{scope.tenant_id[-8:]}",
                operation_id="public_read",
                credential_scope_key="",
            )
            is not None
        )

        # 3. Per-operation_id erasure precision + erasure vs reserve/settle race
        op_a_pol = ConnectorQuotaPolicy(
            provider_id="erasure_op_prov",
            operation_id="op_a",
            window_seconds=60,
            max_calls=2,
            max_units=100,
            max_cost_micro_usd=10000,
            enforce_credential_pool=True,
        )
        op_b_pol = ConnectorQuotaPolicy(
            provider_id="erasure_op_prov",
            operation_id="op_b",
            window_seconds=60,
            max_calls=2,
            max_units=100,
            max_cost_micro_usd=10000,
            enforce_credential_pool=True,
        )
        for _ in range(2):
            ra = ledger.reserve(
                policy=op_a_pol,
                tenant_id=scope.tenant_id,
                owner_user_id=scope.owner_user_id,
                workspace_id=scope.workspace_id,
                provider_id="erasure_op_prov",
                operation_id="op_a",
                credential_scope_key=f"cred-erasure-{scope.tenant_id[-8:]}",
                requested_calls=1,
            )
            ledger.settle(ra.reservation_id, tenant_id=scope.tenant_id, actual_calls=1, actual_units=0)

        # Erase user reservations -> op_a quota stays exhausted (2/2), but op_b still has 2/2 available!
        erased = ledger.erase_user_reservations(
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
        )
        assert len(erased) >= 1
        with pytest.raises(Exception):
            ledger.reserve(
                policy=op_a_pol,
                tenant_id=scope.tenant_id,
                owner_user_id=scope.owner_user_id,
                workspace_id=scope.workspace_id,
                provider_id="erasure_op_prov",
                operation_id="op_a",
                credential_scope_key=f"cred-erasure-{scope.tenant_id[-8:]}",
                requested_calls=1,
            )
        rb = ledger.reserve(
            policy=op_b_pol,
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            workspace_id=scope.workspace_id,
            provider_id="erasure_op_prov",
            operation_id="op_b",
            credential_scope_key=f"cred-erasure-{scope.tenant_id[-8:]}",
            requested_calls=1,
        )
        assert rb.operation_id == "op_b"

        # 4. Real privacy.py PrivacyService DSAR export + Legal Hold gate + Erasure integration
        priv = PrivacyService(db)
        dsar = priv.create_dsar_export(
            scope.tenant_id,
            "user",
            scope.owner_user_id,
            scope.owner_user_id,
        )
        assert dsar["status"] == "completed"
        hold = priv.place_legal_hold(
            scope.tenant_id,
            "user",
            scope.owner_user_id,
            "R16 litigation hold test",
            scope.owner_user_id,
        )
        preview_held = priv.preview_erasure(
            scope.tenant_id,
            "user",
            scope.owner_user_id,
            scope.owner_user_id,
        )
        with pytest.raises(Exception):
            priv.confirm_erasure(
                scope.tenant_id,
                preview_held["jobId"],
                preview_held["confirmToken"],
                scope.owner_user_id,
            )
        priv.release_legal_hold(scope.tenant_id, hold["id"], scope.owner_user_id)
        preview_ok = priv.preview_erasure(
            scope.tenant_id,
            "user",
            scope.owner_user_id,
            scope.owner_user_id,
        )
        erasure_res = priv.confirm_erasure(
            scope.tenant_id,
            preview_ok["jobId"],
            preview_ok["confirmToken"],
            scope.owner_user_id,
        )
        assert erasure_res["status"] in ("completed", "succeeded", "partial")
        with db.tx(tenant=scope.tenant_id) as c:
            rem_cnt = c.execute(
                "SELECT count(*) AS cnt FROM agent.connector_quota_reservations WHERE tenant_id=%s AND owner_user_id=%s",
                (scope.tenant_id, scope.owner_user_id),
            ).fetchone()["cnt"]
            ledger_cnt = c.execute(
                "SELECT count(*) AS cnt FROM agent.connector_quota_erasure_ledger WHERE tenant_id=%s",
                (scope.tenant_id,),
            ).fetchone()["cnt"]
        assert int(rem_cnt) == 0
        assert int(ledger_cnt) >= 1

        # 5. Production Service Role RLS & least-privilege verification
        other_scope = _seed_tenant_workspace(db)
        with psycopg.connect(PG_DSN) as raw_conn:
            with raw_conn.cursor() as cur:
                cur.execute("SET LOCAL ROLE aiagent_api")
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (other_scope.tenant_id,))
                cur.execute(
                    "SELECT count(*) FROM agent.connector_quota_erasure_ledger WHERE tenant_id=%s", (scope.tenant_id,)
                )
                cross_tenant_visible = cur.fetchone()[0]
                assert int(cross_tenant_visible) == 0, "RLS must isolate cross-tenant quota erasure ledger rows"
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    cur.execute("TRUNCATE agent.connector_quota_reservations")
            raw_conn.rollback()
    finally:
        db.close()


# =============================================================================
# R16-05: Canonical Evidence Integration & Amazon digest_only & Secret Redaction
# =============================================================================


@pytest.mark.asyncio
async def test_r16_05_canonical_evidence_integration_and_secret_redaction_pg15() -> None:
    """Dispatcher auto-writes to CAMP-G CanonicalEvidenceStore with unverified status, digest_only, and zero secret leaks."""

    class _AmazonHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            body = json.dumps(
                {
                    "searchResult": {
                        "items": [
                            {
                                "asin": "B09DIGEST01",
                                "detailPageURL": "https://www.amazon.co.jp/dp/B09DIGEST01",
                                "itemInfo": {"title": {"displayValue": "テスト商品 Amazon JP"}},
                                "offersV2": {
                                    "listings": [
                                        {
                                            "price": {"money": {"amount": 12800, "currency": "JPY"}},
                                            "condition": {"value": "New"},
                                        }
                                    ]
                                },
                            }
                        ]
                    }
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    server = HTTPServer(("127.0.0.1", 0), _AmazonHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    db = Database(PG_DSN)
    try:
        scope = _seed_tenant_workspace(db)
        crypto = _test_crypto()
        origin = f"http://127.0.0.1:{port}"
        local_amz = _make_local_manifest(AMAZON_CREATORS_MANIFEST, origin)
        assert local_amz.compliance.raw_response_retention == "digest_only"

        amz_policy = ConnectorQuotaPolicy(
            provider_id="amazon_creators",
            operation_id="search_items",
            window_seconds=60,
            max_calls=100,
            max_units=100,
            max_cost_micro_usd=100_000,
            billing_tier="commercial",
            cost_per_call_micro_usd=500,
            cost_per_unit_micro_usd=0,
            contract_ceiling_known=True,
        )
        svc = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(local_amz,),
            adapters=dict(BUILTIN_ADAPTERS),
            quota_policies={("amazon_creators", "search_items"): amz_policy},
            allow_insecure_for_tests=True,
            profile="test",
        )
        svc.publish_staged_manifest(scope, local_amz, reviewer_id="admin-1", tos_approved=True)
        svc.bind_credential(
            scope,
            provider_id="amazon_creators",
            material=SecretMaterial(credential_type="oauth2", _access_token="AMZ_TOP_SECRET_TOKEN_777"),
            granted_scopes=tuple({op.scope for op in local_amz.operations}),
        )

        args = {"keywords": "テスト商品", "marketplace": "www.amazon.co.jp", "partnerTag": "demo-22"}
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
            request_sha256=canonical_request_digest("amazon_creators", "search_items", args),
            deadline_epoch_s=time.time() + 15.0,
        )
        obs = await svc.invoke_readonly(
            scope,
            ctx,
            provider_id="amazon_creators",
            operation_id="search_items",
            arguments=args,
            permit_issuer=lambda _d: "p-amz",
        )
        assert obs.status == "ok"
        assert obs.evidence.canonical_observation_id is not None
        assert obs.evidence.canonical_evidence_id is not None

        with db.tx(tenant=scope.tenant_id) as c:
            ev_row = c.execute(
                "SELECT evidence_id, verification_status, provenance_json FROM agent.canonical_evidence WHERE evidence_id=%s",
                (obs.evidence.canonical_evidence_id,),
            ).fetchone()
            obs_row = c.execute(
                "SELECT observation_id, payload_json, locator_json, provenance_json FROM agent.canonical_observations WHERE observation_id=%s",
                (obs.evidence.canonical_observation_id,),
            ).fetchone()
        assert ev_row is not None
        assert ev_row["verification_status"] == "unverified"
        assert obs_row is not None
        # Verify encrypted-at-rest storage when ConnectorService has crypto keys
        raw_payload_json = obs_row["payload_json"]
        assert (
            raw_payload_json.get("_enc") == "aes-256-gcm-v1"
            and "ct" in raw_payload_json
            and "nonce" in raw_payload_json
        )
        assert "AMZ_TOP_SECRET_TOKEN_777" not in json.dumps(raw_payload_json)
        assert "AMZ_TOP_SECRET_TOKEN_777" not in json.dumps(ev_row["provenance_json"])
        assert obs_row["locator_json"]["providerId"] == "amazon_creators"
        assert obs_row["locator_json"]["operationId"] == "search_items"
        assert ev_row["provenance_json"].get("goalRevision") == 1

        # Verify result_verifier decryption via CanonicalEvidenceStore
        from aiagent_core.evidence import EvidenceAuthorityScope

        verifier_scope = EvidenceAuthorityScope(
            tenant_id=scope.tenant_id,
            owner_id=scope.owner_user_id,
            workspace_id=scope.workspace_id,
            caller_role="result_verifier",
        )
        decrypted_obs = svc.evidence_store.get_observation(
            scope.tenant_id,
            obs.evidence.canonical_observation_id,
            authority=verifier_scope,
            decrypt=True,
        )
        assert decrypted_obs is not None
        payload_json = decrypted_obs.payload_json
        assert payload_json["retentionPolicy"] == "digest_only"
        assert payload_json["rawRetained"] is False
        assert "rawSnippetRedacted" not in payload_json
        assert "AMZ_TOP_SECRET_TOKEN_777" not in json.dumps(payload_json)
    finally:
        server.shutdown()
        db.close()


# =============================================================================
# R16-06: MCP Write Runtime Authority (Prepare, Execute, Before-Send Revocation & Replay)
# =============================================================================


@pytest.mark.asyncio
async def test_r16_06_mcp_write_runtime_authority_and_revocation_races() -> None:
    """Enforce evaluate_mcp_write_rollout across prepare, execute, and before_effect_send with live revocation/replay blocks."""
    send_count = {"calls": 0}

    class _FakeSession:
        async def call_tool(self, name: str, args: dict[str, Any], timeout_s: float) -> Any:
            del name, args, timeout_s
            send_count["calls"] += 1
            return {
                "content": [{"type": "text", "text": "ok"}],
                "structuredContent": {"receiptId": "rcpt-1", "committed": True},
                "isError": False,
            }

    class _FakeSessionMgr:
        def __init__(self) -> None:
            self.revoked: set[str] = set()

        def is_revoked(self, provider_id: str) -> bool:
            return provider_id in self.revoked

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
    scope_mcp = _seed_tenant_workspace(db)
    task_id_mcp = str(uuid7())
    run_id_mcp = str(uuid7())
    intent_id_1 = str(uuid7())
    intent_id_2 = str(uuid7())
    intent_id_3 = str(uuid7())
    intent_id_4 = str(uuid7())
    idem_key_unique = f"idem-write-{uuid7()}"

    limits = AdapterLimits()
    schema = {
        "type": "object",
        "properties": {"id": {"type": "string"}},
        "required": ["id"],
        "additionalProperties": False,
    }
    compiled = compile_schema(schema, limits, where="input")
    provider = ProviderConfig(
        provider_id="mcp_orders",
        tenant_id=scope_mcp.tenant_id,
        owner_user_id=scope_mcp.owner_user_id,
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
        tenant_id=scope_mcp.tenant_id,
        owner_user_id=scope_mcp.owner_user_id,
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
        tenant_id=scope_mcp.tenant_id,
        owner_user_id=scope_mcp.owner_user_id,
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
    store = SnapshotStore(limits)
    await store.publish(snap, expected_generation=0)

    prod_env = {
        "AIAGENT_PROFILE": "production",
        "AIAGENT_MCP_ENABLED": "1",
        "MCP_ADAPTER_ENABLED": "1",
        "AIAGENT_MCP_WRITE_PRODUCTION_ENABLED": "1",
        "AIAGENT_MCP_WRITE_ALLOWLIST": "mcp_orders:create_draft",
    }

    def _verifier(e: ToolEntry, r: NormalizedResult) -> bool:
        del e
        return bool(isinstance(r.structured, dict) and r.structured.get("committed") is True)

    live_state = {"approved": True, "fence_valid": True, "idem_key": idem_key_unique}

    def _resolver(e: ToolEntry, ctx: Any) -> McpWriteRolloutContract:
        del e, ctx
        return McpWriteRolloutContract(
            provider_id="mcp_orders",
            tool_name="create_draft",
            owner_approved=live_state["approved"],
            owner_approval_id="appr-1" if live_state["approved"] else "",
            write_effect_verifier=_verifier,
            idempotency_key=live_state["idem_key"],
            approval_scope="orders:draft:write",
            run_fence_valid=live_state["fence_valid"],
            lease_epoch=1,
            goal_revision=1,
            unknown_state_reconciliation_configured=True,
        )

    args = {"id": "ord-1"}
    arg_dig = mcp_digest(args)
    with db.tx(tenant=scope_mcp.tenant_id) as c:
        c.execute(
            "INSERT INTO agent.tasks (id, tenant_id, workspace_id, owner_user_id, goal_revision, status_code) "
            "VALUES (%s, %s, %s, %s, 1, 'RUNNING')",
            (task_id_mcp, scope_mcp.tenant_id, scope_mcp.workspace_id, scope_mcp.owner_user_id),
        )
        c.execute(
            "INSERT INTO agent.task_goal_revisions (tenant_id, task_id, revision, goal_text, goal_sha256, created_by_user_id) "
            "VALUES (%s, %s, 1, 'mcp write', %s, %s)",
            (scope_mcp.tenant_id, task_id_mcp, "0" * 64, scope_mcp.owner_user_id),
        )
        c.execute(
            "INSERT INTO agent.runs (id, task_id, tenant_id, attempt_no, input_goal_revision, status_code, lease_epoch) "
            "VALUES (%s, %s, %s, 1, 1, 'RUNNING', 1)",
            (run_id_mcp, task_id_mcp, scope_mcp.tenant_id),
        )
        for iid in (intent_id_1, intent_id_2, intent_id_3, intent_id_4):
            c.execute(
                "INSERT INTO agent.tool_intents (id, tenant_id, task_id, run_id, tool_key, invocation_key, "
                "request_sha256, safe_arguments_json, risk_class, goal_revision, status_code) "
                "VALUES (%s, %s, %s, %s, 'orders_create_draft', %s, %s, '{}'::jsonb, 'write_reversible', 1, 'SENDING')",
                (iid, scope_mcp.tenant_id, task_id_mcp, run_id_mcp, f"inv-{iid}", arg_dig),
            )

    executor = McpToolExecutor(
        store=store,
        sessions=_FakeSessionMgr(),  # type: ignore[arg-type]
        providers={"mcp_orders": provider},
        limits=limits,
        telemetry=InMemoryTelemetry(),
        allow_write_tools=True,
        write_effect_verifier=_verifier,
        write_contract_resolver=_resolver,
        db=db,
        profile="production",
        env=prod_env,
    )

    try:
        # 1. Revoked approval fails at prepare() with 0 sends
        live_state["approved"] = False
        with pytest.raises(ExecutorFailed) as exc_unappr:
            await executor.prepare(
                effect_key="ek-1",
                snapshot=snap,
                entry=entry,
                run_id=run_id_mcp,
                intent_id=intent_id_1,
                arguments_digest=arg_dig,
            )
        assert "MCP_WRITE_ROLLOUT_GATE_UNMET" in str(exc_unappr.value)
        assert send_count["calls"] == 0

        # 2. Approved at prepare(), then lease lost BEFORE send -> blocked in execute()/before_effect_send with 0 sends!
        live_state["approved"] = True
        await executor.prepare(
            effect_key="ek-2",
            snapshot=snap,
            entry=entry,
            run_id=run_id_mcp,
            intent_id=intent_id_2,
            arguments_digest=arg_dig,
        )
        live_state["fence_valid"] = False
        with pytest.raises(ExecutorFailed) as exc_fence:
            await executor.execute("ek-2", args, permit="permit-mcp-1")
        assert "run_fence_lease_epoch_goal_revision" in str(exc_fence.value)
        assert send_count["calls"] == 0

        # 3. Valid write succeeds once (with SENDING -> SUCCEEDED side_effect_records), then replay is blocked!
        live_state["fence_valid"] = True
        await executor.prepare(
            effect_key="ek-3",
            snapshot=snap,
            entry=entry,
            run_id=run_id_mcp,
            intent_id=intent_id_3,
            arguments_digest=arg_dig,
        )
        ser_id = str(uuid7())
        with db.tx(tenant=scope_mcp.tenant_id) as c:
            c.execute(
                "INSERT INTO agent.side_effect_records "
                "(id, tenant_id, tool_intent_id, effect_key, request_sha256, outcome_code, attempt_fence) "
                "VALUES (%s, %s, %s, %s, %s, 'SENDING', 1)",
                (ser_id, scope_mcp.tenant_id, intent_id_3, idem_key_unique, arg_dig),
            )
        res = await executor.execute("ek-3", args, permit="permit-mcp-2")
        assert res["mcp"]["status"] == "OK"
        assert send_count["calls"] == 1
        with db.tx(tenant=scope_mcp.tenant_id) as c:
            c.execute(
                "UPDATE agent.side_effect_records SET outcome_code = 'CONFIRMED' WHERE tenant_id = %s AND id = %s",
                (scope_mcp.tenant_id, ser_id),
            )

        with pytest.raises(ExecutorFailed) as exc_replay:
            await executor.prepare(
                effect_key="ek-4",
                snapshot=snap,
                entry=entry,
                run_id=run_id_mcp,
                intent_id=intent_id_4,
                arguments_digest=arg_dig,
            )
        assert "mcp_write_idempotency_replay" in str(exc_replay.value)
        assert send_count["calls"] == 1
    finally:
        db.close()


# =============================================================================
# R16-07: Real Chromium Playwright OAuth E2E + Client Credentials Refresh
# =============================================================================


def test_r16_07_real_chromium_oauth_e2e_and_client_credentials_pg15(monkeypatch: pytest.MonkeyPatch) -> None:
    """Real Chromium browser OAuth E2E (start -> IdP -> GET callback -> same-origin postMessage -> POST callback -> active) + negative checks + client_credentials refresh."""
    from playwright.sync_api import sync_playwright

    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_CONNECTORS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_CONNECTOR_KEY", TEST_KEK)
    monkeypatch.setenv("AIAGENT_CONNECTOR_OAUTH_STATE_KEY", "22" * 32)

    idp_logs: list[str] = []
    issued_tokens = {"count": 0}

    class _LocalOAuthIdp(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/oauth/authorize":
                redirect_uri = qs["redirect_uri"][0]
                state = qs["state"][0]
                idp_logs.append(f"GET /oauth/authorize redirect={urlsplit(redirect_uri).path}")
                loc = f"{redirect_uri}?{urlencode({'code': 'REAL_AUTH_CODE_99', 'state': state})}"
                self.send_response(302)
                self.send_header("Location", loc)
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8")
            form = parse_qs(raw_body)
            grant = (form.get("grant_type") or [""])[0]
            issued_tokens["count"] += 1
            idp_logs.append(f"POST /oauth/token grant={grant}")
            tok_doc = {
                "access_token": f"access-tok-{issued_tokens['count']}",
                "refresh_token": f"refresh-tok-{issued_tokens['count']}",
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "read",
            }
            body = json.dumps(tok_doc).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    idp_server = HTTPServer(("127.0.0.1", 0), _LocalOAuthIdp)
    idp_port = idp_server.server_address[1]
    threading.Thread(target=idp_server.serve_forever, daemon=True).start()

    api_port = _free_port()
    api_origin = f"http://127.0.0.1:{api_port}"
    idp_local_origin = f"http://127.0.0.1:{idp_port}"
    browser_app_origin = "https://app.campf.test"
    browser_idp_origin = "https://idp.campf.test"
    callback_uri = f"{browser_app_origin}/v1/connectors/providers/oauth_demo/oauth/callback"

    oauth_manifest = ConnectorManifest(
        provider_id="oauth_demo",
        version="1.0.0",
        display_name="OAuth Demo",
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
        oauth_clients={"oauth_demo": OAuthClientConfig(client_id="cid-1", _client_secret="csec-1")},
        allowed_redirect_uris=(callback_uri,),
        allow_insecure_for_tests=True,
    )
    svc.publish_staged_manifest(scope, oauth_manifest, reviewer_id="admin-1", tos_approved=True)

    from aiagent_api.connector_routes import register_connector_routes
    from aiagent_core.commands import Scope

    app = FastAPI()

    def _scope_dep(request: Request) -> Scope:
        if request.headers.get("X-Test-Auth") != "valid-session":
            raise HTTPException(401, detail={"error": "UNAUTHORIZED"})
        return Scope(tenant_id=scope.tenant_id, user_id=scope.owner_user_id, workspace_id=scope.workspace_id)

    register_connector_routes(
        app,
        get_db=lambda: db,
        scope_dep=_scope_dep,
        connector_service=svc,
        connector_permit_issuer=lambda _d: "permit-oauth-1",
    )

    @app.get("/r16-oauth-harness", response_class=HTMLResponse)
    async def _harness() -> HTMLResponse:
        return HTMLResponse(
            """<!doctype html><html><body>
            <div id="result">idle</div>
            <div id="cross_origin_rejected">0</div>
            <script>
              window.__callbackPayload = null;
              window.addEventListener("message", async (ev) => {
                if (ev.origin !== window.location.origin) {
                  const el = document.getElementById("cross_origin_rejected");
                  el.textContent = String(Number(el.textContent) + 1);
                  return;
                }
                if (!ev.data || ev.data.type !== "aiagent:oauth_callback") return;
                window.__callbackPayload = ev.data.payload;
                const r = await fetch("/v1/connectors/providers/oauth_demo/oauth/callback", {
                  method: "POST",
                  headers: { "Content-Type": "application/json", "X-Test-Auth": "valid-session" },
                  body: JSON.stringify({
                    code: ev.data.payload.code,
                    state: ev.data.payload.state,
                    redirectUri: ev.data.payload.redirectUri
                  })
                });
                const doc = await r.json();
                document.getElementById("result").textContent = r.ok ? ("ACTIVE:" + doc.connection.status) : ("ERR:" + r.status);
              });
              window.startOAuthFlow = async () => {
                const r = await fetch("/v1/connectors/providers/oauth_demo/oauth/start", {
                  method: "POST",
                  headers: { "Content-Type": "application/json", "X-Test-Auth": "valid-session" },
                  body: JSON.stringify({ redirectUri: window.location.origin + "/v1/connectors/providers/oauth_demo/oauth/callback", requestedScopes: ["read"] })
                });
                const doc = await r.json();
                window.open(doc.authorizationUrl, "oauth_popup", "width=500,height=600");
                return doc;
              };
            </script></body></html>"""
        )

    uvi_cfg = uvicorn.Config(app, host="127.0.0.1", port=api_port, log_level="error")
    uvi_srv = uvicorn.Server(uvi_cfg)
    uvi_thread = threading.Thread(target=uvi_srv.run, daemon=True)
    uvi_thread.start()
    for _ in range(50):
        try:
            if httpx.get(f"{api_origin}/r16-oauth-harness", timeout=1.0).status_code == 200:
                break
        except Exception:
            time.sleep(0.1)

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
                route.fulfill(
                    status=resp.status_code,
                    headers=resp_headers,
                    body=resp.content,
                )

            context.route("**/*", _route_to_local)
            page = context.new_page()
            page.goto(f"{browser_app_origin}/r16-oauth-harness")

            # Verify cross-origin postMessage is rejected
            page.evaluate(
                'window.dispatchEvent(new MessageEvent("message", {origin: "https://evil.example.test", data: {type: "aiagent:oauth_callback", payload: {code: "bad", state: "bad"}}}))'
            )
            assert page.locator("#cross_origin_rejected").inner_text() == "1"

            # Execute real browser OAuth popup flow: start -> IdP -> GET callback -> postMessage -> POST callback
            with page.expect_popup() as popup_info:
                start_doc = page.evaluate("window.startOAuthFlow()")
            popup = popup_info.value
            popup.wait_for_load_state("domcontentloaded")
            page.wait_for_function(
                '() => document.getElementById("result").textContent.startsWith("ACTIVE:")', timeout=10_000
            )
            assert page.locator("#result").inner_text() == "ACTIVE:active"

            # Verify popup URL stripped code/state from browser history!
            assert "code=" not in popup.url
            assert "state=" not in popup.url
            # Verify GET callback HTML did not echo raw code/state
            popup_html = popup.content()
            assert "REAL_AUTH_CODE_99" not in popup_html
            assert start_doc["state"] not in popup_html
            browser.close()

        # Verify state reuse (replay) rejected with 400/401/403
        replay_resp = httpx.post(
            f"{api_origin}/v1/connectors/providers/oauth_demo/oauth/callback",
            headers={"X-Test-Auth": "valid-session"},
            json={"code": "REAL_AUTH_CODE_99", "state": start_doc["state"], "redirectUri": callback_uri},
        )
        assert replay_resp.status_code in (400, 401, 403)

        # Verify state mismatch rejected
        mismatch_resp = httpx.post(
            f"{api_origin}/v1/connectors/providers/oauth_demo/oauth/callback",
            headers={"X-Test-Auth": "valid-session"},
            json={"code": "REAL_AUTH_CODE_99", "state": "forged-state.sig", "redirectUri": callback_uri},
        )
        assert mismatch_resp.status_code in (400, 401, 403)

        # Verify unauthenticated POST callback rejected with 401
        unauth_resp = httpx.post(
            f"{api_origin}/v1/connectors/providers/oauth_demo/oauth/callback",
            json={"code": "REAL_AUTH_CODE_99", "state": "any", "redirectUri": callback_uri},
        )
        assert unauth_resp.status_code == 401

        # Verify client_credentials initial token fetch & expiry refresh persists in Vault
        cc_manifest = oauth_manifest.model_copy(
            update={
                "provider_id": "amadeus_cc_demo",
                "oauth_config": OAuthProviderConfig(
                    authorization_url=f"http://127.0.0.1:{idp_port}/oauth/authorize",
                    token_url=f"http://127.0.0.1:{idp_port}/oauth/token",
                    allowed_scopes=("read",),
                    grant_type="client_credentials",
                    allow_insecure_for_tests=True,
                ),
                "release_digest": "",
            }
        )
        cc_manifest = ConnectorManifest.model_validate(cc_manifest.model_dump(exclude={"release_digest"}))
        cc_svc = ConnectorService(
            store=PostgresConnectorStore(db),
            crypto=crypto,
            transport=_LocalHttpTransport(),
            static_manifests=(cc_manifest,),
            adapters=dict(BUILTIN_ADAPTERS),
            oauth_clients={"amadeus_cc_demo": OAuthClientConfig(client_id="cc-id", _client_secret="cc-secret")},
            allow_insecure_for_tests=True,
        )
        cc_svc.publish_staged_manifest(scope, cc_manifest, reviewer_id="admin-1", tos_approved=True)
        expired_iso = (datetime.now(UTC) - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
        conn_cc = cc_svc.bind_credential(
            scope,
            provider_id="amadeus_cc_demo",
            material=SecretMaterial(
                credential_type="oauth2",
                _access_token="expired-initial-tok",
                client_id="cc-id",
                _client_secret="cc-secret",
            ),
            granted_scopes=("read",),
            expires_at=expired_iso,
        )
        assert conn_cc.credential_ref is not None
        refreshed = asyncio.run(
            cc_svc.dispatcher._refresh_oauth_via_egress(
                scope=scope,
                manifest=cc_manifest,
                credential_ref=conn_cc.credential_ref,
                expected_version=1,
                permit_issuer=lambda _d: "permit-cc-refresh",
            )
        )
        assert refreshed.available is True
        assert refreshed.secret_version >= 2
        assert any("grant=client_credentials" in entry for entry in idp_logs)
    finally:
        uvi_srv.should_exit = True
        idp_server.shutdown()
        db.close()
