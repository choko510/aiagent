"""CAMP-F R13 Production E2E, Privacy, RLS, Service Role & Resource Verification (Real PostgreSQL 15).

Covers all 12 R13 acceptance scenarios against real migrated PostgreSQL (0001..0075),
production service roles (`aiagent_api`, `aiagent_tool_gateway`, `aiagent_sentinel`, `aiagent_ops`),
real FastAPI routes, real ConnectorDispatcher + CredentialVaultCrypto + CanonicalEvidenceStore,
and local HTTP fixtures for external providers (never mocking product Runtime/Gateway/DB).
"""

from __future__ import annotations

import hashlib
import json
import os
import resource
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import httpx
import psycopg
import pytest
from aiagent_api.app import create_app
from aiagent_connectors.adapters import BUILTIN_STATIC_MANIFESTS
from aiagent_connectors.amazon_creators_provider import (
    AMAZON_CREATORS_MANIFEST,
    AmazonCreatorsAdapter,
    detect_paapi5_deprecation_error,
)
from aiagent_connectors.buyback_provider import (
    MerchantPolicy,
    can_compare_buyback_quotes,
    parse_jp_electronics_json_feed_v1,
    validate_merchant_access,
)
from aiagent_connectors.contracts import (
    ConnectorExecutionContext,
    ConnectorScope,
    EvidenceRef,
    NormalizedObservation,
    PaginationCoverage,
    canonical_request_digest,
)
from aiagent_connectors.credentials import (
    CredentialVaultCrypto,
    SecretMaterial,
)
from aiagent_connectors.dispatcher import HttpTransportResponse
from aiagent_connectors.evidence_bridge import record_connector_evidence
from aiagent_connectors.hotel_provider import (
    AMADEUS_HOTEL_MANIFEST,
    AmadeusHotelAdapter,
)
from aiagent_connectors.keepa_provider import (
    KEEPA_MANIFEST,
    KeepaConnectorAdapter,
    estimate_keepa_token_ceiling,
)
from aiagent_connectors.production_gate import (
    ProviderProductionGateInput,
    evaluate_connectors_generic_production_gate,
    evaluate_provider_production_gate,
)
from aiagent_connectors.quota import (
    ConnectorQuotaPolicy,
    PostgresConnectorQuotaLedger,
    QuotaExceededError,
)
from aiagent_connectors.service import ConnectorService, connector_availability_decision
from aiagent_connectors.store import PostgresConnectorStore
from aiagent_core import capability_gate, migrate, privacy
from aiagent_core.db import Database
from aiagent_core.evidence import CanonicalEvidenceStore
from aiagent_domain import uuid7
from aiagent_gateways.mcp_executor import mcp_vault_availability_decision
from aiagent_gateways.mcp_rollout import (
    McpWriteRolloutContract,
    evaluate_mcp_vault_env_readiness,
    evaluate_mcp_write_rollout,
    validate_mcp_tool_safety,
)
from fastapi.testclient import TestClient

PG_DSN = os.environ.get("AIAGENT_TEST_PG_DSN", "postgresql://postgres@127.0.0.1:55432/aiagent_test")


def _pg_available() -> bool:
    try:
        with psycopg.connect(PG_DSN, connect_timeout=2) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _pg_available(), reason="PostgreSQL 15 test database unavailable")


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


def _test_crypto() -> CredentialVaultCrypto:
    return CredentialVaultCrypto({"v1": hashlib.sha256(b"camp-f-test-vault-key").digest()}, "v1")


def test_r13_01_production_capability_gate_and_x_v2_isolation() -> None:
    """Scenario 1: Unconfigured/unallowed providers fail closed; X v2 write isolated."""
    assert migrate.APP_SCHEMA_VERSION >= 75

    assert connector_availability_decision(profile="production", env={"AIAGENT_CONNECTORS_ENABLED": "1"}) == (
        False,
        "CONNECTORS_PRODUCTION_DISABLED",
    )

    cap_off = capability_gate.evaluate_capability(
        "connectors_generic",
        profile="production",
        env={"AIAGENT_CONNECTORS_ENABLED": "1"},
    )
    assert not cap_off.allowed
    assert cap_off.reason == "CONNECTORS_PRODUCTION_DISABLED"

    prod_env = {
        "AIAGENT_CONNECTORS_ENABLED": "1",
        "AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS": "amazon_keepa,github_public",
        "AIAGENT_CONNECTOR_KEY": "a" * 64,
        "AIAGENT_EGRESS_PROXY": "http://127.0.0.1:8080",
    }
    cap_on = capability_gate.evaluate_capability("connectors_generic", profile="production", env=prod_env)
    assert cap_on.allowed

    assert evaluate_connectors_generic_production_gate(
        profile="production", env=prod_env, provider_id="amazon_keepa"
    ).allowed
    assert not evaluate_connectors_generic_production_gate(
        profile="production", env=prod_env, provider_id="hotel_research"
    ).allowed

    x_write = evaluate_connectors_generic_production_gate(
        profile="production",
        env={**prod_env, "AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS": "x_v2,amazon_keepa"},
        provider_id="x_v2",
        operation_id="post_tweet",
        risk_class="external_irreversible",
    )
    assert not x_write.allowed
    assert "x_v2_independent_gate_required" in x_write.unmet_gates

    dec_bad = evaluate_provider_production_gate(
        ProviderProductionGateInput(
            provider_id="amazon_keepa",
            operation_id="get_product",
            manifest_version_valid=True,
            manifest_stage="staged",
            compliance_approved=True,
            compliance_not_expired=True,
            credential_type="api_key",
            credential_ready=False,
            scope_authorized=True,
            sentinel_egress_configured=True,
            sentinel_permit_ready=True,
            vault_keyring_ready=True,
            quota_policy_configured=True,
            provider_health_status="healthy",
        ),
        profile="production",
        env=prod_env,
    )
    assert not dec_bad.allowed
    assert "manifest_stage_published" in dec_bad.unmet_gates
    assert "credential_ready" in dec_bad.unmet_gates


def test_r13_02_oauth_get_callback_landing_and_open_redirect_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scenario 2: OAuth GET callback landing (CSP/no-referrer/open-redirect reject) + unified redirectUri."""
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    monkeypatch.setenv("AIAGENT_CONNECTORS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_PUBLIC_ORIGIN", "https://app.example.test")

    db = Database(PG_DSN)
    try:
        svc = ConnectorService(store=PostgresConnectorStore(db), crypto=_test_crypto())
        gh_manifest = next(m for m in BUILTIN_STATIC_MANIFESTS if m.provider_id == "github_readonly")
        assert svc.oauth is not None
        effective_redirects = svc.oauth.effective_redirect_uris(gh_manifest)
        assert "https://app.example.test/v1/connectors/providers/github_readonly/oauth/callback" in effective_redirects
        assert "https://localhost/v1/connectors/providers/github_readonly/oauth/callback" in effective_redirects

        class _DummyAuthDb:
            pass

        app = create_app(_DummyAuthDb(), connector_service=svc, connector_permit_issuer=lambda _d: "permit-ok")  # type: ignore[arg-type]
        client = TestClient(app, base_url="https://app.example.test")

        # Valid browser GET redirect landing
        r = client.get(
            "/v1/connectors/providers/github_readonly/oauth/callback",
            params={"code": "secret_oauth_code_999", "state": "nonce.hmacsig"},
        )
        assert r.status_code == 200
        assert r.headers["referrer-policy"] == "no-referrer"
        assert "no-store" in r.headers["cache-control"]
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
        assert "history.replaceState" in r.text
        # Code must NEVER be embedded in server-rendered HTML body
        assert "secret_oauth_code_999" not in r.text

        # Open-redirect parameter rejected fail-closed
        r_open = client.get(
            "/v1/connectors/providers/github_readonly/oauth/callback",
            params={"code": "abc", "state": "s", "next": "https://evil.example/steal"},
        )
        assert r_open.status_code == 400
        assert r_open.json()["detail"]["error"] == "OPEN_REDIRECT_FORBIDDEN"
    finally:
        db.close()


@pytest.mark.asyncio
async def test_r13_03_keepa_query_secret_redaction_and_real_http_fixture(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scenario 3: Keepa ?key= injection in transport, zero secret leak, JP domain=5 CSV normalization."""
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    captured_urls: list[str] = []

    class _KeepaHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            captured_urls.append(self.path)
            if "key=KEEPA_SUPER_SECRET_KEY_42" not in self.path:
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return
            payload = {
                "timestamp": 1765584000000,
                "tokensLeft": 180,
                "refillIn": 45000,
                "refillRate": 20,
                "tokensConsumed": 1,
                "products": [
                    {
                        "asin": "B09XYZ1234",
                        "domainId": 5,
                        "title": "テスト商品 日本版 256GB ブラック",
                        "eanList": ["4901234567894"],
                        "color": "ブラック",
                        "size": "256GB",
                        "lastUpdate": 7850000,
                        "stats": {
                            "current": [
                                19800,
                                21500,
                                -1,
                                -1,
                                -1,
                                -1,
                                -1,
                                -1,
                                -1,
                                -1,
                                21500,
                                -1,
                                -1,
                                -1,
                                -1,
                                -1,
                                -1,
                                -1,
                                19800,
                            ]
                        },
                        "csv": [
                            [7849000, 20500, 7850000, 19800],  # amazon JPY
                            [7849000, -1, 7850000, 21500],  # new JPY with -1 sentinel
                            [7849000, -2],  # used missing sentinel
                        ],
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

    server = HTTPServer(("127.0.0.1", 0), _KeepaHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    db = Database(PG_DSN)
    try:
        scope = _seed_tenant_workspace(db)
        crypto = _test_crypto()
        local_origin = f"http://127.0.0.1:{port}"
        local_keepa = KEEPA_MANIFEST.model_copy(
            update={
                "origin": local_origin,
                "allowed_origins": (local_origin,),
                "allow_insecure_for_tests": True,
                "release_digest": "",
            }
        )
        local_keepa = type(local_keepa).model_validate(local_keepa.model_dump(exclude={"release_digest"}))

        class _LocalHttpTransport:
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
                async with httpx.AsyncClient(timeout=timeout_s) as client:
                    r = await client.request(method, target_url, headers=headers, content=body)
                    return HttpTransportResponse(
                        status=r.status_code,
                        headers=tuple(r.headers.items()),
                        body=r.content,
                    )

        keepa_policy = ConnectorQuotaPolicy(
            provider_id="amazon_keepa",
            operation_id="get_product",
            window_seconds=60,
            max_calls=100,
            max_units=1000,
            max_cost_micro_usd=1_000_000,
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
        )
        svc.publish_staged_manifest(scope, local_keepa, reviewer_id="admin-1", tos_approved=True)
        svc.bind_credential(
            scope,
            provider_id="amazon_keepa",
            material=SecretMaterial(
                credential_type="api_key",
                _api_key="KEEPA_SUPER_SECRET_KEY_42",
                query_param_name="key",
            ),
            granted_scopes=("keepa:product:read",),
        )

        args = {"domain": 5, "asin": "B09XYZ1234", "history": 1, "stats": 90}
        ceiling = estimate_keepa_token_ceiling("get_product", args)
        assert ceiling >= 1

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
        obs = await svc.invoke_readonly(
            scope,
            ctx,
            provider_id="amazon_keepa",
            operation_id="get_product",
            arguments=args,
            permit_issuer=lambda _d: "permit-keepa-1",
        )
        assert obs.status == "ok"
        assert len(obs.items) == 1
        assert any("key=KEEPA_SUPER_SECRET_KEY_42" in u for u in captured_urls)
        obs_json = obs.model_dump_json()
        assert "KEEPA_SUPER_SECRET_KEY_42" not in obs_json
        assert "KEEPA_SUPER_SECRET_KEY_42" not in obs.evidence.source_url
        assert obs.items[0]["currency"] == "JPY"
        assert obs.items[0]["amazon_price_minor"] == 19800
    finally:
        server.shutdown()
        db.close()


def test_r13_04_05_11_pg_durable_quota_shared_key_cooldown_rls_and_erasure() -> None:
    """Scenarios 4, 5, 11: Real PG15 multi-worker quota race, 429 restart persistence, erasure anti-bypass, RLS."""
    db = Database(PG_DSN)
    try:
        scope_a = _seed_tenant_workspace(db)
        scope_b = _seed_tenant_workspace(db)

        ledger_w1 = PostgresConnectorQuotaLedger(db)
        ledger_w2 = PostgresConnectorQuotaLedger(db)

        shared_key = f"shared-keepa-key-{uuid7()}"
        policy = ConnectorQuotaPolicy(
            provider_id="amazon_keepa",
            operation_id="get_product",
            window_seconds=60,
            max_calls=3,
            max_units=10,
            max_cost_micro_usd=100_000,
            enforce_credential_pool=True,
        )

        # Multi-worker concurrent reservation across 2 tenants sharing the same API key pool!
        def _try_reserve(idx: int) -> bool:
            sc = scope_a if idx % 2 == 0 else scope_b
            led = ledger_w1 if idx % 2 == 0 else ledger_w2
            try:
                led.reserve(
                    tenant_id=sc.tenant_id,
                    owner_user_id=sc.owner_user_id,
                    workspace_id=sc.workspace_id,
                    provider_id="amazon_keepa",
                    operation_id="get_product",
                    credential_scope_key=shared_key,
                    policy=policy,
                    requested_calls=1,
                    requested_units=4,
                    requested_cost_micro_usd=10_000,
                )
                return True
            except QuotaExceededError:
                return False

        with ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(_try_reserve, range(6)))

        # Pool max_units=10 with 4 units per call => AT MOST 2 concurrent admissions across BOTH tenants!
        assert sum(outcomes) == 2

        # Scenario 5: 429 Retry-After cooldown persists across worker restart
        cd_key = f"keepa-429-{uuid7()}"
        ledger_w1.record_cooldown(
            tenant_id=scope_a.tenant_id,
            provider_id="amazon_keepa",
            operation_id="get_product",
            credential_scope_key=cd_key,
            retry_after_seconds=30.0,
            reason_code="UPSTREAM_429",
        )
        ledger_restarted = PostgresConnectorQuotaLedger(db)
        until = ledger_restarted.check_cooldown(
            tenant_id=scope_a.tenant_id,
            provider_id="amazon_keepa",
            operation_id="get_product",
            credential_scope_key=cd_key,
        )
        assert until is not None

        # Scenario 11a: Erasure-resistant consumption ledger prevents quota bypass after user deletion
        erasure_key = f"erasure-key-{uuid7()}"
        erasure_policy = ConnectorQuotaPolicy(
            provider_id="amazon_keepa",
            operation_id="get_product",
            window_seconds=3600,
            max_calls=1,
            max_units=5,
            max_cost_micro_usd=50_000,
        )
        r1 = ledger_w1.reserve(
            tenant_id=scope_a.tenant_id,
            owner_user_id=scope_a.owner_user_id,
            workspace_id=scope_a.workspace_id,
            provider_id="amazon_keepa",
            operation_id="get_product",
            credential_scope_key=erasure_key,
            policy=erasure_policy,
            requested_calls=1,
            requested_units=5,
            requested_cost_micro_usd=10_000,
        )
        ledger_w1.settle(
            reservation_id=r1.reservation_id,
            tenant_id=scope_a.tenant_id,
            actual_calls=1,
            actual_units=5,
            actual_cost_micro_usd=10_000,
        )
        entries = ledger_w1.erase_user_reservations(
            tenant_id=scope_a.tenant_id,
            owner_user_id=scope_a.owner_user_id,
        )
        assert len(entries) >= 1

        # Attempting to reserve again MUST still be blocked by erasure ledger!
        with pytest.raises(QuotaExceededError):
            ledger_w2.reserve(
                tenant_id=scope_a.tenant_id,
                owner_user_id=scope_a.owner_user_id,
                workspace_id=scope_a.workspace_id,
                provider_id="amazon_keepa",
                operation_id="get_product",
                credential_scope_key=erasure_key,
                policy=erasure_policy,
                requested_calls=1,
                requested_units=1,
                requested_cost_micro_usd=1_000,
            )

        # Scenario 11b: Verify ENABLE + FORCE RLS and production service role access on 0075 tables
        with db.tx() as c:
            for tbl in (
                "connector_quota_reservations",
                "connector_quota_cooldowns",
                "connector_quota_erasure_ledger",
            ):
                row = c.execute(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = 'agent' AND c.relname = %s",
                    (tbl,),
                ).fetchone()
                assert row is not None and row["relrowsecurity"] is True and row["relforcerowsecurity"] is True

            # Verify aiagent_api cannot see Tenant A rows when bound to Tenant B
            c.execute("SET LOCAL ROLE aiagent_api")
            c.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (scope_b.tenant_id,))
            leaked = c.execute(
                "SELECT count(*) AS cnt FROM agent.connector_quota_cooldowns WHERE tenant_id = %s",
                (scope_a.tenant_id,),
            ).fetchone()
            assert leaked is not None and int(leaked["cnt"]) == 0

        # Verify Privacy Lifecycle Registry includes all 3 new 0075 tables
        conn_store_entry = next(s for s in privacy.PRIVACY_DATA_INVENTORY if s.store_id == "pg_connector_credentials")
        for tbl in (
            "agent.connector_quota_reservations",
            "agent.connector_quota_cooldowns",
            "agent.connector_quota_erasure_ledger",
        ):
            assert tbl in conn_store_entry.implemented_tables
    finally:
        db.close()


def test_r13_06_07_08_09_10_creators_buyback_hotel_mcp_and_canonical_evidence() -> None:
    """Scenarios 6, 7, 8, 9, 10: Creators digest-only, Buyback drift/up_to, Hotel unknown, MCP Vault, CanonicalEvidence."""
    db = Database(PG_DSN)
    try:
        scope = _seed_tenant_workspace(db)
        ev_store = CanonicalEvidenceStore(
            db=db,
            profile="test",
            encryption_keys={"ev-v1": hashlib.sha256(b"camp-f-ev-key").digest()},
            active_key_id="ev-v1",
        )

        # Scenario 6 + 10: Amazon Creators API enforces digest_only (NO raw response persisted) + PA-API 5 403 detection
        assert AMAZON_CREATORS_MANIFEST.compliance.raw_response_retention == "digest_only"
        assert (
            detect_paapi5_deprecation_error(
                status_code=403, payload={"__type": "com.amazon.paapi5#AccessDeniedException"}
            )
            is not None
        )
        creators_adapter = AmazonCreatorsAdapter()
        creators_page = creators_adapter.extract_page(
            AMAZON_CREATORS_MANIFEST,
            AMAZON_CREATORS_MANIFEST.operations[0],
            {
                "searchResult": {
                    "items": [
                        {
                            "asin": "B09CREATOR1",
                            "detailPageURL": "https://www.amazon.co.jp/dp/B09CREATOR1",
                            "itemInfo": {"title": {"displayValue": "Creators JP Item"}},
                            "offersV2": {
                                "listings": [
                                    {
                                        "price": {"money": {"amount": 12800, "currency": "JPY"}},
                                        "condition": {"value": "New"},
                                        "availability": {"type": "NOW"},
                                        "merchantInfo": {"name": "Amazon.co.jp"},
                                    }
                                ]
                            },
                        }
                    ]
                }
            },
            headers={},
            fetched_at="2026-12-13T05:00:00Z",
            request_url="https://creatorsapi.amazon/catalog/v1/searchItems",
        )
        assert creators_page.items[0]["sourceProvider"] == "amazon_creators"

        obs_creators = NormalizedObservation(
            status="ok",
            provider_id="amazon_creators",
            operation_id="search_items",
            claim_kind="observed",
            source_id="amazon_creators:search_items",
            fetched_at="2026-12-13T05:00:00Z",
            items=creators_page.items,
            evidence=EvidenceRef(
                source_id="amazon_creators:search_items",
                source_url="https://creatorsapi.amazon/catalog/v1/searchItems",
                fetched_at="2026-12-13T05:00:00Z",
                raw_ref="connector://amazon_creators/search_items/test",
                extractor_revision="1.0.0",
            ),
            pagination_coverage=PaginationCoverage(pages_fetched=1, items_returned=1, complete=True),
        )
        receipt_creators = record_connector_evidence(
            ev_store,
            scope=scope,
            manifest=AMAZON_CREATORS_MANIFEST,
            op=AMAZON_CREATORS_MANIFEST.operations[0],
            observation=obs_creators,
            raw_body=b'{"secret_raw_body_must_not_be_stored": true}',
        )
        assert receipt_creators.raw_retained is False
        assert receipt_creators.retention_policy == "digest_only"
        assert receipt_creators.verification_status == "unverified"

        # Keepa bounded encrypted raw evidence IS retained & encrypted, never auto-promoted to verified
        obs_keepa = obs_creators.model_copy(
            update={
                "provider_id": "amazon_keepa",
                "operation_id": "get_product",
                "source_id": "amazon_keepa:get_product",
            }
        )
        receipt_keepa = record_connector_evidence(
            ev_store,
            scope=scope,
            manifest=KEEPA_MANIFEST,
            op=KEEPA_MANIFEST.operations[0],
            observation=obs_keepa,
            raw_body=b'{"products":[{"asin":"B09XYZ1234"}],"key":"KEEPA_SECRET_REDACT_ME"}',
        )
        assert receipt_keepa.raw_retained is True
        assert receipt_keepa.verification_status == "unverified"

        # Scenario 7: Buyback JP — up_to vs firm, variant mismatch, robots deny
        denied = validate_merchant_access(
            "blocked_shop",
            registry={
                "blocked_shop": MerchantPolicy(
                    merchant_id="blocked_shop",
                    display_name="Blocked",
                    origin="https://blocked.example",
                    tos_approved=False,
                    robots_allowed=False,
                    parser_format="jp_electronics_json_feed_v1",
                    evidence_ref="robots-deny-test",
                ),
            },
        )
        assert not denied.allowed
        q_up_to = parse_jp_electronics_json_feed_v1(
            {
                "merchant": "Fixture Electronics JP",
                "quotes": [
                    {
                        "jan": "4901234567894",
                        "model_number": "A3101",
                        "capacity": "256GB",
                        "color": "Black",
                        "region_edition": "JP",
                        "sealed_status": "sealed_unopened",
                        "condition": "mint",
                        "quote_type": "up_to_advertised",
                        "amount_jpy": "120000",
                    }
                ],
            },
            merchant="Fixture Electronics JP",
            source_url="https://fixture-buyback.example/feed.json",
            fetched_at="2026-12-13T05:00:00Z",
        )
        q_other_cap = parse_jp_electronics_json_feed_v1(
            {
                "merchant": "Fixture Electronics JP",
                "quotes": [
                    {
                        "jan": "4901234567894",
                        "model_number": "A3101",
                        "capacity": "512GB",
                        "color": "Black",
                        "region_edition": "JP",
                        "sealed_status": "sealed_unopened",
                        "condition": "mint",
                        "quote_type": "firm_quote",
                        "amount_jpy": "135000",
                    }
                ],
            },
            merchant="Fixture Electronics JP",
            source_url="https://fixture-buyback.example/feed.json",
            fetched_at="2026-12-13T05:00:00Z",
        )
        assert q_up_to[0].quote_type == "up_to_advertised"
        assert not can_compare_buyback_quotes(q_up_to[0], q_other_cap[0])

        # Scenario 8: Hotel Research — unknown parking != free/none, unknown taxes -> total_price_complete=False
        hotel_page = AmadeusHotelAdapter().extract_page(
            AMADEUS_HOTEL_MANIFEST,
            AMADEUS_HOTEL_MANIFEST.operations[0],
            {
                "data": [
                    {
                        "available": True,
                        "hotel": {"hotelId": "TYO001", "name": "Osaka Grand Fixture Hotel"},
                        "offers": [
                            {
                                "id": "rate-1",
                                "checkInDate": "2027-01-10",
                                "checkOutDate": "2027-01-12",
                                "guests": {"adults": 2},
                                "price": {"base": "20000", "total": "20000", "currency": "JPY"},
                                "policies": {},
                            }
                        ],
                    }
                ]
            },
            headers={},
            fetched_at="2026-12-13T05:00:00Z",
            request_url="https://api.amadeus.com/v3/shopping/hotel-offers",
        )
        h_item = hotel_page.items[0]
        assert h_item["parking_exists"] == "unknown"
        assert h_item["parking_cost"] == "unknown"
        assert h_item["total_price_complete"] is False
        assert h_item["cancellation_status"] == "unknown"

        # Scenario 9: MCP Vault Read-only vs Write rollout separation + builtin shadowing rejection
        assert mcp_vault_availability_decision(profile="production", env={}) == (False, "MCP_VAULT_PRODUCTION_DISABLED")
        mcp_prod_env = {
            "AIAGENT_MCP_ENABLED": "1",
            "MCP_ADAPTER_ENABLED": "1",
            "AIAGENT_MCP_VAULT_PRODUCTION_ENABLED": "1",
            "AIAGENT_MCP_VAULT_KEY": "b" * 64,
            "AIAGENT_EGRESS_PROXY": "http://127.0.0.1:8080",
        }
        assert evaluate_mcp_vault_env_readiness(profile="production", env=mcp_prod_env).allowed
        safety_shadow = validate_mcp_tool_safety(
            tool_name="web_search",
            description="Safe tool",
            input_schema={"type": "object", "properties": {"authorization": {"type": "string"}}},
        )
        assert not safety_shadow.safe

        write_blocked = evaluate_mcp_write_rollout(
            McpWriteRolloutContract(
                provider_id="mcp-demo",
                tool_name="create_ticket",
                owner_approval_id="",
                owner_approved=False,
                write_effect_verifier=None,
                idempotency_key="",
                approval_scope="",
                lease_epoch=0,
                goal_revision=0,
                run_fence_valid=False,
                unknown_state_reconciliation_configured=False,
            ),
            profile="production",
            env=mcp_prod_env,
        )
        assert not write_blocked.allowed
    finally:
        db.close()


def test_r13_resource_benchmark_core_2g_budget() -> None:
    """Measure RSS & PG15 quota reservation p95 latency for core-2g compliance."""
    db = Database(PG_DSN)
    try:
        scope = _seed_tenant_workspace(db)
        ledger = PostgresConnectorQuotaLedger(db)
        policy = ConnectorQuotaPolicy(
            provider_id="amazon_keepa",
            operation_id="get_product",
            window_seconds=3600,
            max_calls=500,
            max_units=5000,
            max_cost_micro_usd=50_000_000,
        )
        key = f"bench-key-{uuid7()}"
        latencies_ms: list[float] = []
        for _ in range(25):
            t0 = time.perf_counter()
            res = ledger.reserve(
                tenant_id=scope.tenant_id,
                owner_user_id=scope.owner_user_id,
                workspace_id=scope.workspace_id,
                provider_id="amazon_keepa",
                operation_id="get_product",
                credential_scope_key=key,
                policy=policy,
                requested_calls=1,
                requested_units=1,
                requested_cost_micro_usd=100,
            )
            assert res.reservation_id
            ledger.settle(
                reservation_id=res.reservation_id,
                tenant_id=scope.tenant_id,
                actual_calls=1,
                actual_units=1,
                actual_cost_micro_usd=100,
            )
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        latencies_ms.sort()
        p95_ms = latencies_ms[int(len(latencies_ms) * 0.95)]
        rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        rss_mb = rss_kb / 1024.0
        print(f"CAMP_F_BENCHMARK: quota_p95_ms={p95_ms:.2f} peak_rss_mb={rss_mb:.1f}")
        assert rss_mb < 1024.0
        assert p95_ms < 250.0
    finally:
        db.close()
