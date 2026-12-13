"""Wave 3 / CAMP-F R5, R6, R7 tests for Keepa API v2 & Amazon Creators API v1 connectors.

Covers:
- Keepa API v2:
  - Static manifest (`KEEPA_MANIFEST`, provider_id="amazon_keepa", version="2.0.0") & domains (`domain=5` JP JPY scale=1, `domain=1` US USD scale=100).
  - Strict input validation (`validate_asin`, `validate_jan_gtin`, GTIN/ASIN mix-up rejection, batch >100 rejection, domain validation).
  - Token pre-reservation ceiling (`estimate_keepa_token_ceiling`) & fail-closed unknown op, plus settlement extraction (`extract_keepa_token_settlement`).
  - `?key=` query parameter injection strictly at transport layer & `redact_keepa_url` (never leaked in evidence, logs, or observations).
  - Full local HTTP server fixtures for `/product`, `/search`, `/query`, `/token`, and HTTP 429 with `refillIn`.
  - Keepa CSV normalization: sentinels `-1`/`-2` -> `None` (NEVER `0` JPY), separate series (`amazon`, `new`, `used`, `buybox`, `new_fba`, `new_fbm`, `warehouse`, `sales_rank`, `rating`, `review_count`), distinct `obtainedAt` vs `effectiveAt`/`lastUpdateAt`, `isLiveGuaranteed=False`, explicit `"unknown"` for omitted tax/shipping/coupon/points, variant integrity, malformed CSV arrays, unknown/empty product, and timestamp skew.
- Amazon Creators API v1:
  - Separate `provider_id="amazon_creators"` (never conflated with `"amazon_keepa"`), origin `https://creatorsapi.amazon`, paths under `/catalog/v1/`.
  - `tos_approved=False` by default, `RAW_RESPONSE_RETENTION_PROHIBITED = True`, SHA-256 digest only, no raw body retained, image rehosting prohibited.
  - OAuth 2.0 Bearer token + `x-marketplace` header + lowerCamelCase JSON body with `partnerTag`.
  - Local HTTP server fixtures for `search_items`, `get_items`, `get_variations`, `get_browse_nodes`.
  - `get_items` >10 `itemIds` rejection & `search_items` `itemCount > 10` rejection.
  - `OffersV2` normalization (price, currency, availability, merchant, shipping, condition, `sourceProvider="amazon_creators"`).
  - PA-API 5 HTTP 403 `AccessDeniedException` -> fail-closed `PA_API_DEPRECATED_USE_CREATORS_API` (`retryable=False`).
  - Unsupported marketplace/region -> explicit typed rejection (`CREATORS_UNSUPPORTED_MARKETPLACE`).
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from aiagent_connectors.amazon_creators_provider import (
    AMAZON_CREATORS_MANIFEST,
    AMAZON_CREATORS_MARKETPLACES,
    AMAZON_CREATORS_ORIGIN,
    AMAZON_CREATORS_PROVIDER_ID,
    CREATORS_OAUTH_SCOPE,
    IMAGE_REHOSTING_PROHIBITED,
    RAW_RESPONSE_RETENTION_PROHIBITED,
    AmazonCreatorsAdapter,
    AmazonCreatorsTransport,
    assert_raw_response_not_retained,
    build_amazon_creators_manifest,
    build_creators_request_headers,
    compute_creators_response_digest,
    detect_paapi5_deprecation_error,
    sanitize_creators_evidence_record,
    validate_creators_marketplace,
)
from aiagent_connectors.contracts import (
    ConnectorError,
    ConnectorExecutionContext,
    ConnectorScope,
    canonical_request_digest,
)
from aiagent_connectors.credentials import CredentialVaultCrypto, SecretMaterial
from aiagent_connectors.dispatcher import EgressDestination, HttpTransportResponse
from aiagent_connectors.keepa_provider import (
    KEEPA_DOMAIN_SPECS,
    KEEPA_DOMAINS,
    KEEPA_MANIFEST,
    KEEPA_ORIGIN,
    KEEPA_PROVIDER_ID,
    KeepaConnectorAdapter,
    KeepaQueryAuthTransport,
    build_keepa_manifest,
    estimate_keepa_token_ceiling,
    extract_keepa_retry_after_s,
    extract_keepa_token_settlement,
    keepa_minutes_to_iso,
    redact_keepa_url,
    validate_asin,
    validate_jan_gtin,
    validate_keepa_domain,
)
from aiagent_connectors.service import ConnectorService
from aiagent_connectors.store import InMemoryConnectorStore

SCOPE = ConnectorScope(
    tenant_id="01940000-0000-7000-8000-000000000001",
    owner_user_id="01940000-0000-7000-8000-000000000010",
    workspace_id="01940000-0000-7000-8000-000000000100",
)


@pytest.fixture(autouse=True)
def _test_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")


def _ctx(provider_id: str, op_id: str, args: dict[str, Any]) -> ConnectorExecutionContext:
    return ConnectorExecutionContext(
        tenant_id=SCOPE.tenant_id,
        owner_user_id=SCOPE.owner_user_id,
        workspace_id=SCOPE.workspace_id,
        task_id="01940000-0000-7000-8000-000000000601",
        run_id="01940000-0000-7000-8000-000000000602",
        intent_id="01940000-0000-7000-8000-000000000603",
        attempt_id="01940000-0000-7000-8000-000000000604",
        lease_epoch=1,
        goal_revision=1,
        request_sha256=canonical_request_digest(provider_id, op_id, args),
        deadline_epoch_s=time.time() + 15.0,
    )


def _dummy_permit(dest: EgressDestination) -> str:
    return f"sp_test_{dest.method}_{dest.port}"


class _LocalHttpFixtureServer:
    """Minimal asyncio HTTP/1.1 fixture server recording method, path, headers, and body."""

    def __init__(
        self,
        handler: Callable[[str, str, dict[str, str], bytes], tuple[int, list[tuple[str, str]], bytes]],
    ) -> None:
        self.handler = handler
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []
        self._server: asyncio.base_events.Server | None = None
        self.port = 0

    async def start(self) -> int:
        async def _conn(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=5.0)
                lines = head[:-4].decode("latin-1").split("\r\n")
                parts = lines[0].split(" ", 2)
                method, path = parts[0], parts[1]
                hdrs: dict[str, str] = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, _, v = ln.partition(":")
                        hdrs[k.strip().lower()] = v.strip()
                cl = int(hdrs.get("content-length", "0") or "0")
                body = await r.readexactly(cl) if cl > 0 else b""
                self.requests.append((method, path, hdrs, body))
                status, extra_hdrs, resp_body = self.handler(method, path, hdrs, body)
                resp_lines = [f"HTTP/1.1 {status} OK", f"Content-Length: {len(resp_body)}", "Connection: close"]
                for k, v in extra_hdrs:
                    resp_lines.append(f"{k}: {v}")
                w.write(("\r\n".join(resp_lines) + "\r\n\r\n").encode("latin-1") + resp_body)
                await w.drain()
            finally:
                w.close()

        self._server = await asyncio.start_server(_conn, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self.port

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


class _LoopbackTcpTransport:
    """Loopback-only HTTP/1.1 test transport implementing ``ConnectorEgressTransport``."""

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
        del expected_origin, allow_insecure_for_tests
        assert permit
        u = urlsplit(target_url)
        assert u.hostname == "127.0.0.1"
        port = u.port or 80
        path = u.path or "/"
        if u.query:
            path = f"{path}?{u.query}"

        reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout=timeout_s)
        try:
            payload = body or b""
            req_lines = [f"{method} {path} HTTP/1.1", f"Host: {host_header}", "Connection: close"]
            for k, v in headers.items():
                if k.lower() not in {"host", "connection", "content-length"}:
                    req_lines.append(f"{k}: {v}")
            if payload:
                req_lines.append(f"Content-Length: {len(payload)}")
            writer.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + payload)
            await writer.drain()

            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout_s)
            head_lines = raw_head[:-4].decode("latin-1").split("\r\n")
            status = int(head_lines[0].split(" ", 2)[1])
            resp_headers: list[tuple[str, str]] = []
            cl = None
            for ln in head_lines[1:]:
                if ":" in ln:
                    k, _, v = ln.partition(":")
                    resp_headers.append((k.strip(), v.strip()))
                    if k.strip().lower() == "content-length":
                        cl = int(v.strip())
            if cl is not None:
                resp_body = await asyncio.wait_for(reader.readexactly(cl), timeout=timeout_s)
            else:
                resp_body = await asyncio.wait_for(reader.read(max_response_bytes + 1), timeout=timeout_s)
            return HttpTransportResponse(
                status=status, headers=tuple(resp_headers), body=resp_body[:max_response_bytes]
            )
        finally:
            writer.close()


# ---------------------------------------------------------------------------
# Keepa unit tests: manifest, domains, validators, redaction, tokens
# ---------------------------------------------------------------------------


def test_keepa_manifest_and_domains_contract() -> None:
    assert KEEPA_MANIFEST.provider_id == KEEPA_PROVIDER_ID == "amazon_keepa"
    assert KEEPA_MANIFEST.version == "2.0.0"
    assert KEEPA_MANIFEST.origin == KEEPA_ORIGIN == "https://api.keepa.com"
    assert KEEPA_DOMAINS[5] == "amazon.co.jp"
    assert KEEPA_DOMAINS[1] == "amazon.com"
    assert KEEPA_DOMAINS[2] == "amazon.co.uk"
    assert KEEPA_DOMAINS[3] == "amazon.de"
    assert KEEPA_DOMAIN_SPECS[5].currency == "JPY"
    assert KEEPA_DOMAIN_SPECS[5].minor_unit_scale == 1
    assert KEEPA_DOMAIN_SPECS[1].currency == "USD"
    assert KEEPA_DOMAIN_SPECS[1].minor_unit_scale == 100

    op_ids = {op.operation_id for op in KEEPA_MANIFEST.operations}
    assert op_ids == {"get_product", "search_products", "find_products", "get_token_status"}
    assert all(op.read_only and op.risk_class == "read" for op in KEEPA_MANIFEST.operations)


def test_keepa_url_redaction() -> None:
    raw = "https://api.keepa.com/product?domain=5&asin=B09V3KXJPB&key=super_secret_keepa_key_12345&stats=90"
    redacted = redact_keepa_url(raw)
    assert "super_secret_keepa_key_12345" not in redacted
    assert "domain=5" in redacted
    assert "asin=B09V3KXJPB" in redacted
    assert "key=%2A%2A%2A" in redacted or "key=***" in redacted

    rel = "/product?domain=5&key=secret_rel_999&asin=B09V3KXJPB"
    rel_redacted = redact_keepa_url(rel)
    assert "secret_rel_999" not in rel_redacted


def test_keepa_strict_input_validators() -> None:
    assert validate_asin("B09V3KXJPB") == "B09V3KXJPB"
    assert validate_jan_gtin("4548736132580") == "4548736132580"  # valid JAN-13 (Sony)
    assert validate_keepa_domain(5).host == "amazon.co.jp"

    # GTIN passed as ASIN -> rejected as mismatch
    with pytest.raises(ConnectorError) as exc_gtin_as_asin:
        validate_asin("4548736132580")
    assert exc_gtin_as_asin.value.code == "KEEPA_IDENTIFIER_MISMATCH"

    # ASIN passed as JAN/GTIN -> rejected as mismatch
    with pytest.raises(ConnectorError) as exc_asin_as_gtin:
        validate_jan_gtin("B09V3KXJPB")
    assert exc_asin_as_gtin.value.code == "KEEPA_IDENTIFIER_MISMATCH"

    # Bad GS1 check digit -> rejected
    with pytest.raises(ConnectorError) as exc_bad_ck:
        validate_jan_gtin("4548736132589")
    assert exc_bad_ck.value.code == "KEEPA_INVALID_GTIN_CHECKSUM"

    # Lowercase / malformed ASIN -> rejected
    with pytest.raises(ConnectorError) as exc_bad_asin:
        validate_asin("b09v3kxjpb")
    assert exc_bad_asin.value.code == "KEEPA_INVALID_ASIN"

    # Unsupported domain -> rejected
    with pytest.raises(ConnectorError) as exc_bad_dom:
        validate_keepa_domain(7)
    assert exc_bad_dom.value.code == "KEEPA_UNSUPPORTED_DOMAIN"


def test_keepa_token_ceiling_and_settlement() -> None:
    assert estimate_keepa_token_ceiling("get_token_status", {}) == 0
    assert estimate_keepa_token_ceiling("get_product", {"domain": 5, "asin": "B09V3KXJPB"}) == 1
    # 2 ASINs * (1 base + offers=20 -> 6*2=12 + buybox=2 + rating=1) = 2 * 16 = 32
    assert (
        estimate_keepa_token_ceiling(
            "get_product",
            {"domain": 5, "asin": "B09V3KXJPB,B09XS7JWHH", "offers": 20, "buybox": 1, "rating": 1},
        )
        == 32
    )
    assert estimate_keepa_token_ceiling("search_products", {"domain": 5, "term": "wh-1000xm5"}) == 10
    assert estimate_keepa_token_ceiling("find_products", {"domain": 5, "selection": {"perPage": 250}}) == 13

    # Unknown op -> fail-closed
    with pytest.raises(ConnectorError) as exc_unk:
        estimate_keepa_token_ceiling("unknown_op", {})
    assert exc_unk.value.code == "KEEPA_UNKNOWN_OPERATION"

    # Batch > 100 -> rejected
    too_many = ",".join(f"B00000{i:04d}" for i in range(101))
    with pytest.raises(ConnectorError) as exc_batch:
        estimate_keepa_token_ceiling("get_product", {"domain": 5, "asin": too_many})
    assert exc_batch.value.code == "KEEPA_BATCH_LIMIT_EXCEEDED"

    # Settlement extraction
    settlement = extract_keepa_token_settlement(
        {
            "tokensConsumed": 16,
            "tokensLeft": 484,
            "refillIn": 42000,
            "refillRate": 20,
            "timestamp": 1797140664000,
        }
    )
    assert settlement.tokens_consumed == 16
    assert settlement.tokens_left == 484
    assert settlement.refill_in_ms == 42000
    assert settlement.refill_in_s == 42.0
    assert settlement.refill_rate == 20
    assert settlement.timestamp_iso is not None


# ---------------------------------------------------------------------------
# Keepa local HTTP server E2E tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_keepa_e2e_jp_product_sentinels_key_redaction_and_all_endpoints() -> None:
    secret_key = "keepa_live_secret_xyz_987654"  # noqa: S105
    # Keepa minute for 2026-12-12T12:00:00Z
    kmin_1 = 8_387_280
    kmin_2 = 8_388_000

    def _handle(method: str, path: str, hdrs: dict[str, str], body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        parsed = urlsplit(path)
        qs = parse_qs(parsed.query)
        # Keepa API key MUST be injected strictly via ?key= query param, NOT header
        assert qs.get("key") == [secret_key]
        assert "x-api-key" not in hdrs

        if parsed.path == "/product":
            assert method == "GET"
            assert qs.get("domain") == ["5"]
            doc = {
                "timestamp": 1797140664000,
                "tokensLeft": 480,
                "refillIn": 30000,
                "refillRate": 20,
                "tokensConsumed": 16,
                "products": [
                    {
                        "domainId": 5,
                        "asin": "B09XS7JWHH",
                        "parentAsin": "B09XS7PRNT",
                        "eanList": ["4548736132580"],
                        "title": "Sony WH-1000XM5 Wireless Headphones (Black)",
                        "brand": "SONY",
                        "model": "WH-1000XM5",
                        "color": "Black",
                        "size": "Standard",
                        "edition": "JP Domestic",
                        "lastUpdate": kmin_2,
                        "lastPriceChange": kmin_2,
                        "coupon": [-5, 0],
                        "stats": {
                            "current": [
                                41800,  # 0: amazon (JPY integer yen)
                                -1,  # 1: new (out of stock sentinel -> None, NEVER 0)
                                32500,  # 2: used
                                120,  # 3: sales_rank
                                -1,
                                -1,
                                -1,
                                42500,  # 7: new_fbm
                                -1,
                                -2,  # 9: warehouse (unknown sentinel -> None, NEVER 0)
                                41900,  # 10: new_fba
                                -1,
                                -1,
                                -1,
                                -1,
                                -1,
                                45,  # 16: rating
                                1420,  # 17: review_count
                                41800,  # 18: buybox
                            ],
                            "buyBoxShipping": 0,
                            "buyBoxSellerId": "AN1VRQENFRJN5",
                            "buyBoxIsAmazon": True,
                            "buyBoxIsFBA": True,
                            "outOfStockPercentage90": 4,
                        },
                        "csv": [
                            [kmin_1, 44000, kmin_2, 41800],  # 0: amazon
                            [kmin_1, -1, kmin_2, -2],  # 1: new (sentinels only)
                            [kmin_1, 32500],  # 2: used
                            [kmin_1, 150, kmin_2, 120],  # 3: sales_rank
                            None,
                            None,
                            None,
                            [kmin_1, 42500, 500],  # 7: new_fbm (3-tuple)
                            None,
                            [kmin_1, -2],  # 9: warehouse sentinel
                            [kmin_1, 41900],  # 10: new_fba
                            None,
                            None,
                            None,
                            None,
                            None,
                            [kmin_2, 45],  # 16: rating -> 4.5
                            [kmin_2, 1420],  # 17: review_count
                            [kmin_1, 44000, 0, kmin_2, 41800, 0],  # 18: buybox (3-tuple)
                        ],
                        "offers": [
                            {
                                "offerId": 1,
                                "sellerId": "AN1VRQENFRJN5",
                                "condition": 1,
                                "isAmazon": True,
                                "isFBA": True,
                                "isPrime": True,
                                "lastSeen": kmin_2,
                                "offerCSV": [kmin_2, 41800, 0],
                            }
                        ],
                    }
                ],
            }
            return 200, [("Content-Type", "application/json")], json.dumps(doc).encode("utf-8")

        if parsed.path == "/search":
            assert method == "GET"
            assert qs.get("type") == ["product"]
            assert qs.get("domain") == ["5"]
            doc = {
                "timestamp": 1797140664000,
                "tokensLeft": 470,
                "refillIn": 25000,
                "refillRate": 20,
                "tokensConsumed": 10,
                "asinList": ["B09XS7JWHH", "B09V3KXJPB"],
            }
            return 200, [("Content-Type", "application/json")], json.dumps(doc).encode("utf-8")

        if parsed.path == "/query":
            assert method == "POST"
            req_json = json.loads(body.decode("utf-8"))
            assert req_json["domain"] == 5
            doc = {
                "timestamp": 1797140664000,
                "tokensLeft": 459,
                "refillIn": 20000,
                "refillRate": 20,
                "tokensConsumed": 11,
                "asinList": ["B09XS7JWHH"],
                "totalResults": 1,
            }
            return 200, [("Content-Type", "application/json")], json.dumps(doc).encode("utf-8")

        if parsed.path == "/token":
            assert method == "GET"
            doc = {
                "timestamp": 1797140664000,
                "tokensLeft": 459,
                "refillIn": 18000,
                "refillRate": 20,
                "tokensConsumed": 0,
            }
            return 200, [("Content-Type", "application/json")], json.dumps(doc).encode("utf-8")

        return 404, [], b"{}"

    server = _LocalHttpFixtureServer(_handle)
    port = await server.start()
    try:
        manifest = build_keepa_manifest(origin=f"http://127.0.0.1:{port}", allow_insecure_for_tests=True)
        crypto = CredentialVaultCrypto({"v1": b"K" * 32}, "v1")
        svc = ConnectorService(
            store=InMemoryConnectorStore(),
            crypto=crypto,
            transport=KeepaQueryAuthTransport(_LoopbackTcpTransport()),
            static_manifests=(manifest,),
            adapters={"amazon_keepa": KeepaConnectorAdapter()},
            allow_insecure_for_tests=True,
        )
        svc.publish_staged_manifest(SCOPE, KEEPA_PROVIDER_ID, reviewer_id="sec-admin")
        svc.bind_credential(
            SCOPE,
            provider_id=KEEPA_PROVIDER_ID,
            material=SecretMaterial(
                credential_type="api_key",
                _api_key=secret_key,
                header_name="X-Api-Key",
                header_prefix="",
            ),
            granted_scopes=("keepa:product:read", "keepa:search:read", "keepa:query:read", "keepa:token:read"),
        )

        # 1. GET /product (JP domain=5, JPY integer yen)
        prod_args = {
            "domain": 5,
            "asin": "B09XS7JWHH",
            "stats": 90,
            "history": 1,
            "offers": 20,
            "buybox": 1,
            "rating": 1,
        }
        obs = await svc.invoke_readonly(
            SCOPE,
            _ctx(KEEPA_PROVIDER_ID, "get_product", prod_args),
            provider_id=KEEPA_PROVIDER_ID,
            operation_id="get_product",
            arguments=prod_args,
            permit_issuer=_dummy_permit,
        )
        assert obs.status == "ok"
        assert secret_key not in json.dumps(obs.to_wire())
        assert secret_key not in obs.evidence.source_url
        assert len(obs.items) == 1
        item = obs.items[0]
        assert item["sourceProvider"] == "amazon_keepa"
        assert item["isLiveGuaranteed"] is False
        assert item["currency"] == "JPY"
        assert item["minorUnitScale"] == 1
        assert item["obtainedAt"] != item["effectiveAt"]
        assert item["effectiveAt"] == keepa_minutes_to_iso(kmin_2)
        assert item["currentPrices"]["amazon"]["price"] == 41800
        # Sentinels -1 and -2 MUST become None, NEVER 0
        assert item["currentPrices"]["new"]["price"] is None
        assert item["currentPrices"]["new"]["priceMinor"] is None
        assert item["currentPrices"]["warehouse"]["price"] is None
        assert item["series"]["new"][0]["price"] is None
        assert item["series"]["new"][1]["price"] is None
        assert item["latestSeries"]["rating"]["rating"] == 4.5
        assert item["latestSeries"]["review_count"]["value"] == 1420
        assert item["latestSeries"]["new_fbm"]["shipping"] == 500
        assert item["latestSeries"]["buybox"]["price"] == 41800
        # Pricing details: taxIncluded and points omitted -> "unknown"; coupon & shipping present
        assert item["pricingDetails"]["taxIncluded"] == "unknown"
        assert item["pricingDetails"]["points"] == "unknown"
        assert item["pricingDetails"]["coupon"] == {"type": "percent", "value": 5}
        assert item["pricingDetails"]["shipping"]["amount"] == 0
        # Variant integrity
        assert item["variant"]["asin"] == "B09XS7JWHH"
        assert item["variant"]["janEanList"] == ["4548736132580"]
        assert item["variant"]["color"] == "Black"
        assert item["variant"]["edition"] == "JP Domestic"
        assert obs.conditions["tokens_consumed"] == 16
        assert obs.conditions["tokens_left"] == 480

        # 2. GET /search?type=product
        search_args = {"domain": 5, "term": "sony wh-1000xm5", "asins-only": 1}
        obs_search = await svc.invoke_readonly(
            SCOPE,
            _ctx(KEEPA_PROVIDER_ID, "search_products", search_args),
            provider_id=KEEPA_PROVIDER_ID,
            operation_id="search_products",
            arguments=search_args,
            permit_issuer=_dummy_permit,
        )
        assert obs_search.status == "ok"
        assert [x["asin"] for x in obs_search.items] == ["B09XS7JWHH", "B09V3KXJPB"]

        # 3. POST /query
        query_args = {"domain": 5, "selection": {"brand": ["SONY"], "perPage": 50}}
        obs_query = await svc.invoke_readonly(
            SCOPE,
            _ctx(KEEPA_PROVIDER_ID, "find_products", query_args),
            provider_id=KEEPA_PROVIDER_ID,
            operation_id="find_products",
            arguments=query_args,
            permit_issuer=_dummy_permit,
        )
        assert obs_query.status == "ok"
        assert obs_query.conditions["total_results"] == 1
        assert obs_query.items[0]["asin"] == "B09XS7JWHH"

        # 4. GET /token
        obs_tok = await svc.invoke_readonly(
            SCOPE,
            _ctx(KEEPA_PROVIDER_ID, "get_token_status", {}),
            provider_id=KEEPA_PROVIDER_ID,
            operation_id="get_token_status",
            arguments={},
            permit_issuer=_dummy_permit,
        )
        assert obs_tok.status == "ok"
        assert obs_tok.items[0]["tokensLeft"] == 459
        assert obs_tok.items[0]["refillIn"] == 18000
    finally:
        await server.close()


def test_keepa_malformed_csv_unknown_product_and_timestamp_skew() -> None:
    adapter = KeepaConnectorAdapter()
    op = KEEPA_MANIFEST.operation("get_product")
    assert op is not None

    # Empty products -> typed unknown / partial, NEVER 0 price
    page_empty = adapter.extract_page(
        KEEPA_MANIFEST,
        op,
        {"products": [], "tokensLeft": 100, "tokensConsumed": 1},
        headers={},
        fetched_at="2026-12-13T05:00:00Z",
        request_url="https://api.keepa.com/product?domain=5&asin=B000000000",
    )
    assert page_empty.items == []
    assert page_empty.partial_reason == "KEEPA_PRODUCT_NOT_FOUND"
    assert page_empty.conditions["record_status"] == "unknown"

    # Malformed CSV arrays (odd length 2-tuple, bad 3-tuple, skewed negative/future timestamps, unknown product)
    page_bad = adapter.extract_page(
        KEEPA_MANIFEST,
        op,
        {
            "tokensLeft": 99,
            "products": [
                {
                    "domainId": 5,
                    "asin": "B000000001",
                    "title": "Corrupt CSV Item",
                    "csv": [
                        [8_387_280, 1000, 8_388_000],  # 0: amazon odd length -> malformed
                        [-50, 2000, 99_999_999, 3000],  # 1: new timestamp skew -> skipped
                        None,
                        None,
                        None,
                        None,
                        None,
                        [8_387_280, 1000],  # 7: new_fbm stride 3 violated -> malformed
                    ],
                    "stats": {"current": [-1, -2]},
                },
                {
                    "domainId": 5,
                    "asin": "B000000002",
                    "title": None,
                    "csv": None,
                    "stats": None,
                },
            ],
        },
        headers={},
        fetched_at="2026-12-13T05:00:00Z",
        request_url="https://api.keepa.com/product?domain=5&asin=B000000001",
    )
    rec_corrupt = page_bad.items[0]
    assert rec_corrupt["recordStatus"] == "degraded"
    assert rec_corrupt["currentPrices"]["amazon"]["price"] is None
    assert rec_corrupt["currentPrices"]["new"]["price"] is None
    assert any("malformed_csv_length:amazon" in x for x in rec_corrupt["dataQualityIssues"])
    assert any("timestamp_skew:new" in x for x in rec_corrupt["dataQualityIssues"])
    assert any("malformed_csv_length:new_fbm" in x for x in rec_corrupt["dataQualityIssues"])

    rec_unknown = page_bad.items[1]
    assert rec_unknown["recordStatus"] == "unknown"
    assert "unknown_product_record" in rec_unknown["dataQualityIssues"]


@pytest.mark.asyncio
async def test_keepa_429_refill_in_handling() -> None:
    payload_429 = {"tokensLeft": -5, "refillIn": 45_500, "refillRate": 20, "tokensConsumed": 0}
    assert extract_keepa_retry_after_s(payload_429) == 45.5

    def _handle(method: str, path: str, hdrs: dict[str, str], body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        del method, path, hdrs, body
        return (
            429,
            [("Content-Type", "application/json"), ("Retry-After", "46")],
            json.dumps(payload_429).encode("utf-8"),
        )

    server = _LocalHttpFixtureServer(_handle)
    port = await server.start()
    try:
        manifest = build_keepa_manifest(origin=f"http://127.0.0.1:{port}", allow_insecure_for_tests=True)
        crypto = CredentialVaultCrypto({"v1": b"R" * 32}, "v1")
        svc = ConnectorService(
            store=InMemoryConnectorStore(),
            crypto=crypto,
            transport=KeepaQueryAuthTransport(_LoopbackTcpTransport()),
            static_manifests=(manifest,),
            adapters={"amazon_keepa": KeepaConnectorAdapter()},
            allow_insecure_for_tests=True,
        )
        svc.publish_staged_manifest(SCOPE, KEEPA_PROVIDER_ID, reviewer_id="sec-admin")
        svc.bind_credential(
            SCOPE,
            provider_id=KEEPA_PROVIDER_ID,
            material=SecretMaterial(
                credential_type="api_key", _api_key="key_429_test", header_name="X-Api-Key", header_prefix=""
            ),
            granted_scopes=("keepa:product:read",),
        )
        args = {"domain": 5, "asin": "B09XS7JWHH"}
        obs = await svc.invoke_readonly(
            SCOPE,
            _ctx(KEEPA_PROVIDER_ID, "get_product", args),
            provider_id=KEEPA_PROVIDER_ID,
            operation_id="get_product",
            arguments=args,
            permit_issuer=_dummy_permit,
        )
        assert obs.status == "quota_exhausted"
        assert obs.error_code == "UPSTREAM_RATE_LIMITED"
        assert obs.retry_after_s == 46.0
        assert "key_429_test" not in obs.evidence.source_url
    finally:
        await server.close()


# ---------------------------------------------------------------------------
# Amazon Creators API v1 unit & compliance guardrail tests
# ---------------------------------------------------------------------------


def test_amazon_creators_manifest_separation_and_compliance_guardrails() -> None:
    assert AMAZON_CREATORS_MANIFEST.provider_id == AMAZON_CREATORS_PROVIDER_ID == "amazon_creators"
    assert AMAZON_CREATORS_MANIFEST.provider_id != KEEPA_MANIFEST.provider_id
    assert AMAZON_CREATORS_MANIFEST.origin == AMAZON_CREATORS_ORIGIN == "https://creatorsapi.amazon"
    # Compliance guardrail: tos_approved MUST be False by default
    assert AMAZON_CREATORS_MANIFEST.compliance.tos_approved is False
    assert RAW_RESPONSE_RETENTION_PROHIBITED is True
    assert IMAGE_REHOSTING_PROHIBITED is True

    op_paths = {op.operation_id: op.path_pattern for op in AMAZON_CREATORS_MANIFEST.operations}
    assert op_paths == {
        "search_items": "/catalog/v1/searchItems",
        "get_items": "/catalog/v1/getItems",
        "get_variations": "/catalog/v1/getVariations",
        "get_browse_nodes": "/catalog/v1/getBrowseNodes",
    }

    # Supported vs unsupported marketplace
    assert validate_creators_marketplace("www.amazon.co.jp").currency == "JPY"
    assert "www.amazon.com" in AMAZON_CREATORS_MARKETPLACES
    with pytest.raises(ConnectorError) as exc_mp:
        validate_creators_marketplace("www.amazon.mars")
    assert exc_mp.value.code == "CREATORS_UNSUPPORTED_MARKETPLACE"

    headers = build_creators_request_headers(access_token="tok_1h_abc", marketplace="www.amazon.co.jp")  # noqa: S106
    assert headers["Authorization"] == "Bearer tok_1h_abc"
    assert headers["x-marketplace"] == "www.amazon.co.jp"


def test_amazon_creators_raw_response_retention_policy() -> None:
    raw_bytes = b'{"itemsResult":{"items":[{"asin":"B09XS7JWHH"}]}}'
    ev = sanitize_creators_evidence_record(
        raw_body=raw_bytes,
        source_url="https://creatorsapi.amazon/catalog/v1/getItems",
        fetched_at="2026-12-13T05:00:00Z",
        operation_id="get_items",
        marketplace="www.amazon.co.jp",
    )
    assert ev["rawBodySha256"] == compute_creators_response_digest(raw_bytes)
    assert ev["rawResponseRetained"] is False
    assert ev["rawResponseRetentionProhibited"] is True
    assert ev["imageRehostingProhibited"] is True
    assert_raw_response_not_retained(ev)

    with pytest.raises(ConnectorError) as exc_ret:
        assert_raw_response_not_retained({"rawResponse": raw_bytes.decode("utf-8")})
    assert exc_ret.value.code == "CREATORS_RAW_RESPONSE_RETENTION_PROHIBITED"


def test_amazon_creators_paapi5_403_detector_and_batch_limits() -> None:
    err = detect_paapi5_deprecation_error(
        status_code=403,
        payload={
            "__type": "com.amazon.paapi5#AccessDeniedException",
            "Errors": [{"Code": "AccessDeniedException", "Message": "PA-API 5.0 is retired; migrate to Creators API."}],
        },
        headers={"x-amzn-errortype": "AccessDeniedException"},
    )
    assert err is not None
    assert err.code == "PA_API_DEPRECATED_USE_CREATORS_API"
    assert err.http_status == 403
    assert err.retryable is False

    adapter = AmazonCreatorsAdapter()
    op_get = AMAZON_CREATORS_MANIFEST.operation("get_items")
    op_search = AMAZON_CREATORS_MANIFEST.operation("search_items")
    assert op_get is not None and op_search is not None

    # >10 itemIds rejected
    with pytest.raises(ConnectorError) as exc_11:
        adapter.check_preconditions(
            AMAZON_CREATORS_MANIFEST,
            op_get,
            {"partnerTag": "mytag-22", "itemIds": [f"B00000{i:04d}" for i in range(11)]},
        )
    assert exc_11.value.code == "CREATORS_MAX_ITEMS_EXCEEDED"

    # search_items itemCount > 10 rejected
    with pytest.raises(ConnectorError) as exc_cnt:
        adapter.check_preconditions(
            AMAZON_CREATORS_MANIFEST,
            op_search,
            {"partnerTag": "mytag-22", "keywords": "sony", "itemCount": 11},
        )
    assert exc_cnt.value.code == "CREATORS_MAX_ITEMS_EXCEEDED"


# ---------------------------------------------------------------------------
# Amazon Creators API v1 local HTTP server E2E tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_amazon_creators_e2e_search_get_offers_v2_and_paapi5_403() -> None:
    bearer_token = "creators_oauth_1h_token_secret_777"  # noqa: S105

    def _handle(method: str, path: str, hdrs: dict[str, str], body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        assert method == "POST"
        assert hdrs.get("authorization") == f"Bearer {bearer_token}"
        assert hdrs.get("x-marketplace") == "www.amazon.co.jp"
        req_json = json.loads(body.decode("utf-8"))
        assert "partnerTag" in req_json
        assert "marketplace" not in req_json  # moved to x-marketplace header

        if path == "/catalog/v1/searchItems":
            doc = {
                "searchResult": {
                    "totalResultCount": 1,
                    "items": [
                        {
                            "asin": "B09XS7JWHH",
                            "detailPageURL": "https://www.amazon.co.jp/dp/B09XS7JWHH?tag=mytag-22",
                            "itemInfo": {
                                "title": {"displayValue": "Sony WH-1000XM5"},
                                "byLineInfo": {"brand": {"displayValue": "SONY"}},
                                "productInfo": {"color": {"displayValue": "Black"}},
                            },
                            "offersV2": {
                                "listings": [
                                    {
                                        "isBuyBoxWinner": True,
                                        "price": {
                                            "money": {"amount": 41800, "currency": "JPY", "displayAmount": "¥41,800"},
                                            "savingBasis": {
                                                "amount": 59400,
                                                "currency": "JPY",
                                                "displayAmount": "¥59,400",
                                            },
                                        },
                                        "availability": {"type": "IN_STOCK", "message": "In Stock"},
                                        "merchantInfo": {"id": "AN1VRQENFRJN5", "name": "Amazon.co.jp"},
                                        "condition": {"value": "New", "subCondition": "New"},
                                        "deliveryInfo": {
                                            "isPrimeEligible": True,
                                            "isFreeShippingEligible": True,
                                            "isAmazonFulfilled": True,
                                        },
                                        "loyaltyPoints": {"points": 418},
                                    }
                                ]
                            },
                        }
                    ],
                }
            }
            return 200, [("Content-Type", "application/json")], json.dumps(doc).encode("utf-8")

        if path == "/catalog/v1/getItems":
            if req_json.get("itemIds") == ["B0PAAPI500"]:
                err_doc = {
                    "__type": "com.amazon.paapi5#AccessDeniedException",
                    "message": "PA-API 5.0 retired on 2026-05-15; use Creators API.",
                }
                return (
                    403,
                    [("Content-Type", "application/json"), ("x-amzn-errortype", "AccessDeniedException")],
                    json.dumps(err_doc).encode("utf-8"),
                )
            doc = {
                "itemsResult": {
                    "items": [
                        {
                            "asin": "B09XS7JWHH",
                            "itemInfo": {"title": {"displayValue": "Sony WH-1000XM5"}},
                            "offersV2": {
                                "listings": [
                                    {
                                        "isBuyBoxWinner": True,
                                        "price": {
                                            "money": {"amount": 41800, "currency": "JPY", "displayAmount": "¥41,800"}
                                        },
                                        "availability": {"type": "IN_STOCK", "message": "In Stock"},
                                        "merchantInfo": {"id": "AN1VRQENFRJN5", "name": "Amazon.co.jp"},
                                        "condition": {"value": "New"},
                                    }
                                ]
                            },
                        }
                    ]
                }
            }
            return 200, [("Content-Type", "application/json")], json.dumps(doc).encode("utf-8")

        return 404, [], b"{}"

    server = _LocalHttpFixtureServer(_handle)
    port = await server.start()
    try:
        # Explicitly attested manifest for test execution (default static manifest stays tos_approved=False)
        manifest = build_amazon_creators_manifest(
            origin=f"http://127.0.0.1:{port}",
            tos_approved=True,
            allow_insecure_for_tests=True,
        )
        crypto = CredentialVaultCrypto({"v1": b"C" * 32}, "v1")
        svc = ConnectorService(
            store=InMemoryConnectorStore(),
            crypto=crypto,
            transport=AmazonCreatorsTransport(_LoopbackTcpTransport(), default_marketplace="www.amazon.co.jp"),
            static_manifests=(manifest,),
            adapters={"amazon_creators": AmazonCreatorsAdapter()},
            allow_insecure_for_tests=True,
        )
        svc.publish_staged_manifest(SCOPE, AMAZON_CREATORS_PROVIDER_ID, reviewer_id="owner-associates-attestor")
        svc.bind_credential(
            SCOPE,
            provider_id=AMAZON_CREATORS_PROVIDER_ID,
            material=SecretMaterial(credential_type="oauth2", _access_token=bearer_token),
            granted_scopes=(CREATORS_OAUTH_SCOPE,),
        )

        # 1. SearchItems + OffersV2 normalization
        search_args = {
            "partnerTag": "mytag-22",
            "marketplace": "www.amazon.co.jp",
            "keywords": "WH-1000XM5",
            "itemCount": 5,
            "resources": ["itemInfo.title", "offersV2.listings.price"],
        }
        obs = await svc.invoke_readonly(
            SCOPE,
            _ctx(AMAZON_CREATORS_PROVIDER_ID, "search_items", search_args),
            provider_id=AMAZON_CREATORS_PROVIDER_ID,
            operation_id="search_items",
            arguments=search_args,
            permit_issuer=_dummy_permit,
        )
        assert obs.status == "ok"
        assert bearer_token not in json.dumps(obs.to_wire())
        assert obs.conditions["source_provider"] == "amazon_creators"
        assert obs.conditions["raw_response_retention_prohibited"] is True
        assert obs.conditions["raw_response_retained"] is False
        assert len(obs.items) == 1
        item = obs.items[0]
        assert item["sourceProvider"] == "amazon_creators"
        assert item["dataKind"] == "live_creators_offer"
        assert item["rawResponseRetained"] is False
        assert item["imageRehostingProhibited"] is True
        assert item["currentOffer"]["price"]["amount"] == 41800
        assert item["currentOffer"]["price"]["currency"] == "JPY"
        assert item["currentOffer"]["availability"]["type"] == "IN_STOCK"
        assert item["currentOffer"]["merchant"]["name"] == "Amazon.co.jp"
        assert item["currentOffer"]["condition"]["value"] == "New"
        assert item["currentOffer"]["shipping"]["isPrimeEligible"] is True
        assert item["currentOffer"]["loyaltyPoints"] == 418
        assert_raw_response_not_retained(item)

        # 2. GetItems > 10 rejected by schema/preconditions before network
        over_args = {"partnerTag": "mytag-22", "itemIds": [f"B00000{i:04d}" for i in range(11)]}
        with pytest.raises(ConnectorError):
            await svc.invoke_readonly(
                SCOPE,
                _ctx(AMAZON_CREATORS_PROVIDER_ID, "get_items", over_args),
                provider_id=AMAZON_CREATORS_PROVIDER_ID,
                operation_id="get_items",
                arguments=over_args,
                permit_issuer=_dummy_permit,
            )

        # 3. PA-API 5 HTTP 403 AccessDeniedException -> fail-closed PA_API_DEPRECATED_USE_CREATORS_API
        paapi_args = {"partnerTag": "mytag-22", "marketplace": "www.amazon.co.jp", "itemIds": ["B0PAAPI500"]}
        with pytest.raises(ConnectorError) as exc_paapi:
            await svc.invoke_readonly(
                SCOPE,
                _ctx(AMAZON_CREATORS_PROVIDER_ID, "get_items", paapi_args),
                provider_id=AMAZON_CREATORS_PROVIDER_ID,
                operation_id="get_items",
                arguments=paapi_args,
                permit_issuer=_dummy_permit,
            )
        assert exc_paapi.value.code == "PA_API_DEPRECATED_USE_CREATORS_API"
        assert exc_paapi.value.retryable is False
    finally:
        await server.close()
