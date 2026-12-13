"""CAMP-D R1-R4 Search Router integration & unit tests with real local HTTP mock server."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml  # type: ignore[import-untyped]
from aiagent_core.config import Secret
from aiagent_gateways.executors import MockSearchExecutor
from aiagent_gateways.executors import from_env as executors_from_env
from aiagent_gateways.search_router import (
    BRAVE_CAPABILITIES,
    SEARXNG_CAPABILITIES,
    CapabilityUnavailableError,
    ConfigurationError,
    ProviderConfig,
    QuotaConfig,
    RawSearchHit,
    SearchRequest,
    UnifiedSearchRouter,
    build_router_from_env,
    canonicalize_url,
    register_provider_adapter,
    validate_hit_url,
)
from aiagent_gateways.web_fetch import SearchRouterExecutor

REPO_ROOT = Path(__file__).resolve().parents[4]


@pytest.fixture(autouse=True)
def _default_test_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")


async def _local_resolver(host: str, port: int) -> list[str]:
    del host, port
    return ["127.0.0.1"]


class _MockSearchState:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.searx_mode: str = "ok"
        self.brave_mode: str = "ok"
        self.brave_429_remaining: int = 0
        self.brave_retry_after: str = "0.05"
        self.searx_results: list[dict[str, Any]] = [
            {
                "title": "Shared Guide",
                "url": "https://Docs.Example.com/guide/?utm_source=searx&fbclid=123#intro",
                "content": "SearXNG snippet with sk-ant-api03-secretleak1234567890",
                "publishedDate": "2026-12-01",
            },
            {
                "title": "SearX Exclusive",
                "url": "https://alpha.example.org/post?id=101&ref=twitter",
                "content": "Alpha exclusive article",
            },
            {
                "title": "Distinct Product SKU",
                "url": "https://alpha.example.org/post?id=202",
                "content": "Different SKU must not merge",
            },
        ]
        self.brave_results: list[dict[str, Any]] = [
            {
                "title": "Shared Guide (Brave)",
                "url": "https://docs.example.com:443/guide?gclid=xyz&mc_eid=abc",
                "description": "Longer Brave description for the shared guide",
                "page_age": "2026-12-02T00:00:00Z",
            },
            {
                "title": "Brave Exclusive",
                "url": "https://beta.example.net/report",
                "description": "Official report from Beta",
            },
        ]


@pytest.fixture()
def mock_search_server() -> Iterator[tuple[str, _MockSearchState]]:
    state = _MockSearchState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            del format, args

        def _send_json(self, status: int, payload: dict[str, Any], headers: dict[str, str] | None = None) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query)
            state.requests.append(
                {
                    "path": parsed.path,
                    "query": qs,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                }
            )
            if parsed.path == "/searx/search":
                if state.searx_mode == "503":
                    self._send_json(503, {"error": "upstream overloaded"})
                    return
                if state.searx_mode == "403":
                    self._send_json(403, {"error": "json format disabled"})
                    return
                if state.searx_mode == "empty":
                    self._send_json(200, {"results": []})
                    return
                if state.searx_mode == "dangerous_urls":
                    self._send_json(
                        200,
                        {
                            "results": [
                                {"title": "JS XSS", "url": "javascript:alert(1)", "content": "bad"},
                                {"title": "Data URI", "url": "data:text/html,<h1>x</h1>", "content": "bad"},
                                {"title": "File URI", "url": "file:///etc/passwd", "content": "bad"},
                                {"title": "Loopback", "url": "http://127.0.0.1:8080/admin", "content": "bad"},
                                {
                                    "title": "Metadata",
                                    "url": "http://169.254.169.254/latest/meta-data",
                                    "content": "bad",
                                },
                                {"title": "IPv6 Loopback", "url": "http://[::1]/secret", "content": "bad"},
                                {"title": "Private 10", "url": "http://10.0.0.1/internal", "content": "bad"},
                                {"title": "Userinfo", "url": "https://user:pass@example.com/x", "content": "bad"},
                                {
                                    "title": "Redirect Trap SSRF",
                                    "url": "https://redirector.example.com/go?redirect=http://169.254.169.254/meta",
                                    "content": "bad",
                                },
                                {
                                    "title": "Redirect Trap JS",
                                    "url": "https://redirector.example.com/go?url=javascript:alert(1)",
                                    "content": "bad",
                                },
                                {
                                    "title": "Safe Public Hit",
                                    "url": "https://safe.example.com/article",
                                    "content": "Clean content",
                                },
                            ]
                        },
                    )
                    return
                self._send_json(200, {"results": state.searx_results})
                return

            if parsed.path == "/brave/res/v1/web/search":
                if self.headers.get("X-Subscription-Token") != "brave-test-token":
                    self._send_json(401, {"error": "invalid subscription token"})
                    return
                if state.brave_429_remaining > 0:
                    state.brave_429_remaining -= 1
                    self._send_json(
                        429,
                        {"error": "rate limited"},
                        headers={"Retry-After": state.brave_retry_after},
                    )
                    return
                if state.brave_mode == "503":
                    self._send_json(503, {"error": "brave unavailable"})
                    return
                self._send_json(200, {"web": {"results": state.brave_results}})
                return

            if parsed.path == "/custom/search":
                self._send_json(
                    200,
                    {
                        "items": [
                            {
                                "title": "Custom Official Result",
                                "link": "https://custom.example.org/doc",
                                "summary": "From custom adapter",
                            }
                        ]
                    },
                )
                return

            self._send_json(404, {"error": "not found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# R1: Production Search Provider Authority (SPEC-GAP-0034, SRCH-017, SRCH-021)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r1_production_and_dev_fail_closed_when_unconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "AIAGENT_SEARCH_URL",
        "AIAGENT_SEARCH_PROVIDERS",
        "AIAGENT_SEARCH_BACKEND",
        "AIAGENT_SEARCH_API_KEY",
        "AIAGENT_BRAVE_SEARCH_API_KEY",
        "AIAGENT_BRAVE_SEARCH_API_KEY_FILE",
    ):
        monkeypatch.delenv(var, raising=False)

    for profile in ("production", "development"):
        monkeypatch.setenv("AIAGENT_PROFILE", profile)
        execs = executors_from_env(db=None, sentinel=None)
        search_exec = execs["mock_search"]
        assert not isinstance(search_exec, MockSearchExecutor)
        assert isinstance(search_exec, SearchRouterExecutor)
        with pytest.raises(CapabilityUnavailableError, match="search_provider_unconfigured"):
            await search_exec.execute("eff-1", {"query": "test query"}, None)


@pytest.mark.asyncio
async def test_r1_mock_search_executor_restricted_to_test_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    mock_exec = MockSearchExecutor()
    with pytest.raises(CapabilityUnavailableError, match="mock_search_disallowed_outside_test"):
        await mock_exec.execute("eff-prod", {"query": "widget"}, None)

    # Explicit allow_mock=True works for unit tests
    explicit_mock = MockSearchExecutor(allow_mock=True)
    res = await explicit_mock.execute("eff-unit", {"query": "widget"}, None)
    assert "widget price is 42" in res["result"]

    # Explicit AIAGENT_PROFILE=test allows from_env() to use MockSearchExecutor
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    for var in ("AIAGENT_SEARCH_URL", "AIAGENT_SEARCH_PROVIDERS", "AIAGENT_BRAVE_SEARCH_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    execs = executors_from_env(db=None, sentinel=None)
    assert isinstance(execs["mock_search"], MockSearchExecutor)
    test_res = await execs["mock_search"].execute("eff-test", {"query": "widget"}, None)
    assert "widget price is 42" in test_res["result"]


# ---------------------------------------------------------------------------
# R2: Unified Multi-provider Search Router (SPEC-GAP-0035, SRCH-001..021)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r2_searxng_and_brave_parsing_and_filters_unverified(
    mock_search_server: tuple[str, _MockSearchState],
) -> None:
    base_url, state = mock_search_server

    # 1. SearXNG: reports region & freshness as filters_unverified (SRCH-003)
    searx_router = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="searxng",
                kind="searxng",
                endpoint_url=f"{base_url}/searx/search",
                api_key=Secret("searx-bearer"),
                capabilities=SEARXNG_CAPABILITIES,
            )
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    out_s = await searx_router.search(
        SearchRequest(query="python async", locale="ja-JP", region="JP", freshness="week", result_count=5)
    )
    assert out_s["trustBoundary"] == "UNTRUSTED_SEARCH_RESULTS"
    assert out_s["backend"] == "searxng"
    assert out_s["content_kind"] == "search_snippet"
    assert out_s["fetched"] is False
    assert "locale" in out_s["filters_applied"]
    assert "region" in out_s["filters_unverified"]
    assert "freshness" in out_s["filters_unverified"]
    assert "sk-ant-api03" not in json.dumps(out_s)  # secret redacted (SRCH-019)
    assert state.requests[-1]["headers"]["authorization"] == "Bearer searx-bearer"
    assert state.requests[-1]["query"]["format"] == ["json"]
    assert state.requests[-1]["query"]["language"] == ["ja-JP"]
    assert state.requests[-1]["query"]["time_range"] == ["week"]

    # 2. Brave Search API: native locale, region, freshness -> empty filters_unverified
    brave_router = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="brave",
                kind="brave",
                endpoint_url=f"{base_url}/brave/res/v1/web/search",
                api_key=Secret("brave-test-token"),
                cost_per_request_usd=0.005,
                capabilities=BRAVE_CAPABILITIES,
            )
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    out_b = await brave_router.search(
        SearchRequest(query="ai security", locale="en-US", region="US", freshness="day", result_count=5)
    )
    assert out_b["backend"] == "brave"
    assert out_b["filters_unverified"] == []
    assert set(out_b["filters_applied"]) == {"locale", "region", "freshness"}
    assert out_b["total_estimated_cost_usd"] == 0.005
    assert state.requests[-1]["headers"]["x-subscription-token"] == "brave-test-token"
    assert state.requests[-1]["query"]["freshness"] == ["pd"]
    assert state.requests[-1]["query"]["country"] == ["US"]
    assert state.requests[-1]["query"]["search_lang"] == ["en"]


@pytest.mark.asyncio
async def test_r2_429_retry_after_and_failover(mock_search_server: tuple[str, _MockSearchState]) -> None:
    base_url, state = mock_search_server

    # Case A: 429 with short Retry-After (0.05s) succeeds on bounded retry
    state.brave_429_remaining = 1
    state.brave_retry_after = "0.05"
    router_retry = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="brave",
                kind="brave",
                endpoint_url=f"{base_url}/brave/res/v1/web/search",
                api_key=Secret("brave-test-token"),
                max_retries=1,
            )
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    res_retry = await router_retry.search(SearchRequest(query="retry test"))
    assert res_retry["backend"] == "brave"
    assert res_retry["provider_attempts"][0]["retries"] == 1

    # Case B: 429 with long Retry-After (60s) exceeds budget -> fails over immediately to SearXNG
    state.brave_429_remaining = 2
    state.brave_retry_after = "60"
    router_failover = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="brave",
                kind="brave",
                endpoint_url=f"{base_url}/brave/res/v1/web/search",
                priority=10,
                api_key=Secret("brave-test-token"),
                max_retries=1,
            ),
            ProviderConfig(
                provider_id="searxng",
                kind="searxng",
                endpoint_url=f"{base_url}/searx/search",
                priority=20,
            ),
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
        max_retry_after_sleep_s=0.5,
    )
    res_fo = await router_failover.search(SearchRequest(query="failover test"))
    assert res_fo["status"] == "partial"
    assert res_fo["providers_used"] == ["searxng"]
    assert res_fo["provider_attempts"][0]["error_class"] == "rate_limited_429"
    assert res_fo["provider_attempts"][0]["retry_after_s"] == 60.0


@pytest.mark.asyncio
async def test_r2_quota_circuit_breaker_and_all_failed(mock_search_server: tuple[str, _MockSearchState]) -> None:
    base_url, state = mock_search_server

    # Quota enforcement: primary has per_minute_limit=1 -> second call skips to secondary without bypassing quota
    router_q = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="searxng",
                kind="searxng",
                endpoint_url=f"{base_url}/searx/search",
                priority=10,
                quota=QuotaConfig(daily_limit=10, per_minute_limit=1),
            ),
            ProviderConfig(
                provider_id="brave",
                kind="brave",
                endpoint_url=f"{base_url}/brave/res/v1/web/search",
                priority=20,
                api_key=Secret("brave-test-token"),
            ),
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    r1 = await router_q.search(SearchRequest(query="q1"))
    assert r1["providers_used"] == ["searxng"]
    r2 = await router_q.search(SearchRequest(query="q2"))
    assert r2["providers_used"] == ["brave"]
    assert r2["provider_attempts"][0]["error_class"] == "quota_exceeded"

    # Circuit breaker + all providers failed (SRCH-017: never return 0 hits on total failure)
    state.searx_mode = "503"
    state.brave_mode = "503"
    router_cb = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="searxng",
                kind="searxng",
                endpoint_url=f"{base_url}/searx/search",
                priority=10,
                failure_threshold=2,
                cooldown_seconds=60.0,
            ),
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    with pytest.raises(CapabilityUnavailableError, match="all_search_providers_failed"):
        await router_cb.search(SearchRequest(query="fail1"))
    with pytest.raises(CapabilityUnavailableError, match="all_search_providers_failed"):
        await router_cb.search(SearchRequest(query="fail2"))

    # Circuit is now open: third call should fail with search_providers_unavailable without hitting HTTP
    req_count_before = len(state.requests)
    with pytest.raises(CapabilityUnavailableError, match="search_providers_unavailable"):
        await router_cb.search(SearchRequest(query="fail3"))
    assert len(state.requests) == req_count_before
    assert router_cb.provider_status()[0]["health"]["status"] == "unhealthy"
    assert router_cb.provider_status()[0]["health"]["circuit_open"] is True


@pytest.mark.asyncio
async def test_r2_input_validation_and_custom_adapter(mock_search_server: tuple[str, _MockSearchState]) -> None:
    base_url, _ = mock_search_server

    with pytest.raises(ConfigurationError, match="non-empty"):
        SearchRequest(query="   ")
    with pytest.raises(ConfigurationError, match="control characters"):
        SearchRequest(query="bad\x00query")
    with pytest.raises(ConfigurationError, match="exceeds"):
        SearchRequest(query="a" * 401)
    with pytest.raises(ConfigurationError, match="freshness"):
        SearchRequest(query="ok", freshness="decade")  # type: ignore[arg-type]

    class CustomAdapter:
        def build_request(
            self, request: SearchRequest, cfg: ProviderConfig
        ) -> tuple[str, dict[str, str], list[str], list[str]]:
            return f"{cfg.endpoint_url}?q={request.query}", {"accept": "application/json"}, [], []

        def parse_response(
            self, body: bytes, request: SearchRequest, cfg: ProviderConfig, observed_at: str
        ) -> list[RawSearchHit]:
            del request
            data = json.loads(body.decode("utf-8"))
            return [
                RawSearchHit(
                    provider_id=cfg.provider_id,
                    source_provenance=cfg.source_provenance,
                    original_rank=i,
                    raw_url=it["link"],
                    title=it["title"],
                    snippet=it["summary"],
                    retrieved_at=observed_at,
                )
                for i, it in enumerate(data["items"], start=1)
            ]

    register_provider_adapter("custom_official", CustomAdapter())
    router = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="custom",
                kind="custom_official",
                endpoint_url=f"{base_url}/custom/search",
            )
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    out = await router.search(SearchRequest(query="custom"))
    assert out["results"][0]["title"] == "Custom Official Result"
    assert out["results"][0]["canonical_url"] == "https://custom.example.org/doc"


# ---------------------------------------------------------------------------
# R3: Search Fusion, URL Canonicalization/Dedup & Dangerous URL Rejection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r3_parallel_fanout_rrf_dedup_and_provenance(mock_search_server: tuple[str, _MockSearchState]) -> None:
    base_url, _ = mock_search_server
    router = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="searxng",
                kind="searxng",
                endpoint_url=f"{base_url}/searx/search",
                priority=10,
            ),
            ProviderConfig(
                provider_id="brave",
                kind="brave",
                endpoint_url=f"{base_url}/brave/res/v1/web/search",
                priority=20,
                api_key=Secret("brave-test-token"),
                cost_per_request_usd=0.005,
            ),
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    out = await router.search(SearchRequest(query="fusion test", fanout=True, freshness="month"))
    assert set(out["providers_used"]) == {"searxng", "brave"}
    assert out["content_kind"] == "search_snippet"
    assert out["fetched"] is False
    assert out["source_diversity"] > 0.0

    # Shared URL (https://docs.example.com/guide) merged across both providers and ranked #1 by RRF
    top = out["results"][0]
    assert top["canonical_url"] == "https://docs.example.com/guide"
    assert top["source_providers"] == ["searxng", "brave"]
    assert top["rrf_score"] == round(2.0 / 61.0, 6)
    assert len(top["result_provenance"]) == 2
    assert top["content_kind"] == "search_snippet"
    assert top["fetched"] is False
    assert top["date_basis"] == "provider_claim"
    assert top["freshness"] == "month"

    # Distinct SKUs (?id=101 vs ?id=202) were NOT collapsed (SRCH-011)
    canon_urls = [r["canonical_url"] for r in out["results"]]
    assert "https://alpha.example.org/post?id=101" in canon_urls
    assert "https://alpha.example.org/post?id=202" in canon_urls
    assert "https://beta.example.net/report" in canon_urls


@pytest.mark.asyncio
async def test_r3_dangerous_url_rejection(mock_search_server: tuple[str, _MockSearchState]) -> None:
    base_url, state = mock_search_server
    state.searx_mode = "dangerous_urls"
    executor = SearchRouterExecutor(
        f"{base_url}/searx/search",
        backend_kind="searxng",
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    out = await executor.execute("eff-danger", {"query": "security"}, None)
    assert out["rejected_url_count"] == 10
    assert len(out["results"]) == 1
    assert out["results"][0]["canonical_url"] == "https://safe.example.com/article"
    assert out["results"][0]["content_kind"] == "search_snippet"
    assert out["results"][0]["fetched"] is False

    # Direct unit checks for canonicalize_url and validate_hit_url
    assert canonicalize_url("HTTPS://Example.COM:443/path/?b=2&utm_campaign=x&a=1#frag") == (
        "https://example.com/path?a=1&b=2"
    )
    for bad in ("javascript:void(0)", "data:text/plain,hi", "file:///etc/shadow", "http://192.168.1.1/"):
        ok, _ = validate_hit_url(bad)
        assert not ok


# ---------------------------------------------------------------------------
# R4: SearXNG Product Deployment & 3 Deployment Modes (SPEC-GAP-0011)
# ---------------------------------------------------------------------------


def test_r4_compose_files_and_deployment_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    compose_main = yaml.safe_load(
        (REPO_ROOT / "deploy/compose/compose.yaml").read_text(encoding="utf-8").replace("!reset ", "")
    )
    compose_searx = yaml.safe_load((REPO_ROOT / "deploy/compose/compose.searxng.yaml").read_text(encoding="utf-8"))
    searx_settings = yaml.safe_load((REPO_ROOT / "deploy/compose/searxng/settings.yml").read_text(encoding="utf-8"))

    # SearXNG must NOT be a default mandatory service in compose.yaml (core-2g memory protection)
    assert "searxng" not in compose_main["services"]
    tg_env = compose_main["services"]["tool-gateway"]["environment"]
    for key in (
        "AIAGENT_SEARCH_BACKEND",
        "AIAGENT_SEARCH_URL",
        "AIAGENT_SEARCH_PROVIDERS",
        "AIAGENT_BRAVE_SEARCH_API_KEY",
        "AIAGENT_SEARCH_TIMEOUT_SECONDS",
    ):
        assert key in tg_env

    # Optional SearXNG compose overlay checks
    sx_svc = compose_searx["services"]["searxng"]
    assert "search-searxng" in sx_svc["profiles"]
    assert "256m" in str(sx_svc["mem_limit"])
    assert sx_svc["read_only"] is True
    assert "healthcheck" in sx_svc
    assert "json" in searx_settings["search"]["formats"]
    assert searx_settings["server"]["limiter"] is True

    # Mode (a): Self-hosted SearXNG
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_SEARCH_URL", "http://searxng:8080/search")
    monkeypatch.setenv("AIAGENT_SEARCH_BACKEND", "searxng")
    monkeypatch.delenv("AIAGENT_SEARCH_PROVIDERS", raising=False)
    monkeypatch.delenv("AIAGENT_BRAVE_SEARCH_API_KEY", raising=False)
    r_a = build_router_from_env()
    assert [p.provider_id for p in r_a.providers] == ["searxng"]
    assert r_a.providers[0].source_provenance == "self_hosted_searxng"

    # Mode (b): External SearXNG
    monkeypatch.setenv("AIAGENT_SEARCH_URL", "https://search.example.org/search")
    r_b = build_router_from_env()
    assert [p.provider_id for p in r_b.providers] == ["searxng"]
    assert r_b.providers[0].source_provenance == "external_searxng"

    # Mode (c): Official Brave Search API + multi-provider priority ordering
    monkeypatch.setenv("AIAGENT_BRAVE_SEARCH_API_KEY", "test-brave-key")
    monkeypatch.setenv("AIAGENT_SEARCH_PROVIDERS", "brave,searxng")
    r_c = build_router_from_env()
    assert [p.provider_id for p in r_c.providers] == ["brave", "searxng"]
    assert r_c.providers[0].source_provenance == "official_brave_search_api"


@pytest.mark.asyncio
async def test_r2_egress_denial_no_bypass_and_searxng_403_classification(
    mock_search_server: tuple[str, _MockSearchState],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, state = mock_search_server

    # 1. Unauthorized provider is skipped without network call; authorized secondary succeeds
    req_before = len(state.requests)
    router_auth = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="unauth_searx",
                kind="searxng",
                endpoint_url=f"{base_url}/searx/search",
                priority=10,
                authorized=False,
            ),
            ProviderConfig(
                provider_id="brave",
                kind="brave",
                endpoint_url=f"{base_url}/brave/res/v1/web/search",
                priority=20,
                api_key=Secret("brave-test-token"),
            ),
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    out = await router_auth.search(SearchRequest(query="authz test"))
    assert out["providers_used"] == ["brave"]
    assert len(state.requests) == req_before + 1
    assert out["provider_attempts"][0]["reason"] == "provider_unauthorized"

    # 2. SearXNG 403 (JSON disabled) classified as config_error
    state.searx_mode = "403"
    router_403 = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="searxng",
                kind="searxng",
                endpoint_url=f"{base_url}/searx/search",
            )
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    with pytest.raises(CapabilityUnavailableError) as exc_info:
        await router_403.search(SearchRequest(query="json disabled"))
    assert exc_info.value.attempts[0]["error_class"] == "config_error"

    # 3. Egress policy denial (egress_proxy_required in production) stops immediately — no fallback bypass (SRCH-013)
    state.searx_mode = "ok"
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    router_prod = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="searxng",
                kind="searxng",
                endpoint_url=f"{base_url}/searx/search",
                priority=10,
            ),
            ProviderConfig(
                provider_id="brave",
                kind="brave",
                endpoint_url=f"{base_url}/brave/res/v1/web/search",
                priority=20,
                api_key=Secret("brave-test-token"),
            ),
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
        proxy=None,
    )
    with pytest.raises(CapabilityUnavailableError, match="egress_denied") as eg_exc:
        await router_prod.search(SearchRequest(query="prod egress"))
    assert len(eg_exc.value.attempts) == 1
    assert eg_exc.value.attempts[0]["error_class"] == "egress_denied"


def test_r14_open_redirect_iterative_unquote_all_params() -> None:
    bad_urls = [
        # Non-standard parameter names with raw redirect targets
        "https://redirector.example.com/go?custom_next=https://evil.example.com/phish",
        "https://redirector.example.com/go?cb=http://evil.example.com/steal",
        "https://redirector.example.com/go?jump=//evil.example.com/steal",
        "https://redirector.example.com/go?payload=javascript:alert(1)",
        "https://redirector.example.com/go?blob=data:text/html,<script>alert(1)</script>",
        # Double-encoded values in non-standard parameter names
        "https://redirector.example.com/go?x=%2568%2574%2574%2570%253a%252f%252f169.254.169.254%252fmeta",
        "https://redirector.example.com/go?x=%2568%2574%2574%2570%2573%253a%252f%252fevil.example.com",
        "https://redirector.example.com/go?cb=%252f%252fevil.example.com/steal",
        "https://redirector.example.com/go?p=%256a%2561%2576%2561%2573%2563%2572%2569%2570%2574%253aalert(1)",
        "https://redirector.example.com/go?d=data%253Atext/html,%253Ch1%253Ex",
        # Triple-encoded http://
        "https://redirector.example.com/go?z=%252568%252574%252574%252570%25253a%25252f%25252fevil.example.com",
    ]
    for bad in bad_urls:
        ok, reason = validate_hit_url(bad)
        assert ok is False, f"expected {bad} to be rejected"
        assert reason == "suspicious_redirect_trap"

    # Legitimate URLs with ordinary query parameters remain allowed
    for good in (
        "https://docs.example.com/guide?id=101&lang=en-US&tab=overview",
        "https://alpha.example.org/search?q=python+async&page=2&path=/docs/intro",
    ):
        ok, reason = validate_hit_url(good)
        assert ok is True, f"expected {good} to be allowed, got {reason}"


@pytest.mark.asyncio
async def test_r14_egress_denied_does_not_trip_circuit_breaker(
    mock_search_server: tuple[str, _MockSearchState],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from aiagent_gateways.search_router import ProviderHealth

    # Direct ProviderHealth check: egress_denied must not increment failures or open circuit
    health = ProviderHealth(failure_threshold=1, cooldown_seconds=60.0)
    health.record_failure("egress_denied")
    health.record_failure("egress_denied")
    assert health.consecutive_failures == 0
    assert health.status == "healthy"
    assert health.circuit_open_until is None
    assert health.is_available() == (True, None)

    # End-to-end router check: egress policy denial must not trip provider circuit breaker
    base_url, _ = mock_search_server
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    router = UnifiedSearchRouter(
        [
            ProviderConfig(
                provider_id="searxng",
                kind="searxng",
                endpoint_url=f"{base_url}/searx/search",
                failure_threshold=1,
                cooldown_seconds=60.0,
            )
        ],
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
        proxy=None,
    )
    for _ in range(3):
        with pytest.raises(CapabilityUnavailableError, match="egress_denied"):
            await router.search(SearchRequest(query="blocked by policy"))

    st = router.provider_status()[0]["health"]
    assert st["consecutive_failures"] == 0
    assert st["status"] == "healthy"
    assert st["circuit_open"] is False


@pytest.mark.asyncio
async def test_r14_zero_quota_enforced_as_hard_cap(
    mock_search_server: tuple[str, _MockSearchState],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_url, state = mock_search_server
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_SEARCH_URL", f"{base_url}/searx/search")
    monkeypatch.setenv("AIAGENT_SEARCH_BACKEND", "searxng")
    monkeypatch.delenv("AIAGENT_SEARCH_PROVIDERS", raising=False)
    monkeypatch.delenv("AIAGENT_BRAVE_SEARCH_API_KEY", raising=False)
    monkeypatch.setenv("AIAGENT_SEARXNG_DAILY_QUOTA", "0")
    monkeypatch.delenv("AIAGENT_SEARXNG_MINUTE_QUOTA", raising=False)

    router_zero_daily = build_router_from_env(
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    assert router_zero_daily.providers[0].quota.daily_limit == 0
    assert router_zero_daily.providers[0].quota.per_minute_limit is None

    req_before = len(state.requests)
    with pytest.raises(CapabilityUnavailableError) as exc_daily:
        await router_zero_daily.search(SearchRequest(query="zero daily cap"))
    assert exc_daily.value.attempts[0]["error_class"] == "quota_exceeded"
    assert len(state.requests) == req_before

    # Minute quota == 0 also denies all requests; unset daily quota stays None (unlimited)
    monkeypatch.delenv("AIAGENT_SEARXNG_DAILY_QUOTA", raising=False)
    monkeypatch.setenv("AIAGENT_SEARXNG_MINUTE_QUOTA", "0")
    router_zero_min = build_router_from_env(
        resolver=_local_resolver,
        allow_private_addrs=frozenset({"127.0.0.1"}),
    )
    assert router_zero_min.providers[0].quota.daily_limit is None
    assert router_zero_min.providers[0].quota.per_minute_limit == 0
    with pytest.raises(CapabilityUnavailableError) as exc_min:
        await router_zero_min.search(SearchRequest(query="zero minute cap"))
    assert exc_min.value.attempts[0]["error_class"] == "quota_exceeded"
    assert len(state.requests) == req_before
