"""Unit and integration tests for R1 (Universal Edge & Connectivity Contract) and R2 (Provider-neutral Ingress Presets)."""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import yaml
from aiagent_api.app import _same_origin_request, create_app
from aiagent_api.browser_observe_routes import _same_origin_ws
from aiagent_api.connectivity import (
    SlidingWindowRateLimiter,
    build_connectivity_router,
    create_connectivity_middleware,
    resolve_trusted_forwarded_context,
    validate_host_header,
    validate_same_origin,
)
from aiagent_core import config
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_fake_request(
    *,
    scheme: str = "http",
    host: str = "127.0.0.1:8080",
    path: str = "/.well-known/aiagent-md",
    client_host: str = "127.0.0.1",
    headers: dict[str, str] | None = None,
) -> Any:
    raw_headers = {"host": host}
    if headers:
        raw_headers.update(headers)
    url_host = host.split(":", maxsplit=1)[0] if ":" in host and not host.startswith("[") else host
    url_port: int | None = None
    if ":" in host and not host.startswith("["):
        with pytest.raises(ValueError) if False else _nullcontext():
            p_str = host.rsplit(":", 1)[1]
            if p_str.isdigit():
                url_port = int(p_str)
    return SimpleNamespace(
        url=SimpleNamespace(scheme=scheme, hostname=url_host, port=url_port, path=path),
        headers=Headers(raw_headers),
        client=SimpleNamespace(host=client_host, port=54321),
    )


class _nullcontext:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *args: object) -> None:
        return None


def _build_test_asgi_app(
    *,
    env: dict[str, str] | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
) -> FastAPI:
    app = FastAPI()
    app.middleware("http")(create_connectivity_middleware(rate_limiter=rate_limiter, env=env))
    app.include_router(build_connectivity_router(env=env))

    @app.get("/healthz")
    async def healthz() -> dict[str, bool]:
        return {"ok": True}

    @app.get("/readyz")
    async def readyz() -> dict[str, bool]:
        return {"ready": True}

    @app.post("/v1/echo")
    async def echo(request: Request) -> JSONResponse:
        eff = resolve_trusted_forwarded_context(request, env=env)
        return JSONResponse(
            {
                "scheme": eff.scheme,
                "host": eff.host,
                "port": eff.port,
                "clientIp": eff.client_ip,
                "trustedProxy": eff.trusted_proxy,
                "sameOrigin": validate_same_origin(request, env=env),
            }
        )

    return app


def _client_transport(app: FastAPI, *, peer_ip: str = "127.0.0.1") -> httpx.ASGITransport:
    return httpx.ASGITransport(app=app, client=(peer_ip, 55555))


# ---------------------------------------------------------------------------
# 1. Config helpers (R1.1)
# ---------------------------------------------------------------------------


def test_r1_config_public_origin_normalization_and_validation() -> None:
    assert config.public_origin({}) is None
    assert config.public_origin({"AIAGENT_PUBLIC_ORIGIN": "https://AI.Example.COM/"}) == "https://ai.example.com"
    assert config.public_origin({"AIAGENT_PUBLIC_ORIGIN": "https://ai.example.com:443/"}) == "https://ai.example.com"
    assert (
        config.public_origin({"AIAGENT_PUBLIC_ORIGIN": "https://ai.example.com:8443/"}) == "https://ai.example.com:8443"
    )
    assert config.public_origin({"AIAGENT_PUBLIC_ORIGIN": "http://127.0.0.1:8080/"}) == "http://127.0.0.1:8080"
    assert config.public_origin({"AIAGENT_PUBLIC_ORIGIN": "http://127.0.0.1:80"}) == "http://127.0.0.1"

    for bad in (
        "ftp://ai.example.com",
        "https://user:pass@ai.example.com",
        "https://ai.example.com/subpath",
        "https://ai.example.com?x=1",
        "https://",
        "https://ai.example.com:99999",
    ):
        with pytest.raises(config.ConfigError):
            config.public_origin({"AIAGENT_PUBLIC_ORIGIN": bad})


def test_r1_config_trusted_proxy_cidrs_never_wildcard() -> None:
    # Unset -> Docker default CIDRs
    default_cidrs = config.trusted_proxy_cidrs({})
    assert "127.0.0.1/32" in default_cidrs
    assert "172.16.0.0/12" in default_cidrs

    # Explicitly empty -> loopback-only
    assert config.trusted_proxy_cidrs({"AIAGENT_TRUSTED_PROXY_CIDRS": ""}) == ["127.0.0.1/32", "::1/128"]

    # Explicit valid CIDRs
    assert config.trusted_proxy_cidrs({"AIAGENT_TRUSTED_PROXY_CIDRS": "127.0.0.1/32, 10.10.0.0/16"}) == [
        "127.0.0.1/32",
        "10.10.0.0/16",
    ]

    # Rejects wildcard and /0 networks
    for bad in ("*", "127.0.0.1/32,*", "0.0.0.0/0", "::/0", "not-a-cidr"):
        with pytest.raises(config.ConfigError):
            config.trusted_proxy_cidrs({"AIAGENT_TRUSTED_PROXY_CIDRS": bad})


def test_r1_config_ingress_mode_limits_and_server_identity() -> None:
    assert config.ingress_mode({}) == "local_only"
    for mode in ("local_only", "cloudflare_tunnel", "tailscale", "reverse_proxy", "custom"):
        assert config.ingress_mode({"AIAGENT_INGRESS_MODE": mode}) == mode
    with pytest.raises(config.ConfigError):
        config.ingress_mode({"AIAGENT_INGRESS_MODE": "quick_tunnel"})

    assert config.max_request_body_bytes({}) == 67_108_864
    assert config.max_request_body_bytes({"AIAGENT_MAX_REQUEST_BYTES": "1048576"}) == 1_048_576
    with pytest.raises(config.ConfigError):
        config.max_request_body_bytes({"AIAGENT_MAX_REQUEST_BYTES": "0"})

    assert config.rate_limit_rpm({}) == 600
    assert config.rate_limit_rpm({"AIAGENT_RATE_LIMIT_RPM": "0"}) == 0
    with pytest.raises(config.ConfigError):
        config.rate_limit_rpm({"AIAGENT_RATE_LIMIT_RPM": "-5"})

    assert config.server_identity_id({"AIAGENT_SERVER_ID": "prod-tokyo-01"}) == "prod-tokyo-01"
    # Deterministic and never leaks DSN/secrets
    env_a = {
        "AIAGENT_PUBLIC_ORIGIN": "https://ai.example.com",
        "AIAGENT_DEPLOYMENT_IDENTITY": "dep-001",
        "AIAGENT_API_DSN": "postgres://secret_user:super_secret_pw@db:5432/secret_db",
    }
    env_b = {
        "AIAGENT_PUBLIC_ORIGIN": "https://ai.example.com",
        "AIAGENT_DEPLOYMENT_IDENTITY": "dep-001",
        "AIAGENT_API_DSN": "postgres://other:other@db:5432/other_db",
    }
    sid_a = config.server_identity_id(env_a)
    sid_b = config.server_identity_id(env_b)
    assert sid_a == sid_b
    assert sid_a.startswith("aiagent-")
    assert "secret" not in sid_a


# ---------------------------------------------------------------------------
# 2. Trusted Proxy & Anti-Spoofing (R1.2)
# ---------------------------------------------------------------------------


def test_r1_untrusted_ip_cannot_spoof_forwarded_headers() -> None:
    env = {"AIAGENT_TRUSTED_PROXY_CIDRS": "127.0.0.1/32,172.16.0.0/12"}
    req = _make_fake_request(
        scheme="http",
        host="127.0.0.1:8080",
        client_host="203.0.113.50",
        headers={
            "x-forwarded-proto": "https",
            "x-forwarded-host": "ai.example.com",
            "x-forwarded-for": "198.51.100.99",
            "forwarded": 'for=198.51.100.99;proto=https;host="ai.example.com"',
        },
    )
    eff = resolve_trusted_forwarded_context(req, env=env)
    assert eff.trusted_proxy is False
    assert eff.scheme == "http"
    assert eff.host == "127.0.0.1"
    assert eff.port == 8080
    assert eff.client_ip == "203.0.113.50"


def test_r1_trusted_proxy_honors_x_forwarded_and_rfc7239() -> None:
    env = {"AIAGENT_TRUSTED_PROXY_CIDRS": "127.0.0.1/32,172.16.0.0/12"}

    # X-Forwarded-* with right-to-left untrusted IP extraction
    req_xf = _make_fake_request(
        scheme="http",
        host="api:8080",
        client_host="172.18.0.5",
        headers={
            "x-forwarded-proto": "https",
            "x-forwarded-host": "ai.example.com",
            "x-forwarded-for": "1.1.1.1, 198.51.100.7, 172.18.0.2",
        },
    )
    eff_xf = resolve_trusted_forwarded_context(req_xf, env=env)
    assert eff_xf.trusted_proxy is True
    assert eff_xf.scheme == "https"
    assert eff_xf.host == "ai.example.com"
    assert eff_xf.port == 443
    assert eff_xf.client_ip == "198.51.100.7"
    assert eff_xf.origin == "https://ai.example.com"

    # RFC 7239 Forwarded header
    req_fwd = _make_fake_request(
        scheme="http",
        host="api:8080",
        client_host="127.0.0.1",
        headers={"forwarded": 'for=198.51.100.42;proto=https;host="ai.example.com:8443"'},
    )
    eff_fwd = resolve_trusted_forwarded_context(req_fwd, env=env)
    assert eff_fwd.trusted_proxy is True
    assert eff_fwd.scheme == "https"
    assert eff_fwd.host == "ai.example.com"
    assert eff_fwd.port == 8443
    assert eff_fwd.client_ip == "198.51.100.42"


def test_r1_same_origin_http_and_ws_behind_trusted_tls_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_TRUSTED_PROXY_CIDRS", "127.0.0.1/32,172.16.0.0/12")

    # Behind trusted TLS proxy: internal scheme is http/ws, X-Forwarded-Proto is https
    req_ok = _make_fake_request(
        scheme="http",
        host="ai.example.com",
        client_host="172.18.0.2",
        headers={"x-forwarded-proto": "https", "origin": "https://ai.example.com"},
    )
    assert _same_origin_request(req_ok) is True
    assert _same_origin_ws(req_ok, require_origin=True) is True

    # Scheme downgrade (Origin http:// against effective https://) rejected
    req_downgrade = _make_fake_request(
        scheme="http",
        host="ai.example.com",
        client_host="172.18.0.2",
        headers={"x-forwarded-proto": "https", "origin": "http://ai.example.com"},
    )
    assert _same_origin_request(req_downgrade) is False
    assert _same_origin_ws(req_downgrade, require_origin=True) is False

    # Untrusted peer trying to forge X-Forwarded-Proto: https to match https:// Origin is rejected
    req_spoof = _make_fake_request(
        scheme="http",
        host="ai.example.com",
        client_host="203.0.113.9",
        headers={"x-forwarded-proto": "https", "origin": "https://ai.example.com"},
    )
    assert _same_origin_request(req_spoof) is False
    assert _same_origin_ws(req_spoof, require_origin=True) is False


# ---------------------------------------------------------------------------
# 3. Discovery (/.well-known/aiagent-md), Host Validation (421), Body Limit (413), Rate Limit (429)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r1_discovery_endpoint_contract_and_non_leakage() -> None:
    env = {
        "AIAGENT_PUBLIC_ORIGIN": "https://ai.example.com/",
        "AIAGENT_SERVER_ID": "srv-edge-01",
        "AIAGENT_DEVICE_ENABLED": "0",
        "AIAGENT_API_DSN": "postgres://secret_user:topsecret@10.99.0.5:5432/aiagent_prod",
    }
    app = _build_test_asgi_app(env=env)
    async with httpx.AsyncClient(transport=_client_transport(app, peer_ip="172.18.0.2"), base_url="http://api") as cli:
        resp = await cli.get(
            "/.well-known/aiagent-md",
            headers={"Host": "ai.example.com", "X-Forwarded-Proto": "https"},
        )
    assert resp.status_code == 200
    assert resp.headers.get("cache-control") == "no-store"
    body = resp.json()
    assert body == {
        "schemaVersion": "1.0",
        "protocolVersion": "1.0",
        "serverIdentity": "srv-edge-01",
        "canonicalOrigin": "https://ai.example.com",
        "apiBase": "/v1",
        "authCapabilities": {
            "bearerToken": True,
            "webSessionCookie": True,
            "csrfRequiredForCookieMutations": True,
        },
        "sseCapabilities": {
            "supported": True,
            "heartbeatSeconds": 25,
            "lastEventIdSupported": True,
            "cursorRecovery": True,
        },
        "deviceGatewayCapabilities": {
            "enabled": False,
            "wssConnectPath": "/v1/device/connect",
            "wssPairPath": "/v1/device/pair",
            "subprotocol": "aiagent-device.v1",
        },
        "clientCompatibility": {
            "minClientVersion": "0.1.0",
            "supportedPlatforms": ["web", "windows", "android", "ios"],
        },
    }
    raw_text = json.dumps(body)
    for forbidden in ("10.99.0.5", "172.18.0.2", "topsecret", "aiagent_prod", "postgres"):
        assert forbidden not in raw_text


@pytest.mark.asyncio
async def test_r1_host_header_spoofing_421_and_healthcheck_exemption() -> None:
    env = {
        "AIAGENT_PUBLIC_ORIGIN": "https://ai.example.com",
        "AIAGENT_ALLOWED_HOSTS": "alt.example.com",
        "AIAGENT_RATE_LIMIT_RPM": "0",
    }
    app = _build_test_asgi_app(env=env)
    async with httpx.AsyncClient(transport=_client_transport(app, peer_ip="172.18.0.2"), base_url="http://api") as cli:
        # Spoofed Host rejected with 421
        bad = await cli.get(
            "/.well-known/aiagent-md",
            headers={"Host": "evil.example", "X-Forwarded-Proto": "https"},
        )
        assert bad.status_code == 421
        assert bad.json() == {"error": "HOST_HEADER_MISMATCH"}

        # Matching canonical Host succeeds
        ok_pub = await cli.get(
            "/.well-known/aiagent-md",
            headers={"Host": "ai.example.com", "X-Forwarded-Proto": "https"},
        )
        assert ok_pub.status_code == 200

        # Explicit AIAGENT_ALLOWED_HOSTS succeeds
        ok_alt = await cli.get(
            "/.well-known/aiagent-md",
            headers={"Host": "alt.example.com", "X-Forwarded-Proto": "https"},
        )
        assert ok_alt.status_code == 200

        # Internal/loopback /healthz and /readyz remain allowed even when AIAGENT_PUBLIC_ORIGIN is set
        for h in ("127.0.0.1:8080", "localhost:8080", "api:8080"):
            r_h = await cli.get("/healthz", headers={"Host": h})
            r_r = await cli.get("/readyz", headers={"Host": h})
            assert r_h.status_code == 200
            assert r_r.status_code == 200


@pytest.mark.asyncio
async def test_r1_content_length_413_and_rate_limit_429() -> None:
    env = {
        "AIAGENT_MAX_REQUEST_BYTES": "128",
        "AIAGENT_RATE_LIMIT_RPM": "2",
    }
    limiter = SlidingWindowRateLimiter()
    app = _build_test_asgi_app(env=env, rate_limiter=limiter)

    async with httpx.AsyncClient(
        transport=_client_transport(app, peer_ip="203.0.113.10"), base_url="http://127.0.0.1:8080"
    ) as cli:
        # Oversized Content-Length -> 413 Payload Too Large
        big = await cli.post("/v1/echo", content=b"x" * 200)
        assert big.status_code == 413
        assert big.json()["error"] == "PAYLOAD_TOO_LARGE"
        assert big.json()["maxBytes"] == 128

        # 2 allowed requests under RPM=2
        r1 = await cli.get("/.well-known/aiagent-md")
        r2 = await cli.get("/.well-known/aiagent-md")
        assert r1.status_code == 200
        assert r2.status_code == 200

        # 3rd request from same IP -> 429 Too Many Requests
        r3 = await cli.get("/.well-known/aiagent-md")
        assert r3.status_code == 429
        assert r3.json() == {"error": "RATE_LIMIT_EXCEEDED"}
        assert "retry-after" in r3.headers

        # /healthz and /readyz are exempt from rate limiting
        assert (await cli.get("/healthz")).status_code == 200
        assert (await cli.get("/readyz")).status_code == 200

    # Different client IP is not rate-limited
    async with httpx.AsyncClient(
        transport=_client_transport(app, peer_ip="203.0.113.11"), base_url="http://127.0.0.1:8080"
    ) as cli2:
        assert (await cli2.get("/.well-known/aiagent-md")).status_code == 200


@pytest.mark.asyncio
async def test_r1_app_session_cookie_secure_behind_trusted_tls_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify full `create_app()` sets Secure cookie behind trusted HTTPS proxy and ignores spoofed headers."""
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_TRUSTED_PROXY_CIDRS", "127.0.0.1/32,172.16.0.0/12")
    monkeypatch.setenv("AIAGENT_PUBLIC_ORIGIN", "https://ai.example.com")
    monkeypatch.setenv("AIAGENT_RATE_LIMIT_RPM", "0")

    class _FakeDb:
        def one(self, sql: str, params: tuple[Any, ...]) -> dict[str, Any] | None:
            if "create_web_session" in sql:
                return {
                    "tenant_id": "t-1",
                    "user_id": "u-1",
                    "workspace_id": "w-1",
                    "csrf_token": "csrf-tok-123",
                    "expires_at": datetime.now(UTC) + timedelta(hours=12),
                }
            return None

        def close(self) -> None:
            return None

    app = create_app(db=_FakeDb())  # type: ignore[arg-type]

    async with app.router.lifespan_context(app):
        # 1. Trusted TLS proxy: internal HTTP + X-Forwarded-Proto: https -> Secure cookie set & same-origin passes
        async with httpx.AsyncClient(
            transport=_client_transport(app, peer_ip="172.18.0.2"), base_url="http://api"
        ) as cli:
            resp = await cli.post(
                "/v1/auth/session",
                json={"token": "dev-bearer-token-123"},
                headers={
                    "Host": "ai.example.com",
                    "X-Forwarded-Proto": "https",
                    "Origin": "https://ai.example.com",
                },
            )
            assert resp.status_code == 201
            set_cookie = resp.headers.get("set-cookie", "")
            assert "aiagent_session=" in set_cookie
            assert "Secure" in set_cookie
            assert "HttpOnly" in set_cookie

        # 2. Untrusted IP attempting to spoof X-Forwarded-Proto: https -> forwarded header ignored,
        # effective port is 80 (not 443 from AIAGENT_PUBLIC_ORIGIN), rejected at middleware with 421.
        async with httpx.AsyncClient(
            transport=_client_transport(app, peer_ip="203.0.113.77"), base_url="http://api"
        ) as cli:
            resp_spoof = await cli.post(
                "/v1/auth/session",
                json={"token": "dev-bearer-token-123"},
                headers={
                    "Host": "ai.example.com",
                    "X-Forwarded-Proto": "https",
                    "Origin": "https://ai.example.com",
                },
            )
            assert resp_spoof.status_code == 421
            assert resp_spoof.json() == {"error": "HOST_HEADER_MISMATCH"}

        # 3. Even without AIAGENT_PUBLIC_ORIGIN, untrusted IP spoofing X-Forwarded-Proto: https fails same-origin (403)
        monkeypatch.delenv("AIAGENT_PUBLIC_ORIGIN", raising=False)
        async with httpx.AsyncClient(
            transport=_client_transport(app, peer_ip="203.0.113.77"), base_url="http://api"
        ) as cli:
            resp_csrf = await cli.post(
                "/v1/auth/session",
                json={"token": "dev-bearer-token-123"},
                headers={
                    "Host": "ai.example.com",
                    "X-Forwarded-Proto": "https",
                    "Origin": "https://ai.example.com",
                },
            )
            assert resp_csrf.status_code == 403
            assert resp_csrf.json()["detail"]["error"] == "CSRF_ORIGIN_MISMATCH"


# ---------------------------------------------------------------------------
# 4. Universal L7 Edge, Compose Overlays & R2 Presets Validation
# ---------------------------------------------------------------------------


def test_r1_r2_compose_and_preset_invariants() -> None:
    compose_dir = REPO_ROOT / "deploy" / "compose"
    ingress_dir = REPO_ROOT / "deploy" / "ingress"

    class _ComposeLoader(yaml.SafeLoader):
        pass

    def _compose_tag_ctor(loader: yaml.Loader, node: yaml.Node) -> Any:
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        if isinstance(node, yaml.MappingNode):
            return loader.construct_mapping(node)
        return loader.construct_scalar(node)

    _ComposeLoader.add_constructor("!reset", _compose_tag_ctor)
    _ComposeLoader.add_constructor("!override", _compose_tag_ctor)

    # Compose overlays parse cleanly and honor security/resource invariants
    edge_l7 = yaml.load((compose_dir / "compose.edge-l7.yaml").read_text(encoding="utf-8"), Loader=_ComposeLoader)
    edge_svc = edge_l7["services"]["edge"]
    assert "nginx:alpine-slim" in edge_svc["image"]
    assert edge_svc["deploy"]["resources"]["limits"]["memory"] == "48m"
    assert set(edge_svc["networks"]) == {"web", "edge", "ingress_proxy"}
    assert edge_svc["read_only"] is True

    dev_gw = yaml.safe_load((compose_dir / "compose.device-gateway.yaml").read_text(encoding="utf-8"))
    dg_svc = dev_gw["services"]["device-gateway"]
    assert dg_svc["profiles"] == ["device"]
    assert dg_svc["deploy"]["resources"]["limits"]["memory"] == "128m"
    assert dg_svc["environment"]["AIAGENT_DEVICE_ENABLED"] == "${AIAGENT_DEVICE_ENABLED:-0}"
    assert "ports" not in dg_svc  # never published directly to host

    cf_compose = yaml.safe_load(
        (ingress_dir / "cloudflare-tunnel" / "compose.cloudflared.yaml").read_text(encoding="utf-8")
    )
    cf_svc = cf_compose["services"]["cloudflared"]
    assert cf_svc["profiles"] == ["cloudflare"]
    assert "cloudflare/cloudflared" in cf_svc["image"]
    assert "ingress_proxy" in cf_svc["networks"]
    assert list(cf_compose["services"].keys()) == ["cloudflared"]  # does not modify core services

    # Locally-managed Cloudflare tunnel config has TLS verification and NO noTLSVerify directive
    cf_cfg_text = (ingress_dir / "cloudflare-tunnel" / "config.yml.example").read_text(encoding="utf-8")
    active_lines = [line for line in cf_cfg_text.splitlines() if not line.lstrip().startswith("#")]
    assert not any("noTLSVerify" in line for line in active_lines)
    assert "originServerName:" in cf_cfg_text
    assert "caPool:" in cf_cfg_text
    cf_cfg = yaml.safe_load(cf_cfg_text)
    for rule in cf_cfg["ingress"]:
        assert not (rule.get("originRequest") or {}).get("noTLSVerify")
    assert any(rule.get("service") == "http_status:404" for rule in cf_cfg["ingress"])

    # Cloudflare README prohibits embedding CF Access Service Tokens
    cf_readme = (ingress_dir / "cloudflare-tunnel" / "README.md").read_text(encoding="utf-8")
    assert "CF-Access-Client-Secret" in cf_readme

    # Traefik dynamic.yml parses as valid YAML with 64 MiB limit and SSE flush
    traefik_cfg = yaml.safe_load(
        (ingress_dir / "reverse-proxy" / "traefik" / "dynamic.yml").read_text(encoding="utf-8")
    )
    assert traefik_cfg["http"]["middlewares"]["aiagent-body-limit"]["buffering"]["maxRequestBodyBytes"] == 67108864
    assert (
        traefik_cfg["http"]["services"]["aiagent-edge"]["loadBalancer"]["responseForwarding"]["flushInterval"] == "-1"
    )

    # Tailscale serve.json parses as valid JSON with AllowFunnel disabled by default
    ts_serve = json.loads((ingress_dir / "private-network" / "tailscale" / "serve.json").read_text(encoding="utf-8"))
    assert ts_serve["AllowFunnel"]["${TS_CERT_DOMAIN}:443"] is False

    # All required R2 preset and doc files exist
    required_files = [
        ingress_dir / "edge" / "nginx.conf.template",
        ingress_dir / "edge" / "Caddyfile.template",
        ingress_dir / "cloudflare-tunnel" / "compose.cloudflared.yaml",
        ingress_dir / "cloudflare-tunnel" / "config.yml.example",
        ingress_dir / "cloudflare-tunnel" / "README.md",
        ingress_dir / "reverse-proxy" / "caddy" / "Caddyfile",
        ingress_dir / "reverse-proxy" / "nginx" / "aiagent.conf",
        ingress_dir / "reverse-proxy" / "traefik" / "dynamic.yml",
        ingress_dir / "private-network" / "tailscale" / "README.md",
        ingress_dir / "private-network" / "tailscale" / "serve.json",
        ingress_dir / "private-network" / "headscale" / "README.md",
        ingress_dir / "private-network" / "wireguard" / "wg0.conf.example",
        ingress_dir / "private-network" / "lan" / "README.md",
        ingress_dir / "custom" / "frp" / "frps.toml.example",
        ingress_dir / "custom" / "frp" / "frpc.toml.example",
        ingress_dir / "custom" / "pangolin" / "README.md",
        ingress_dir / "custom" / "GENERIC_CONTRACT.md",
        REPO_ROOT / "docs" / "operations" / "discovery-contract.md",
    ]
    for path in required_files:
        assert path.is_file(), f"Missing required file: {path}"


def test_r1_r2_nginx_templates_syntax_valid(tmp_path: Path) -> None:
    nginx_bin = shutil.which("nginx") or ("/usr/sbin/nginx" if Path("/usr/sbin/nginx").is_file() else None)
    if not nginx_bin:
        pytest.skip("nginx binary not available in test environment")

    # 1. Validate deploy/ingress/edge/nginx.conf.template
    edge_tpl = (REPO_ROOT / "deploy" / "ingress" / "edge" / "nginx.conf.template").read_text(encoding="utf-8")
    rendered_edge = (
        edge_tpl.replace("${AIAGENT_API_UPSTREAM}", "http://127.0.0.1:18080")
        .replace("${AIAGENT_DEVICE_GATEWAY_UPSTREAM}", "http://127.0.0.1:18443")
        .replace("${AIAGENT_EDGE_TRUSTED_PROXY_CIDR}", "127.0.0.1/32")
    )
    edge_inc = tmp_path / "edge.conf"
    edge_inc.write_text(rendered_edge, encoding="utf-8")
    wrapper_edge = tmp_path / "nginx-edge.conf"
    wrapper_edge.write_text(
        f"pid {tmp_path}/nginx.pid;\n"
        f"error_log {tmp_path}/error.log;\n"
        "events { worker_connections 64; }\n"
        "http {\n"
        f"  client_body_temp_path {tmp_path}/body;\n"
        f"  proxy_temp_path {tmp_path}/proxy;\n"
        f"  fastcgi_temp_path {tmp_path}/fastcgi;\n"
        f"  uwsgi_temp_path {tmp_path}/uwsgi;\n"
        f"  scgi_temp_path {tmp_path}/scgi;\n"
        f"  access_log {tmp_path}/access.log;\n"
        f"  include {edge_inc};\n"
        "}\n",
        encoding="utf-8",
    )
    proc_edge = subprocess.run([nginx_bin, "-t", "-c", str(wrapper_edge)], capture_output=True, text=True, check=False)
    assert proc_edge.returncode == 0, f"edge nginx -t failed:\n{proc_edge.stderr}"

    # 2. Validate deploy/ingress/reverse-proxy/nginx/aiagent.conf (with ephemeral self-signed cert)
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        cert = tmp_path / "fullchain.pem"
        key = tmp_path / "privkey.pem"
        subprocess.run(
            [
                openssl_bin,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "1",
                "-subj",
                "/CN=ai.example.com",
            ],
            capture_output=True,
            check=True,
        )
        rp_tpl = (REPO_ROOT / "deploy" / "ingress" / "reverse-proxy" / "nginx" / "aiagent.conf").read_text(
            encoding="utf-8"
        )
        rp_rendered = (
            rp_tpl.replace("/etc/letsencrypt/live/ai.example.com/fullchain.pem", str(cert))
            .replace("/etc/letsencrypt/live/ai.example.com/privkey.pem", str(key))
            .replace("listen 80;", "listen 18080;")
            .replace("listen [::]:80;", "listen [::]:18080;")
            .replace("listen 443 ssl http2;", "listen 18443 ssl http2;")
            .replace("listen [::]:443 ssl http2;", "listen [::]:18443 ssl http2;")
        )
        rp_inc = tmp_path / "aiagent.conf"
        rp_inc.write_text(rp_rendered, encoding="utf-8")
        wrapper_rp = tmp_path / "nginx-rp.conf"
        wrapper_rp.write_text(
            f"pid {tmp_path}/nginx-rp.pid;\n"
            f"error_log {tmp_path}/error-rp.log;\n"
            "events { worker_connections 64; }\n"
            "http {\n"
            f"  client_body_temp_path {tmp_path}/body;\n"
            f"  proxy_temp_path {tmp_path}/proxy;\n"
            f"  fastcgi_temp_path {tmp_path}/fastcgi;\n"
            f"  uwsgi_temp_path {tmp_path}/uwsgi;\n"
            f"  scgi_temp_path {tmp_path}/scgi;\n"
            f"  access_log {tmp_path}/access-rp.log;\n"
            f"  include {rp_inc};\n"
            "}\n",
            encoding="utf-8",
        )
        proc_rp = subprocess.run([nginx_bin, "-t", "-c", str(wrapper_rp)], capture_output=True, text=True, check=False)
        assert proc_rp.returncode == 0, f"reverse-proxy nginx -t failed:\n{proc_rp.stderr}"


def test_r1_validate_host_header_direct_helper() -> None:
    req = _make_fake_request(scheme="https", host="ai.example.com", client_host="127.0.0.1")
    ok, err = validate_host_header(req, "https://ai.example.com")
    assert ok is True and err is None

    req_bad = _make_fake_request(scheme="https", host="evil.example", client_host="127.0.0.1")
    ok_bad, err_bad = validate_host_header(req_bad, "https://ai.example.com")
    assert ok_bad is False and err_bad == "HOST_HEADER_MISMATCH"
