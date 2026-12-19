"""Public HTTP API (CHAT_08 subset for STEP 3). Authentication: opaque bearer token -> (tenant, user, workspace) via
`agent.api_credentials` (SHA-256 only). Every request runs with RLS scoped to the authenticated tenant, and owner
predicates in SQL; another owner's resources are indistinguishable from missing ones (404). Request bodies are
validated with the generated strict contracts. The API never performs agent work inside a request.
"""

import asyncio
import contextlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Any, Literal
from urllib.parse import SplitResult, urlencode, urlsplit, urlunsplit

from aiagent_automation.campaign import (
    CampaignController,
    CampaignPlan,
    DenyUntrustedVerification,
    Rejected,
    StopPolicy,
    SystemClock,
)
from aiagent_automation.change_adapters import redact_source_url
from aiagent_automation.change_intelligence import ChangePolicy, parse_utc_iso
from aiagent_automation.pg_store import PostgresCampaignStore, PostgresQueueDispatch, PostgresWatchStore
from aiagent_automation.watch import DailyWatch, next_watch_run, normalize_watch_source_config
from aiagent_core import commands, config, memory_tombstones, memory_writer, notifications, resources
from aiagent_core.commands import CommandError, Scope
from aiagent_core.db import Database
from aiagent_core.egress_http import ForwardProxyError, send_via_forward_proxy
from aiagent_core.logging import redact as redact_secrets
from aiagent_core.migrate import check_compatible
from aiagent_core.resources import ResourceExhaustedError, ResourceGovernor
from aiagent_core.step4_gate import capability_snapshot
from aiagent_development.ntlint_disclosure import disclosure_request_sha256, public_disclosure
from aiagent_domain import fast_json_dumps, fast_json_dumps_bytes, is_uuid7, uuid7
from aiagent_domain.canonical import fast_json_loads, sha256_bytes
from aiagent_domain.generated import (
    ApprovalDecisionCommandV1,
    ContextPolicyCommandV1,
    MemoryCreateCommandV1,
    MemoryUpdateCommandV1,
    TaskSteerCommandV1,
    TaskSubmitCommandV1,
)
from aiagent_domain.rpcwire import RpcError
from aiagent_multimodal.pipeline import ParserExecutor
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    StreamingResponse,
)
from pydantic import ValidationError

from aiagent_api.ai_connection_routes import PostgresAiConnectionStore, build_ai_connection_router
from aiagent_api.artifact_gen_routes import build_artifact_gen_router
from aiagent_api.asr_routes import AsrRuntimeContainer, build_asr_router
from aiagent_api.extraction_routes import build_extraction_router
from aiagent_api.intelligence_routes import build_intelligence_router
from aiagent_api.model_routes import build_model_router, fetch_model_catalog, query_task_usage, validate_requested_model
from aiagent_api.multimodal_api import build_router, production_gate
from aiagent_api.system_status import build_system_status
from aiagent_api.ui_customization_routes import build_ui_customization_router
from aiagent_api.ui_customization_v2_routes import build_ui_customization_v2_router
from aiagent_api.ui_spaces_routes import build_ui_spaces_router

from .browser_observe_routes import (
    BrowserObserveHub,
    build_browser_observe_router,
    build_default_observe_hub,
)
from .skills import skill_lifecycle_enabled

_APPROVAL_PRIVATE_ARGUMENT_KEYS = frozenset({"body", "content", "message", "prompt", "query", "text"})


def _public_approval_arguments(value: Any) -> Any:
    """Keep approval metadata useful without returning user-authored payload text."""
    if isinstance(value, dict):
        return {
            str(key): "[redacted]"
            if str(key).casefold() in _APPROVAL_PRIVATE_ARGUMENT_KEYS
            else _public_approval_arguments(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_public_approval_arguments(item) for item in value]
    if isinstance(value, str):
        return redact_secrets(value)
    return value


def _parse_keyring_secret(raw_json: str) -> tuple[str, bytes]:
    try:
        doc = fast_json_loads(raw_json)
        active = str(doc["active"])
        key_bytes = bytes.fromhex(str(doc["keys"][active]))
    except (ValueError, KeyError, TypeError) as exc:
        raise config.ConfigError("invalid browser storage key ring") from exc
    if not active or len(key_bytes) != 32:
        raise config.ConfigError("invalid browser storage key ring")
    return active, key_bytes


def _load_api_storage_keyring() -> tuple[str, bytes] | None:
    """Resolve active (key_id, AES-256 key) preferring dedicated browser_storage_keys."""
    browser_raw = config.secret("AIAGENT_BROWSER_STORAGE_KEYS", required=False)
    if browser_raw is not None:
        return _parse_keyring_secret(browser_raw.reveal())
    if config.profile() == "production":
        return None
    for env_name in ("AIAGENT_CONTEXT_KEY_RING_JSON", "AIAGENT_CONTEXT_ARTIFACT_KEYS"):
        raw = config.secret(env_name, required=False)
        if raw is not None:
            return _parse_keyring_secret(raw.reveal())
    for env_name in ("AIAGENT_CONTEXT_KEY", "AIAGENT_CONTEXT_ARTIFACT_KEY"):
        single = config.secret(env_name, required=False)
        if single is not None:
            kb = bytes.fromhex(single.reveal())
            if len(kb) != 32:
                raise config.ConfigError("invalid single browser storage key")
            return "v1", kb
    return None


def _encrypt_browser_storage_state(
    keyring: Any,
    state_dict: dict[str, Any],
    *,
    tenant_id: str,
    user_id: str,
    task_id: str,
    session_id: str,
) -> tuple[bytes, bytes, str, str]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    plaintext = json.dumps(state_dict, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    aad = f"browser-storage-v1|{tenant_id}|{user_id}|{task_id}|{session_id}".encode()
    if keyring is not None and hasattr(keyring, "active") and hasattr(keyring, "cipher"):
        key_id = str(keyring.active)
        nonce = os.urandom(12)
        cipher_bytes = keyring.cipher(key_id).encrypt(nonce, plaintext, aad)
        return nonce, cipher_bytes, key_id, sha256(plaintext).hexdigest()
    loaded = _load_api_storage_keyring()
    if loaded is None:
        raise HTTPException(503, detail={"error": "STORAGE_KEY_UNAVAILABLE"})
    key_id, key_bytes = loaded
    nonce = os.urandom(12)
    cipher_bytes = AESGCM(key_bytes).encrypt(nonce, plaintext, aad)
    return nonce, cipher_bytes, key_id, sha256(plaintext).hexdigest()


def _parse_http_origin_url(raw_url: str) -> tuple[SplitResult, str, str, int]:
    """Parse HTTP(S) URL and validate scheme, host, absence of userinfo, and port (1..65535)."""
    u = urlsplit(raw_url)
    scheme = u.scheme.lower()
    host = (u.hostname or "").lower()
    if scheme not in ("http", "https") or not host or u.username is not None or u.password is not None:
        raise ValueError("INVALID_TARGET_URL")
    raw_port = u.port
    port = (443 if scheme == "https" else 80) if raw_port is None else raw_port
    if not (1 <= port <= 65535):
        raise ValueError("INVALID_TARGET_URL")
    return u, scheme, host, port


def _default_cookie_path(origin_url: str) -> str:
    uri_path = urlsplit(origin_url).path
    if not uri_path or not uri_path.startswith("/") or uri_path.count("/") <= 1:
        return "/"
    return uri_path.rsplit("/", 1)[0] or "/"


def _is_ip_literal(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


_SAME_SITE_MAP: dict[str, Literal["Strict", "Lax", "None"]] = {
    "strict": "Strict",
    "lax": "Lax",
    "none": "None",
}


@dataclass(frozen=True, slots=True)
class _CookieRecord:
    """RFC 6265 cookie record separating matching metadata from Playwright storageState payload."""

    name: str
    value: str
    match_domain: str
    storage_domain: str
    path: str
    secure: bool
    http_only: bool
    host_only: bool
    expires_at: float | None = None
    same_site: Literal["Strict", "Lax", "None"] | None = None

    def dedup_key(self) -> tuple[str, str, str]:
        return (self.name, self.storage_domain, self.path)

    def to_storage_cookie(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "value": self.value,
            "domain": self.storage_domain,
            "path": self.path,
            "secure": self.secure,
            "httpOnly": self.http_only,
        }
        if self.expires_at is not None:
            payload["expires"] = float(self.expires_at)
        if self.same_site is not None:
            payload["sameSite"] = self.same_site
        return payload


def _parse_set_cookie_records(origin_url: str, set_cookie_headers: list[str]) -> list[_CookieRecord]:
    import time
    from datetime import UTC
    from email.utils import parsedate_to_datetime

    u = urlsplit(origin_url)
    host = (u.hostname or "").lower()
    is_https = u.scheme.lower() == "https"
    default_path = _default_cookie_path(origin_url)
    now_ts = time.time()
    cookies: list[_CookieRecord] = []
    for raw_hdr in set_cookie_headers:
        jar = SimpleCookie()
        try:
            jar.load(raw_hdr)
        except CookieError:
            jar.clear()
        for name, morsel in jar.items():
            if not name:
                continue
            secure = bool(morsel["secure"])
            if secure and not is_https:
                continue
            same_site_raw = str(morsel["samesite"] or "").strip().lower()
            same_site = _SAME_SITE_MAP.get(same_site_raw)
            if same_site == "None" and not secure:
                continue
            domain_attr = str(morsel["domain"] or "").strip().lstrip(".").lower()
            if domain_attr:
                if _is_ip_literal(host):
                    if host != domain_attr:
                        continue
                    match_domain = host
                    host_only = True
                    storage_domain = host
                elif host == domain_attr or host.endswith("." + domain_attr):
                    match_domain = domain_attr
                    host_only = False
                    # Playwright storageState treats a leading dot as a Domain cookie (matching subdomains)
                    # and a bare domain as a host-only cookie.
                    storage_domain = f".{domain_attr}"
                else:
                    continue
            else:
                match_domain = host
                host_only = True
                storage_domain = host
            raw_path = str(morsel["path"] or "").strip()
            path_attr = raw_path if raw_path.startswith("/") else default_path
            expires_at: float | None = None
            max_age_raw = str(morsel["max-age"] or "").strip()
            if max_age_raw and (max_age_raw.isdigit() or (max_age_raw[0] == "-" and max_age_raw[1:].isdigit())):
                delta = int(max_age_raw)
                expires_at = now_ts + delta if delta > 0 else 0.0
            else:
                exp_raw = str(morsel["expires"] or "").strip()
                if exp_raw:
                    try:
                        dt = parsedate_to_datetime(exp_raw)
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=UTC)
                        expires_at = dt.timestamp()
                    except (TypeError, ValueError):
                        expires_at = None
            cookies.append(
                _CookieRecord(
                    name=name,
                    value=morsel.value,
                    match_domain=match_domain,
                    storage_domain=storage_domain,
                    path=path_attr,
                    secure=secure,
                    http_only=bool(morsel["httponly"]),
                    host_only=host_only,
                    expires_at=expires_at,
                    same_site=same_site,
                )
            )
    return cookies


def _cookies_from_set_headers(origin_url: str, set_cookie_headers: list[str]) -> list[dict[str, Any]]:
    import time

    now_ts = time.time()
    return [
        rec.to_storage_cookie()
        for rec in _parse_set_cookie_records(origin_url, set_cookie_headers)
        if rec.expires_at is None or rec.expires_at > now_ts
    ]


def _cookie_matches_url(cookie: _CookieRecord, target_url: str, *, now_ts: float | None = None) -> bool:
    import time

    if cookie.expires_at is not None and cookie.expires_at <= (now_ts if now_ts is not None else time.time()):
        return False
    tu = urlsplit(target_url)
    t_scheme = tu.scheme.lower()
    t_host = (tu.hostname or "").lower()
    t_path = tu.path or "/"
    if cookie.secure and t_scheme != "https":
        return False
    c_dom = cookie.match_domain
    if not c_dom or not t_host:
        return False
    if cookie.host_only or _is_ip_literal(t_host):
        if t_host != c_dom:
            return False
    elif t_host != c_dom and not t_host.endswith("." + c_dom):
        return False
    c_path = cookie.path or "/"
    if t_path == c_path:
        return True
    if c_path.endswith("/"):
        return t_path.startswith(c_path)
    return t_path.startswith(c_path) and t_path[len(c_path) : len(c_path) + 1] == "/"


def _matching_cookie_header(cookies: list[_CookieRecord], target_url: str) -> str:
    return "; ".join(f"{c.name}={c.value}" for c in cookies if _cookie_matches_url(c, target_url))


_PASSWORD_INPUT_RE = re.compile(r"<input\b[^>]*\btype=[\"']?password\b", re.IGNORECASE)
_CHALLENGE_MARKERS = (
    "g-recaptcha",
    "h-captcha",
    "cf-turnstile",
    "verify you are human",
    "captcha-challenge",
)
_AUTH_FAILURE_MARKERS = (
    "login failed",
    "invalid password",
    "invalid credentials",
    "authentication failed",
    "sign in failed",
    "incorrect password",
)
_SESSION_COOKIE = "aiagent_session"
_SESSION_TTL_DEFAULT = 12 * 3600


def _same_origin_request(request: Request) -> bool:
    """Reject cross-origin cookie-authenticated mutations by verifying Origin/Referer against trusted effective origin."""
    from .connectivity import validate_same_origin

    return validate_same_origin(request, require_origin=False, allow_referer=True)


def _takeover_authenticated_page(status_code: int, resp_text: str) -> bool:
    """Strict authentication signal: require HTTP 2xx without challenge, password prompt, or auth-failure page."""
    if not (200 <= status_code < 300):
        return False
    low = resp_text.lower()
    if any(marker in low for marker in _CHALLENGE_MARKERS):
        return False
    if _PASSWORD_INPUT_RE.search(resp_text) is not None:
        return False
    return not any(marker in low for marker in _AUTH_FAILURE_MARKERS)


async def _takeover_via_forward_proxy(
    proxy_url: str,
    *,
    method: str,
    target_url: str,
    host_header: str,
    permit: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout_s: float = 15.0,
) -> tuple[int, list[str], str]:
    """Send ONE forward-proxy HTTP/HTTPS request for Human Takeover using Aiagent human_takeover permit."""
    try:
        return await send_via_forward_proxy(
            proxy_url,
            identity="human_takeover",
            permit=permit,
            method=method,
            target_url=target_url,
            host_header=host_header,
            headers=headers,
            body=body,
            timeout_s=timeout_s,
        )
    except ForwardProxyError as exc:
        if exc.code in ("EGRESS_PROXY_TIMEOUT", "PROXY_TIMEOUT"):
            raise TimeoutError(exc.code) from None
        err = "EGRESS_DENIED" if exc.http_status == 403 else exc.code
        raise HTTPException(exc.http_status, detail={"error": err}) from None


def _campaign_http_error(exc: Rejected) -> HTTPException:
    code = str(exc)
    if code == "CAMPAIGN_NOT_FOUND":
        return HTTPException(404, detail={"error": code})
    if code in (
        "STALE_CONTROL_VERSION",
        "CONTROL_COMMAND_CONFLICT",
        "NOT_PAUSABLE",
        "NOT_RESUMABLE",
        "BLOCKED_RESUME",
        "INVALID_APPROVAL_TRANSITION",
        "CAMPAIGN_EXISTS",
    ) or code.startswith("CAMPAIGN_"):
        return HTTPException(409, detail={"error": code})
    return HTTPException(422, detail={"error": code})


def _strict_optional_bool(body: dict[str, Any], key: str, *, default: bool = False) -> bool:
    """Strictly parse optional JSON boolean flags; reject strings ('false'), ints (0/1), null, lists, etc. as 422."""
    if key not in body:
        return default
    val = body[key]
    if type(val) is not bool:
        raise HTTPException(422, detail={"error": f"INVALID_BOOLEAN_{key.upper()}"})
    return val


_RUST_WEB_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'wasm-unsafe-eval'; "
        "style-src 'self'; "
        "img-src 'self' blob: data:; "
        "connect-src 'self' wss: https:; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}
_RUST_WEB_MEDIA_TYPES: dict[str, str] = {
    ".wasm": "application/wasm",
    ".mjs": "application/javascript",
    ".js": "application/javascript",
    ".css": "text/css",
}


_STATIC_RECOVERY_HTML = """<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AI Agent MD — Static Recovery</title>
</head>
<body>
  <main role="main">
    <h1>AI Agent MD — 静的リカバリページ</h1>
    <p>Rust/WASM クライアントが起動できない場合のリカバリ手順です（React UI は廃止済みです）。</p>
    <ul>
      <li><a href="/?safe_mode=1">Safe-Start で Rust/WASM クライアントを再起動する</a></li>
      <li><a href="/healthz">API ヘルスチェック (/healthz)</a></li>
      <li><a href="/readyz">API レディネス確認 (/readyz)</a></li>
    </ul>
    <p>改善しない場合はブラウザの localStorage 内の <code>aiagent.v8.*</code> キーを削除して再読み込みしてください。</p>
  </main>
</body>
</html>
"""


def _rust_web_enabled_default(explicit: bool | None) -> bool:
    if explicit is not None:
        return bool(explicit)
    return True


def _resolve_rust_web_dist_dir(
    rust_web_dist_dir: Path | None,
    legacy_web_dist_dir: Path | None,
) -> Path | None:
    if rust_web_dist_dir is not None:
        return Path(rust_web_dist_dir)
    env_rust = os.environ.get("AIAGENT_RUST_WEB_DIST_DIR", "").strip()
    if env_rust:
        return Path(env_rust)
    if legacy_web_dist_dir is not None:
        return Path(legacy_web_dist_dir)
    container_dist = Path("/opt/aiagent/rust-web-dist")
    if (container_dist / "index.html").is_file():
        return container_dist
    default_repo_dist = Path(__file__).resolve().parents[5] / "client" / "dist" / "rust-web"
    if (default_repo_dist / "index.html").is_file():
        return default_repo_dist
    return None


class _FastJSONResponse(JSONResponse):
    """Zero-warning orjson-backed JSONResponse (faster than stdlib json.dumps for dict payloads)."""

    def render(self, content: Any) -> bytes:
        return fast_json_dumps_bytes(content)


def create_app(
    db: Database | None = None,
    *,
    storage_key_ring: Any = None,
    notification_key_ring: Any = None,
    sentinel: Any = None,
    egress_proxy: str | None = None,
    allowed_web_hosts: frozenset[str] | None = None,
    takeover_resolver: Callable[[str, int], Awaitable[list[str]]] | None = None,
    takeover_verify_ssl: Any = True,
    takeover_http_fn: Callable[[str, str, dict[str, str], bytes | None], Awaitable[tuple[int, list[str], str]]]
    | None = None,
    notify_resolver: Callable[[str, int], Awaitable[list[str]]] | None = None,
    notify_verify_ssl: Any = True,
    notify_allow_private: frozenset[str] = frozenset(),
    notify_direct_send_fn: notifications.DirectSendFn | None = None,
    dev_github_client: Any = None,
    dev_debug_probe_fn: Any = None,
    tool_gateway: Any = None,
    web_dist_dir: Path | None = None,
    rust_web_dist_dir: Path | None = None,
    rust_web_enabled: bool | None = None,
    multimodal_blob_root: Path | None = None,
    multimodal_executor: ParserExecutor | None = None,
    multimodal_vision_gateway: Any = None,
    browser_observe_hub: BrowserObserveHub | None = None,
    web_extraction_service: Any = None,
    radar_adapter: Any = None,
    radar_search_router: Any = None,
    radar_allowed_providers: frozenset[str] | None = None,
    radar_allowed_domains: frozenset[str] | None = None,
    connector_service: Any = None,
    connector_transport: Any = None,
    connector_permit_issuer: Any = None,
    event_ingestion_service: Any = None,
    marketplace_transport: Any = None,
    skill_egress: Any = None,
    mcp_registry_store: Any = None,
    marketplace_job_store: Any = None,
    connector_status_provider: Any = None,
    allow_marketplace_loopback_for_tests: bool = False,
    resource_governor: ResourceGovernor | None = None,
    model_catalog_provider: Any = None,
    ui_spaces_store: Any = None,
    ui_customization_store: Any = None,
    ui_task_dispatcher: Any = None,
    model_studio_invoker: Any = None,
    ai_connection_store: Any = None,
    ai_provider_registry: Any = None,
    ai_connection_crypto: Any = None,
    ai_catalog_sync_service: Any = None,
    ai_cli_runner: Any = None,
    ai_connection_verify_fn: Any = None,
    ai_connection_model_fetcher: Any = None,
    ai_connection_dns_resolver: Any = None,
    ai_connection_clock_fn: Any = None,
    ai_connection_reauth_checker: Any = None,
) -> FastAPI:
    from aiagent_core.fault_injection import validate_fault_injection_config

    validate_fault_injection_config()
    state: dict[str, Database] = {}
    supervisor_box: dict[str, Any] = {"event": None}
    governor = resource_governor or ResourceGovernor()

    from aiagent_multimodal.asr.config import AsrConfig as _AsrConfig
    from aiagent_multimodal.asr.rpc_client import RemoteAsrClient as _RemoteAsrClient

    _asr_cfg = _AsrConfig.from_env()
    _asr_remote: _RemoteAsrClient | None = None
    if _asr_cfg.worker_endpoint:
        _asr_rpc_sec = config.secret("AIAGENT_API_ASR_RPC_KEY", required=False)
        if _asr_rpc_sec is not None:
            _asr_key_hex = _asr_rpc_sec.reveal().strip()
            if _asr_key_hex:
                with contextlib.suppress(ValueError):
                    _asr_key = bytes.fromhex(_asr_key_hex)
                    if len(_asr_key) >= 32:
                        _asr_remote = _RemoteAsrClient(
                            _asr_cfg.worker_endpoint,
                            _asr_key,
                            timeout_seconds=_asr_cfg.timeout_seconds,
                        )
    asr_container = AsrRuntimeContainer(_asr_cfg, remote_client=_asr_remote)
    with contextlib.suppress(Exception):
        from aiagent_multimodal import parsers as _mm_parsers

        _set_default_asr = getattr(_mm_parsers, "set_default_asr_backend", None)
        if callable(_set_default_asr):
            _set_default_asr(asr_container)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if config.profile() == "production":
            if storage_key_ring is None:
                config.require_production_safety(
                    "api",
                    {"browser storage key ring configured": _load_api_storage_keyring() is not None},
                )
            if config.ingress_mode() != "local_only":
                config.require_production_safety(
                    "api",
                    {"AIAGENT_PUBLIC_ORIGIN configured for non-local ingress": config.public_origin() is not None},
                )
        state["db"] = db or Database(
            config.secret("AIAGENT_API_DSN").reveal(),  # type: ignore[union-attr]
            max_size=resources.db_pool_max_size("api", default=16),
            name="api",
        )
        from .event_routes import event_auto_worker_enabled

        auto_worker_task: asyncio.Task[None] | None = None
        event_supervisor: Any | None = None
        notify_stop = asyncio.Event()
        notify_worker_task: asyncio.Task[None] | None = None
        core_2g_suppressed = os.environ.get(
            "AIAGENT_RESOURCE_PROFILE", ""
        ).strip() == "development-core-2g" and os.environ.get(
            "AIAGENT_ALLOW_OPTIONAL_WORKERS", "0"
        ).strip().lower() not in {"1", "true", "yes", "on"}
        if event_auto_worker_enabled() and not core_2g_suppressed:
            from aiagent_event_ingestion import (
                EventWorkerSupervisor,
                PostgresEventIngestionStore,
                load_secret_ring_from_env,
            )
            from aiagent_event_ingestion.contracts import event_ingestion_availability_decision

            if event_ingestion_availability_decision(profile=config.profile())[0]:
                if event_ingestion_service is not None:
                    sup_db = (
                        state["db"] if isinstance(event_ingestion_service.store, PostgresEventIngestionStore) else None
                    )

                    def _build_api_sentinel_channel_permit_issuer() -> Any:
                        _ep = os.environ.get("AIAGENT_SENTINEL_ENDPOINT", "").strip()
                        _key = config.secret("AIAGENT_API_SENTINEL_RPC_KEY", required=False)
                        if not (_ep and _key is not None):
                            return None
                        from aiagent_connectors.channel_egress import make_sentinel_channel_permit_issuer
                        from aiagent_core.rpc import RpcClient
                        from aiagent_gateways.sentinel_port import RpcSentinel

                        return make_sentinel_channel_permit_issuer(
                            RpcSentinel(RpcClient(_ep, "api", bytes.fromhex(_key.reveal())))
                        )

                    def _build_api_connector_pollers() -> dict[str, Any]:
                        from aiagent_event_ingestion.gmail_client import build_default_connector_pollers

                        return build_default_connector_pollers(
                            db=sup_db,
                            egress_proxy_url=os.environ.get("AIAGENT_EGRESS_PROXY"),
                            permit_issuer=_build_api_sentinel_channel_permit_issuer(),
                            profile=config.profile(),
                            process_role="api",
                        )

                    _api_tg_poller_box: list[Any] = []

                    def _get_api_telegram_poller() -> Any:
                        if sup_db is None:
                            return None
                        if _api_tg_poller_box:
                            return _api_tg_poller_box[0]
                        from aiagent_connectors.quota import CampFQuotaPort, PostgresConnectorQuotaLedger
                        from aiagent_connectors.telegram_service import TelegramChannelService, TelegramPollingWorker

                        tg_svc = TelegramChannelService(
                            sup_db,
                            egress_proxy_url=os.environ.get("AIAGENT_EGRESS_PROXY"),
                            permit_issuer=_build_api_sentinel_channel_permit_issuer(),
                            quota_port=CampFQuotaPort(PostgresConnectorQuotaLedger(sup_db)),
                            profile=config.profile(),
                            process_role="api",
                        )
                        poller = TelegramPollingWorker(
                            sup_db,
                            tg_svc,
                            worker_id=f"tg-api:{os.getpid()}",
                            process_role="api",
                            governor=governor,
                        )
                        _api_tg_poller_box.append(poller)
                        return poller

                    event_supervisor = EventWorkerSupervisor(
                        event_ingestion_service.store,
                        db=sup_db,
                        worker=event_ingestion_service.worker,
                        process_role="api",
                        governor=governor,
                        connector_pollers_factory=_build_api_connector_pollers,
                        x_monitor_service_getter=(
                            (lambda: getattr(getattr(app.state, "x_connector_bundle", None), "monitor_service", None))
                            if sup_db is not None
                            else None
                        ),
                        telegram_poller_getter=_get_api_telegram_poller if sup_db is not None else None,
                    )
                else:
                    ring = load_secret_ring_from_env(profile=config.profile())
                    pg_store = PostgresEventIngestionStore(state["db"], key_ring=ring)

                    def _build_api_sentinel_channel_permit_issuer_pg() -> Any:
                        _ep = os.environ.get("AIAGENT_SENTINEL_ENDPOINT", "").strip()
                        _key = config.secret("AIAGENT_API_SENTINEL_RPC_KEY", required=False)
                        if not (_ep and _key is not None):
                            return None
                        from aiagent_connectors.channel_egress import make_sentinel_channel_permit_issuer
                        from aiagent_core.rpc import RpcClient
                        from aiagent_gateways.sentinel_port import RpcSentinel

                        return make_sentinel_channel_permit_issuer(
                            RpcSentinel(RpcClient(_ep, "api", bytes.fromhex(_key.reveal())))
                        )

                    def _build_api_connector_pollers_pg() -> dict[str, Any]:
                        from aiagent_event_ingestion.gmail_client import build_default_connector_pollers

                        return build_default_connector_pollers(
                            db=state["db"],
                            egress_proxy_url=os.environ.get("AIAGENT_EGRESS_PROXY"),
                            permit_issuer=_build_api_sentinel_channel_permit_issuer_pg(),
                            profile=config.profile(),
                            process_role="api",
                        )

                    _api_tg_poller_pg_box: list[Any] = []

                    def _get_api_telegram_poller_pg() -> Any:
                        if _api_tg_poller_pg_box:
                            return _api_tg_poller_pg_box[0]
                        from aiagent_connectors.quota import CampFQuotaPort, PostgresConnectorQuotaLedger
                        from aiagent_connectors.telegram_service import TelegramChannelService, TelegramPollingWorker

                        tg_svc = TelegramChannelService(
                            state["db"],
                            egress_proxy_url=os.environ.get("AIAGENT_EGRESS_PROXY"),
                            permit_issuer=_build_api_sentinel_channel_permit_issuer_pg(),
                            quota_port=CampFQuotaPort(PostgresConnectorQuotaLedger(state["db"])),
                            profile=config.profile(),
                            process_role="api",
                        )
                        poller = TelegramPollingWorker(
                            state["db"],
                            tg_svc,
                            worker_id=f"tg-api:{os.getpid()}",
                            process_role="api",
                            governor=governor,
                        )
                        _api_tg_poller_pg_box.append(poller)
                        return poller

                    event_supervisor = EventWorkerSupervisor(
                        pg_store,
                        db=state["db"],
                        process_role="api",
                        governor=governor,
                        connector_pollers_factory=_build_api_connector_pollers_pg,
                        x_monitor_service_getter=lambda: getattr(
                            getattr(app.state, "x_connector_bundle", None), "monitor_service", None
                        ),
                        telegram_poller_getter=_get_api_telegram_poller_pg,
                    )
                supervisor_box["event"] = event_supervisor
                auto_worker_task = asyncio.create_task(event_supervisor.run_loop_async())

        if (
            not core_2g_suppressed
            and config.notification_auto_worker_availability_decision(profile=config.profile())[0]
        ):

            async def _notify_loop() -> None:
                worker = _notify_worker()
                poll_s = max(0.25, min(float(os.environ.get("AIAGENT_NOTIFICATION_POLL_S", "1.0")), 10.0))
                while not notify_stop.is_set():
                    try:
                        await worker.run_once(batch=20)
                    except Exception as exc:
                        logging.getLogger("aiagent_api").warning(
                            "notification auto-worker tick failed: %s", redact_secrets(str(exc))[:200]
                        )
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(notify_stop.wait(), timeout=poll_s)

            notify_worker_task = asyncio.create_task(_notify_loop())

        x_sweep_stop = asyncio.Event()
        x_sweep_task: asyncio.Task[None] | None = None
        _x_bundle_startup = getattr(app.state, "x_connector_bundle", None)
        if _x_bundle_startup is not None and hasattr(_x_bundle_startup.lifecycle, "sweep_orphaned_pending_credentials"):
            with contextlib.suppress(Exception):
                await asyncio.to_thread(_x_bundle_startup.lifecycle.sweep_orphaned_pending_credentials)

            async def _x_pending_cred_sweep_loop() -> None:
                while not x_sweep_stop.is_set():
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(x_sweep_stop.wait(), timeout=60.0)
                    if x_sweep_stop.is_set():
                        break
                    with contextlib.suppress(Exception):
                        await asyncio.to_thread(_x_bundle_startup.lifecycle.sweep_orphaned_pending_credentials)

            if not core_2g_suppressed:
                x_sweep_task = asyncio.create_task(_x_pending_cred_sweep_loop())

        try:
            yield
        finally:
            if x_sweep_task is not None:
                x_sweep_stop.set()
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(x_sweep_task, timeout=5.0)
            if notify_worker_task is not None:
                notify_stop.set()
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(notify_worker_task, timeout=10.0)
            if event_supervisor is not None and auto_worker_task is not None:
                await event_supervisor.shutdown(auto_worker_task, drain_timeout_seconds=10.0)
                supervisor_box["event"] = None
            await asr_container.shutdown(timeout_s=10.0)
            if db is None:
                state["db"].close()

    app = FastAPI(title="aiagent-md API", version="0.3.0", lifespan=lifespan, default_response_class=_FastJSONResponse)
    from .connectivity import (
        ConnectivityASGIMiddleware,
        build_connectivity_router,
        resolve_trusted_forwarded_context,
    )

    if config.profile() == "production":
        app.middleware("http")(production_gate)
    from aiagent_core.telemetry import install_observability

    install_observability(app, service_name="aiagent-api", mount_metrics=True)
    # Registered last so ConnectivityASGIMiddleware runs outermost (Starlette LIFO ordering)
    app.add_middleware(ConnectivityASGIMiddleware)
    app.include_router(build_connectivity_router())

    def get_db() -> Database:
        return state["db"]

    _PASSWORD_CHANGE_ALLOWED_ROUTES = frozenset(
        {
            ("GET", "/v1/auth/session"),
            ("DELETE", "/v1/auth/session"),
            ("GET", "/v1/account/me"),
            ("POST", "/v1/account/password"),
        }
    )

    def _enforce_password_change_gate(request: Request, s: Scope) -> Scope:
        if s.must_change_password and (request.method.upper(), request.url.path) not in _PASSWORD_CHANGE_ALLOWED_ROUTES:
            raise HTTPException(
                status_code=403,
                detail={"error": "PASSWORD_CHANGE_REQUIRED"},
                headers={"Cache-Control": "no-store"},
            )
        return s

    async def scope(request: Request, authorization: Annotated[str | None, Header()] = None) -> Scope:
        if authorization:
            if not authorization.startswith("Bearer ") or len(authorization) > 400:
                raise HTTPException(401, "unauthenticated")
            h = sha256_bytes(authorization[7:].encode())
            row = await asyncio.to_thread(get_db().one, "SELECT * FROM agent.resolve_api_token(%s)", (h,))
            if row is None:
                raise HTTPException(401, "unauthenticated")
            request.state.auth_session_binding = sha256_bytes(f"bearer:{h}".encode())
            return _enforce_password_change_gate(
                request,
                Scope(
                    row["tenant_id"],
                    row["user_id"],
                    row["workspace_id"],
                    str(row.get("role_code") or "member"),
                    bool(row.get("must_change_password")),
                ),
            )

        raw_cookie = request.cookies.get(_SESSION_COOKIE)
        if not raw_cookie or len(raw_cookie) > 256:
            raise HTTPException(401, "unauthenticated")
        s_hash = sha256_bytes(raw_cookie.encode("utf-8"))
        row = await asyncio.to_thread(get_db().one, "SELECT * FROM agent.resolve_web_session(%s)", (s_hash,))
        if row is None:
            raise HTTPException(401, "unauthenticated")
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if not _same_origin_request(request):
                raise HTTPException(403, detail={"error": "CSRF_ORIGIN_MISMATCH"})
            csrf_hdr = (request.headers.get("x-csrf-token") or "").strip()
            expected_csrf = str(row["csrf_token"])
            if not csrf_hdr or not hmac.compare_digest(csrf_hdr, expected_csrf):
                raise HTTPException(403, detail={"error": "CSRF_INVALID"})
        request.state.auth_session_binding = sha256_bytes(f"session:{s_hash}".encode())
        request.state.auth_session_id = str(row["session_id"]) if row.get("session_id") else None
        return _enforce_password_change_gate(
            request,
            Scope(
                row["tenant_id"],
                row["user_id"],
                row["workspace_id"],
                str(row.get("role_code") or "member"),
                bool(row.get("must_change_password")),
            ),
        )

    async def require_admin(s: Annotated[Scope, Depends(scope)]) -> Scope:
        if not s.is_admin:
            raise HTTPException(status_code=403, detail={"error": "ADMIN_REQUIRED"})
        return s

    S = Annotated[Scope, Depends(scope)]

    from .camp_b_routes import build_camp_b_router
    from .completion_routes import build_completion_router
    from .device_routes import build_device_router
    from .idempotency_receipt_routes import build_idempotency_receipt_router
    from .schedule_routes import register_schedule_routes

    app.include_router(build_device_router(get_db, scope))
    app.include_router(build_completion_router(get_db, scope))
    app.include_router(build_camp_b_router(get_db, scope))
    register_schedule_routes(app, get_db=get_db, scope_dep=scope)
    app.include_router(build_idempotency_receipt_router(get_db, scope))
    app.include_router(build_asr_router(scope, container=asr_container))

    resolved_multimodal_executor = multimodal_executor
    if resolved_multimodal_executor is None:
        from aiagent_multimodal.jail_executor import SubprocessJailParserExecutor
        from aiagent_multimodal.limits import mmi_availability_decision
        from aiagent_multimodal.pipeline import AsrWorkerOnlyParserExecutor

        _mmi_profile = config.profile()
        _mmi_ok, _mmi_reason = mmi_availability_decision(profile=_mmi_profile, require_worker_rpc_secret=False)
        if _mmi_profile == "production":
            if _mmi_ok and _mmi_reason == "OK_ISOLATED_PARSER":
                resolved_multimodal_executor = SubprocessJailParserExecutor(
                    strict_linux=os.environ.get("AIAGENT_MMI_STRICT_LINUX_JAIL", "0") == "1"
                )
            elif _mmi_ok and _mmi_reason == "OK_ASR_WORKER_ONLY":
                resolved_multimodal_executor = AsrWorkerOnlyParserExecutor()
        elif os.environ.get("AIAGENT_MMI_ALLOW_INPROCESS") != "1":
            resolved_multimodal_executor = SubprocessJailParserExecutor(
                strict_linux=os.environ.get("AIAGENT_MMI_STRICT_LINUX_JAIL", "0") == "1"
            )

    resolved_vision_gateway = multimodal_vision_gateway
    if resolved_vision_gateway is None:
        _mg_endpoint = os.environ.get("AIAGENT_MODEL_GATEWAY_ENDPOINT", "").strip()
        _mg_rpc_key = config.secret("AIAGENT_API_MODEL_RPC_KEY", required=False)
        if _mg_endpoint and _mg_rpc_key is not None:
            _mg_key_hex = _mg_rpc_key.reveal().strip()
            if _mg_key_hex:
                with contextlib.suppress(ValueError):
                    from aiagent_core.rpc import RpcClient as _VisionRpcClient
                    from aiagent_multimodal.vision_fallback import (
                        ModelGatewayVisionAdapter as _MgVisionAdapter,
                    )
                    from aiagent_multimodal.vision_fallback import (
                        VisionConsentVerifier as _VisionConsentVerifier,
                    )

                    _mg_key_bytes = bytes.fromhex(_mg_key_hex)
                    _vision_verifier = None
                    with contextlib.suppress(ValueError):
                        _vision_verifier = _VisionConsentVerifier(profile=config.profile())
                    if _vision_verifier is not None:
                        resolved_vision_gateway = _MgVisionAdapter.from_rpc_client(
                            _VisionRpcClient(_mg_endpoint, "api", _mg_key_bytes, timeout_s=30.0),
                            consent_verifier=_vision_verifier,
                        )

    app.include_router(
        build_router(
            get_db,
            scope,
            blob_root=multimodal_blob_root,
            executor=resolved_multimodal_executor,
            profile=config.profile(),
            resource_governor=governor,
            vision_gateway=resolved_vision_gateway,
        )
    )
    observe_hub = browser_observe_hub or build_default_observe_hub(tool_gateway, profile=config.profile())
    app.include_router(
        build_browser_observe_router(
            get_db=get_db,
            scope_dep=scope,
            hub=observe_hub,
            profile=config.profile(),
        )
    )
    app.include_router(
        build_extraction_router(
            scope,
            get_db=get_db,
            service=web_extraction_service,
            profile=config.profile(),
            resource_governor=governor,
        )
    )
    app.include_router(
        build_artifact_gen_router(
            get_db,
            scope,
            profile=config.profile(),
            resource_governor=governor,
        )
    )

    class _LazyXRouterProxy:
        def __getattr__(self, name: str) -> Any:
            bundle = getattr(app.state, "x_connector_bundle", None)
            if bundle is None:
                raise HTTPException(
                    status_code=503,
                    detail={"code": "X_CONNECTOR_UNAVAILABLE", "message": "X Connector 2.0 is not initialized"},
                )
            return getattr(bundle.router, name)

    env_radar_providers = frozenset(
        p.strip().lower() for p in os.environ.get("AIAGENT_RADAR_ALLOWED_PROVIDERS", "").split(",") if p.strip()
    )
    env_radar_domains = frozenset(
        d.strip().lower() for d in os.environ.get("AIAGENT_RADAR_ALLOWED_DOMAINS", "").split(",") if d.strip()
    )
    resolved_radar_providers = radar_allowed_providers if radar_allowed_providers is not None else env_radar_providers
    resolved_radar_domains = radar_allowed_domains if radar_allowed_domains is not None else env_radar_domains
    eff_sentinel = sentinel
    if eff_sentinel is None:
        _api_sentinel_ep = os.environ.get("AIAGENT_SENTINEL_ENDPOINT")
        _api_sentinel_key = config.secret("AIAGENT_API_SENTINEL_RPC_KEY", required=False)
        if _api_sentinel_ep and _api_sentinel_key is not None:
            from aiagent_core.rpc import RpcClient
            from aiagent_gateways.sentinel_port import RpcSentinel

            eff_sentinel = RpcSentinel(RpcClient(_api_sentinel_ep, "api", bytes.fromhex(_api_sentinel_key.reveal())))
    eff_egress_proxy = egress_proxy or os.environ.get("AIAGENT_EGRESS_PROXY", "").strip() or None

    resolved_radar_adapter = radar_adapter
    effective_search_router = radar_search_router
    if resolved_radar_adapter is None and effective_search_router is None:
        try:
            from aiagent_gateways.search_router import build_router_from_env

            is_prod = config.profile() == "production"
            effective_search_router = build_router_from_env(
                proxy=egress_proxy,
                allow_private_addrs=notify_allow_private,
                require_proxy=is_prod,
                db=get_db(),
                require_durable_quota=is_prod,
            )
        except Exception:
            effective_search_router = None
    if resolved_radar_adapter is None and effective_search_router is not None:
        from urllib.parse import urlparse as _radar_urlparse

        from aiagent_gateways.executors import Destination as _RadarDestination
        from aiagent_gateways.web_fetch import HttpFetchExecutor as _RadarHttpFetchExecutor
        from aiagent_intelligence.opportunity_radar import (
            _RADAR_ACTIVE_PRINCIPAL,
            build_production_radar_adapter,
        )
        from aiagent_intelligence.store import PostgresGoalBudgetAuthority, PostgresIntelligenceStore

        _radar_fetch_exec = _RadarHttpFetchExecutor(
            proxy=eff_egress_proxy,
            allow_private_addrs=notify_allow_private,
            require_proxy=(config.profile() == "production"),
        )
        _radar_permit_issuer = None
        if eff_sentinel is not None:

            def _issue_radar_permit(url_str: str) -> str:
                _u = _radar_urlparse(url_str)
                _scheme = (_u.scheme or "https").lower()
                _host = (_u.hostname or "").lower()
                _port = _u.port or (443 if _scheme == "https" else 80)
                _path = _u.path or "/"
                _prin = _RADAR_ACTIVE_PRINCIPAL.get()
                if _prin is None:
                    raise RuntimeError("RADAR_PRINCIPAL_REQUIRED_FOR_SENTINEL_PERMIT")
                return str(
                    eff_sentinel.authorize_marketplace_read(
                        _prin.tenant_id,
                        _prin.owner_user_id,
                        _prin.workspace_id,
                        _RadarDestination(_scheme, _host, _port, "GET", target_path=_path),
                        target_path=_path,
                    )
                )

            _radar_permit_issuer = _issue_radar_permit

        resolved_radar_adapter = build_production_radar_adapter(
            search_router=effective_search_router,
            web_fetch_executor=_radar_fetch_exec
            if (_radar_permit_issuer is not None or config.profile() == "production")
            else None,
            permit_issuer=_radar_permit_issuer,
            evidence_store=PostgresIntelligenceStore(get_db()),
            budget_authority=PostgresGoalBudgetAuthority(get_db()),
            allowed_providers=resolved_radar_providers,
            allowed_domains=resolved_radar_domains,
            allow_local_fixture=False,
        )
    app.state.radar_adapter = resolved_radar_adapter

    app.include_router(
        build_intelligence_router(
            get_db,
            scope,
            profile=config.profile(),
            web_artifact_store=web_extraction_service.store if web_extraction_service is not None else None,
            x_router=_LazyXRouterProxy(),  # type: ignore[arg-type]
            radar_adapter=resolved_radar_adapter,
            radar_allowed_providers=resolved_radar_providers,
            radar_allowed_domains=resolved_radar_domains,
        )
    )
    resolved_ai_connection_store = (
        ai_connection_store if ai_connection_store is not None else PostgresAiConnectionStore(get_db)
    )
    app.include_router(
        build_model_router(
            get_db,
            scope,
            model_catalog_provider=model_catalog_provider,
            ai_connection_store=resolved_ai_connection_store,
        )
    )
    app.include_router(
        build_ai_connection_router(
            get_db,
            scope,
            store=resolved_ai_connection_store,
            registry=ai_provider_registry,
            crypto=ai_connection_crypto,
            sync_service=ai_catalog_sync_service,
            cli_runner=ai_cli_runner,
            verify_fn=ai_connection_verify_fn,
            model_fetcher=ai_connection_model_fetcher,
            dns_resolver=ai_connection_dns_resolver,
            clock_fn=ai_connection_clock_fn,
            reauth_checker=ai_connection_reauth_checker,
        )
    )
    app.include_router(
        build_ui_spaces_router(
            get_db,
            scope,
            store=ui_spaces_store,
            model_catalog_provider=model_catalog_provider,
            task_dispatcher=ui_task_dispatcher,
        )
    )
    app.include_router(
        build_ui_customization_router(
            get_db,
            scope,
            store=ui_customization_store,
            model_catalog_provider=model_catalog_provider,
            model_studio_invoker=model_studio_invoker,
        )
    )
    from aiagent_core.ui_customization import resolve_studio_invoker
    from aiagent_core.ui_customization_v2 import build_production_capability_services

    v2_studio_invoker = resolve_studio_invoker(
        model_catalog_provider=model_catalog_provider,
        model_studio_invoker=model_studio_invoker,
    )
    v2_capability_services = build_production_capability_services(
        get_db,
        ui_spaces_store=ui_spaces_store,
        task_dispatcher=ui_task_dispatcher,
        model_studio_invoker=v2_studio_invoker,
    )
    app.include_router(
        build_ui_customization_v2_router(
            get_db,
            scope,
            capability_services=v2_capability_services,
            studio_invoker=v2_studio_invoker,
        )
    )

    @app.exception_handler(CommandError)
    async def _cmd(_: Request, e: CommandError) -> JSONResponse:
        if e.code == "ATTESTATION_REQUIRED" and e.detail:
            return JSONResponse({"error": e.code, "detail": e.detail}, status_code=e.http)
        return JSONResponse({"error": e.code}, status_code=e.http)

    @app.exception_handler(config.UntrustedAdmissionError)
    async def _attestation_denied(_: Request, e: config.UntrustedAdmissionError) -> JSONResponse:
        return JSONResponse({"error": e.code, **e.decision.to_audit_record()}, status_code=503)

    @app.exception_handler(ResourceExhaustedError)
    async def _resource_exhausted(_: Request, e: ResourceExhaustedError) -> JSONResponse:
        return JSONResponse(
            {
                "error": e.code,
                "reason": e.reason,
                "pressureLevel": e.pressure_level,
                "retryAfterSeconds": e.retry_after_s,
            },
            status_code=e.http_status,
            headers={"Retry-After": str(e.retry_after_s)},
        )

    @app.exception_handler(notifications.NotificationError)
    async def _notify_err(_: Request, e: notifications.NotificationError) -> JSONResponse:
        return JSONResponse({"error": e.code}, status_code=e.http_status)

    @app.exception_handler(ValidationError)
    async def _val(_: Request, e: ValidationError) -> JSONResponse:
        return JSONResponse(
            {"error": "INVALID_REQUEST", "fields": [".".join(map(str, x["loc"])) for x in e.errors()]}, status_code=422
        )

    def _skill_registry() -> Any:
        from aiagent_domain.tools import SKILLS_DIR
        from aiagent_skills.pg_store import PostgresSkillStore, run_is_owned
        from aiagent_skills.quarantine import QuarantineStore
        from aiagent_skills.registry import SkillRegistry

        root = Path(
            os.environ.get("AIAGENT_SKILL_QUARANTINE_DIR", str(Path.home() / ".aiagent" / "skill-quarantine"))
        ).expanduser()
        return SkillRegistry(
            PostgresSkillStore(get_db()),
            quarantine=QuarantineStore(root, forbidden_roots=(SKILLS_DIR,)),
            run_authorizer=lambda tenant, run, owner: run_is_owned(get_db(), tenant, run, owner),
        )

    def _skill_egress_for_scope(s: Scope) -> Any:
        if skill_egress is not None:
            return skill_egress
        if eff_sentinel is None and not eff_egress_proxy:
            return None
        from .marketplace_routes import SentinelMarketplaceEgress

        return SentinelMarketplaceEgress(
            sentinel=eff_sentinel,
            proxy_url=eff_egress_proxy or "",
            scope=s,
            allow_loopback_for_tests=allow_marketplace_loopback_for_tests,
        )

    from .skills import build_skills_router

    app.include_router(
        build_skills_router(
            registry_factory=_skill_registry,
            scope_dep=scope,
            policy_revision=os.environ.get("AIAGENT_SKILL_POLICY_REVISION", "policy:default"),
            enabled=skill_lifecycle_enabled,
            egress_factory=_skill_egress_for_scope,
        )
    )

    async def body_of(request: Request, model: Any) -> Any:
        raw = await request.body()
        if len(raw) > 64 * 1024:
            raise HTTPException(413, "too large")
        return model.model_validate_json(raw)

    @app.post("/v1/auth/session", status_code=201)
    async def create_web_session(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        if not _same_origin_request(request):
            raise HTTPException(403, detail={"error": "CSRF_ORIGIN_MISMATCH"})
        raw_body = await request.body()
        if len(raw_body) > 4096:
            raise HTTPException(413, "too large")
        body_token = ""
        ttl_s = _SESSION_TTL_DEFAULT
        if raw_body:
            try:
                parsed = fast_json_loads(raw_body)
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
            if not isinstance(parsed, dict):
                raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
            if isinstance(parsed.get("token"), str):
                body_token = parsed["token"].strip()
            if parsed.get("ttlSeconds") is not None:
                try:
                    ttl_s = int(parsed["ttlSeconds"])
                except (TypeError, ValueError):
                    raise HTTPException(422, detail={"error": "INVALID_TTL"}) from None
                if not (60 <= ttl_s <= 604800):
                    raise HTTPException(422, detail={"error": "INVALID_TTL"})
        hdr_token = authorization[7:].strip() if authorization and authorization.startswith("Bearer ") else ""
        token = body_token or hdr_token
        if not token or len(token) > 380:
            raise HTTPException(401, "unauthenticated")
        token_sha = sha256_bytes(token.encode("utf-8"))
        sess_id = uuid7()
        sess_secret = secrets.token_urlsafe(32)
        sess_sha = sha256_bytes(sess_secret.encode("utf-8"))
        csrf_tok = secrets.token_urlsafe(32)

        def create_row() -> dict[str, Any] | None:
            return get_db().one(
                "SELECT * FROM agent.create_web_session(%s,%s,%s,%s,%s)",
                (token_sha, sess_id, sess_sha, csrf_tok, ttl_s),
            )

        row = await asyncio.to_thread(create_row)
        if row is None:
            raise HTTPException(401, "unauthenticated")
        is_secure = resolve_trusted_forwarded_context(request).scheme == "https" or config.profile() == "production"
        resp = JSONResponse(
            {
                "schemaVersion": "1.0",
                "authenticated": True,
                "authMode": "session",
                "tenantId": str(row["tenant_id"]),
                "userId": str(row["user_id"]),
                "workspaceId": str(row["workspace_id"]),
                "csrfToken": str(row["csrf_token"]),
                "expiresAt": row["expires_at"].isoformat(),
            },
            status_code=201,
        )
        resp.set_cookie(
            key=_SESSION_COOKIE,
            value=sess_secret,
            httponly=True,
            samesite="lax",
            secure=is_secure,
            path="/",
            max_age=ttl_s,
        )
        return resp

    @app.get("/v1/auth/session")
    async def get_web_session(
        request: Request, authorization: Annotated[str | None, Header()] = None
    ) -> dict[str, Any]:
        if authorization and authorization.startswith("Bearer ") and len(authorization) <= 400:
            h = sha256_bytes(authorization[7:].encode())
            row = await asyncio.to_thread(get_db().one, "SELECT * FROM agent.resolve_api_token(%s)", (h,))
            if row is None:
                raise HTTPException(401, "unauthenticated")
            return {
                "schemaVersion": "1.0",
                "authenticated": True,
                "authMode": "bearer",
                "tenantId": str(row["tenant_id"]),
                "userId": str(row["user_id"]),
                "workspaceId": str(row["workspace_id"]),
                "roleCode": str(row.get("role_code") or "member"),
                "isAdmin": str(row.get("role_code") or "member").strip().lower() == "admin",
                "mustChangePassword": bool(row.get("must_change_password")),
                "csrfToken": None,
            }
        raw_cookie = request.cookies.get(_SESSION_COOKIE)
        if not raw_cookie or len(raw_cookie) > 256:
            raise HTTPException(401, "unauthenticated")
        s_hash = sha256_bytes(raw_cookie.encode("utf-8"))
        row = await asyncio.to_thread(get_db().one, "SELECT * FROM agent.resolve_web_session(%s)", (s_hash,))
        if row is None:
            raise HTTPException(401, "unauthenticated")
        return {
            "schemaVersion": "1.0",
            "authenticated": True,
            "authMode": "session",
            "tenantId": str(row["tenant_id"]),
            "userId": str(row["user_id"]),
            "workspaceId": str(row["workspace_id"]),
            "roleCode": str(row.get("role_code") or "member"),
            "isAdmin": str(row.get("role_code") or "member").strip().lower() == "admin",
            "mustChangePassword": bool(row.get("must_change_password")),
            "csrfToken": str(row["csrf_token"]),
            "expiresAt": row["expires_at"].isoformat(),
        }

    @app.delete("/v1/auth/session")
    async def delete_web_session(request: Request, s: S) -> Response:
        del s
        raw_cookie = request.cookies.get(_SESSION_COOKIE)
        if raw_cookie and len(raw_cookie) <= 256:
            s_hash = sha256_bytes(raw_cookie.encode("utf-8"))
            await asyncio.to_thread(get_db().one, "SELECT agent.revoke_web_session(%s)", (s_hash,))
        is_secure = resolve_trusted_forwarded_context(request).scheme == "https" or config.profile() == "production"
        resp = JSONResponse({"schemaVersion": "1.0", "authenticated": False})
        resp.delete_cookie(
            key=_SESSION_COOKIE,
            path="/",
            httponly=True,
            samesite="lax",
            secure=is_secure,
        )
        return resp

    _password_kdf_sem = asyncio.Semaphore(4)
    _auth_ip_attempts: dict[str, list[float]] = {}
    _AUTH_IP_WINDOW_S = 60.0
    _AUTH_IP_MAX_ATTEMPTS = 20
    _AUTH_NO_STORE_HEADERS = {"Cache-Control": "no-store"}

    def _require_json_content_type(request: Request) -> None:
        ctype = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            raise HTTPException(
                415,
                detail={"error": "UNSUPPORTED_MEDIA_TYPE"},
                headers=_AUTH_NO_STORE_HEADERS,
            )

    def _check_auth_ip_rate_limit(request: Request) -> None:
        now_m = time.monotonic()
        client_ip = resolve_trusted_forwarded_context(request).client_ip or (
            request.client.host if request.client else "unknown"
        )
        if len(_auth_ip_attempts) >= 4096 and client_ip not in _auth_ip_attempts:
            cutoff = now_m - _AUTH_IP_WINDOW_S
            stale = [k for k, ts in _auth_ip_attempts.items() if not ts or ts[-1] < cutoff]
            for k in stale:
                _auth_ip_attempts.pop(k, None)
            if len(_auth_ip_attempts) >= 4096:
                _auth_ip_attempts.pop(next(iter(_auth_ip_attempts)), None)
        cutoff = now_m - _AUTH_IP_WINDOW_S
        recent = [t for t in _auth_ip_attempts.get(client_ip, []) if t > cutoff]
        if len(recent) >= _AUTH_IP_MAX_ATTEMPTS:
            retry_after = max(1, int(_AUTH_IP_WINDOW_S - (now_m - recent[0])) + 1)
            _auth_ip_attempts[client_ip] = recent
            raise HTTPException(
                429,
                detail={"error": "RATE_LIMITED", "retryAfterSeconds": retry_after},
                headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
            )
        recent.append(now_m)
        _auth_ip_attempts[client_ip] = recent

    async def _run_password_kdf(fn: Any, *args: Any) -> Any:
        try:
            await asyncio.wait_for(_password_kdf_sem.acquire(), timeout=2.0)
        except TimeoutError:
            raise HTTPException(
                503,
                detail={"error": "AUTH_BUSY", "retryAfterSeconds": 2},
                headers={"Retry-After": "2", "Cache-Control": "no-store"},
            ) from None
        try:
            return await asyncio.to_thread(fn, *args)
        finally:
            _password_kdf_sem.release()

    from .embedding_routes import build_embedding_router
    from .system_update_routes import build_system_update_router
    from .user_routes import build_user_management_router

    app.include_router(
        build_user_management_router(get_db, scope, require_admin, _run_password_kdf, _check_auth_ip_rate_limit)
    )
    app.include_router(build_system_update_router(require_admin))
    app.include_router(build_embedding_router(scope, require_admin))

    @app.get("/v1/auth/setup-status")
    async def get_auth_setup_status() -> JSONResponse:
        row = await asyncio.to_thread(get_db().one, "SELECT * FROM agent.web_auth_setup_status()")
        if row is None:
            payload = {"schemaVersion": "1.0", "needsSetup": False, "passwordAuthEnabled": False}
        else:
            payload = {
                "schemaVersion": "1.0",
                "needsSetup": bool(row["needs_setup"]),
                "passwordAuthEnabled": bool(row["password_auth_enabled"]),
            }
        return JSONResponse(payload, headers=_AUTH_NO_STORE_HEADERS)

    @app.post("/v1/auth/setup", status_code=201)
    async def complete_initial_setup(request: Request) -> JSONResponse:
        from aiagent_core import password_auth

        if not _same_origin_request(request):
            raise HTTPException(403, detail={"error": "CSRF_ORIGIN_MISMATCH"}, headers=_AUTH_NO_STORE_HEADERS)
        _require_json_content_type(request)
        _check_auth_ip_rate_limit(request)
        raw_body = await request.body()
        if len(raw_body) > 4096:
            raise HTTPException(413, "too large", headers=_AUTH_NO_STORE_HEADERS)
        try:
            parsed = fast_json_loads(raw_body)
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}, headers=_AUTH_NO_STORE_HEADERS) from None
        if not isinstance(parsed, dict):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"}, headers=_AUTH_NO_STORE_HEADERS)
        try:
            username = password_auth.validate_username(parsed.get("username"))
            password = password_auth.validate_password(parsed.get("password"))
        except password_auth.PasswordValidationError as exc:
            raise HTTPException(
                422,
                detail={"error": exc.code, "message": exc.message},
                headers=_AUTH_NO_STORE_HEADERS,
            ) from None

        ttl_s = _SESSION_TTL_DEFAULT
        if parsed.get("ttlSeconds") is not None:
            try:
                ttl_s = int(parsed["ttlSeconds"])
            except (TypeError, ValueError):
                raise HTTPException(422, detail={"error": "INVALID_TTL"}, headers=_AUTH_NO_STORE_HEADERS) from None
            if not (60 <= ttl_s <= 604800):
                raise HTTPException(422, detail={"error": "INVALID_TTL"}, headers=_AUTH_NO_STORE_HEADERS)

        pw_hash = await _run_password_kdf(password_auth.hash_password, password)
        tenant_id = uuid7()
        user_id = uuid7()
        workspace_id = uuid7()
        sess_id = uuid7()
        sess_secret = secrets.token_urlsafe(32)
        sess_sha = sha256_bytes(sess_secret.encode("utf-8"))
        csrf_tok = secrets.token_urlsafe(32)

        def create_initial() -> dict[str, Any] | None:
            return get_db().one(
                "SELECT * FROM agent.complete_initial_web_setup(%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (tenant_id, user_id, workspace_id, username, pw_hash, sess_id, sess_sha, csrf_tok, ttl_s),
            )

        row = await asyncio.to_thread(create_initial)
        if row is None:
            raise HTTPException(409, detail={"error": "ALREADY_INITIALIZED"}, headers=_AUTH_NO_STORE_HEADERS)

        is_secure = resolve_trusted_forwarded_context(request).scheme == "https" or config.profile() == "production"
        resp = JSONResponse(
            {
                "schemaVersion": "1.0",
                "authenticated": True,
                "authMode": "session",
                "username": username,
                "tenantId": str(row["tenant_id"]),
                "userId": str(row["user_id"]),
                "workspaceId": str(row["workspace_id"]),
                "roleCode": "admin",
                "isAdmin": True,
                "mustChangePassword": False,
                "csrfToken": str(row["csrf_token"]),
                "expiresAt": row["expires_at"].isoformat(),
            },
            status_code=201,
            headers=_AUTH_NO_STORE_HEADERS,
        )
        resp.set_cookie(
            key=_SESSION_COOKIE,
            value=sess_secret,
            httponly=True,
            samesite="lax",
            secure=is_secure,
            path="/",
            max_age=ttl_s,
        )
        return resp

    @app.post("/v1/auth/password-login", status_code=201)
    async def login_with_password(request: Request) -> JSONResponse:
        from aiagent_core import password_auth

        if not _same_origin_request(request):
            raise HTTPException(403, detail={"error": "CSRF_ORIGIN_MISMATCH"}, headers=_AUTH_NO_STORE_HEADERS)
        _require_json_content_type(request)
        _check_auth_ip_rate_limit(request)
        raw_body = await request.body()
        if len(raw_body) > 4096:
            raise HTTPException(413, "too large", headers=_AUTH_NO_STORE_HEADERS)
        try:
            parsed = fast_json_loads(raw_body)
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}, headers=_AUTH_NO_STORE_HEADERS) from None
        if not isinstance(parsed, dict):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"}, headers=_AUTH_NO_STORE_HEADERS)
        raw_username = parsed.get("username")
        raw_password = parsed.get("password")
        if (
            not isinstance(raw_username, str)
            or not isinstance(raw_password, str)
            or not raw_username.strip()
            or not raw_password
            or len(raw_username) > 128
            or len(raw_password) > password_auth.PASSWORD_MAX_LEN
        ):
            raise HTTPException(401, detail={"error": "INVALID_CREDENTIALS"}, headers=_AUTH_NO_STORE_HEADERS)

        ttl_s = _SESSION_TTL_DEFAULT
        if parsed.get("ttlSeconds") is not None:
            try:
                ttl_s = int(parsed["ttlSeconds"])
            except (TypeError, ValueError):
                raise HTTPException(422, detail={"error": "INVALID_TTL"}, headers=_AUTH_NO_STORE_HEADERS) from None
            if not (60 <= ttl_s <= 604800):
                raise HTTPException(422, detail={"error": "INVALID_TTL"}, headers=_AUTH_NO_STORE_HEADERS)

        username_norm = raw_username.strip().lower()
        cred = await asyncio.to_thread(
            get_db().one,
            "SELECT * FROM agent.lookup_password_credential(%s)",
            (username_norm,),
        )
        if cred is None:
            await _run_password_kdf(password_auth.verify_password, raw_password, password_auth.DUMMY_PASSWORD_HASH)
            raise HTTPException(401, detail={"error": "INVALID_CREDENTIALS"}, headers=_AUTH_NO_STORE_HEADERS)

        if bool(cred.get("is_locked")):
            retry_after = max(1, int(cred.get("retry_after_seconds") or 1))
            raise HTTPException(
                429,
                detail={"error": "ACCOUNT_LOCKED", "retryAfterSeconds": retry_after},
                headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
            )

        ok = await _run_password_kdf(password_auth.verify_password, raw_password, str(cred["password_hash"]))
        if not ok:
            fail_row = await asyncio.to_thread(
                get_db().one,
                "SELECT * FROM agent.record_password_login_failure(%s,%s,%s,%s)",
                (cred["tenant_id"], cred["user_id"], 5, 300),
            )
            if fail_row and bool(fail_row.get("is_locked")):
                retry_after = max(1, int(fail_row.get("retry_after_seconds") or 1))
                raise HTTPException(
                    429,
                    detail={"error": "ACCOUNT_LOCKED", "retryAfterSeconds": retry_after},
                    headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
                )
            raise HTTPException(401, detail={"error": "INVALID_CREDENTIALS"}, headers=_AUTH_NO_STORE_HEADERS)

        sess_id = uuid7()
        sess_secret = secrets.token_urlsafe(32)
        sess_sha = sha256_bytes(sess_secret.encode("utf-8"))
        csrf_tok = secrets.token_urlsafe(32)
        row = await asyncio.to_thread(
            get_db().one,
            "SELECT * FROM agent.create_web_session_for_password_user(%s,%s,%s,%s,%s,%s,%s)",
            (cred["tenant_id"], cred["user_id"], cred["workspace_id"], sess_id, sess_sha, csrf_tok, ttl_s),
        )
        if row is None:
            raise HTTPException(401, detail={"error": "INVALID_CREDENTIALS"}, headers=_AUTH_NO_STORE_HEADERS)

        is_secure = resolve_trusted_forwarded_context(request).scheme == "https" or config.profile() == "production"
        resp = JSONResponse(
            {
                "schemaVersion": "1.0",
                "authenticated": True,
                "authMode": "session",
                "username": str(cred["username"]),
                "tenantId": str(row["tenant_id"]),
                "userId": str(row["user_id"]),
                "workspaceId": str(row["workspace_id"]),
                "roleCode": str(cred.get("role_code") or "member"),
                "isAdmin": str(cred.get("role_code") or "member").strip().lower() == "admin",
                "mustChangePassword": bool(cred.get("must_change_password")),
                "csrfToken": str(row["csrf_token"]),
                "expiresAt": row["expires_at"].isoformat(),
            },
            status_code=201,
            headers=_AUTH_NO_STORE_HEADERS,
        )
        resp.set_cookie(
            key=_SESSION_COOKIE,
            value=sess_secret,
            httponly=True,
            samesite="lax",
            secure=is_secure,
            path="/",
            max_age=ttl_s,
        )
        return resp

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "alive"}

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        def check() -> bool:
            with get_db().conn() as c:
                check_compatible(c, writer=True)
            return True

        try:
            await asyncio.to_thread(check)
        except Exception:
            return JSONResponse({"ready": False}, status_code=503)
        decision = governor.current_decision()
        if decision.blocked:
            return JSONResponse({"ready": False, "reason": decision.block_reason}, status_code=503)
        return JSONResponse({"ready": True})

    @app.get("/v1/step4/capabilities")
    async def step4_capabilities(_scope: S) -> dict[str, Any]:
        """Authenticated, read-only projection. An entry never grants a device or tool capability."""
        return {"schemaVersion": "1.0", "capabilities": capability_snapshot()}

    @app.get("/v1/resources")
    async def resource_status(_scope: S) -> dict[str, Any]:
        """Authenticated, secret-free resource governance projection for Console/UI (RES-07 / AI-04)."""
        return governor.projection(role="api")

    @app.get("/v1/system/status")
    async def system_status(_scope: S) -> dict[str, Any]:
        """Authenticated, secret-free settings/health projection for Web UI (UX-05)."""
        dist_path = _resolve_rust_web_dist_dir(rust_web_dist_dir, web_dist_dir)
        status = await build_system_status(
            get_db(),
            governor,
            model_catalog_provider=model_catalog_provider,
            web_dist_dir=dist_path,
        )
        admit = config.check_untrusted_admission_allowed("api")
        status["attestation"] = admit.to_audit_record()
        return status

    @app.post("/v1/tasks", status_code=201)
    async def submit(request: Request, s: S, idempotency_key: Annotated[str | None, Header()] = None) -> dict[str, str]:
        decision = governor.current_decision()
        if decision.draining or decision.blocked:
            raise ResourceExhaustedError(
                decision.block_reason or f"PRESSURE_{decision.pressure_level}",
                retry_after_s=decision.retry_after_s or 5,
                pressure_level=decision.pressure_level,
                http_status=503 if decision.blocked else 429,
            )
        cmd: TaskSubmitCommandV1 = await body_of(request, TaskSubmitCommandV1)
        selected_model = await validate_requested_model(cmd.model, s.tenant_id, provider=model_catalog_provider)
        return await asyncio.to_thread(
            commands.submit_task,
            get_db(),
            s,
            cmd.goal,
            profile=cmd.profile,
            model=selected_model,
            deadline_at=cmd.deadline_at,
            idempotency_key=idempotency_key,
        )

    @app.get("/v1/tasks/{task_id}")
    async def get_task(task_id: str, s: S) -> dict[str, Any]:
        catalog = await fetch_model_catalog(s.tenant_id, provider=model_catalog_provider)

        def q() -> dict[str, Any] | None:
            with get_db().tx(tenant=s.tenant_id) as c:
                t = c.execute(
                    "SELECT t.id, t.status_code, t.profile_code, t.goal_revision, t.active_run_id, t.record_version,"
                    " t.deadline_at, t.created_at, t.updated_at, r.status_code AS run_state,"
                    " r.result_text, r.lease_epoch, r.head_revision, r.attempt_no, r.error_code, r.allowed_models,"
                    " r.token_budget, r.tokens_used, r.max_model_calls, r.model_calls"
                    " FROM agent.tasks t"
                    " LEFT JOIN agent.runs r ON r.tenant_id=t.tenant_id AND r.id=t.active_run_id"
                    " WHERE t.tenant_id=%s AND t.id=%s AND t.owner_user_id=%s",
                    (s.tenant_id, task_id, s.user_id),
                ).fetchone()
                if t is None:
                    return None
                revs = c.execute(
                    "SELECT revision, goal_text, created_at FROM agent.task_goal_revisions"
                    " WHERE tenant_id=%s AND task_id=%s ORDER BY revision ASC",
                    (s.tenant_id, task_id),
                ).fetchall()
                approvals = c.execute(
                    "SELECT a.id, a.tool_key, a.safe_summary, a.request_sha256, a.decision_code,"
                    " a.decided_by_json,"
                    " a.record_version, a.goal_revision, a.expires_at, (a.expires_at < now()) AS expired,"
                    " a.requested_at, a.decided_at, i.risk_class, i.safe_arguments_json,"
                    " CASE WHEN a.tool_key='ntlint.scan' THEN i.safe_arguments_json ELSE NULL END AS disclosure_args"
                    " FROM agent.approval_records a"
                    " LEFT JOIN agent.tool_intents i ON i.tenant_id=a.tenant_id AND i.id=a.tool_intent_id"
                    " AND i.tool_key=a.tool_key"
                    " WHERE a.tenant_id=%s AND a.task_id=%s ORDER BY a.requested_at",
                    (s.tenant_id, task_id),
                ).fetchall()
                effects = c.execute(
                    "SELECT id, tool_key, status_code, risk_class, updated_at"
                    " FROM agent.tool_intents WHERE tenant_id=%s AND task_id=%s ORDER BY created_at",
                    (s.tenant_id, task_id),
                ).fetchall()
                usage = query_task_usage(c, s.tenant_id, task_id, catalog=catalog)
            goal_revs = [
                {
                    "revision": str(rv["revision"]),
                    "goalText": redact_secrets(str(rv["goal_text"] or "")),
                    "createdAt": rv["created_at"].isoformat(),
                }
                for rv in revs
            ]
            return {
                "schemaVersion": "1.0",
                "id": t["id"],
                "state": t["status_code"],
                "profile": t["profile_code"],
                "goalRevision": str(t["goal_revision"]),
                "recordVersion": str(t["record_version"]),
                "deadlineAt": t["deadline_at"].isoformat() if t["deadline_at"] is not None else None,
                "createdAt": t["created_at"].isoformat(),
                "updatedAt": t["updated_at"].isoformat(),
                "goalText": goal_revs[-1]["goalText"] if goal_revs else None,
                "goalRevisions": goal_revs,
                "budget": {
                    "tokenBudget": int(t["token_budget"]) if t["token_budget"] is not None else None,
                    "tokensUsed": int(t["tokens_used"]) if t["tokens_used"] is not None else None,
                    "maxModelCalls": int(t["max_model_calls"]) if t["max_model_calls"] is not None else None,
                    "modelCalls": int(t["model_calls"]) if t["model_calls"] is not None else None,
                },
                "run": {
                    "id": t["active_run_id"],
                    "state": t["run_state"],
                    "attemptNo": t["attempt_no"],
                    "leaseEpoch": str(t["lease_epoch"]),
                    "headRevision": str(t["head_revision"]),
                    "allowedModels": list(t["allowed_models"] or []),
                    "result": t["result_text"],
                    "errorCode": t["error_code"],
                },
                "approvals": [
                    {
                        "id": a["id"],
                        "tool": a["tool_key"],
                        "summary": redact_secrets(str(a["safe_summary"] or "")),
                        "requestSha256": a["request_sha256"],
                        "decision": a["decision_code"],
                        "decidedBy": (
                            a["decided_by_json"].get("id") if isinstance(a.get("decided_by_json"), dict) else None
                        ),
                        "recordVersion": str(a["record_version"]),
                        "goalRevision": str(a["goal_revision"]),
                        "expiresAt": a["expires_at"].isoformat() if a["expires_at"] is not None else None,
                        "expired": bool(a["expired"]) or a["decision_code"] == "EXPIRED",
                        "requestedAt": a["requested_at"].isoformat() if a["requested_at"] is not None else None,
                        "decidedAt": a["decided_at"].isoformat() if a["decided_at"] is not None else None,
                        "riskClass": a["risk_class"],
                        "safeArguments": _public_approval_arguments(a["safe_arguments_json"] or {}),
                        **(
                            {
                                "actionAvailable": False,
                                "disclosure": (
                                    public_disclosure(a["disclosure_args"])
                                    if isinstance(a["disclosure_args"], dict)
                                    and disclosure_request_sha256(a["disclosure_args"])
                                    == str(a["request_sha256"]).strip()
                                    else None
                                ),
                            }
                            if a["tool_key"] == "ntlint.scan"
                            else {}
                        ),
                    }
                    for a in approvals
                ],
                "effects": [
                    {
                        "id": str(e["id"]),
                        "tool": e["tool_key"],
                        "status": e["status_code"],
                        "riskClass": e["risk_class"],
                        "updatedAt": e["updated_at"].isoformat() if e["updated_at"] is not None else None,
                    }
                    for e in effects
                ],
                "usage": usage,
            }

        out = await asyncio.to_thread(q)
        if out is None:
            raise HTTPException(404, "not found")
        return out

    @app.get("/v1/tasks/{task_id}/stream")
    async def stream_text(task_id: str, s: S) -> dict[str, Any]:
        """Provisional (not committed) public text deltas, already filtered by the Stream Privacy Gate."""

        def q() -> list[str]:
            with get_db().tx(tenant=s.tenant_id) as c:
                rows = c.execute(
                    "SELECT ch.text_delta FROM agent.run_stream_chunks ch JOIN agent.tasks t ON t.tenant_id=ch.tenant_id"
                    " AND t.active_run_id=ch.run_id WHERE t.tenant_id=%s AND t.id=%s AND t.owner_user_id=%s"
                    " ORDER BY ch.created_at, ch.seq",
                    (s.tenant_id, task_id, s.user_id),
                ).fetchall()
            return [r["text_delta"] for r in rows]

        return {"provisional": True, "deltas": await asyncio.to_thread(q)}

    @app.post("/v1/tasks/{task_id}/steer")
    async def steer(task_id: str, request: Request, s: S) -> dict[str, str]:
        cmd: TaskSteerCommandV1 = await body_of(request, TaskSteerCommandV1)
        return await asyncio.to_thread(
            commands.steer,
            get_db(),
            s,
            task_id,
            cmd.goal,
            cmd.expected_goal_revision,
            idempotency_key=request.headers.get("Idempotency-Key"),
            if_match=request.headers.get("If-Match"),
        )

    @app.post("/v1/tasks/{task_id}/cancel")
    async def cancel(task_id: str, request: Request, s: S) -> dict[str, str]:
        return await asyncio.to_thread(
            commands.cancel,
            get_db(),
            s,
            task_id,
            idempotency_key=request.headers.get("Idempotency-Key"),
            if_match=request.headers.get("If-Match"),
        )

    @app.post("/v1/tasks/{task_id}/pause")
    async def pause(task_id: str, request: Request, s: S) -> dict[str, str]:
        return await asyncio.to_thread(
            commands.pause,
            get_db(),
            s,
            task_id,
            idempotency_key=request.headers.get("Idempotency-Key"),
            if_match=request.headers.get("If-Match"),
        )

    @app.post("/v1/tasks/{task_id}/resume")
    async def resume(task_id: str, request: Request, s: S) -> dict[str, str]:
        return await asyncio.to_thread(
            commands.resume,
            get_db(),
            s,
            task_id,
            idempotency_key=request.headers.get("Idempotency-Key"),
            if_match=request.headers.get("If-Match"),
        )

    @app.post("/v1/approvals/{approval_id}/decision")
    async def decide(approval_id: str, request: Request, s: S) -> dict[str, str]:
        cmd: ApprovalDecisionCommandV1 = await body_of(request, ApprovalDecisionCommandV1)
        return await asyncio.to_thread(
            commands.decide_approval,
            get_db(),
            s,
            approval_id,
            cmd.decision,
            cmd.request_sha256,
            cmd.expected_record_version,
            idempotency_key=request.headers.get("Idempotency-Key"),
            if_match=request.headers.get("If-Match"),
        )

    # ------------------------------------------------------------------ Memory (owner-authenticated)
    def memory_ingest_client() -> Any:
        """Internal authenticated RPC to the Model Gateway (the only component holding the key)."""
        endpoint = os.environ.get("AIAGENT_MODEL_GATEWAY_ENDPOINT")
        key = config.secret("AIAGENT_API_MODEL_RPC_KEY", required=False)
        if not endpoint or key is None:
            raise HTTPException(503, "MEMORY_INGEST_UNAVAILABLE")
        from aiagent_core.rpc import RpcClient

        return RpcClient(endpoint, "api", bytes.fromhex(key.reveal()))

    @app.post("/v1/tasks/{task_id}/memory/source", status_code=201)
    async def put_memory_source(task_id: str, request: Request, s: S) -> dict[str, Any]:
        """Store the user's original text as an encrypted artifact (plaintext never persists in the API)."""
        raw = await request.body()
        if not raw or len(raw) > 2_000_000:
            raise HTTPException(413, "source too large")
        try:
            text = raw.decode("utf-8", "strict")
        except UnicodeError:
            raise HTTPException(422, "source must be UTF-8 text") from None
        client = memory_ingest_client()
        body = {
            "tenantId": s.tenant_id,
            "ownerUserId": s.user_id,
            "workspaceId": s.workspace_id,
            "taskId": task_id,
            "sourceRef": f"user:{s.user_id}",
            "locatorRef": "bytes:0",
            "observedAt": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "content": text,
        }
        try:
            # RpcClient.call is async; run it on this loop (it is network I/O, not blocking SQL).
            result = await client.call("memory.artifact.put", body)
        except RpcError as exc:
            raise HTTPException(409 if exc.code == "MEMORY_SCOPE_DENIED" else 422, exc.code) from None
        return {"schemaVersion": "1.0", "artifactId": result["artifactId"]}

    # Memory plaintext never passes through the API: creation accepts encrypted-artifact
    # references only, and every operation is owner-scoped (another owner gets 404).
    def tombstone_log() -> Any:
        try:
            return memory_tombstones.log_from_env()
        except (memory_tombstones.TombstoneError, config.ConfigError):
            if config.profile() == "test":
                return None
            raise HTTPException(503, "MEMORY_TOMBSTONE_UNAVAILABLE") from None

    @app.post("/v1/tasks/{task_id}/memory", status_code=201)
    async def create_memory(
        task_id: str,
        request: Request,
        s: S,
        idempotency_key: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        cmd: MemoryCreateCommandV1 = await body_of(request, MemoryCreateCommandV1)
        log = tombstone_log()
        memory_id, epoch, created = await asyncio.to_thread(
            memory_writer.create_memory_with_status,
            get_db(),
            s,
            task_id=task_id,
            source_ref=cmd.source_artifact_ref,
            projection_ref=cmd.projection_artifact_ref,
            recipient=cmd.recipient,
            observed_at=datetime.fromisoformat(cmd.observed_at.replace("Z", "+00:00")),
            expires_at=datetime.fromisoformat(cmd.expires_at.replace("Z", "+00:00")),
            consent_basis=cmd.consent_basis,
            idempotency_key=idempotency_key or f"memory:{task_id}:{cmd.source_artifact_ref}",
        )
        if created and log is not None:
            await asyncio.to_thread(
                log.append,
                kind="created",
                tenant_id=s.tenant_id,
                owner_id=s.user_id,
                task_id=task_id,
                memory_id=memory_id,
                revision=1,
                recorded_at=datetime.now(UTC).isoformat(),
            )
        return {
            "schemaVersion": "1.0",
            "memoryId": memory_id,
            "revision": "1",
            "sourceEpoch": str(epoch),
        }

    @app.get("/v1/tasks/{task_id}/memory")
    async def list_memory(task_id: str, s: S) -> dict[str, Any]:
        rows = await asyncio.to_thread(memory_writer.list_memories, get_db(), s, task_id=task_id)
        return {"schemaVersion": "1.0", "items": rows}

    @app.get("/v1/tasks/{task_id}/memory/{memory_id}/revisions")
    async def memory_revisions(task_id: str, memory_id: str, s: S) -> dict[str, Any]:
        rows = await asyncio.to_thread(
            memory_writer.memory_revisions, get_db(), s, task_id=task_id, memory_id=memory_id
        )
        return {"schemaVersion": "1.0", "items": rows}

    @app.patch("/v1/tasks/{task_id}/memory/{memory_id}")
    async def update_memory(task_id: str, memory_id: str, request: Request, s: S) -> dict[str, Any]:
        cmd: MemoryUpdateCommandV1 = await body_of(request, MemoryUpdateCommandV1)
        log = tombstone_log()
        revision = await asyncio.to_thread(
            memory_writer.update_memory,
            get_db(),
            s,
            task_id=task_id,
            memory_id=memory_id,
            recipient=cmd.recipient,
            expires_at=(
                datetime.fromisoformat(cmd.expires_at.replace("Z", "+00:00")) if cmd.expires_at is not None else None
            ),
            expected_revision=int(cmd.expected_revision),
            tombstone_log=log,
        )
        return {"schemaVersion": "1.0", "memoryId": memory_id, "revision": str(revision)}

    @app.delete("/v1/tasks/{task_id}/memory/{memory_id}")
    async def revoke_memory(task_id: str, memory_id: str, s: S) -> dict[str, Any]:
        log = tombstone_log()
        epoch = await asyncio.to_thread(
            memory_writer.revoke_memory, get_db(), s, task_id=task_id, memory_id=memory_id, tombstone_log=log
        )
        return {"schemaVersion": "1.0", "memoryId": memory_id, "sourceEpoch": str(epoch)}

    @app.get("/v1/memory/consents")
    async def list_consents(s: S) -> dict[str, Any]:
        rows = await asyncio.to_thread(memory_writer.memory_consents, get_db(), s)
        return {"schemaVersion": "1.0", "items": rows}

    @app.post("/v1/memory/consents/{recipient}", status_code=201)
    async def grant_consent(recipient: str, s: S) -> dict[str, Any]:
        revision = await asyncio.to_thread(memory_writer.grant_memory_consent, get_db(), s, recipient=recipient)
        return {
            "schemaVersion": "1.0",
            "recipient": recipient,
            "granted": True,
            "recordVersion": str(revision),
        }

    @app.get("/v1/memory/consents/{recipient}/revisions")
    async def consent_revisions(recipient: str, s: S) -> dict[str, Any]:
        rows = await asyncio.to_thread(memory_writer.memory_consent_revisions, get_db(), s, recipient=recipient)
        return {"schemaVersion": "1.0", "items": rows}

    @app.delete("/v1/memory/consents/{recipient}")
    async def revoke_consent(recipient: str, s: S) -> dict[str, Any]:
        log = tombstone_log()
        revision = await asyncio.to_thread(
            memory_writer.revoke_memory_consent,
            get_db(),
            s,
            recipient=recipient,
            tombstone_log=log,
        )
        return {
            "schemaVersion": "1.0",
            "recipient": recipient,
            "granted": False,
            "recordVersion": str(revision),
        }

    @app.get("/v1/tasks/{task_id}/context-policy")
    async def get_context_policy(task_id: str, s: S) -> dict[str, Any]:
        policy = await asyncio.to_thread(memory_writer.context_policy, get_db(), s, task_id=task_id)
        return {"schemaVersion": "1.0", "policy": policy}

    @app.put("/v1/tasks/{task_id}/context-policy")
    async def set_context_policy(task_id: str, request: Request, s: S) -> dict[str, Any]:
        body = await body_of(request, ContextPolicyCommandV1)
        version = await asyncio.to_thread(
            memory_writer.set_context_policy,
            get_db(),
            s,
            task_id=task_id,
            recipient=body.recipient,
            model=body.model,
            enabled=body.enabled,
            semantic_verifier_mode=body.semantic_verifier_mode or "HEURISTIC",
            expected_record_version=(
                int(body.expected_record_version) if body.expected_record_version is not None else None
            ),
        )
        return {"schemaVersion": "1.0", "taskId": task_id, "recordVersion": str(version)}

    @app.get("/v1/memory/semantic/status")
    async def get_semantic_memory_status(s: S, taskId: str | None = None) -> dict[str, Any]:
        return await asyncio.to_thread(
            memory_writer.semantic_index_status,
            get_db(),
            s,
            task_id=taskId,
        )

    @app.post("/v1/memory/semantic/reindex")
    async def request_semantic_memory_reindex(request: Request, s: S) -> dict[str, Any]:
        task_id: str | None = None
        raw = await request.body()
        if raw:
            try:
                parsed = fast_json_loads(raw)
                if not isinstance(parsed, dict):
                    raise ValueError("body must be JSON object")
                if parsed.get("taskId") is not None:
                    task_id = str(parsed["taskId"])
            except (ValueError, TypeError) as exc:
                raise HTTPException(422, f"invalid reindex request: {exc}") from None
        return await asyncio.to_thread(
            memory_writer.request_semantic_reindex,
            get_db(),
            s,
            task_id=task_id,
        )

    @app.get("/v1/tasks/{task_id}/events/stream")
    async def stream_task_events(
        task_id: str,
        request: Request,
        s: S,
        after_offset: int = 0,
        limit: int = 100,
        follow: bool = False,
        max_polls: int = 20,
        last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
    ) -> StreamingResponse:
        bounded = max(1, min(limit, 500))
        poll_cap = max(1, min(max_polls, 60))
        start_cursor = after_offset
        if last_event_id and last_event_id.strip().isdigit():
            start_cursor = max(start_cursor, int(last_event_id.strip()))

        def load_events(cursor: int) -> tuple[str, list[dict[str, Any]]]:
            with get_db().tx(tenant=s.tenant_id) as c:
                owned = c.execute(
                    "SELECT status_code FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                    (s.tenant_id, task_id, s.user_id),
                ).fetchone()
                if owned is None:
                    raise HTTPException(404, "not found")
                rows = c.execute(
                    "SELECT id, event_kind, delivery_offset, payload_json, occurred_at"
                    " FROM agent.domain_events"
                    " WHERE tenant_id=%s AND task_id=%s AND delivery_offset > %s"
                    " ORDER BY delivery_offset ASC LIMIT %s",
                    (s.tenant_id, task_id, cursor, bounded),
                ).fetchall()
                return str(owned["status_code"]), [
                    {
                        "id": str(r["id"]),
                        "kind": str(r["event_kind"]),
                        "offset": int(r["delivery_offset"]),
                        "payload": dict(r["payload_json"]),
                        "occurredAt": r["occurred_at"].isoformat(),
                    }
                    for r in rows
                ]

        initial_state, initial_events = await asyncio.to_thread(load_events, start_cursor)

        async def sse() -> AsyncIterator[str]:
            import time as _time

            cursor = start_cursor
            state_code = initial_state
            batch = initial_events
            polls = 0
            idle_polls = 0
            started = _time.monotonic()
            max_wall_s = max(1.0, poll_cap * 0.25)
            last_emit = started
            heartbeat_s = 25.0
            while True:
                if batch:
                    idle_polls = 0
                    for ev in batch:
                        cursor = max(cursor, int(ev["offset"]))
                        yield f"id: {ev['offset']}\nevent: {ev['kind']}\ndata: {fast_json_dumps(ev)}\n\n"
                    last_emit = _time.monotonic()
                else:
                    idle_polls += 1
                    if follow and (_time.monotonic() - last_emit) >= heartbeat_s:
                        yield ": keepalive\n\n"
                        last_emit = _time.monotonic()
                polls += 1
                now = _time.monotonic()
                if (
                    not follow
                    or polls >= poll_cap
                    or (now - started) >= max_wall_s
                    or state_code in ("SUCCEEDED", "FAILED", "CANCELLED", "EXPIRED")
                ):
                    break
                if await request.is_disconnected():
                    break
                # Adaptive backoff: 0.25s while active, backing off up to 1.0s when idle to cut DB load.
                sleep_s = min(1.0, 0.25 * (1 + min(idle_polls, 3)), max(0.05, max_wall_s - (now - started)))
                await asyncio.sleep(sleep_s)
                state_code, batch = await asyncio.to_thread(load_events, cursor)

        return StreamingResponse(
            sse(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/v1/tasks")
    async def list_tasks(
        s: S,
        limit: int = 50,
        offset: int = 0,
        q: str | None = None,
        state: str | None = None,
    ) -> dict[str, Any]:
        bounded = max(1, min(limit, 200))
        bounded_offset = max(0, min(offset, 10000))
        search_q = q.strip() if isinstance(q, str) and q.strip() else None
        state_filter = state.strip().upper() if isinstance(state, str) and state.strip() else None

        def query_tasks() -> dict[str, Any]:
            where = ["t.tenant_id=%s", "t.owner_user_id=%s"]
            params: list[Any] = [s.tenant_id, s.user_id]
            if state_filter:
                where.append("t.status_code=%s")
                params.append(state_filter)
            if search_q:
                escaped = search_q.replace("!", "!!").replace("%", "!%").replace("_", "!_")
                like_pat = f"%{escaped}%"
                where.append("(gr.goal_text ILIKE %s ESCAPE '!' OR t.id::text ILIKE %s ESCAPE '!')")
                params.extend([like_pat, like_pat])
            where_sql = " AND ".join(where)
            with get_db().tx(tenant=s.tenant_id) as c:
                total_row = c.execute(
                    "SELECT count(*) AS cnt FROM agent.tasks t"
                    " LEFT JOIN agent.task_goal_revisions gr"
                    "   ON gr.tenant_id=t.tenant_id AND gr.task_id=t.id AND gr.revision=t.goal_revision"
                    f" WHERE {where_sql}",
                    tuple(params),
                ).fetchone()
                total = int(total_row["cnt"]) if total_row else 0
                rows = c.execute(
                    "SELECT t.id, t.status_code, t.profile_code, t.goal_revision, t.active_run_id,"
                    " t.deadline_at, t.created_at, t.updated_at, r.status_code AS run_state, gr.goal_text"
                    " FROM agent.tasks t"
                    " LEFT JOIN agent.runs r ON r.tenant_id=t.tenant_id AND r.id=t.active_run_id"
                    " LEFT JOIN agent.task_goal_revisions gr"
                    "   ON gr.tenant_id=t.tenant_id AND gr.task_id=t.id AND gr.revision=t.goal_revision"
                    f" WHERE {where_sql} ORDER BY t.created_at DESC LIMIT %s OFFSET %s",
                    (*params, bounded, bounded_offset),
                ).fetchall()
                items = [
                    {
                        "id": str(r["id"]),
                        "state": str(r["status_code"]),
                        "profile": str(r["profile_code"]),
                        "goalRevision": str(r["goal_revision"]),
                        "goalSummary": " ".join(redact_secrets(str(r["goal_text"] or "")).split())[:160],
                        "activeRunId": str(r["active_run_id"]) if r["active_run_id"] else None,
                        "runState": str(r["run_state"]) if r["run_state"] else None,
                        "deadlineAt": r["deadline_at"].isoformat() if r["deadline_at"] is not None else None,
                        "createdAt": r["created_at"].isoformat(),
                        "updatedAt": r["updated_at"].isoformat(),
                    }
                    for r in rows
                ]
                has_more = (bounded_offset + len(items)) < total
                return {
                    "schemaVersion": "1.0",
                    "items": items,
                    "total": total,
                    "limit": bounded,
                    "offset": bounded_offset,
                    "hasMore": has_more,
                    "nextOffset": (bounded_offset + len(items)) if has_more else None,
                }

        return await asyncio.to_thread(query_tasks)

    @app.get("/v1/browser/sessions")
    async def list_browser_sessions(s: S, limit: int = 50) -> dict[str, Any]:
        bounded = max(1, min(limit, 200))

        def q() -> list[dict[str, Any]]:
            with get_db().tx(tenant=s.tenant_id) as c:
                rows = c.execute(
                    "SELECT id, task_id, run_id, state, mode, generation, goal_revision, lease_epoch,"
                    " current_url, takeover_reason, (storage_state_sha256 IS NOT NULL) AS has_storage_state,"
                    " updated_at"
                    " FROM agent.browser_sessions"
                    " WHERE tenant_id=%s AND owner_user_id=%s ORDER BY created_at DESC LIMIT %s",
                    (s.tenant_id, s.user_id, bounded),
                ).fetchall()
                return [
                    {
                        "id": str(r["id"]),
                        "taskId": str(r["task_id"]),
                        "runId": str(r["run_id"]),
                        "state": str(r["state"]),
                        "mode": str(r["mode"]),
                        "generation": int(r["generation"]),
                        "goalRevision": str(r["goal_revision"]),
                        "leaseEpoch": str(r["lease_epoch"]),
                        "currentUrl": r.get("current_url"),
                        "takeoverReason": r.get("takeover_reason"),
                        "hasStorageState": bool(r.get("has_storage_state")),
                        "updatedAt": r["updated_at"].isoformat(),
                    }
                    for r in rows
                ]

        return {"schemaVersion": "1.0", "items": await asyncio.to_thread(q)}

    @app.get("/v1/browser/sessions/{session_id}/observation")
    async def get_browser_observation(session_id: str, s: S) -> dict[str, Any]:
        if not is_uuid7(session_id):
            raise HTTPException(404)

        def q() -> dict[str, Any] | None:
            with get_db().tx(tenant=s.tenant_id) as c:
                row = c.execute(
                    "SELECT bs.id, bs.task_id, bs.run_id, bs.state, bs.mode, bs.generation,"
                    " bs.current_url, bs.takeover_reason, bs.last_observation_text,"
                    " bs.last_observation_truncated, bs.last_observation_at"
                    " FROM agent.browser_sessions bs"
                    " JOIN agent.tasks t ON t.tenant_id=bs.tenant_id AND t.id=bs.task_id"
                    " WHERE bs.tenant_id=%s AND bs.owner_user_id=%s AND bs.id=%s"
                    " AND bs.closed_at IS NULL AND agent.scope_active(%s,%s,t.workspace_id)",
                    (s.tenant_id, s.user_id, session_id, s.tenant_id, s.user_id),
                ).fetchone()
                if row is None:
                    return None
                return {
                    "schemaVersion": "1.0",
                    "sessionId": str(row["id"]),
                    "taskId": str(row["task_id"]),
                    "runId": str(row["run_id"]),
                    "state": str(row["state"]),
                    "mode": str(row["mode"]),
                    "generation": int(row["generation"]),
                    "currentUrl": row.get("current_url"),
                    "takeoverReason": row.get("takeover_reason"),
                    "observation": row.get("last_observation_text") or "",
                    "truncated": bool(row.get("last_observation_truncated")),
                    "observedAt": (row["last_observation_at"].isoformat() if row.get("last_observation_at") else None),
                    "observeOnly": True,
                }

        out = await asyncio.to_thread(q)
        if out is None:
            raise HTTPException(404)
        return out

    @app.post("/v1/browser/sessions/{session_id}/takeover/start")
    async def browser_takeover_start(session_id: str, request: Request, s: S) -> dict[str, Any]:
        config.require_untrusted_admission("api")
        if not is_uuid7(session_id):
            raise HTTPException(404)
        reason = "USER_REQUESTED"
        handoff_ticket: str | None = None
        raw_body = await request.body()
        if raw_body:
            try:
                parsed = fast_json_loads(raw_body)
                if isinstance(parsed, dict):
                    if isinstance(parsed.get("reason"), str) and parsed["reason"].strip():
                        reason = parsed["reason"].strip()[:128]
                    if isinstance(parsed.get("ticket"), str) and parsed["ticket"].strip():
                        handoff_ticket = parsed["ticket"].strip()
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None

        def tx() -> tuple[str, dict[str, Any] | None]:
            with get_db().tx(tenant=s.tenant_id) as c:
                exists = c.execute(
                    "SELECT state FROM agent.browser_sessions WHERE tenant_id=%s AND owner_user_id=%s AND id=%s",
                    (s.tenant_id, s.user_id, session_id),
                ).fetchone()
                if exists is None:
                    return "NOT_FOUND", None
                row = c.execute(
                    "SELECT generation, goal_revision, lease_epoch, state, mode"
                    " FROM agent.browser_session_takeover_start(%s,%s,%s,%s)",
                    (s.tenant_id, session_id, s.user_id, reason),
                ).fetchone()
                if row is None:
                    return "CONFLICT", None
                return "OK", {
                    "schemaVersion": "1.0",
                    "sessionId": session_id,
                    "generation": int(row["generation"]),
                    "goalRevision": str(row["goal_revision"]),
                    "leaseEpoch": str(row["lease_epoch"]),
                    "state": str(row["state"]),
                    "mode": str(row["mode"]),
                }

        status_flag, data = await asyncio.to_thread(tx)
        if status_flag == "NOT_FOUND":
            raise HTTPException(404)
        if status_flag == "CONFLICT" or data is None:
            raise HTTPException(409, detail={"error": "TAKEOVER_NOT_ALLOWED"})
        if handoff_ticket is not None:
            from aiagent_browser.takeover_controller import TakeoverError

            try:
                lease = observe_hub.takeover_manager.redeem_ticket(
                    raw_ticket=handoff_ticket,
                    tenant_id=s.tenant_id,
                    owner_id=s.user_id,
                    workspace_id=s.workspace_id,
                    session_id=session_id,
                )
            except TakeoverError as exc:
                status_map = {
                    "TICKET_OWNER_MISMATCH": 403,
                    "TICKET_INVALID": 403,
                    "TICKET_EXPIRED": 410,
                    "TICKET_REVOKED": 410,
                }
                raise HTTPException(status_map.get(exc.code, 409), detail={"error": exc.code}) from None
            data["leaseId"] = lease.lease_id
            data["agentPaused"] = lease.agent_paused
        await observe_hub.revoke_session(
            session_id,
            reason="HUMAN_TAKEOVER",
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
        )
        return data

    @app.post("/v1/browser/sessions/{session_id}/takeover/authenticate")
    async def browser_takeover_authenticate(session_id: str, request: Request, s: S) -> dict[str, Any]:
        """Interactive Human Takeover login action executed strictly in HUMAN/PAUSED mode without LLM visibility."""
        config.require_untrusted_admission("api")
        if not is_uuid7(session_id):
            raise HTTPException(404)
        raw_body = await request.body()
        if len(raw_body) > 64 * 1024:
            raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
        try:
            parsed = fast_json_loads(raw_body) if raw_body else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(parsed, dict) or not isinstance(parsed.get("url"), str):
            raise HTTPException(422, detail={"error": "INVALID_TAKEOVER_REQUEST"})
        target_url = str(parsed["url"]).strip()
        try:
            u, scheme, req_host, req_port = _parse_http_origin_url(target_url)
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_TARGET_URL"}) from None
        if scheme == "http" and config.profile() == "production":
            raise HTTPException(422, detail={"error": "HTTPS_REQUIRED"})
        method = str(parsed.get("method") or "POST").upper()
        if method not in ("GET", "POST"):
            raise HTTPException(422, detail={"error": "INVALID_METHOD"})
        form_data = parsed.get("formData") or {}
        if not isinstance(form_data, dict):
            raise HTTPException(422, detail={"error": "INVALID_FORM_DATA"})
        encoded_pairs = [(str(k), str(v)) for k, v in form_data.items()]

        def load_session() -> tuple[str, str | None, str | None, str | None]:
            with get_db().tx(tenant=s.tenant_id) as c:
                row = c.execute(
                    "SELECT s.task_id, t.workspace_id, s.state, s.mode, s.current_url FROM agent.browser_sessions s"
                    " JOIN agent.tasks t ON t.tenant_id=s.tenant_id AND t.id=s.task_id"
                    " WHERE s.tenant_id=%s AND s.owner_user_id=%s AND s.id=%s AND s.closed_at IS NULL"
                    " AND agent.scope_active(%s,%s,t.workspace_id)",
                    (s.tenant_id, s.user_id, session_id, s.tenant_id, s.user_id),
                ).fetchone()
                if row is None:
                    return "NOT_FOUND", None, None, None
                if row["mode"] != "HUMAN" or row["state"] not in ("PAUSED", "NEEDS_LOGIN"):
                    return "CONFLICT", None, None, None
                cur = row.get("current_url")
                return "OK", str(row["task_id"]), str(row["workspace_id"]), (str(cur) if cur else None)

        flag, task_id, task_workspace_id, session_current_url = await asyncio.to_thread(load_session)
        if flag == "NOT_FOUND":
            raise HTTPException(404)
        if flag != "OK" or task_id is None or task_workspace_id is None:
            raise HTTPException(409, detail={"error": "TAKEOVER_NOT_ACTIVE"})

        req_url = target_url
        req_body: bytes | None = None
        req_headers: dict[str, str] = {}
        if method == "GET" and encoded_pairs:
            qs = urlencode(encoded_pairs)
            sep_q = f"{u.query}&{qs}" if u.query else qs
            req_url = urlunsplit((scheme, u.netloc, u.path or "/", sep_q, ""))
        elif method == "POST":
            req_body = urlencode(encoded_pairs).encode("utf-8")
            req_headers["Content-Type"] = "application/x-www-form-urlencoded"

        req_u = u
        req_scheme = scheme

        verify_url_raw = parsed.get("verifyUrl")
        if verify_url_raw is not None and not isinstance(verify_url_raw, str):
            raise HTTPException(422, detail={"error": "INVALID_TARGET_URL"})
        explicit_verify = isinstance(verify_url_raw, str) and bool(verify_url_raw.strip())
        verify_target: str | None = None
        if explicit_verify:
            candidate = str(verify_url_raw).strip()
            try:
                _, v_scheme, v_host, v_port = _parse_http_origin_url(candidate)
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_TARGET_URL"}) from None
            if req_scheme == "https" and v_scheme != "https":
                raise HTTPException(422, detail={"error": "VERIFY_URL_DOWNGRADE"})
            if (v_scheme, v_host, v_port) != (req_scheme, req_host, req_port):
                raise HTTPException(422, detail={"error": "VERIFY_URL_ORIGIN_MISMATCH"})
            verify_target = candidate
        elif isinstance(session_current_url, str) and session_current_url.startswith(("http://", "https://")):
            try:
                vu, v_scheme, v_host, v_port = _parse_http_origin_url(session_current_url)
            except ValueError:
                vu = None
                v_scheme = v_host = ""
                v_port = 0
            if (
                vu is not None
                and (v_scheme, v_host, v_port) == (req_scheme, req_host, req_port)
                and (not (req_scheme == "https" and v_scheme != "https"))
                and (vu.path or "/") != (req_u.path or "/")
            ):
                verify_target = session_current_url

        expected_marker_raw = parsed.get("verifyContains")
        expected_marker = (
            expected_marker_raw.strip()
            if isinstance(expected_marker_raw, str) and 0 < len(expected_marker_raw.strip()) <= 256
            else None
        )

        async def _execute_takeover_http(
            url_str: str, req_meth: str, hdrs: dict[str, str], body_bytes: bytes | None
        ) -> tuple[int, list[str], str]:
            if takeover_http_fn is not None:
                return await takeover_http_fn(url_str, req_meth, hdrs, body_bytes)
            import ipaddress
            import socket

            import httpx

            try:
                pu, p_scheme, p_host, target_port = _parse_http_origin_url(url_str)
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_TARGET_URL"}) from None
            if p_scheme == "http" and config.profile() == "production":
                raise HTTPException(422, detail={"error": "HTTPS_REQUIRED"})
            hosts_cfg = (
                allowed_web_hosts
                if allowed_web_hosts is not None
                else frozenset(
                    h.strip().lower()
                    for h in os.environ.get("AIAGENT_BROWSER_ALLOWED_WEB_HOSTS", "").split(",")
                    if h.strip()
                )
            )
            if (hosts_cfg or config.profile() == "production") and "*" not in hosts_cfg and p_host not in hosts_cfg:
                raise HTTPException(403, detail={"error": "EGRESS_DENIED"})

            allow_priv = (
                {x.strip() for x in os.environ.get("AIAGENT_WEB_FETCH_ALLOW_PRIVATE", "").split(",") if x.strip()}
                if config.profile() != "production"
                else set()
            )
            try:
                lit_ip = ipaddress.ip_address(p_host)
            except ValueError:
                lit_ip = None
            if lit_ip is not None and not lit_ip.is_global and str(lit_ip) not in allow_priv:
                raise HTTPException(422, detail={"error": "EGRESS_DENIED"})

            proxy_url = egress_proxy if egress_proxy is not None else os.environ.get("AIAGENT_EGRESS_PROXY")
            sentinel_endpoint = os.environ.get("AIAGENT_SENTINEL_ENDPOINT")
            sentinel_rpc_key = config.secret("AIAGENT_API_SENTINEL_RPC_KEY", required=False)
            has_sentinel_rpc = bool(sentinel_endpoint and sentinel_rpc_key is not None)
            if config.profile() == "production" and (not proxy_url or (sentinel is None and not has_sentinel_rpc)):
                raise HTTPException(503, detail={"error": "EGRESS_PROXY_REQUIRED"})

            default_p = 443 if p_scheme == "https" else 80
            host_net = f"[{p_host}]" if ":" in p_host else p_host
            host_hdr = host_net if target_port == default_p else f"{host_net}:{target_port}"

            if proxy_url:
                target_path = (pu.path or "/") + (f"?{pu.query}" if pu.query else "")
                body_sha = sha256(body_bytes or b"").hexdigest()
                if sentinel is not None:
                    if not hasattr(sentinel, "authorize_human_takeover"):
                        raise HTTPException(503, detail={"error": "SENTINEL_REQUIRED"})
                    try:
                        ht_permit = await asyncio.to_thread(
                            sentinel.authorize_human_takeover,
                            s.tenant_id,
                            s.user_id,
                            task_workspace_id,
                            session_id,
                            SimpleNamespace(scheme=p_scheme, host=p_host, port=target_port, method=req_meth),
                            target_path=target_path,
                            body_sha256=body_sha,
                        )
                    except RpcError as exc:
                        raise HTTPException(403, detail={"error": f"sentinel:{exc.code}"}) from None
                elif has_sentinel_rpc:
                    from aiagent_core.rpc import RpcClient

                    assert sentinel_endpoint is not None and sentinel_rpc_key is not None
                    rpc_cli = RpcClient(sentinel_endpoint, "api", bytes.fromhex(sentinel_rpc_key.reveal()))
                    try:
                        rpc_res = await rpc_cli.call(
                            "sentinel.authorize_human_takeover",
                            {
                                "tenantId": s.tenant_id,
                                "userId": s.user_id,
                                "workspaceId": task_workspace_id,
                                "sessionId": session_id,
                                "scheme": p_scheme,
                                "host": p_host,
                                "port": target_port,
                                "method": req_meth,
                                "targetPath": target_path,
                                "bodySha256": body_sha,
                            },
                        )
                    except RpcError as exc:
                        status_err = 503 if exc.code in ("SENTINEL_UNAVAILABLE", "CONNECTION_FAILED") else 403
                        raise HTTPException(status_err, detail={"error": f"sentinel:{exc.code}"}) from None
                    except Exception:
                        raise HTTPException(503, detail={"error": "SENTINEL_UNAVAILABLE"}) from None
                    ht_permit = str(rpc_res["permit"])
                else:
                    raise HTTPException(503, detail={"error": "SENTINEL_REQUIRED"})
                return await _takeover_via_forward_proxy(
                    proxy_url,
                    method=req_meth,
                    target_url=url_str,
                    host_header=host_hdr,
                    permit=ht_permit,
                    headers=hdrs,
                    body=body_bytes,
                )

            if takeover_resolver is not None:
                raw_addrs = await takeover_resolver(p_host, target_port)
            else:
                try:
                    infos = await asyncio.to_thread(socket.getaddrinfo, p_host, target_port, type=socket.SOCK_STREAM)
                    raw_addrs = [str(sa[0]).split("%", 1)[0] for *_, sa in infos]
                except OSError:
                    raise HTTPException(422, detail={"error": "EGRESS_DENIED"}) from None
            if not raw_addrs:
                raise HTTPException(422, detail={"error": "EGRESS_DENIED"})
            for addr in raw_addrs:
                ip_obj = ipaddress.ip_address(addr.split("%", 1)[0])
                if not ip_obj.is_global and str(ip_obj) not in allow_priv:
                    raise HTTPException(422, detail={"error": "EGRESS_DENIED"})
            vetted_ip = raw_addrs[0]
            ip_host = f"[{vetted_ip}]" if ":" in vetted_ip else vetted_ip
            pq = (pu.path or "/") + (f"?{pu.query}" if pu.query else "")
            pinned_url = f"{p_scheme}://{ip_host}:{target_port}{pq}"
            pinned_hdrs = {**hdrs, "Host": host_hdr}
            ext = {"sni_hostname": p_host} if p_scheme == "https" else {}
            async with httpx.AsyncClient(
                proxy=None, timeout=15.0, trust_env=False, verify=takeover_verify_ssl, follow_redirects=False
            ) as cli:
                resp = await cli.request(req_meth, pinned_url, headers=pinned_hdrs, content=body_bytes, extensions=ext)
                return resp.status_code, list(resp.headers.get_list("set-cookie")), resp.text

        status_code, set_cookies, resp_text = await _execute_takeover_http(req_url, method, req_headers, req_body)
        cookie_records = _parse_set_cookie_records(req_url, set_cookies)

        if not _takeover_authenticated_page(status_code, resp_text):
            auth_status = "FAILED"
            authenticated = False
        elif verify_target is not None:
            cookie_hdr = _matching_cookie_header(cookie_records, verify_target)
            if not cookie_hdr:
                auth_status = "UNVERIFIED"
                authenticated = False
            else:
                # Baseline unauthenticated check proves the verify URL actually restricts unauthenticated access
                # (a public HTTP 200 page must not produce a false VERIFIED signal).
                u_status, _, u_text = await _execute_takeover_http(verify_target, "GET", {}, None)
                v_status, v_cookies_raw, v_text = await _execute_takeover_http(
                    verify_target, "GET", {"Cookie": cookie_hdr}, None
                )
                if v_cookies_raw:
                    merged = {c.dedup_key(): c for c in cookie_records}
                    for nc in _parse_set_cookie_records(verify_target, v_cookies_raw):
                        merged[nc.dedup_key()] = nc
                    cookie_records = list(merged.values())
                unauth_open = _takeover_authenticated_page(u_status, u_text)
                auth_open = _takeover_authenticated_page(v_status, v_text)
                if not auth_open or (expected_marker is not None and expected_marker not in v_text):
                    auth_status = "FAILED"
                    authenticated = False
                elif not unauth_open or (expected_marker is not None and expected_marker not in u_text):
                    auth_status = "VERIFIED"
                    authenticated = True
                else:
                    auth_status = "UNVERIFIED"
                    authenticated = False
        else:
            auth_status = "UNVERIFIED"
            authenticated = False

        import time as _time

        now_ts = _time.time()
        cookies = [
            rec.to_storage_cookie() for rec in cookie_records if rec.expires_at is None or rec.expires_at > now_ts
        ]
        new_storage = {"cookies": cookies, "origins": []}
        s_nonce, s_cipher, s_key_id, s_sha = _encrypt_browser_storage_state(
            storage_key_ring,
            new_storage,
            tenant_id=s.tenant_id,
            user_id=s.user_id,
            task_id=task_id,
            session_id=session_id,
        )
        redacted_obs = redact_secrets(resp_text)[:4096]
        obs_trunc = len(resp_text) > 4096

        def save_storage() -> bool:
            with get_db().tx(tenant=s.tenant_id) as c:
                row = c.execute(
                    "SELECT agent.browser_session_takeover_set_storage(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) AS ok",
                    (
                        s.tenant_id,
                        session_id,
                        s.user_id,
                        s_nonce,
                        s_cipher,
                        s_key_id,
                        s_sha,
                        redacted_obs,
                        obs_trunc,
                        verify_target if authenticated else None,
                    ),
                ).fetchone()
                return bool(row and row["ok"])

        if not await asyncio.to_thread(save_storage):
            raise HTTPException(409, detail={"error": "TAKEOVER_STATE_CONFLICT"})
        return {
            "schemaVersion": "1.0",
            "sessionId": session_id,
            "authenticated": authenticated,
            "authStatus": auth_status,
            "status": status_code,
            "cookieCount": len(cookies),
            "observation": redacted_obs,
        }

    @app.post("/v1/browser/sessions/{session_id}/takeover/complete")
    async def browser_takeover_complete(session_id: str, request: Request, s: S) -> dict[str, Any]:
        config.require_untrusted_admission("api")
        if not is_uuid7(session_id):
            raise HTTPException(404)
        supplied_storage: dict[str, Any] | None = None
        raw_body = await request.body()
        if raw_body:
            if len(raw_body) > 64 * 1024:
                raise HTTPException(413, detail={"error": "BODY_TOO_LARGE"})
            try:
                parsed = fast_json_loads(raw_body)
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
            if not isinstance(parsed, dict):
                raise HTTPException(422, detail={"error": "INVALID_JSON"})
            if "storageState" in parsed and parsed["storageState"] is not None:
                st = parsed["storageState"]
                if not isinstance(st, dict) or not isinstance(st.get("cookies", []), list):
                    raise HTTPException(422, detail={"error": "INVALID_STORAGE_STATE"})
                supplied_storage = {"cookies": list(st.get("cookies", [])), "origins": list(st.get("origins", []))}

        def tx() -> tuple[str, dict[str, Any] | None]:
            with get_db().tx(tenant=s.tenant_id) as c:
                c.execute("SELECT pg_advisory_xact_lock(hashtext('takeover:' || %s))", (session_id,))
                exists = c.execute(
                    "SELECT state, task_id FROM agent.browser_sessions WHERE tenant_id=%s AND owner_user_id=%s AND id=%s FOR UPDATE",
                    (s.tenant_id, s.user_id, session_id),
                ).fetchone()
                if exists is None:
                    return "NOT_FOUND", None
                # R18-02: Serialize legacy takeover/complete with in-flight human inputs on the same PG authority
                inflight = c.execute(
                    "SELECT count(*) AS cnt FROM agent.browser_takeover_input_receipts r "
                    "JOIN agent.browser_takeover_leases l ON l.tenant_id=r.tenant_id AND l.lease_id=r.lease_id "
                    "WHERE r.tenant_id=%s AND r.session_id=%s AND l.revoked_at IS NULL "
                    "AND r.status IN ('SENDING', 'EXECUTING')",
                    (s.tenant_id, session_id),
                ).fetchone()
                if inflight is not None and int(inflight["cnt"]) > 0:
                    c.execute(
                        "UPDATE agent.browser_takeover_leases SET control_state='HANDBACK_PENDING' "
                        "WHERE tenant_id=%s AND session_id=%s AND revoked_at IS NULL",
                        (s.tenant_id, session_id),
                    )
                    return "IN_FLIGHT", None
                c.execute(
                    "UPDATE agent.browser_takeover_leases "
                    "SET control_state='AGENT', revoked_at=COALESCE(revoked_at, now()) "
                    "WHERE tenant_id=%s AND session_id=%s AND revoked_at IS NULL",
                    (s.tenant_id, session_id),
                )
                if supplied_storage is not None:
                    s_nonce, s_cipher, s_key_id, s_sha = _encrypt_browser_storage_state(
                        storage_key_ring,
                        supplied_storage,
                        tenant_id=s.tenant_id,
                        user_id=s.user_id,
                        task_id=str(exists["task_id"]),
                        session_id=session_id,
                    )
                    stored = c.execute(
                        "SELECT agent.browser_session_takeover_set_storage(%s,%s,%s,%s,%s,%s,%s,NULL,false,NULL) AS ok",
                        (s.tenant_id, session_id, s.user_id, s_nonce, s_cipher, s_key_id, s_sha),
                    ).fetchone()
                    if not (stored and stored["ok"]):
                        return "CONFLICT", None
                row = c.execute(
                    "SELECT generation, goal_revision, lease_epoch, state, mode"
                    " FROM agent.browser_session_takeover_complete(%s,%s,%s)",
                    (s.tenant_id, session_id, s.user_id),
                ).fetchone()
                if row is None:
                    return "CONFLICT", None
                return "OK", {
                    "schemaVersion": "1.0",
                    "sessionId": session_id,
                    "generation": int(row["generation"]),
                    "goalRevision": str(row["goal_revision"]),
                    "leaseEpoch": str(row["lease_epoch"]),
                    "state": str(row["state"]),
                    "mode": str(row["mode"]),
                }

        status_flag, data = await asyncio.to_thread(tx)
        if status_flag == "NOT_FOUND":
            raise HTTPException(404)
        if status_flag == "IN_FLIGHT":
            raise HTTPException(409, detail={"error": "TAKEOVER_INPUT_IN_FLIGHT"})
        if status_flag == "CONFLICT" or data is None:
            raise HTTPException(409, detail={"error": "TAKEOVER_COMPLETE_CONFLICT"})
        if observe_hub.takeover_manager.get_active_lease(session_id) is not None:
            with contextlib.suppress(Exception):
                observe_hub.takeover_manager.handback(
                    tenant_id=s.tenant_id,
                    owner_id=s.user_id,
                    workspace_id=s.workspace_id,
                    session_id=session_id,
                    storage_state_attached=(supplied_storage is not None),
                )
        await observe_hub.reattach_session(
            session_id,
            session_generation=int(data["generation"]),
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
        )
        return data

    @app.post("/v1/browser/sessions/{session_id}/takeover/abort")
    async def browser_takeover_abort(session_id: str, s: S) -> dict[str, Any]:
        if not is_uuid7(session_id):
            raise HTTPException(404)

        def tx() -> tuple[str, bool]:
            with get_db().tx(tenant=s.tenant_id) as c:
                c.execute("SELECT pg_advisory_xact_lock(hashtext('takeover:' || %s))", (session_id,))
                exists = c.execute(
                    "SELECT id FROM agent.browser_sessions WHERE tenant_id=%s AND owner_user_id=%s AND id=%s FOR UPDATE",
                    (s.tenant_id, s.user_id, session_id),
                ).fetchone()
                if exists is None:
                    return "NOT_FOUND", False
                c.execute(
                    "UPDATE agent.browser_takeover_leases "
                    "SET control_state='REVOKED', revoked_at=COALESCE(revoked_at, now()) "
                    "WHERE tenant_id=%s AND session_id=%s AND revoked_at IS NULL",
                    (s.tenant_id, session_id),
                )
                c.execute(
                    "UPDATE agent.browser_takeover_tickets "
                    "SET revoked_at=COALESCE(revoked_at, now()) "
                    "WHERE tenant_id=%s AND session_id=%s AND revoked_at IS NULL",
                    (s.tenant_id, session_id),
                )
                res = c.execute(
                    "SELECT agent.browser_session_takeover_abort(%s,%s,%s) AS ok",
                    (s.tenant_id, session_id, s.user_id),
                ).fetchone()
                return ("OK", True) if (res and res["ok"]) else ("CONFLICT", False)

        status_flag, _ = await asyncio.to_thread(tx)
        if status_flag == "NOT_FOUND":
            raise HTTPException(404)
        if status_flag == "CONFLICT":
            raise HTTPException(409, detail={"error": "SESSION_ALREADY_CLOSED"})
        await observe_hub.revoke_session(
            session_id,
            reason="TAKEOVER_ABORTED",
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
        )
        return {"schemaVersion": "1.0", "sessionId": session_id, "state": "CLOSED"}

    @app.get("/v1/campaigns")
    async def list_campaigns(s: S, limit: int = 50) -> dict[str, Any]:
        bounded = max(1, min(limit, 200))

        def q() -> list[dict[str, Any]]:
            with get_db().tx(tenant=s.tenant_id) as c:
                rows = c.execute(
                    "SELECT id, state, control_version, goal_revision, updated_at"
                    " FROM agent.automation_campaigns"
                    " WHERE tenant_id=%s AND owner_user_id=%s ORDER BY created_at DESC LIMIT %s",
                    (s.tenant_id, s.user_id, bounded),
                ).fetchall()
                return [
                    {
                        "id": str(r["id"]),
                        "state": str(r["state"]),
                        "controlVersion": int(r["control_version"]),
                        "goalRevision": str(r["goal_revision"]),
                        "updatedAt": r["updated_at"].isoformat(),
                    }
                    for r in rows
                ]

        return {"schemaVersion": "1.0", "items": await asyncio.to_thread(q)}

    @app.get("/v1/watches")
    async def list_watches(s: S, limit: int = 50) -> dict[str, Any]:
        bounded = max(1, min(limit, 200))
        eval_now = datetime.now(UTC)

        def q() -> list[dict[str, Any]]:
            with get_db().tx(tenant=s.tenant_id) as c:
                rows = c.execute(
                    "SELECT watch_id, timezone_id, local_hour, local_minute, start_utc, max_occurrences,"
                    " revision, active, created_at, target_url, source_config_json, extraction_spec_json,"
                    " change_policy_json, notification_binding_ids_json, profile_code, auto_dispatch_enabled"
                    " FROM agent.automation_watches"
                    " WHERE tenant_id=%s AND owner_user_id=%s ORDER BY created_at DESC LIMIT %s",
                    (s.tenant_id, s.user_id, bounded),
                ).fetchall()
                out: list[dict[str, Any]] = []
                for r in rows:
                    src_cfg = dict(r.get("source_config_json") or {})
                    lifecycle = str(src_cfg.get("lifecycleState") or ("active" if bool(r["active"]) else "paused"))
                    exp_dt = (
                        parse_utc_iso(str(src_cfg["expiresAt"]), field_name="expiresAt")
                        if src_cfg.get("expiresAt")
                        else None
                    )
                    iv_raw = src_cfg.get("intervalMinutes")
                    iv_m = int(iv_raw) if isinstance(iv_raw, int) and not isinstance(iv_raw, bool) else None
                    nxt_iso: str | None = None
                    if bool(r["active"]) and r.get("start_utc") is not None:
                        dw = DailyWatch(
                            watch_id=str(r["watch_id"]),
                            tenant_id=s.tenant_id,
                            revision=int(r["revision"]),
                            timezone_id=str(r["timezone_id"]),
                            local_hour=int(r.get("local_hour", 9)),
                            local_minute=int(r.get("local_minute", 0)),
                            start_utc=r["start_utc"].isoformat().replace("+00:00", "Z"),
                            max_occurrences=int(r["max_occurrences"]),
                        )
                        nxt = next_watch_run(dw, eval_now, interval_minutes=iv_m, expires_at=exp_dt)
                        nxt_iso = nxt.isoformat() if nxt else None
                    out.append(
                        {
                            "watchId": str(r["watch_id"]),
                            "timezoneId": str(r["timezone_id"]),
                            "localHour": int(r.get("local_hour", 9)),
                            "localMinute": int(r.get("local_minute", 0)),
                            "maxOccurrences": int(r["max_occurrences"]),
                            "revision": int(r["revision"]),
                            "active": bool(r["active"]),
                            "lifecycleState": lifecycle,
                            "createdAt": r["created_at"].isoformat(),
                            "nextRunUtc": nxt_iso,
                            "targetUrl": redact_source_url(r.get("target_url")),
                            "sourceConfig": src_cfg,
                            "extractionSpec": dict(r.get("extraction_spec_json") or {}),
                            "changePolicy": dict(r.get("change_policy_json") or {}),
                            "notificationBindingIds": [str(x) for x in (r.get("notification_binding_ids_json") or [])],
                            "profileCode": str(r.get("profile_code") or "default"),
                            "autoDispatchEnabled": bool(r.get("auto_dispatch_enabled", False)),
                        }
                    )
                return out

        return {"schemaVersion": "1.0", "items": await asyncio.to_thread(q)}

    @app.get("/v1/campaigns/{campaign_id}")
    async def get_campaign(campaign_id: str, s: S) -> dict[str, Any]:
        def q() -> dict[str, Any] | None:
            with get_db().tx(tenant=s.tenant_id) as c:
                row = c.execute(
                    "SELECT state, control_version, goal_revision, campaign_json"
                    " FROM agent.automation_campaigns"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                    (s.tenant_id, campaign_id, s.user_id),
                ).fetchone()
                if row is None:
                    return None
                return {
                    "schemaVersion": "1.0",
                    "campaignId": campaign_id,
                    "state": str(row["state"]),
                    "controlVersion": int(row["control_version"]),
                    "goalRevision": str(row["goal_revision"]),
                    "campaign": dict(row["campaign_json"]),
                }

        out = await asyncio.to_thread(q)
        if out is None:
            raise HTTPException(404, "not found")
        return out

    @app.get("/v1/campaigns/{campaign_id}/events/stream")
    async def stream_campaign_events(campaign_id: str, s: S, after_seq: int = 0) -> StreamingResponse:
        def load() -> list[dict[str, Any]]:
            with get_db().tx(tenant=s.tenant_id) as c:
                row = c.execute(
                    "SELECT campaign_json FROM agent.automation_campaigns"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                    (s.tenant_id, campaign_id, s.user_id),
                ).fetchone()
                if row is None:
                    raise HTTPException(404, "not found")
                raw = dict(row["campaign_json"])
                return [ev for ev in raw.get("events", []) if int(ev.get("seq", 0)) > after_seq]

        events = await asyncio.to_thread(load)

        async def sse() -> AsyncIterator[str]:
            for ev in events:
                yield f"id: {ev['seq']}\nevent: campaign.{str(ev.get('reason', 'event')).lower()}\ndata: {fast_json_dumps(ev)}\n\n"

        return StreamingResponse(
            sse(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    # ------------------------------------------------------------------ Automation Write APIs (Campaign / Watch)
    def _campaign_controller(
        s: Scope, *, profile: str = "default"
    ) -> tuple[PostgresCampaignStore, PostgresQueueDispatch, CampaignController]:
        store = PostgresCampaignStore(
            get_db(), tenant_id=s.tenant_id, owner_user_id=s.user_id, workspace_id=s.workspace_id
        )
        queue = PostgresQueueDispatch(get_db(), owner_user_id=s.user_id, workspace_id=s.workspace_id, profile=profile)
        ctrl = CampaignController(store, SystemClock(), queue, DenyUntrustedVerification())
        return store, queue, ctrl

    @app.post("/v1/campaigns", status_code=201)
    async def create_campaign(request: Request, s: S) -> dict[str, Any]:
        from datetime import timedelta

        raw = await request.body()
        if len(raw) > 32 * 1024:
            raise HTTPException(413, "too large")
        try:
            body = fast_json_loads(raw) if raw else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(body, dict) or not isinstance(body.get("goalText"), str) or not body["goalText"].strip():
            raise HTTPException(422, detail={"error": "GOAL_TEXT_REQUIRED"})
        goal_text = body["goalText"].strip()[:2000]
        campaign_id = str(body.get("campaignId") or uuid7()).strip()
        if not campaign_id or len(campaign_id) > 128:
            raise HTTPException(422, detail={"error": "INVALID_CAMPAIGN_ID"})
        profile_val = str(body.get("profile") or "default").strip().lower()
        if profile_val not in ("default", "browser", "sandbox", "anthropic"):
            raise HTTPException(422, detail={"error": "INVALID_PROFILE"})
        try:
            max_cycles = int(body.get("maxCycles", 5))
            deadline_hours = int(body.get("deadlineHours", 24))
            max_cost = int(body.get("maxCostMicroUsd", 1_000_000))
            max_tokens = int(body.get("maxTokens", 50_000))
            max_tools = int(body.get("maxToolCalls", 50))
            cost_per = int(body.get("costPerCycle", 100_000))
            tokens_per = int(body.get("tokensPerCycle", 4096))
            tools_per = int(body.get("toolsPerCycle", 8))
        except (TypeError, ValueError):
            raise HTTPException(422, detail={"error": "INVALID_PLAN_NUMBERS"}) from None
        if not (1 <= max_cycles <= 100 and 1 <= deadline_hours <= 720):
            raise HTTPException(422, detail={"error": "INVALID_PLAN_BOUNDS"})
        first_item = str(body.get("firstWorkItemId") or "item-1").strip()[:120]
        if not first_item:
            raise HTTPException(422, detail={"error": "INVALID_WORK_ITEM"})
        deadline_utc = (datetime.now(UTC) + timedelta(hours=deadline_hours)).isoformat().replace("+00:00", "Z")

        def op() -> dict[str, Any]:
            store, queue, ctrl = _campaign_controller(s, profile=profile_val)
            try:
                plan = CampaignPlan(
                    campaign_id=campaign_id,
                    tenant_id=s.tenant_id,
                    goal_revision="1",
                    policy=StopPolicy(
                        max_cycles=max_cycles,
                        deadline_utc=deadline_utc,
                        max_cost_micro_usd=max_cost,
                        max_tokens=max_tokens,
                        max_tool_calls=max_tools,
                    ),
                    cost_per_cycle=cost_per,
                    tokens_per_cycle=tokens_per,
                    tools_per_cycle=tools_per,
                    goal_text=goal_text,
                )
                ctrl.create(plan, first_item)
                dispatched = ctrl.dispatch_pending(campaign_id)
                camp_obj = store.read(campaign_id)
                return {
                    "schemaVersion": "1.0",
                    "campaignId": campaign_id,
                    "state": str(camp_obj.state),
                    "controlVersion": camp_obj.control_version,
                    "goalRevision": str(camp_obj.plan.goal_revision),
                    "dispatched": dispatched,
                    "createdRuns": queue.created_runs,
                }
            except Rejected as exc:
                raise _campaign_http_error(exc) from None
            except ValueError as exc:
                raise HTTPException(422, detail={"error": str(exc)}) from None

        return await asyncio.to_thread(op)

    @app.post("/v1/campaigns/{campaign_id}/{action}")
    async def control_campaign(campaign_id: str, action: str, request: Request, s: S) -> dict[str, Any]:
        action_norm = action.strip().lower()
        if action_norm not in ("pause", "resume", "stop", "revoke", "steer"):
            raise HTTPException(404)
        raw = await request.body()
        if len(raw) > 16 * 1024:
            raise HTTPException(413, "too large")
        try:
            body = fast_json_loads(raw) if raw else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(body, dict) or body.get("expectedControlVersion") is None:
            raise HTTPException(422, detail={"error": "EXPECTED_CONTROL_VERSION_REQUIRED"})
        try:
            expected_cv = int(body["expectedControlVersion"])
        except (TypeError, ValueError):
            raise HTTPException(422, detail={"error": "INVALID_CONTROL_VERSION"}) from None

        def op() -> dict[str, Any]:
            store, _, ctrl = _campaign_controller(s)
            try:
                if action_norm == "steer":
                    new_rev = str(body.get("newGoalRevision") or "").strip()
                    new_text = body.get("newGoalText")
                    if new_text is not None and not isinstance(new_text, str):
                        raise HTTPException(422, detail={"error": "INVALID_GOAL_TEXT"})
                    cv = ctrl.steer(
                        campaign_id,
                        new_goal_revision=new_rev,
                        expected_control_version=expected_cv,
                        new_goal_text=new_text.strip()[:2000] if isinstance(new_text, str) else None,
                    )
                    dispatched = ctrl.dispatch_pending(campaign_id)
                else:
                    cmd_id = str(body["commandId"]).strip() if isinstance(body.get("commandId"), str) else None
                    cv = ctrl.control(campaign_id, action_norm.upper(), expected_cv, cmd_id)
                    dispatched = ctrl.dispatch_pending(campaign_id) if action_norm == "resume" else 0
                camp_obj = store.read(campaign_id)
                return {
                    "schemaVersion": "1.0",
                    "campaignId": campaign_id,
                    "state": str(camp_obj.state),
                    "controlVersion": cv,
                    "goalRevision": str(camp_obj.plan.goal_revision),
                    "dispatched": dispatched,
                }
            except Rejected as exc:
                raise _campaign_http_error(exc) from None

        return await asyncio.to_thread(op)

    @app.post("/v1/watches", status_code=201)
    async def create_watch(request: Request, s: S) -> dict[str, Any]:
        raw = await request.body()
        if len(raw) > 16 * 1024:
            raise HTTPException(413, "too large")
        try:
            body = fast_json_loads(raw) if raw else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(body, dict):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
        watch_id = str(body.get("watchId") or uuid7()).strip()
        tz_id = str(body.get("timezoneId") or "UTC").strip()
        start_utc = str(body.get("startUtc") or datetime.now(UTC).isoformat().replace("+00:00", "Z")).strip()
        try:
            max_occ = int(body.get("maxOccurrences", 5))
            revision = int(body.get("revision", 1))
            local_hour = int(body.get("localHour", 9))
            local_minute = int(body.get("localMinute", 0))
        except (TypeError, ValueError):
            raise HTTPException(422, detail={"error": "INVALID_WATCH_NUMBERS"}) from None

        target_url_raw = body.get("targetUrl")
        target_url: str | None = None
        if target_url_raw is not None and str(target_url_raw).strip():
            try:
                _parse_http_origin_url(str(target_url_raw).strip())
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_TARGET_URL"}) from None
            target_url = str(target_url_raw).strip()
            if len(target_url) > 2048:
                raise HTTPException(422, detail={"error": "INVALID_TARGET_URL"})

        source_config = body.get("sourceConfig") if body.get("sourceConfig") is not None else {}
        extraction_spec = body.get("extractionSpec") if body.get("extractionSpec") is not None else {}
        change_policy_raw = body.get("changePolicy") if body.get("changePolicy") is not None else {}
        binding_ids_raw = body.get("notificationBindingIds") if body.get("notificationBindingIds") is not None else []
        if (
            not isinstance(source_config, dict)
            or not isinstance(extraction_spec, dict)
            or not isinstance(change_policy_raw, dict)
        ):
            raise HTTPException(422, detail={"error": "INVALID_WATCH_CONFIG"})
        if not isinstance(binding_ids_raw, list) or not all(
            isinstance(x, str) and is_uuid7(x.strip()) for x in binding_ids_raw
        ):
            raise HTTPException(422, detail={"error": "INVALID_BINDING_IDS"})
        binding_ids = [x.strip() for x in binding_ids_raw]
        if change_policy_raw:
            try:
                ChangePolicy.from_wire(change_policy_raw)
            except Exception:
                raise HTTPException(422, detail={"error": "INVALID_CHANGE_POLICY"}) from None
        profile_code = str(body.get("profileCode") or body.get("profile") or "default").strip()
        if profile_code not in ("default", "browser", "research", "sandbox"):
            raise HTTPException(422, detail={"error": "INVALID_WATCH_PROFILE"})
        auto_dispatch_enabled = _strict_optional_bool(body, "autoDispatchEnabled", default=False)
        merged_src_cfg = dict(source_config)
        for k in (
            "catchupPolicy",
            "maxCatchup",
            "graceSeconds",
            "intervalMinutes",
            "expiresAt",
            "quietStartHour",
            "quietEndHour",
            "naturalLanguageSpec",
            "conditionDescription",
            "consentGranted",
            "tokenBudget",
            "maxModelCalls",
            "maxToolCalls",
        ):
            if k in body and body[k] is not None and k not in merged_src_cfg:
                merged_src_cfg[k] = body[k]
        try:
            normalized_src_cfg = normalize_watch_source_config(
                merged_src_cfg,
                target_url=target_url,
                change_policy=change_policy_raw,
                binding_ids=binding_ids,
                auto_dispatch_enabled=auto_dispatch_enabled,
            )
        except Rejected as exc:
            raise HTTPException(422, detail={"error": str(exc)}) from None

        def op() -> dict[str, Any]:
            from psycopg.types.json import Jsonb

            try:
                watch = DailyWatch(
                    watch_id=watch_id,
                    tenant_id=s.tenant_id,
                    revision=revision,
                    timezone_id=tz_id,
                    local_hour=local_hour,
                    local_minute=local_minute,
                    start_utc=start_utc,
                    max_occurrences=max_occ,
                )
                PostgresWatchStore(get_db(), owner_user_id=s.user_id, workspace_id=s.workspace_id).register(watch)
                with get_db().tx(tenant=s.tenant_id) as c:
                    c.execute(
                        "UPDATE agent.automation_watches"
                        " SET local_hour=%s, local_minute=%s, active=true,"
                        " target_url=%s, source_config_json=%s, extraction_spec_json=%s,"
                        " change_policy_json=%s, notification_binding_ids_json=%s,"
                        " profile_code=%s, auto_dispatch_enabled=%s, updated_at=now()"
                        " WHERE tenant_id=%s AND watch_id=%s AND owner_user_id=%s",
                        (
                            watch.local_hour,
                            watch.local_minute,
                            target_url,
                            Jsonb(normalized_src_cfg),
                            Jsonb(extraction_spec),
                            Jsonb(change_policy_raw),
                            Jsonb(binding_ids),
                            profile_code,
                            auto_dispatch_enabled,
                            s.tenant_id,
                            watch.watch_id,
                            s.user_id,
                        ),
                    )
            except Rejected as exc:
                raise HTTPException(409, detail={"error": str(exc)}) from None
            except Exception as exc:
                raise HTTPException(422, detail={"error": f"INVALID_WATCH:{type(exc).__name__}"}) from None
            exp_dt = (
                parse_utc_iso(str(normalized_src_cfg["expiresAt"]), field_name="expiresAt")
                if normalized_src_cfg.get("expiresAt")
                else None
            )
            iv_raw = normalized_src_cfg.get("intervalMinutes")
            iv_m = int(iv_raw) if isinstance(iv_raw, int) and not isinstance(iv_raw, bool) else None
            nxt = next_watch_run(watch, datetime.now(UTC), interval_minutes=iv_m, expires_at=exp_dt)
            return {
                "schemaVersion": "1.0",
                "watchId": watch.watch_id,
                "timezoneId": watch.timezone_id,
                "localHour": watch.local_hour,
                "localMinute": watch.local_minute,
                "startUtc": watch.start_utc,
                "maxOccurrences": watch.max_occurrences,
                "revision": watch.revision,
                "active": True,
                "lifecycleState": "active",
                "nextRunUtc": nxt.isoformat() if nxt else None,
                "targetUrl": redact_source_url(target_url),
                "sourceConfig": normalized_src_cfg,
                "extractionSpec": extraction_spec,
                "changePolicy": change_policy_raw,
                "notificationBindingIds": binding_ids,
                "profileCode": profile_code,
                "autoDispatchEnabled": auto_dispatch_enabled,
            }

        return await asyncio.to_thread(op)

    def _watch_lifecycle_op(watch_id: str, s: S, action: str) -> dict[str, Any]:
        from psycopg.types.json import Jsonb

        with get_db().tx(tenant=s.tenant_id) as c:
            row = c.execute(
                "SELECT watch_id, timezone_id, local_hour, local_minute, start_utc, max_occurrences,"
                " revision, active, source_config_json"
                " FROM agent.automation_watches"
                " WHERE tenant_id=%s AND watch_id=%s AND owner_user_id=%s FOR UPDATE",
                (s.tenant_id, watch_id, s.user_id),
            ).fetchone()
            if row is None:
                raise HTTPException(404, detail={"error": "WATCH_NOT_FOUND"})
            src_cfg = dict(row.get("source_config_json") or {})
            cur_state = str(src_cfg.get("lifecycleState") or ("active" if bool(row["active"]) else "paused"))
            if cur_state == "retired" and action in ("pause", "resume"):
                raise HTTPException(409, detail={"error": "WATCH_RETIRED"})
            new_state = "paused" if action == "pause" else ("active" if action == "resume" else "retired")
            new_active = action == "resume"
            src_cfg["lifecycleState"] = new_state
            c.execute(
                "UPDATE agent.automation_watches"
                " SET active=%s, source_config_json=%s, updated_at=now()"
                " WHERE tenant_id=%s AND watch_id=%s AND owner_user_id=%s",
                (new_active, Jsonb(src_cfg), s.tenant_id, watch_id, s.user_id),
            )
            nxt_iso: str | None = None
            if new_active and row.get("start_utc") is not None:
                dw = DailyWatch(
                    watch_id=str(row["watch_id"]),
                    tenant_id=s.tenant_id,
                    revision=int(row["revision"]),
                    timezone_id=str(row["timezone_id"]),
                    local_hour=int(row.get("local_hour", 9)),
                    local_minute=int(row.get("local_minute", 0)),
                    start_utc=row["start_utc"].isoformat().replace("+00:00", "Z"),
                    max_occurrences=int(row["max_occurrences"]),
                )
                exp_dt = (
                    parse_utc_iso(str(src_cfg["expiresAt"]), field_name="expiresAt")
                    if src_cfg.get("expiresAt")
                    else None
                )
                iv_raw = src_cfg.get("intervalMinutes")
                iv_m = int(iv_raw) if isinstance(iv_raw, int) and not isinstance(iv_raw, bool) else None
                nxt = next_watch_run(dw, datetime.now(UTC), interval_minutes=iv_m, expires_at=exp_dt)
                nxt_iso = nxt.isoformat() if nxt else None
            return {
                "schemaVersion": "1.0",
                "watchId": watch_id,
                "active": new_active,
                "lifecycleState": new_state,
                "nextRunUtc": nxt_iso,
            }

    @app.post("/v1/watches/{watch_id}/pause")
    async def pause_watch(watch_id: str, s: S) -> dict[str, Any]:
        return await asyncio.to_thread(_watch_lifecycle_op, watch_id, s, "pause")

    @app.post("/v1/watches/{watch_id}/resume")
    async def resume_watch(watch_id: str, s: S) -> dict[str, Any]:
        return await asyncio.to_thread(_watch_lifecycle_op, watch_id, s, "resume")

    @app.post("/v1/watches/{watch_id}/retire")
    async def retire_watch(watch_id: str, s: S) -> dict[str, Any]:
        return await asyncio.to_thread(_watch_lifecycle_op, watch_id, s, "retire")

    @app.delete("/v1/watches/{watch_id}")
    async def deactivate_watch(watch_id: str, s: S) -> dict[str, Any]:
        return await asyncio.to_thread(_watch_lifecycle_op, watch_id, s, "retire")

    @app.post("/v1/watches/{watch_id}/trigger")
    async def trigger_watch(watch_id: str, request: Request, s: S) -> dict[str, Any]:
        raw = await request.body()
        try:
            body = fast_json_loads(raw) if raw else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(body, dict):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
        slot_iso = body.get("slotUtc")
        eval_now = notifications.utcnow()
        if "slotUtc" in body:
            if not isinstance(slot_iso, str) or not slot_iso.strip():
                raise HTTPException(422, detail={"error": "INVALID_SLOT_UTC"})
            try:
                slot_dt = datetime.fromisoformat(slot_iso.strip().replace("Z", "+00:00"))
                if slot_dt.tzinfo is None:
                    slot_dt = slot_dt.replace(tzinfo=UTC)
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_SLOT_UTC"}) from None
        else:
            slot_dt = eval_now

        raw_ev = body.get("evidenceUrls")
        if raw_ev is not None and not isinstance(raw_ev, list):
            raise HTTPException(422, detail={"error": "INVALID_EVIDENCE_URLS"})
        evidence_urls = [str(u) for u in (raw_ev or []) if isinstance(u, str)]
        title = str(body.get("title") or f"Watch {watch_id} triggered").strip()
        summary = str(body.get("summaryText") or f"Watch observation slot {slot_dt.isoformat()}").strip()
        priority = str(body.get("priority") or "standard")
        dry_run = _strict_optional_bool(body, "dryRun", default=False)
        dispatch_now = _strict_optional_bool(body, "dispatch", default=False)
        all_consented = _strict_optional_bool(body, "allConsentedBindings", default=False)

        explicit_bindings: list[str] = []
        if "bindingId" in body:
            if not isinstance(body.get("bindingId"), str) or not is_uuid7(str(body["bindingId"]).strip()):
                raise HTTPException(422, detail={"error": "INVALID_BINDING_ID"})
            explicit_bindings.append(str(body["bindingId"]).strip())
        if "bindingIds" in body:
            raw_bids = body["bindingIds"]
            if not isinstance(raw_bids, list):
                raise HTTPException(422, detail={"error": "INVALID_BINDING_IDS"})
            for item in raw_bids:
                if not isinstance(item, str) or not is_uuid7(item.strip()):
                    raise HTTPException(422, detail={"error": "INVALID_BINDING_ID"})
                bid_s = item.strip()
                if bid_s not in explicit_bindings:
                    explicit_bindings.append(bid_s)
        if not explicit_bindings and not all_consented:
            raise HTTPException(422, detail={"error": "BINDING_SELECTION_REQUIRED"})

        if dry_run:

            def dry_op() -> dict[str, Any]:
                with get_db().tx(tenant=s.tenant_id) as c:
                    wrow = c.execute(
                        "SELECT active FROM agent.automation_watches"
                        " WHERE tenant_id=%s AND watch_id=%s AND owner_user_id=%s",
                        (s.tenant_id, watch_id, s.user_id),
                    ).fetchone()
                if wrow is None:
                    raise HTTPException(404)
                if not wrow["active"]:
                    raise HTTPException(409, detail={"error": "WATCH_INACTIVE"})
                preview = notifications.preview_notification_dry_run(
                    get_db(),
                    tenant_id=s.tenant_id,
                    user_id=s.user_id,
                    workspace_id=s.workspace_id,
                    binding_ids=explicit_bindings or None,
                    all_consented_bindings=all_consented,
                    priority=priority,
                    now_utc=eval_now,
                )
                return {
                    "schemaVersion": "1.0",
                    "watchId": watch_id,
                    "dryRun": True,
                    "claimed": False,
                    "preview": preview,
                    "queuedNotifications": [],
                }

            return await asyncio.to_thread(dry_op)

        def op() -> dict[str, Any]:
            wstore = PostgresWatchStore(get_db(), owner_user_id=s.user_id, workspace_id=s.workspace_id)
            with get_db().tx(tenant=s.tenant_id) as c:
                wrow = c.execute(
                    "SELECT watch_id, timezone_id, local_hour, local_minute, start_utc, max_occurrences, revision, active"
                    " FROM agent.automation_watches"
                    " WHERE tenant_id=%s AND watch_id=%s AND owner_user_id=%s FOR UPDATE",
                    (s.tenant_id, watch_id, s.user_id),
                ).fetchone()
                if wrow is None:
                    raise HTTPException(404)
                if not wrow["active"]:
                    raise HTTPException(409, detail={"error": "WATCH_INACTIVE"})
                watch = DailyWatch(
                    watch_id=str(wrow["watch_id"]),
                    tenant_id=s.tenant_id,
                    revision=int(wrow["revision"]),
                    timezone_id=str(wrow.get("timezone_id") or "UTC"),
                    local_hour=int(wrow.get("local_hour", 9)),
                    local_minute=int(wrow.get("local_minute", 0)),
                    start_utc=wrow["start_utc"].isoformat().replace("+00:00", "Z"),
                    max_occurrences=int(wrow["max_occurrences"]),
                )
                claimed = wstore.claim_bounded_tx(c, watch, slot_dt)
                if not claimed:
                    return {
                        "schemaVersion": "1.0",
                        "watchId": watch_id,
                        "dryRun": False,
                        "claimed": False,
                        "queuedNotifications": [],
                    }
                if os.environ.get("AIAGENT_WATCH_FAULT") == "fail_after_claim":
                    raise RuntimeError("simulated crash after watch claim inside tx")
                target_bindings = list(explicit_bindings)
                if not target_bindings and all_consented:
                    brows = c.execute(
                        "SELECT id FROM agent.notification_bindings"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                        " AND consent_granted=true AND opted_out_at IS NULL AND revoked_at IS NULL",
                        (s.tenant_id, s.user_id, s.workspace_id),
                    ).fetchall()
                    target_bindings = [str(b["id"]) for b in brows]
                if not target_bindings:
                    raise notifications.NotificationError("NO_ACTIVE_BINDINGS", http_status=422)
                queued: list[dict[str, Any]] = []
                dedupe = f"watch:{s.tenant_id}:{watch_id}:r{watch.revision}:{slot_dt.isoformat()}"
                from aiagent_event_ingestion.notification_intelligence import (
                    NotificationIntent,
                    route_notification_tx,
                )

                for bid in target_bindings:
                    b_meta = c.execute(
                        "SELECT timezone_id, quiet_start_hour, quiet_end_hour FROM agent.notification_bindings"
                        " WHERE tenant_id = %s AND id = %s",
                        (s.tenant_id, bid),
                    ).fetchone()
                    b_tz = str(b_meta["timezone_id"]) if b_meta and b_meta.get("timezone_id") else "UTC"
                    b_qs = (
                        int(b_meta["quiet_start_hour"]) if b_meta and b_meta.get("quiet_start_hour") is not None else 0
                    )
                    b_qe = int(b_meta["quiet_end_hour"]) if b_meta and b_meta.get("quiet_end_hour") is not None else 0
                    routed = route_notification_tx(
                        c,
                        tenant_id=s.tenant_id,
                        owner_user_id=s.user_id,
                        workspace_id=s.workspace_id,
                        binding_id=bid,
                        destination_id=bid,
                        dedup_key=f"watch:{watch_id}:r{watch.revision}:{slot_dt.isoformat()}",
                        intent=(
                            NotificationIntent.REQUIRED_ALERT
                            if priority == "critical"
                            else NotificationIntent.OPPORTUNITY
                        ),
                        title=title,
                        body=summary,
                        timezone_id=b_tz,
                        quiet_start_hour=b_qs,
                        quiet_end_hour=b_qe,
                        user_required=(priority == "critical"),
                        source_kind="watch",
                        source_ref=watch_id,
                        evidence_urls=evidence_urls,
                        observed_at=slot_dt,
                        now_utc=eval_now,
                    )
                    if routed.get("deliveryStatus") == "REJECTED":
                        err_code = str(routed.get("errorCode") or "NOTIFICATION_REJECTED")
                        raise notifications.NotificationError(
                            err_code,
                            http_status=404 if err_code == "BINDING_NOT_FOUND" else 403,
                        )
                    if routed.get("action") == "defer_digest":
                        enq = notifications.enqueue_notification_tx(
                            c,
                            tenant_id=s.tenant_id,
                            user_id=s.user_id,
                            workspace_id=s.workspace_id,
                            binding_id=bid,
                            semantic_event_key=f"watch:{watch_id}:r{watch.revision}:{slot_dt.isoformat()}",
                            delivery_purpose="alert",
                            priority=priority,
                            source_kind="watch",
                            source_ref=watch_id,
                            title=title,
                            summary_text=summary,
                            evidence_urls=evidence_urls,
                            observed_at=slot_dt,
                            now_utc=eval_now,
                        )
                        c.execute(
                            "UPDATE agent.notification_digest_queue"
                            " SET flushed_at = now(), flushed_notification_id = %s::uuid"
                            " WHERE tenant_id = %s AND owner_user_id = %s AND dedup_key = %s AND flushed_at IS NULL",
                            (
                                enq["id"],
                                s.tenant_id,
                                s.user_id,
                                f"watch:{watch_id}:r{watch.revision}:{slot_dt.isoformat()}",
                            ),
                        )
                        queued.append(
                            {
                                "id": enq["id"],
                                "status": enq["status"],
                                "notBeforeAt": enq.get("notBeforeAt"),
                                "action": routed.get("action"),
                                "deduplicated": bool(enq.get("deduplicated") or routed.get("deduplicated", False)),
                            }
                        )
                    else:
                        queued.append(
                            {
                                "id": routed.get("enqueuedNotificationId"),
                                "status": routed.get("deliveryStatus") or routed.get("action"),
                                "notBeforeAt": eval_now.isoformat(),
                                "action": routed.get("action"),
                                "deduplicated": bool(
                                    routed.get("deduplicated", False)
                                    or routed.get("suppressionReason") == "duplicate_in_pg_outbox"
                                ),
                            }
                        )
                c.execute(
                    "UPDATE agent.automation_watch_slots SET status='SENT'"
                    " WHERE tenant_id=%s AND dedupe_key=%s AND status='PENDING'",
                    (s.tenant_id, dedupe),
                )
                return {
                    "schemaVersion": "1.0",
                    "watchId": watch_id,
                    "dryRun": False,
                    "claimed": True,
                    "queuedNotifications": queued,
                }

        res = await asyncio.to_thread(op)
        if res["claimed"] and dispatch_now:
            intent_ids = [str(q["id"]) for q in res["queuedNotifications"] if q.get("id")]
            if intent_ids:
                res["dispatch"] = await _notify_worker().run_once(
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    workspace_id=s.workspace_id,
                    intent_ids=intent_ids,
                    batch=max(1, len(intent_ids)),
                )
        return res

    # ------------------------------------------------------------------ Notification Bindings & Outbox APIs
    def _notify_worker() -> notifications.NotificationDeliveryWorker:
        return notifications.NotificationDeliveryWorker(
            get_db(),
            notification_key_ring,
            sentinel=sentinel,
            egress_proxy=egress_proxy,
            direct_send_fn=notify_direct_send_fn,
            allow_private_addrs=notify_allow_private,
            resolver=notify_resolver,
            verify_ssl=notify_verify_ssl,
            governor=governor,
        )

    @app.get("/v1/notifications/bindings")
    async def list_notification_bindings(s: S, limit: int = 50) -> dict[str, Any]:
        items = await asyncio.to_thread(
            notifications.list_bindings, get_db(), tenant_id=s.tenant_id, user_id=s.user_id, limit=limit
        )
        return {"schemaVersion": "1.0", "items": items}

    @app.post("/v1/notifications/bindings", status_code=201)
    async def create_notification_binding(request: Request, s: S) -> dict[str, Any]:
        raw = await request.body()
        if len(raw) > 16 * 1024:
            raise HTTPException(413, "too large")
        try:
            body = fast_json_loads(raw) if raw else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(body, dict) or not isinstance(body.get("destination"), dict):
            raise HTTPException(422, detail={"error": "INVALID_BINDING_REQUEST"})
        dest_raw = {str(k): str(v) for k, v in body["destination"].items()}
        consent_granted = _strict_optional_bool(body, "consentGranted", default=False)
        try:
            raw_qs = body.get("quietStartHour")
            raw_qe = body.get("quietEndHour")
            if isinstance(raw_qs, bool) or isinstance(raw_qe, bool):
                raise ValueError("bool is not valid hour")
            quiet_start = int(raw_qs) if raw_qs is not None else None
            quiet_end = int(raw_qe) if raw_qe is not None else None
        except (TypeError, ValueError):
            raise HTTPException(422, detail={"error": "INVALID_QUIET_HOURS"}) from None
        created = await asyncio.to_thread(
            notifications.create_binding,
            get_db(),
            notification_key_ring,
            tenant_id=s.tenant_id,
            user_id=s.user_id,
            workspace_id=s.workspace_id,
            channel=str(body.get("channel") or ""),
            label=str(body.get("label") or ""),
            destination=dest_raw,
            consent_granted=consent_granted,
            quiet_start_hour=quiet_start,
            quiet_end_hour=quiet_end,
            timezone_id=str(body.get("timezoneId") or "UTC"),
        )
        return {"schemaVersion": "1.0", "binding": created}

    @app.post("/v1/notifications/bindings/{binding_id}/consent")
    async def update_notification_consent(binding_id: str, request: Request, s: S) -> dict[str, Any]:
        if not is_uuid7(binding_id):
            raise HTTPException(404)
        raw = await request.body()
        try:
            body = fast_json_loads(raw) if raw else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(body, dict) or not isinstance(body.get("granted"), bool):
            raise HTTPException(422, detail={"error": "GRANTED_BOOLEAN_REQUIRED"})
        updated = await asyncio.to_thread(
            notifications.set_binding_consent,
            get_db(),
            tenant_id=s.tenant_id,
            user_id=s.user_id,
            binding_id=binding_id,
            granted=bool(body["granted"]),
        )
        if updated is None:
            raise HTTPException(404)
        return {"schemaVersion": "1.0", "binding": updated}

    @app.post("/v1/notifications/bindings/{binding_id}/opt-out")
    async def opt_out_notification_binding(binding_id: str, s: S) -> dict[str, Any]:
        if not is_uuid7(binding_id):
            raise HTTPException(404)
        updated = await asyncio.to_thread(
            notifications.opt_out_binding,
            get_db(),
            tenant_id=s.tenant_id,
            user_id=s.user_id,
            binding_id=binding_id,
            revoke=False,
        )
        if updated is None:
            raise HTTPException(404)
        return {"schemaVersion": "1.0", "binding": updated}

    @app.delete("/v1/notifications/bindings/{binding_id}")
    async def revoke_notification_binding(binding_id: str, s: S) -> dict[str, Any]:
        if not is_uuid7(binding_id):
            raise HTTPException(404)
        updated = await asyncio.to_thread(
            notifications.opt_out_binding,
            get_db(),
            tenant_id=s.tenant_id,
            user_id=s.user_id,
            binding_id=binding_id,
            revoke=True,
        )
        if updated is None:
            raise HTTPException(404)
        return {"schemaVersion": "1.0", "binding": updated}

    @app.get("/v1/notifications")
    async def list_user_notifications(s: S, limit: int = 50) -> dict[str, Any]:
        items = await asyncio.to_thread(
            notifications.list_notifications, get_db(), tenant_id=s.tenant_id, user_id=s.user_id, limit=limit
        )
        return {"schemaVersion": "1.0", "items": items}

    @app.post("/v1/notifications", status_code=201)
    async def create_user_notification(request: Request, s: S) -> dict[str, Any]:
        raw = await request.body()
        if len(raw) > 32 * 1024:
            raise HTTPException(413, "too large")
        try:
            body = fast_json_loads(raw) if raw else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(body, dict) or not is_uuid7(str(body.get("bindingId") or "")):
            raise HTTPException(422, detail={"error": "INVALID_BINDING_ID"})
        raw_ev = body.get("evidenceUrls")
        if raw_ev is not None and not isinstance(raw_ev, list):
            raise HTTPException(422, detail={"error": "INVALID_EVIDENCE_URLS"})
        obs_raw = body.get("observedAt")
        observed_dt: datetime | None = None
        if obs_raw is not None:
            if not isinstance(obs_raw, str) or not obs_raw.strip():
                raise HTTPException(422, detail={"error": "INVALID_OBSERVED_AT"})
            try:
                observed_dt = datetime.fromisoformat(obs_raw.strip().replace("Z", "+00:00"))
                if observed_dt.tzinfo is None:
                    observed_dt = observed_dt.replace(tzinfo=UTC)
            except ValueError:
                raise HTTPException(422, detail={"error": "INVALID_OBSERVED_AT"}) from None
        dry_run = _strict_optional_bool(body, "dryRun", default=False)
        dispatch_now = _strict_optional_bool(body, "dispatch", default=False)
        binding_id = str(body["bindingId"]).strip()
        priority = str(body.get("priority") or "standard")
        eval_now = notifications.utcnow()

        if dry_run:
            title_val = str(body.get("title") or "").strip()
            summary_val = str(body.get("summaryText") or "").strip()
            if not title_val or not summary_val:
                raise HTTPException(422, detail={"error": "INVALID_NOTIFICATION_CONTENT"})
            preview = await asyncio.to_thread(
                notifications.preview_notification_dry_run,
                get_db(),
                tenant_id=s.tenant_id,
                user_id=s.user_id,
                workspace_id=s.workspace_id,
                binding_ids=[binding_id],
                priority=priority,
                now_utc=eval_now,
            )
            return {
                "schemaVersion": "1.0",
                "dryRun": True,
                "preview": preview,
                "notification": None,
                "dispatch": None,
            }

        def tx_op() -> dict[str, Any]:
            from aiagent_event_ingestion.notification_intelligence import (
                NotificationIntent,
                route_notification_tx,
            )

            with get_db().tx(tenant=s.tenant_id) as c:
                purpose_str = str(body.get("deliveryPurpose") or "alert")
                b_meta = c.execute(
                    "SELECT timezone_id, quiet_start_hour, quiet_end_hour FROM agent.notification_bindings"
                    " WHERE tenant_id = %s AND id = %s",
                    (s.tenant_id, binding_id),
                ).fetchone()
                b_tz = str(b_meta["timezone_id"]) if b_meta and b_meta.get("timezone_id") else "UTC"
                b_qs = int(b_meta["quiet_start_hour"]) if b_meta and b_meta.get("quiet_start_hour") is not None else 0
                b_qe = int(b_meta["quiet_end_hour"]) if b_meta and b_meta.get("quiet_end_hour") is not None else 0
                sem_key = str(body.get("semanticEventKey") or f"manual:{uuid7()}")
                routed = route_notification_tx(
                    c,
                    tenant_id=s.tenant_id,
                    owner_user_id=s.user_id,
                    workspace_id=s.workspace_id,
                    binding_id=binding_id,
                    destination_id=binding_id,
                    dedup_key=sem_key,
                    intent=(
                        NotificationIntent.REQUIRED_ALERT if priority == "critical" else NotificationIntent.OPPORTUNITY
                    ),
                    title=str(body.get("title") or ""),
                    body=str(body.get("summaryText") or ""),
                    timezone_id=b_tz,
                    quiet_start_hour=b_qs,
                    quiet_end_hour=b_qe,
                    user_required=(priority == "critical"),
                    purpose=purpose_str,
                    source_kind=str(body.get("sourceKind") or "system"),
                    source_ref=str(body.get("sourceRef") or "manual"),
                    evidence_urls=[str(u) for u in (raw_ev or []) if isinstance(u, str)],
                    observed_at=observed_dt,
                    now_utc=eval_now,
                )
                if routed.get("deliveryStatus") == "REJECTED":
                    err_code = str(routed.get("errorCode") or "NOTIFICATION_REJECTED")
                    raise notifications.NotificationError(
                        err_code,
                        http_status=404 if err_code == "BINDING_NOT_FOUND" else 403,
                    )
                if routed.get("action") == "defer_digest":
                    enq = notifications.enqueue_notification_tx(
                        c,
                        tenant_id=s.tenant_id,
                        user_id=s.user_id,
                        workspace_id=s.workspace_id,
                        binding_id=binding_id,
                        semantic_event_key=sem_key,
                        delivery_purpose=purpose_str,
                        priority=priority,
                        source_kind=str(body.get("sourceKind") or "system"),
                        source_ref=str(body.get("sourceRef") or "manual"),
                        title=str(body.get("title") or ""),
                        summary_text=str(body.get("summaryText") or ""),
                        evidence_urls=[str(u) for u in (raw_ev or []) if isinstance(u, str)],
                        observed_at=observed_dt,
                        now_utc=eval_now,
                    )
                    c.execute(
                        "UPDATE agent.notification_digest_queue"
                        " SET flushed_at = now(), flushed_notification_id = %s::uuid"
                        " WHERE tenant_id = %s AND owner_user_id = %s AND dedup_key = %s AND flushed_at IS NULL",
                        (enq["id"], s.tenant_id, s.user_id, sem_key),
                    )
                    return {
                        "id": enq["id"],
                        "status": enq["status"],
                        "notBeforeAt": enq.get("notBeforeAt"),
                        "action": routed.get("action"),
                        "deduplicated": bool(enq.get("deduplicated") or routed.get("deduplicated", False)),
                    }
                return {
                    "id": routed.get("enqueuedNotificationId"),
                    "status": routed.get("deliveryStatus") or routed.get("action"),
                    "action": routed.get("action"),
                    "deduplicated": bool(
                        routed.get("deduplicated", False) or routed.get("suppressionReason") == "duplicate_in_pg_outbox"
                    ),
                }

        created = await asyncio.to_thread(tx_op)
        dispatch_res = (
            await _notify_worker().run_once(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=s.workspace_id,
                intent_ids=[str(created["id"])],
                batch=1,
            )
            if dispatch_now and created.get("id")
            else None
        )
        return {"schemaVersion": "1.0", "dryRun": False, "notification": created, "dispatch": dispatch_res}

    @app.post("/v1/notifications/dispatch")
    async def dispatch_user_notifications(request: Request, s: S, limit: int = 20) -> dict[str, Any]:
        config.require_untrusted_admission("api")
        raw = await request.body()
        if len(raw) > 8 * 1024:
            raise HTTPException(413, "too large")
        try:
            body = fast_json_loads(raw) if raw else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(body, dict):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
        dry_run = _strict_optional_bool(body, "dryRun", default=False)
        explicit_intent_ids: list[str] | None = None
        if "intentIds" in body:
            raw_ids = body["intentIds"]
            if not isinstance(raw_ids, list):
                raise HTTPException(422, detail={"error": "INVALID_INTENT_IDS"})
            seen_ids: set[str] = set()
            parsed_ids: list[str] = []
            for raw_id in raw_ids:
                if not isinstance(raw_id, str) or not is_uuid7(raw_id.strip()):
                    raise HTTPException(422, detail={"error": "INVALID_INTENT_IDS"})
                clean_id = raw_id.strip()
                if clean_id not in seen_ids:
                    seen_ids.add(clean_id)
                    parsed_ids.append(clean_id)
            explicit_intent_ids = parsed_ids
        bounded = max(1, min(limit, 50))
        if dry_run:
            preview = await asyncio.to_thread(
                notifications.preview_pending_dispatch,
                get_db(),
                tenant_id=s.tenant_id,
                user_id=s.user_id,
                workspace_id=s.workspace_id,
                limit=bounded,
            )
            return {"schemaVersion": "1.0", "dryRun": True, "preview": preview, "counts": None}
        eff_batch = max(1, len(explicit_intent_ids)) if explicit_intent_ids is not None else bounded
        counts = await _notify_worker().run_once(
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            workspace_id=s.workspace_id,
            intent_ids=explicit_intent_ids,
            batch=eff_batch,
        )
        return {"schemaVersion": "1.0", "dryRun": False, "counts": counts}

    @app.post("/v1/notifications/{notification_id}/read")
    async def mark_user_notification_read(notification_id: str, s: S) -> dict[str, Any]:
        if not is_uuid7(notification_id):
            raise HTTPException(404)
        updated = await asyncio.to_thread(
            notifications.mark_notification_read,
            get_db(),
            tenant_id=s.tenant_id,
            user_id=s.user_id,
            notification_id=notification_id,
        )
        return {"schemaVersion": "1.0", "notification": updated}

    @app.get("/v1/notifications/{notification_id}/attempts")
    async def list_user_notification_attempts(notification_id: str, s: S, limit: int = 20) -> dict[str, Any]:
        if not is_uuid7(notification_id):
            raise HTTPException(404)
        attempts = await asyncio.to_thread(
            notifications.list_notification_attempts,
            get_db(),
            tenant_id=s.tenant_id,
            user_id=s.user_id,
            notification_id=notification_id,
            limit=limit,
        )
        return {"schemaVersion": "1.0", "items": attempts}

    @app.post("/v1/notifications/{notification_id}/reconcile")
    async def reconcile_user_notification(notification_id: str, request: Request, s: S) -> dict[str, Any]:
        if not is_uuid7(notification_id):
            raise HTTPException(404)
        raw = await request.body()
        if len(raw) > 8 * 1024:
            raise HTTPException(413, "too large")
        try:
            body = fast_json_loads(raw) if raw else {}
        except ValueError:
            raise HTTPException(422, detail={"error": "INVALID_JSON"}) from None
        if not isinstance(body, dict):
            raise HTTPException(422, detail={"error": "INVALID_REQUEST"})
        resolution = str(body.get("resolution") or "").strip()
        confirm_resend = _strict_optional_bool(body, "confirmResend", default=False)
        dispatch_now = _strict_optional_bool(body, "dispatch", default=False)
        raw_approval = body.get("approvalId")
        if raw_approval is not None and (not isinstance(raw_approval, str) or not is_uuid7(raw_approval.strip())):
            raise HTTPException(422, detail={"error": "INVALID_APPROVAL_ID"})
        approval_id = raw_approval.strip() if isinstance(raw_approval, str) else None
        updated = await asyncio.to_thread(
            notifications.reconcile_unknown_notification,
            get_db(),
            tenant_id=s.tenant_id,
            user_id=s.user_id,
            workspace_id=s.workspace_id,
            notification_id=notification_id,
            resolution=resolution,
            provider_receipt_ref=(
                str(body["providerReceiptRef"]) if body.get("providerReceiptRef") is not None else None
            ),
            error_code=str(body["errorCode"]) if body.get("errorCode") is not None else None,
            confirm_resend=confirm_resend,
            approval_id=approval_id,
        )
        dispatch_res = (
            await _notify_worker().run_once(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=s.workspace_id,
                intent_ids=[notification_id],
                batch=1,
            )
            if (resolution == "resend" and dispatch_now)
            else None
        )
        return {"schemaVersion": "1.0", "notification": updated, "dispatch": dispatch_res}

    from .development_routes import register_development_routes
    from .event_routes import register_event_routes

    register_development_routes(
        app,
        get_db=get_db,
        scope_dep=scope,
        sentinel=sentinel,
        egress_proxy=egress_proxy,
        dev_github_client=dev_github_client,
        dev_debug_probe_fn=dev_debug_probe_fn,
        tool_gateway=tool_gateway,
    )
    register_event_routes(
        app,
        get_db=get_db,
        scope_dep=scope,
        event_ingestion_service=event_ingestion_service,
        worker_supervisor_getter=lambda: supervisor_box["event"],
    )

    from .connector_routes import register_connector_routes

    eff_connector_permit_issuer = connector_permit_issuer
    if (
        eff_connector_permit_issuer is None
        and eff_sentinel is not None
        and hasattr(eff_sentinel, "authorize_connector_control")
    ):
        from aiagent_gateways.sentinel_port import SentinelConnectorPermitIssuer

        eff_connector_permit_issuer = SentinelConnectorPermitIssuer(eff_sentinel)

    register_connector_routes(
        app,
        get_db=get_db,
        scope_dep=scope,
        egress_proxy=eff_egress_proxy,
        connector_service=connector_service,
        connector_transport=connector_transport,
        connector_permit_issuer=eff_connector_permit_issuer,
    )

    from aiagent_connectors.x_v2.composition import build_x_connector_bundle

    from .x_connector_routes import register_x_connector_routes

    class _LazyDbProxy:
        def __getattr__(self, name: str) -> Any:
            return getattr(get_db(), name)

    _x_v2_db_ref: Any = db if db is not None else _LazyDbProxy()
    _x_v2_permit_issuer: Any = eff_connector_permit_issuer

    _x_v2_bundle: Any = None
    _x_v2_init_error: str | None = None
    try:
        _x_v2_bundle = build_x_connector_bundle(
            profile=config.profile(),
            db=_x_v2_db_ref,
            egress_proxy_url=eff_egress_proxy,
            permit_issuer=_x_v2_permit_issuer,
            connector_service=connector_service,
            connector_transport=connector_transport,
        )
    except Exception as _x_exc:
        _x_v2_init_error = str(_x_exc)

    app.state.x_connector_bundle = _x_v2_bundle
    app.state.x_connector_init_error = _x_v2_init_error
    if _x_v2_bundle is not None:
        register_x_connector_routes(
            app,
            registry=_x_v2_bundle.registry,
            lifecycle=_x_v2_bundle.lifecycle,
            scope_dep=scope,
            get_db=get_db,
            permission_authority=_x_v2_bundle.permission_authority,
            monitor_service=_x_v2_bundle.monitor_service,
            diagnostics_fn=_x_v2_bundle.diagnostics,
        )
    else:

        @app.api_route("/v1/connectors/x/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
        async def _x_connector_unavailable(path: str) -> Any:
            raise HTTPException(
                status_code=503,
                detail={
                    "code": "CONNECTOR_VAULT_KEY_MISSING",
                    "message": _x_v2_init_error or "X Connector 2.0 failed closed during startup",
                },
            )

    from .change_routes import register_change_routes

    register_change_routes(app, get_db=get_db, scope_dep=scope)

    class _LazyConnectorStatusProvider:
        def list_marketplace_provider_summaries(self, conn_scope: Any) -> list[dict[str, Any]]:
            if connector_status_provider is not None:
                if hasattr(connector_status_provider, "list_marketplace_provider_summaries"):
                    return list(connector_status_provider.list_marketplace_provider_summaries(conn_scope))
                if hasattr(connector_status_provider, "list_providers"):
                    return list(connector_status_provider.list_providers(conn_scope))
            if connector_service is not None:
                if hasattr(connector_service, "list_marketplace_provider_summaries"):
                    return list(connector_service.list_marketplace_provider_summaries(conn_scope))
                return list(connector_service.list_providers(conn_scope))
            from aiagent_connectors.credentials import CredentialVaultCrypto
            from aiagent_connectors.dispatcher import ForwardProxyConnectorTransport
            from aiagent_connectors.service import (
                ConnectorService,
                connector_availability_decision,
            )
            from aiagent_connectors.store import PostgresConnectorStore

            if not connector_availability_decision(profile=config.profile())[0]:
                return []
            try:
                crypto = CredentialVaultCrypto.from_env(allow_ephemeral_test_key=(config.profile() == "test"))
                svc = ConnectorService(
                    store=PostgresConnectorStore(get_db()),
                    crypto=crypto,
                    transport=connector_transport or ForwardProxyConnectorTransport(proxy_url=egress_proxy),
                )
                if hasattr(svc, "list_marketplace_provider_summaries"):
                    return list(svc.list_marketplace_provider_summaries(conn_scope))
                return list(svc.list_providers(conn_scope))
            except Exception:
                return []

    from .marketplace_routes import register_marketplace_routes

    register_marketplace_routes(
        app,
        get_db=get_db,
        scope_dep=scope,
        sentinel=eff_sentinel,
        egress_proxy=eff_egress_proxy,
        marketplace_transport=marketplace_transport,
        skill_egress=skill_egress,
        skill_registry_factory=_skill_registry,
        mcp_registry_store=mcp_registry_store,
        job_store=marketplace_job_store,
        connector_status_provider=connector_status_provider or connector_service or _LazyConnectorStatusProvider(),
        allow_loopback_for_tests=allow_marketplace_loopback_for_tests,
    )

    # Always expose React-free static recovery page (/recovery)
    @app.get("/recovery", include_in_schema=False)
    async def static_recovery_page() -> HTMLResponse:
        return HTMLResponse(
            content=_STATIC_RECOVERY_HTML,
            media_type="text/html; charset=utf-8",
            headers={**_RUST_WEB_SECURITY_HEADERS, "Cache-Control": "no-store"},
        )

    # Default Rust/WASM Web UI serving on / (React UI retired in R10)
    if _rust_web_enabled_default(rust_web_enabled):
        resolved_rust_dist = _resolve_rust_web_dist_dir(rust_web_dist_dir, web_dist_dir)
        if resolved_rust_dist is not None:
            rust_dist_root = resolved_rust_dist.resolve()
            if (rust_dist_root / "index.html").is_file():
                html_headers = {**_RUST_WEB_SECURITY_HEADERS, "Cache-Control": "no-cache"}
                asset_headers = {**_RUST_WEB_SECURITY_HEADERS, "Cache-Control": "public, max-age=3600"}
                immutable_pkg_headers = {
                    **_RUST_WEB_SECURITY_HEADERS,
                    "Cache-Control": "public, max-age=3600, immutable",
                }

                def _serve_rust_asset(rel_path: str, *, immutable: bool = False) -> FileResponse:
                    if not rel_path or "\x00" in rel_path or ".." in Path(rel_path).parts:
                        raise HTTPException(404)
                    candidate = (rust_dist_root / rel_path).resolve()
                    if not candidate.is_relative_to(rust_dist_root) or not candidate.is_file():
                        raise HTTPException(404)
                    media_type = _RUST_WEB_MEDIA_TYPES.get(candidate.suffix.lower())
                    return FileResponse(
                        candidate,
                        media_type=media_type,
                        headers=immutable_pkg_headers if immutable else asset_headers,
                    )

                @app.get("/", include_in_schema=False)
                async def rust_web_root_index() -> FileResponse:
                    return FileResponse(
                        rust_dist_root / "index.html",
                        media_type="text/html; charset=utf-8",
                        headers=html_headers,
                    )

                @app.get("/app.css", include_in_schema=False)
                async def rust_web_root_css() -> FileResponse:
                    return _serve_rust_asset("app.css")

                @app.get("/bootstrap.mjs", include_in_schema=False)
                async def rust_web_root_bootstrap() -> FileResponse:
                    return _serve_rust_asset("bootstrap.mjs")

                @app.get("/fallback-nomodule.js", include_in_schema=False)
                async def rust_web_root_nomodule() -> FileResponse:
                    return _serve_rust_asset("fallback-nomodule.js")

                @app.get("/asset-manifest.json", include_in_schema=False)
                async def rust_web_asset_manifest() -> FileResponse:
                    resp = _serve_rust_asset("asset-manifest.json", immutable=False)
                    resp.headers["Cache-Control"] = "no-store"
                    return resp

                @app.get("/pkg/{asset_path:path}", include_in_schema=False)
                async def rust_web_root_pkg(asset_path: str) -> FileResponse:
                    return _serve_rust_asset(f"pkg/{asset_path}", immutable=True)

                @app.get("/rust-web", include_in_schema=False)
                @app.get("/rust-web/", include_in_schema=False)
                async def rust_web_legacy_redirect(request: Request) -> RedirectResponse:
                    qs = request.url.query
                    target = f"/?{qs}" if qs else "/"
                    return RedirectResponse(
                        url=target,
                        status_code=307,
                        headers=html_headers,
                    )

                @app.get("/rust-web/{asset_path:path}", include_in_schema=False)
                async def rust_web_legacy_assets(asset_path: str) -> FileResponse:
                    return _serve_rust_asset(asset_path)

    from aiagent_core.privacy_storage import resolve_privacy_storage_root

    privacy_storage_root = resolve_privacy_storage_root(
        profile=config.profile(),
        fallback_blob_root=multimodal_blob_root,
    )
    app.state.privacy_storage_root = privacy_storage_root

    from .privacy_routes import build_privacy_router

    app.include_router(
        build_privacy_router(
            get_db,
            scope,
            resource_governor=governor,
            blob_root=privacy_storage_root,
            require_storage_configured=(config.profile() == "production"),
        )
    )
    return app


def main() -> None:
    import uvicorn
    from aiagent_core.logging import register_secret, setup

    setup("api")
    config.require_isolation("api")
    resources.enforce_startup_feasibility("api")
    preview_attest = config.secret("AIAGENT_PREVIEW_ATTESTATION_KEY", required=False)
    if preview_attest is not None:
        register_secret(preview_attest.reveal())
    uvicorn.run(
        create_app(),
        host=os.environ.get("AIAGENT_API_HOST", "127.0.0.1"),
        port=config.env_int("AIAGENT_API_PORT", 8080),
        log_config=None,
        timeout_graceful_shutdown=20,
    )


if __name__ == "__main__":
    main()
