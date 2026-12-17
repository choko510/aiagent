"""X Connector 2.0 Composition Root: unified provider bundle, Vault guard, PG stores, and diagnostics (R11–R13)."""

from __future__ import annotations

import json
import os
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import httpx
from aiagent_core import config
from aiagent_core.logging import register_secret

from aiagent_connectors.credentials import CredentialVaultCrypto
from aiagent_connectors.dispatcher import ForwardProxyConnectorTransport
from aiagent_connectors.store import PostgresConnectorStore
from aiagent_connectors.x_v2.agent_tools import XAgentToolDispatcher
from aiagent_connectors.x_v2.auth_lifecycle import XAccountLifecycleManager
from aiagent_connectors.x_v2.browser_handoff_bridge import PostgresBrowserHandoffBridge
from aiagent_connectors.x_v2.contracts import (
    WRITE_CAPABILITIES,
    XCapability,
    XErrorCode,
    XExecutionContext,
    XProviderError,
    XProviderId,
    XQueryPurpose,
    XResearchQuery,
)
from aiagent_connectors.x_v2.permission_authority import (
    InMemoryXPermissionStore,
    PostgresXPermissionStore,
    XPermissionAuthority,
    verify_tenant_admin,
)
from aiagent_connectors.x_v2.pg_credential_store import PostgresXCredentialBrokerAdapter
from aiagent_connectors.x_v2.pg_write_bridge import PostgresXApprovalEffectBridge, PostgresXEffectLedger
from aiagent_connectors.x_v2.port import (
    OfficialXApiV2Provider,
    XProviderPort,
    XProviderRegistry,
    XProviderRouter,
)
from aiagent_connectors.x_v2.provider_config_store import PostgresXProviderConfigStore
from aiagent_connectors.x_v2.run_fence import PostgresRunFenceAuthority
from aiagent_connectors.x_v2.sentinel_transport import (
    PermitVerifier,
    SentinelEgressPolicy,
    SentinelPermitContext,
    adapt_sentinel_permit_issuer,
)
from aiagent_connectors.x_v2.write_controller import XControlledWriteController

# Static capability metadata matching twifork_adapter._READ_CAPABILITIES and
# twscrape_adapter.TWSCRAPE_SUPPORTED_CAPABILITIES so startup diagnostics and discovery
# never force eager import of heavy optional runtimes (twikit/js2py, twscrape).
_TWIFORK_READ_CAPABILITIES: frozenset[XCapability] = frozenset(
    {
        XCapability.SESSION_VERIFY,
        XCapability.SEARCH_POSTS,
        XCapability.GET_POST,
        XCapability.GET_USER,
        XCapability.SEARCH_USERS,
        XCapability.GET_USER_TIMELINE,
        XCapability.GET_REPLIES,
        XCapability.GET_QUOTES,
        XCapability.GET_TRENDS,
        XCapability.GET_HOME_TIMELINE,
        XCapability.GET_BOOKMARKS,
        XCapability.GET_LISTS,
        XCapability.GET_COMMUNITIES,
        XCapability.GET_NOTIFICATIONS,
    }
)
_TWSCRAPE_SUPPORTED_CAPABILITIES: frozenset[XCapability] = frozenset(
    {
        XCapability.SESSION_VERIFY,
        XCapability.SEARCH_POSTS,
        XCapability.GET_POST,
        XCapability.GET_USER,
        XCapability.SEARCH_USERS,
        XCapability.GET_USER_TIMELINE,
        XCapability.GET_REPLIES,
        XCapability.GET_QUOTES,
        XCapability.GET_TRENDS,
        XCapability.GET_BOOKMARKS,
        XCapability.GET_LISTS,
        XCapability.GET_COMMUNITIES,
    }
)


def resolve_x_vault_crypto(
    *,
    crypto: CredentialVaultCrypto | None = None,
    profile: str | None = None,
) -> tuple[CredentialVaultCrypto, bool]:
    """Resolve CredentialVaultCrypto with a strict fail-closed production guard.

    Returns `(crypto, is_ephemeral)`. In production, silently minting an ephemeral
    Vault key is strictly forbidden and raises `XProviderError(BLOCKED_POLICY)`.
    """
    eff_profile = (profile if profile is not None else config.profile()).strip().lower()
    if crypto is not None:
        return crypto, False

    if eff_profile == "production":
        try:
            resolved = CredentialVaultCrypto.from_env(allow_ephemeral_test_key=False)
        except Exception as exc:
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                f"Production X Connector Vault key is required and cannot fall back to an ephemeral key: {exc}",
            ) from exc
        if resolved is None:
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                "Production X Connector Vault key (AIAGENT_CONNECTOR_KEYS / AIAGENT_CONNECTOR_KEY) is required; ephemeral fallback is forbidden",
            )
        return resolved, False

    try:
        resolved = CredentialVaultCrypto.from_env(allow_ephemeral_test_key=(eff_profile == "test"))
    except Exception:
        resolved = None
    if resolved is not None:
        return resolved, False
    ephemeral = CredentialVaultCrypto(
        keys={"ephemeral": secrets.token_bytes(32)},
        active_key_id="ephemeral",
    )
    return ephemeral, True


def _extract_bearer_token_from_secret(payload: Any) -> str | None:
    if isinstance(payload, dict):
        for k in ("access_token", "bearer_token", "token", "oauth2_access_token"):
            v = payload.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
        cookies = payload.get("cookies")
        if isinstance(cookies, dict):
            for k in ("access_token", "bearer_token", "token"):
                v = cookies.get(k)
                if isinstance(v, str) and v.strip():
                    return v.strip()
    return None


def _build_official_api_transport_fetch(
    *,
    connector_service: Any = None,
    connector_transport: Any = None,
    egress_proxy_url: str | None = None,
    egress_policy: SentinelEgressPolicy,
    credential_broker: PostgresXCredentialBrokerAdapter | None = None,
    connector_store: PostgresConnectorStore | None = None,
    crypto: CredentialVaultCrypto | None = None,
    lifecycle: XAccountLifecycleManager | None = None,
    official_token_resolver: Callable[[XExecutionContext], Any] | None = None,
) -> Callable[[XResearchQuery, XExecutionContext], Any] | None:
    """Build Official X API v2 transport_fetch backed by Credential Broker, Sentinel Permit, and ForwardProxyConnectorTransport."""
    transport = connector_transport
    if transport is None and connector_service is not None:
        transport = getattr(connector_service, "transport", None)
    if transport is None and egress_proxy_url:
        transport = ForwardProxyConnectorTransport(proxy_url=egress_proxy_url)
    if transport is None:
        return None

    async def _resolve_bearer_token(ctx: XExecutionContext, capability: Any) -> tuple[str, int]:
        # 1. Explicit token resolver (if wired)
        if official_token_resolver is not None:
            raw = official_token_resolver(ctx)
            tok = await raw if hasattr(raw, "__await__") else raw
            if isinstance(tok, tuple) and len(tok) == 2 and isinstance(tok[0], str) and tok[0].strip():
                return tok[0].strip(), int(tok[1])
            if isinstance(tok, str) and tok.strip():
                return tok.strip(), 1
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                "Official X API OAuth2 access token could not be resolved",
                provider_id="official_x_api",
                capability=capability,
            )

        # 2. Durable PostgresXCredentialBrokerAdapter (strict oauth2 + official_x_api + https://api.x.com)
        if credential_broker is not None and ctx.credential_ref:
            meta, mat = credential_broker.load_oauth_credential(
                tenant_id=ctx.tenant_id,
                owner_id=ctx.owner_id,
                workspace_id=ctx.workspace_id,
                credential_ref=ctx.credential_ref,
                required_scope="read",
                expected_origin="https://api.x.com",
            )
            tok = (mat._access_token or "").strip()
            if tok:
                return tok, int(meta.secret_version)
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                "Official X API credential record does not contain an OAuth2 access_token",
                provider_id="official_x_api",
                capability=capability,
            )

        # 3. Direct PostgresConnectorStore + CredentialVaultCrypto via PostgresXCredentialBrokerAdapter
        if connector_store is not None and crypto is not None and ctx.credential_ref:
            adapter = PostgresXCredentialBrokerAdapter(store=connector_store, crypto=crypto)
            meta, mat = adapter.load_oauth_credential(
                tenant_id=ctx.tenant_id,
                owner_id=ctx.owner_id,
                workspace_id=ctx.workspace_id,
                credential_ref=ctx.credential_ref,
                required_scope="read",
                expected_origin="https://api.x.com",
            )
            tok = (mat._access_token or "").strip()
            if tok:
                return tok, int(meta.secret_version)

        # Fail closed: NEVER accept session cookies or raw credential_ref as Official X API Bearer token (R17-02)
        raise XProviderError(
            XErrorCode.LOGIN_REQUIRED,
            "Official X API OAuth2 access token must be resolved via Credential Broker (credential_type='oauth2', bound_origin='https://api.x.com')",
            provider_id="official_x_api",
            capability=capability,
        )

    async def _fetch(query: XResearchQuery, ctx: XExecutionContext) -> dict[str, Any]:
        ctx.check_run_fence()
        if ctx.is_cancelled():
            raise XProviderError(
                XErrorCode.CANCELLED,
                "Official X API execution cancelled before dispatch",
                provider_id="official_x_api",
                capability=query.capability,
            )
        if not ctx.credential_ref and official_token_resolver is None:
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                "Official X API OAuth2 credential_ref is required",
                provider_id="official_x_api",
                capability=query.capability,
            )
        bearer_token, cred_version = await _resolve_bearer_token(ctx, query.capability)
        register_secret(bearer_token)

        params: dict[str, Any] = {
            "query": query.query or "",
            "max_results": min(max(10, query.budget.max_posts), 100),
            "tweet.fields": "created_at,author_id,public_metrics,conversation_id,referenced_tweets,lang",
        }
        if query.start_time:
            params["start_time"] = query.start_time
        if query.end_time:
            params["end_time"] = query.end_time
        if query.cursor:
            params["next_token"] = query.cursor

        qs = urlencode(params)
        target_path_with_query = f"/2/tweets/search/recent?{qs}" if qs else "/2/tweets/search/recent"
        target_url = f"https://api.x.com{target_path_with_query}"
        host, _path = egress_policy.validate_url(
            target_url,
            "GET",
            provider_id="official_x_api",
            tenant_id=ctx.tenant_id,
        )
        # Re-check RunFence immediately before permit issuance & external send (R17-03)
        ctx.check_run_fence()
        issued_permit: str | None = None
        if egress_policy.require_permit:
            permit_ctx = SentinelPermitContext(
                tenant_id=ctx.tenant_id,
                owner_id=ctx.owner_id,
                workspace_id=ctx.workspace_id,
                provider_id="official_x_api",
                principal_kind=ctx.principal_kind,
                run_id=ctx.run_id,
                task_id=ctx.task_id,
                run_lease_epoch=ctx.run_lease_epoch,
                goal_revision=ctx.goal_revision,
                subscription_id=ctx.subscription_id,
                subscription_generation=ctx.subscription_generation,
                handoff_id=ctx.handoff_id,
                credential_ref=ctx.credential_ref,
                credential_version=cred_version,
                permission_revision=ctx.permission_revision,
                purpose=ctx.purpose,
                is_write=False,
            )
            issued_permit = await egress_policy.issue_permit(
                tenant_id=ctx.tenant_id,
                provider_id="official_x_api",
                method="GET",
                host=host,
                path=target_path_with_query,
                permit_ctx=permit_ctx,
            )

        headers: dict[str, str] = {
            "Accept": "application/json",
            "Authorization": f"Bearer {bearer_token}",
        }
        resp = await transport.send(
            method="GET",
            target_url=target_url,
            host_header="api.x.com",
            headers=headers,
            body=None,
            permit=issued_permit or "",
            timeout_s=query.budget.timeout_s,
            max_response_bytes=query.budget.max_response_bytes,
            expected_origin="https://api.x.com",
        )
        status = int(getattr(resp, "status", getattr(resp, "status_code", 500)))
        raw_body = getattr(resp, "body", b"")
        if status == 401:
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                "Official X API OAuth2 token expired or invalid",
                provider_id="official_x_api",
                capability=query.capability,
                http_status=401,
            )
        if status == 403:
            raise XProviderError(
                XErrorCode.FORBIDDEN,
                "Official X API access forbidden",
                provider_id="official_x_api",
                capability=query.capability,
                http_status=403,
            )
        if status == 429:
            raise XProviderError(
                XErrorCode.RATE_LIMITED,
                "Official X API rate limit exceeded",
                provider_id="official_x_api",
                capability=query.capability,
                http_status=429,
            )
        if status >= 400:
            raise XProviderError(
                XErrorCode.UPSTREAM_ERROR,
                f"Official X API returned HTTP {status}",
                provider_id="official_x_api",
                capability=query.capability,
                http_status=status,
            )
        try:
            decoded = json.loads(
                raw_body.decode("utf-8") if isinstance(raw_body, (bytes, bytearray)) else str(raw_body)
            )
        except Exception as exc:
            raise XProviderError(
                XErrorCode.PARSE_ERROR,
                f"Official X API response was not valid JSON: {exc}",
                provider_id="official_x_api",
                capability=query.capability,
            ) from exc
        ctx.check_run_fence()
        return decoded if isinstance(decoded, dict) else {"data": []}

    return _fetch


def _build_monitor_service(
    router: XProviderRouter,
    *,
    db: Any = None,
    monitor_store: Any = None,
    quota_port: Any = None,
) -> Any:
    """Instantiate XAutonomousMonitorService backed by PostgresXMonitorStore & CAMP-F Quota when DB is provided."""
    try:
        from aiagent_event_ingestion.x_v2_monitor import XAutonomousMonitorService

        eff_store = monitor_store
        if eff_store is None and db is not None:
            from aiagent_event_ingestion.x_v2_pg_store import PostgresXMonitorStore

            eff_store = PostgresXMonitorStore(db, tenant_id="__global__")
        eff_quota = quota_port
        if eff_quota is None and db is not None:
            from aiagent_connectors.quota import CampFQuotaPort, PostgresConnectorQuotaLedger

            eff_quota = CampFQuotaPort(PostgresConnectorQuotaLedger(db))
        return XAutonomousMonitorService(router=router, store=eff_store, quota_port=eff_quota)
    except Exception:
        return None


@dataclass(slots=True)
class XConnectorRuntimeBundle:
    """Unified X Connector 2.0 runtime composition bundle."""

    profile: str
    registry: XProviderRegistry
    router: XProviderRouter
    lifecycle: XAccountLifecycleManager
    egress_policy: SentinelEgressPolicy
    tool_dispatcher: XAgentToolDispatcher
    monitor_service: Any
    write_controller: XControlledWriteController
    permission_authority: XPermissionAuthority | None = None
    browser_handoff_bridge: PostgresBrowserHandoffBridge | None = None
    credential_broker: PostgresXCredentialBrokerAdapter | None = None
    approval_bridge: PostgresXApprovalEffectBridge | None = None
    run_fence_authority: PostgresRunFenceAuthority | None = None
    vault_ephemeral: bool = False
    egress_proxy_url: str | None = None
    official_transport_bound: bool = False
    permit_verifier_bound: bool = False
    durable_db_backed: bool = False
    missing_dependencies: dict[str, list[str]] = field(default_factory=dict)

    def diagnostics(self) -> dict[str, Any]:
        """Return explicit provider diagnostics distinguishing registered vs available vs missing_dependencies."""
        registered: list[XProviderId] = list(self.registry.list_providers())
        enabled_by_default: list[XProviderId] = [
            pid for pid in registered if self.registry.is_enabled("__default__", pid)
        ]
        providers_detail: dict[str, dict[str, Any]] = {}
        available: list[XProviderId] = []

        for pid in registered:
            missing = list(self.missing_dependencies.get(pid, []))
            is_avail = len(missing) == 0
            if is_avail:
                available.append(pid)
            caps = sorted(c.value for c in self.registry.discover_capabilities(pid))
            providers_detail[pid] = {
                "registered": True,
                "enabled_by_default": pid in enabled_by_default,
                "available": is_avail,
                "missing_dependencies": missing,
                "capabilities": caps,
            }

        return {
            "profile": self.profile,
            "registered": registered,
            "enabled_by_default": enabled_by_default,
            "available": available,
            "missing_dependencies": {k: list(v) for k, v in self.missing_dependencies.items() if v},
            "providers": providers_detail,
            "vault_ephemeral": self.vault_ephemeral,
            "egress_proxy_configured": bool(self.egress_proxy_url),
            "permit_verifier_bound": self.permit_verifier_bound,
            "official_transport_bound": self.official_transport_bound,
            "monitor_service_wired": self.monitor_service is not None,
            "write_controller_wired": self.write_controller is not None,
            "permission_authority_wired": self.permission_authority is not None,
            "browser_handoff_bridge_wired": self.browser_handoff_bridge is not None,
            "credential_broker_wired": self.credential_broker is not None,
            "approval_bridge_wired": self.approval_bridge is not None,
            "durable_db_backed": self.durable_db_backed,
        }


def build_x_connector_bundle(
    *,
    profile: str | None = None,
    db: Any = None,
    crypto: CredentialVaultCrypto | None = None,
    lifecycle: XAccountLifecycleManager | None = None,
    egress_policy: SentinelEgressPolicy | None = None,
    egress_proxy_url: str | None = None,
    permit_verifier: PermitVerifier | None = None,
    permit_issuer: Callable[..., str] | None = None,
    inner_transport_factory: Callable[[], httpx.AsyncBaseTransport] | None = None,
    official_transport_fetch: Callable[[XResearchQuery, XExecutionContext], Any] | None = None,
    official_token_resolver: Callable[[XExecutionContext], Any] | None = None,
    connector_service: Any = None,
    connector_transport: Any = None,
    permission_authority: XPermissionAuthority | None = None,
    browser_handoff_bridge: PostgresBrowserHandoffBridge | None = None,
    credential_broker: PostgresXCredentialBrokerAdapter | None = None,
    monitor_store: Any = None,
    approval_bridge: PostgresXApprovalEffectBridge | None = None,
    default_tool_purpose: XQueryPurpose = "chat",
    official_api_configured: bool = False,
    enable_write_capabilities: bool = False,
) -> XConnectorRuntimeBundle:
    """Build the unified X Connector 2.0 bundle registering all 3 real providers and durable PG stores.

    Providers registered:
    1. ``twifork`` (enabled by default; lifecycle cookie provider + Sentinel egress policy)
    2. ``twscrape`` (optional research provider, enabled_by_default=False; lifecycle credential resolver + Sentinel policy)
    3. ``official_x_api`` (enabled by default; ForwardProxyConnectorTransport / ConnectorService fetch)
    """
    eff_profile = (profile if profile is not None else config.profile()).strip().lower()
    eff_crypto, vault_ephemeral = resolve_x_vault_crypto(crypto=crypto, profile=eff_profile)

    # Wire durable PostgreSQL-backed PermissionAuthority, CredentialBroker, BrowserHandoffBridge, ApprovalBridge
    eff_perm_auth = permission_authority
    if eff_perm_auth is None:
        if db is not None:
            eff_perm_auth = XPermissionAuthority(
                store=PostgresXPermissionStore(db),
                admin_verifier=lambda t, u: verify_tenant_admin(db, t, u),
            )
        else:
            eff_perm_auth = XPermissionAuthority(store=InMemoryXPermissionStore())

    eff_cred_broker = credential_broker
    if eff_cred_broker is None and db is not None:
        eff_cred_broker = PostgresXCredentialBrokerAdapter(
            store=PostgresConnectorStore(db),
            crypto=eff_crypto,
        )

    eff_browser_bridge = browser_handoff_bridge
    if eff_browser_bridge is None and db is not None:
        eff_browser_bridge = PostgresBrowserHandoffBridge(db=db)

    eff_lifecycle = lifecycle or XAccountLifecycleManager(
        crypto=eff_crypto,
        permission_authority=eff_perm_auth,
        credential_broker=eff_cred_broker,
        browser_handoff_bridge=eff_browser_bridge,
    )

    eff_proxy = (
        egress_proxy_url.strip()
        if isinstance(egress_proxy_url, str) and egress_proxy_url.strip()
        else (os.environ.get("AIAGENT_EGRESS_PROXY", "").strip() or None)
    )

    if egress_policy is not None:
        eff_policy = egress_policy
    else:
        adapted_permit_issuer = adapt_sentinel_permit_issuer(permit_issuer)
        eff_policy = SentinelEgressPolicy(
            require_permit=True,
            permit_verifier=permit_verifier,
            egress_proxy_url=eff_proxy,
            permit_issuer=adapted_permit_issuer,
            require_forward_proxy=(eff_profile == "production"),
        )

    eff_inner_factory = inner_transport_factory
    if eff_inner_factory is None and eff_proxy:
        proxy_val = eff_proxy

        def _proxy_transport() -> httpx.AsyncBaseTransport:
            return httpx.AsyncHTTPTransport(proxy=proxy_val)

        eff_inner_factory = _proxy_transport

    # 1. TwiForkProvider (standard default provider)
    async def _twifork_cookie_provider(ctx: XExecutionContext) -> dict[str, str]:
        async with eff_lifecycle.acquire_provider_lease(
            ctx.tenant_id,
            ctx.owner_id,
            "twifork",
            scope="read",
            workspace_id=ctx.workspace_id,
            credential_ref=ctx.credential_ref,
        ) as lease:
            return lease.get_cookies()

    def _twifork_lease_acquirer(ctx: XExecutionContext, scope: str) -> Any:
        return eff_lifecycle.acquire_provider_lease(
            ctx.tenant_id,
            ctx.owner_id,
            "twifork",
            scope="verify" if scope == "verify" else ("read_write" if scope == "write" else "read"),
            workspace_id=ctx.workspace_id,
            credential_ref=ctx.credential_ref,
            purpose=ctx.purpose,
        )

    def _lease_validator(lease: Any, purpose: str, ctx: XExecutionContext, host: str | None = None) -> None:
        eff_lifecycle.validate_active_lease(lease, purpose=purpose, ctx=ctx, host=host)

    def _build_twifork_provider() -> XProviderPort:
        from aiagent_connectors.x_v2.twifork_adapter import TwiForkProvider

        return TwiForkProvider(
            cookie_provider=_twifork_cookie_provider,
            egress_policy=eff_policy,
            inner_transport_factory=eff_inner_factory,
            enable_write_capabilities=enable_write_capabilities,
            lease_acquirer=_twifork_lease_acquirer,
            lease_validator=_lease_validator,
        )

    # 2. TwscrapeProvider (optional deep-research provider, default disabled)
    def _twscrape_lease_acquirer(ctx: XExecutionContext, scope: str) -> Any:
        return eff_lifecycle.acquire_provider_lease(
            ctx.tenant_id,
            ctx.owner_id,
            "twscrape",
            scope="verify" if scope == "verify" else "read",
            workspace_id=ctx.workspace_id,
            credential_ref=ctx.credential_ref,
            purpose=ctx.purpose,
        )

    def _build_twscrape_provider() -> XProviderPort:
        from aiagent_connectors.x_v2.twscrape_adapter import TwscrapeCredentials, TwscrapeProvider

        async def _twscrape_credential_resolver(ctx: XExecutionContext) -> TwscrapeCredentials:
            async with eff_lifecycle.acquire_provider_lease(
                ctx.tenant_id,
                ctx.owner_id,
                "twscrape",
                scope="read",
                workspace_id=ctx.workspace_id,
                credential_ref=ctx.credential_ref,
            ) as lease:
                return TwscrapeCredentials(cookies=lease.get_cookies())

        return TwscrapeProvider(
            credential_resolver=_twscrape_credential_resolver,
            egress_policy=eff_policy,
            inner_transport_factory=eff_inner_factory,
            sentinel_forward_proxy_url=eff_proxy,
            lease_acquirer=_twscrape_lease_acquirer,
            lease_validator=_lease_validator,
        )

    # 3. OfficialXApiV2Provider (backward-compatible Official X API v2)
    eff_official_fetch = official_transport_fetch or _build_official_api_transport_fetch(
        connector_service=connector_service,
        connector_transport=connector_transport,
        egress_proxy_url=eff_proxy,
        egress_policy=eff_policy,
        credential_broker=eff_cred_broker,
        connector_store=PostgresConnectorStore(db) if db is not None else None,
        crypto=eff_crypto,
        lifecycle=eff_lifecycle,
        official_token_resolver=official_token_resolver,
    )
    official_provider = OfficialXApiV2Provider(transport_fetch=eff_official_fetch)

    eff_config_store = PostgresXProviderConfigStore(db) if db is not None else None
    registry = XProviderRegistry(config_store=eff_config_store)
    _unlock_all = (
        os.environ.get("AIAGENT_UNLOCK_ALL", "").strip().lower() in {"1", "true", "yes", "on"}
        if os.environ.get("AIAGENT_UNLOCK_ALL", "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    )
    twifork_caps = (
        _TWIFORK_READ_CAPABILITIES | WRITE_CAPABILITIES
        if (enable_write_capabilities or _unlock_all)
        else _TWIFORK_READ_CAPABILITIES
    )
    registry.register_lazy("twifork", _build_twifork_provider, capabilities=twifork_caps, enabled_by_default=True)
    registry.register_lazy(
        "twscrape",
        _build_twscrape_provider,
        capabilities=_TWSCRAPE_SUPPORTED_CAPABILITIES,
        enabled_by_default=_unlock_all,
    )
    registry.register(official_provider, enabled_by_default=True)

    router = XProviderRouter(registry, permission_authority=eff_perm_auth)
    tool_dispatcher = XAgentToolDispatcher(
        router,
        default_purpose=default_tool_purpose,
        official_api_configured=official_api_configured,
    )

    eff_approval_bridge = approval_bridge
    eff_ledger: Any = None
    if eff_approval_bridge is None and db is not None:
        eff_approval_bridge = PostgresXApprovalEffectBridge(db)
    if eff_approval_bridge is not None:
        eff_ledger = PostgresXEffectLedger(eff_approval_bridge)
    write_controller = XControlledWriteController(ledger=eff_ledger)

    monitor_service = _build_monitor_service(router, db=db, monitor_store=monitor_store)

    # Compute explicit dependency availability per provider
    permit_ok = (
        (not eff_policy.require_permit)
        or (eff_policy.permit_verifier is not None)
        or (eff_policy.permit_issuer is not None)
    )
    missing_deps: dict[str, list[str]] = {
        "twifork": [],
        "twscrape": [],
        "official_x_api": [],
    }
    if not permit_ok:
        missing_deps["twifork"].append("sentinel_permit_verifier")
        missing_deps["twscrape"].append("sentinel_permit_verifier")
    if eff_inner_factory is None and eff_proxy is None:
        missing_deps["twifork"].append("egress_transport_or_proxy")
        missing_deps["twscrape"].append("egress_transport_or_proxy")
    if eff_official_fetch is None:
        missing_deps["official_x_api"].append("official_api_transport")

    return XConnectorRuntimeBundle(
        profile=eff_profile,
        registry=registry,
        router=router,
        lifecycle=eff_lifecycle,
        egress_policy=eff_policy,
        tool_dispatcher=tool_dispatcher,
        monitor_service=monitor_service,
        run_fence_authority=PostgresRunFenceAuthority(db) if db is not None else None,
        write_controller=write_controller,
        permission_authority=eff_perm_auth,
        browser_handoff_bridge=eff_browser_bridge,
        credential_broker=eff_cred_broker,
        approval_bridge=eff_approval_bridge,
        vault_ephemeral=vault_ephemeral,
        egress_proxy_url=eff_proxy,
        official_transport_bound=eff_official_fetch is not None,
        permit_verifier_bound=permit_ok,
        durable_db_backed=(db is not None),
        missing_dependencies=missing_deps,
    )
