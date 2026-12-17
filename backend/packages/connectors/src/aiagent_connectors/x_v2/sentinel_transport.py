"""Sentinel-bound HTTP transport enforcing egress allowlists, permits, forward proxy, redirect safety, and byte caps."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx
from aiagent_core import config as core_config
from aiagent_core.egress_http import (
    ForwardProxyError,
    is_authenticated_proxy_denial,
    send_via_forward_proxy_raw,
)

from aiagent_connectors.contracts import HARD_MAX_DEADLINE_S, HARD_MAX_RESPONSE_BYTES
from aiagent_connectors.x_v2.contracts import XErrorCode, XProviderError, XProviderId

ALLOWED_X_EGRESS_HOSTS: frozenset[str] = frozenset(
    {
        "x.com",
        "api.x.com",
        "abs.twimg.com",
        "pbs.twimg.com",
        "video.twimg.com",
        "upload.x.com",
    }
)

_SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {"authorization", "cookie", "set-cookie", "x-csrf-token", "proxy-authorization"}
)


@dataclass(frozen=True, slots=True)
class SentinelAuditRecord:
    """Secret-free outbound request audit entry."""

    timestamp_unix: float
    provider_id: XProviderId
    tenant_id: str
    method: str
    host: str
    path: str
    status_code: int | None
    allowed: bool
    reason: str
    response_bytes: int = 0


PermitVerifier = Callable[[str, str, str, str], Awaitable[bool] | bool]
PermitIssuer = Callable[..., Awaitable[str] | str]

_EMPTY_BODY_SHA256 = hashlib.sha256(b"").hexdigest()


@dataclass(frozen=True, slots=True)
class SentinelPermitContext:
    """Trusted per-request execution binding carried into Sentinel cc. permit issuance (R17-01)."""

    tenant_id: str
    owner_id: str
    workspace_id: str
    provider_id: XProviderId
    principal_kind: str = "user_run"  # "user_run" | "monitor_subscription" | "user_session_verify"
    run_id: str | None = None
    task_id: str | None = None
    run_lease_epoch: int | None = None
    goal_revision: int | None = None
    subscription_id: str | None = None
    subscription_generation: int | None = None
    handoff_id: str | None = None
    handoff_claim_token: str | None = None
    handoff_claim_generation: int | None = None
    credential_ref: str | None = None
    credential_version: int = 1
    permission_revision: int | None = None
    purpose: str | None = None
    approval_id: str | None = None
    approved_payload_sha256: str | None = None
    is_write: bool = False


def encode_x_runtime_binding(ctx: SentinelPermitContext) -> str:
    """Encode trusted SentinelPermitContext into compact URL-safe base64 JSON for cc. permit MAC binding."""
    ref: str | None
    if ctx.principal_kind == "monitor_subscription":
        ref = ctx.subscription_id
    elif ctx.principal_kind == "user_session_verify":
        ref = ctx.handoff_id
    else:
        ref = ctx.run_id
    payload: dict[str, Any] = {
        "pk": ctx.principal_kind,
        "ref": ref,
        "cv": int(ctx.credential_version),
        "w": bool(ctx.is_write),
    }
    if ctx.task_id is not None:
        payload["tid"] = ctx.task_id
    if ctx.run_lease_epoch is not None:
        payload["ep"] = int(ctx.run_lease_epoch)
    if ctx.goal_revision is not None:
        payload["gr"] = int(ctx.goal_revision)
    if ctx.credential_ref is not None:
        payload["cref"] = ctx.credential_ref
    if ctx.permission_revision is not None:
        payload["pr"] = int(ctx.permission_revision)
    if ctx.purpose is not None:
        payload["purp"] = ctx.purpose
    if ctx.subscription_generation is not None:
        payload["sgen"] = int(ctx.subscription_generation)
    if ctx.approval_id is not None:
        payload["aid"] = ctx.approval_id
    if ctx.approved_payload_sha256 is not None:
        payload["p_sha"] = ctx.approved_payload_sha256
    if ctx.handoff_claim_token is not None:
        payload["ct"] = ctx.handoff_claim_token
    if ctx.handoff_claim_generation is not None:
        payload["cg"] = int(ctx.handoff_claim_generation)
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def adapt_sentinel_permit_issuer(
    sentinel_or_issuer: Any,
    *,
    default_owner_id: str | None = None,
    default_workspace_id: str | None = None,
    provider_id: str | None = None,
) -> Callable[..., Any] | None:
    """Adapt SentinelConnectorPermitIssuer or Sentinel/LocalSentinel/RpcSentinel with strict principal binding (R17-01).

    Never falls back to synthetic 'system'/'default' principals.
    """
    if sentinel_or_issuer is None:
        return None
    if (
        callable(sentinel_or_issuer)
        and not hasattr(sentinel_or_issuer, "issue")
        and not hasattr(sentinel_or_issuer, "authorize_connector_control")
    ):
        fn: Callable[..., Any] = sentinel_or_issuer
        return fn

    import asyncio as _asyncio
    from dataclasses import dataclass as _dataclass

    @_dataclass(frozen=True)
    class _Scope:
        tenant_id: str
        owner_user_id: str
        workspace_id: str

    @_dataclass(frozen=True)
    class _Dest:
        scheme: str
        host: str
        port: int
        method: str
        target_path: str
        body_sha256: str = _EMPTY_BODY_SHA256
        x_runtime_binding: str | None = None

    def _resolve_binding(
        tenant_id: str,
        permit_ctx: SentinelPermitContext | None,
        body_sha256: str | None,
    ) -> tuple[str, str, str, str, str]:
        eff_owner = permit_ctx.owner_id if permit_ctx is not None else (default_owner_id or "")
        eff_ws = permit_ctx.workspace_id if permit_ctx is not None else (default_workspace_id or "")
        eff_provider = permit_ctx.provider_id if permit_ctx is not None else (provider_id or "")
        if not eff_owner or eff_owner == "system" or not eff_ws or eff_ws == "default":
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                "Sentinel x_connector_runtime requires a real authenticated owner_id and workspace_id (system/default forbidden)",
                provider_id=permit_ctx.provider_id if permit_ctx is not None else None,
            )
        if eff_provider not in ("twifork", "twscrape", "official_x_api"):
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                f"Sentinel x_connector_runtime requires a real X provider_id, got {eff_provider!r}",
            )
        if permit_ctx is None:
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                "Sentinel x_connector_runtime requires a SentinelPermitContext binding",
            )
        if permit_ctx.tenant_id != tenant_id:
            raise XProviderError(
                XErrorCode.TENANT_ISOLATION_VIOLATION,
                "Sentinel permit context tenant_id mismatch",
                provider_id=permit_ctx.provider_id,
            )
        eff_body_sha = body_sha256 if isinstance(body_sha256, str) and len(body_sha256) == 64 else _EMPTY_BODY_SHA256
        binding_b64 = encode_x_runtime_binding(permit_ctx)
        return eff_owner, eff_ws, eff_provider, eff_body_sha, binding_b64

    # Case A: SentinelConnectorPermitIssuer (has async .issue(scope=, provider_id=, operation=, dest=))
    if hasattr(sentinel_or_issuer, "issue") and callable(sentinel_or_issuer.issue):

        async def _via_issuer(
            tenant_id: str,
            method: str,
            host: str,
            path: str,
            *,
            permit_ctx: SentinelPermitContext | None = None,
            body_sha256: str | None = None,
        ) -> str:
            eff_owner, eff_ws, eff_provider, eff_body_sha, binding_b64 = _resolve_binding(
                tenant_id, permit_ctx, body_sha256
            )
            scope = _Scope(
                tenant_id=tenant_id,
                owner_user_id=eff_owner,
                workspace_id=eff_ws,
            )
            dest = _Dest(
                scheme="https",
                host=host,
                port=443,
                method=method.upper(),
                target_path=path or "/",
                body_sha256=eff_body_sha,
                x_runtime_binding=binding_b64,
            )
            return str(
                await sentinel_or_issuer.issue(
                    scope=scope,
                    provider_id=eff_provider,
                    operation="x_connector_runtime",
                    dest=dest,
                )
            )

        return _via_issuer

    # Case B: LocalSentinel / RpcSentinel (6-arg with dest) or raw Sentinel (12-arg unpacked)
    if hasattr(sentinel_or_issuer, "authorize_connector_control") and callable(
        sentinel_or_issuer.authorize_connector_control
    ):
        import inspect as _inspect

        sig_params = list(_inspect.signature(sentinel_or_issuer.authorize_connector_control).parameters.values())
        takes_unpacked = len(sig_params) >= 9

        async def _via_sentinel(
            tenant_id: str,
            method: str,
            host: str,
            path: str,
            *,
            permit_ctx: SentinelPermitContext | None = None,
            body_sha256: str | None = None,
        ) -> str:
            eff_owner, eff_ws, eff_provider, eff_body_sha, binding_b64 = _resolve_binding(
                tenant_id, permit_ctx, body_sha256
            )
            eff_path = path or "/"
            eff_method = method.upper()
            if takes_unpacked:
                return str(
                    await _asyncio.to_thread(
                        sentinel_or_issuer.authorize_connector_control,
                        tenant_id,
                        eff_owner,
                        eff_ws,
                        eff_provider,
                        "x_connector_runtime",
                        "https",
                        host,
                        443,
                        eff_method,
                        eff_path,
                        eff_body_sha,
                        binding_b64,
                    )
                )
            dest = _Dest(
                scheme="https",
                host=host,
                port=443,
                method=eff_method,
                target_path=eff_path,
                body_sha256=eff_body_sha,
                x_runtime_binding=binding_b64,
            )
            return str(
                await _asyncio.to_thread(
                    sentinel_or_issuer.authorize_connector_control,
                    tenant_id,
                    eff_owner,
                    eff_ws,
                    eff_provider,
                    "x_connector_runtime",
                    dest,
                )
            )

        return _via_sentinel

    return None


@dataclass(slots=True)
class SentinelEgressPolicy:
    """Strict egress enforcement policy for X SDK HTTP traffic."""

    allowed_hosts: frozenset[str] = ALLOWED_X_EGRESS_HOSTS
    allowed_methods: frozenset[str] = field(default_factory=lambda: frozenset({"GET", "POST", "HEAD"}))
    max_response_bytes: int = HARD_MAX_RESPONSE_BYTES
    max_timeout_s: float = HARD_MAX_DEADLINE_S
    require_permit: bool = True
    permit_verifier: PermitVerifier | None = None
    egress_proxy_url: str | None = None
    permit_issuer: PermitIssuer | None = None
    gateway_identity: str = "connector_control"
    require_forward_proxy: bool = False
    audit_log: list[SentinelAuditRecord] = field(default_factory=list)

    def should_use_forward_proxy(self, inner: httpx.AsyncBaseTransport) -> bool:
        """Return True when outbound requests MUST traverse the Sentinel Forward Proxy.

        Enforced whenever:
        - `egress_proxy_url` is explicitly configured, OR
        - `require_forward_proxy=True`, OR
        - `AIAGENT_PROFILE == "production"` and `inner` is a real network transport
          (`httpx.AsyncHTTPTransport`), preventing direct internet egress in production
          while preserving `httpx.MockTransport` compatibility in unit tests.
        """
        if self.egress_proxy_url is not None or self.require_forward_proxy:
            return True
        if isinstance(inner, httpx.AsyncHTTPTransport):
            try:
                return core_config.profile() == "production"
            except core_config.ConfigError:
                return True
        return False

    def validate_url(self, url_str: str, method: str, *, provider_id: XProviderId, tenant_id: str) -> tuple[str, str]:
        parsed = urlparse(url_str)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        upper_method = method.upper()

        if scheme != "https":
            self._record(provider_id, tenant_id, upper_method, host, path, None, False, f"disallowed_scheme:{scheme}")
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                f"Sentinel denied non-HTTPS scheme: {scheme!r}",
                provider_id=provider_id,
            )

        if parsed.username or parsed.password:
            self._record(provider_id, tenant_id, upper_method, host, path, None, False, "userinfo_denied")
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                "Sentinel denied URL containing embedded userinfo credentials",
                provider_id=provider_id,
            )

        try:
            port = parsed.port
        except ValueError:
            self._record(provider_id, tenant_id, upper_method, host, path, None, False, "invalid_port")
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                "Sentinel denied URL with invalid port",
                provider_id=provider_id,
            ) from None

        if port not in (None, 443):
            self._record(provider_id, tenant_id, upper_method, host, path, None, False, f"port_not_allowed:{port}")
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                f"Sentinel denied non-443 egress port: {port}",
                provider_id=provider_id,
            )

        # Block raw IP literals (including private / loopback / metadata ranges).
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            self._record(provider_id, tenant_id, upper_method, host, path, None, False, "ip_literal_denied")
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                f"Sentinel denied raw IP egress destination: {host!r}",
                provider_id=provider_id,
            )

        if host not in self.allowed_hosts:
            self._record(provider_id, tenant_id, upper_method, host, path, None, False, f"host_not_allowed:{host}")
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                f"Sentinel denied egress host not in X allowlist: {host!r}",
                provider_id=provider_id,
            )

        if upper_method not in self.allowed_methods:
            self._record(
                provider_id, tenant_id, upper_method, host, path, None, False, f"method_not_allowed:{upper_method}"
            )
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                f"Sentinel denied HTTP method: {upper_method!r}",
                provider_id=provider_id,
            )

        return host, path

    async def verify_permit(
        self, *, tenant_id: str, provider_id: XProviderId, method: str, host: str, path: str
    ) -> None:
        if not self.require_permit:
            return
        if self.permit_verifier is None:
            self._record(provider_id, tenant_id, method, host, path, None, False, "missing_permit_verifier")
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                "Sentinel permit verifier is not configured (fail-closed)",
                provider_id=provider_id,
            )
        verdict = self.permit_verifier(tenant_id, method, host, path)
        allowed = bool(await verdict) if hasattr(verdict, "__await__") else bool(verdict)
        if not allowed:
            self._record(provider_id, tenant_id, method, host, path, None, False, "permit_rejected")
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                f"Sentinel rejected egress permit for {method} https://{host}{path}",
                provider_id=provider_id,
            )

    async def issue_permit(
        self,
        *,
        tenant_id: str,
        provider_id: XProviderId,
        method: str,
        host: str,
        path: str,
        permit_ctx: SentinelPermitContext | None = None,
        body_sha256: str | None = None,
    ) -> str:
        """Mint a fresh single-use Sentinel egress permit bound to principal, provider, method, path, and body."""
        if self.permit_issuer is None:
            self._record(provider_id, tenant_id, method, host, path, None, False, "missing_permit_issuer")
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                "Sentinel forward proxy permit_issuer is not configured (fail-closed)",
                provider_id=provider_id,
            )
        import inspect as _inspect

        sig = _inspect.signature(self.permit_issuer)
        params = sig.parameters
        accepts_kw = "permit_ctx" in params or any(p.kind == _inspect.Parameter.VAR_KEYWORD for p in params.values())
        try:
            if accepts_kw:
                raw_permit = self.permit_issuer(
                    tenant_id,
                    method,
                    host,
                    path,
                    permit_ctx=permit_ctx,
                    body_sha256=body_sha256,
                )
            else:
                raw_permit = self.permit_issuer(tenant_id, method, host, path)
            permit = str(await raw_permit) if hasattr(raw_permit, "__await__") else str(raw_permit)
        except XProviderError:
            raise
        except Exception as exc:
            self._record(
                provider_id, tenant_id, method, host, path, None, False, f"permit_issuer_denied:{type(exc).__name__}"
            )
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                f"Sentinel permit issuance denied: {exc}",
                provider_id=provider_id,
            ) from exc
        permit = permit.strip()
        if not permit:
            self._record(provider_id, tenant_id, method, host, path, None, False, "empty_permit")
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                f"Sentinel permit_issuer returned empty permit for {method} https://{host}{path}",
                provider_id=provider_id,
            )
        return permit

    def _record(
        self,
        provider_id: XProviderId,
        tenant_id: str,
        method: str,
        host: str,
        path: str,
        status_code: int | None,
        allowed: bool,
        reason: str,
        response_bytes: int = 0,
    ) -> None:
        self.audit_log.append(
            SentinelAuditRecord(
                timestamp_unix=time.time(),
                provider_id=provider_id,
                tenant_id=tenant_id,
                method=method,
                host=host,
                path=path,
                status_code=status_code,
                allowed=allowed,
                reason=reason,
                response_bytes=response_bytes,
            )
        )


class SentinelHttpxTransport(httpx.AsyncBaseTransport):
    """httpx AsyncBaseTransport enforcing Sentinel egress policy and Forward Proxy routing on every hop."""

    def __init__(
        self,
        inner: httpx.AsyncBaseTransport,
        policy: SentinelEgressPolicy,
        *,
        provider_id: XProviderId,
        tenant_id: str,
        pre_send_validator: Callable[[httpx.Request], Any] | None = None,
        permit_ctx: SentinelPermitContext | None = None,
    ) -> None:
        self._inner = inner
        self._policy = policy
        self._provider_id = provider_id
        self._tenant_id = tenant_id
        self._pre_send_validator = pre_send_validator
        self._permit_ctx = permit_ctx

    async def _handle_via_forward_proxy(
        self,
        request: httpx.Request,
        *,
        url_str: str,
        host: str,
        path: str,
    ) -> httpx.Response:
        method = request.method.upper()
        proxy_url = (self._policy.egress_proxy_url or "").strip()
        if not proxy_url:
            self._policy._record(
                self._provider_id,
                self._tenant_id,
                method,
                host,
                path,
                None,
                False,
                "missing_forward_proxy_url",
            )
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                "Sentinel forward proxy is required but egress_proxy_url is not configured (fail-closed)",
                provider_id=self._provider_id,
            )

        if self._policy.require_permit and self._policy.permit_verifier is not None:
            await self._policy.verify_permit(
                tenant_id=self._tenant_id,
                provider_id=self._provider_id,
                method=method,
                host=host,
                path=path,
            )

        # Read full request body BEFORE permit issuance so Sentinel binds the exact payload digest.
        raw_body = await request.aread()
        body_sha256 = hashlib.sha256(raw_body or b"").hexdigest()

        target_path_with_query = request.url.raw_path.decode("ascii", errors="strict") or path
        permit = await self._policy.issue_permit(
            tenant_id=self._tenant_id,
            provider_id=self._provider_id,
            method=method,
            host=host,
            path=target_path_with_query,
            permit_ctx=self._permit_ctx,
            body_sha256=body_sha256,
        )
        fwd_headers: dict[str, str] = {}
        for k, v in request.headers.items():
            if k.lower() in {"host", "proxy-authorization", "connection", "content-length", "transfer-encoding"}:
                continue
            fwd_headers[k] = v

        try:
            proxy_resp = await send_via_forward_proxy_raw(
                proxy_url,
                identity=self._policy.gateway_identity,
                permit=permit,
                method=method,
                target_url=url_str,
                host_header=host,
                headers=fwd_headers,
                body=raw_body,
                timeout_s=self._policy.max_timeout_s,
                max_response_bytes=self._policy.max_response_bytes,
            )
        except ForwardProxyError as exc:
            if exc.http_status in (403, 407):
                self._policy._record(
                    self._provider_id,
                    self._tenant_id,
                    method,
                    host,
                    path,
                    exc.http_status,
                    False,
                    f"proxy_denied:{exc.code}",
                )
                raise XProviderError(
                    XErrorCode.SENTINEL_DENIED,
                    f"Sentinel forward proxy denied {method} https://{host}{path}: {exc.code}",
                    provider_id=self._provider_id,
                    http_status=exc.http_status,
                ) from exc
            if exc.code == "RESPONSE_TOO_LARGE":
                self._policy._record(
                    self._provider_id,
                    self._tenant_id,
                    method,
                    host,
                    path,
                    exc.http_status,
                    False,
                    "response_too_large",
                )
                raise XProviderError(
                    XErrorCode.BUDGET_EXCEEDED,
                    f"Forward proxy response exceeded max_response_bytes ({self._policy.max_response_bytes})",
                    provider_id=self._provider_id,
                    http_status=exc.http_status,
                ) from exc
            if exc.code in {"EGRESS_PROXY_TIMEOUT", "PROXY_TIMEOUT"}:
                self._policy._record(
                    self._provider_id,
                    self._tenant_id,
                    method,
                    host,
                    path,
                    exc.http_status,
                    False,
                    exc.code.lower(),
                )
                raise XProviderError(
                    XErrorCode.TIMEOUT,
                    f"Sentinel forward proxy timed out for {method} https://{host}{path}",
                    provider_id=self._provider_id,
                    http_status=exc.http_status,
                    retryable=not exc.post_send,
                ) from exc
            self._policy._record(
                self._provider_id,
                self._tenant_id,
                method,
                host,
                path,
                exc.http_status,
                False,
                f"proxy_error:{exc.code}",
            )
            raise XProviderError(
                XErrorCode.UPSTREAM_ERROR,
                f"Sentinel forward proxy error ({exc.code}) for {method} https://{host}{path}",
                provider_id=self._provider_id,
                http_status=exc.http_status,
                retryable=not exc.post_send,
            ) from exc

        hmap = {k.lower(): v for k, v in proxy_resp.headers}
        if (
            proxy_resp.status == 407
            or is_authenticated_proxy_denial(proxy_resp.status, hmap, permit)
            or (proxy_resp.status == 403 and hmap.get("x-aiagent-egress") == "denied")
        ):
            reason = hmap.get("x-aiagent-egress-proof", "proxy_denied")
            self._policy._record(
                self._provider_id,
                self._tenant_id,
                method,
                host,
                path,
                proxy_resp.status,
                False,
                f"proxy_denied:{reason}",
            )
            raise XProviderError(
                XErrorCode.SENTINEL_DENIED,
                f"Sentinel forward proxy denied {method} https://{host}{path} (HTTP {proxy_resp.status})",
                provider_id=self._provider_id,
                http_status=proxy_resp.status,
            )

        # Single-hop only (follow_redirects=False at proxy layer): validate redirect target
        # before returning so any follow-up hop through httpx requires a fresh permit.
        if proxy_resp.status in {301, 302, 303, 307, 308}:
            location = proxy_resp.header("location")
            if location:
                target = str(request.url.join(location))
                redirect_method = method if proxy_resp.status in {307, 308} else "GET"
                self._policy.validate_url(
                    target,
                    redirect_method,
                    provider_id=self._provider_id,
                    tenant_id=self._tenant_id,
                )
                if self._pre_send_validator is not None:
                    redir_verdict = self._pre_send_validator(httpx.Request(redirect_method, target))
                    if hasattr(redir_verdict, "__await__"):
                        await redir_verdict

        if len(proxy_resp.body) > self._policy.max_response_bytes:
            self._policy._record(
                self._provider_id,
                self._tenant_id,
                method,
                host,
                path,
                proxy_resp.status,
                False,
                "response_too_large",
                len(proxy_resp.body),
            )
            raise XProviderError(
                XErrorCode.BUDGET_EXCEEDED,
                f"Response body size {len(proxy_resp.body)} exceeds limit {self._policy.max_response_bytes}",
                provider_id=self._provider_id,
                http_status=proxy_resp.status,
            )

        self._policy._record(
            self._provider_id,
            self._tenant_id,
            method,
            host,
            path,
            proxy_resp.status,
            True,
            "ok_forward_proxy",
            len(proxy_resp.body),
        )
        return httpx.Response(
            status_code=proxy_resp.status,
            headers=list(proxy_resp.headers),
            content=proxy_resp.body,
            request=request,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self._pre_send_validator is not None:
            verdict = self._pre_send_validator(request)
            if hasattr(verdict, "__await__"):
                await verdict
        url_str = str(request.url)
        host, path = self._policy.validate_url(
            url_str,
            request.method,
            provider_id=self._provider_id,
            tenant_id=self._tenant_id,
        )

        # Strip sensitive credentials if request targets static CDN (abs.twimg.com / pbs.twimg.com).
        if host.endswith(".twimg.com"):
            for h in list(request.headers.keys()):
                if h.lower() in _SENSITIVE_HEADER_NAMES:
                    del request.headers[h]

        if self._policy.should_use_forward_proxy(self._inner):
            return await self._handle_via_forward_proxy(request, url_str=url_str, host=host, path=path)

        await self._policy.verify_permit(
            tenant_id=self._tenant_id,
            provider_id=self._provider_id,
            method=request.method.upper(),
            host=host,
            path=path,
        )

        response = await self._inner.handle_async_request(request)

        # Validate redirect target before returning so httpx cannot follow redirects outside allowlist.
        if response.status_code in {301, 302, 303, 307, 308}:
            location = response.headers.get("location")
            if location:
                target = str(request.url.join(location))
                redirect_method = request.method.upper() if response.status_code in {307, 308} else "GET"
                try:
                    self._policy.validate_url(
                        target,
                        redirect_method,
                        provider_id=self._provider_id,
                        tenant_id=self._tenant_id,
                    )
                    if self._pre_send_validator is not None:
                        redir_verdict = self._pre_send_validator(httpx.Request(redirect_method, target))
                        if hasattr(redir_verdict, "__await__"):
                            await redir_verdict
                except BaseException:
                    await response.aclose()
                    raise

        # Enforce hard response byte cap.
        content_length_hdr = response.headers.get("content-length")
        if content_length_hdr is not None:
            try:
                declared_len = int(content_length_hdr)
            except ValueError:
                declared_len = 0
            if declared_len > self._policy.max_response_bytes:
                await response.aclose()
                self._policy._record(
                    self._provider_id,
                    self._tenant_id,
                    request.method.upper(),
                    host,
                    path,
                    response.status_code,
                    False,
                    "response_too_large",
                    declared_len,
                )
                raise XProviderError(
                    XErrorCode.BUDGET_EXCEEDED,
                    f"Response size {declared_len} exceeds limit {self._policy.max_response_bytes}",
                    provider_id=self._provider_id,
                    http_status=response.status_code,
                )

        chunks: list[bytes] = []
        total_bytes = 0
        try:
            async for chunk in response.aiter_bytes():
                total_bytes += len(chunk)
                if total_bytes > self._policy.max_response_bytes:
                    await response.aclose()
                    self._policy._record(
                        self._provider_id,
                        self._tenant_id,
                        request.method.upper(),
                        host,
                        path,
                        response.status_code,
                        False,
                        "response_too_large",
                        total_bytes,
                    )
                    raise XProviderError(
                        XErrorCode.BUDGET_EXCEEDED,
                        f"Response body size {total_bytes} exceeds limit {self._policy.max_response_bytes}",
                        provider_id=self._provider_id,
                        http_status=response.status_code,
                    )
                chunks.append(chunk)
        finally:
            await response.aclose()
        body = b"".join(chunks)

        self._policy._record(
            self._provider_id,
            self._tenant_id,
            request.method.upper(),
            host,
            path,
            response.status_code,
            True,
            "ok",
            len(body),
        )
        return httpx.Response(
            status_code=response.status_code,
            headers=response.headers,
            content=body,
            request=request,
            extensions=response.extensions,
        )

    async def aclose(self) -> None:
        await self._inner.aclose()


def sanitize_headers_for_log(headers: dict[str, Any]) -> dict[str, str]:
    """Redact all sensitive headers before any diagnostic or audit serialization."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in _SENSITIVE_HEADER_NAMES:
            out[k] = "[REDACTED]"
        else:
            out[k] = str(v)
    return out
