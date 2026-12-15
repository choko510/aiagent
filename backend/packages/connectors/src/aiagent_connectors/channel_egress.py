"""Canonical Channel Egress Authority for Gmail and Telegram (CAMP-H R8-01 / H-01).

Enforces fail-closed production egress:
- All production outbound requests traverse ForwardProxyConnectorTransport (Sentinel Forward Proxy)
  with a single-use Sentinel permit bound to (scheme, host, port, method, target_path, body_sha256).
- Fixed canonical production origins only:
    - google_gmail -> https://gmail.googleapis.com
    - google_gmail_oauth -> https://oauth2.googleapis.com
    - telegram_bot -> https://api.telegram.org
- Rejects client-supplied arbitrary origins, private/link-local IPs, userinfo/fragments,
  unapproved redirects (3xx), revoked attestation, missing permit, and unconfigured proxy.
- Never falls back to direct urllib HTTP in production.
- Local HTTP fixtures are strictly isolated to an explicit non-production dev/test loopback boundary.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import ipaddress
import os
import urllib.error
import urllib.request
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from aiagent_core import config
from aiagent_core.logging import register_secret

from .contracts import ConnectorError, EgressSecurityError, normalize_origin_parts
from .dispatcher import EgressDestination, ForwardProxyConnectorTransport, HttpTransportResponse

CANONICAL_CHANNEL_ORIGINS: dict[str, str] = {
    "google_gmail": "https://gmail.googleapis.com",
    "google_gmail_oauth": "https://oauth2.googleapis.com",
    "telegram_bot": "https://api.telegram.org",
}

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_TRUTHY = frozenset({"1", "true", "yes", "on"})


class ChannelEgressError(EgressSecurityError):
    """Fail-closed egress policy violation for external channels."""


@dataclass(frozen=True, slots=True)
class ChannelEgressResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    via_sentinel_proxy: bool = True
    outcome_unknown: bool = False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise ChannelEgressError("UNAPPROVED_REDIRECT", f"redirect {code} is forbidden for channel egress")


def is_loopback_host(host: str | None) -> bool:
    h = (host or "").strip().lower().strip("[]")
    return h in _LOOPBACK_HOSTS


def is_private_or_link_local_host(host: str | None) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if not h:
        return True
    if h in _LOOPBACK_HOSTS or h.endswith(".local") or h.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        return False


def validate_channel_base_url(
    provider_id: str,
    raw_url: str | None,
    *,
    profile: str | None = None,
    allow_local_fixture: bool = False,
) -> tuple[str, bool]:
    """Validate channel API base URL against canonical provider origin or explicit dev/test loopback fixture.

    Returns `(normalized_origin, is_local_fixture)`.
    """
    eff_profile = (profile if profile is not None else config.profile()).strip().lower()
    canonical_origin = CANONICAL_CHANNEL_ORIGINS.get(provider_id)
    if canonical_origin is None:
        raise ChannelEgressError("UNKNOWN_CHANNEL_PROVIDER", f"unsupported channel provider {provider_id!r}")

    candidate = (raw_url or canonical_origin).strip().rstrip("/")
    parsed = urlsplit(candidate)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ChannelEgressError("INVALID_CHANNEL_ORIGIN", "channel base URL must be a valid origin")
    if parsed.username is not None or parsed.password is not None or parsed.fragment or parsed.query:
        raise ChannelEgressError("UNSAFE_CHANNEL_ORIGIN", "userinfo, query, and fragments are forbidden in base URL")
    if parsed.path not in ("", "/"):
        raise ChannelEgressError("UNSAFE_CHANNEL_ORIGIN", "base URL must be an origin without path")

    # Production strictly locks to canonical provider origin only (never arbitrary or loopback origins).
    if eff_profile == "production":
        _, _, _, norm_origin = normalize_origin_parts(candidate, allow_insecure_for_tests=False)
        if norm_origin != canonical_origin:
            raise ChannelEgressError(
                "PRODUCTION_ORIGIN_MISMATCH",
                f"production {provider_id} origin must be {canonical_origin}",
            )
        return norm_origin, False

    # Non-production: allow canonical origin OR explicitly authorized loopback fixture.
    if candidate == canonical_origin:
        return canonical_origin, False

    if is_loopback_host(parsed.hostname):
        env_allow = (
            os.environ.get("AIAGENT_GMAIL_ALLOW_LOCAL_FIXTURE", "0").strip().lower() in _TRUTHY
            or os.environ.get("AIAGENT_TELEGRAM_ALLOW_LOCAL_FIXTURE", "0").strip().lower() in _TRUTHY
        )
        if allow_local_fixture or env_allow:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            norm = f"{parsed.scheme}://{parsed.hostname}:{port}"
            return norm, True
        raise ChannelEgressError("LOCAL_FIXTURE_NOT_AUTHORIZED", "loopback fixture requires explicit dev/test opt-in")

    if is_private_or_link_local_host(parsed.hostname):
        raise ChannelEgressError("PRIVATE_ORIGIN_DENIED", "private or link-local origins are forbidden")

    raise ChannelEgressError(
        "ARBITRARY_ORIGIN_DENIED",
        f"{provider_id} origin must match canonical {canonical_origin}",
    )


ChannelPermitIssuer = Callable[
    [str, str, str, str, str, EgressDestination],
    str | Awaitable[str],
]


def _run_sync(coro: Awaitable[Any]) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)  # type: ignore[arg-type]
    # Already inside a running event loop: run in a dedicated worker thread to avoid nested loop deadlock.
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()  # type: ignore[arg-type]


class CanonicalChannelEgress:
    """Fail-closed outbound HTTP executor for Gmail and Telegram channels (R8-01).

    In production:
    - Requires valid attestation (`config.check_untrusted_admission_allowed`).
    - Requires Sentinel permit issuer + ForwardProxyConnectorTransport (`AIAGENT_EGRESS_PROXY`).
    - Rejects unconfigured proxy, missing permit, arbitrary origins, private IPs, and redirects.
    - Never invokes direct urllib.
    """

    def __init__(
        self,
        *,
        provider_id: str,
        control_operation: str,
        process_role: str = "api",
        profile: str | None = None,
        egress_proxy_url: str | None = None,
        transport: ForwardProxyConnectorTransport | None = None,
        permit_issuer: ChannelPermitIssuer | None = None,
        allow_local_fixture: bool = False,
        dev_test_http_fn: Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, dict[str, str], bytes]]
        | None = None,
    ) -> None:
        self._provider_id = provider_id
        self._control_operation = control_operation
        self._process_role = process_role
        self._profile = (profile if profile is not None else config.profile()).strip().lower()
        self._egress_proxy_url = (
            egress_proxy_url
            or os.environ.get("AIAGENT_EGRESS_PROXY", "").strip()
            or os.environ.get("EGRESS_PROXY_URL", "").strip()
            or None
        )
        self._transport = transport
        self._permit_issuer = permit_issuer
        self._allow_local_fixture = allow_local_fixture and (self._profile != "production")
        self._dev_test_http_fn = dev_test_http_fn if self._profile != "production" else None

    def _get_transport(self) -> ForwardProxyConnectorTransport:
        if self._transport is not None:
            return self._transport
        if not self._egress_proxy_url:
            raise ChannelEgressError(
                "EGRESS_PROXY_UNCONFIGURED",
                "AIAGENT_EGRESS_PROXY is required; direct HTTP fallback is forbidden",
            )
        return ForwardProxyConnectorTransport(proxy_url=self._egress_proxy_url, identity="connector_control")

    def _issue_permit(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        dest: EgressDestination,
    ) -> str:
        if self._permit_issuer is None:
            raise ChannelEgressError(
                "SENTINEL_PERMIT_REQUIRED",
                f"Sentinel permit issuer is required for {self._provider_id} egress",
            )
        res = self._permit_issuer(
            tenant_id,
            owner_user_id,
            workspace_id,
            self._provider_id,
            self._control_operation,
            dest,
        )
        permit = _run_sync(res) if inspect.isawaitable(res) else res
        if not isinstance(permit, str) or not permit.strip():
            raise ChannelEgressError("SENTINEL_PERMIT_DENIED", "Sentinel returned empty permit")
        return permit.strip()

    def send(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        base_url: str | None,
        method: str,
        path_and_query: str,
        headers: dict[str, str],
        body: bytes | None = None,
        timeout_s: float = 10.0,
        max_response_bytes: int = 2 * 1024 * 1024,
        secret_values: tuple[str, ...] = (),
    ) -> ChannelEgressResponse:
        for s in secret_values:
            if s:
                register_secret(s)

        # 1. Fail-closed attestation check in production (and when enforced).
        admit = config.check_untrusted_admission_allowed(self._process_role)
        if not admit.allowed:
            raise ChannelEgressError(
                "ATTESTATION_DENIED",
                admit.revoked_reason or admit.failure_reason or "attestation revoked",
            )

        # 2. Strict origin validation (canonical in production; explicit loopback fixture in dev/test only).
        norm_origin, is_local_fixture = validate_channel_base_url(
            self._provider_id,
            base_url,
            profile=self._profile,
            allow_local_fixture=self._allow_local_fixture,
        )
        if not path_and_query.startswith("/"):
            raise ChannelEgressError("INVALID_TARGET_PATH", "target path must start with '/'")

        parsed = urlsplit(norm_origin)
        scheme = parsed.scheme
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        target_url = f"{norm_origin}{path_and_query}"
        body_sha = hashlib.sha256(body or b"").hexdigest()
        eff_method = method.upper()

        # 3. Canonical Sentinel + ForwardProxy path (mandatory in production; also preferred in dev/test when wired).
        use_canonical_proxy = (
            self._profile == "production"
            or self._transport is not None
            or (self._permit_issuer is not None and self._egress_proxy_url is not None)
        )
        if use_canonical_proxy:
            transport = self._get_transport()
            dest = EgressDestination(
                scheme=scheme,
                host=host,
                port=port,
                method=eff_method,
                target_path=path_and_query,
                body_sha256=body_sha,
            )
            permit = self._issue_permit(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                dest=dest,
            )
            host_header = (
                host if (scheme == "https" and port == 443) or (scheme == "http" and port == 80) else f"{host}:{port}"
            )
            try:
                resp: HttpTransportResponse = _run_sync(
                    transport.send(
                        method=eff_method,
                        target_url=target_url,
                        host_header=host_header,
                        headers=dict(headers),
                        body=body,
                        timeout_s=timeout_s,
                        max_response_bytes=max_response_bytes,
                        permit=permit,
                        expected_origin=norm_origin,
                        allow_insecure_for_tests=is_local_fixture,
                    )
                )
            except ConnectorError as exc:
                if exc.post_send:
                    return ChannelEgressResponse(
                        status=int(exc.http_status or 504),
                        headers={},
                        body=b"",
                        via_sentinel_proxy=True,
                        outcome_unknown=True,
                    )
                raise
            if resp.status in _REDIRECT_STATUSES:
                raise ChannelEgressError("UNAPPROVED_REDIRECT", f"redirect {resp.status} rejected")
            return ChannelEgressResponse(
                status=int(resp.status),
                headers={k.lower(): v for k, v in resp.headers},
                body=resp.body,
                via_sentinel_proxy=True,
                outcome_unknown=False,
            )

        # 4. Explicit non-production dev/test fixture boundary ONLY (never reachable in production).
        if not is_local_fixture and self._dev_test_http_fn is None:
            raise ChannelEgressError(
                "EGRESS_PROXY_AND_PERMIT_REQUIRED",
                "non-fixture channel egress requires Sentinel permit issuer and AIAGENT_EGRESS_PROXY",
            )

        if self._dev_test_http_fn is not None:
            status, r_hdrs, raw = self._dev_test_http_fn(eff_method, target_url, dict(headers), body, timeout_s)
            if status in _REDIRECT_STATUSES:
                raise ChannelEgressError("UNAPPROVED_REDIRECT", f"redirect {status} rejected")
            return ChannelEgressResponse(
                status=int(status),
                headers={k.lower(): v for k, v in r_hdrs.items()},
                body=raw,
                via_sentinel_proxy=False,
                outcome_unknown=False,
            )

        # Explicitly authorized loopback HTTP fixture in dev/test only (never follows redirects).
        req = urllib.request.Request(target_url, data=body, headers=dict(headers), method=eff_method)  # noqa: S310
        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(req, timeout=timeout_s) as resp_fp:
                st = int(getattr(resp_fp, "status", 200))
                if st in _REDIRECT_STATUSES:
                    raise ChannelEgressError("UNAPPROVED_REDIRECT", f"redirect {st} rejected")
                hdrs = {k.lower(): v for k, v in resp_fp.headers.items()}
                raw = resp_fp.read(max_response_bytes)
                return ChannelEgressResponse(status=st, headers=hdrs, body=raw, via_sentinel_proxy=False)
        except urllib.error.HTTPError as exc:
            if int(exc.code) in _REDIRECT_STATUSES:
                raise ChannelEgressError("UNAPPROVED_REDIRECT", f"redirect {exc.code} rejected") from None
            hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            raw = exc.read(64 * 1024) if exc.fp is not None else b""
            return ChannelEgressResponse(status=int(exc.code), headers=hdrs, body=raw, via_sentinel_proxy=False)
        except ChannelEgressError:
            raise
        except TimeoutError:
            return ChannelEgressResponse(
                status=504, headers={}, body=b"", via_sentinel_proxy=False, outcome_unknown=True
            )
        except Exception:
            return ChannelEgressResponse(
                status=503, headers={}, body=b"", via_sentinel_proxy=False, outcome_unknown=True
            )


def make_sentinel_channel_permit_issuer(sentinel: Any) -> ChannelPermitIssuer:
    """Adapt RpcSentinel / LocalSentinel to ChannelPermitIssuer without exposing broad privileges."""

    def _issue(
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        operation: str,
        dest: EgressDestination,
    ) -> str:
        from aiagent_gateways.executors import Destination

        gw_dest = Destination(
            scheme=dest.scheme,
            host=dest.host,
            port=dest.port,
            method=dest.method,
            target_path=dest.target_path,
            body_sha256=dest.body_sha256,
        )
        return str(
            sentinel.authorize_connector_control(
                tenant_id,
                owner_user_id,
                workspace_id,
                provider_id,
                operation,
                gw_dest,
            )
        )

    return _issue
