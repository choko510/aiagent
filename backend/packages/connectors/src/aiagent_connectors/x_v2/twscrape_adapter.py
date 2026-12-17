"""Hardened twscrape 0.21.1 production adapter implementing XProviderPort (R3).

Security & isolation invariants:
- Unconditionally disables PostHog telemetry (TWS_TELEMETRY=0, DO_NOT_TRACK=1).
- Neutralizes twscrape.models._write_dump and twscrape.queue_client.dump_rep (zero /tmp/twscrape dumps).
- Always constructs twscrape.API with debug=False.
- Zero-disk, single-account, no-rotation InMemorySingleAccountPool (never creates accounts.db).
- Strict tenant/owner isolation: synthetic username f"t_{tenant_id}_{owner_id}", per-call RAM pool,
  and deterministic XClIdGenStore.items cleanup after every execution.
- Full Sentinel egress binding on both Account.make_client and twscrape.xclid._make_client.
- Strictly read-only (zero write capabilities).
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import inspect
import os
import re
import uuid
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

# Enforce hardened environment BEFORE importing twscrape so telemetry is disabled at import time.
os.environ["TWS_TELEMETRY"] = "0"
os.environ["DO_NOT_TRACK"] = "1"

import httpx
import twscrape.models as _twscrape_models
import twscrape.queue_client as _twscrape_queue_client
import twscrape.telemetry as _twscrape_telemetry
import twscrape.xclid as _twscrape_xclid
from aiagent_core.logging import redact as _redact_registered_secrets
from aiagent_core.logging import register_secret
from twscrape import API, Account, AccountsPool
from twscrape.account import TOKEN as _TWS_BEARER_TOKEN
from twscrape.account import has_required_cookies
from twscrape.accounts_pool import AccountInfo, NoAccountError
from twscrape.http import (
    ConnectError,
    HttpClient,
    HttpMethod,
    HttpStatusError,
    NetworkError,
    Response,
    _resolve_browser,
)
from twscrape.models import (
    ParseError,
    Trend,
    Tweet,
    User,
    UserParseError,
)
from twscrape.queue_client import (
    AbortReqError,
    ApiError,
    GqlFeaturesOutdatedError,
    XClIdGenStore,
)
from twscrape.xclid import XClIdAccountError, XClIdParseError

from aiagent_connectors.x_v2.contracts import (
    XCapability,
    XConnectionState,
    XConnectionStatus,
    XCoverageReport,
    XErrorCode,
    XExecutionContext,
    XMediaItem,
    XPostObservation,
    XProviderError,
    XProviderId,
    XPublicMetrics,
    XQueryResult,
    XReferencedPost,
    XResearchQuery,
    XTrendItem,
    XUserProfile,
    build_evidence_refs,
    dedupe_posts_preserving_relations,
    filter_posts_utc_half_open,
    is_valid_x_snowflake_id,
)
from aiagent_connectors.x_v2.sentinel_transport import (
    SentinelEgressPolicy,
    SentinelHttpxTransport,
    SentinelPermitContext,
)

TWSCRAPE_PROVIDER_ID: XProviderId = "twscrape"
TWSCRAPE_PROVIDER_VERSION = "0.21.1"

TWSCRAPE_SUPPORTED_CAPABILITIES: frozenset[XCapability] = frozenset(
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

_VOLUME_RE = re.compile(r"([\d,.]+)\s*([KMBkmb])?")
_COOKIE_ONLY_SENTINEL = "_"
_SECRET_KV_RE = re.compile(
    r"(?i)\b(auth_token|ct0|x-csrf-token|cookie|authorization)\b(\s*[=:]\s*)(?:Bearer\s+)?['\"]?[^\s;,'\"\r\n]+['\"]?"
)


def _sanitize_twscrape_message(message: str) -> str:
    """Redact sensitive header/cookie values and registered secrets from error messages."""
    sanitized = _redact_registered_secrets(message)
    return _SECRET_KV_RE.sub(r"\1\2[REDACTED]", sanitized)


@dataclass(frozen=True, slots=True)
class _XClIdClientContext:
    policy: SentinelEgressPolicy
    tenant_id: str
    inner_transport_factory: Callable[[], httpx.AsyncBaseTransport] | None
    sentinel_forward_proxy_url: str | None
    timeout_s: float | None
    pre_send_validator: Callable[[httpx.Request], Any] | None = None
    permit_ctx: SentinelPermitContext | None = None


_XCLID_CLIENT_CTX: contextvars.ContextVar[_XClIdClientContext | None] = contextvars.ContextVar(
    "_xclid_client_ctx", default=None
)


def _noop_write_dump(kind: str, e: Exception, x: dict[str, Any], obj: dict[str, Any]) -> None:
    """Neutralized replacement for twscrape.models._write_dump (never writes /tmp/twscrape dumps)."""
    _ = (kind, e, x, obj)


def _noop_dump_rep(rep: Response) -> None:
    """Neutralized replacement for twscrape.queue_client.dump_rep (never writes /tmp/twscrape-* dumps)."""
    _ = rep


def _noop_telemetry_capture(event: str, properties: dict[str, Any] | None = None) -> None:
    """Neutralized replacement for twscrape.telemetry.capture."""
    _ = (event, properties)


def _noop_telemetry_flush() -> None:
    """Neutralized replacement for twscrape.telemetry.flush."""
    return None


def _sentinel_xclid_make_client(
    proxy: str | None = None,
    cookies: dict[str, str] | None = None,
) -> HttpClient:
    """ContextVar-backed twscrape.xclid._make_client wrapper; fails closed when no Sentinel context is bound."""
    _ = proxy
    ctx = _XCLID_CLIENT_CTX.get()
    if ctx is None:
        raise _SentinelAbortError(
            XErrorCode.SENTINEL_DENIED,
            "twscrape xclid client requested without an active Sentinel egress context (fail-closed)",
            provider_id=TWSCRAPE_PROVIDER_ID,
        )
    inner = ctx.inner_transport_factory() if ctx.inner_transport_factory is not None else None
    return SentinelTwscrapeHttpClient(
        policy=ctx.policy,
        tenant_id=ctx.tenant_id,
        headers={"user-agent": "@chrome"},
        cookies=dict(cookies or {}),
        inner_transport=inner,
        sentinel_forward_proxy_url=ctx.sentinel_forward_proxy_url,
        timeout_s=ctx.timeout_s,
        pre_send_validator=ctx.pre_send_validator,
        permit_ctx=ctx.permit_ctx,
    )


def harden_twscrape_runtime() -> None:
    """Idempotently disable PostHog telemetry, neutralize disk dumps, and bind xclid to Sentinel."""
    os.environ["TWS_TELEMETRY"] = "0"
    os.environ["DO_NOT_TRACK"] = "1"
    _twscrape_models._write_dump = _noop_write_dump
    _twscrape_queue_client.dump_rep = _noop_dump_rep
    _twscrape_telemetry.capture = _noop_telemetry_capture
    _twscrape_telemetry.flush = _noop_telemetry_flush
    _twscrape_xclid._make_client = _sentinel_xclid_make_client


# Apply hardening immediately on module import.
harden_twscrape_runtime()


class _SentinelAbortError(XProviderError, AbortReqError):  # type: ignore[misc]
    """Dual subclass so QueueClient aborts immediately without retrying Sentinel denials or budget caps."""


class _MaxPagesReachedError(AbortReqError):  # type: ignore[misc]
    """Internal abort signal raised when a GraphQL stream hits query.budget.max_pages."""


class SingleAccountPoolExhausted(NoAccountError):  # type: ignore[misc]
    """Raised immediately by InMemorySingleAccountPool when the single tenant account cannot proceed."""

    def __init__(
        self,
        reason: Literal["rate_limited", "inactive", "restricted", "unavailable"],
        message: str,
        *,
        unlock_at: int | None = None,
        detail: str | None = None,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.unlock_at = unlock_at
        self.detail = detail


@dataclass(frozen=True, slots=True)
class TwscrapeCredentials:
    """Session cookies for a single tenant/owner X account."""

    cookies: dict[str, str]
    user_agent: str = "@chrome"


CredentialResolver = Callable[
    [XExecutionContext],
    Awaitable[TwscrapeCredentials | dict[str, str] | None] | TwscrapeCredentials | dict[str, str] | None,
]


@dataclass(slots=True)
class _PageBudgetTracker:
    """Tracks GraphQL page requests within a single execute() call."""

    max_pages: int
    pages_read: int = 0

    def record_request(self, url: str) -> None:
        if "/i/api/graphql/" in url:
            if self.pages_read >= self.max_pages:
                raise _MaxPagesReachedError(f"Reached max_pages={self.max_pages}")
            self.pages_read += 1


class SentinelTwscrapeHttpClient(HttpClient):  # type: ignore[misc]
    """twscrape HttpClient bound to SentinelHttpxTransport (or optional Sentinel forward proxy)."""

    backend = "httpx"

    def __init__(
        self,
        *,
        policy: SentinelEgressPolicy,
        tenant_id: str,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        seed: int | None = None,
        inner_transport: httpx.AsyncBaseTransport | None = None,
        sentinel_forward_proxy_url: str | None = None,
        timeout_s: float | None = None,
        page_tracker: _PageBudgetTracker | None = None,
        pre_send_validator: Callable[[httpx.Request], Any] | None = None,
        permit_ctx: SentinelPermitContext | None = None,
    ) -> None:
        self._policy = policy
        self._tenant_id = tenant_id
        self._sentinel_forward_proxy_url = sentinel_forward_proxy_url
        self._page_tracker = page_tracker

        resolved_headers = dict(headers or {})
        ua_string, _ = _resolve_browser(resolved_headers.get("user-agent"), seed=seed)
        resolved_headers["user-agent"] = ua_string

        self.backend = "httpx"
        if inner_transport is not None:
            base_inner: httpx.AsyncBaseTransport = inner_transport
        elif sentinel_forward_proxy_url:
            base_inner = httpx.AsyncHTTPTransport(proxy=sentinel_forward_proxy_url, retries=0)
        else:
            base_inner = httpx.AsyncHTTPTransport(retries=0)
        sentinel_transport = SentinelHttpxTransport(
            base_inner,
            policy,
            provider_id=TWSCRAPE_PROVIDER_ID,
            tenant_id=tenant_id,
            pre_send_validator=pre_send_validator,
            permit_ctx=permit_ctx,
        )
        effective_timeout = min(timeout_s, policy.max_timeout_s) if timeout_s is not None else policy.max_timeout_s
        self._client = httpx.AsyncClient(
            transport=sentinel_transport,
            headers=resolved_headers,
            follow_redirects=True,
            timeout=effective_timeout,
        )
        for name, value in (cookies or {}).items():
            self._client.cookies.set(name, value, domain=".x.com")

    @property
    def cookies(self) -> Any:
        return self._client.cookies

    @property
    def headers(self) -> Any:
        return self._client.headers

    async def request(self, method: HttpMethod, url: str, **kwargs: Any) -> Response:
        if self._page_tracker is not None:
            self._page_tracker.record_request(url)

        try:
            raw_resp = await self._client.request(method, url, **kwargs)
            return Response(raw_resp)
        except XProviderError as exc:
            raise _SentinelAbortError(
                exc.code,
                exc.message,
                provider_id=exc.provider_id or TWSCRAPE_PROVIDER_ID,
                capability=exc.capability,
                http_status=exc.http_status,
                rate_limit_reset=exc.rate_limit_reset,
                retryable=exc.retryable,
            ) from exc
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            raise ConnectError(str(exc)) from exc
        except (httpx.ReadTimeout, httpx.WriteTimeout, httpx.PoolTimeout, httpx.ProxyError) as exc:
            raise NetworkError(str(exc)) from exc

    async def aclose(self) -> None:
        await self._client.aclose()


@dataclass
class SentinelBoundAccount(Account):  # type: ignore[misc]
    """twscrape.Account subclass whose make_client() always returns a SentinelTwscrapeHttpClient."""

    sentinel_policy: SentinelEgressPolicy = field(default_factory=SentinelEgressPolicy, repr=False, compare=False)
    tenant_id: str = field(default="", repr=False, compare=False)
    inner_transport_factory: Callable[[], httpx.AsyncBaseTransport] | None = field(
        default=None, repr=False, compare=False
    )
    sentinel_forward_proxy_url: str | None = field(default=None, repr=False, compare=False)
    timeout_s: float | None = field(default=None, repr=False, compare=False)
    page_tracker: _PageBudgetTracker | None = field(default=None, repr=False, compare=False)
    pre_send_validator: Callable[[httpx.Request], Any] | None = field(default=None, repr=False, compare=False)
    permit_ctx: SentinelPermitContext | None = field(default=None, repr=False, compare=False)

    def __repr__(self) -> str:
        return f"SentinelBoundAccount(username={self.username!r}, active={self.active!r}, tenant_id={self.tenant_id!r})"

    def make_client(self, proxy: str | None = None) -> HttpClient:
        # Ignore arbitrary proxy overrides; only explicit sentinel_forward_proxy_url is permitted.
        _ = proxy
        headers = {**self.headers}
        headers["user-agent"] = self.user_agent
        headers["content-type"] = "application/json"
        headers["authorization"] = _TWS_BEARER_TOKEN
        headers["x-twitter-active-user"] = "yes"
        headers["x-twitter-client-language"] = "en"
        if "ct0" in self.cookies:
            headers["x-csrf-token"] = self.cookies["ct0"]

        seed = int(hashlib.sha256(self.username.encode()).hexdigest()[:8], 16)
        inner = self.inner_transport_factory() if self.inner_transport_factory is not None else None
        return SentinelTwscrapeHttpClient(
            policy=self.sentinel_policy,
            tenant_id=self.tenant_id,
            headers=headers,
            cookies=dict(self.cookies),
            seed=seed,
            inner_transport=inner,
            sentinel_forward_proxy_url=self.sentinel_forward_proxy_url,
            timeout_s=self.timeout_s,
            page_tracker=self.page_tracker,
            pre_send_validator=self.pre_send_validator,
            permit_ctx=self.permit_ctx,
        )


def make_synthetic_username(tenant_id: str, owner_id: str) -> str:
    """Construct a collision-free, per-invocation tenant/owner synthetic username for RAM-only isolation."""
    digest = hashlib.sha256(f"{len(tenant_id)}:{tenant_id}:{owner_id}".encode()).hexdigest()[:16]
    return f"t_{digest}_{uuid.uuid4().hex[:8]}"


class InMemorySingleAccountPool(AccountsPool):  # type: ignore[misc]
    """Zero-disk, single-account, no-rotation AccountsPool strictly scoped to one tenant/owner."""

    def __init__(self, account: Account) -> None:
        super().__init__(
            db_file=":memory:",
            raise_when_no_account=True,
            wait_timeout=0.0,
            wait_interval=0.0,
        )
        self._account: Account = account
        self._locked_until: int | None = None
        self._inactive_reason: str | None = None
        self._restricted: bool = False
        self._restricted_reason: str | None = None

    @property
    def account(self) -> Account:
        return self._account

    def _raise_if_exhausted(self, queue: str) -> None:
        if self._restricted:
            raise SingleAccountPoolExhausted(
                "restricted",
                f"Account {self._account.username} is restricted on queue {queue}",
                detail=self._restricted_reason,
            )
        if self._inactive_reason is not None or not self._account.active:
            raise SingleAccountPoolExhausted(
                "inactive",
                f"Account {self._account.username} is inactive on queue {queue}: {self._inactive_reason or 'inactive'}",
                detail=self._inactive_reason,
            )
        if self._locked_until is not None:
            raise SingleAccountPoolExhausted(
                "rate_limited",
                f"Account {self._account.username} is rate-limited on queue {queue} until {self._locked_until}",
                unlock_at=self._locked_until,
                detail="rate_limited",
            )

    async def get_for_queue(self, queue: str) -> Account | None:
        self._raise_if_exhausted(queue)
        self._account.last_used = datetime.now(UTC)
        return self._account

    async def get_for_queue_or_wait(self, queue: str) -> Account | None:
        # Never sleep, never rotate: fail-closed immediately if locked/inactive/restricted.
        self._raise_if_exhausted(queue)
        self._account.last_used = datetime.now(UTC)
        return self._account

    async def lock_until(self, username: str, queue: str, unlock_at: int, req_count: int = 0) -> None:
        if username == self._account.username:
            self._locked_until = int(unlock_at)
            self._account.locks[queue] = datetime.fromtimestamp(unlock_at, tz=UTC)
            self._account.stats[queue] = self._account.stats.get(queue, 0) + req_count
            self._account.last_used = datetime.now(UTC)

    async def unlock(self, username: str, queue: str, req_count: int = 0) -> None:
        if username == self._account.username:
            self._account.locks.pop(queue, None)
            self._account.stats[queue] = self._account.stats.get(queue, 0) + req_count
            self._account.last_used = datetime.now(UTC)

    async def mark_inactive(self, username: str, error_msg: str | None) -> None:
        if username == self._account.username:
            self._account.active = False
            self._account.error_msg = error_msg
            self._inactive_reason = error_msg or "account_inactive"

    async def mark_restricted(self, username: str, error_msg: str | None = None) -> None:
        if username == self._account.username:
            self._account.active = False
            self._account.error_msg = error_msg or "account_restricted"
            self._restricted = True
            self._restricted_reason = error_msg or "account_restricted"

    async def next_available_at(self, queue: str) -> str | None:
        _ = queue
        return None

    async def get(self, username: str) -> Account:
        if username != self._account.username:
            raise ValueError(f"Account {username} not found")
        return self._account

    async def get_account(self, username: str) -> Account | None:
        return self._account if username == self._account.username else None

    async def get_all(self) -> list[Account]:
        return [self._account]

    async def save(self, account: Account) -> None:
        if account.username == self._account.username:
            self._account = account

    async def set_active(self, username: str, active: bool) -> None:
        if username == self._account.username:
            self._account.active = active
            if not active and self._inactive_reason is None:
                self._inactive_reason = "deactivated"

    async def reset_locks(self) -> None:
        self._locked_until = None
        self._account.locks.clear()

    async def add_account(self, *args: Any, **kwargs: Any) -> None:
        raise RuntimeError("InMemorySingleAccountPool is strictly single-account and does not support add_account")

    async def add_account_cookies(self, *args: Any, **kwargs: Any) -> None:
        raise RuntimeError("InMemorySingleAccountPool does not support add_account_cookies")

    async def delete_accounts(self, *args: Any, **kwargs: Any) -> None:
        raise RuntimeError("InMemorySingleAccountPool does not support delete_accounts")

    async def delete_inactive(self) -> None:
        return None

    async def login(self, account: Account) -> bool:
        _ = account
        return False

    async def login_all(self, usernames: list[str] | None = None) -> dict[str, int]:
        _ = usernames
        return {"total": 0, "success": 0, "failed": 0}

    async def relogin(self, usernames: str | list[str]) -> None:
        _ = usernames

    async def relogin_failed(self) -> None:
        return None

    async def reactivate(self, usernames: str | list[str]) -> None:
        _ = usernames

    async def stats(self) -> dict[str, int]:
        return {
            "total": 1,
            "active": 1 if self._account.active and not self._restricted else 0,
            "inactive": 0 if self._account.active and not self._restricted else 1,
        }

    async def accounts_info(self) -> list[AccountInfo]:
        return [
            {
                "username": self._account.username,
                "login_method": self._account.login_method,
                "logged_in": self._account.has_session,
                "active": self._account.active,
                "last_used": self._account.last_used,
                "total_req": sum(self._account.stats.values()),
                "error_msg": str(self._account.error_msg)[:60] if self._account.error_msg else None,
            }
        ]


@contextlib.asynccontextmanager
async def _scoped_xclid_client(
    *,
    policy: SentinelEgressPolicy,
    tenant_id: str,
    inner_transport_factory: Callable[[], httpx.AsyncBaseTransport] | None,
    sentinel_forward_proxy_url: str | None,
    timeout_s: float | None,
    pre_send_validator: Callable[[httpx.Request], Any] | None = None,
    permit_ctx: SentinelPermitContext | None = None,
) -> AsyncIterator[None]:
    """Bind a ContextVar Sentinel egress context so concurrent XClIdGen.create() calls route through Sentinel."""
    harden_twscrape_runtime()
    token = _XCLID_CLIENT_CTX.set(
        _XClIdClientContext(
            policy=policy,
            tenant_id=tenant_id,
            inner_transport_factory=inner_transport_factory,
            sentinel_forward_proxy_url=sentinel_forward_proxy_url,
            timeout_s=timeout_s,
            pre_send_validator=pre_send_validator,
            permit_ctx=permit_ctx,
        )
    )
    try:
        yield
    finally:
        _XCLID_CLIENT_CTX.reset(token)


def _dt_to_utc_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC).isoformat().replace("+00:00", "Z")
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _extract_id_str(id_str: str | None, id_int: int | None) -> str | None:
    if isinstance(id_str, str) and id_str.strip():
        candidate = id_str.strip()
        if is_valid_x_snowflake_id(candidate):
            return candidate
    if isinstance(id_int, int) and id_int > 0:
        candidate = str(id_int)
        if is_valid_x_snowflake_id(candidate):
            return candidate
    return None


def _extract_media_items(tweet: Tweet) -> tuple[XMediaItem, ...]:
    media = getattr(tweet, "media", None)
    if media is None:
        return ()

    items: list[XMediaItem] = []
    for photo in getattr(media, "photos", None) or ():
        mid = _extract_id_str(getattr(photo, "id_str", None), getattr(photo, "id", None))
        items.append(
            XMediaItem(
                media_id=mid,
                media_type="photo",
                url=getattr(photo, "url", None),
                alt_text=getattr(photo, "altText", None),
                width=getattr(photo, "width", None),
                height=getattr(photo, "height", None),
            )
        )

    for video in getattr(media, "videos", None) or ():
        mid = _extract_id_str(getattr(video, "id_str", None), getattr(video, "id", None))
        variants = getattr(video, "variants", None) or []
        best_url: str | None = None
        if variants:
            best = max(variants, key=lambda v: getattr(v, "bitrate", 0) or 0)
            best_url = getattr(best, "url", None)
        items.append(
            XMediaItem(
                media_id=mid,
                media_type="video",
                url=best_url,
                preview_url=getattr(video, "thumbnailUrl", None),
                alt_text=getattr(video, "altText", None),
                width=getattr(video, "width", None),
                height=getattr(video, "height", None),
                duration_ms=getattr(video, "duration", None),
            )
        )

    for anim in getattr(media, "animated", None) or ():
        mid = _extract_id_str(getattr(anim, "id_str", None), getattr(anim, "id", None))
        items.append(
            XMediaItem(
                media_id=mid,
                media_type="animated_gif",
                url=getattr(anim, "videoUrl", None),
                preview_url=getattr(anim, "thumbnailUrl", None),
                alt_text=getattr(anim, "altText", None),
                width=getattr(anim, "width", None),
                height=getattr(anim, "height", None),
            )
        )

    return tuple(items)


def _extract_referenced_posts(tweet: Tweet) -> tuple[XReferencedPost, ...]:
    refs: list[XReferencedPost] = []

    reply_id = _extract_id_str(
        getattr(tweet, "inReplyToTweetIdStr", None),
        getattr(tweet, "inReplyToTweetId", None),
    )
    if reply_id is not None:
        reply_user = getattr(tweet, "inReplyToUser", None)
        reply_author_id = (
            _extract_id_str(getattr(reply_user, "id_str", None), getattr(reply_user, "id", None))
            if reply_user is not None
            else None
        )
        refs.append(
            XReferencedPost(
                relation="replied_to",
                post_id=reply_id,
                author_user_id=reply_author_id,
                source_url=f"https://x.com/i/web/status/{reply_id}",
            )
        )

    qt_obj = getattr(tweet, "quotedTweet", None)
    qt_id = _extract_id_str(
        getattr(tweet, "quotedTweetIdStr", None) or (getattr(qt_obj, "id_str", None) if qt_obj else None),
        getattr(tweet, "quotedTweetId", None) or (getattr(qt_obj, "id", None) if qt_obj else None),
    )
    if qt_id is not None:
        qt_user = getattr(qt_obj, "user", None) if qt_obj is not None else None
        qt_author_id = (
            _extract_id_str(getattr(qt_user, "id_str", None), getattr(qt_user, "id", None))
            if qt_user is not None
            else None
        )
        qt_url = getattr(qt_obj, "url", None) if qt_obj is not None else None
        refs.append(
            XReferencedPost(
                relation="quoted",
                post_id=qt_id,
                author_user_id=qt_author_id,
                source_url=qt_url or f"https://x.com/i/web/status/{qt_id}",
            )
        )

    rt_obj = getattr(tweet, "retweetedTweet", None)
    rt_id = _extract_id_str(
        getattr(tweet, "retweetedTweetIdStr", None) or (getattr(rt_obj, "id_str", None) if rt_obj else None),
        getattr(tweet, "retweetedTweetId", None) or (getattr(rt_obj, "id", None) if rt_obj else None),
    )
    if rt_id is not None:
        rt_user = getattr(rt_obj, "user", None) if rt_obj is not None else None
        rt_author_id = (
            _extract_id_str(getattr(rt_user, "id_str", None), getattr(rt_user, "id", None))
            if rt_user is not None
            else None
        )
        rt_url = getattr(rt_obj, "url", None) if rt_obj is not None else None
        refs.append(
            XReferencedPost(
                relation="reposted",
                post_id=rt_id,
                author_user_id=rt_author_id,
                source_url=rt_url or f"https://x.com/i/web/status/{rt_id}",
            )
        )

    return tuple(refs)


def normalize_twscrape_tweet(
    tweet: Tweet,
    *,
    retrieved_at: str,
    source_query_kind: str,
    provider_version: str = TWSCRAPE_PROVIDER_VERSION,
) -> XPostObservation:
    """Normalize a twscrape.models.Tweet into a canonical XPostObservation."""
    post_id = _extract_id_str(getattr(tweet, "id_str", None), getattr(tweet, "id", None))
    if post_id is None:
        raise ParseError(f"Tweet missing valid decimal post_id: {getattr(tweet, 'id_str', None)!r}")

    user = getattr(tweet, "user", None)
    author_user_id = (
        _extract_id_str(getattr(user, "id_str", None), getattr(user, "id", None)) if user is not None else None
    )
    if author_user_id is None:
        raise ParseError(f"Tweet {post_id} missing valid decimal author_user_id")

    missing: list[str] = []

    author_username = getattr(user, "username", None) or None
    if author_username is None:
        missing.append("author_username")

    author_display_name = getattr(user, "displayname", None) or None
    if author_display_name is None:
        missing.append("author_display_name")

    text = getattr(tweet, "rawContent", None)
    if text is None:
        missing.append("text")

    created_at = _dt_to_utc_iso(getattr(tweet, "date", None))
    if created_at is None:
        missing.append("created_at")

    conv_id = _extract_id_str(
        getattr(tweet, "conversationIdStr", None),
        getattr(tweet, "conversationId", None),
    )

    reply_count = getattr(tweet, "replyCount", None)
    repost_count = getattr(tweet, "retweetCount", None)
    like_count = getattr(tweet, "likeCount", None)
    quote_count = getattr(tweet, "quoteCount", None)
    bookmark_count = getattr(tweet, "bookmarkedCount", None)
    view_count = getattr(tweet, "viewCount", None)

    for metric_name, metric_val in (
        ("metrics.reply_count", reply_count),
        ("metrics.repost_count", repost_count),
        ("metrics.like_count", like_count),
        ("metrics.quote_count", quote_count),
        ("metrics.bookmark_count", bookmark_count),
        ("metrics.view_count", view_count),
    ):
        if metric_val is None:
            missing.append(metric_name)

    raw_url = getattr(tweet, "url", None)
    source_url = (
        raw_url
        if isinstance(raw_url, str) and raw_url.startswith("https://")
        else f"https://x.com/i/web/status/{post_id}"
    )

    lang = getattr(tweet, "lang", None) or None

    return XPostObservation(
        post_id=post_id,
        author_user_id=author_user_id,
        author_username=author_username,
        author_display_name=author_display_name,
        text=text,
        created_at=created_at,
        retrieved_at=retrieved_at,
        source_url=source_url,
        conversation_id=conv_id,
        referenced_posts=_extract_referenced_posts(tweet),
        media=_extract_media_items(tweet),
        metrics=XPublicMetrics(
            reply_count=reply_count,
            repost_count=repost_count,
            like_count=like_count,
            quote_count=quote_count,
            bookmark_count=bookmark_count,
            view_count=view_count,
        ),
        lang=lang,
        provider_id=TWSCRAPE_PROVIDER_ID,
        provider_version=provider_version,
        missing_fields=tuple(missing),
        provenance={"untrusted_input": True, "source_query_kind": source_query_kind},
    )


def normalize_twscrape_user(
    user: User,
    *,
    provider_version: str = TWSCRAPE_PROVIDER_VERSION,
) -> XUserProfile:
    """Normalize a twscrape.models.User into a canonical XUserProfile."""
    user_id = _extract_id_str(getattr(user, "id_str", None), getattr(user, "id", None))
    if user_id is None:
        raise UserParseError(f"User missing valid decimal user_id: {getattr(user, 'id_str', None)!r}")

    missing: list[str] = []
    username = getattr(user, "username", None) or None
    if username is None:
        missing.append("username")

    display_name = getattr(user, "displayname", None) or None
    if display_name is None:
        missing.append("display_name")

    description = getattr(user, "rawDescription", None)
    if description is None:
        missing.append("description")

    created_at = _dt_to_utc_iso(getattr(user, "created", None))
    if created_at is None:
        missing.append("created_at")

    return XUserProfile(
        user_id=user_id,
        username=username,
        display_name=display_name,
        description=description,
        created_at=created_at,
        followers_count=getattr(user, "followersCount", None),
        following_count=getattr(user, "friendsCount", None),
        statuses_count=getattr(user, "statusesCount", None),
        verified=getattr(user, "verified", None),
        protected=getattr(user, "protected", None),
        profile_image_url=getattr(user, "profileImageUrl", None) or None,
        provider_id=TWSCRAPE_PROVIDER_ID,
        provider_version=provider_version,
        missing_fields=tuple(missing),
    )


def _parse_trend_volume(meta_description: str | None) -> int | None:
    if not meta_description:
        return None
    match = _VOLUME_RE.search(meta_description)
    if not match:
        return None
    num_str = match.group(1).replace(",", "")
    suffix = (match.group(2) or "").upper()
    try:
        base = float(num_str)
    except ValueError:
        return None
    mult = {"K": 1_000, "M": 1_000_000, "B": 1_000_000_000}.get(suffix, 1)
    return int(base * mult)


def normalize_twscrape_trend(
    trend: Trend,
    *,
    provider_version: str = TWSCRAPE_PROVIDER_VERSION,
) -> XTrendItem:
    """Normalize a twscrape.models.Trend into a canonical XTrendItem."""
    trend_url = getattr(trend, "trend_url", None)
    trend_meta = getattr(trend, "trend_metadata", None)
    meta_desc = getattr(trend_meta, "meta_description", None) if trend_meta is not None else None
    category = getattr(trend_meta, "domain_context", None) if trend_meta is not None else None
    query_str = getattr(trend_url, "url", None) if trend_url is not None else None
    return XTrendItem(
        name=trend.name,
        query=query_str or trend.name,
        post_volume=_parse_trend_volume(meta_desc),
        category=category,
        provider_id=TWSCRAPE_PROVIDER_ID,
        provider_version=provider_version,
    )


def map_twscrape_exception(
    exc: BaseException,
    *,
    capability: XCapability,
    partial_result: XQueryResult | None = None,
) -> XProviderError:
    """Map twscrape/httpx/pool exceptions to normalized XProviderError taxonomy without leaking secrets."""
    if isinstance(exc, XProviderError):
        clean_msg = _sanitize_twscrape_message(exc.message)
        if clean_msg == exc.message and not (partial_result is not None and exc.partial_result is None):
            return exc
        return XProviderError(
            exc.code,
            clean_msg,
            provider_id=exc.provider_id or TWSCRAPE_PROVIDER_ID,
            capability=exc.capability or capability,
            http_status=exc.http_status,
            rate_limit_reset=exc.rate_limit_reset,
            retryable=exc.retryable,
            partial_result=exc.partial_result if exc.partial_result is not None else partial_result,
        )

    if isinstance(exc, asyncio.CancelledError):
        return XProviderError(
            XErrorCode.CANCELLED,
            "twscrape execution cancelled",
            provider_id=TWSCRAPE_PROVIDER_ID,
            capability=capability,
            partial_result=partial_result,
        )

    safe_msg = _sanitize_twscrape_message(str(exc))

    if isinstance(exc, TimeoutError):
        return XProviderError(
            XErrorCode.TIMEOUT,
            f"twscrape execution timed out: {safe_msg}",
            provider_id=TWSCRAPE_PROVIDER_ID,
            capability=capability,
            retryable=True,
            partial_result=partial_result,
        )

    if isinstance(exc, SingleAccountPoolExhausted):
        detail_l = (exc.detail or str(exc)).lower()
        if exc.reason == "rate_limited":
            return XProviderError(
                XErrorCode.RATE_LIMITED,
                safe_msg,
                provider_id=TWSCRAPE_PROVIDER_ID,
                capability=capability,
                http_status=429,
                rate_limit_reset=exc.unlock_at,
                retryable=True,
                partial_result=partial_result,
            )
        if exc.reason == "restricted":
            return XProviderError(
                XErrorCode.ACCOUNT_SUSPENDED,
                safe_msg,
                provider_id=TWSCRAPE_PROVIDER_ID,
                capability=capability,
                partial_result=partial_result,
            )
        if exc.reason == "inactive":
            if "(64)" in detail_l or "suspended" in detail_l:
                code = XErrorCode.ACCOUNT_SUSPENDED
                status = 403
            elif "(326)" in detail_l or "403" in detail_l or "forbidden" in detail_l or "denied" in detail_l:
                code = XErrorCode.FORBIDDEN
                status = 403
            else:
                code = XErrorCode.NEEDS_REAUTH
                status = 401
            return XProviderError(
                code,
                safe_msg,
                provider_id=TWSCRAPE_PROVIDER_ID,
                capability=capability,
                http_status=status,
                partial_result=partial_result,
            )
        return XProviderError(
            XErrorCode.LOGIN_REQUIRED,
            safe_msg,
            provider_id=TWSCRAPE_PROVIDER_ID,
            capability=capability,
            partial_result=partial_result,
        )

    if isinstance(exc, NoAccountError):
        return XProviderError(
            XErrorCode.LOGIN_REQUIRED,
            safe_msg,
            provider_id=TWSCRAPE_PROVIDER_ID,
            capability=capability,
            partial_result=partial_result,
        )

    if isinstance(exc, (ParseError, UserParseError)):
        return XProviderError(
            XErrorCode.PARSE_ERROR,
            safe_msg,
            provider_id=TWSCRAPE_PROVIDER_ID,
            capability=capability,
            partial_result=partial_result,
        )

    if isinstance(exc, XClIdParseError):
        msg_l = str(exc).lower()
        if "cloudflare" in msg_l or "challenge" in msg_l or "captcha" in msg_l:
            return XProviderError(
                XErrorCode.CHALLENGE_OR_CAPTCHA,
                safe_msg,
                provider_id=TWSCRAPE_PROVIDER_ID,
                capability=capability,
                partial_result=partial_result,
            )
        return XProviderError(
            XErrorCode.PROVIDER_CHANGED,
            safe_msg,
            provider_id=TWSCRAPE_PROVIDER_ID,
            capability=capability,
            partial_result=partial_result,
        )

    if isinstance(exc, GqlFeaturesOutdatedError):
        return XProviderError(
            XErrorCode.PROVIDER_CHANGED,
            safe_msg,
            provider_id=TWSCRAPE_PROVIDER_ID,
            capability=capability,
            partial_result=partial_result,
        )

    if isinstance(exc, XClIdAccountError):
        return XProviderError(
            XErrorCode.NEEDS_REAUTH,
            safe_msg,
            provider_id=TWSCRAPE_PROVIDER_ID,
            capability=capability,
            http_status=401,
            partial_result=partial_result,
        )

    if isinstance(exc, HttpStatusError):
        status_code = getattr(exc.response, "status_code", None)
        if status_code == 401:
            code, retryable = XErrorCode.NEEDS_REAUTH, False
        elif status_code == 403:
            code, retryable = XErrorCode.FORBIDDEN, False
        elif status_code == 404:
            code, retryable = XErrorCode.NOT_FOUND, False
        elif status_code == 429:
            code, retryable = XErrorCode.RATE_LIMITED, True
        else:
            code, retryable = XErrorCode.UPSTREAM_ERROR, bool(status_code and status_code >= 500)
        return XProviderError(
            code,
            safe_msg,
            provider_id=TWSCRAPE_PROVIDER_ID,
            capability=capability,
            http_status=status_code,
            retryable=retryable,
            partial_result=partial_result,
        )

    if isinstance(exc, (ApiError, AbortReqError)):
        msg_l = str(exc).lower()
        http_status: int | None = None
        if "cloudflare" in msg_l or "challenge" in msg_l or "captcha" in msg_l:
            code = XErrorCode.CHALLENGE_OR_CAPTCHA
        elif "(64)" in msg_l or "suspended" in msg_l:
            code = XErrorCode.ACCOUNT_SUSPENDED
        elif "(88)" in msg_l or "rate limit" in msg_l or re.search(r"(?<!\d)429(?!\d)", msg_l):
            code = XErrorCode.RATE_LIMITED
            http_status = 429
        elif "(32)" in msg_l or "authenticate" in msg_l or re.search(r"(?<!\d)401(?!\d)", msg_l):
            code = XErrorCode.NEEDS_REAUTH
            http_status = 401
        elif "forbidden" in msg_l or "blocked by" in msg_l or re.search(r"(?<!\d)403(?!\d)", msg_l):
            code = XErrorCode.FORBIDDEN
            http_status = 403
        else:
            code = XErrorCode.UPSTREAM_ERROR
        return XProviderError(
            code,
            safe_msg,
            provider_id=TWSCRAPE_PROVIDER_ID,
            capability=capability,
            http_status=http_status,
            retryable=code in {XErrorCode.RATE_LIMITED, XErrorCode.UPSTREAM_ERROR},
            partial_result=partial_result,
        )

    if isinstance(exc, (NetworkError, ConnectError, httpx.HTTPError)):
        return XProviderError(
            XErrorCode.UPSTREAM_ERROR,
            safe_msg,
            provider_id=TWSCRAPE_PROVIDER_ID,
            capability=capability,
            retryable=True,
            partial_result=partial_result,
        )

    return XProviderError(
        XErrorCode.UPSTREAM_ERROR,
        f"Unexpected twscrape error ({type(exc).__name__}): {safe_msg}",
        provider_id=TWSCRAPE_PROVIDER_ID,
        capability=capability,
        partial_result=partial_result,
    )


class TwscrapeProvider:
    """Production XProviderPort implementation backed by hardened twscrape 0.21.1."""

    def __init__(
        self,
        *,
        credential_resolver: CredentialResolver,
        egress_policy: SentinelEgressPolicy | None = None,
        inner_transport_factory: Callable[[], httpx.AsyncBaseTransport] | None = None,
        sentinel_forward_proxy_url: str | None = None,
        api_factory: Callable[[InMemorySingleAccountPool], Any] | None = None,
        version: str = TWSCRAPE_PROVIDER_VERSION,
        lease_acquirer: Callable[[XExecutionContext, str], Any] | None = None,
        lease_validator: Callable[[Any, str, XExecutionContext], None] | None = None,
    ) -> None:
        harden_twscrape_runtime()
        self._credential_resolver = credential_resolver
        self._lease_acquirer = lease_acquirer
        self._lease_validator = lease_validator
        self._egress_policy = egress_policy if egress_policy is not None else SentinelEgressPolicy()
        self._inner_transport_factory = inner_transport_factory
        self._sentinel_forward_proxy_url = sentinel_forward_proxy_url
        self._api_factory = api_factory
        self._version = version

    def _call_lease_validator(self, lease: Any, purpose: str, ctx: XExecutionContext, req: Any) -> None:
        validator: Any = self._lease_validator
        if validator is None:
            return
        req_host = (getattr(getattr(req, "url", None), "host", None) or "").lower() or None
        try:
            validator(lease, purpose, ctx, host=req_host)
        except TypeError:
            validator(lease, purpose, ctx)

    @property
    def provider_id(self) -> XProviderId:
        return TWSCRAPE_PROVIDER_ID

    @property
    def provider_version(self) -> str:
        return self._version

    @property
    def requires_written_permission(self) -> bool:
        return True

    def supported_capabilities(self) -> frozenset[XCapability]:
        return TWSCRAPE_SUPPORTED_CAPABILITIES

    async def _resolve_credentials(self, ctx: XExecutionContext) -> TwscrapeCredentials | None:
        raw = self._credential_resolver(ctx)
        if inspect.isawaitable(raw):
            raw = await raw
        if raw is None:
            return None
        creds: TwscrapeCredentials | None = None
        if isinstance(raw, TwscrapeCredentials):
            creds = raw
        elif isinstance(raw, dict):
            creds = TwscrapeCredentials(cookies=dict(raw))
        if creds is not None:
            for key in ("auth_token", "ct0"):
                secret_val = creds.cookies.get(key)
                if secret_val:
                    register_secret(secret_val)
        return creds

    def _build_isolated_pool(
        self,
        ctx: XExecutionContext,
        creds: TwscrapeCredentials,
        *,
        timeout_s: float,
        page_tracker: _PageBudgetTracker,
        pre_send_validator: Callable[[httpx.Request], Any] | None = None,
        permit_ctx: SentinelPermitContext | None = None,
    ) -> tuple[InMemorySingleAccountPool, str]:
        username = make_synthetic_username(ctx.tenant_id, ctx.owner_id)
        account = SentinelBoundAccount(
            username=username,
            password=_COOKIE_ONLY_SENTINEL,
            email=_COOKIE_ONLY_SENTINEL,
            email_password=_COOKIE_ONLY_SENTINEL,
            user_agent=creds.user_agent,
            active=True,
            cookies=dict(creds.cookies),
            sentinel_policy=self._egress_policy,
            tenant_id=ctx.tenant_id,
            inner_transport_factory=self._inner_transport_factory,
            sentinel_forward_proxy_url=self._sentinel_forward_proxy_url,
            timeout_s=timeout_s,
            page_tracker=page_tracker,
            pre_send_validator=pre_send_validator,
            permit_ctx=permit_ctx,
        )
        return InMemorySingleAccountPool(account), username

    def _make_api(self, pool: InMemorySingleAccountPool) -> Any:
        if self._api_factory is not None:
            return self._api_factory(pool)
        # Always enforce debug=False so twscrape never dumps payloads to disk.
        return API(pool=pool, debug=False)

    async def verify_session(self, ctx: XExecutionContext) -> XConnectionStatus:
        """Verify twscrape session identity via Sentinel Forward Proxy (R18-04)."""
        ctx.check_run_fence()
        if ctx.is_cancelled():
            raise XProviderError(
                XErrorCode.CANCELLED,
                "twscrape session verification cancelled",
                provider_id=TWSCRAPE_PROVIDER_ID,
                capability=XCapability.SESSION_VERIFY,
            )

        async def _verify_via_sentinel(
            cookies: dict[str, str],
            *,
            pre_send_validator: Callable[[httpx.Request], Any] | None,
            permit_ctx: SentinelPermitContext,
        ) -> XConnectionStatus:
            if self._inner_transport_factory is not None:
                inner = self._inner_transport_factory()
            elif self._sentinel_forward_proxy_url:
                inner = httpx.AsyncHTTPTransport(proxy=self._sentinel_forward_proxy_url)
            else:
                inner = httpx.AsyncHTTPTransport()
            transport = SentinelHttpxTransport(
                inner,
                self._egress_policy,
                provider_id=TWSCRAPE_PROVIDER_ID,
                tenant_id=ctx.tenant_id,
                pre_send_validator=pre_send_validator,
                permit_ctx=permit_ctx,
            )
            headers = {
                "Accept": "application/json",
                "authorization": _TWS_BEARER_TOKEN,
                "x-csrf-token": cookies.get("ct0", ""),
                "x-twitter-auth-type": "OAuth2Session",
                "x-twitter-active-user": "yes",
            }
            async with httpx.AsyncClient(transport=transport, cookies=cookies, timeout=15.0) as client:
                try:
                    resp = await client.get(
                        "https://x.com/i/api/1.1/account/verify_credentials.json",
                        headers=headers,
                    )
                except XProviderError:
                    raise
                except BaseException as exc:
                    mapped = map_twscrape_exception(exc, capability=XCapability.SESSION_VERIFY)
                    if mapped.code in {XErrorCode.SENTINEL_DENIED, XErrorCode.STALE_RUN_FENCE, XErrorCode.CANCELLED}:
                        raise mapped from exc
                    return XConnectionStatus(
                        provider_id=TWSCRAPE_PROVIDER_ID,
                        state=XConnectionState.NEEDS_REAUTH,
                        read_enabled=False,
                        write_enabled=False,
                        reason_code=mapped.code.value,
                    )
            ctx.check_run_fence()
            if resp.status_code == 401:
                return XConnectionStatus(
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    state=XConnectionState.NEEDS_REAUTH,
                    read_enabled=False,
                    write_enabled=False,
                    reason_code=XErrorCode.AUTH_EXPIRED.value,
                )
            if resp.status_code == 403:
                return XConnectionStatus(
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    state=XConnectionState.BLOCKED_POLICY,
                    read_enabled=False,
                    write_enabled=False,
                    reason_code=XErrorCode.FORBIDDEN.value,
                )
            if resp.status_code != 200:
                return XConnectionStatus(
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    state=XConnectionState.NEEDS_REAUTH,
                    read_enabled=False,
                    write_enabled=False,
                    reason_code=f"http_{resp.status_code}",
                )
            try:
                payload = resp.json()
            except Exception:
                return XConnectionStatus(
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    state=XConnectionState.NEEDS_REAUTH,
                    read_enabled=False,
                    write_enabled=False,
                    reason_code="invalid_verify_payload",
                )
            if not isinstance(payload, dict):
                return XConnectionStatus(
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    state=XConnectionState.NEEDS_REAUTH,
                    read_enabled=False,
                    write_enabled=False,
                    reason_code="invalid_verify_payload",
                )
            raw_id = payload.get("id_str") or payload.get("id")
            account_id = str(raw_id).strip() if raw_id is not None and str(raw_id).strip() else None
            raw_uname = payload.get("screen_name") or payload.get("username")
            username = str(raw_uname).strip() if raw_uname is not None and str(raw_uname).strip() else None
            if not account_id or not is_valid_x_snowflake_id(account_id):
                return XConnectionStatus(
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    state=XConnectionState.NEEDS_REAUTH,
                    read_enabled=False,
                    write_enabled=False,
                    reason_code="missing_connected_account_id",
                )
            return XConnectionStatus(
                provider_id=TWSCRAPE_PROVIDER_ID,
                state=XConnectionState.CONNECTED_READ_ONLY,
                connected_account_id=account_id,
                connected_username=username,
                read_enabled=True,
                write_enabled=False,
                last_validated_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            )

        if self._lease_acquirer is not None:
            try:
                async with self._lease_acquirer(ctx, "verify") as active_lease:
                    cookies = {str(k): str(v) for k, v in active_lease.get_cookies().items() if v is not None}
                    if not has_required_cookies(cookies):
                        return XConnectionStatus(
                            provider_id=TWSCRAPE_PROVIDER_ID,
                            state=XConnectionState.LOGIN_REQUIRED,
                            read_enabled=False,
                            write_enabled=False,
                            reason_code="twscrape_cookies_missing",
                        )
                    for key in ("auth_token", "ct0"):
                        if cookies.get(key):
                            register_secret(cookies[key])

                    def _pre_send_verify(_req: httpx.Request) -> None:
                        ctx.check_run_fence()
                        if ctx.is_cancelled():
                            raise XProviderError(
                                XErrorCode.CANCELLED,
                                "twscrape session verification cancelled before send",
                                provider_id=TWSCRAPE_PROVIDER_ID,
                                capability=XCapability.SESSION_VERIFY,
                            )
                        if self._lease_validator is not None:
                            self._call_lease_validator(active_lease, ctx.purpose or "chat", ctx, _req)
                        elif (
                            getattr(active_lease, "is_released", False)
                            or getattr(active_lease, "is_revoked", False)
                            or getattr(active_lease, "is_expired", False)
                        ):
                            raise XProviderError(
                                XErrorCode.LOGIN_REQUIRED,
                                "Credential lease released, revoked, or expired before twscrape verify send",
                                provider_id=TWSCRAPE_PROVIDER_ID,
                                capability=XCapability.SESSION_VERIFY,
                            )

                    p_ctx = SentinelPermitContext(
                        tenant_id=ctx.tenant_id,
                        owner_id=ctx.owner_id,
                        workspace_id=ctx.workspace_id,
                        provider_id="twscrape",
                        principal_kind=ctx.principal_kind,
                        run_id=ctx.run_id,
                        task_id=ctx.task_id,
                        run_lease_epoch=ctx.run_lease_epoch,
                        goal_revision=ctx.goal_revision,
                        subscription_id=ctx.subscription_id,
                        subscription_generation=ctx.subscription_generation,
                        handoff_id=ctx.handoff_id,
                        handoff_claim_token=ctx.handoff_claim_token,
                        handoff_claim_generation=ctx.handoff_claim_generation,
                        credential_ref=getattr(active_lease, "credential_ref", None) or ctx.credential_ref,
                        credential_version=int(getattr(active_lease, "credential_version", 1)),
                        permission_revision=ctx.permission_revision,
                        purpose=ctx.purpose,
                        is_write=False,
                    )
                    return await _verify_via_sentinel(cookies, pre_send_validator=_pre_send_verify, permit_ctx=p_ctx)
            except XProviderError as exc:
                if exc.code == XErrorCode.LOGIN_REQUIRED:
                    return XConnectionStatus(
                        provider_id=TWSCRAPE_PROVIDER_ID,
                        state=XConnectionState.LOGIN_REQUIRED,
                        read_enabled=False,
                        write_enabled=False,
                        reason_code="twscrape_cookies_missing",
                    )
                raise

        resolved_creds = await self._resolve_credentials(ctx)
        if resolved_creds is None or not has_required_cookies(resolved_creds.cookies):
            return XConnectionStatus(
                provider_id=TWSCRAPE_PROVIDER_ID,
                state=XConnectionState.LOGIN_REQUIRED,
                read_enabled=False,
                write_enabled=False,
                reason_code="twscrape_cookies_missing",
            )
        p_ctx = SentinelPermitContext(
            tenant_id=ctx.tenant_id,
            owner_id=ctx.owner_id,
            workspace_id=ctx.workspace_id,
            provider_id="twscrape",
            principal_kind=ctx.principal_kind,
            run_id=ctx.run_id,
            task_id=ctx.task_id,
            run_lease_epoch=ctx.run_lease_epoch,
            goal_revision=ctx.goal_revision,
            subscription_id=ctx.subscription_id,
            subscription_generation=ctx.subscription_generation,
            handoff_id=ctx.handoff_id,
            handoff_claim_token=ctx.handoff_claim_token,
            handoff_claim_generation=ctx.handoff_claim_generation,
            credential_ref=ctx.credential_ref,
            credential_version=1,
            permission_revision=ctx.permission_revision,
            purpose=ctx.purpose,
            is_write=False,
        )

        def _fallback_pre_send(_req: httpx.Request) -> None:
            ctx.check_run_fence()
            if ctx.is_cancelled():
                raise XProviderError(
                    XErrorCode.CANCELLED,
                    "twscrape session verification cancelled before outbound HTTP send",
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    capability=XCapability.SESSION_VERIFY,
                )

        return await _verify_via_sentinel(
            dict(resolved_creds.cookies),
            pre_send_validator=_fallback_pre_send,
            permit_ctx=p_ctx,
        )

    def _finalize_posts_result(
        self,
        raw_posts: list[XPostObservation],
        *,
        query: XResearchQuery,
        source_query_kind: str,
        pages_read: int,
        truncated_reason: str | None,
        partial: bool,
    ) -> XQueryResult:
        deduped, deduped_count = dedupe_posts_preserving_relations(raw_posts)
        filtered, _ = filter_posts_utc_half_open(
            deduped,
            start_time=query.start_time,
            end_time=query.end_time,
        )
        capped = filtered[: query.budget.max_posts]
        final_truncated = truncated_reason
        if len(filtered) > len(capped) and final_truncated is None:
            final_truncated = "max_posts_reached"
        is_partial = partial or final_truncated is not None
        effective_pages = pages_read if pages_read > 0 else (1 if raw_posts else 0)
        coverage = XCoverageReport(
            time_from=query.start_time,
            time_to=query.end_time,
            complete=not is_partial,
            partial=is_partial,
            returned_count=len(capped),
            deduped_count=deduped_count,
            pages_read=effective_pages,
            truncated_reason=final_truncated,
            provider_id=TWSCRAPE_PROVIDER_ID,
            provider_version=self._version,
            source_query_kind=source_query_kind,
        )
        return XQueryResult(
            posts=capped,
            coverage=coverage,
            evidence_refs=build_evidence_refs(capped),
        )

    async def _stream_posts(
        self,
        gen: AsyncGenerator[Tweet, None],
        *,
        query: XResearchQuery,
        ctx: XExecutionContext,
        source_query_kind: str,
        retrieved_at: str,
        page_tracker: _PageBudgetTracker,
    ) -> XQueryResult:
        collected: list[XPostObservation] = []
        truncated_reason: str | None = None
        partial = False

        try:
            async with contextlib.aclosing(gen) as stream:
                async for tweet in stream:
                    ctx.check_run_fence()
                    if ctx.is_cancelled():
                        partial_res = (
                            self._finalize_posts_result(
                                collected,
                                query=query,
                                source_query_kind=source_query_kind,
                                pages_read=page_tracker.pages_read,
                                truncated_reason="cancelled",
                                partial=True,
                            )
                            if collected
                            else None
                        )
                        raise XProviderError(
                            XErrorCode.CANCELLED,
                            "twscrape stream cancelled",
                            provider_id=TWSCRAPE_PROVIDER_ID,
                            capability=query.capability,
                            partial_result=partial_res,
                        )

                    if query.exclude_reposts and (
                        getattr(tweet, "retweetedTweetId", None) is not None
                        or getattr(tweet, "retweetedTweet", None) is not None
                    ):
                        continue
                    if not query.include_quotes and (
                        getattr(tweet, "quotedTweetId", None) is not None
                        or getattr(tweet, "quotedTweet", None) is not None
                    ):
                        continue

                    obs = normalize_twscrape_tweet(
                        tweet,
                        retrieved_at=retrieved_at,
                        source_query_kind=source_query_kind,
                        provider_version=self._version,
                    )
                    collected.append(obs)
                    if len(collected) >= query.budget.max_posts:
                        truncated_reason = "max_posts_reached"
                        partial = True
                        break
        except _MaxPagesReachedError:
            truncated_reason = "max_pages_reached"
            partial = True
        except BaseException as exc:
            partial_res = (
                self._finalize_posts_result(
                    collected,
                    query=query,
                    source_query_kind=source_query_kind,
                    pages_read=page_tracker.pages_read,
                    truncated_reason="interrupted",
                    partial=True,
                )
                if collected
                else None
            )
            raise map_twscrape_exception(exc, capability=query.capability, partial_result=partial_res) from exc

        return self._finalize_posts_result(
            collected,
            query=query,
            source_query_kind=source_query_kind,
            pages_read=page_tracker.pages_read,
            truncated_reason=truncated_reason,
            partial=partial,
        )

    async def _stream_users(
        self,
        gen: AsyncGenerator[User, None],
        *,
        query: XResearchQuery,
        ctx: XExecutionContext,
        source_query_kind: str,
        page_tracker: _PageBudgetTracker,
    ) -> XQueryResult:
        users: list[XUserProfile] = []
        seen_ids: set[str] = set()
        deduped_count = 0
        truncated_reason: str | None = None
        partial = False

        def _make_user_result(*, trunc: str | None, is_part: bool) -> XQueryResult:
            eff_pages = page_tracker.pages_read if page_tracker.pages_read > 0 else (1 if users else 0)
            return XQueryResult(
                users=tuple(users),
                coverage=XCoverageReport(
                    time_from=query.start_time,
                    time_to=query.end_time,
                    complete=not is_part,
                    partial=is_part,
                    returned_count=len(users),
                    deduped_count=deduped_count,
                    pages_read=eff_pages,
                    truncated_reason=trunc,
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    provider_version=self._version,
                    source_query_kind=source_query_kind,
                ),
            )

        try:
            async with contextlib.aclosing(gen) as stream:
                async for user in stream:
                    ctx.check_run_fence()
                    if ctx.is_cancelled():
                        raise XProviderError(
                            XErrorCode.CANCELLED,
                            "twscrape user stream cancelled",
                            provider_id=TWSCRAPE_PROVIDER_ID,
                            capability=query.capability,
                            partial_result=_make_user_result(trunc="cancelled", is_part=True) if users else None,
                        )
                    profile = normalize_twscrape_user(user, provider_version=self._version)
                    if profile.user_id in seen_ids:
                        deduped_count += 1
                        continue
                    seen_ids.add(profile.user_id)
                    users.append(profile)
                    if len(users) >= query.budget.max_posts:
                        truncated_reason = "max_posts_reached"
                        partial = True
                        break
        except _MaxPagesReachedError:
            truncated_reason = "max_pages_reached"
            partial = True
        except BaseException as exc:
            partial_res = _make_user_result(trunc="interrupted", is_part=True) if users else None
            raise map_twscrape_exception(exc, capability=query.capability, partial_result=partial_res) from exc

        return _make_user_result(trunc=truncated_reason, is_part=partial)

    async def _stream_trends(
        self,
        gen: AsyncGenerator[Trend, None],
        *,
        query: XResearchQuery,
        ctx: XExecutionContext,
        source_query_kind: str,
        page_tracker: _PageBudgetTracker,
    ) -> XQueryResult:
        trends: list[XTrendItem] = []
        truncated_reason: str | None = None
        partial = False

        def _make_trend_result(*, trunc: str | None, is_part: bool) -> XQueryResult:
            eff_pages = page_tracker.pages_read if page_tracker.pages_read > 0 else (1 if trends else 0)
            return XQueryResult(
                trends=tuple(trends),
                coverage=XCoverageReport(
                    time_from=query.start_time,
                    time_to=query.end_time,
                    complete=not is_part,
                    partial=is_part,
                    returned_count=len(trends),
                    pages_read=eff_pages,
                    truncated_reason=trunc,
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    provider_version=self._version,
                    source_query_kind=source_query_kind,
                ),
            )

        try:
            async with contextlib.aclosing(gen) as stream:
                async for trend in stream:
                    ctx.check_run_fence()
                    if ctx.is_cancelled():
                        raise XProviderError(
                            XErrorCode.CANCELLED,
                            "twscrape trends stream cancelled",
                            provider_id=TWSCRAPE_PROVIDER_ID,
                            capability=query.capability,
                            partial_result=_make_trend_result(trunc="cancelled", is_part=True) if trends else None,
                        )
                    trends.append(normalize_twscrape_trend(trend, provider_version=self._version))
                    if len(trends) >= query.budget.max_posts:
                        truncated_reason = "max_posts_reached"
                        partial = True
                        break
        except _MaxPagesReachedError:
            truncated_reason = "max_pages_reached"
            partial = True
        except BaseException as exc:
            partial_res = _make_trend_result(trunc="interrupted", is_part=True) if trends else None
            raise map_twscrape_exception(exc, capability=query.capability, partial_result=partial_res) from exc

        return _make_trend_result(trunc=truncated_reason, is_part=partial)

    def _require_snowflake(self, value: str | None, *, field_name: str, capability: XCapability) -> int:
        if not value or not is_valid_x_snowflake_id(value.strip()):
            raise XProviderError(
                XErrorCode.PARSE_ERROR,
                f"{capability.value} requires valid decimal snowflake {field_name} (got {value!r})",
                provider_id=TWSCRAPE_PROVIDER_ID,
                capability=capability,
            )
        return int(value.strip())

    async def execute(self, query: XResearchQuery, ctx: XExecutionContext) -> XQueryResult:
        harden_twscrape_runtime()
        ctx.check_run_fence()
        if ctx.is_cancelled():
            raise XProviderError(
                XErrorCode.CANCELLED,
                "twscrape execution cancelled before dispatch",
                provider_id=TWSCRAPE_PROVIDER_ID,
                capability=query.capability,
            )

        if query.capability not in TWSCRAPE_SUPPORTED_CAPABILITIES:
            raise XProviderError(
                XErrorCode.UNSUPPORTED_CAPABILITY,
                f"twscrape does not support capability {query.capability.value}",
                provider_id=TWSCRAPE_PROVIDER_ID,
                capability=query.capability,
            )

        if query.capability == XCapability.SESSION_VERIFY:
            status = await self.verify_session(ctx)
            if status.state == XConnectionState.LOGIN_REQUIRED:
                raise XProviderError(
                    XErrorCode.LOGIN_REQUIRED,
                    "twscrape session cookies (auth_token, ct0) are required",
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    capability=query.capability,
                )
            is_ok = status.state in {
                XConnectionState.CONNECTED_READ_ONLY,
                XConnectionState.CONNECTED_READ_WRITE,
            }
            return XQueryResult(
                coverage=XCoverageReport(
                    complete=is_ok,
                    partial=not is_ok,
                    truncated_reason=None if is_ok else status.reason_code,
                    returned_count=0,
                    pages_read=0,
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    provider_version=self._version,
                    source_query_kind="twscrape_session_verify",
                )
            )

        if self._lease_acquirer is not None:
            async with self._lease_acquirer(ctx, "read") as active_lease:
                creds = TwscrapeCredentials(cookies=dict(active_lease.get_cookies()))
                if not has_required_cookies(creds.cookies):
                    raise XProviderError(
                        XErrorCode.LOGIN_REQUIRED,
                        "twscrape session cookies (auth_token, ct0) are required",
                        provider_id=TWSCRAPE_PROVIDER_ID,
                        capability=query.capability,
                    )

                def _pre_send(_req: httpx.Request) -> None:
                    ctx.check_run_fence()
                    if ctx.is_cancelled():
                        raise XProviderError(
                            XErrorCode.CANCELLED,
                            "twscrape execution cancelled before outbound HTTP send",
                            provider_id=TWSCRAPE_PROVIDER_ID,
                            capability=query.capability,
                        )
                    if self._lease_validator is not None:
                        self._call_lease_validator(active_lease, query.purpose, ctx, _req)
                    elif (
                        getattr(active_lease, "is_released", False)
                        or getattr(active_lease, "is_revoked", False)
                        or getattr(active_lease, "is_expired", False)
                    ) or getattr(active_lease, "is_expired", False):
                        raise XProviderError(
                            XErrorCode.LOGIN_REQUIRED,
                            "Credential lease released or expired before outbound HTTP send",
                            provider_id=TWSCRAPE_PROVIDER_ID,
                            capability=query.capability,
                        )

                p_ctx = SentinelPermitContext(
                    tenant_id=ctx.tenant_id,
                    owner_id=ctx.owner_id,
                    workspace_id=ctx.workspace_id,
                    provider_id="twscrape",
                    principal_kind=ctx.principal_kind,
                    run_id=ctx.run_id,
                    task_id=ctx.task_id,
                    run_lease_epoch=ctx.run_lease_epoch,
                    goal_revision=ctx.goal_revision,
                    subscription_id=ctx.subscription_id,
                    subscription_generation=ctx.subscription_generation,
                    handoff_id=ctx.handoff_id,
                    handoff_claim_token=ctx.handoff_claim_token,
                    handoff_claim_generation=ctx.handoff_claim_generation,
                    credential_ref=getattr(active_lease, "credential_ref", None) or ctx.credential_ref,
                    credential_version=int(getattr(active_lease, "credential_version", 1)),
                    permission_revision=(
                        ctx.permission_revision
                        if ctx.permission_revision is not None
                        else getattr(active_lease, "permission_revision", 1)
                    ),
                    purpose=ctx.purpose,
                    is_write=False,
                )

                def _pre_send_with_fence(req: httpx.Request) -> None:
                    ctx.check_run_fence()
                    _pre_send(req)

                return await self._execute_with_creds(
                    query, ctx, creds, pre_send_validator=_pre_send_with_fence, permit_ctx=p_ctx
                )

        resolved_creds = await self._resolve_credentials(ctx)
        if resolved_creds is None or not has_required_cookies(resolved_creds.cookies):
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                "twscrape session cookies (auth_token, ct0) are required",
                provider_id=TWSCRAPE_PROVIDER_ID,
                capability=query.capability,
            )
        p_ctx = SentinelPermitContext(
            tenant_id=ctx.tenant_id,
            owner_id=ctx.owner_id,
            workspace_id=ctx.workspace_id,
            provider_id="twscrape",
            principal_kind=ctx.principal_kind,
            run_id=ctx.run_id,
            task_id=ctx.task_id,
            run_lease_epoch=ctx.run_lease_epoch,
            goal_revision=ctx.goal_revision,
            subscription_id=ctx.subscription_id,
            subscription_generation=ctx.subscription_generation,
            handoff_id=ctx.handoff_id,
            handoff_claim_token=ctx.handoff_claim_token,
            handoff_claim_generation=ctx.handoff_claim_generation,
            credential_ref=ctx.credential_ref,
            credential_version=1,
            permission_revision=ctx.permission_revision,
            purpose=ctx.purpose,
            is_write=False,
        )
        return await self._execute_with_creds(
            query, ctx, resolved_creds, pre_send_validator=lambda _req: ctx.check_run_fence(), permit_ctx=p_ctx
        )

    async def _execute_with_creds(
        self,
        query: XResearchQuery,
        ctx: XExecutionContext,
        creds: TwscrapeCredentials,
        *,
        pre_send_validator: Callable[[httpx.Request], Any] | None = None,
        permit_ctx: SentinelPermitContext | None = None,
    ) -> XQueryResult:
        page_tracker = _PageBudgetTracker(max_pages=query.budget.max_pages)
        pool, synthetic_username = self._build_isolated_pool(
            ctx,
            creds,
            timeout_s=query.budget.timeout_s,
            page_tracker=page_tracker,
            pre_send_validator=pre_send_validator,
            permit_ctx=permit_ctx,
        )
        api = self._make_api(pool)
        retrieved_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        base_kv: dict[str, Any] = {}
        if query.cursor:
            base_kv["cursor"] = query.cursor

        try:
            async with _scoped_xclid_client(
                policy=self._egress_policy,
                tenant_id=ctx.tenant_id,
                inner_transport_factory=self._inner_transport_factory,
                sentinel_forward_proxy_url=self._sentinel_forward_proxy_url,
                timeout_s=query.budget.timeout_s,
                pre_send_validator=pre_send_validator,
                permit_ctx=permit_ctx,
            ):
                cap = query.capability

                if cap == XCapability.SEARCH_POSTS:
                    if not query.query or not query.query.strip():
                        raise XProviderError(
                            XErrorCode.PARSE_ERROR,
                            "search_posts requires a non-empty query string",
                            provider_id=TWSCRAPE_PROVIDER_ID,
                            capability=cap,
                        )
                    kv = {"product": query.product, **base_kv}
                    return await self._stream_posts(
                        api.search(query.query, limit=query.budget.max_posts, kv=kv),
                        query=query,
                        ctx=ctx,
                        source_query_kind="twscrape_search_posts",
                        retrieved_at=retrieved_at,
                        page_tracker=page_tracker,
                    )

                if cap == XCapability.GET_POST:
                    twid = self._require_snowflake(query.post_id, field_name="post_id", capability=cap)
                    try:
                        tweet = await api.tweet_details(twid)
                    except BaseException as exc:
                        raise map_twscrape_exception(exc, capability=cap) from exc
                    posts = (
                        [
                            normalize_twscrape_tweet(
                                tweet,
                                retrieved_at=retrieved_at,
                                source_query_kind="twscrape_get_post",
                                provider_version=self._version,
                            )
                        ]
                        if tweet is not None
                        else []
                    )
                    return self._finalize_posts_result(
                        posts,
                        query=query,
                        source_query_kind="twscrape_get_post",
                        pages_read=page_tracker.pages_read or (1 if tweet is not None else 0),
                        truncated_reason=None,
                        partial=False,
                    )

                if cap == XCapability.GET_USER:
                    try:
                        if query.user_id:
                            uid = self._require_snowflake(query.user_id, field_name="user_id", capability=cap)
                            user = await api.user_by_id(uid)
                        elif query.username and query.username.strip():
                            user = await api.user_by_login(query.username.strip().lstrip("@"))
                        else:
                            raise XProviderError(
                                XErrorCode.PARSE_ERROR,
                                "get_user requires user_id or username",
                                provider_id=TWSCRAPE_PROVIDER_ID,
                                capability=cap,
                            )
                    except BaseException as exc:
                        raise map_twscrape_exception(exc, capability=cap) from exc

                    users_tuple = (
                        (normalize_twscrape_user(user, provider_version=self._version),) if user is not None else ()
                    )
                    return XQueryResult(
                        users=users_tuple,
                        coverage=XCoverageReport(
                            complete=True,
                            partial=False,
                            returned_count=len(users_tuple),
                            pages_read=page_tracker.pages_read or (1 if user is not None else 0),
                            provider_id=TWSCRAPE_PROVIDER_ID,
                            provider_version=self._version,
                            source_query_kind="twscrape_get_user",
                        ),
                    )

                if cap == XCapability.SEARCH_USERS:
                    if not query.query or not query.query.strip():
                        raise XProviderError(
                            XErrorCode.PARSE_ERROR,
                            "search_users requires a non-empty query string",
                            provider_id=TWSCRAPE_PROVIDER_ID,
                            capability=cap,
                        )
                    return await self._stream_users(
                        api.search_user(query.query, limit=query.budget.max_posts, kv=base_kv or None),
                        query=query,
                        ctx=ctx,
                        source_query_kind="twscrape_search_users",
                        page_tracker=page_tracker,
                    )

                if cap == XCapability.GET_USER_TIMELINE:
                    if query.user_id:
                        uid = self._require_snowflake(query.user_id, field_name="user_id", capability=cap)
                    elif query.username and query.username.strip():
                        try:
                            resolved_user = await api.user_by_login(query.username.strip().lstrip("@"))
                        except BaseException as exc:
                            raise map_twscrape_exception(exc, capability=cap) from exc
                        if resolved_user is None:
                            return self._finalize_posts_result(
                                [],
                                query=query,
                                source_query_kind="twscrape_user_timeline",
                                pages_read=page_tracker.pages_read,
                                truncated_reason=None,
                                partial=False,
                            )
                        uid = int(resolved_user.id_str or resolved_user.id)
                    else:
                        raise XProviderError(
                            XErrorCode.PARSE_ERROR,
                            "get_user_timeline requires user_id or username",
                            provider_id=TWSCRAPE_PROVIDER_ID,
                            capability=cap,
                        )

                    gen = (
                        api.user_tweets(uid, limit=query.budget.max_posts, kv=base_kv or None)
                        if query.exclude_replies
                        else api.user_tweets_and_replies(uid, limit=query.budget.max_posts, kv=base_kv or None)
                    )
                    return await self._stream_posts(
                        gen,
                        query=query,
                        ctx=ctx,
                        source_query_kind="twscrape_user_timeline",
                        retrieved_at=retrieved_at,
                        page_tracker=page_tracker,
                    )

                if cap == XCapability.GET_REPLIES:
                    twid = self._require_snowflake(query.post_id, field_name="post_id", capability=cap)
                    return await self._stream_posts(
                        api.tweet_replies(twid, limit=query.budget.max_posts, kv=base_kv or None),
                        query=query,
                        ctx=ctx,
                        source_query_kind="twscrape_get_replies",
                        retrieved_at=retrieved_at,
                        page_tracker=page_tracker,
                    )

                if cap == XCapability.GET_QUOTES:
                    twid = self._require_snowflake(query.post_id, field_name="post_id", capability=cap)
                    kv = {"product": query.product, **base_kv}
                    return await self._stream_posts(
                        api.search(f"quoted_tweet_id:{twid}", limit=query.budget.max_posts, kv=kv),
                        query=query,
                        ctx=ctx,
                        source_query_kind="twscrape_get_quotes",
                        retrieved_at=retrieved_at,
                        page_tracker=page_tracker,
                    )

                if cap == XCapability.GET_TRENDS:
                    trend_id = (query.query or "trending").strip() or "trending"
                    return await self._stream_trends(
                        api.trends(trend_id, limit=query.budget.max_posts, kv=base_kv or None),
                        query=query,
                        ctx=ctx,
                        source_query_kind="twscrape_get_trends",
                        page_tracker=page_tracker,
                    )

                if cap == XCapability.GET_BOOKMARKS:
                    return await self._stream_posts(
                        api.bookmarks(limit=query.budget.max_posts, kv=base_kv or None),
                        query=query,
                        ctx=ctx,
                        source_query_kind="twscrape_get_bookmarks",
                        retrieved_at=retrieved_at,
                        page_tracker=page_tracker,
                    )

                if cap == XCapability.GET_LISTS:
                    list_id = self._require_snowflake(
                        query.query or query.post_id,
                        field_name="list_id",
                        capability=cap,
                    )
                    return await self._stream_posts(
                        api.list_timeline(list_id, limit=query.budget.max_posts, kv=base_kv or None),
                        query=query,
                        ctx=ctx,
                        source_query_kind="twscrape_get_lists",
                        retrieved_at=retrieved_at,
                        page_tracker=page_tracker,
                    )

                if cap == XCapability.GET_COMMUNITIES:
                    community_id = self._require_snowflake(
                        query.query or query.post_id,
                        field_name="community_id",
                        capability=cap,
                    )
                    return await self._stream_posts(
                        api.community_tweets(community_id, limit=query.budget.max_posts, kv=base_kv or None),
                        query=query,
                        ctx=ctx,
                        source_query_kind="twscrape_get_communities",
                        retrieved_at=retrieved_at,
                        page_tracker=page_tracker,
                    )

                raise XProviderError(
                    XErrorCode.UNSUPPORTED_CAPABILITY,
                    f"Unhandled twscrape capability: {cap.value}",
                    provider_id=TWSCRAPE_PROVIDER_ID,
                    capability=cap,
                )
        finally:
            # Deterministically evict XClIdGenStore entry for this tenant/owner to prevent leaks & sharing.
            XClIdGenStore.items.pop(synthetic_username, None)
