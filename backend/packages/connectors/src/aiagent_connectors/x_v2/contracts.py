"""Unified X Provider 2.0 data contracts, capability definitions, and error normalization."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aiagent_connectors.contracts import (
    HARD_MAX_DEADLINE_S,
    HARD_MAX_ITEMS,
    HARD_MAX_PAGES,
    HARD_MAX_RESPONSE_BYTES,
    EvidenceRef,
)

XProviderId = Literal["twifork", "twscrape", "official_x_api"]
XQueryPurpose = Literal["chat", "deep_research", "monitoring", "explicit_user"]

HARD_MAX_X_POSTS = HARD_MAX_ITEMS  # 500
HARD_MAX_X_PAGES = HARD_MAX_PAGES  # 20
HARD_MAX_X_DEADLINE_S = HARD_MAX_DEADLINE_S  # 60.0

_SNOWFLAKE_RE = re.compile(r"^[1-9][0-9]{0,20}$")


def is_valid_x_snowflake_id(value: str | None) -> bool:
    """Validate that an X post/user ID is a non-empty decimal string (preserving >2^53 precision)."""
    if not isinstance(value, str):
        return False
    return bool(_SNOWFLAKE_RE.match(value))


class XCapability(StrEnum):
    """Capabilities discoverable per X provider."""

    SESSION_VERIFY = "session_verify"
    SEARCH_POSTS = "search_posts"
    GET_POST = "get_post"
    GET_USER = "get_user"
    SEARCH_USERS = "search_users"
    GET_USER_TIMELINE = "get_user_timeline"
    GET_REPLIES = "get_replies"
    GET_QUOTES = "get_quotes"
    GET_TRENDS = "get_trends"
    GET_HOME_TIMELINE = "get_home_timeline"
    GET_BOOKMARKS = "get_bookmarks"
    GET_LISTS = "get_lists"
    GET_COMMUNITIES = "get_communities"
    GET_NOTIFICATIONS = "get_notifications"
    # Controlled write capabilities (default disabled; require explicit write scope + approval)
    WRITE_CREATE_POST = "write_create_post"
    WRITE_REPLY = "write_reply"
    WRITE_QUOTE = "write_quote"
    WRITE_LIKE = "write_like"
    WRITE_REPOST = "write_repost"
    WRITE_BOOKMARK = "write_bookmark"
    WRITE_FOLLOW = "write_follow"
    WRITE_DELETE_POST = "write_delete_post"
    WRITE_SEND_DM = "write_send_dm"


WRITE_CAPABILITIES: frozenset[XCapability] = frozenset(
    {
        XCapability.WRITE_CREATE_POST,
        XCapability.WRITE_REPLY,
        XCapability.WRITE_QUOTE,
        XCapability.WRITE_LIKE,
        XCapability.WRITE_REPOST,
        XCapability.WRITE_BOOKMARK,
        XCapability.WRITE_FOLLOW,
        XCapability.WRITE_DELETE_POST,
        XCapability.WRITE_SEND_DM,
    }
)


class XConnectionState(StrEnum):
    """Lifecycle states for an X provider connection (UI-safe, secret-free)."""

    DISCONNECTED = "DISCONNECTED"
    POLICY_CHECK = "POLICY_CHECK"
    LOGIN_REQUIRED = "LOGIN_REQUIRED"
    WAITING_USER_LOGIN = "WAITING_USER_LOGIN"
    VALIDATING = "VALIDATING"
    CONNECTED_READ_ONLY = "CONNECTED_READ_ONLY"
    CONNECTED_READ_WRITE = "CONNECTED_READ_WRITE"
    NEEDS_REAUTH = "NEEDS_REAUTH"
    PAUSED = "PAUSED"
    REVOKED = "REVOKED"
    BLOCKED_POLICY = "BLOCKED_POLICY"
    UNSUPPORTED = "UNSUPPORTED"


class XCapabilityHealth(StrEnum):
    """Per-capability operational health state (R9)."""

    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    PROVIDER_CHANGED = "PROVIDER_CHANGED"
    DISABLED = "DISABLED"
    UNSUPPORTED = "UNSUPPORTED"


class XErrorCode(StrEnum):
    """Normalized error taxonomy across all X providers."""

    BLOCKED_POLICY = "BLOCKED_POLICY"
    LOGIN_REQUIRED = "LOGIN_REQUIRED"
    NEEDS_REAUTH = "NEEDS_REAUTH"
    AUTH_EXPIRED = "AUTH_EXPIRED"
    FORBIDDEN = "FORBIDDEN"
    RATE_LIMITED = "RATE_LIMITED"
    CHALLENGE_OR_CAPTCHA = "CHALLENGE_OR_CAPTCHA"
    ACCOUNT_SUSPENDED = "ACCOUNT_SUSPENDED"
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"
    PROVIDER_CHANGED = "PROVIDER_CHANGED"
    PARSE_ERROR = "PARSE_ERROR"
    NOT_FOUND = "NOT_FOUND"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    UNSUPPORTED_CAPABILITY = "UNSUPPORTED_CAPABILITY"
    UNSUPPORTED_TRANSPORT = "UNSUPPORTED_TRANSPORT"
    SENTINEL_DENIED = "SENTINEL_DENIED"
    CIRCUIT_OPEN = "CIRCUIT_OPEN"
    TENANT_ISOLATION_VIOLATION = "TENANT_ISOLATION_VIOLATION"
    STALE_RUN_FENCE = "STALE_RUN_FENCE"
    UPSTREAM_ERROR = "UPSTREAM_ERROR"
    UNKNOWN_EFFECT = "UNKNOWN_EFFECT"


# Errors that MUST NEVER trigger automatic fallback to another X provider (Section 3.3 / R5).
NO_FALLBACK_ERROR_CODES: frozenset[XErrorCode] = frozenset(
    {
        XErrorCode.BLOCKED_POLICY,
        XErrorCode.LOGIN_REQUIRED,
        XErrorCode.NEEDS_REAUTH,
        XErrorCode.AUTH_EXPIRED,
        XErrorCode.FORBIDDEN,
        XErrorCode.RATE_LIMITED,
        XErrorCode.CHALLENGE_OR_CAPTCHA,
        XErrorCode.ACCOUNT_SUSPENDED,
        XErrorCode.ACCOUNT_LOCKED,
        XErrorCode.SENTINEL_DENIED,
        XErrorCode.TENANT_ISOLATION_VIOLATION,
        XErrorCode.STALE_RUN_FENCE,
        XErrorCode.CANCELLED,
        XErrorCode.BUDGET_EXCEEDED,
        XErrorCode.UNKNOWN_EFFECT,
    }
)


def is_fallback_forbidden(code: XErrorCode, capability: XCapability | None = None) -> bool:
    """Return True if automatic failover to another provider is strictly forbidden."""
    if capability is not None and capability in WRITE_CAPABILITIES:
        return True
    return code in NO_FALLBACK_ERROR_CODES


class XProviderError(Exception):
    """Normalized provider exception isolating upstream SDK exceptions."""

    def __init__(
        self,
        code: XErrorCode,
        message: str,
        *,
        provider_id: XProviderId | None = None,
        capability: XCapability | None = None,
        http_status: int | None = None,
        rate_limit_reset: int | None = None,
        retryable: bool = False,
        partial_result: XQueryResult | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.provider_id = provider_id
        self.capability = capability
        self.http_status = http_status
        self.rate_limit_reset = rate_limit_reset
        self.retryable = retryable
        self.partial_result = partial_result

    @property
    def allow_provider_fallback(self) -> bool:
        return not is_fallback_forbidden(self.code, self.capability)


class XReferencedPost(BaseModel):
    """Normalized reply / quote / repost reference."""

    model_config = ConfigDict(frozen=True)

    relation: Literal["replied_to", "quoted", "reposted"]
    post_id: str
    author_user_id: str | None = None
    source_url: str | None = None

    @field_validator("post_id")
    @classmethod
    def _validate_post_id(cls, v: str) -> str:
        if not is_valid_x_snowflake_id(v):
            raise ValueError(f"Invalid X post_id (must be decimal snowflake string): {v!r}")
        return v

    @field_validator("author_user_id")
    @classmethod
    def _validate_author_user_id(cls, v: str | None) -> str | None:
        if v is not None and not is_valid_x_snowflake_id(v):
            raise ValueError(f"Invalid X author_user_id: {v!r}")
        return v


class XMediaItem(BaseModel):
    """Normalized media attachment metadata."""

    model_config = ConfigDict(frozen=True)

    media_id: str | None = None
    media_type: Literal["photo", "video", "animated_gif", "unknown"] = "unknown"
    url: str | None = None
    preview_url: str | None = None
    alt_text: str | None = None
    width: int | None = None
    height: int | None = None
    duration_ms: int | None = None


class XPublicMetrics(BaseModel):
    """Public reaction counts. Missing values MUST remain None (never fabricated as 0)."""

    model_config = ConfigDict(frozen=True)

    reply_count: int | None = None
    repost_count: int | None = None
    like_count: int | None = None
    quote_count: int | None = None
    bookmark_count: int | None = None
    view_count: int | None = None


class XPostObservation(BaseModel):
    """Canonical provider-neutral X post observation (R1)."""

    model_config = ConfigDict(frozen=True)

    post_id: str
    author_user_id: str
    author_username: str | None = None
    author_display_name: str | None = None
    text: str | None = None
    created_at: str | None = None
    retrieved_at: str
    source_url: str
    conversation_id: str | None = None
    referenced_posts: tuple[XReferencedPost, ...] = ()
    media: tuple[XMediaItem, ...] = ()
    metrics: XPublicMetrics = Field(default_factory=XPublicMetrics)
    lang: str | None = None
    provider_id: XProviderId
    provider_version: str
    missing_fields: tuple[str, ...] = ()
    provenance: dict[str, Any] = Field(default_factory=lambda: {"untrusted_input": True})

    @field_validator("post_id", "author_user_id")
    @classmethod
    def _validate_required_ids(cls, v: str) -> str:
        if not is_valid_x_snowflake_id(v):
            raise ValueError(f"Invalid X decimal ID string: {v!r}")
        return v

    @field_validator("conversation_id")
    @classmethod
    def _validate_optional_id(cls, v: str | None) -> str | None:
        if v is not None and not is_valid_x_snowflake_id(v):
            raise ValueError(f"Invalid X conversation_id: {v!r}")
        return v


class XUserProfile(BaseModel):
    """Canonical provider-neutral X user profile."""

    model_config = ConfigDict(frozen=True)

    user_id: str
    username: str | None = None
    display_name: str | None = None
    description: str | None = None
    created_at: str | None = None
    followers_count: int | None = None
    following_count: int | None = None
    statuses_count: int | None = None
    verified: bool | None = None
    protected: bool | None = None
    profile_image_url: str | None = None
    provider_id: XProviderId
    provider_version: str
    missing_fields: tuple[str, ...] = ()

    @field_validator("user_id")
    @classmethod
    def _validate_user_id(cls, v: str) -> str:
        if not is_valid_x_snowflake_id(v):
            raise ValueError(f"Invalid X user_id: {v!r}")
        return v


class XTrendItem(BaseModel):
    """Canonical provider-neutral X trend item."""

    model_config = ConfigDict(frozen=True)

    name: str
    query: str | None = None
    post_volume: int | None = None
    category: str | None = None
    provider_id: XProviderId
    provider_version: str


class XCoverageReport(BaseModel):
    """Explicit retrieval coverage, pagination, and partial-result metadata."""

    model_config = ConfigDict(frozen=True)

    time_from: str | None = None
    time_to: str | None = None
    complete: bool
    partial: bool
    returned_count: int = Field(ge=0)
    deduped_count: int = Field(default=0, ge=0)
    pages_read: int = Field(default=0, ge=0)
    truncated_reason: str | None = None
    next_cursor: str | None = None
    provider_id: XProviderId
    provider_version: str
    source_query_kind: str


class XQueryBudget(BaseModel):
    """Bounded execution limits enforced across all X providers."""

    model_config = ConfigDict(frozen=True)

    max_posts: int = Field(default=100, ge=1, le=HARD_MAX_X_POSTS)
    max_pages: int = Field(default=5, ge=1, le=HARD_MAX_X_PAGES)
    timeout_s: float = Field(default=30.0, gt=0.0, le=HARD_MAX_X_DEADLINE_S)
    max_response_bytes: int = Field(default=HARD_MAX_RESPONSE_BYTES, ge=1024, le=HARD_MAX_RESPONSE_BYTES)


class XResearchQuery(BaseModel):
    """Provider-neutral X query request."""

    model_config = ConfigDict(frozen=True)

    capability: XCapability
    query: str | None = None
    post_id: str | None = None
    user_id: str | None = None
    username: str | None = None
    start_time: str | None = None
    end_time: str | None = None
    cursor: str | None = None
    product: Literal["Latest", "Top", "Media"] = "Latest"
    exclude_replies: bool = False
    exclude_reposts: bool = False
    include_quotes: bool = True
    budget: XQueryBudget = Field(default_factory=XQueryBudget)
    purpose: XQueryPurpose = "chat"
    preferred_provider: XProviderId | None = None
    transport_kind: str | None = None


class XQueryResult(BaseModel):
    """Normalized X query output with coverage and Evidence linkage."""

    model_config = ConfigDict(frozen=True)

    posts: tuple[XPostObservation, ...] = ()
    users: tuple[XUserProfile, ...] = ()
    trends: tuple[XTrendItem, ...] = ()
    coverage: XCoverageReport
    evidence_refs: tuple[EvidenceRef, ...] = ()
    warnings: tuple[str, ...] = ()


class XConnectionStatus(BaseModel):
    """UI-safe connection status projection (zero cookies/tokens/secrets)."""

    model_config = ConfigDict(frozen=True)

    provider_id: XProviderId
    state: XConnectionState
    connected_account_id: str | None = None
    connected_username: str | None = None
    read_enabled: bool = False
    write_enabled: bool = False
    last_validated_at: str | None = None
    reason_code: str | None = None
    capability_health: dict[str, XCapabilityHealth] = Field(default_factory=dict)


class XExecutionContext(BaseModel):
    """Tenant/owner/fence/policy context required for every X provider call."""

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    tenant_id: str
    owner_id: str
    workspace_id: str = "default"
    principal_kind: Literal["user_run", "monitor_subscription", "user_session_verify"] = "user_run"
    task_id: str | None = None
    run_id: str | None = None
    root_run_id: str | None = None
    run_lease_epoch: int | None = None
    expected_lease_epoch: int | None = None
    goal_revision: int | None = None
    worker_ref: str | None = None
    subscription_id: str | None = None
    subscription_generation: int | None = None
    handoff_id: str | None = None
    handoff_claim_token: str | None = None
    handoff_claim_generation: int | None = None
    approval_id: str | None = None
    approved_payload_sha256: str | None = None
    permission_revision: int | None = None
    purpose: str | None = None
    written_permission_attested: bool = False
    written_permission_ref: str | None = None
    user_consent_attested: bool = False
    read_scope_granted: bool = False
    write_scope_granted: bool = False
    credential_ref: str | None = None
    cancel_event: Any = Field(default=None, exclude=True)
    run_fence_checker: Any = Field(default=None, exclude=True)

    def check_run_fence(self) -> None:
        if (
            self.run_lease_epoch is not None
            and self.expected_lease_epoch is not None
            and self.run_lease_epoch != self.expected_lease_epoch
        ):
            raise XProviderError(
                XErrorCode.STALE_RUN_FENCE,
                f"Stale run_lease_epoch={self.run_lease_epoch} != expected={self.expected_lease_epoch}",
            )
        if callable(self.run_fence_checker):
            self.run_fence_checker(self)

    def is_cancelled(self) -> bool:
        ev = self.cancel_event
        return bool(ev is not None and callable(getattr(ev, "is_set", None)) and ev.is_set())


def parse_utc_iso(value: str | None) -> datetime | None:
    """Parse an ISO8601 timestamp into timezone-aware UTC datetime."""
    if not value:
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def filter_posts_utc_half_open(
    posts: list[XPostObservation] | tuple[XPostObservation, ...],
    *,
    start_time: str | None,
    end_time: str | None,
) -> tuple[tuple[XPostObservation, ...], int]:
    """Filter posts to UTC half-open interval [start_time, end_time).

    Posts with missing created_at are preserved with a warning marker rather than
    fabricating timestamps (XRS-002).
    """
    start_dt = parse_utc_iso(start_time)
    end_dt = parse_utc_iso(end_time)
    if start_dt is None and end_dt is None:
        return tuple(posts), 0
    kept: list[XPostObservation] = []
    dropped = 0
    for post in posts:
        if post.created_at is None:
            kept.append(post)
            continue
        post_dt = parse_utc_iso(post.created_at)
        if post_dt is None:
            kept.append(post)
            continue
        if start_dt is not None and post_dt < start_dt:
            dropped += 1
            continue
        if end_dt is not None and post_dt >= end_dt:
            dropped += 1
            continue
        kept.append(post)
    return tuple(kept), dropped


def dedupe_posts_preserving_relations(
    posts: list[XPostObservation] | tuple[XPostObservation, ...],
) -> tuple[tuple[XPostObservation, ...], int]:
    """Deduplicate posts strictly by post_id while merging referenced_posts edges (XRS-004).

    Never collapses distinct posts that merely share identical text.
    """
    by_id: dict[str, XPostObservation] = {}
    order: list[str] = []
    deduped_count = 0
    for post in posts:
        existing = by_id.get(post.post_id)
        if existing is None:
            by_id[post.post_id] = post
            order.append(post.post_id)
        else:
            deduped_count += 1
            merged_refs = list(existing.referenced_posts)
            seen_refs = {(r.relation, r.post_id) for r in merged_refs}
            for ref in post.referenced_posts:
                key = (ref.relation, ref.post_id)
                if key not in seen_refs:
                    merged_refs.append(ref)
                    seen_refs.add(key)
            if len(merged_refs) != len(existing.referenced_posts):
                by_id[post.post_id] = existing.model_copy(update={"referenced_posts": tuple(merged_refs)})
    return tuple(by_id[pid] for pid in order), deduped_count


def build_evidence_refs(posts: tuple[XPostObservation, ...]) -> tuple[EvidenceRef, ...]:
    """Build EvidenceRef entries linked 1-to-1 with canonical XPostObservations."""
    refs: list[EvidenceRef] = []
    for post in posts:
        refs.append(
            EvidenceRef(
                source_id=f"x:{post.provider_id}:{post.post_id}",
                source_url=post.source_url,
                fetched_at=post.retrieved_at,
                event_at=post.created_at,
                raw_ref=f"x_post:{post.post_id}",
                extractor_revision=f"{post.provider_id}@{post.provider_version}",
            )
        )
    return tuple(refs)
