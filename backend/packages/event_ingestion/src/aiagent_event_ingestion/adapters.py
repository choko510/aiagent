"""Provider webhook normalizers and read-only Connector Poll ports (AI-08 / 13-01)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol

from .contracts import (
    MAX_EXCERPT_BYTES,
    CursorState,
    EventValidationError,
    NormalizedExternalEvent,
    PostKind,
    Subscription,
    sanitize_http_url,
    sanitize_text_excerpt,
    validate_provider_identity,
)


def _parse_optional_dt(raw: Any) -> datetime | None:
    """Parse ISO-8601 UTC timestamp if present; missing/invalid returns None (never fabricated)."""
    if raw is None or raw == "":
        return None
    if isinstance(raw, datetime):
        return raw.astimezone(UTC) if raw.tzinfo else raw.replace(tzinfo=UTC)
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(UTC)


def _bounded_str(value: Any, *, max_len: int = 512) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = sanitize_text_excerpt(value, max_bytes=max_len)
    return cleaned[:max_len]


class GitHubWebhookAdapter:
    """Bounded normalizer for GitHub push / release / ping webhooks."""

    SUPPORTED_EVENTS = frozenset({"push", "release", "ping"})

    @classmethod
    def normalize(
        cls,
        payload: dict[str, Any],
        *,
        subscription: Subscription,
        delivery_id: str,
        event_type: str,
        received_at: datetime,
        source_timestamp: datetime | None = None,
    ) -> NormalizedExternalEvent:
        if not isinstance(payload, dict):
            raise EventValidationError("INVALID_WEBHOOK_PAYLOAD")
        if event_type not in cls.SUPPORTED_EVENTS:
            raise EventValidationError("UNSUPPORTED_GITHUB_EVENT", detail=event_type)

        repo = payload.get("repository")
        repo_dict = repo if isinstance(repo, dict) else {}
        repo_full_name = _bounded_str(repo_dict.get("full_name"), max_len=256)
        raw_repo_id = repo_dict.get("id")
        repo_id_str = str(raw_repo_id) if isinstance(raw_repo_id, int) and not isinstance(raw_repo_id, bool) else ""

        sender = payload.get("sender")
        sender_dict = sender if isinstance(sender, dict) else {}
        raw_sender_id = sender_dict.get("id")
        sender_id_str = (
            str(raw_sender_id) if isinstance(raw_sender_id, int) and not isinstance(raw_sender_id, bool) else ""
        )

        # Match against subscription's stable repository or account identity; preserve actual actor when mismatched.
        expected = subscription.provider_stable_identity
        if expected in {repo_full_name, repo_id_str, sender_id_str} and expected:
            actor_stable_id = expected
        else:
            actor_stable_id = repo_full_name or repo_id_str or sender_id_str or "unknown"

        source_created_at: datetime | None = source_timestamp
        source_url: str | None = None
        title = ""
        excerpt = ""
        metadata: dict[str, str] = {}
        references: list[dict[str, str]] = []

        if event_type == "push":
            ref = _bounded_str(payload.get("ref"), max_len=256)
            after_sha = _bounded_str(payload.get("after"), max_len=64)
            head_commit = payload.get("head_commit")
            head_dict = head_commit if isinstance(head_commit, dict) else {}
            if not head_dict and isinstance(payload.get("commits"), list) and payload["commits"]:
                last_c = payload["commits"][-1]
                if isinstance(last_c, dict):
                    head_dict = last_c
            commit_msg = sanitize_text_excerpt(str(head_dict.get("message") or ""), max_bytes=MAX_EXCERPT_BYTES)
            commit_ts = _parse_optional_dt(head_dict.get("timestamp"))
            if commit_ts is not None:
                source_created_at = commit_ts
            source_url = sanitize_http_url(head_dict.get("url") if isinstance(head_dict.get("url"), str) else None)
            if source_url is None and isinstance(payload.get("compare"), str):
                source_url = sanitize_http_url(payload["compare"])
            title = _bounded_str(f"GitHub push {ref} ({repo_full_name or actor_stable_id})", max_len=256)
            excerpt = commit_msg or f"push ref={ref} after={after_sha}"
            if ref:
                metadata["ref"] = ref
            if after_sha:
                metadata["after"] = after_sha
            if repo_full_name:
                metadata["repository"] = repo_full_name
            if after_sha:
                references.append({"kind": "commit", "nativeId": after_sha})

        elif event_type == "release":
            action = _bounded_str(payload.get("action"), max_len=64)
            rel = payload.get("release")
            if not isinstance(rel, dict):
                raise EventValidationError("INVALID_RELEASE_PAYLOAD")
            tag_name = _bounded_str(rel.get("tag_name"), max_len=128)
            rel_name = _bounded_str(rel.get("name"), max_len=256)
            rel_body = sanitize_text_excerpt(str(rel.get("body") or ""), max_bytes=MAX_EXCERPT_BYTES)
            rel_ts = _parse_optional_dt(rel.get("published_at") or rel.get("created_at"))
            if rel_ts is not None:
                source_created_at = rel_ts
            source_url = sanitize_http_url(rel.get("html_url") if isinstance(rel.get("html_url"), str) else None)
            title = _bounded_str(f"GitHub release {tag_name}: {rel_name or action}", max_len=256)
            excerpt = rel_body or f"release action={action} tag={tag_name}"
            if tag_name:
                metadata["tag"] = tag_name
            if action:
                metadata["action"] = action
            if repo_full_name:
                metadata["repository"] = repo_full_name
            rel_id = rel.get("id")
            if isinstance(rel_id, int) and not isinstance(rel_id, bool):
                references.append({"kind": "release", "nativeId": str(rel_id)})

        else:  # ping
            zen = sanitize_text_excerpt(str(payload.get("zen") or "ping"), max_bytes=512)
            title = _bounded_str(f"GitHub webhook ping ({repo_full_name or actor_stable_id})", max_len=256)
            excerpt = zen
            if repo_full_name:
                metadata["repository"] = repo_full_name

        return NormalizedExternalEvent(
            subscription_id=subscription.subscription_id,
            subscription_generation=subscription.generation,
            provider="github",
            transport=subscription.transport,
            native_event_id=delivery_id,
            event_type=event_type,
            post_kind="resource_changed",
            actor_stable_id=actor_stable_id,
            source_created_at=source_created_at,
            fetched_at=None,
            received_at=received_at,
            source_url=source_url,
            title=title,
            content_excerpt=excerpt,
            references=references,
            coverage="complete",
            metadata=metadata,
        )


def infer_github_event_type(payload: dict[str, Any]) -> str:
    """Derive canonical GitHub webhook event_type exclusively from signed payload structure (M2 / R2-03)."""
    if not isinstance(payload, dict):
        raise EventValidationError("INVALID_WEBHOOK_PAYLOAD")
    if isinstance(payload.get("release"), dict):
        return "release"
    if isinstance(payload.get("ref"), str) and (
        "after" in payload
        or "commits" in payload
        or "head_commit" in payload
        or isinstance(payload.get("repository"), dict)
    ):
        return "push"
    if isinstance(payload.get("zen"), str):
        return "ping"
    raise EventValidationError("GITHUB_EVENT_PAYLOAD_MISMATCH")


def normalize_generic_webhook(
    payload: dict[str, Any],
    *,
    subscription: Subscription,
    delivery_id: str,
    event_type: str,
    received_at: datetime,
    source_timestamp: datetime | None = None,
) -> NormalizedExternalEvent:
    del event_type  # Generic webhooks use signed payload fields rather than unsigned HTTP headers (M2 / R2-03).
    if not isinstance(payload, dict):
        raise EventValidationError("INVALID_WEBHOOK_PAYLOAD")
    raw_actor = payload.get("actorId") or payload.get("sourceId") or payload.get("actor_id")
    actor_id = (
        _bounded_str(str(raw_actor), max_len=256) if raw_actor is not None else subscription.provider_stable_identity
    )
    resolved_event_type = (
        _bounded_str(payload.get("eventType") or payload.get("event_type") or "webhook.event", max_len=128)
        or "webhook.event"
    )
    title = _bounded_str(payload.get("title") or resolved_event_type, max_len=512)
    raw_body = payload.get("text") or payload.get("body") or payload.get("message") or payload.get("summary") or ""
    excerpt = sanitize_text_excerpt(str(raw_body), max_bytes=MAX_EXCERPT_BYTES)
    source_created_at = _parse_optional_dt(payload.get("occurredAt") or payload.get("createdAt")) or source_timestamp
    source_url = sanitize_http_url(payload.get("url") if isinstance(payload.get("url"), str) else None)
    raw_meta = payload.get("metadata")
    metadata: dict[str, str] = {}
    if isinstance(raw_meta, dict):
        for k, v in list(raw_meta.items())[:16]:
            if isinstance(k, str) and isinstance(v, (str, int, float, bool)):
                metadata[_bounded_str(k, max_len=64)] = _bounded_str(str(v), max_len=256)
    return NormalizedExternalEvent(
        subscription_id=subscription.subscription_id,
        subscription_generation=subscription.generation,
        provider=subscription.provider,
        transport=subscription.transport,
        native_event_id=_bounded_str(str(payload.get("eventId") or delivery_id), max_len=256) or delivery_id,
        event_type=resolved_event_type,
        post_kind="resource_changed",
        actor_stable_id=actor_id,
        source_created_at=source_created_at,
        fetched_at=None,
        received_at=received_at,
        source_url=source_url,
        title=title,
        content_excerpt=excerpt,
        references=[],
        coverage="complete",
        metadata=metadata,
    )


def normalize_external_event(
    payload: dict[str, Any],
    *,
    subscription: Subscription,
    delivery_id: str,
    event_type: str,
    received_at: datetime,
    source_timestamp: datetime | None = None,
) -> NormalizedExternalEvent:
    """Normalize an untrusted provider payload into a bounded NormalizedExternalEvent."""
    if subscription.provider == "github":
        return GitHubWebhookAdapter.normalize(
            payload,
            subscription=subscription,
            delivery_id=delivery_id,
            event_type=event_type,
            received_at=received_at,
            source_timestamp=source_timestamp,
        )
    return normalize_generic_webhook(
        payload,
        subscription=subscription,
        delivery_id=delivery_id,
        event_type=event_type,
        received_at=received_at,
        source_timestamp=source_timestamp,
    )


class PollFetchResponse(Protocol):
    items: list[dict[str, Any]]
    next_since_id: str | None
    next_token: str | None
    coverage: Literal["complete", "partial", "unknown"]
    http_status: int
    retry_after_seconds: int | None
    error_code: str | None


class PollResult:
    """Outcome of one bounded read-only Connector Poll invocation."""

    def __init__(
        self,
        *,
        events: list[NormalizedExternalEvent],
        next_cursor: CursorState,
        coverage: Literal["complete", "partial", "unknown"],
        error_code: str | None = None,
        retry_after_seconds: int | None = None,
    ) -> None:
        self.events = events
        self.next_cursor = next_cursor
        self.coverage = coverage
        self.error_code = error_code
        self.retry_after_seconds = retry_after_seconds


class ConnectorPollPort(ABC):
    """Abstract/pluggable read-only Connector Poll port (never executes unapproved writes)."""

    provider: str

    @abstractmethod
    def poll(self, subscription: Subscription, cursor: CursorState, *, now: datetime) -> PollResult:
        """Fetch bounded read-only observations without mutating subscription authority."""


def _compute_backoff_cursor(
    cursor: CursorState,
    *,
    now: datetime,
    reason: str,
    retry_after_seconds: int | None = None,
    next_token: str | None = None,
    base_seconds: int = 60,
    max_seconds: int = 3600,
) -> CursorState:
    failures = cursor.consecutive_failures + 1
    if retry_after_seconds is not None and retry_after_seconds > 0:
        delay = min(max_seconds, retry_after_seconds)
    else:
        delay = min(max_seconds, base_seconds * (2 ** min(failures - 1, 6)))
    return CursorState(
        # Never advance high-water since_id on failed or partial pages.
        since_id=cursor.since_id,
        next_token=next_token if next_token is not None else cursor.next_token,
        last_complete_poll_at=cursor.last_complete_poll_at,
        gap_start_at=cursor.gap_start_at or now,
        gap_reason=reason,
        coverage="partial" if cursor.last_complete_poll_at is not None else "unknown",
        consecutive_failures=failures,
        backoff_until=now + timedelta(seconds=delay),
    )


class XReadClient(Protocol):
    def fetch_user_timeline(
        self,
        user_id: str,
        *,
        since_id: str | None = None,
        next_token: str | None = None,
    ) -> Any: ...


class XConnectorPollAdapter(ConnectorPollPort):
    """Read-only X timeline poll adapter enforcing stable numeric user_id and fail-closed auth."""

    provider = "x"

    def __init__(self, client: XReadClient | None = None, *, authenticated: bool = False) -> None:
        self._client = client
        self._authenticated = authenticated

    def poll(self, subscription: Subscription, cursor: CursorState, *, now: datetime) -> PollResult:
        if subscription.provider != "x":
            raise EventValidationError("PROVIDER_MISMATCH")
        stable_user_id = validate_provider_identity("x", subscription.provider_stable_identity)

        if self._client is None or not self._authenticated:
            next_c = _compute_backoff_cursor(cursor, now=now, reason="AUTH_REQUIRED", retry_after_seconds=300)
            return PollResult(events=[], next_cursor=next_c, coverage="unknown", error_code="AUTH_REQUIRED")

        resp = self._client.fetch_user_timeline(
            stable_user_id,
            since_id=cursor.since_id,
            next_token=cursor.next_token,
        )
        status = int(getattr(resp, "http_status", 200))
        if status in (401, 403):
            next_c = _compute_backoff_cursor(cursor, now=now, reason="AUTH_REQUIRED", retry_after_seconds=300)
            return PollResult(events=[], next_cursor=next_c, coverage="unknown", error_code="AUTH_REQUIRED")
        if status == 429:
            retry_after = getattr(resp, "retry_after_seconds", None)
            next_c = _compute_backoff_cursor(
                cursor,
                now=now,
                reason="RATE_LIMITED",
                retry_after_seconds=retry_after if isinstance(retry_after, int) else 300,
                next_token=getattr(resp, "next_token", None),
            )
            return PollResult(
                events=[],
                next_cursor=next_c,
                coverage="partial",
                error_code="RATE_LIMITED",
                retry_after_seconds=retry_after if isinstance(retry_after, int) else 300,
            )
        if status >= 500:
            next_c = _compute_backoff_cursor(
                cursor,
                now=now,
                reason=f"PROVIDER_HTTP_{status}",
                next_token=getattr(resp, "next_token", None),
            )
            return PollResult(events=[], next_cursor=next_c, coverage="partial", error_code=f"PROVIDER_HTTP_{status}")

        coverage: Literal["complete", "partial", "unknown"] = getattr(resp, "coverage", "complete")
        raw_items = list(getattr(resp, "items", []) or [])
        events: list[NormalizedExternalEvent] = []
        highest_id: str | None = cursor.since_id

        for item in raw_items:
            if not isinstance(item, dict):
                continue
            post_id = str(item.get("id") or "").strip()
            author_id = str(item.get("author_id") or "").strip()
            if not post_id.isdigit() or not author_id.isdigit():
                continue
            refs_raw = item.get("referenced_tweets")
            post_kind: PostKind = "original"
            refs: list[dict[str, str]] = []
            if isinstance(refs_raw, list):
                for r in refs_raw[:8]:
                    if not isinstance(r, dict):
                        continue
                    rtype = str(r.get("type") or "")
                    rid = str(r.get("id") or "")
                    if rtype in ("quoted", "retweeted", "replied_to") and rid.isdigit():
                        refs.append({"kind": rtype, "nativeId": rid})
                ref_types = {r["kind"] for r in refs}
                if "replied_to" in ref_types:
                    post_kind = "reply"
                elif "retweeted" in ref_types:
                    post_kind = "repost"
                elif "quoted" in ref_types:
                    post_kind = "quote"

            # Keep delayed source_created_at distinct from fetched_at and received_at.
            created_at = _parse_optional_dt(item.get("created_at"))
            text = sanitize_text_excerpt(str(item.get("text") or ""), max_bytes=MAX_EXCERPT_BYTES)
            events.append(
                NormalizedExternalEvent(
                    subscription_id=subscription.subscription_id,
                    subscription_generation=subscription.generation,
                    provider="x",
                    transport="connector_poll",
                    native_event_id=post_id,
                    event_type="post_created",
                    post_kind=post_kind,
                    actor_stable_id=author_id,
                    source_created_at=created_at,
                    fetched_at=now,
                    received_at=now,
                    source_url=sanitize_http_url(f"https://x.com/i/status/{post_id}"),
                    title=f"X post {post_id}",
                    content_excerpt=text,
                    references=refs,
                    coverage=coverage,
                    metadata={"authorStableId": author_id},
                )
            )
            if highest_id is None or int(post_id) > int(highest_id):
                highest_id = post_id

        if coverage == "complete":
            next_since = getattr(resp, "next_since_id", None) or highest_id
            next_c = CursorState(
                since_id=next_since,
                next_token=None,
                last_complete_poll_at=now,
                gap_start_at=None,
                gap_reason=None,
                coverage="complete",
                consecutive_failures=0,
                backoff_until=None,
            )
        else:
            # Partial page: preserve previous durable since_id and record backfill gap.
            next_c = _compute_backoff_cursor(
                cursor,
                now=now,
                reason="PARTIAL_PAGE",
                next_token=getattr(resp, "next_token", None),
            )
        return PollResult(
            events=events, next_cursor=next_c, coverage=coverage, error_code=getattr(resp, "error_code", None)
        )


class GmailReadClient(Protocol):
    def fetch_history(
        self,
        account_id: str,
        *,
        history_id: str | None = None,
        page_token: str | None = None,
    ) -> Any: ...


class GmailConnectorPollAdapter(ConnectorPollPort):
    """Read-only Gmail history poll adapter failing closed when unauthenticated."""

    provider = "gmail"

    def __init__(self, client: GmailReadClient | None = None, *, authenticated: bool = False) -> None:
        self._client = client
        self._authenticated = authenticated

    def poll(self, subscription: Subscription, cursor: CursorState, *, now: datetime) -> PollResult:
        if subscription.provider != "gmail":
            raise EventValidationError("PROVIDER_MISMATCH")
        if self._client is None or not self._authenticated:
            next_c = _compute_backoff_cursor(cursor, now=now, reason="AUTH_REQUIRED", retry_after_seconds=300)
            return PollResult(events=[], next_cursor=next_c, coverage="unknown", error_code="AUTH_REQUIRED")

        fetch_sub = getattr(self._client, "fetch_history_for_subscription", None)
        if callable(fetch_sub):
            resp = fetch_sub(
                subscription,
                history_id=cursor.since_id,
                page_token=cursor.next_token,
            )
        else:
            resp = self._client.fetch_history(
                subscription.provider_stable_identity,
                history_id=cursor.since_id,
                page_token=cursor.next_token,
            )
        status = int(getattr(resp, "http_status", 200))
        if status in (401, 403):
            next_c = _compute_backoff_cursor(cursor, now=now, reason="AUTH_REQUIRED", retry_after_seconds=300)
            return PollResult(events=[], next_cursor=next_c, coverage="unknown", error_code="AUTH_REQUIRED")
        if status == 429:
            retry_after = getattr(resp, "retry_after_seconds", None)
            next_c = _compute_backoff_cursor(
                cursor,
                now=now,
                reason="RATE_LIMITED",
                retry_after_seconds=retry_after if isinstance(retry_after, int) else 300,
                next_token=getattr(resp, "next_token", None),
            )
            return PollResult(
                events=[],
                next_cursor=next_c,
                coverage="partial",
                error_code="RATE_LIMITED",
                retry_after_seconds=retry_after if isinstance(retry_after, int) else 300,
            )
        if status >= 500:
            next_c = _compute_backoff_cursor(cursor, now=now, reason=f"PROVIDER_HTTP_{status}")
            return PollResult(events=[], next_cursor=next_c, coverage="partial", error_code=f"PROVIDER_HTTP_{status}")

        coverage: Literal["complete", "partial", "unknown"] = getattr(resp, "coverage", "complete")
        raw_items = list(getattr(resp, "items", []) or [])
        events: list[NormalizedExternalEvent] = []
        seen_msg_ids: set[str] = set()
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            msg_id = str(item.get("message_id") or item.get("id") or "").strip()
            if not msg_id or msg_id in seen_msg_ids:
                continue
            seen_msg_ids.add(msg_id)
            account_id = str(item.get("account_id") or subscription.provider_stable_identity).strip()
            subject = _bounded_str(item.get("subject") or "Email received", max_len=256)
            snippet = sanitize_text_excerpt(
                str(item.get("snippet") or item.get("body") or ""), max_bytes=MAX_EXCERPT_BYTES
            )
            event_at = _parse_optional_dt(item.get("event_at") or item.get("received_at") or item.get("internal_date"))
            events.append(
                NormalizedExternalEvent(
                    subscription_id=subscription.subscription_id,
                    subscription_generation=subscription.generation,
                    provider="gmail",
                    transport="connector_poll",
                    native_event_id=msg_id,
                    event_type="email_received",
                    post_kind="resource_changed",
                    actor_stable_id=account_id,
                    source_created_at=event_at,
                    fetched_at=now,
                    received_at=now,
                    source_url=None,
                    title=subject,
                    content_excerpt=snippet,
                    references=[],
                    coverage=coverage,
                    metadata={"messageId": msg_id},
                )
            )

        if coverage == "complete":
            resp_gap_reason = getattr(resp, "gap_reason", None)
            next_c = CursorState(
                since_id=getattr(resp, "next_since_id", None) or cursor.since_id,
                next_token=None,
                last_complete_poll_at=now,
                gap_start_at=now if resp_gap_reason else None,
                gap_reason=str(resp_gap_reason)[:128] if resp_gap_reason else None,
                coverage="complete",
                consecutive_failures=0,
                backoff_until=None,
            )
        else:
            next_c = _compute_backoff_cursor(
                cursor,
                now=now,
                reason="PARTIAL_PAGE",
                next_token=getattr(resp, "next_token", None),
            )
        return PollResult(
            events=events, next_cursor=next_c, coverage=coverage, error_code=getattr(resp, "error_code", None)
        )


class PollCoordinator:
    """Bridges read-only ConnectorPollPort to durable inbox receipts and cursor persistence."""

    def __init__(self, service: Any) -> None:
        self._service = service

    def poll_subscription(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        subscription_id: str,
        adapter: ConnectorPollPort,
        lease_owner: str | None = None,
        lease_epoch: int | None = None,
        expected_generation: int | None = None,
        expected_restore_incarnation: int | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        sub = self._service.get_subscription(
            tenant_id=tenant_id, owner_user_id=owner_user_id, subscription_id=subscription_id
        )
        if sub.status != "enabled":
            return {"polled": False, "reason": "SUBSCRIPTION_NOT_ENABLED", "enqueued": 0}
        eff_gen = expected_generation if expected_generation is not None else int(sub.generation)
        verify_fn = getattr(self._service.store, "verify_poll_lease_active", None)
        fenced = any(
            x is not None for x in (lease_owner, lease_epoch, expected_generation, expected_restore_incarnation)
        )
        # R9-02: Never reuse poll-start timestamp for lease expiry; pass explicit `now` only when caller pinned a test clock, else None -> DB now().
        if fenced and callable(verify_fn):
            ok_lease, lease_reason = verify_fn(
                tenant_id,
                subscription_id,
                expected_generation=eff_gen,
                expected_lease_owner=lease_owner,
                expected_lease_epoch=lease_epoch,
                expected_restore_incarnation=expected_restore_incarnation,
                now=now,
            )
            if not ok_lease:
                return {"polled": False, "fenced": True, "reason": lease_reason, "enqueued": 0}

        cursor = sub.cursor_state or CursorState()
        if cursor.backoff_until is not None and eval_now < cursor.backoff_until.astimezone(UTC):
            return {"polled": False, "reason": "BACKOFF_ACTIVE", "enqueued": 0}

        result = adapter.poll(sub, cursor, now=eval_now)
        enqueued = 0
        duplicates = 0
        for ev in result.events:
            # R9-02: Verify lease/generation/incarnation against real DB clock AND execute authority check + ingress receipt save in ONE tx.
            if fenced and callable(verify_fn):
                ok_lease, lease_reason = verify_fn(
                    tenant_id,
                    subscription_id,
                    expected_generation=eff_gen,
                    expected_lease_owner=lease_owner,
                    expected_lease_epoch=lease_epoch,
                    expected_restore_incarnation=expected_restore_incarnation,
                    now=now,
                )
                if not ok_lease:
                    return {
                        "polled": False,
                        "fenced": True,
                        "reason": lease_reason,
                        "enqueued": enqueued,
                        "duplicates": duplicates,
                        "cursorAdvanced": False,
                    }
            # R8-02 / R9-02: Atomic same-tx authority + receipt persistence; if rejected or raises, never advance cursor.
            outcome = self._service.ingest_normalized_event(
                sub,
                ev,
                expected_generation=eff_gen if fenced else None,
                expected_lease_owner=lease_owner,
                expected_lease_epoch=lease_epoch,
                expected_restore_incarnation=expected_restore_incarnation,
                now=now,
            )
            if outcome == "accepted":
                enqueued += 1
            elif outcome == "duplicate":
                duplicates += 1
            elif outcome not in ("accepted", "duplicate"):
                return {
                    "polled": not fenced,
                    "fenced": fenced,
                    "coverage": "partial",
                    "reason": "INGRESS_AUTHORITY_FENCED" if fenced else f"EVENT_ACCEPT_REJECTED:{outcome}",
                    "errorCode": f"EVENT_ACCEPT_REJECTED:{outcome}",
                    "enqueued": enqueued,
                    "duplicates": duplicates,
                    "cursorAdvanced": False,
                }

        elig: Literal["ok", "auth_required", "blocked_eligibility"] = (
            "auth_required" if result.error_code == "AUTH_REQUIRED" else "ok"
        )
        updated = self._service.store.update_cursor_state(
            tenant_id,
            subscription_id,
            cursor=result.next_cursor,
            eligibility_state=elig,
            last_error_code=result.error_code,
            expected_generation=eff_gen if fenced else None,
            expected_lease_owner=lease_owner,
            expected_lease_epoch=lease_epoch,
            expected_restore_incarnation=expected_restore_incarnation,
            now=now,
        )
        if updated is False:
            return {
                "polled": False,
                "fenced": True,
                "reason": "CURSOR_CAS_FENCED",
                "enqueued": enqueued,
                "duplicates": duplicates,
                "cursorAdvanced": False,
            }
        return {
            "polled": True,
            "coverage": result.coverage,
            "errorCode": result.error_code,
            "enqueued": enqueued,
            "duplicates": duplicates,
            "cursorAdvanced": True,
            "cursor": result.next_cursor.model_dump(mode="json"),
        }
