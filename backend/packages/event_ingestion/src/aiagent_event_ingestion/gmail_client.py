"""Concrete read-only Gmail History API client and authorized connector poller factory (R1 / R2 / R8-01 / R8-02).

Routes ALL Gmail History API reads through CanonicalChannelEgress (Sentinel Permit + ForwardProxyConnectorTransport),
enforcing least scope (gmail.readonly), explicit consent, auth-revocation fencing, canonical OAuth Vault + refresh,
mandatory per-operation CAMP-F Quota accounting, opaque historyId cursor pagination, bounded resync on expired
historyId (HTTP 404), and redacted telemetry. Never performs send, modify, trash, or delete operations.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from aiagent_connectors.channel_egress import (
    CANONICAL_CHANNEL_ORIGINS,
    CanonicalChannelEgress,
    ChannelEgressError,
    ChannelPermitIssuer,
)
from aiagent_core import config
from aiagent_core.logging import redact as redact_secrets
from aiagent_core.logging import register_secret

from .adapters import ConnectorPollPort, GmailConnectorPollAdapter, GmailReadClient
from .contracts import Subscription

_LOG = logging.getLogger("aiagent.event_ingestion.gmail_client")

GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
DEFAULT_GMAIL_API_BASE = CANONICAL_CHANNEL_ORIGINS["google_gmail"]
DEFAULT_GMAIL_OAUTH_BASE = CANONICAL_CHANNEL_ORIGINS["google_gmail_oauth"]
DEFAULT_MAX_PAGES_PER_POLL = 5
DEFAULT_RESYNC_MAX_MESSAGES = 20
DEFAULT_MAX_METADATA_REQUESTS = 25
DEFAULT_MAX_POLL_SECONDS = 20.0
DEFAULT_HTTP_TIMEOUT_S = 10.0


@dataclass(frozen=True, slots=True)
class GmailAuthGrant:
    """Verified per-owner OAuth2 credential and consent grant for Gmail read-only polling."""

    access_token: str
    granted_scopes: tuple[str, ...] = (GMAIL_READONLY_SCOPE,)
    consent_granted: bool = True
    revoked: bool = False
    account_id: str | None = None
    credential_ref: str | None = None
    expires_at: datetime | None = None

    def is_authorized(self) -> tuple[bool, str]:
        if self.revoked:
            return False, "AUTH_REVOKED"
        if not self.consent_granted:
            return False, "CONSENT_REQUIRED"
        if not self.access_token or not self.access_token.strip():
            return False, "AUTH_REQUIRED"
        if GMAIL_READONLY_SCOPE not in set(self.granted_scopes):
            return False, "INSUFFICIENT_SCOPE"
        return True, "OK"


class GmailCredentialResolver(Protocol):
    """Resolves a verified, non-revoked Gmail OAuth2 grant for a subscription owner."""

    def resolve(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        account_id: str,
    ) -> GmailAuthGrant | None: ...


@dataclass(frozen=True, slots=True)
class GmailHistoryResponse:
    """Normalized response consumed by GmailConnectorPollAdapter."""

    http_status: int = 200
    items: list[dict[str, Any]] = field(default_factory=list)
    next_since_id: str | None = None
    next_token: str | None = None
    coverage: str = "complete"
    error_code: str | None = None
    retry_after_seconds: int | None = None
    gap_reason: str | None = None
    resync_triggered: bool = False


class QuotaCheckPort(Protocol):
    """Durable CAMP-F quota hook (CampFQuotaPort compatible)."""

    def check_and_consume(
        self, *, tenant_id: str, owner_user_id: str, provider: str, units: int = 1
    ) -> tuple[bool, int | None]: ...


def _parse_retry_after(raw: str | None) -> int | None:
    if not raw:
        return None
    s = raw.strip()
    if s.isdigit():
        return max(1, min(int(s), 86400))
    return None


class GatewayGmailReadClient(GmailReadClient):
    """Concrete read-only Gmail History API client enforcing Vault/Consent/Quota/Sentinel boundaries."""

    def __init__(
        self,
        *,
        credential_resolver: GmailCredentialResolver | None = None,
        api_base_url: str | None = None,
        egress_proxy_url: str | None = None,
        permit_issuer: ChannelPermitIssuer | None = None,
        transport: Any | None = None,
        allow_local_http: bool = False,
        quota_port: Any | None = None,
        profile: str | None = None,
        process_role: str = "api",
        max_pages: int = DEFAULT_MAX_PAGES_PER_POLL,
        resync_max_messages: int = DEFAULT_RESYNC_MAX_MESSAGES,
        max_metadata_requests: int = DEFAULT_MAX_METADATA_REQUESTS,
        max_poll_seconds: float = DEFAULT_MAX_POLL_SECONDS,
        timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_S,
        http_getter: Callable[[str, dict[str, str], float], tuple[int, dict[str, str], bytes]] | None = None,
    ) -> None:
        self._profile = (profile if profile is not None else config.profile()).strip().lower()
        if (
            self._profile == "production"
            and credential_resolver is not None
            and not isinstance(credential_resolver, PostgresVaultGmailCredentialResolver)
        ):
            raise ValueError("PRODUCTION_REQUIRES_VAULT_GMAIL_CREDENTIAL_RESOLVER")
        self._cred_resolver = credential_resolver
        raw_base = api_base_url or os.environ.get("AIAGENT_GMAIL_API_BASE_URL", DEFAULT_GMAIL_API_BASE)
        self._base_url = raw_base.strip().rstrip("/")
        self._quota_port = quota_port
        self._max_pages = max(1, min(int(max_pages), 20))
        self._resync_max_messages = max(1, min(int(resync_max_messages), 50))
        self._max_metadata_requests = max(1, min(int(max_metadata_requests), 100))
        self._max_poll_seconds = max(2.0, min(float(max_poll_seconds), 120.0))
        self._timeout_s = max(1.0, min(float(timeout_seconds), 30.0))

        dev_fn = None
        if http_getter is not None and self._profile != "production":

            def _wrapped_getter(
                _method: str, url: str, headers: dict[str, str], _body: bytes | None, timeout: float
            ) -> tuple[int, dict[str, str], bytes]:
                return http_getter(url, headers, timeout)

            dev_fn = _wrapped_getter

        self._egress = CanonicalChannelEgress(
            provider_id="google_gmail",
            control_operation="gmail_channel_read",
            process_role=process_role,
            profile=self._profile,
            egress_proxy_url=egress_proxy_url,
            transport=transport,
            permit_issuer=permit_issuer,
            allow_local_fixture=allow_local_http,
            dev_test_http_fn=dev_fn,
        )
        # Validate base URL upfront (fail-closed on arbitrary/private/insecure origins).
        from aiagent_connectors.channel_egress import validate_channel_base_url

        self._base_url, _ = validate_channel_base_url(
            "google_gmail",
            self._base_url,
            profile=self._profile,
            allow_local_fixture=allow_local_http and self._profile != "production",
        )

    def _consume_quota(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        operation_id: str,
        units: int = 1,
        credential_scope_key: str = "",
    ) -> tuple[bool, int | None, str | None, str | None]:
        """Reserve/consume CAMP-F quota per actual provider operation.

        Returns `(allowed, retry_after_s, reservation_id, error_code)`.
        """
        if self._quota_port is None:
            if self._profile == "production":
                return False, 60, None, "QUOTA_AUTHORITY_REQUIRED"
            return True, None, None, None

        reserve_fn = getattr(self._quota_port, "reserve_operation", None)
        if callable(reserve_fn):
            from aiagent_connectors.quota import QuotaCooldownError, QuotaError

            try:
                res = reserve_fn(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    workspace_id=workspace_id or owner_user_id,
                    provider_id="google_gmail",
                    operation_id=operation_id,
                    units=units,
                    credential_scope_key=credential_scope_key,
                )
                return True, None, str(res.reservation_id), None
            except QuotaCooldownError as exc:
                retry_s = 60
                if exc.retry_after_at is not None:
                    retry_s = max(1, int((exc.retry_after_at - datetime.now(UTC)).total_seconds()))
                return False, retry_s, None, "RATE_LIMITED"
            except QuotaError:
                return False, 60, None, "RATE_LIMITED"

        allowed, retry_after = self._quota_port.check_and_consume(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            provider="google_gmail",
            units=units,
        )
        if not allowed:
            return False, retry_after or 60, None, "RATE_LIMITED"
        return True, None, None, None

    def _finalize_quota(
        self,
        reservation_id: str | None,
        *,
        tenant_id: str,
        operation_id: str,
        units: int,
        pre_send_failed: bool = False,
        unknown_outcome: bool = False,
        retry_after_seconds: int | None = None,
        credential_scope_key: str = "",
    ) -> None:
        if self._quota_port is None:
            return
        if retry_after_seconds is not None:
            cd_fn = getattr(self._quota_port, "record_cooldown", None)
            if callable(cd_fn):
                try:
                    cd_fn(
                        tenant_id=tenant_id,
                        provider_id="google_gmail",
                        operation_id=operation_id,
                        retry_after_seconds=retry_after_seconds,
                        credential_scope_key=credential_scope_key,
                    )
                except Exception:
                    pass
        if reservation_id is None:
            return
        if pre_send_failed:
            rel_fn = getattr(self._quota_port, "release", None)
            if callable(rel_fn):
                try:
                    rel_fn(reservation_id, tenant_id=tenant_id, pre_send_confirmed=True)
                except Exception:
                    pass
            return
        settle_fn = getattr(self._quota_port, "settle", None)
        if callable(settle_fn):
            try:
                settle_fn(
                    reservation_id,
                    tenant_id=tenant_id,
                    actual_units=units,
                    unknown_outcome=unknown_outcome,
                )
            except Exception:
                pass

    def _http_get_json(
        self,
        path_and_query: str,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        access_token: str,
        operation_id: str,
        units: int = 1,
        credential_scope_key: str = "",
    ) -> tuple[int, dict[str, str], Any, str | None]:
        """Execute a single Gmail GET request via CanonicalChannelEgress + CAMP-F quota."""
        register_secret(access_token)
        q_ok, q_retry, res_id, q_err = self._consume_quota(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            operation_id=operation_id,
            units=units,
            credential_scope_key=credential_scope_key,
        )
        if not q_ok:
            return 429, {"retry-after": str(q_retry or 60)}, {}, q_err or "RATE_LIMITED"

        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
            "User-Agent": "aiagent-gmail-history-poller/1.0",
        }
        try:
            resp = self._egress.send(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                base_url=self._base_url,
                method="GET",
                path_and_query=path_and_query,
                headers=headers,
                body=None,
                timeout_s=self._timeout_s,
                secret_values=(access_token,),
            )
        except ChannelEgressError as exc:
            self._finalize_quota(
                res_id,
                tenant_id=tenant_id,
                operation_id=operation_id,
                units=units,
                pre_send_failed=True,
                credential_scope_key=credential_scope_key,
            )
            _LOG.warning(
                "gmail_egress_blocked op=%s code=%s",
                operation_id,
                redact_secrets(exc.code),
            )
            return int(exc.http_status or 403), {}, {}, exc.code
        except Exception as exc:
            self._finalize_quota(
                res_id,
                tenant_id=tenant_id,
                operation_id=operation_id,
                units=units,
                pre_send_failed=True,
                credential_scope_key=credential_scope_key,
            )
            _LOG.warning(
                "gmail_http_transport_error op=%s err=%s",
                operation_id,
                redact_secrets(type(exc).__name__),
            )
            return 503, {}, {}, "TRANSPORT_ERROR"

        retry_after = _parse_retry_after(resp.headers.get("retry-after")) if resp.status == 429 else None
        self._finalize_quota(
            res_id,
            tenant_id=tenant_id,
            operation_id=operation_id,
            units=units,
            unknown_outcome=resp.outcome_unknown,
            retry_after_seconds=retry_after,
            credential_scope_key=credential_scope_key,
        )
        if resp.outcome_unknown:
            return int(resp.status or 504), resp.headers, {}, "TRANSPORT_UNKNOWN"

        body: Any = {}
        if resp.body:
            try:
                body = json.loads(resp.body.decode("utf-8", errors="replace"))
            except ValueError:
                return int(resp.status), resp.headers, None, "MALFORMED_PROVIDER_RESPONSE"
            if resp.status == 200 and not isinstance(body, dict):
                return 502, resp.headers, None, "MALFORMED_PROVIDER_RESPONSE"
        return int(resp.status), resp.headers, body, None

    def _resolve_auth(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        account_id: str,
    ) -> tuple[GmailAuthGrant | None, str]:
        if self._cred_resolver is None:
            return None, "AUTH_REQUIRED"
        grant = self._cred_resolver.resolve(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            account_id=account_id,
        )
        if grant is None:
            return None, "AUTH_REQUIRED"
        ok, reason = grant.is_authorized()
        if not ok:
            return None, reason
        register_secret(grant.access_token)
        return grant, "OK"

    def _fetch_message_metadata(
        self,
        message_id: str,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        access_token: str,
        account_id: str,
        credential_scope_key: str,
    ) -> tuple[dict[str, Any] | None, int, str | None, int | None]:
        safe_id = urllib.parse.quote(message_id, safe="")
        query = urllib.parse.urlencode(
            [
                ("format", "metadata"),
                ("metadataHeaders", "Subject"),
                ("metadataHeaders", "From"),
                ("metadataHeaders", "Date"),
            ]
        )
        status, hdrs, body, err_code = self._http_get_json(
            f"/gmail/v1/users/me/messages/{safe_id}?{query}",
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            access_token=access_token,
            operation_id="gmail.messages.get",
            units=1,
            credential_scope_key=credential_scope_key,
        )
        if err_code is not None and status != 200:
            return None, status, err_code, _parse_retry_after(hdrs.get("retry-after"))
        if status in (401, 403):
            return None, status, "AUTH_REQUIRED", None
        if status == 429:
            return None, 429, "RATE_LIMITED", _parse_retry_after(hdrs.get("retry-after")) or 300
        if status >= 500:
            return None, status, f"PROVIDER_HTTP_{status}", None
        if status != 200 or not isinstance(body, dict):
            return (
                {"message_id": message_id, "account_id": account_id, "subject": "Email received", "snippet": ""},
                status,
                None,
                None,
            )
        headers_map: dict[str, str] = {}
        payload = body.get("payload")
        if isinstance(payload, dict) and isinstance(payload.get("headers"), list):
            for hdr in payload["headers"]:
                if isinstance(hdr, dict):
                    name = str(hdr.get("name") or "").strip().lower()
                    val = hdr.get("value")
                    if name in {"subject", "from", "date"} and val is not None:
                        headers_map[name] = redact_secrets(str(val))[:256]
        internal_ms = body.get("internalDate")
        event_at: str | None = None
        if internal_ms is not None and str(internal_ms).isdigit():
            event_at = datetime.fromtimestamp(int(str(internal_ms)) / 1000.0, tz=UTC).isoformat()
        elif headers_map.get("date"):
            event_at = headers_map["date"]
        return (
            {
                "message_id": str(body.get("id") or message_id),
                "account_id": account_id,
                "subject": headers_map.get("subject") or "Email received",
                "snippet": redact_secrets(str(body.get("snippet") or ""))[:1000],
                "event_at": event_at,
                "from": headers_map.get("from"),
                "thread_id": str(body.get("threadId") or "") or None,
            },
            200,
            None,
            None,
        )

    def _bounded_resync(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        access_token: str,
        account_id: str,
        credential_scope_key: str,
        reason: str,
        deadline: float,
    ) -> GmailHistoryResponse:
        """Bounded resync when no cursor exists yet or startHistoryId expired (HTTP 404)."""
        p_status, p_hdrs, p_body, p_err = self._http_get_json(
            "/gmail/v1/users/me/profile",
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            access_token=access_token,
            operation_id="gmail.profile.get",
            units=1,
            credential_scope_key=credential_scope_key,
        )
        if p_err is not None and p_status != 200:
            return GmailHistoryResponse(
                http_status=p_status,
                coverage="unknown" if p_status in (401, 403, 502) else "partial",
                error_code=p_err,
                retry_after_seconds=_parse_retry_after(p_hdrs.get("retry-after")),
            )
        if p_status in (401, 403):
            return GmailHistoryResponse(http_status=p_status, coverage="unknown", error_code="AUTH_REQUIRED")
        if p_status == 429:
            return GmailHistoryResponse(
                http_status=429,
                coverage="partial",
                error_code="RATE_LIMITED",
                retry_after_seconds=_parse_retry_after(p_hdrs.get("retry-after")) or 300,
            )
        if p_status >= 500:
            return GmailHistoryResponse(
                http_status=p_status, coverage="partial", error_code=f"PROVIDER_HTTP_{p_status}"
            )

        latest_history_id = str(p_body.get("historyId") or "").strip() if isinstance(p_body, dict) else ""
        if not latest_history_id:
            return GmailHistoryResponse(
                http_status=502, coverage="unknown", error_code="GMAIL_PROFILE_MISSING_HISTORY_ID"
            )

        m_query = urllib.parse.urlencode({"maxResults": self._resync_max_messages})
        m_status, m_hdrs, m_body, m_err = self._http_get_json(
            f"/gmail/v1/users/me/messages?{m_query}",
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            workspace_id=workspace_id,
            access_token=access_token,
            operation_id="gmail.messages.list",
            units=5,
            credential_scope_key=credential_scope_key,
        )
        if m_err is not None and m_status != 200:
            return GmailHistoryResponse(
                http_status=m_status,
                coverage="unknown" if m_status in (401, 403, 502) else "partial",
                error_code=m_err,
                retry_after_seconds=_parse_retry_after(m_hdrs.get("retry-after")),
            )
        if m_status in (401, 403):
            return GmailHistoryResponse(http_status=m_status, coverage="unknown", error_code="AUTH_REQUIRED")
        if m_status == 429:
            return GmailHistoryResponse(
                http_status=429,
                coverage="partial",
                error_code="RATE_LIMITED",
                retry_after_seconds=_parse_retry_after(m_hdrs.get("retry-after")) or 300,
            )
        if m_status >= 500:
            return GmailHistoryResponse(
                http_status=m_status, coverage="partial", error_code=f"PROVIDER_HTTP_{m_status}"
            )

        raw_msgs = list(m_body.get("messages") or []) if isinstance(m_body, dict) else []
        seen_ids: set[str] = set()
        items: list[dict[str, Any]] = []
        meta_count = 0
        for entry in raw_msgs[: self._resync_max_messages]:
            if not isinstance(entry, dict):
                continue
            mid = str(entry.get("id") or "").strip()
            if not mid or mid in seen_ids:
                continue
            if meta_count >= self._max_metadata_requests or time.monotonic() >= deadline:
                break
            seen_ids.add(mid)
            meta_count += 1
            item, st, err, ra = self._fetch_message_metadata(
                mid,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                access_token=access_token,
                account_id=account_id,
                credential_scope_key=credential_scope_key,
            )
            if err is not None:
                return GmailHistoryResponse(
                    http_status=st,
                    items=items,
                    coverage="unknown" if st in (401, 403) else "partial",
                    error_code=err,
                    retry_after_seconds=ra,
                    gap_reason=reason,
                    resync_triggered=True,
                )
            if item is not None:
                items.append(item)
        return GmailHistoryResponse(
            http_status=200,
            items=items,
            next_since_id=latest_history_id,
            next_token=None,
            coverage="complete",
            gap_reason=reason,
            resync_triggered=True,
        )

    def fetch_history_for_subscription(
        self,
        subscription: Subscription,
        *,
        history_id: str | None = None,
        page_token: str | None = None,
    ) -> GmailHistoryResponse:
        grant, auth_reason = self._resolve_auth(
            tenant_id=subscription.tenant_id,
            owner_user_id=subscription.owner_user_id,
            workspace_id=subscription.workspace_id,
            account_id=subscription.provider_stable_identity,
        )
        if grant is None:
            return GmailHistoryResponse(
                http_status=401, coverage="unknown", error_code="AUTH_REQUIRED", gap_reason=auth_reason
            )

        return self._fetch_history_with_token(
            tenant_id=subscription.tenant_id,
            owner_user_id=subscription.owner_user_id,
            workspace_id=subscription.workspace_id,
            account_id=subscription.provider_stable_identity,
            access_token=grant.access_token,
            credential_scope_key=grant.credential_ref or subscription.provider_stable_identity,
            history_id=history_id,
            page_token=page_token,
        )

    def fetch_history(
        self,
        account_id: str,
        *,
        history_id: str | None = None,
        page_token: str | None = None,
    ) -> GmailHistoryResponse:
        grant, auth_reason = self._resolve_auth(
            tenant_id="",
            owner_user_id="",
            workspace_id="",
            account_id=account_id,
        )
        if grant is None:
            return GmailHistoryResponse(
                http_status=401, coverage="unknown", error_code="AUTH_REQUIRED", gap_reason=auth_reason
            )
        return self._fetch_history_with_token(
            tenant_id="",
            owner_user_id="",
            workspace_id="",
            account_id=account_id,
            access_token=grant.access_token,
            credential_scope_key=grant.credential_ref or account_id,
            history_id=history_id,
            page_token=page_token,
        )

    def _fetch_history_with_token(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        account_id: str,
        access_token: str,
        credential_scope_key: str,
        history_id: str | None,
        page_token: str | None,
    ) -> GmailHistoryResponse:
        deadline = time.monotonic() + self._max_poll_seconds
        if not history_id:
            return self._bounded_resync(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                access_token=access_token,
                account_id=account_id,
                credential_scope_key=credential_scope_key,
                reason="INITIAL_HISTORY_BOOTSTRAP",
                deadline=deadline,
            )

        seen_msg_ids: set[str] = set()
        items: list[dict[str, Any]] = []
        cur_page_token = page_token
        latest_history_id = history_id
        pages_fetched = 0
        meta_count = 0

        while pages_fetched < self._max_pages:
            if time.monotonic() >= deadline:
                return GmailHistoryResponse(
                    http_status=200,
                    items=items,
                    next_since_id=history_id,
                    next_token=cur_page_token,
                    coverage="partial",
                    gap_reason="POLL_DEADLINE_EXCEEDED",
                )
            params: list[tuple[str, str]] = [
                ("startHistoryId", history_id),
                ("historyTypes", "messageAdded"),
                ("maxResults", "50"),
            ]
            if cur_page_token:
                params.append(("pageToken", cur_page_token))
            q = urllib.parse.urlencode(params)
            status, hdrs, body, err_code = self._http_get_json(
                f"/gmail/v1/users/me/history?{q}",
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                access_token=access_token,
                operation_id="gmail.history.list",
                units=2,
                credential_scope_key=credential_scope_key,
            )
            if err_code is not None and status != 200:
                return GmailHistoryResponse(
                    http_status=status,
                    items=items,
                    next_since_id=history_id,
                    next_token=cur_page_token,
                    coverage="unknown" if status in (401, 403, 502) else "partial",
                    error_code=err_code,
                    retry_after_seconds=_parse_retry_after(hdrs.get("retry-after")),
                )
            if status in (401, 403):
                return GmailHistoryResponse(http_status=status, coverage="unknown", error_code="AUTH_REQUIRED")
            if status == 404:
                return self._bounded_resync(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    workspace_id=workspace_id,
                    access_token=access_token,
                    account_id=account_id,
                    credential_scope_key=credential_scope_key,
                    reason="HISTORY_CURSOR_EXPIRED_BOUNDED_RESYNC",
                    deadline=deadline,
                )
            if status == 429:
                return GmailHistoryResponse(
                    http_status=429,
                    items=items,
                    next_since_id=history_id,
                    next_token=cur_page_token,
                    coverage="partial",
                    error_code="RATE_LIMITED",
                    retry_after_seconds=_parse_retry_after(hdrs.get("retry-after")) or 300,
                )
            if status >= 500:
                return GmailHistoryResponse(
                    http_status=status,
                    items=items,
                    next_since_id=history_id,
                    next_token=cur_page_token,
                    coverage="partial",
                    error_code=f"PROVIDER_HTTP_{status}",
                )
            if status != 200 or not isinstance(body, dict):
                return GmailHistoryResponse(
                    http_status=status or 502,
                    items=items,
                    next_since_id=history_id,
                    next_token=cur_page_token,
                    coverage="unknown",
                    error_code="MALFORMED_PROVIDER_RESPONSE",
                )

            pages_fetched += 1
            if body.get("historyId"):
                latest_history_id = str(body["historyId"]).strip()
            for hist in list(body.get("history") or []):
                if not isinstance(hist, dict):
                    continue
                for added in list(hist.get("messagesAdded") or []):
                    if not isinstance(added, dict):
                        continue
                    msg = added.get("message")
                    if not isinstance(msg, dict):
                        continue
                    mid = str(msg.get("id") or "").strip()
                    if not mid or mid in seen_msg_ids:
                        continue
                    if meta_count >= self._max_metadata_requests:
                        return GmailHistoryResponse(
                            http_status=200,
                            items=items,
                            next_since_id=history_id,
                            next_token=cur_page_token,
                            coverage="partial",
                            gap_reason="MAX_METADATA_REQUESTS_REACHED",
                        )
                    seen_msg_ids.add(mid)
                    meta_count += 1
                    item, m_st, m_err, m_ra = self._fetch_message_metadata(
                        mid,
                        tenant_id=tenant_id,
                        owner_user_id=owner_user_id,
                        workspace_id=workspace_id,
                        access_token=access_token,
                        account_id=account_id,
                        credential_scope_key=credential_scope_key,
                    )
                    if m_err is not None:
                        return GmailHistoryResponse(
                            http_status=m_st,
                            items=items,
                            next_since_id=history_id,
                            next_token=cur_page_token,
                            coverage="unknown" if m_st in (401, 403) else "partial",
                            error_code=m_err,
                            retry_after_seconds=m_ra,
                        )
                    if item is not None:
                        items.append(item)
            next_tok = str(body.get("nextPageToken") or "").strip() or None

            if not next_tok:
                return GmailHistoryResponse(
                    http_status=200,
                    items=items,
                    next_since_id=latest_history_id,
                    next_token=None,
                    coverage="complete",
                )
            cur_page_token = next_tok

        return GmailHistoryResponse(
            http_status=200,
            items=items,
            next_since_id=history_id,
            next_token=cur_page_token,
            coverage="partial",
            gap_reason="MAX_PAGES_PER_POLL_REACHED",
        )


class VaultGmailCredentialResolver(GmailCredentialResolver):
    """Resolves per-owner Gmail OAuth credentials from ConnectorCredentialVault / PG store."""

    def __init__(self, vault_getter: Callable[[], Any | None] | None = None) -> None:
        self._vault_getter = vault_getter

    def resolve(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        account_id: str,
    ) -> GmailAuthGrant | None:
        if self._vault_getter is None:
            return None
        vault = self._vault_getter()
        if vault is None:
            return None
        try:
            cred = vault.get_active_oauth_credential(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                provider_id="google_gmail",
                account_id=account_id,
            )
        except Exception as exc:
            _LOG.warning("gmail_credential_resolve_failed err=%s", type(exc).__name__)
            return None
        if cred is None:
            return None
        return GmailAuthGrant(
            access_token=str(getattr(cred, "access_token", "") or ""),
            granted_scopes=tuple(getattr(cred, "scopes", ()) or ()),
            consent_granted=bool(getattr(cred, "consent_granted", False)),
            revoked=bool(getattr(cred, "revoked", False)),
            account_id=account_id,
            credential_ref=getattr(cred, "credential_ref", None),
        )


class PostgresVaultGmailCredentialResolver(GmailCredentialResolver):
    """Canonical DB+Vault Gmail OAuth resolver wired in production API/Relay composition (R8-02).

    Reads active `agent.connector_connections` + `agent.connector_credential_refs` via PostgresConnectorStore
    and CredentialVaultCrypto, validates provider_id='google_gmail', consent, scope (gmail.readonly),
    non-revoked state, and performs single-hop OAuth2 refresh via CanonicalChannelEgress when expired.
    """

    def __init__(
        self,
        db: Any,
        *,
        crypto: Any | None = None,
        oauth_egress: CanonicalChannelEgress | None = None,
        oauth_base_url: str | None = None,
        quota_port: Any | None = None,
        profile: str | None = None,
    ) -> None:
        self._db = db
        self._crypto = crypto
        self._oauth_egress = oauth_egress
        self._oauth_base_url = (oauth_base_url or DEFAULT_GMAIL_OAUTH_BASE).strip().rstrip("/")
        self._quota_port = quota_port
        self._profile = (profile if profile is not None else config.profile()).strip().lower()

    def _get_crypto(self) -> Any | None:
        if self._crypto is not None:
            return self._crypto
        from aiagent_connectors.credentials import CredentialVaultCrypto

        return CredentialVaultCrypto.from_env(allow_ephemeral_test_key=(self._profile == "test"))

    def resolve(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        account_id: str,
    ) -> GmailAuthGrant | None:
        if not tenant_id or not owner_user_id or not workspace_id:
            return None
        crypto = self._get_crypto()
        if crypto is None:
            return None
        try:
            from aiagent_connectors.contracts import ConnectorScope
            from aiagent_connectors.credentials import SecretMaterial
            from aiagent_connectors.store import PostgresConnectorStore

            store = PostgresConnectorStore(self._db)
            scope = ConnectorScope(tenant_id=tenant_id, owner_user_id=owner_user_id, workspace_id=workspace_id)
            meta = None
            nonce = None
            ciphertext = None
            conn_scopes: tuple[str, ...] = ()
            used_narrow_rpc = False

            # W4-I03 / H-FINAL-02: Prefer narrow SECURITY DEFINER RPC so `aiagent_relay` resolves
            # Gmail OAuth2 credentials without direct SELECT on `agent.connector_credential_refs` (BE-P1-3).
            try:
                with self._db.tx(tenant=tenant_id) as rconn:
                    has_rpc = rconn.execute(
                        "SELECT to_regprocedure('agent.resolve_gmail_polling_credential(uuid,uuid,uuid)') IS NOT NULL AS ok"
                    ).fetchone()
                    if has_rpc is not None and bool(has_rpc["ok"]):
                        used_narrow_rpc = True
                        rrow = rconn.execute(
                            "SELECT credential_ref, provider_id, credential_type, bound_origin,"
                            "       conn_granted_scopes, cred_granted_scopes, secret_version,"
                            "       key_version, sealed_nonce, sealed_ciphertext, expires_at"
                            "  FROM agent.resolve_gmail_polling_credential(%s::uuid, %s::uuid, %s::uuid)",
                            (tenant_id, owner_user_id, workspace_id),
                        ).fetchone()
                        if rrow is None:
                            return None
                        from aiagent_connectors.contracts import CredentialRefMetadata

                        now_s = datetime.now(UTC).isoformat()
                        meta = CredentialRefMetadata(
                            credential_ref=str(rrow["credential_ref"]),
                            tenant_id=tenant_id,
                            owner_user_id=owner_user_id,
                            workspace_id=workspace_id,
                            provider_id=str(rrow["provider_id"]),
                            credential_type=str(rrow["credential_type"]),
                            bound_origin=str(rrow["bound_origin"] or ""),
                            granted_scopes=tuple(rrow["cred_granted_scopes"] or ()),
                            secret_version=int(rrow["secret_version"]),
                            key_version=str(rrow["key_version"]),
                            state="ACTIVE",
                            expires_at=rrow["expires_at"].isoformat() if rrow["expires_at"] is not None else None,
                            created_at=now_s,
                            updated_at=now_s,
                        )
                        conn_scopes = tuple(rrow["conn_granted_scopes"] or ())
                        nonce = bytes(rrow["sealed_nonce"])
                        ciphertext = bytes(rrow["sealed_ciphertext"])
            except Exception:
                if used_narrow_rpc:
                    raise

            if not used_narrow_rpc:
                conn_rec = store.get_connection(scope, "google_gmail")
                if (
                    conn_rec is None
                    or not conn_rec.enabled
                    or conn_rec.status != "active"
                    or conn_rec.revoked_at is not None
                ):
                    return None
                if not conn_rec.credential_ref:
                    return None
                stored = store.get_sealed_credential(scope, conn_rec.credential_ref)
                if stored is None:
                    return None
                meta, nonce, ciphertext = stored
                if meta.provider_id != "google_gmail" or meta.credential_type != "oauth2":
                    return None
                if meta.state != "ACTIVE" or meta.revoked_at is not None or nonce is None or ciphertext is None:
                    return None
                conn_account = getattr(conn_rec, "account_id", None) or getattr(meta, "account_id", None)
                if conn_account and account_id and str(conn_account) != str(account_id):
                    return None
                conn_scopes = tuple(conn_rec.granted_scopes)
            if meta is None or nonce is None or ciphertext is None:
                return None
            scopes = tuple(set(meta.granted_scopes) & set(conn_scopes))
            if GMAIL_READONLY_SCOPE not in set(scopes):
                return GmailAuthGrant(
                    access_token="",
                    granted_scopes=scopes,
                    consent_granted=True,
                    revoked=False,
                    account_id=account_id,
                    credential_ref=meta.credential_ref,
                )

            aad = crypto.aad_for_credential(
                scope,
                meta.credential_ref,
                meta.provider_id,
                meta.bound_origin,
                meta.key_version,
                meta.secret_version,
            )
            plaintext = crypto.unseal(meta.key_version, nonce, ciphertext, aad)
            mat = SecretMaterial.from_sealed_json(plaintext)
            access_token = (mat._access_token or "").strip()

            # Check expiry and perform OAuth refresh if expired and refresh_token + oauth_egress are available.
            now = datetime.now(UTC)
            exp_dt = None
            if meta.expires_at:
                try:
                    exp_dt = datetime.fromisoformat(str(meta.expires_at).replace("Z", "+00:00")).astimezone(UTC)
                except ValueError:
                    exp_dt = None
            if exp_dt is not None and exp_dt <= now + timedelta(seconds=30):
                ref_status, refreshed_tok, refreshed_exp = self._refresh_oauth_token_single_flight(
                    store=store,
                    crypto=crypto,
                    scope=scope,
                    meta=meta,
                    mat=mat,
                    required_scope=GMAIL_READONLY_SCOPE,
                    account_id=account_id,
                    relay_rpc_mode=used_narrow_rpc,
                )
                if ref_status == "REVOKED":
                    return GmailAuthGrant(
                        access_token="",
                        granted_scopes=scopes,
                        consent_granted=False,
                        revoked=True,
                        account_id=account_id,
                        credential_ref=meta.credential_ref,
                    )
                if ref_status != "OK" or not refreshed_tok:
                    return None
                access_token = refreshed_tok
                if refreshed_exp is not None:
                    exp_dt = refreshed_exp

            if not access_token:
                return None
            register_secret(access_token)
            return GmailAuthGrant(
                access_token=access_token,
                granted_scopes=scopes,
                consent_granted=True,
                revoked=False,
                account_id=account_id,
                credential_ref=meta.credential_ref,
                expires_at=exp_dt,
            )
        except Exception as exc:
            _LOG.warning("pg_vault_gmail_resolve_failed err=%s", type(exc).__name__)
            return None

    def _refresh_oauth_token_single_flight(
        self,
        *,
        store: Any,
        crypto: Any,
        scope: Any,
        meta: Any,
        mat: Any,
        required_scope: str,
        account_id: str,
        relay_rpc_mode: bool = False,
    ) -> tuple[str, str | None, datetime | None]:
        """Single-flight OAuth refresh integrated into canonical Vault credential lifecycle (R9-04).

        Uses store.claim_refresh_slot() to serialize concurrent refreshes, re-verifies consent and
        credential revocation mid-refresh, and CAS-persists rotated access_token / refresh_token /
        expires_at via store.cas_rotate_sealed_credential().
        """
        from aiagent_connectors.contracts import ConnectorError, CredentialAccessError
        from aiagent_connectors.credentials import SecretMaterial

        refresh_token = mat.refresh_token_value()
        client_id = mat.client_id
        client_secret = mat.client_secret_value()
        if not refresh_token or not client_id or self._oauth_egress is None:
            return "FAILED", None, None

        # Step 1: Claim single-flight refresh slot (transitions ACTIVE -> ROTATING).
        # Under least-privilege `aiagent_relay` (BE-P1-3), direct table UPDATE is denied;
        # use narrow SECURITY DEFINER `agent.rotate_gmail_polling_credential` instead.
        slot_claimed = False
        try:
            if relay_rpc_mode:
                slot_status, slot_meta, slot_nonce, slot_ct = ("CLAIMED", meta, None, None)
            else:
                slot_status, slot_meta, slot_nonce, slot_ct = store.claim_refresh_slot(
                    scope,
                    meta.credential_ref,
                    expected_version=meta.secret_version,
                )
            if slot_status == "ALREADY_ROTATED":
                if slot_meta.state == "REVOKED":
                    return "REVOKED", None, None
                if slot_meta.state != "ACTIVE" or slot_nonce is None or slot_ct is None:
                    return "FAILED", None, None
                rot_aad = crypto.aad_for_credential(
                    scope,
                    slot_meta.credential_ref,
                    slot_meta.provider_id,
                    slot_meta.bound_origin,
                    slot_meta.key_version,
                    slot_meta.secret_version,
                )
                rot_mat = SecretMaterial.from_sealed_json(
                    crypto.unseal(slot_meta.key_version, slot_nonce, slot_ct, rot_aad)
                )
                rot_tok = (rot_mat._access_token or "").strip()
                rot_exp = None
                if slot_meta.expires_at:
                    try:
                        rot_exp = datetime.fromisoformat(str(slot_meta.expires_at).replace("Z", "+00:00")).astimezone(
                            UTC
                        )
                    except ValueError:
                        rot_exp = None
                if rot_tok:
                    register_secret(rot_tok)
                    return "OK", rot_tok, rot_exp
                return "FAILED", None, None
            slot_claimed = not relay_rpc_mode
        except CredentialAccessError as exc:
            if exc.code == "AUTH_REVOKED":
                return "REVOKED", None, None
            if exc.code == "REFRESH_IN_PROGRESS":
                # Single-flight follower: wait briefly for leader to finish CAS rotation and reuse rotated token.
                for _ in range(6):
                    time.sleep(0.05)
                    latest = store.get_sealed_credential(scope, meta.credential_ref)
                    if latest is None:
                        return "FAILED", None, None
                    l_meta, l_nonce, l_ct = latest
                    if l_meta.state == "REVOKED":
                        return "REVOKED", None, None
                    if l_meta.state == "ACTIVE" and l_meta.secret_version > meta.secret_version:
                        if l_nonce is None or l_ct is None:
                            return "FAILED", None, None
                        l_aad = crypto.aad_for_credential(
                            scope,
                            l_meta.credential_ref,
                            l_meta.provider_id,
                            l_meta.bound_origin,
                            l_meta.key_version,
                            l_meta.secret_version,
                        )
                        l_mat = SecretMaterial.from_sealed_json(crypto.unseal(l_meta.key_version, l_nonce, l_ct, l_aad))
                        l_tok = (l_mat._access_token or "").strip()
                        l_exp = None
                        if l_meta.expires_at:
                            try:
                                l_exp = datetime.fromisoformat(
                                    str(l_meta.expires_at).replace("Z", "+00:00")
                                ).astimezone(UTC)
                            except ValueError:
                                l_exp = None
                        if l_tok:
                            register_secret(l_tok)
                            return "OK", l_tok, l_exp
                return "FAILED", None, None
            return "FAILED", None, None
        except ConnectorError:
            return "FAILED", None, None

        # Step 2: Charge CAMP-F quota for gmail.oauth.refresh before outbound HTTP.
        if self._quota_port is not None:
            check_fn = getattr(self._quota_port, "check_and_consume", None)
            if callable(check_fn):
                ok, _ = check_fn(
                    tenant_id=scope.tenant_id,
                    owner_user_id=scope.owner_user_id,
                    provider="google_gmail",
                    units=1,
                    workspace_id=scope.workspace_id,
                    operation_id="gmail.oauth.refresh",
                    credential_scope_key=meta.credential_ref,
                )
                if not ok:
                    if slot_claimed:
                        store.cas_set_credential_state(
                            scope,
                            meta.credential_ref,
                            expected_version=meta.secret_version,
                            expected_states=frozenset({"ROTATING"}),
                            target_state="ACTIVE",
                            bump_version=False,
                        )
                    return "FAILED", None, None

        # Step 3: Execute OAuth token refresh through canonical egress.
        form = urllib.parse.urlencode(
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": client_id,
                **({"client_secret": client_secret} if client_secret else {}),
            }
        ).encode("utf-8")
        try:
            resp = self._oauth_egress.send(
                tenant_id=scope.tenant_id,
                owner_user_id=scope.owner_user_id,
                workspace_id=scope.workspace_id,
                base_url=self._oauth_base_url,
                method="POST",
                path_and_query="/token",
                headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
                body=form,
                timeout_s=10.0,
                secret_values=(refresh_token, client_secret),
            )
        except Exception:
            if slot_claimed:
                store.cas_set_credential_state(
                    scope,
                    meta.credential_ref,
                    expected_version=meta.secret_version,
                    expected_states=frozenset({"ROTATING"}),
                    target_state="ACTIVE",
                    bump_version=False,
                )
            return "FAILED", None, None

        if resp.status != 200 or not resp.body:
            target = "AUTH_REQUIRED" if resp.status in (400, 401, 403) else "ACTIVE"
            if slot_claimed:
                store.cas_set_credential_state(
                    scope,
                    meta.credential_ref,
                    expected_version=meta.secret_version,
                    expected_states=frozenset({"ROTATING"}),
                    target_state=target,
                    bump_version=False,
                )
            return "FAILED", None, None

        try:
            obj = json.loads(resp.body.decode("utf-8", errors="replace"))
        except Exception:
            obj = {}
        tok = str(obj.get("access_token") or "").strip() if isinstance(obj, dict) else ""
        if not tok:
            if slot_claimed:
                store.cas_set_credential_state(
                    scope,
                    meta.credential_ref,
                    expected_version=meta.secret_version,
                    expected_states=frozenset({"ROTATING"}),
                    target_state="ACTIVE",
                    bump_version=False,
                )
            return "FAILED", None, None

        rotated_refresh = str(obj.get("refresh_token") or "").strip() if isinstance(obj, dict) else ""
        eff_refresh = rotated_refresh or refresh_token
        expires_in_raw = obj.get("expires_in", 3600) if isinstance(obj, dict) else 3600
        try:
            expires_in = max(60, min(int(expires_in_raw), 86400 * 30))
        except (TypeError, ValueError):
            expires_in = 3600
        new_exp_dt = datetime.now(UTC) + timedelta(seconds=expires_in)
        new_exp_iso = new_exp_dt.isoformat()
        register_secret(tok)
        if rotated_refresh:
            register_secret(rotated_refresh)

        # Step 4 (R9-04): Re-verify connection/consent & credential revocation mid-refresh BEFORE persisting to Vault!
        if relay_rpc_mode:
            with self._db.tx(tenant=scope.tenant_id) as rconn:
                rrow = rconn.execute(
                    "SELECT credential_ref, conn_granted_scopes, cred_granted_scopes, secret_version"
                    "  FROM agent.resolve_gmail_polling_credential(%s::uuid, %s::uuid, %s::uuid)",
                    (scope.tenant_id, scope.owner_user_id, scope.workspace_id),
                ).fetchone()
            if rrow is None:
                return "REVOKED", None, None
            rscopes = set(rrow["conn_granted_scopes"] or ()) & set(rrow["cred_granted_scopes"] or ())
            if required_scope not in rscopes:
                return "REVOKED", None, None
            new_version = int(meta.secret_version) + 1
            new_mat = SecretMaterial(
                credential_type=mat.credential_type,
                _access_token=tok,
                _refresh_token=eff_refresh,
                client_id=mat.client_id,
                _client_secret=client_secret,
            )
            new_aad = crypto.aad_for_credential(
                scope,
                meta.credential_ref,
                meta.provider_id,
                meta.bound_origin,
                crypto.active_key_id,
                new_version,
            )
            new_kv, new_nonce, new_ct = crypto.seal(new_mat.to_sealed_json(), new_aad)
            with self._db.tx(tenant=scope.tenant_id) as rconn:
                rot_row = rconn.execute(
                    "SELECT agent.rotate_gmail_polling_credential("
                    " %s::uuid, %s::uuid, %s::uuid, %s, %s, %s, %s, %s, %s::timestamptz) AS ver",
                    (
                        scope.tenant_id,
                        scope.owner_user_id,
                        scope.workspace_id,
                        meta.credential_ref,
                        int(meta.secret_version),
                        new_nonce,
                        new_ct,
                        str(new_kv),
                        new_exp_iso,
                    ),
                ).fetchone()
            if rot_row is not None and int(rot_row["ver"] or 0) > 0:
                return "OK", tok, new_exp_dt
            return "FAILED", None, None

        fresh_conn = store.get_connection(scope, "google_gmail")
        if (
            fresh_conn is None
            or not fresh_conn.enabled
            or fresh_conn.status != "active"
            or fresh_conn.revoked_at is not None
            or required_scope not in set(fresh_conn.granted_scopes)
        ):
            if slot_claimed:
                try:
                    store.cas_set_credential_state(
                        scope,
                        meta.credential_ref,
                        expected_version=meta.secret_version,
                        expected_states=frozenset({"ROTATING"}),
                        target_state="REVOKED",
                        bump_version=False,
                    )
                except Exception:
                    pass
            return "REVOKED", None, None
        fresh_sealed = store.get_sealed_credential(scope, meta.credential_ref)
        if fresh_sealed is None or fresh_sealed[0].state == "REVOKED":
            return "REVOKED", None, None

        # Step 5: CAS-rotate sealed credential in Vault with new access_token, refresh_token, expires_at, secret_version+1.
        new_version = int(meta.secret_version) + 1
        new_mat = SecretMaterial(
            credential_type=mat.credential_type,
            _access_token=tok,
            _refresh_token=eff_refresh,
            _api_key=mat._api_key,
            _cookies=dict(mat._cookies),
            header_name=mat.header_name,
            header_prefix=mat.header_prefix,
            query_param_name=mat.query_param_name,
            client_id=client_id,
            _client_secret=client_secret,
        )
        new_aad = crypto.aad_for_credential(
            scope,
            meta.credential_ref,
            meta.provider_id,
            meta.bound_origin,
            crypto.active_key_id,
            new_version,
        )
        new_kv, new_nonce, new_ct = crypto.seal(new_mat.to_sealed_json(), new_aad)
        new_meta = meta.model_copy(
            update={
                "secret_version": new_version,
                "key_version": new_kv,
                "state": "ACTIVE",
                "expires_at": new_exp_iso,
                "updated_at": datetime.now(UTC).isoformat(),
            }
        )
        try:
            store.cas_rotate_sealed_credential(
                scope,
                meta.credential_ref,
                expected_version=meta.secret_version,
                new_meta=new_meta,
                sealed_nonce=new_nonce,
                sealed_ciphertext=new_ct,
            )
        except ConnectorError as exc:
            if exc.code == "AUTH_REVOKED":
                return "REVOKED", None, None
            return "FAILED", None, None
        return "OK", tok, new_exp_dt


def build_default_connector_pollers(
    *,
    db: Any | None = None,
    gmail_credential_resolver: GmailCredentialResolver | None = None,
    gmail_api_base_url: str | None = None,
    egress_proxy_url: str | None = None,
    permit_issuer: ChannelPermitIssuer | None = None,
    transport: Any | None = None,
    allow_local_http: bool = False,
    quota_port: Any | None = None,
    profile: str | None = None,
    process_role: str = "api",
    extra_pollers: Mapping[str, ConnectorPollPort] | None = None,
) -> dict[str, ConnectorPollPort]:
    """Authorized factory populating real connector_pollers for EventWorkerSupervisor (R8-01 / R8-02)."""
    eff_profile = (profile if profile is not None else config.profile()).strip().lower()
    eff_quota = quota_port
    if eff_quota is None and db is not None:
        from aiagent_connectors.quota import CampFQuotaPort, PostgresConnectorQuotaLedger

        eff_quota = CampFQuotaPort(PostgresConnectorQuotaLedger(db))

    eff_resolver = gmail_credential_resolver
    if (
        eff_profile == "production"
        and eff_resolver is not None
        and not isinstance(eff_resolver, PostgresVaultGmailCredentialResolver)
    ):
        raise ValueError("PRODUCTION_REQUIRES_VAULT_GMAIL_CREDENTIAL_RESOLVER")
    if eff_resolver is None and db is not None:
        oauth_egress = CanonicalChannelEgress(
            provider_id="google_gmail_oauth",
            control_operation="oauth_refresh",
            process_role=process_role,
            profile=eff_profile,
            egress_proxy_url=egress_proxy_url,
            transport=transport,
            permit_issuer=permit_issuer,
            allow_local_fixture=allow_local_http,
        )
        eff_resolver = PostgresVaultGmailCredentialResolver(
            db,
            oauth_egress=oauth_egress,
            quota_port=eff_quota,
            profile=eff_profile,
        )

    pollers: dict[str, ConnectorPollPort] = {}
    gmail_client = GatewayGmailReadClient(
        credential_resolver=eff_resolver,
        api_base_url=gmail_api_base_url,
        egress_proxy_url=egress_proxy_url or os.environ.get("AIAGENT_EGRESS_PROXY"),
        permit_issuer=permit_issuer,
        transport=transport,
        allow_local_http=allow_local_http,
        quota_port=eff_quota,
        profile=eff_profile,
        process_role=process_role,
    )
    pollers["gmail"] = GmailConnectorPollAdapter(
        client=gmail_client,
        authenticated=eff_resolver is not None,
    )
    if extra_pollers:
        pollers.update(extra_pollers)
    return pollers
