"""Concrete read-only Gmail History API client and authorized connector poller factory (R1 / R2: SPEC-GAP-0051, 0059).

Routes Gmail History API reads through the Connector Credential Vault / Sentinel egress boundary,
enforcing least scope (gmail.readonly), explicit consent, auth-revocation fencing, durable quota
accounting, opaque historyId cursor pagination, bounded resync on expired historyId (HTTP 404),
and redacted telemetry. Never performs send, modify, trash, or delete operations.
"""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

from aiagent_core.logging import redact as redact_secrets

from .adapters import ConnectorPollPort, GmailConnectorPollAdapter, GmailReadClient
from .contracts import Subscription

_LOG = logging.getLogger("aiagent.event_ingestion.gmail_client")

GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
DEFAULT_GMAIL_API_BASE = "https://gmail.googleapis.com"
DEFAULT_MAX_PAGES_PER_POLL = 5
DEFAULT_RESYNC_MAX_MESSAGES = 20
DEFAULT_HTTP_TIMEOUT_S = 10.0


@dataclass(frozen=True, slots=True)
class GmailAuthGrant:
    """Verified per-owner OAuth2 credential and consent grant for Gmail read-only polling."""

    access_token: str
    granted_scopes: tuple[str, ...] = (GMAIL_READONLY_SCOPE,)
    consent_granted: bool = True
    revoked: bool = False
    account_id: str | None = None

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
    """Optional durable quota hook (CAMP-F ConnectorQuotaManager compatible)."""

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


def _safe_base_url(raw_url: str) -> str:
    url = raw_url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError("invalid Gmail API base URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("credentials must not appear in Gmail API base URL")
    return url


def _is_loopback_host(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


class GatewayGmailReadClient(GmailReadClient):
    """Concrete read-only Gmail History API client enforcing Vault/Consent/Quota/Sentinel boundaries."""

    def __init__(
        self,
        *,
        credential_resolver: GmailCredentialResolver | None = None,
        api_base_url: str | None = None,
        egress_proxy_url: str | None = None,
        allow_local_http: bool = False,
        quota_port: QuotaCheckPort | None = None,
        max_pages: int = DEFAULT_MAX_PAGES_PER_POLL,
        resync_max_messages: int = DEFAULT_RESYNC_MAX_MESSAGES,
        timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_S,
        http_getter: Callable[[str, dict[str, str], float], tuple[int, dict[str, str], bytes]] | None = None,
    ) -> None:
        self._cred_resolver = credential_resolver
        raw_base = api_base_url or os.environ.get("AIAGENT_GMAIL_API_BASE_URL", DEFAULT_GMAIL_API_BASE)
        self._base_url = _safe_base_url(raw_base)
        self._allow_local_http = allow_local_http or (
            os.environ.get("AIAGENT_GMAIL_ALLOW_LOCAL_FIXTURE", "0").strip().lower() in {"1", "true", "yes", "on"}
        )
        if self._base_url.startswith("http://") and not (self._allow_local_http and _is_loopback_host(self._base_url)):
            raise ValueError("non-HTTPS Gmail API base URL rejected unless explicitly authorized loopback fixture")
        self._egress_proxy_url = egress_proxy_url
        self._quota_port = quota_port
        self._max_pages = max(1, min(int(max_pages), 20))
        self._resync_max_messages = max(1, min(int(resync_max_messages), 50))
        self._timeout_s = max(1.0, min(float(timeout_seconds), 30.0))
        self._http_getter = http_getter

    def _http_get_json(self, path_and_query: str, *, access_token: str) -> tuple[int, dict[str, str], Any]:
        url = f"{self._base_url}{path_and_query}"
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
            "User-Agent": "aiagent-gmail-history-poller/1.0",
        }
        if self._http_getter is not None:
            status, resp_headers, raw = self._http_getter(url, headers, self._timeout_s)
        else:
            req = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310
            handlers: list[Any] = []
            if self._egress_proxy_url and not _is_loopback_host(url):
                handlers.append(
                    urllib.request.ProxyHandler({"http": self._egress_proxy_url, "https": self._egress_proxy_url})
                )
            opener = urllib.request.build_opener(*handlers)
            try:
                with opener.open(req, timeout=self._timeout_s) as resp:
                    status = int(getattr(resp, "status", 200))
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    raw = resp.read(2 * 1024 * 1024)
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
                raw = exc.read(64 * 1024) if exc.fp is not None else b""
            except Exception as exc:
                _LOG.warning(
                    "gmail_http_transport_error path=%s err=%s",
                    path_and_query.split("?", maxsplit=1)[0],
                    redact_secrets(type(exc).__name__),
                )
                return 503, {}, {"error": {"message": "transport_error"}}

        body: Any = {}
        if raw:
            try:
                body = json.loads(raw.decode("utf-8", errors="replace"))
            except ValueError:
                body = {}
        return status, {k.lower(): v for k, v in resp_headers.items()}, body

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
        return grant, "OK"

    def _fetch_message_metadata(self, message_id: str, *, access_token: str, account_id: str) -> dict[str, Any]:
        safe_id = urllib.parse.quote(message_id, safe="")
        query = urllib.parse.urlencode(
            [
                ("format", "metadata"),
                ("metadataHeaders", "Subject"),
                ("metadataHeaders", "From"),
                ("metadataHeaders", "Date"),
            ]
        )
        status, _, body = self._http_get_json(
            f"/gmail/v1/users/me/messages/{safe_id}?{query}", access_token=access_token
        )
        if status != 200 or not isinstance(body, dict):
            return {"message_id": message_id, "account_id": account_id, "subject": "Email received", "snippet": ""}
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
        return {
            "message_id": str(body.get("id") or message_id),
            "account_id": account_id,
            "subject": headers_map.get("subject") or "Email received",
            "snippet": redact_secrets(str(body.get("snippet") or ""))[:1000],
            "event_at": event_at,
            "from": headers_map.get("from"),
            "thread_id": str(body.get("threadId") or "") or None,
        }

    def _bounded_resync(self, *, access_token: str, account_id: str, reason: str) -> GmailHistoryResponse:
        """Bounded resync when no cursor exists yet or startHistoryId expired (HTTP 404)."""
        p_status, p_hdrs, p_body = self._http_get_json("/gmail/v1/users/me/profile", access_token=access_token)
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

        # Bounded list of recent messages (never flooding historical mailbox).
        m_query = urllib.parse.urlencode({"maxResults": self._resync_max_messages})
        m_status, m_hdrs, m_body = self._http_get_json(
            f"/gmail/v1/users/me/messages?{m_query}", access_token=access_token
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
        for entry in raw_msgs[: self._resync_max_messages]:
            if not isinstance(entry, dict):
                continue
            mid = str(entry.get("id") or "").strip()
            if not mid or mid in seen_ids:
                continue
            seen_ids.add(mid)
            items.append(self._fetch_message_metadata(mid, access_token=access_token, account_id=account_id))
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

        if self._quota_port is not None:
            allowed, retry_after = self._quota_port.check_and_consume(
                tenant_id=subscription.tenant_id,
                owner_user_id=subscription.owner_user_id,
                provider="google_gmail",
                units=1,
            )
            if not allowed:
                return GmailHistoryResponse(
                    http_status=429,
                    coverage="partial",
                    error_code="RATE_LIMITED",
                    retry_after_seconds=retry_after or 60,
                )

        return self._fetch_history_with_token(
            account_id=subscription.provider_stable_identity,
            access_token=grant.access_token,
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
            account_id=account_id,
            access_token=grant.access_token,
            history_id=history_id,
            page_token=page_token,
        )

    def _fetch_history_with_token(
        self,
        *,
        account_id: str,
        access_token: str,
        history_id: str | None,
        page_token: str | None,
    ) -> GmailHistoryResponse:
        if not history_id:
            return self._bounded_resync(
                access_token=access_token,
                account_id=account_id,
                reason="INITIAL_HISTORY_BOOTSTRAP",
            )

        seen_msg_ids: set[str] = set()
        items: list[dict[str, Any]] = []
        cur_page_token = page_token
        latest_history_id = history_id
        pages_fetched = 0

        while pages_fetched < self._max_pages:
            params: list[tuple[str, str]] = [
                ("startHistoryId", history_id),
                ("historyTypes", "messageAdded"),
                ("maxResults", "50"),
            ]
            if cur_page_token:
                params.append(("pageToken", cur_page_token))
            q = urllib.parse.urlencode(params)
            status, hdrs, body = self._http_get_json(f"/gmail/v1/users/me/history?{q}", access_token=access_token)
            if status in (401, 403):
                return GmailHistoryResponse(http_status=status, coverage="unknown", error_code="AUTH_REQUIRED")
            if status == 404:
                # Gmail returns 404 when startHistoryId is expired / too old -> bounded resync with explicit policy.
                return self._bounded_resync(
                    access_token=access_token,
                    account_id=account_id,
                    reason="HISTORY_CURSOR_EXPIRED_BOUNDED_RESYNC",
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

            pages_fetched += 1
            if isinstance(body, dict):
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
                        seen_msg_ids.add(mid)
                        items.append(
                            self._fetch_message_metadata(mid, access_token=access_token, account_id=account_id)
                        )
                next_tok = str(body.get("nextPageToken") or "").strip() or None
            else:
                next_tok = None

            if not next_tok:
                return GmailHistoryResponse(
                    http_status=200,
                    items=items,
                    next_since_id=latest_history_id,
                    next_token=None,
                    coverage="complete",
                )
            cur_page_token = next_tok

        # Bounded page budget reached; return partial coverage preserving next_token and previous since_id.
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
        )


def build_default_connector_pollers(
    *,
    gmail_credential_resolver: GmailCredentialResolver | None = None,
    gmail_api_base_url: str | None = None,
    egress_proxy_url: str | None = None,
    allow_local_http: bool = False,
    quota_port: QuotaCheckPort | None = None,
    extra_pollers: Mapping[str, ConnectorPollPort] | None = None,
) -> dict[str, ConnectorPollPort]:
    """Authorized factory populating real connector_pollers for EventWorkerSupervisor (SPEC-GAP-0059)."""
    pollers: dict[str, ConnectorPollPort] = {}
    gmail_client = GatewayGmailReadClient(
        credential_resolver=gmail_credential_resolver,
        api_base_url=gmail_api_base_url,
        egress_proxy_url=egress_proxy_url or os.environ.get("AIAGENT_EGRESS_PROXY"),
        allow_local_http=allow_local_http,
        quota_port=quota_port,
    )
    pollers["gmail"] = GmailConnectorPollAdapter(
        client=gmail_client,
        authenticated=gmail_credential_resolver is not None,
    )
    if extra_pollers:
        pollers.update(extra_pollers)
    return pollers
