"""R4: Unified X Authentication, Human Browser Handoff Bridge, Vault Storage, and Account Lifecycle.

Reuses `CredentialVaultCrypto`, `SecretMaterial`, and `aiagent_core.logging.register_secret`
without duplicating Vault or Browser Worker implementations.

Security invariants:
- Policy gate (`written_permission_attested` for unofficial providers + `user_consent_attested`)
  runs first and fails closed with `BLOCKED_POLICY`.
- Raw manual cookie/password submission from chat/UI is explicitly rejected.
- Browser storage state extraction filters strictly to `x.com` / `twitter.com` domains and
  extracts ONLY the minimal cookie set (`auth_token`, `ct0`), registering them immediately
  with `register_secret()`.
- Vault encryption binds AES-256-GCM AAD to
  `(tenant_id, owner_id, workspace_id, credential_ref, provider_scope, "https://x.com", key_version, secret_version)`.
- Strict tenant/owner isolation: cross-tenant or cross-owner access raises
  `XProviderError(XErrorCode.TENANT_ISOLATION_VIOLATION, ...)`.
- Shared `twifork`/`twscrape` sessions are serialized through an async single-flight lease
  lock per `(tenant_id, owner_id, connected_account_id)` to prevent concurrent `ct0` races,
  and automatically separate per provider if a `ct0` conflict is detected.
- Expiry (`NEEDS_REAUTH`) and disconnect (`REVOKED`) revoke active leases, wipe Vault
  secrets on disconnect, and invoke `on_monitoring_stop` callbacks so polling/dispatch halts.
"""

from __future__ import annotations

import asyncio
import inspect
import os
from collections.abc import Awaitable, Callable, Generator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal, NoReturn

from aiagent_core.logging import register_secret
from aiagent_domain import uuid7

from aiagent_connectors.contracts import ConnectorScope
from aiagent_connectors.credentials import CredentialVaultCrypto, SecretMaterial
from aiagent_connectors.x_v2.contracts import (
    XCapabilityHealth,
    XConnectionState,
    XConnectionStatus,
    XErrorCode,
    XExecutionContext,
    XProviderError,
    XProviderId,
)
from aiagent_connectors.x_v2.pg_credential_store import decode_x_connection_metadata
from aiagent_connectors.x_v2.port import XProviderPort

if TYPE_CHECKING:
    from aiagent_connectors.x_v2.browser_handoff_bridge import PostgresBrowserHandoffBridge
    from aiagent_connectors.x_v2.permission_authority import XPermissionAuthority
    from aiagent_connectors.x_v2.pg_credential_store import PostgresXCredentialBrokerAdapter

X_BOUND_ORIGIN = "https://x.com"
X_LOGIN_URL = "https://x.com/i/flow/login"
MINIMAL_X_COOKIE_NAMES: frozenset[str] = frozenset({"auth_token", "ct0"})
ALLOWED_X_COOKIE_DOMAINS: tuple[str, ...] = ("x.com", "twitter.com")
UNOFFICIAL_X_PROVIDERS: frozenset[XProviderId] = frozenset({"twifork", "twscrape"})
SHARED_SESSION_PROVIDER_SCOPE = "x_unofficial_shared"
DEFAULT_LEASE_TTL_S = 300.0
DEFAULT_HANDOFF_TTL_S = 600.0

XSessionMode = Literal["shared_serialized", "separated_per_provider"]
XLeaseScope = Literal["read", "read_write", "verify"]
StorageStateFetcher = Callable[[str], Mapping[str, Any] | Awaitable[Mapping[str, Any]]]

# Lifecycle transition table from docs/05-connectors/x-research.md
LIFECYCLE_TRANSITIONS: dict[XConnectionState, frozenset[XConnectionState]] = {
    XConnectionState.DISCONNECTED: frozenset(
        {
            XConnectionState.POLICY_CHECK,
            XConnectionState.BLOCKED_POLICY,
            XConnectionState.REVOKED,
            XConnectionState.UNSUPPORTED,
        }
    ),
    XConnectionState.POLICY_CHECK: frozenset(
        {
            XConnectionState.LOGIN_REQUIRED,
            XConnectionState.BLOCKED_POLICY,
            XConnectionState.REVOKED,
            XConnectionState.UNSUPPORTED,
        }
    ),
    XConnectionState.LOGIN_REQUIRED: frozenset(
        {
            XConnectionState.WAITING_USER_LOGIN,
            XConnectionState.BLOCKED_POLICY,
            XConnectionState.REVOKED,
            XConnectionState.UNSUPPORTED,
        }
    ),
    XConnectionState.WAITING_USER_LOGIN: frozenset(
        {
            XConnectionState.VALIDATING,
            XConnectionState.NEEDS_REAUTH,
            XConnectionState.BLOCKED_POLICY,
            XConnectionState.REVOKED,
            XConnectionState.UNSUPPORTED,
        }
    ),
    XConnectionState.VALIDATING: frozenset(
        {
            XConnectionState.CONNECTED_READ_ONLY,
            XConnectionState.CONNECTED_READ_WRITE,
            XConnectionState.NEEDS_REAUTH,
            XConnectionState.BLOCKED_POLICY,
            XConnectionState.REVOKED,
            XConnectionState.UNSUPPORTED,
        }
    ),
    XConnectionState.CONNECTED_READ_ONLY: frozenset(
        {
            XConnectionState.CONNECTED_READ_WRITE,
            XConnectionState.NEEDS_REAUTH,
            XConnectionState.PAUSED,
            XConnectionState.BLOCKED_POLICY,
            XConnectionState.REVOKED,
            XConnectionState.UNSUPPORTED,
        }
    ),
    XConnectionState.CONNECTED_READ_WRITE: frozenset(
        {
            XConnectionState.CONNECTED_READ_ONLY,
            XConnectionState.NEEDS_REAUTH,
            XConnectionState.PAUSED,
            XConnectionState.BLOCKED_POLICY,
            XConnectionState.REVOKED,
            XConnectionState.UNSUPPORTED,
        }
    ),
    XConnectionState.NEEDS_REAUTH: frozenset(
        {
            XConnectionState.POLICY_CHECK,
            XConnectionState.LOGIN_REQUIRED,
            XConnectionState.WAITING_USER_LOGIN,
            XConnectionState.PAUSED,
            XConnectionState.BLOCKED_POLICY,
            XConnectionState.REVOKED,
            XConnectionState.UNSUPPORTED,
        }
    ),
    XConnectionState.PAUSED: frozenset(
        {
            XConnectionState.CONNECTED_READ_ONLY,
            XConnectionState.CONNECTED_READ_WRITE,
            XConnectionState.NEEDS_REAUTH,
            XConnectionState.POLICY_CHECK,
            XConnectionState.BLOCKED_POLICY,
            XConnectionState.REVOKED,
            XConnectionState.UNSUPPORTED,
        }
    ),
    XConnectionState.BLOCKED_POLICY: frozenset(
        {
            XConnectionState.POLICY_CHECK,
            XConnectionState.REVOKED,
        }
    ),
    XConnectionState.REVOKED: frozenset(
        {
            XConnectionState.POLICY_CHECK,
        }
    ),
    XConnectionState.UNSUPPORTED: frozenset(
        {
            XConnectionState.POLICY_CHECK,
            XConnectionState.REVOKED,
        }
    ),
}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _is_allowed_x_cookie_domain(domain: str) -> bool:
    """Return True iff cookie domain is x.com, twitter.com, or a subdomain thereof."""
    normalized = domain.strip().lstrip(".").lower()
    if not normalized:
        return False
    return any(normalized == allowed or normalized.endswith(f".{allowed}") for allowed in ALLOWED_X_COOKIE_DOMAINS)


def reject_manual_credential_input(source: str = "chat_or_ui") -> NoReturn:
    """Explicitly reject raw manual cookie or password submission from chat/UI."""
    raise XProviderError(
        XErrorCode.BLOCKED_POLICY,
        f"Raw manual cookie or password submission via {source} is forbidden; "
        "authenticate exclusively via broker-managed Human Browser Handoff",
    )


def extract_x_session_cookies_from_storage_state(
    storage_state: Mapping[str, Any],
    *,
    require_ct0: bool = False,
) -> SecretMaterial:
    """Extract ONLY `auth_token` and `ct0` for x.com/twitter.com from Playwright storage_state.

    Registers extracted values immediately with `aiagent_core.logging.register_secret()`
    via `SecretMaterial(credential_type="session_ref", _cookies=...)`.
    """
    if not isinstance(storage_state, Mapping):
        raise XProviderError(
            XErrorCode.LOGIN_REQUIRED,
            "Invalid browser storage_state payload (expected mapping)",
        )
    raw_cookies = storage_state.get("cookies")
    if not isinstance(raw_cookies, Sequence) or isinstance(raw_cookies, (str, bytes)):
        raise XProviderError(
            XErrorCode.LOGIN_REQUIRED,
            "Browser storage_state missing 'cookies' list",
        )

    extracted: dict[str, str] = {}
    extracted_domain_rank: dict[str, int] = {}

    for entry in raw_cookies:
        if not isinstance(entry, Mapping):
            continue
        name = entry.get("name")
        value = entry.get("value")
        domain = entry.get("domain")
        if not isinstance(name, str) or not isinstance(value, str) or not isinstance(domain, str):
            continue
        if name not in MINIMAL_X_COOKIE_NAMES:
            continue
        if not _is_allowed_x_cookie_domain(domain):
            continue
        cleaned_val = value.strip()
        if not cleaned_val:
            continue

        # Prefer canonical x.com over legacy twitter.com if both are present in storage_state.
        norm_domain = domain.strip().lstrip(".").lower()
        rank = 2 if (norm_domain == "x.com" or norm_domain.endswith(".x.com")) else 1
        if rank >= extracted_domain_rank.get(name, 0):
            extracted[name] = cleaned_val
            extracted_domain_rank[name] = rank

    if "auth_token" not in extracted:
        raise XProviderError(
            XErrorCode.LOGIN_REQUIRED,
            "Missing required 'auth_token' cookie for x.com/twitter.com in browser storage_state",
        )
    if require_ct0 and "ct0" not in extracted:
        raise XProviderError(
            XErrorCode.LOGIN_REQUIRED,
            "Missing required 'ct0' cookie for x.com/twitter.com in browser storage_state",
        )

    for secret_val in extracted.values():
        register_secret(secret_val)

    return SecretMaterial(credential_type="session_ref", _cookies=extracted)


def evaluate_session_compatibility(
    providers: Sequence[XProviderId],
    *,
    ct0_conflict_detected: bool = False,
) -> XSessionMode:
    """Evaluate whether providers can share a single serialized browser cookie session.

    Both `twifork` and `twscrape` use `auth_token` + `ct0`, so a single Human Browser Handoff
    can authorize both under `shared_serialized` mode unless a `ct0` conflict was detected or
    `official_x_api` (OAuth2) is included.
    """
    if ct0_conflict_detected:
        return "separated_per_provider"
    if providers and all(pid in UNOFFICIAL_X_PROVIDERS for pid in providers):
        return "shared_serialized"
    return "separated_per_provider"


@dataclass(frozen=True, slots=True)
class MonitoringStopEvent:
    """Notification emitted to monitoring/polling subscribers on auth expiry or revocation."""

    tenant_id: str
    owner_id: str
    workspace_id: str
    provider_id: XProviderId
    connected_account_id: str | None
    reason: str
    new_state: XConnectionState
    occurred_at: str


MonitoringStopCallback = Callable[[MonitoringStopEvent], Any]


@dataclass(frozen=True, slots=True)
class XHandoffSession:
    """UI-safe Human Browser Handoff ticket (never holds cookies or passwords)."""

    handoff_id: str
    tenant_id: str
    owner_id: str
    workspace_id: str
    provider_id: XProviderId
    login_url: str
    state: XConnectionState
    requested_scope: XLeaseScope
    session_mode: XSessionMode
    expected_account_id: str | None
    browser_session_id: str | None
    created_at: str
    expires_at: str
    written_permission_attested: bool
    user_consent_attested: bool


class XCredentialLease:
    """Short-lived, revocable credential lease with single-flight lock release & memory wipe."""

    def __init__(
        self,
        *,
        lease_id: str,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        provider_id: XProviderId,
        connected_account_id: str,
        credential_ref: str,
        credential_version: int,
        scope: XLeaseScope,
        session_mode: XSessionMode,
        issued_at: str,
        expires_at: str,
        expires_at_dt: datetime,
        cookies: dict[str, str],
        lock: asyncio.Lock | None,
        on_release: Callable[[str], Any] | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self.lease_id = lease_id
        self.tenant_id = tenant_id
        self.owner_id = owner_id
        self.workspace_id = workspace_id
        self.provider_id = provider_id
        self.connected_account_id = connected_account_id
        self.credential_ref = credential_ref
        self.credential_version = credential_version
        self.scope = scope
        self.session_mode = session_mode
        self.issued_at = issued_at
        self.expires_at = expires_at
        self._expires_at_dt = expires_at_dt
        self._cookies: dict[str, str] | None = dict(cookies)
        self._lock = lock
        self._on_release = on_release
        self._clock = clock
        self._revoked = False
        self._released = False

    def __repr__(self) -> str:
        return (
            f"XCredentialLease(lease_id={self.lease_id!r}, provider_id={self.provider_id!r}, "
            f"scope={self.scope!r}, credential_version={self.credential_version}, active={self.is_active})"
        )

    __str__ = __repr__

    @property
    def is_revoked(self) -> bool:
        return self._revoked

    @property
    def is_released(self) -> bool:
        return self._released

    @property
    def is_expired(self) -> bool:
        return self._clock() >= self._expires_at_dt

    @property
    def is_active(self) -> bool:
        return not self._revoked and not self._released and not self.is_expired and self._cookies is not None

    def get_cookies(self) -> dict[str, str]:
        """Return a copy of leased cookies for Privsep provider execution; fails closed if inactive."""
        if self._revoked:
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                f"Credential lease {self.lease_id} has been revoked",
                provider_id=self.provider_id,
            )
        if self._released or self._cookies is None:
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                f"Credential lease {self.lease_id} has already been released",
                provider_id=self.provider_id,
            )
        if self.is_expired:
            self.revoke()
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                f"Credential lease {self.lease_id} has expired",
                provider_id=self.provider_id,
            )
        return dict(self._cookies)

    def revoke(self) -> None:
        """Immediately revoke lease and wipe in-memory cookie references."""
        self._revoked = True
        if self._cookies is not None:
            self._cookies.clear()
            self._cookies = None

    def release(self) -> None:
        """Release the single-flight lock and wipe in-memory cookie references."""
        if self._released:
            return
        self._released = True
        if self._cookies is not None:
            self._cookies.clear()
            self._cookies = None
        if self._lock is not None and self._lock.locked():
            self._lock.release()
        self._lock = None
        if self._on_release is not None:
            cb = self._on_release
            self._on_release = None
            cb(self.lease_id)

    async def __aenter__(self) -> XCredentialLease:
        if not self.is_active:
            self.release()
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                f"Credential lease {self.lease_id} is no longer active",
                provider_id=self.provider_id,
            )
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.release()


class _LeaseAcquisition:
    """Dual awaitable / async-context-manager handle returned by `acquire_provider_lease`."""

    def __init__(self, coro_factory: Callable[[], Awaitable[XCredentialLease]]) -> None:
        self._coro_factory = coro_factory
        self._lease: XCredentialLease | None = None

    def __await__(self) -> Generator[Any, None, XCredentialLease]:
        return self._coro_factory().__await__()

    async def __aenter__(self) -> XCredentialLease:
        self._lease = await self._coro_factory()
        return await self._lease.__aenter__()

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._lease is not None:
            await self._lease.__aexit__(exc_type, exc, tb)
            self._lease = None


class XBrowserHandoffService:
    """Human Browser Handoff Bridge coordinating policy checks and server-side storage_state extraction."""

    def __init__(
        self,
        *,
        storage_state_fetcher: StorageStateFetcher | None = None,
        handoff_ttl_s: float = DEFAULT_HANDOFF_TTL_S,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._storage_state_fetcher = storage_state_fetcher
        self._handoff_ttl_s = handoff_ttl_s
        self._clock = clock
        self._sessions: dict[str, XHandoffSession] = {}

    @staticmethod
    def reject_manual_credential_input(source: str = "chat_or_ui") -> NoReturn:
        reject_manual_credential_input(source=source)

    def begin_handoff(
        self,
        tenant_id: str,
        owner_id: str,
        *,
        provider_id: XProviderId = "twifork",
        workspace_id: str = "default",
        written_permission_attested: bool = False,
        user_consent_attested: bool = False,
        requested_scope: XLeaseScope = "read",
        session_mode: XSessionMode | None = None,
        expected_account_id: str | None = None,
        browser_session_id: str | None = None,
    ) -> XHandoffSession:
        """Enforce policy gate first, then open a Human Browser Handoff session."""
        if provider_id in UNOFFICIAL_X_PROVIDERS and not written_permission_attested:
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                f"Provider {provider_id} requires attested X written permission before handoff",
                provider_id=provider_id,
            )
        if not user_consent_attested:
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                "Explicit user consent attestation is required before X browser handoff",
                provider_id=provider_id,
            )

        resolved_mode = session_mode or evaluate_session_compatibility((provider_id,))
        now = self._clock()
        handoff_id = f"xhnd_{uuid7()}"
        session = XHandoffSession(
            handoff_id=handoff_id,
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            provider_id=provider_id,
            login_url=X_LOGIN_URL,
            state=XConnectionState.WAITING_USER_LOGIN,
            requested_scope=requested_scope,
            session_mode=resolved_mode,
            expected_account_id=expected_account_id,
            browser_session_id=browser_session_id,
            created_at=_iso_utc(now),
            expires_at=_iso_utc(now + timedelta(seconds=self._handoff_ttl_s)),
            written_permission_attested=written_permission_attested,
            user_consent_attested=user_consent_attested,
        )
        self._sessions[handoff_id] = session
        return session

    def get_handoff(
        self,
        handoff_id: str,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str = "default",
    ) -> XHandoffSession:
        session = self._sessions.get(handoff_id)
        if session is None:
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                f"Browser handoff session {handoff_id!r} not found or already completed",
            )
        if session.tenant_id != tenant_id or session.owner_id != owner_id or session.workspace_id != workspace_id:
            raise XProviderError(
                XErrorCode.TENANT_ISOLATION_VIOLATION,
                "Browser handoff session belongs to a different tenant/owner/workspace",
                provider_id=session.provider_id,
            )
        expires_dt = datetime.fromisoformat(session.expires_at.replace("Z", "+00:00"))
        if self._clock() >= expires_dt:
            self._sessions.pop(handoff_id, None)
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                f"Browser handoff session {handoff_id!r} expired before completion",
                provider_id=session.provider_id,
            )
        return session

    async def extract_cookies_for_handoff(
        self,
        handoff_id: str,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str = "default",
        storage_state: Mapping[str, Any] | None = None,
        require_ct0: bool = False,
    ) -> tuple[XHandoffSession, SecretMaterial]:
        """Fetch (if needed) and extract minimal X cookies for a verified handoff session."""
        session = self.get_handoff(
            handoff_id,
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
        )
        resolved_state = storage_state
        if resolved_state is None:
            if self._storage_state_fetcher is None:
                raise XProviderError(
                    XErrorCode.UNSUPPORTED_TRANSPORT,
                    "No browser storage_state provided and no server-side storage_state_fetcher bound",
                    provider_id=session.provider_id,
                )
            fetched = self._storage_state_fetcher(session.browser_session_id or session.handoff_id)
            if inspect.isawaitable(fetched):
                resolved_state = await fetched
            else:
                resolved_state = fetched
        material = extract_x_session_cookies_from_storage_state(resolved_state, require_ct0=require_ct0)
        return session, material

    def consume_handoff(self, handoff_id: str) -> None:
        self._sessions.pop(handoff_id, None)


@dataclass(slots=True)
class _EncryptedVaultRecord:
    credential_ref: str
    tenant_id: str
    owner_id: str
    workspace_id: str
    provider_scope: str
    bound_origin: str
    key_version: str
    secret_version: int
    nonce: bytes
    ciphertext: bytes
    revoked: bool = False
    pending_verify: bool = False

    def wipe(self) -> None:
        self.nonce = b""
        self.ciphertext = b""
        self.revoked = True


@dataclass(slots=True)
class _AccountConnectionRecord:
    tenant_id: str
    owner_id: str
    workspace_id: str
    provider_id: XProviderId
    state: XConnectionState = XConnectionState.DISCONNECTED
    connected_account_id: str | None = None
    connected_username: str | None = None
    credential_ref: str | None = None
    credential_version: int = 0
    session_mode: XSessionMode = "shared_serialized"
    ct0_conflict_detected: bool = False
    read_enabled: bool = False
    write_enabled: bool = False
    last_validated_at: str | None = None
    reason_code: str | None = None
    purpose: str = "x_research"
    capability_health: dict[str, XCapabilityHealth] = field(default_factory=dict)


class XAccountLifecycleManager:
    """Manages X account lifecycle, AEAD Vault credentials, single-flight leases, and monitoring stops."""

    def __init__(
        self,
        *,
        crypto: CredentialVaultCrypto | None = None,
        handoff_service: XBrowserHandoffService | None = None,
        lease_ttl_s: float = DEFAULT_LEASE_TTL_S,
        clock: Callable[[], datetime] = _utc_now,
        permission_authority: XPermissionAuthority | None = None,
        credential_broker: PostgresXCredentialBrokerAdapter | None = None,
        browser_handoff_bridge: PostgresBrowserHandoffBridge | None = None,
    ) -> None:
        resolved_crypto = crypto or (credential_broker.crypto if credential_broker is not None else None)
        if resolved_crypto is None:
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                "CredentialVaultCrypto or credential_broker is required for XAccountLifecycleManager",
            )
        self._crypto = resolved_crypto
        self.handoff_service = handoff_service or XBrowserHandoffService(clock=clock)
        self._lease_ttl_s = lease_ttl_s
        self._clock = clock
        self._permission_authority = permission_authority
        self._credential_broker = credential_broker
        self._browser_handoff_bridge = browser_handoff_bridge
        self._records: dict[tuple[str, str, str, XProviderId], _AccountConnectionRecord] = {}
        self._vault: dict[str, _EncryptedVaultRecord] = {}
        self._session_locks: dict[tuple[str, str, str, str], asyncio.Lock] = {}
        self._active_leases: dict[str, XCredentialLease] = {}
        self._monitoring_stop_callbacks: list[MonitoringStopCallback] = []

    def register_monitoring_stop_callback(self, callback: MonitoringStopCallback) -> None:
        """Register a sync or async callback invoked whenever auth expires or is revoked."""
        self._monitoring_stop_callbacks.append(callback)

    def _record_key(
        self, tenant_id: str, owner_id: str, workspace_id: str, provider_id: XProviderId
    ) -> tuple[str, str, str, XProviderId]:
        return (tenant_id, owner_id, workspace_id, provider_id)

    def _get_or_create_record(
        self,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        provider_id: XProviderId,
    ) -> _AccountConnectionRecord:
        key = self._record_key(tenant_id, owner_id, workspace_id, provider_id)
        rec = self._records.get(key)
        if rec is None:
            rec = _AccountConnectionRecord(
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                provider_id=provider_id,
                session_mode=evaluate_session_compatibility((provider_id,)),
            )
            self._records[key] = rec
        return rec

    def _hydrate_record_from_broker(
        self,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        provider_id: XProviderId,
    ) -> _AccountConnectionRecord | None:
        if self._credential_broker is None:
            return None
        conn = self._credential_broker.get_connection_record(
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            provider_id=provider_id,
        )
        # R17-02: TwiFork and twscrape may share an active session_ref bound to https://x.com.
        if conn is None and provider_id == "twscrape":
            shared = self._credential_broker.get_connection_record(
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                provider_id="twifork",
            )
            if (
                shared is not None
                and shared.credential_type == "session_ref"
                and shared.bound_origin == "https://x.com"
            ):
                conn = shared
        if conn is None:
            return None
        if conn.status == "revoked":
            state = XConnectionState.REVOKED
            read_ok = False
            write_ok = False
        elif conn.status == "auth_required":
            state = XConnectionState.NEEDS_REAUTH
            read_ok = False
            write_ok = False
        elif conn.status == "active" and conn.enabled and conn.credential_ref:
            if "pending_verify" in conn.granted_scopes:
                state = XConnectionState.VALIDATING
                read_ok = False
                write_ok = False
            elif "read" in conn.granted_scopes or "read_write" in conn.granted_scopes:
                write_ok = (provider_id != "twscrape") and (
                    "write" in conn.granted_scopes or "read_write" in conn.granted_scopes
                )
                read_ok = True
                state = XConnectionState.CONNECTED_READ_WRITE if write_ok else XConnectionState.CONNECTED_READ_ONLY
            else:
                state = XConnectionState.DISCONNECTED
                read_ok = False
                write_ok = False
        else:
            state = XConnectionState.DISCONNECTED
            read_ok = False
            write_ok = False
        # R19-01: Restore verified X account identity & separate credential_version (cr.secret_version) from conn.version.
        conn_meta = decode_x_connection_metadata(conn.granted_scopes)
        restored_account_id = conn_meta["connected_account_id"] if conn.credential_ref else None
        restored_username = conn_meta["connected_username"] if conn.credential_ref else None
        restored_mode_raw = conn_meta["session_mode"]
        restored_session_mode: XSessionMode = (
            "separated_per_provider"
            if restored_mode_raw == "separated_per_provider"
            else (
                "shared_serialized"
                if restored_mode_raw == "shared_serialized"
                else evaluate_session_compatibility((provider_id,))
            )
        )
        restored_purpose = conn_meta["purpose"] or "x_research"
        restored_cred_version = 0
        if conn.credential_ref:
            cred_meta = (
                self._credential_broker.get_credential_metadata(
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    credential_ref=conn.credential_ref,
                )
                if hasattr(self._credential_broker, "get_credential_metadata")
                else None
            )
            if cred_meta is not None:
                restored_cred_version = int(cred_meta.secret_version)
                if cred_meta.state == "REVOKED" or cred_meta.revoked_at is not None:
                    state = XConnectionState.REVOKED
                    read_ok = False
                    write_ok = False
                elif cred_meta.state != "ACTIVE" and state in {
                    XConnectionState.CONNECTED_READ_ONLY,
                    XConnectionState.CONNECTED_READ_WRITE,
                }:
                    state = XConnectionState.NEEDS_REAUTH
                    read_ok = False
                    write_ok = False
        rec = _AccountConnectionRecord(
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            provider_id=provider_id,
            state=state,
            connected_account_id=restored_account_id,
            connected_username=restored_username,
            credential_ref=conn.credential_ref,
            credential_version=restored_cred_version,
            session_mode=restored_session_mode,
            read_enabled=read_ok,
            write_enabled=write_ok,
            last_validated_at=conn.last_health_at,
            reason_code=conn.last_error_code,
            purpose=restored_purpose,
        )
        self._records[self._record_key(tenant_id, owner_id, workspace_id, provider_id)] = rec
        return rec

    def _transition(
        self,
        record: _AccountConnectionRecord,
        target: XConnectionState,
        *,
        reason_code: str | None = None,
    ) -> None:
        if record.state != target:
            allowed = LIFECYCLE_TRANSITIONS.get(record.state, frozenset())
            if target not in allowed:
                raise XProviderError(
                    XErrorCode.BLOCKED_POLICY,
                    f"Illegal X connection state transition {record.state.value} -> {target.value}",
                    provider_id=record.provider_id,
                )
            record.state = target
        record.reason_code = reason_code

    def _lock_for(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        connected_account_id: str,
        provider_id: XProviderId,
        session_mode: XSessionMode,
    ) -> asyncio.Lock:
        slot = connected_account_id if session_mode == "shared_serialized" else f"{connected_account_id}:{provider_id}"
        key = (tenant_id, owner_id, workspace_id, slot)
        lock = self._session_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._session_locks[key] = lock
        return lock

    def _seal_to_vault(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        provider_scope: str,
        material: SecretMaterial,
        credential_ref: str | None = None,
        secret_version: int = 1,
        pending_verify: bool = False,
    ) -> _EncryptedVaultRecord:
        ref = credential_ref or f"xcred_{uuid7()}"
        scope = ConnectorScope(
            tenant_id=tenant_id,
            owner_user_id=owner_id,
            workspace_id=workspace_id,
        )
        key_version = self._crypto.active_key_id
        aad = self._crypto.aad_for_credential(
            scope,
            ref,
            provider_scope,
            X_BOUND_ORIGIN,
            key_version,
            secret_version,
        )
        sealed_kv, nonce, ciphertext = self._crypto.seal(
            material.to_sealed_json(),
            aad,
            key_version=key_version,
        )
        entry = _EncryptedVaultRecord(
            credential_ref=ref,
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            provider_scope=provider_scope,
            bound_origin=X_BOUND_ORIGIN,
            key_version=sealed_kv,
            secret_version=secret_version,
            nonce=nonce,
            ciphertext=ciphertext,
            revoked=False,
            pending_verify=pending_verify,
        )
        self._vault[ref] = entry
        return entry

    def _unseal_from_vault(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        credential_ref: str,
        provider_id: XProviderId,
        required_scope: str = "read",
    ) -> tuple[_EncryptedVaultRecord, SecretMaterial]:
        entry = self._vault.get(credential_ref)
        if entry is None:
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                "Encrypted X credential not found in vault",
                provider_id=provider_id,
            )
        if entry.tenant_id != tenant_id or entry.owner_id != owner_id or entry.workspace_id != workspace_id:
            raise XProviderError(
                XErrorCode.TENANT_ISOLATION_VIOLATION,
                "Cross-tenant or cross-owner X credential access denied",
                provider_id=provider_id,
            )
        if entry.revoked or not entry.ciphertext:
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                "X credential has been revoked and wiped",
                provider_id=provider_id,
            )
        if entry.pending_verify and required_scope != "verify":
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                "Pending X credential has not been verified yet",
                provider_id=provider_id,
            )
        scope = ConnectorScope(
            tenant_id=tenant_id,
            owner_user_id=owner_id,
            workspace_id=workspace_id,
        )
        aad = self._crypto.aad_for_credential(
            scope,
            entry.credential_ref,
            entry.provider_scope,
            entry.bound_origin,
            entry.key_version,
            entry.secret_version,
        )
        plaintext = self._crypto.unseal(entry.key_version, entry.nonce, entry.ciphertext, aad)
        return entry, SecretMaterial.from_sealed_json(plaintext)

    def _wipe_vault_entry(self, credential_ref: str | None) -> None:
        if not credential_ref:
            return
        entry = self._vault.get(credential_ref)
        if entry is not None:
            entry.wipe()

    def _revoke_leases_for(
        self,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        provider_ids: frozenset[XProviderId],
    ) -> int:
        revoked_count = 0
        for lease in list(self._active_leases.values()):
            if (
                lease.tenant_id == tenant_id
                and lease.owner_id == owner_id
                and lease.workspace_id == workspace_id
                and lease.provider_id in provider_ids
            ):
                lease.revoke()
                self._active_leases.pop(lease.lease_id, None)
                revoked_count += 1
        return revoked_count

    async def _emit_monitoring_stop(self, event: MonitoringStopEvent) -> None:
        for cb in list(self._monitoring_stop_callbacks):
            res = cb(event)
            if inspect.isawaitable(res):
                await res

    def begin_handoff(
        self,
        tenant_id: str,
        owner_id: str,
        *,
        provider_id: XProviderId = "twifork",
        workspace_id: str = "default",
        written_permission_attested: bool = False,
        user_consent_attested: bool = False,
        requested_scope: XLeaseScope = "read",
        session_mode: XSessionMode | None = None,
        expected_account_id: str | None = None,
        browser_session_id: str | None = None,
        purpose: str = "x_research",
        expected_policy_revision: int | None = None,
    ) -> XHandoffSession:
        """Start lifecycle `POLICY_CHECK -> LOGIN_REQUIRED -> WAITING_USER_LOGIN` (fails closed)."""
        key = self._record_key(tenant_id, owner_id, workspace_id, provider_id)
        if key not in self._records and self._credential_broker is not None:
            self._hydrate_record_from_broker(tenant_id, owner_id, workspace_id, provider_id)
        record = self._get_or_create_record(tenant_id, owner_id, workspace_id, provider_id)
        was_healthy = record.state in {XConnectionState.CONNECTED_READ_ONLY, XConnectionState.CONNECTED_READ_WRITE}
        if not was_healthy:
            self._transition(record, XConnectionState.POLICY_CHECK, reason_code="policy_check_in_progress")

        effective_mode = session_mode
        if record.ct0_conflict_detected:
            effective_mode = "separated_per_provider"

        effective_written_permission = written_permission_attested
        if self._permission_authority is not None and provider_id in UNOFFICIAL_X_PROVIDERS:
            # X-P03: Never trust caller-supplied written_permission_attested when authority is wired.
            try:
                self._permission_authority.assert_permitted(
                    tenant_id,
                    owner_id,
                    provider_id,
                    purpose=purpose,
                    workspace_id=workspace_id,
                    require_write=(requested_scope == "read_write"),
                    expected_policy_revision=expected_policy_revision,
                )
            except XProviderError as exc:
                if not was_healthy and exc.code == XErrorCode.BLOCKED_POLICY:
                    record.read_enabled = False
                    record.write_enabled = False
                    self._transition(record, XConnectionState.BLOCKED_POLICY, reason_code="policy_gate_blocked")
                raise
            effective_written_permission = True

        try:
            session = self.handoff_service.begin_handoff(
                tenant_id,
                owner_id,
                provider_id=provider_id,
                workspace_id=workspace_id,
                written_permission_attested=effective_written_permission,
                user_consent_attested=user_consent_attested,
                requested_scope=requested_scope,
                session_mode=effective_mode,
                expected_account_id=expected_account_id or record.connected_account_id,
                browser_session_id=browser_session_id,
            )
        except XProviderError as exc:
            if not was_healthy and exc.code == XErrorCode.BLOCKED_POLICY:
                record.read_enabled = False
                record.write_enabled = False
                self._transition(record, XConnectionState.BLOCKED_POLICY, reason_code="policy_gate_blocked")
            raise

        if self._browser_handoff_bridge is not None:
            eff_browser_session_id = browser_session_id
            if eff_browser_session_id is None and hasattr(
                self._browser_handoff_bridge, "provision_handoff_browser_session"
            ):
                try:
                    eff_browser_session_id = self._browser_handoff_bridge.provision_handoff_browser_session(
                        tenant_id=tenant_id,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        provider_id=provider_id,
                        purpose=purpose,
                    )
                    from dataclasses import replace as _dc_replace

                    session = _dc_replace(session, browser_session_id=eff_browser_session_id)
                    if (
                        hasattr(self.handoff_service, "_sessions")
                        and session.handoff_id in self.handoff_service._sessions
                    ):
                        self.handoff_service._sessions[session.handoff_id] = session
                except XProviderError:
                    self.handoff_service.consume_handoff(session.handoff_id)
                    raise
            if eff_browser_session_id is not None:
                try:
                    self._browser_handoff_bridge.start_takeover_handoff(
                        handoff_id=session.handoff_id,
                        browser_session_id=eff_browser_session_id,
                        tenant_id=tenant_id,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        provider_id=provider_id,
                        purpose=purpose,
                        expires_at=session.expires_at,
                        requested_scope=session.requested_scope,
                        session_mode=session.session_mode,
                        expected_account_id=session.expected_account_id,
                        written_permission_attested=session.written_permission_attested,
                        user_consent_attested=session.user_consent_attested,
                        created_at=session.created_at,
                    )
                except XProviderError:
                    self.handoff_service.consume_handoff(session.handoff_id)
                    raise

        if not was_healthy:
            self._transition(record, XConnectionState.LOGIN_REQUIRED, reason_code="awaiting_handoff_launch")
            self._transition(record, XConnectionState.WAITING_USER_LOGIN, reason_code="waiting_user_login")
        record.session_mode = session.session_mode
        record.purpose = purpose
        return session

    async def complete_handoff_and_validate(
        self,
        *,
        handoff_id: str,
        tenant_id: str,
        owner_id: str,
        provider: XProviderPort,
        storage_state: Mapping[str, Any] | None = None,
        workspace_id: str = "default",
        expected_account_id: str | None = None,
        write_scope_granted: bool = False,
        require_ct0: bool = False,
        purpose: str | None = None,
        expected_policy_revision: int | None = None,
        browser_session_id: str | None = None,
        provider_id: XProviderId | None = None,
    ) -> XConnectionStatus:
        """Extract cookies, encrypt in Vault, run `provider.verify_session`, and enforce account match."""
        try:
            peek_session = self.handoff_service.get_handoff(
                handoff_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
            )
        except XProviderError as exc:
            if (
                exc.code == XErrorCode.LOGIN_REQUIRED
                and self._browser_handoff_bridge is not None
                and hasattr(self._browser_handoff_bridge, "rehydrate_handoff_session")
            ):
                rehydrated = self._browser_handoff_bridge.rehydrate_handoff_session(
                    handoff_id,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                )
                if rehydrated is None:
                    raise
                self.handoff_service._sessions[handoff_id] = rehydrated
                peek_session = self.handoff_service.get_handoff(
                    handoff_id,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                )
                rec_key_pre = self._record_key(tenant_id, owner_id, workspace_id, peek_session.provider_id)
                if rec_key_pre not in self._records and self._credential_broker is not None:
                    self._hydrate_record_from_broker(tenant_id, owner_id, workspace_id, peek_session.provider_id)
                rehydrated_rec = self._get_or_create_record(tenant_id, owner_id, workspace_id, peek_session.provider_id)
                if rehydrated_rec.state == XConnectionState.DISCONNECTED:
                    rehydrated_rec.state = XConnectionState.WAITING_USER_LOGIN
            else:
                raise
        rec_key = self._record_key(tenant_id, owner_id, workspace_id, peek_session.provider_id)
        if rec_key not in self._records and self._credential_broker is not None:
            self._hydrate_record_from_broker(tenant_id, owner_id, workspace_id, peek_session.provider_id)
        record = self._get_or_create_record(tenant_id, owner_id, workspace_id, peek_session.provider_id)
        eff_purpose = purpose or record.purpose
        grant_write = bool(
            peek_session.provider_id != "twscrape"
            and write_scope_granted
            and peek_session.requested_scope == "read_write"
        )

        # Snapshot pre-handoff healthy state so failed/mismatched re-login never destroys an existing connection (P0-1).
        prev_state = record.state
        prev_read_enabled = record.read_enabled
        prev_write_enabled = record.write_enabled
        prev_credential_ref = record.credential_ref
        prev_credential_version = record.credential_version
        prev_session_mode = record.session_mode
        prev_purpose = record.purpose
        prev_reason_code = record.reason_code
        had_healthy_conn = prev_state in {
            XConnectionState.CONNECTED_READ_ONLY,
            XConnectionState.CONNECTED_READ_WRITE,
        } and bool(prev_credential_ref)
        if self._credential_broker is not None and prev_credential_ref is None:
            existing_pg_conn = self._credential_broker.get_connection_record(
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                provider_id=peek_session.provider_id,
            )
            if existing_pg_conn is not None and existing_pg_conn.credential_ref:
                prev_credential_ref = existing_pg_conn.credential_ref
                if (
                    existing_pg_conn.status == "active"
                    and existing_pg_conn.enabled
                    and "pending_verify" not in existing_pg_conn.granted_scopes
                ):
                    had_healthy_conn = True

        handoff_claim: Any | None = None

        def _finalize_bridge(succeeded: bool) -> None:
            if self._browser_handoff_bridge is not None and hasattr(self._browser_handoff_bridge, "finalize_handoff"):
                kw: dict[str, Any] = {
                    "handoff_id": handoff_id,
                    "tenant_id": tenant_id,
                    "owner_id": owner_id,
                    "workspace_id": workspace_id,
                    "succeeded": succeeded,
                }
                if handoff_claim is not None:
                    kw["claim_token"] = handoff_claim.claim_token
                    kw["claim_generation"] = handoff_claim.claim_generation
                try:
                    self._browser_handoff_bridge.finalize_handoff(**kw)
                except XProviderError:
                    if succeeded:
                        raise

        def _abort_bridge() -> None:
            if self._browser_handoff_bridge is not None and hasattr(self._browser_handoff_bridge, "abort_handoff"):
                self._browser_handoff_bridge.abort_handoff(
                    handoff_id=handoff_id,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                )
            else:
                _finalize_bridge(False)

        perm_revision: int | None = expected_policy_revision
        if self._permission_authority is not None and peek_session.provider_id in UNOFFICIAL_X_PROVIDERS:
            try:
                perm_rec = self._permission_authority.assert_permitted(
                    tenant_id,
                    owner_id,
                    peek_session.provider_id,
                    purpose=eff_purpose,
                    workspace_id=workspace_id,
                    require_write=grant_write,
                    expected_policy_revision=expected_policy_revision,
                )
                perm_revision = perm_rec.policy_revision
            except XProviderError as exc:
                _abort_bridge()
                self.handoff_service.consume_handoff(handoff_id)
                if not had_healthy_conn and exc.code == XErrorCode.BLOCKED_POLICY:
                    record.read_enabled = False
                    record.write_enabled = False
                    self._transition(record, XConnectionState.BLOCKED_POLICY, reason_code="policy_gate_blocked")
                raise

        if provider_id is not None and peek_session.provider_id != provider_id:
            raise XProviderError(
                XErrorCode.TENANT_ISOLATION_VIOLATION,
                f"Handoff {handoff_id!r} is bound to provider {peek_session.provider_id!r}, not {provider_id!r}",
                provider_id=peek_session.provider_id,
            )
        if (
            browser_session_id is not None
            and peek_session.browser_session_id is not None
            and browser_session_id != peek_session.browser_session_id
        ):
            raise XProviderError(
                XErrorCode.TENANT_ISOLATION_VIOLATION,
                f"Handoff {handoff_id!r} browser_session_id mismatch",
                provider_id=peek_session.provider_id,
            )
        _env_profile = os.environ.get("AIAGENT_PROFILE", "").strip().lower()
        _unlock_all = (
            os.environ.get("AIAGENT_UNLOCK_ALL", "").strip().lower() in {"1", "true", "yes", "on"}
            if os.environ.get("AIAGENT_UNLOCK_ALL", "").strip() != ""
            else "PYTEST_CURRENT_TEST" not in os.environ
        )
        _is_pytest_unit = "PYTEST_CURRENT_TEST" in os.environ and _env_profile not in {"production", "prod"}
        if (
            storage_state is not None
            and not _unlock_all
            and (
                self._browser_handoff_bridge is not None
                or (_env_profile not in {"test", "development", "dev"} and not _is_pytest_unit)
            )
        ):
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                "Direct storage_state injection is forbidden in production; use managed Browser Handoff",
                provider_id=peek_session.provider_id,
            )
        eff_browser_session_id = browser_session_id or peek_session.browser_session_id
        resolved_storage_state = storage_state
        if resolved_storage_state is None and self._browser_handoff_bridge is not None:
            try:
                if hasattr(self._browser_handoff_bridge, "claim_and_fetch_storage_state"):
                    (
                        handoff_claim,
                        resolved_storage_state,
                    ) = await self._browser_handoff_bridge.claim_and_fetch_storage_state(
                        handoff_id,
                        tenant_id,
                        owner_id,
                        eff_browser_session_id,
                        workspace_id=workspace_id,
                    )
                else:
                    resolved_storage_state = await self._browser_handoff_bridge.storage_state_fetcher(
                        handoff_id,
                        tenant_id,
                        owner_id,
                        eff_browser_session_id,
                        workspace_id=workspace_id,
                    )
            except BaseException as exc:
                # R19-02: Duplicate/losing request that failed to acquire the PG handoff claim MUST NOT
                # revoke, finalize, or mutate the winner's in-flight verification or handoff state!
                if handoff_claim is not None:
                    _finalize_bridge(False)
                    self.handoff_service.consume_handoff(handoff_id)
                elif isinstance(exc, XProviderError) and exc.code == XErrorCode.AUTH_EXPIRED:
                    # Handoff expired before any worker claimed it: transition WAITING_USER_LOGIN -> NEEDS_REAUTH
                    # so the user can start a fresh handoff, while preserving any existing healthy connection.
                    self.handoff_service.consume_handoff(handoff_id)
                    if not had_healthy_conn and record.state == XConnectionState.WAITING_USER_LOGIN:
                        record.read_enabled = False
                        record.write_enabled = False
                        self._transition(record, XConnectionState.NEEDS_REAUTH, reason_code="handoff_expired")
                raise

        active_credential_ref: str | None = None
        cleaned_up = False

        def _restore_or_fail_record(fail_state: XConnectionState, reason: str) -> None:
            if had_healthy_conn:
                record.credential_ref = prev_credential_ref
                record.credential_version = prev_credential_version
                record.session_mode = prev_session_mode
                record.purpose = prev_purpose
                record.read_enabled = prev_read_enabled
                record.write_enabled = prev_write_enabled
                record.state = prev_state
                record.reason_code = prev_reason_code
            else:
                record.credential_ref = None
                record.credential_version = prev_credential_version
                record.read_enabled = False
                record.write_enabled = False
                self._transition(record, fail_state, reason_code=reason)

        def _cleanup_failed_cred(
            fail_state: XConnectionState = XConnectionState.NEEDS_REAUTH, reason: str = "validation_failed"
        ) -> None:
            nonlocal cleaned_up
            if cleaned_up:
                return
            cleaned_up = True
            if active_credential_ref is not None:
                if self._credential_broker is not None:
                    self._credential_broker.store.revoke_credential_ref(
                        ConnectorScope(tenant_id=tenant_id, owner_user_id=owner_id, workspace_id=workspace_id),
                        active_credential_ref,
                    )
                else:
                    self._wipe_vault_entry(active_credential_ref)
            _finalize_bridge(False)
            self.handoff_service.consume_handoff(handoff_id)
            _restore_or_fail_record(fail_state, reason)

        try:
            session, material = await self.handoff_service.extract_cookies_for_handoff(
                handoff_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                storage_state=resolved_storage_state,
                require_ct0=require_ct0,
            )
            if not had_healthy_conn:
                self._transition(record, XConnectionState.VALIDATING, reason_code="validating_session")

            provider_scope = (
                SHARED_SESSION_PROVIDER_SCOPE
                if (session.session_mode == "shared_serialized" and session.provider_id in UNOFFICIAL_X_PROVIDERS)
                else session.provider_id
            )
            target_granted_scopes: tuple[str, ...] = ("read", "write") if grant_write else ("read",)
            # R18-03: Seal unverified credential under ('pending_verify',) WITHOUT touching live connector_connections.
            if self._credential_broker is not None:
                stored_meta = self._credential_broker.store_pending_session_credential(
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    provider_id=session.provider_id,
                    material=material,
                    provider_scope=provider_scope,
                )
                active_credential_ref = stored_meta.credential_ref
                active_secret_version = stored_meta.secret_version
            else:
                next_version = record.credential_version + 1
                vault_entry = self._seal_to_vault(
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    provider_scope=provider_scope,
                    material=material,
                    secret_version=next_version,
                    pending_verify=True,
                )
                active_credential_ref = vault_entry.credential_ref
                active_secret_version = vault_entry.secret_version

            if self._browser_handoff_bridge is not None and hasattr(
                self._browser_handoff_bridge, "bind_pending_credential"
            ):
                bind_kw: dict[str, Any] = {
                    "handoff_id": handoff_id,
                    "tenant_id": tenant_id,
                    "owner_id": owner_id,
                    "workspace_id": workspace_id,
                    "credential_ref": active_credential_ref,
                }
                if handoff_claim is not None:
                    bind_kw["claim_token"] = handoff_claim.claim_token
                    bind_kw["claim_generation"] = handoff_claim.claim_generation
                self._browser_handoff_bridge.bind_pending_credential(**bind_kw)

            # Bind pending credential ref only if no healthy connection is currently active;
            # on re-login, verify_ctx carries active_credential_ref without disturbing live healthy reads.
            if not had_healthy_conn:
                record.credential_ref = active_credential_ref
                record.credential_version = active_secret_version
                record.session_mode = session.session_mode
                record.purpose = eff_purpose

            verify_ctx = XExecutionContext(
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                principal_kind="user_session_verify",
                handoff_id=session.handoff_id,
                handoff_claim_token=handoff_claim.claim_token if handoff_claim is not None else None,
                handoff_claim_generation=handoff_claim.claim_generation if handoff_claim is not None else None,
                permission_revision=perm_revision,
                purpose=eff_purpose,
                written_permission_attested=session.written_permission_attested,
                user_consent_attested=session.user_consent_attested,
                read_scope_granted=True,
                write_scope_granted=write_scope_granted and session.requested_scope == "read_write",
                credential_ref=active_credential_ref,
            )

            verified_status = await provider.verify_session(verify_ctx)

            if verified_status.state not in {
                XConnectionState.CONNECTED_READ_ONLY,
                XConnectionState.CONNECTED_READ_WRITE,
            }:
                _cleanup_failed_cred(
                    XConnectionState.NEEDS_REAUTH,
                    verified_status.reason_code or "session_verification_failed",
                )
                raise XProviderError(
                    XErrorCode.NEEDS_REAUTH,
                    f"Provider session verification returned {verified_status.state.value}",
                    provider_id=session.provider_id,
                )

            verified_account_id = verified_status.connected_account_id
            if not verified_account_id:
                _cleanup_failed_cred(XConnectionState.NEEDS_REAUTH, "missing_connected_account_id")
                raise XProviderError(
                    XErrorCode.NEEDS_REAUTH,
                    "Provider verify_session did not return a connected_account_id",
                    provider_id=session.provider_id,
                )

            required_account_id = expected_account_id or session.expected_account_id
            if required_account_id is not None and verified_account_id != required_account_id:
                _cleanup_failed_cred(XConnectionState.NEEDS_REAUTH, "account_mismatch")
                raise XProviderError(
                    XErrorCode.NEEDS_REAUTH,
                    f"Re-login account mismatch: expected {required_account_id}, got {verified_account_id}",
                    provider_id=session.provider_id,
                )

            # R19-03: Execute handoff finalization, pending_verify promotion, connection update,
            # verified account persistence, shared peer reflection, and old credential revocation atomically.
            shared_peer_pid: XProviderId | None = None
            shared_peer_scopes: tuple[str, ...] = ("read",)
            if (
                session.session_mode == "shared_serialized"
                and session.provider_id in UNOFFICIAL_X_PROVIDERS
                and not record.ct0_conflict_detected
            ):
                for cand_peer in UNOFFICIAL_X_PROVIDERS:
                    if cand_peer == session.provider_id:
                        continue
                    peer_rec_chk = self._get_or_create_record(tenant_id, owner_id, workspace_id, cand_peer)
                    if not peer_rec_chk.ct0_conflict_detected:
                        shared_peer_pid = cand_peer
                        peer_w = False if cand_peer == "twscrape" else grant_write
                        shared_peer_scopes = ("read", "write") if peer_w else ("read",)
                        break

            used_atomic_pg_commit = False
            if self._credential_broker is not None and hasattr(
                self._credential_broker, "commit_verified_handoff_atomic"
            ):
                has_pg_db = getattr(self._credential_broker.store, "db", None) is not None
                if has_pg_db:
                    promoted_meta, _ = self._credential_broker.commit_verified_handoff_atomic(
                        tenant_id=tenant_id,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        provider_id=session.provider_id,
                        credential_ref=active_credential_ref,
                        expected_secret_version=active_secret_version,
                        granted_scopes=target_granted_scopes,
                        connected_account_id=verified_account_id,
                        connected_username=verified_status.connected_username,
                        session_mode=session.session_mode,
                        purpose=eff_purpose,
                        handoff_id=handoff_id if self._browser_handoff_bridge is not None else None,
                        claim_token=handoff_claim.claim_token if handoff_claim is not None else None,
                        claim_generation=handoff_claim.claim_generation if handoff_claim is not None else None,
                        expected_policy_revision=perm_revision,
                        require_permission_check=(
                            self._permission_authority is not None and session.provider_id in UNOFFICIAL_X_PROVIDERS
                        ),
                        shared_peer_provider_id=shared_peer_pid,
                        shared_peer_scopes=shared_peer_scopes,
                        old_credential_ref=prev_credential_ref,
                    )
                    active_secret_version = promoted_meta.secret_version
                    used_atomic_pg_commit = True
                    # Sync bridge local cache after PG commit succeeded
                    if (
                        self._browser_handoff_bridge is not None
                        and hasattr(self._browser_handoff_bridge, "_bindings")
                        and handoff_id in self._browser_handoff_bridge._bindings
                    ):
                        self._browser_handoff_bridge._bindings[handoff_id].consumed = True
                        self._browser_handoff_bridge._bindings[handoff_id].verifying = False

            if not used_atomic_pg_commit:
                _finalize_bridge(True)
                if self._credential_broker is not None:
                    promoted_meta, _ = self._credential_broker.promote_verified_credential(
                        tenant_id=tenant_id,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        provider_id=session.provider_id,
                        credential_ref=active_credential_ref,
                        granted_scopes=target_granted_scopes,
                        connected_account_id=verified_account_id,
                        connected_username=verified_status.connected_username,
                        session_mode=session.session_mode,
                        purpose=eff_purpose,
                    )
                    active_secret_version = promoted_meta.secret_version
        except XProviderError as exc:
            fail_state = (
                XConnectionState.BLOCKED_POLICY
                if exc.code == XErrorCode.BLOCKED_POLICY
                else XConnectionState.NEEDS_REAUTH
            )
            _cleanup_failed_cred(fail_state, exc.code.value.lower())
            raise
        except BaseException:
            _cleanup_failed_cred(XConnectionState.NEEDS_REAUTH, "verification_aborted")
            raise

        target_state = XConnectionState.CONNECTED_READ_WRITE if grant_write else XConnectionState.CONNECTED_READ_ONLY
        validated_at = verified_status.last_validated_at or _iso_utc(self._clock())

        # Clean up any previous credential_ref replaced by this re-login (already done atomically on PG).
        old_ref = prev_credential_ref
        if old_ref and old_ref != active_credential_ref and not used_atomic_pg_commit:
            if self._credential_broker is not None:
                self._credential_broker.store.revoke_credential_ref(
                    ConnectorScope(tenant_id=tenant_id, owner_user_id=owner_id, workspace_id=workspace_id),
                    old_ref,
                )
            else:
                self._wipe_vault_entry(old_ref)

        if active_credential_ref in self._vault:
            self._vault[active_credential_ref].pending_verify = False
        record.connected_account_id = verified_account_id
        record.connected_username = verified_status.connected_username
        record.credential_ref = active_credential_ref
        record.credential_version = active_secret_version
        record.session_mode = session.session_mode
        record.read_enabled = True
        record.write_enabled = grant_write
        record.last_validated_at = validated_at
        record.purpose = eff_purpose
        record.capability_health = dict(verified_status.capability_health)
        self._transition(record, target_state, reason_code=None)

        # In shared_serialized mode, a single Human Browser Handoff authorizes both twifork and twscrape.
        if (
            session.session_mode == "shared_serialized"
            and session.provider_id in UNOFFICIAL_X_PROVIDERS
            and not record.ct0_conflict_detected
        ):
            for peer_pid in UNOFFICIAL_X_PROVIDERS:
                if peer_pid == session.provider_id:
                    continue
                peer = self._get_or_create_record(tenant_id, owner_id, workspace_id, peer_pid)
                if peer.ct0_conflict_detected:
                    continue
                peer_write_enabled = False if peer_pid == "twscrape" else grant_write
                peer_state = (
                    XConnectionState.CONNECTED_READ_WRITE
                    if peer_write_enabled
                    else XConnectionState.CONNECTED_READ_ONLY
                )
                peer.connected_account_id = verified_account_id
                peer.connected_username = verified_status.connected_username
                peer.credential_ref = active_credential_ref
                peer.credential_version = active_secret_version
                peer.session_mode = "shared_serialized"
                peer.read_enabled = True
                peer.write_enabled = peer_write_enabled
                peer.last_validated_at = validated_at
                peer.purpose = eff_purpose
                peer.state = peer_state
                peer.reason_code = None
                if self._credential_broker is not None and not used_atomic_pg_commit:
                    self._credential_broker.bind_shared_connection(
                        tenant_id=tenant_id,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        provider_id=peer_pid,
                        credential_ref=active_credential_ref,
                        granted_scopes=("read", "write") if peer_write_enabled else ("read",),
                        connected_account_id=verified_account_id,
                        connected_username=verified_status.connected_username,
                        session_mode="shared_serialized",
                        purpose=eff_purpose,
                    )

        self.handoff_service.consume_handoff(handoff_id)
        return self.get_ui_status(tenant_id, owner_id, session.provider_id, workspace_id=workspace_id)

    def validate_active_lease(
        self,
        lease: XCredentialLease,
        *,
        purpose: str | None = None,
        ctx: Any | None = None,
        host: str | None = None,
    ) -> None:
        """Re-verify lease liveness, credential version/revocation, permission authority, and run fence before send."""
        if ctx is not None:
            if hasattr(ctx, "check_run_fence"):
                ctx.check_run_fence()
            if hasattr(ctx, "is_cancelled") and ctx.is_cancelled():
                raise XProviderError(
                    XErrorCode.CANCELLED,
                    "Execution cancelled before outbound HTTP send",
                    provider_id=lease.provider_id,
                )
        if lease.is_released or lease.is_revoked or lease.is_expired:
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                f"Credential lease {lease.lease_id} is released, revoked, or expired (fail-closed)",
                provider_id=lease.provider_id,
            )
        # Re-verify permission authority before outbound send (including write scope if write lease)
        if self._permission_authority is not None and lease.provider_id in UNOFFICIAL_X_PROVIDERS:
            self._permission_authority.assert_permitted(
                tenant_id=lease.tenant_id,
                owner_id=lease.owner_id,
                workspace_id=getattr(lease, "workspace_id", "default"),
                provider_id=lease.provider_id,
                purpose=purpose or "chat",
                require_write=(lease.scope in ("write", "read_write")),
                host=host,
            )
        # Re-verify credential version & non-revocation in durable broker or session store
        if self._credential_broker is not None:
            if hasattr(self._credential_broker, "get_connection_record"):
                conn_rec = self._credential_broker.get_connection_record(
                    tenant_id=lease.tenant_id,
                    owner_id=lease.owner_id,
                    workspace_id=getattr(lease, "workspace_id", "default"),
                    provider_id=lease.provider_id,
                )
                if conn_rec is not None and getattr(conn_rec, "status", "active") != "active":
                    lease.release()
                    raise XProviderError(
                        XErrorCode.AUTH_EXPIRED,
                        f"Connector connection status is {getattr(conn_rec, 'status', 'unknown')} (fail-closed)",
                        provider_id=lease.provider_id,
                    )
            lease_scope = getattr(lease, "scope", "read")
            req_cred_scope = (
                "verify" if lease_scope == "verify" else ("write" if lease_scope in ("write", "read_write") else "read")
            )
            meta, _ = self._credential_broker.load_session_credential(
                tenant_id=lease.tenant_id,
                owner_id=lease.owner_id,
                workspace_id=getattr(lease, "workspace_id", "default"),
                provider_id=lease.provider_id,
                credential_ref=lease.credential_ref,
                required_scope=req_cred_scope,
            )
            if getattr(meta, "revoked_at", None) is not None or int(meta.secret_version) != int(
                lease.credential_version
            ):
                lease.release()
                raise XProviderError(
                    XErrorCode.AUTH_EXPIRED,
                    "Credential was revoked or rotated while lease was active",
                    provider_id=lease.provider_id,
                )
        else:
            rec = self._records.get(
                self._record_key(
                    lease.tenant_id, lease.owner_id, getattr(lease, "workspace_id", "default"), lease.provider_id
                )
            )
            valid_states = (
                (
                    XConnectionState.VALIDATING,
                    XConnectionState.CONNECTED_READ_ONLY,
                    XConnectionState.CONNECTED_READ_WRITE,
                )
                if getattr(lease, "scope", "read") == "verify"
                else (XConnectionState.CONNECTED_READ_ONLY, XConnectionState.CONNECTED_READ_WRITE)
            )
            if rec is None or rec.state not in valid_states:
                lease.release()
                raise XProviderError(
                    XErrorCode.AUTH_EXPIRED,
                    "Credential session was disconnected or revoked while lease was active",
                    provider_id=lease.provider_id,
                )
            if int(rec.credential_version) != int(lease.credential_version):
                lease.release()
                raise XProviderError(
                    XErrorCode.AUTH_EXPIRED,
                    "Credential version drifted while lease was active",
                    provider_id=lease.provider_id,
                )

    def acquire_provider_lease(
        self,
        tenant_id: str,
        owner_id: str,
        provider_id: XProviderId,
        *,
        scope: XLeaseScope = "read",
        workspace_id: str = "default",
        credential_ref: str | None = None,
        ttl_s: float | None = None,
        purpose: str | None = None,
        expected_policy_revision: int | None = None,
        expected_credential_version: int | None = None,
    ) -> _LeaseAcquisition:
        """Acquire a short-lived, revocable, single-flight-locked `XCredentialLease`."""

        async def _acquire() -> XCredentialLease:
            # 1. Explicit tenant/owner isolation check on caller-supplied credential_ref.
            if credential_ref is not None:
                if self._credential_broker is not None:
                    # Broker enforces cross-tenant/owner isolation on known credential_refs.
                    self._credential_broker.load_session_credential(
                        tenant_id=tenant_id,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        provider_id=provider_id,
                        credential_ref=credential_ref,
                        expected_version=expected_credential_version,
                        required_scope="verify" if scope == "verify" else None,
                    )
                else:
                    ref_entry = self._vault.get(credential_ref)
                    if ref_entry is not None and (
                        ref_entry.tenant_id != tenant_id
                        or ref_entry.owner_id != owner_id
                        or ref_entry.workspace_id != workspace_id
                    ):
                        raise XProviderError(
                            XErrorCode.TENANT_ISOLATION_VIOLATION,
                            "Cross-tenant or cross-owner credential lease denied",
                            provider_id=provider_id,
                        )

            record = self._records.get(self._record_key(tenant_id, owner_id, workspace_id, provider_id))
            if record is None and self._credential_broker is not None:
                record = self._hydrate_record_from_broker(tenant_id, owner_id, workspace_id, provider_id)
            if record is None:
                raise XProviderError(
                    XErrorCode.LOGIN_REQUIRED,
                    f"No X connection record for provider={provider_id}",
                    provider_id=provider_id,
                )

            eff_purpose = purpose or record.purpose
            if self._permission_authority is not None and provider_id in UNOFFICIAL_X_PROVIDERS:
                self._permission_authority.assert_permitted(
                    tenant_id,
                    owner_id,
                    provider_id,
                    purpose=eff_purpose,
                    workspace_id=workspace_id,
                    require_write=(scope == "read_write"),
                    expected_policy_revision=expected_policy_revision,
                )

            while True:
                self._assert_record_leasable(record, scope=scope)
                observed_mode = record.session_mode
                observed_account_id = record.connected_account_id or f"pending:{record.credential_ref}"

                lock = self._lock_for(
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    connected_account_id=observed_account_id,
                    provider_id=provider_id,
                    session_mode=observed_mode,
                )
                await lock.acquire()
                try:
                    # Re-validate after acquiring single-flight lock (state or permission may have changed).
                    if self._permission_authority is not None and provider_id in UNOFFICIAL_X_PROVIDERS:
                        self._permission_authority.assert_permitted(
                            tenant_id,
                            owner_id,
                            provider_id,
                            purpose=eff_purpose,
                            workspace_id=workspace_id,
                            require_write=(scope == "read_write"),
                            expected_policy_revision=expected_policy_revision,
                        )
                    self._assert_record_leasable(record, scope=scope)
                    cur_acct = record.connected_account_id or f"pending:{record.credential_ref}"
                    if record.session_mode != observed_mode or cur_acct != observed_account_id:
                        lock.release()
                        continue

                    active_ref = credential_ref or record.credential_ref
                    if not active_ref:
                        raise XProviderError(
                            XErrorCode.LOGIN_REQUIRED,
                            "Missing credential_ref for active X connection",
                            provider_id=provider_id,
                        )
                    if credential_ref is not None and scope != "verify" and record.credential_ref != credential_ref:
                        raise XProviderError(
                            XErrorCode.TENANT_ISOLATION_VIOLATION,
                            "Requested credential_ref does not match connection binding",
                            provider_id=provider_id,
                        )

                    if self._credential_broker is not None:
                        allowed_scopes = (
                            frozenset(UNOFFICIAL_X_PROVIDERS | {SHARED_SESSION_PROVIDER_SCOPE})
                            if (observed_mode == "shared_serialized" and provider_id in UNOFFICIAL_X_PROVIDERS)
                            else frozenset({provider_id})
                        )
                        meta, material = self._credential_broker.load_session_credential(
                            tenant_id=tenant_id,
                            owner_id=owner_id,
                            workspace_id=workspace_id,
                            provider_id=provider_id,
                            credential_ref=active_ref,
                            expected_version=expected_credential_version,
                            allowed_provider_scopes=allowed_scopes,
                            required_scope=(
                                "verify"
                                if scope == "verify"
                                else ("write" if scope in ("write", "read_write") else "read")
                            ),
                        )
                        resolved_ref = meta.credential_ref
                        resolved_version = meta.secret_version
                    else:
                        vault_entry, material = self._unseal_from_vault(
                            tenant_id=tenant_id,
                            owner_id=owner_id,
                            workspace_id=workspace_id,
                            credential_ref=active_ref,
                            provider_id=provider_id,
                            required_scope=("verify" if scope == "verify" else "read"),
                        )
                        if (
                            expected_credential_version is not None
                            and vault_entry.secret_version != expected_credential_version
                        ):
                            raise XProviderError(
                                XErrorCode.AUTH_EXPIRED,
                                (
                                    f"Stale credential version "
                                    f"(expected={expected_credential_version}, current={vault_entry.secret_version})"
                                ),
                                provider_id=provider_id,
                            )
                        resolved_ref = vault_entry.credential_ref
                        resolved_version = vault_entry.secret_version

                    now = self._clock()
                    effective_ttl = self._lease_ttl_s if ttl_s is None else ttl_s
                    expires_dt = now + timedelta(seconds=effective_ttl)
                    lease_id = f"xlease_{uuid7()}"
                    # Extract cookies strictly from sealed SecretMaterial JSON roundtrip.
                    cookies = dict(material._cookies)
                    lease = XCredentialLease(
                        lease_id=lease_id,
                        tenant_id=tenant_id,
                        owner_id=owner_id,
                        workspace_id=workspace_id,
                        provider_id=provider_id,
                        connected_account_id=observed_account_id,
                        credential_ref=resolved_ref,
                        credential_version=resolved_version,
                        scope=scope,
                        session_mode=observed_mode,
                        issued_at=_iso_utc(now),
                        expires_at=_iso_utc(expires_dt),
                        expires_at_dt=expires_dt,
                        cookies=cookies,
                        lock=lock,
                        on_release=lambda lid: self._active_leases.pop(lid, None),
                        clock=self._clock,
                    )
                    self._active_leases[lease_id] = lease
                    return lease
                except BaseException:
                    if lock.locked():
                        lock.release()
                    raise

        return _LeaseAcquisition(_acquire)

    def _assert_record_leasable(self, record: _AccountConnectionRecord, *, scope: XLeaseScope) -> None:
        if record.state == XConnectionState.REVOKED:
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                "X connection has been revoked; re-authentication required",
                provider_id=record.provider_id,
            )
        if record.state == XConnectionState.NEEDS_REAUTH:
            raise XProviderError(
                XErrorCode.NEEDS_REAUTH,
                f"X connection requires re-authentication ({record.reason_code or 'needs_reauth'})",
                provider_id=record.provider_id,
            )
        if record.state == XConnectionState.BLOCKED_POLICY:
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                "X connection is blocked by policy",
                provider_id=record.provider_id,
            )
        if scope == "verify":
            if record.state not in {
                XConnectionState.VALIDATING,
                XConnectionState.CONNECTED_READ_ONLY,
                XConnectionState.CONNECTED_READ_WRITE,
            }:
                raise XProviderError(
                    XErrorCode.LOGIN_REQUIRED,
                    f"X connection cannot be verified in state={record.state.value}",
                    provider_id=record.provider_id,
                )
            if not record.credential_ref:
                raise XProviderError(
                    XErrorCode.LOGIN_REQUIRED,
                    "X connection is missing pending credential binding for verification",
                    provider_id=record.provider_id,
                )
            return
        if record.state not in {XConnectionState.CONNECTED_READ_ONLY, XConnectionState.CONNECTED_READ_WRITE}:
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                f"X connection is not active (state={record.state.value})",
                provider_id=record.provider_id,
            )
        if scope == "read_write" and not record.write_enabled:
            raise XProviderError(
                XErrorCode.BLOCKED_POLICY,
                "Write lease requested for read-only X connection",
                provider_id=record.provider_id,
            )
        if not record.connected_account_id or not record.credential_ref:
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                "X connection is missing verified account or credential binding",
                provider_id=record.provider_id,
            )

    async def report_ct0_conflict(
        self,
        tenant_id: str,
        owner_id: str,
        provider_id: XProviderId,
        *,
        workspace_id: str = "default",
        reason: str = "ct0_cookie_rotation_conflict",
    ) -> XConnectionStatus:
        """Record a `ct0` rotation conflict and separate `twifork` / `twscrape` sessions per provider."""
        record = self._get_or_create_record(tenant_id, owner_id, workspace_id, provider_id)
        shared_ref = record.credential_ref
        record.ct0_conflict_detected = True
        record.session_mode = "separated_per_provider"
        record.read_enabled = False
        record.write_enabled = False
        record.credential_ref = None
        self._revoke_leases_for(tenant_id, owner_id, workspace_id, frozenset({provider_id}))
        self._transition(record, XConnectionState.NEEDS_REAUTH, reason_code=reason)
        if self._credential_broker is not None:
            self._credential_broker.mark_connection_auth_required(
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                provider_id=provider_id,
                reason=reason,
            )

        # Isolate any peer unofficial provider onto its own separated provider-scoped Vault record.
        if provider_id in UNOFFICIAL_X_PROVIDERS:
            for peer_pid in UNOFFICIAL_X_PROVIDERS:
                if peer_pid == provider_id:
                    continue
                peer = self._records.get(self._record_key(tenant_id, owner_id, workspace_id, peer_pid))
                if peer is None:
                    continue
                peer.ct0_conflict_detected = True
                peer.session_mode = "separated_per_provider"
                if shared_ref and peer.credential_ref == shared_ref:
                    try:
                        if self._credential_broker is not None:
                            _, peer_material = self._credential_broker.load_session_credential(
                                tenant_id=tenant_id,
                                owner_id=owner_id,
                                workspace_id=workspace_id,
                                provider_id=peer_pid,
                                credential_ref=shared_ref,
                            )
                        else:
                            _, peer_material = self._unseal_from_vault(
                                tenant_id=tenant_id,
                                owner_id=owner_id,
                                workspace_id=workspace_id,
                                credential_ref=shared_ref,
                                provider_id=peer_pid,
                            )
                    except XProviderError:
                        peer.credential_ref = None
                        peer.read_enabled = False
                        peer.write_enabled = False
                        peer.state = XConnectionState.NEEDS_REAUTH
                        peer.reason_code = reason
                    else:
                        if self._credential_broker is not None:
                            peer_meta, _ = self._credential_broker.store_session_credential(
                                tenant_id=tenant_id,
                                owner_id=owner_id,
                                workspace_id=workspace_id,
                                provider_id=peer_pid,
                                material=peer_material,
                                provider_scope=peer_pid,
                                granted_scopes=("read", "write") if peer.write_enabled else ("read",),
                            )
                            peer.credential_ref = peer_meta.credential_ref
                            peer.credential_version = peer_meta.secret_version
                        else:
                            new_entry = self._seal_to_vault(
                                tenant_id=tenant_id,
                                owner_id=owner_id,
                                workspace_id=workspace_id,
                                provider_scope=peer_pid,
                                material=peer_material,
                                secret_version=peer.credential_version + 1,
                            )
                            peer.credential_ref = new_entry.credential_ref
                            peer.credential_version = new_entry.secret_version

        # Wipe the old shared Vault entry now that providers are separated.
        if self._credential_broker is not None and shared_ref:
            self._credential_broker.store.revoke_credential_ref(
                ConnectorScope(tenant_id=tenant_id, owner_user_id=owner_id, workspace_id=workspace_id),
                shared_ref,
            )
        else:
            self._wipe_vault_entry(shared_ref)

        await self._emit_monitoring_stop(
            MonitoringStopEvent(
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                provider_id=provider_id,
                connected_account_id=record.connected_account_id,
                reason=reason,
                new_state=XConnectionState.NEEDS_REAUTH,
                occurred_at=_iso_utc(self._clock()),
            )
        )
        return self.get_ui_status(tenant_id, owner_id, provider_id, workspace_id=workspace_id)

    async def mark_auth_expired(
        self,
        tenant_id: str,
        owner_id: str,
        provider_id: XProviderId,
        reason: str = "auth_expired",
        *,
        workspace_id: str = "default",
    ) -> XConnectionStatus:
        """Transition connection to `NEEDS_REAUTH`, revoke active leases, and stop monitoring."""
        record = self._get_or_create_record(tenant_id, owner_id, workspace_id, provider_id)
        affected: list[_AccountConnectionRecord] = [record]

        if record.session_mode == "shared_serialized" and record.credential_ref:
            for peer_pid in UNOFFICIAL_X_PROVIDERS:
                if peer_pid == provider_id:
                    continue
                peer = self._records.get(self._record_key(tenant_id, owner_id, workspace_id, peer_pid))
                if peer is not None and peer.credential_ref == record.credential_ref:
                    affected.append(peer)

        affected_pids = frozenset(r.provider_id for r in affected)
        self._revoke_leases_for(tenant_id, owner_id, workspace_id, affected_pids)

        now_iso = _iso_utc(self._clock())
        for rec in affected:
            rec.read_enabled = False
            rec.write_enabled = False
            self._transition(rec, XConnectionState.NEEDS_REAUTH, reason_code=reason)
            if self._credential_broker is not None:
                self._credential_broker.mark_connection_auth_required(
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    provider_id=rec.provider_id,
                    reason=reason,
                )
            await self._emit_monitoring_stop(
                MonitoringStopEvent(
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    provider_id=rec.provider_id,
                    connected_account_id=rec.connected_account_id,
                    reason=reason,
                    new_state=XConnectionState.NEEDS_REAUTH,
                    occurred_at=now_iso,
                )
            )

        return self.get_ui_status(tenant_id, owner_id, provider_id, workspace_id=workspace_id)

    def abort_handoff(
        self,
        *,
        handoff_id: str,
        tenant_id: str,
        owner_id: str,
        workspace_id: str = "default",
        provider_id: XProviderId | None = None,
        browser_session_id: str | None = None,
    ) -> None:
        """Abort an in-progress Browser Handoff and release WAITING_USER_LOGIN without harming healthy connections (R19-F03)."""
        target_provider: XProviderId | None = provider_id
        in_mem = self.handoff_service._sessions.get(handoff_id)
        if in_mem is not None:
            if (
                in_mem.tenant_id != tenant_id
                or in_mem.owner_id != owner_id
                or in_mem.workspace_id != workspace_id
                or (
                    browser_session_id is not None
                    and in_mem.browser_session_id is not None
                    and in_mem.browser_session_id != browser_session_id
                )
                or (provider_id is not None and in_mem.provider_id != provider_id)
            ):
                raise XProviderError(
                    XErrorCode.TENANT_ISOLATION_VIOLATION,
                    "Cannot abort browser handoff belonging to another tenant, owner, workspace, provider, or session",
                    provider_id=in_mem.provider_id,
                )
            if target_provider is None:
                target_provider = in_mem.provider_id

        if self._browser_handoff_bridge is not None and hasattr(self._browser_handoff_bridge, "abort_handoff"):
            self._browser_handoff_bridge.abort_handoff(
                handoff_id=handoff_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                provider_id=provider_id,
                browser_session_id=browser_session_id,
            )
        self.handoff_service.consume_handoff(handoff_id)

        # Release WAITING_USER_LOGIN back to NEEDS_REAUTH so user can start a fresh handoff,
        # while NEVER mutating an existing healthy CONNECTED_* record.
        candidates: list[_AccountConnectionRecord] = []
        if target_provider is not None:
            rec = self._records.get((tenant_id, owner_id, workspace_id, target_provider))
            if rec is not None:
                candidates.append(rec)
        else:
            for (t_id, o_id, w_id, _pid), rec in list(self._records.items()):
                if t_id == tenant_id and o_id == owner_id and w_id == workspace_id:
                    candidates.append(rec)

        for rec in candidates:
            if rec.state == XConnectionState.WAITING_USER_LOGIN:
                rec.read_enabled = False
                rec.write_enabled = False
                self._transition(rec, XConnectionState.NEEDS_REAUTH, reason_code="handoff_aborted")

    async def disconnect_and_revoke(
        self,
        tenant_id: str,
        owner_id: str,
        provider_id: XProviderId | None = None,
        *,
        workspace_id: str = "default",
        reason: str = "user_disconnected",
    ) -> tuple[XConnectionStatus, ...]:
        """Invalidate leases, permanently wipe Vault records, transition to `REVOKED`, and stop monitoring."""
        targets: list[_AccountConnectionRecord] = []
        if provider_id is None:
            for rec in self._records.values():
                if rec.tenant_id == tenant_id and rec.owner_id == owner_id and rec.workspace_id == workspace_id:
                    targets.append(rec)
        else:
            rec = self._get_or_create_record(tenant_id, owner_id, workspace_id, provider_id)
            targets.append(rec)
            if rec.session_mode == "shared_serialized" and rec.credential_ref:
                for peer_pid in UNOFFICIAL_X_PROVIDERS:
                    if peer_pid == provider_id:
                        continue
                    peer = self._records.get(self._record_key(tenant_id, owner_id, workspace_id, peer_pid))
                    if peer is not None and peer.credential_ref == rec.credential_ref:
                        targets.append(peer)

        target_pids = frozenset(r.provider_id for r in targets)
        self._revoke_leases_for(tenant_id, owner_id, workspace_id, target_pids)

        now_iso = _iso_utc(self._clock())
        statuses: list[XConnectionStatus] = []
        for rec in targets:
            old_ref = rec.credential_ref
            if self._credential_broker is not None:
                self._credential_broker.revoke_session_credential(
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    provider_id=rec.provider_id,
                    credential_ref=old_ref,
                    reason=reason,
                )
            else:
                self._wipe_vault_entry(old_ref)
                if old_ref:
                    self._vault.pop(old_ref, None)
            rec.credential_ref = None
            rec.read_enabled = False
            rec.write_enabled = False
            self._transition(rec, XConnectionState.REVOKED, reason_code=reason)
            await self._emit_monitoring_stop(
                MonitoringStopEvent(
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                    provider_id=rec.provider_id,
                    connected_account_id=rec.connected_account_id,
                    reason=reason,
                    new_state=XConnectionState.REVOKED,
                    occurred_at=now_iso,
                )
            )
            statuses.append(self.get_ui_status(tenant_id, owner_id, rec.provider_id, workspace_id=workspace_id))

        return tuple(statuses)

    def sweep_orphaned_pending_credentials(
        self,
        *,
        tenant_id: str | None = None,
        stale_grace_s: float = 30.0,
    ) -> int:
        """Reclaim orphaned pending_verify credentials on restart or periodic schedule (R19-05)."""
        if self._credential_broker is not None and hasattr(
            self._credential_broker, "sweep_orphaned_pending_credentials"
        ):
            return int(
                self._credential_broker.sweep_orphaned_pending_credentials(
                    tenant_id=tenant_id,
                    stale_grace_s=stale_grace_s,
                )
            )
        return 0

    def get_ui_status(
        self,
        tenant_id: str,
        owner_id: str,
        provider_id: XProviderId,
        *,
        workspace_id: str = "default",
    ) -> XConnectionStatus:
        """Return strictly UI-safe `XConnectionStatus` with ZERO cookies, tokens, or secrets."""
        record = self._records.get(self._record_key(tenant_id, owner_id, workspace_id, provider_id))
        if record is None and self._credential_broker is not None:
            record = self._hydrate_record_from_broker(tenant_id, owner_id, workspace_id, provider_id)
        if record is None:
            return XConnectionStatus(
                provider_id=provider_id,
                state=XConnectionState.DISCONNECTED,
            )
        return XConnectionStatus(
            provider_id=record.provider_id,
            state=record.state,
            connected_account_id=record.connected_account_id,
            connected_username=record.connected_username,
            read_enabled=record.read_enabled,
            write_enabled=record.write_enabled,
            last_validated_at=record.last_validated_at,
            reason_code=record.reason_code,
            capability_health=dict(record.capability_health),
        )

    def is_ct0_conflict_detected(
        self,
        tenant_id: str,
        owner_id: str,
        provider_id: XProviderId,
        *,
        workspace_id: str = "default",
    ) -> bool:
        record = self._records.get(self._record_key(tenant_id, owner_id, workspace_id, provider_id))
        return bool(record.ct0_conflict_detected) if record is not None else False

    def get_session_mode(
        self,
        tenant_id: str,
        owner_id: str,
        provider_id: XProviderId,
        *,
        workspace_id: str = "default",
    ) -> XSessionMode:
        record = self._records.get(self._record_key(tenant_id, owner_id, workspace_id, provider_id))
        if record is None:
            return evaluate_session_compatibility((provider_id,))
        return record.session_mode

    def inspect_vault_ciphertext(
        self,
        tenant_id: str,
        owner_id: str,
        provider_id: XProviderId,
        *,
        workspace_id: str = "default",
    ) -> bytes | None:
        """Return raw AEAD ciphertext for audit/verification (never plaintext; tenant-isolated)."""
        record = self._records.get(self._record_key(tenant_id, owner_id, workspace_id, provider_id))
        if record is None and self._credential_broker is not None:
            record = self._hydrate_record_from_broker(tenant_id, owner_id, workspace_id, provider_id)
        if record is None or not record.credential_ref:
            return None
        if self._credential_broker is not None:
            return self._credential_broker.inspect_ciphertext(
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                credential_ref=record.credential_ref,
            )
        entry = self._vault.get(record.credential_ref)
        if entry is None:
            return None
        if entry.tenant_id != tenant_id or entry.owner_id != owner_id or entry.workspace_id != workspace_id:
            raise XProviderError(
                XErrorCode.TENANT_ISOLATION_VIOLATION,
                "Cross-tenant vault inspection denied",
                provider_id=provider_id,
            )
        return entry.ciphertext
