"""Connector Credential Broker Port, AEAD Vault, OAuth2 PKCE (S256), and Single-Flight Refresh (AI-05).

Security invariants:
- Connectors hold ONLY opaque `credential_ref` identifiers; never plaintext secrets, cookies, or tokens.
- Secrets are encrypted at rest with AES-256-GCM bound via canonical AAD to `(tenant, owner, workspace, ref, origin, version)`.
- Secrets are injected ONLY at egress execution time for the exact bound origin and minimal scope.
- Absent credentials fail closed with `AUTH_REQUIRED` / `UNAVAILABLE`; tokens are NEVER fabricated.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from urllib.parse import urlencode, urlsplit

from aiagent_core import config
from aiagent_core.logging import register_secret
from aiagent_domain import uuid7
from aiagent_domain.canonical import canonical_json
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .contracts import (
    ConnectorError,
    ConnectorManifest,
    ConnectorScope,
    CredentialAccessError,
    CredentialRefMetadata,
    CredentialStatus,
    CredentialType,
    normalize_origin_parts,
    parse_iso_datetime,
    utc_now_iso,
)
from .store import ConnectorStore


@dataclass(frozen=True, slots=True)
class SecretMaterial:
    """In-memory sealed wrapper; repr/str never reveal token, client_secret, or cookie bytes."""

    credential_type: CredentialType
    _access_token: str = field(default="", repr=False)
    _refresh_token: str = field(default="", repr=False)
    _api_key: str = field(default="", repr=False)
    _cookies: dict[str, str] = field(default_factory=dict, repr=False)
    header_name: str = "Authorization"
    header_prefix: str = "Bearer "
    query_param_name: str = ""
    client_id: str = ""
    _client_secret: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        for val in (
            self._access_token,
            self._refresh_token,
            self._api_key,
            self._client_secret,
            *self._cookies.values(),
        ):
            if val:
                register_secret(val)

    def __repr__(self) -> str:
        return f"SecretMaterial(type={self.credential_type}, ***)"

    __str__ = __repr__

    def to_sealed_json(self) -> bytes:
        payload: dict[str, Any] = {
            "credential_type": self.credential_type,
            "access_token": self._access_token,
            "refresh_token": self._refresh_token,
            "api_key": self._api_key,
            "cookies": dict(self._cookies),
            "header_name": self.header_name,
            "header_prefix": self.header_prefix,
            "query_param_name": self.query_param_name,
        }
        if self.client_id:
            payload["client_id"] = self.client_id
        if self._client_secret:
            payload["client_secret"] = self._client_secret
        return canonical_json(payload).encode("utf-8")

    @classmethod
    def from_sealed_json(cls, raw: bytes) -> SecretMaterial:
        obj = json.loads(raw.decode("utf-8"))
        return cls(
            credential_type=obj["credential_type"],
            _access_token=str(obj.get("access_token") or ""),
            _refresh_token=str(obj.get("refresh_token") or ""),
            _api_key=str(obj.get("api_key") or ""),
            _cookies={str(k): str(v) for k, v in dict(obj.get("cookies") or {}).items()},
            header_name=str(obj["header_name"]) if obj.get("header_name") is not None else "Authorization",
            header_prefix=str(obj["header_prefix"]) if obj.get("header_prefix") is not None else "Bearer ",
            query_param_name=str(obj.get("query_param_name") or ""),
            client_id=str(obj.get("client_id") or ""),
            _client_secret=str(obj.get("client_secret") or ""),
        )

    def has_refresh_token(self) -> bool:
        return bool(self._refresh_token)

    def refresh_token_value(self) -> str:
        return self._refresh_token

    def client_secret_value(self) -> str:
        return self._client_secret

    def egress_headers(self) -> dict[str, str]:
        if self.credential_type == "none":
            return {}
        if self.credential_type == "api_key":
            if not self._api_key:
                raise CredentialAccessError("AUTH_REQUIRED", "missing api key material")
            if self.query_param_name:
                return {}
            val = f"{self.header_prefix}{self._api_key}" if self.header_prefix else self._api_key
            return {self.header_name: val}
        if self.credential_type == "oauth2":
            if not self._access_token:
                raise CredentialAccessError("AUTH_REQUIRED", "missing oauth access token")
            return {self.header_name: f"{self.header_prefix}{self._access_token}"}
        if self.credential_type == "session_ref":
            if not self._cookies:
                raise CredentialAccessError("AUTH_REQUIRED", "missing session cookies")
            cookie_hdr = "; ".join(f"{k}={v}" for k, v in sorted(self._cookies.items()))
            return {"Cookie": cookie_hdr}
        raise CredentialAccessError(
            "UNAVAILABLE", f"unsupported credential type {self.credential_type}", http_status=503
        )

    def egress_query_params(self) -> dict[str, str]:
        if self.credential_type == "api_key" and self.query_param_name:
            if not self._api_key:
                raise CredentialAccessError("AUTH_REQUIRED", "missing api key material")
            return {self.query_param_name: self._api_key}
        return {}


class CredentialVaultCrypto:
    """AES-256-GCM envelope crypto with strict scope/origin/version AAD binding."""

    def __init__(self, keys: Mapping[str, bytes], active_key_id: str) -> None:
        if not active_key_id or active_key_id not in keys:
            raise ValueError("active_key_id must exist in keys")
        for kid, kb in keys.items():
            if not kid or len(kb) != 32:
                raise ValueError(f"key {kid!r} must be 32 bytes")
        self._keys = dict(keys)
        self.active_key_id = active_key_id

    @classmethod
    def from_env(cls, *, allow_ephemeral_test_key: bool = False) -> CredentialVaultCrypto | None:
        ring_secret = config.secret("AIAGENT_CONNECTOR_KEYS", required=False)
        if ring_secret is not None:
            return cls._from_ring_json(ring_secret.reveal())
        single = config.secret("AIAGENT_CONNECTOR_KEY", required=False)
        if single is not None:
            raw_hex = single.reveal().strip()
            kb = bytes.fromhex(raw_hex)
            register_secret(raw_hex)
            kv = os.environ.get("AIAGENT_CONNECTOR_KEY_VERSION", "v1").strip() or "v1"
            return cls({kv: kb}, kv)
        if allow_ephemeral_test_key and config.profile() == "test":
            return cls({"test-v1": secrets.token_bytes(32)}, "test-v1")
        return None

    @classmethod
    def _from_ring_json(cls, raw_json: str) -> CredentialVaultCrypto:
        doc = json.loads(raw_json)
        if not isinstance(doc, dict) or not isinstance(doc.get("keys"), dict) or not doc.get("active"):
            raise ValueError("invalid connector keyring JSON")
        active = str(doc["active"])
        keys = {str(k): bytes.fromhex(str(v).strip()) for k, v in dict(doc["keys"]).items()}
        for v in dict(doc["keys"]).values():
            register_secret(str(v).strip())
        return cls(keys, active)

    @property
    def key_versions(self) -> tuple[str, ...]:
        return tuple(self._keys.keys())

    def needs_rekey(self, key_version: str) -> bool:
        return key_version != self.active_key_id

    def rekey_sealed(
        self,
        *,
        old_key_version: str,
        nonce: bytes,
        ciphertext: bytes,
        old_aad: bytes,
        new_aad: bytes,
    ) -> tuple[str, bytes, bytes]:
        plaintext = self.unseal(old_key_version, nonce, ciphertext, old_aad)
        return self.seal(plaintext, new_aad, key_version=self.active_key_id)

    @staticmethod
    def aad_for_credential(
        scope: ConnectorScope,
        credential_ref: str,
        provider_id: str,
        bound_origin: str,
        key_version: str,
        secret_version: int,
    ) -> bytes:
        return (
            f"connector-cred-v1|{scope.tenant_id}|{scope.owner_user_id}|{scope.workspace_id}|"
            f"{credential_ref}|{provider_id}|{bound_origin}|{key_version}|{secret_version}"
        ).encode()

    @staticmethod
    def aad_for_oauth_verifier(
        scope: ConnectorScope,
        provider_id: str,
        state_token_sha256: str,
        key_version: str,
    ) -> bytes:
        return (
            f"connector-oauth-pkce-v1|{scope.tenant_id}|{scope.owner_user_id}|{scope.workspace_id}|"
            f"{provider_id}|{state_token_sha256}|{key_version}"
        ).encode()

    def seal(self, plaintext: bytes, aad: bytes, *, key_version: str | None = None) -> tuple[str, bytes, bytes]:
        kv = key_version or self.active_key_id
        if kv not in self._keys:
            raise CredentialAccessError("VAULT_KEY_UNAVAILABLE", "missing vault key version", http_status=503)
        nonce = os.urandom(12)
        ct = AESGCM(self._keys[kv]).encrypt(nonce, plaintext, aad)
        return kv, nonce, ct

    def unseal(self, key_version: str, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        key = self._keys.get(key_version)
        if key is None:
            raise CredentialAccessError("VAULT_KEY_UNAVAILABLE", "missing vault key version", http_status=503)
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise CredentialAccessError(
                "SECRET_INTEGRITY_FAILURE", "AEAD authentication failed", http_status=403
            ) from exc


@dataclass(frozen=True, slots=True)
class RefreshResult:
    ok: bool
    access_token: str = ""
    refresh_token: str = ""
    expires_at: str | None = None
    granted_scopes: tuple[str, ...] | None = None
    permanent_revocation: bool = False
    error_code: str | None = None
    uncertain: bool = False
    pre_send: bool = False


@dataclass(frozen=True, slots=True)
class OAuthClientConfig:
    """OAuth2 client identity and optional sealed secret; repr never leaks client_secret."""

    client_id: str
    _client_secret: str = field(default="", repr=False)
    allowed_redirect_uris: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self._client_secret:
            register_secret(self._client_secret)

    def __repr__(self) -> str:
        return f"OAuthClientConfig(client_id={self.client_id!r}, has_secret={bool(self._client_secret)})"

    __str__ = __repr__

    def client_secret_value(self) -> str:
        return self._client_secret


def _parse_redirect_uri_list(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, (list, tuple)):
        return tuple(str(x).strip() for x in raw if isinstance(x, str) and str(x).strip())
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return ()
        if s.startswith("["):
            parsed = json.loads(s)
            if isinstance(parsed, list):
                return tuple(str(x).strip() for x in parsed if isinstance(x, str) and str(x).strip())
        return tuple(part.strip() for part in s.split(",") if part.strip())
    return ()


def load_oauth_client_configs_from_env() -> tuple[dict[str, OAuthClientConfig], tuple[str, ...]]:
    """Load OAuth client_id/client_secret and global redirect URI allowlist from config.secret/env."""
    clients: dict[str, OAuthClientConfig] = {}
    raw_clients = config.secret("AIAGENT_CONNECTOR_OAUTH_CLIENTS", required=False)
    if raw_clients is not None:
        doc = json.loads(raw_clients.reveal())
        if not isinstance(doc, dict):
            raise ValueError("AIAGENT_CONNECTOR_OAUTH_CLIENTS must be a JSON object")
        for pid, entry in doc.items():
            if not isinstance(entry, dict):
                raise ValueError(f"AIAGENT_CONNECTOR_OAUTH_CLIENTS[{pid!r}] must be an object")
            cid = str(entry.get("client_id") or entry.get("clientId") or "").strip()
            csec = str(entry.get("client_secret") or entry.get("clientSecret") or "")
            redirs = _parse_redirect_uri_list(entry.get("allowed_redirect_uris") or entry.get("allowedRedirectUris"))
            if csec:
                register_secret(csec)
            clients[str(pid)] = OAuthClientConfig(client_id=cid, _client_secret=csec, allowed_redirect_uris=redirs)
    global_redirs = _parse_redirect_uri_list(os.environ.get("AIAGENT_CONNECTOR_OAUTH_REDIRECT_URIS", ""))
    return clients, global_redirs


def resolve_oauth_client_for_provider(
    provider_id: str,
    *,
    configured: Mapping[str, OAuthClientConfig] | None = None,
) -> OAuthClientConfig | None:
    if configured and provider_id in configured:
        return configured[provider_id]
    env_clients, _ = load_oauth_client_configs_from_env()
    if provider_id in env_clients:
        return env_clients[provider_id]
    prefix = f"AIAGENT_CONNECTOR_OAUTH_{provider_id.upper().replace('-', '_')}"
    cid_sec = config.secret(f"{prefix}_CLIENT_ID", required=False)
    cid = cid_sec.reveal().strip() if cid_sec is not None else os.environ.get(f"{prefix}_CLIENT_ID", "").strip()
    csec_obj = config.secret(f"{prefix}_CLIENT_SECRET", required=False)
    csec = csec_obj.reveal() if csec_obj is not None else ""
    redirs = _parse_redirect_uri_list(os.environ.get(f"{prefix}_REDIRECT_URIS", ""))
    if cid or csec or redirs:
        return OAuthClientConfig(client_id=cid, _client_secret=csec, allowed_redirect_uris=redirs)
    return None


RefreshFn = Callable[[str], Awaitable[RefreshResult]]


class CredentialBrokerPort(Protocol):
    """Port for connector credential inspection, egress-time injection, refresh, rotation & revocation."""

    def inspect_status(
        self,
        scope: ConnectorScope,
        credential_ref: str | None,
        *,
        provider_id: str,
        bound_origin: str,
        required_scope: str,
        credential_type: CredentialType,
        now: datetime | None = None,
    ) -> CredentialStatus: ...

    async def build_auth_headers(
        self,
        scope: ConnectorScope,
        credential_ref: str | None,
        *,
        provider_id: str,
        bound_origin: str,
        required_scope: str,
        credential_type: CredentialType,
        now: datetime | None = None,
    ) -> tuple[dict[str, str], int]: ...

    async def single_flight_refresh(
        self,
        scope: ConnectorScope,
        credential_ref: str,
        *,
        expected_version: int,
        refresh_fn: RefreshFn,
        now: datetime | None = None,
        allow_without_refresh_token: bool = False,
    ) -> CredentialStatus: ...

    def store_secret(
        self,
        scope: ConnectorScope,
        *,
        provider_id: str,
        bound_origin: str,
        granted_scopes: tuple[str, ...],
        material: SecretMaterial,
        expires_at: str | None = None,
        credential_ref: str | None = None,
    ) -> CredentialRefMetadata: ...

    def rotate(
        self,
        scope: ConnectorScope,
        credential_ref: str,
        material: SecretMaterial,
        *,
        expected_version: int,
        granted_scopes: tuple[str, ...] | None = None,
        expires_at: str | None = None,
    ) -> CredentialRefMetadata: ...

    def rotate_vault_key(self, scope: ConnectorScope, credential_ref: str) -> CredentialRefMetadata: ...

    def oauth_client_for_credential(self, scope: ConnectorScope, credential_ref: str) -> OAuthClientConfig | None: ...

    def revoke(self, scope: ConnectorScope, credential_ref: str) -> CredentialRefMetadata | None: ...


class RefusingConnectorCredentialBroker:
    """Fail-closed default broker when no real vault/broker is wired."""

    def inspect_status(
        self,
        scope: ConnectorScope,
        credential_ref: str | None,
        *,
        provider_id: str,
        bound_origin: str,
        required_scope: str,
        credential_type: CredentialType,
        now: datetime | None = None,
    ) -> CredentialStatus:
        del scope, credential_ref, provider_id, bound_origin, required_scope, now
        if credential_type == "none":
            return CredentialStatus(
                available=True, status="ACTIVE", credential_ref=None, granted_scopes=("public:read",)
            )
        return CredentialStatus(
            available=False,
            status="UNAVAILABLE",
            reason_code="CREDENTIAL_BROKER_NOT_WIRED",
        )

    async def build_auth_headers(
        self,
        scope: ConnectorScope,
        credential_ref: str | None,
        *,
        provider_id: str,
        bound_origin: str,
        required_scope: str,
        credential_type: CredentialType,
        now: datetime | None = None,
    ) -> tuple[dict[str, str], int]:
        del scope, credential_ref, provider_id, bound_origin, required_scope, now
        if credential_type == "none":
            return {}, 0
        raise CredentialAccessError("UNAVAILABLE", "credential broker not wired", http_status=503)

    async def single_flight_refresh(
        self,
        scope: ConnectorScope,
        credential_ref: str,
        *,
        expected_version: int,
        refresh_fn: RefreshFn,
        now: datetime | None = None,
        allow_without_refresh_token: bool = False,
    ) -> CredentialStatus:
        del scope, credential_ref, expected_version, refresh_fn, now
        return CredentialStatus(available=False, status="UNAVAILABLE", reason_code="CREDENTIAL_BROKER_NOT_WIRED")

    def store_secret(
        self,
        scope: ConnectorScope,
        *,
        provider_id: str,
        bound_origin: str,
        granted_scopes: tuple[str, ...],
        material: SecretMaterial,
        expires_at: str | None = None,
        credential_ref: str | None = None,
    ) -> CredentialRefMetadata:
        del scope, provider_id, bound_origin, granted_scopes, material, expires_at, credential_ref
        raise CredentialAccessError("UNAVAILABLE", "credential broker not wired", http_status=503)

    def rotate(
        self,
        scope: ConnectorScope,
        credential_ref: str,
        material: SecretMaterial,
        *,
        expected_version: int,
        granted_scopes: tuple[str, ...] | None = None,
        expires_at: str | None = None,
    ) -> CredentialRefMetadata:
        del scope, credential_ref, material, expected_version, granted_scopes, expires_at
        raise CredentialAccessError("UNAVAILABLE", "credential broker not wired", http_status=503)

    def rotate_vault_key(self, scope: ConnectorScope, credential_ref: str) -> CredentialRefMetadata:
        del scope, credential_ref
        raise CredentialAccessError("UNAVAILABLE", "credential broker not wired", http_status=503)

    def oauth_client_for_credential(self, scope: ConnectorScope, credential_ref: str) -> OAuthClientConfig | None:
        del scope, credential_ref
        return None

    def revoke(self, scope: ConnectorScope, credential_ref: str) -> CredentialRefMetadata | None:
        del scope, credential_ref
        return None


class VaultConnectorCredentialBroker:
    """AEAD vault-backed Credential Broker with strict owner/origin/scope enforcement and single-flight refresh."""

    def __init__(self, store: ConnectorStore, crypto: CredentialVaultCrypto) -> None:
        self.store = store
        self.crypto = crypto
        self._refresh_locks: dict[tuple[str, str, str, str], asyncio.Lock] = {}

    def _lock_for(self, scope: ConnectorScope, credential_ref: str) -> asyncio.Lock:
        key = (scope.tenant_id, scope.owner_user_id, scope.workspace_id, credential_ref)
        lock = self._refresh_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._refresh_locks[key] = lock
        return lock

    @staticmethod
    def _scope_allows(granted_scopes: tuple[str, ...], required_scope: str) -> bool:
        return required_scope in granted_scopes

    def inspect_status(
        self,
        scope: ConnectorScope,
        credential_ref: str | None,
        *,
        provider_id: str,
        bound_origin: str,
        required_scope: str,
        credential_type: CredentialType,
        now: datetime | None = None,
    ) -> CredentialStatus:
        if credential_type == "none":
            return CredentialStatus(
                available=True,
                status="ACTIVE",
                credential_ref=None,
                bound_origin=bound_origin,
                granted_scopes=(required_scope,),
            )
        if not credential_ref:
            return CredentialStatus(available=False, status="AUTH_REQUIRED", reason_code="AUTH_REQUIRED")
        loaded = self.store.get_sealed_credential(scope, credential_ref)
        if loaded is None:
            return CredentialStatus(
                available=False,
                status="AUTH_REQUIRED",
                credential_ref=credential_ref,
                reason_code="CREDENTIAL_NOT_FOUND",
            )
        meta, nonce, ct = loaded
        if meta.provider_id != provider_id:
            return CredentialStatus(
                available=False,
                status="AUTH_REQUIRED",
                credential_ref=credential_ref,
                reason_code="PROVIDER_MISMATCH",
            )
        if meta.bound_origin != bound_origin:
            return CredentialStatus(
                available=False,
                status="AUTH_REQUIRED",
                credential_ref=credential_ref,
                reason_code="ORIGIN_MISMATCH",
            )
        if meta.state == "REVOKED":
            return CredentialStatus(
                available=False,
                status="REVOKED",
                credential_ref=credential_ref,
                bound_origin=meta.bound_origin,
                granted_scopes=meta.granted_scopes,
                secret_version=meta.secret_version,
                reason_code="AUTH_REVOKED",
            )
        if meta.state != "ACTIVE" or nonce is None or ct is None:
            return CredentialStatus(
                available=False,
                status="AUTH_REQUIRED",
                credential_ref=credential_ref,
                bound_origin=meta.bound_origin,
                granted_scopes=meta.granted_scopes,
                secret_version=meta.secret_version,
                reason_code="AUTH_REQUIRED",
            )
        if not self._scope_allows(meta.granted_scopes, required_scope):
            return CredentialStatus(
                available=False,
                status="AUTH_REQUIRED",
                credential_ref=credential_ref,
                bound_origin=meta.bound_origin,
                granted_scopes=meta.granted_scopes,
                secret_version=meta.secret_version,
                reason_code="INSUFFICIENT_SCOPE",
            )
        moment = now or datetime.now(UTC)
        if meta.expires_at is not None and parse_iso_datetime(meta.expires_at, field_name="expires_at") <= moment:
            return CredentialStatus(
                available=False,
                status="EXPIRED",
                credential_ref=credential_ref,
                bound_origin=meta.bound_origin,
                granted_scopes=meta.granted_scopes,
                secret_version=meta.secret_version,
                expires_at=meta.expires_at,
                reason_code="TOKEN_EXPIRED",
            )
        if meta.credential_type == "oauth2":
            aad = self.crypto.aad_for_credential(
                scope,
                meta.credential_ref,
                meta.provider_id,
                meta.bound_origin,
                meta.key_version,
                meta.secret_version,
            )
            plaintext = self.crypto.unseal(meta.key_version, nonce, ct, aad)
            material = SecretMaterial.from_sealed_json(plaintext)
            if not material._access_token:
                return CredentialStatus(
                    available=False,
                    status="EXPIRED",
                    credential_ref=credential_ref,
                    bound_origin=meta.bound_origin,
                    granted_scopes=meta.granted_scopes,
                    secret_version=meta.secret_version,
                    expires_at=meta.expires_at,
                    reason_code="TOKEN_EXPIRED",
                )
        return CredentialStatus(
            available=True,
            status="ACTIVE",
            credential_ref=credential_ref,
            bound_origin=meta.bound_origin,
            granted_scopes=meta.granted_scopes,
            secret_version=meta.secret_version,
            expires_at=meta.expires_at,
        )

    async def build_auth_headers(
        self,
        scope: ConnectorScope,
        credential_ref: str | None,
        *,
        provider_id: str,
        bound_origin: str,
        required_scope: str,
        credential_type: CredentialType,
        now: datetime | None = None,
    ) -> tuple[dict[str, str], int]:
        if credential_type == "none":
            return {}, 0
        if not credential_ref:
            raise CredentialAccessError("AUTH_REQUIRED", "missing credential_ref", http_status=401)
        loaded = self.store.get_sealed_credential(scope, credential_ref)
        if loaded is None:
            # Cross-owner or missing credential_ref fails closed without revealing existence.
            raise CredentialAccessError("CREDENTIAL_NOT_FOUND", "credential unavailable for scope", http_status=404)
        meta, nonce, ct = loaded
        if meta.provider_id != provider_id:
            raise CredentialAccessError(
                "CREDENTIAL_PROVIDER_MISMATCH", "credential bound to another provider", http_status=403
            )
        if meta.bound_origin != bound_origin:
            raise CredentialAccessError("CREDENTIAL_ORIGIN_MISMATCH", "credential origin mismatch", http_status=403)
        if meta.state == "REVOKED":
            raise CredentialAccessError("AUTH_REVOKED", "credential has been revoked", http_status=401)
        if meta.state != "ACTIVE" or nonce is None or ct is None:
            raise CredentialAccessError("AUTH_REQUIRED", "credential requires re-authentication", http_status=401)
        if not self._scope_allows(meta.granted_scopes, required_scope):
            raise CredentialAccessError(
                "INSUFFICIENT_SCOPE", "credential lacks required operation scope", http_status=403
            )
        moment = now or datetime.now(UTC)
        if meta.expires_at is not None and parse_iso_datetime(meta.expires_at, field_name="expires_at") <= moment:
            raise CredentialAccessError("TOKEN_EXPIRED", "credential expired", http_status=401)

        aad = self.crypto.aad_for_credential(
            scope,
            meta.credential_ref,
            meta.provider_id,
            meta.bound_origin,
            meta.key_version,
            meta.secret_version,
        )
        plaintext = self.crypto.unseal(meta.key_version, nonce, ct, aad)
        material = SecretMaterial.from_sealed_json(plaintext)
        return material.egress_headers(), meta.secret_version

    async def build_auth_payload(
        self,
        scope: ConnectorScope,
        credential_ref: str | None,
        *,
        provider_id: str,
        bound_origin: str,
        required_scope: str,
        credential_type: CredentialType,
        now: datetime | None = None,
    ) -> tuple[dict[str, str], dict[str, str], int]:
        if credential_type == "none":
            return {}, {}, 0
        if not credential_ref:
            raise CredentialAccessError("AUTH_REQUIRED", "missing credential_ref", http_status=401)
        loaded = self.store.get_sealed_credential(scope, credential_ref)
        if loaded is None:
            raise CredentialAccessError("CREDENTIAL_NOT_FOUND", "credential unavailable for scope", http_status=404)
        meta, nonce, ct = loaded
        if meta.provider_id != provider_id:
            raise CredentialAccessError(
                "CREDENTIAL_PROVIDER_MISMATCH", "credential bound to another provider", http_status=403
            )
        if meta.bound_origin != bound_origin:
            raise CredentialAccessError("CREDENTIAL_ORIGIN_MISMATCH", "credential origin mismatch", http_status=403)
        if meta.state == "REVOKED":
            raise CredentialAccessError("AUTH_REVOKED", "credential has been revoked", http_status=401)
        if meta.state != "ACTIVE" or nonce is None or ct is None:
            raise CredentialAccessError("AUTH_REQUIRED", "credential requires re-authentication", http_status=401)
        if not self._scope_allows(meta.granted_scopes, required_scope):
            raise CredentialAccessError(
                "INSUFFICIENT_SCOPE", "credential lacks required operation scope", http_status=403
            )
        moment = now or datetime.now(UTC)
        if meta.expires_at is not None and parse_iso_datetime(meta.expires_at, field_name="expires_at") <= moment:
            raise CredentialAccessError("TOKEN_EXPIRED", "credential expired", http_status=401)

        aad = self.crypto.aad_for_credential(
            scope,
            meta.credential_ref,
            meta.provider_id,
            meta.bound_origin,
            meta.key_version,
            meta.secret_version,
        )
        plaintext = self.crypto.unseal(meta.key_version, nonce, ct, aad)
        material = SecretMaterial.from_sealed_json(plaintext)
        return material.egress_headers(), material.egress_query_params(), meta.secret_version

    def _load_refresh_token(
        self, scope: ConnectorScope, credential_ref: str
    ) -> tuple[CredentialRefMetadata, SecretMaterial]:
        loaded = self.store.get_sealed_credential(scope, credential_ref)
        if loaded is None:
            raise CredentialAccessError("CREDENTIAL_NOT_FOUND", "credential unavailable", http_status=404)
        meta, nonce, ct = loaded
        if meta.state == "REVOKED":
            raise CredentialAccessError("AUTH_REVOKED", "credential revoked", http_status=401)
        if nonce is None or ct is None:
            raise CredentialAccessError("AUTH_REQUIRED", "missing credential payload", http_status=401)
        aad = self.crypto.aad_for_credential(
            scope,
            meta.credential_ref,
            meta.provider_id,
            meta.bound_origin,
            meta.key_version,
            meta.secret_version,
        )
        plaintext = self.crypto.unseal(meta.key_version, nonce, ct, aad)
        return meta, SecretMaterial.from_sealed_json(plaintext)

    async def single_flight_refresh(
        self,
        scope: ConnectorScope,
        credential_ref: str,
        *,
        expected_version: int,
        refresh_fn: RefreshFn,
        now: datetime | None = None,
        allow_without_refresh_token: bool = False,
    ) -> CredentialStatus:
        lock = self._lock_for(scope, credential_ref)
        async with lock:
            slot_state, meta, nonce, ct = self.store.claim_refresh_slot(
                scope, credential_ref, expected_version=expected_version
            )
            if slot_state == "ALREADY_ROTATED":
                moment = now or datetime.now(UTC)
                if meta.expires_at is None or parse_iso_datetime(meta.expires_at, field_name="expires_at") > moment:
                    # Another concurrent worker already completed the refresh for this generation.
                    return CredentialStatus(
                        available=True,
                        status="ACTIVE",
                        credential_ref=meta.credential_ref,
                        bound_origin=meta.bound_origin,
                        granted_scopes=meta.granted_scopes,
                        secret_version=meta.secret_version,
                        expires_at=meta.expires_at,
                    )
                raise CredentialAccessError(
                    "CREDENTIAL_VERSION_CONFLICT", "credential version mismatch", http_status=409
                )
            if nonce is None or ct is None:
                self.store.cas_set_credential_state(
                    scope,
                    credential_ref,
                    expected_version=meta.secret_version,
                    expected_states=frozenset({"ROTATING"}),
                    target_state="AUTH_REQUIRED",
                    bump_version=True,
                )
                raise CredentialAccessError("AUTH_REQUIRED", "missing credential payload", http_status=401)
            aad = self.crypto.aad_for_credential(
                scope,
                meta.credential_ref,
                meta.provider_id,
                meta.bound_origin,
                meta.key_version,
                meta.secret_version,
            )
            plaintext = self.crypto.unseal(meta.key_version, nonce, ct, aad)
            material = SecretMaterial.from_sealed_json(plaintext)
            if not allow_without_refresh_token and not material.has_refresh_token():
                self.store.cas_set_credential_state(
                    scope,
                    credential_ref,
                    expected_version=meta.secret_version,
                    expected_states=frozenset({"ROTATING"}),
                    target_state="AUTH_REQUIRED",
                    bump_version=True,
                )
                return CredentialStatus(
                    available=False,
                    status="AUTH_REQUIRED",
                    credential_ref=meta.credential_ref,
                    reason_code="NO_REFRESH_TOKEN",
                )
            try:
                result = await refresh_fn(material.refresh_token_value())
            except CredentialAccessError as exc:
                self.store.cas_set_credential_state(
                    scope,
                    credential_ref,
                    expected_version=meta.secret_version,
                    expected_states=frozenset({"ROTATING"}),
                    target_state="ACTIVE",
                    bump_version=False,
                )
                return CredentialStatus(
                    available=False,
                    status="AUTH_REQUIRED",
                    credential_ref=meta.credential_ref,
                    reason_code=exc.code,
                )
            except Exception as exc:
                self.store.cas_set_credential_state(
                    scope,
                    credential_ref,
                    expected_version=meta.secret_version,
                    expected_states=frozenset({"ROTATING"}),
                    target_state="AUTH_REQUIRED",
                    bump_version=True,
                )
                err_code = getattr(exc, "code", None) or "REFRESH_OUTCOME_UNKNOWN"
                return CredentialStatus(
                    available=False,
                    status="UNKNOWN",
                    credential_ref=meta.credential_ref,
                    reason_code=str(err_code),
                )
            if result.uncertain:
                self.store.cas_set_credential_state(
                    scope,
                    credential_ref,
                    expected_version=meta.secret_version,
                    expected_states=frozenset({"ROTATING"}),
                    target_state="AUTH_REQUIRED",
                    bump_version=True,
                )
                return CredentialStatus(
                    available=False,
                    status="UNKNOWN",
                    credential_ref=meta.credential_ref,
                    reason_code=result.error_code or "REFRESH_OUTCOME_UNKNOWN",
                )
            if not result.ok or not result.access_token:
                if result.permanent_revocation:
                    self.revoke(scope, credential_ref)
                    return CredentialStatus(
                        available=False,
                        status="REVOKED",
                        credential_ref=meta.credential_ref,
                        reason_code=result.error_code or "AUTH_REVOKED",
                    )
                if result.pre_send:
                    self.store.cas_set_credential_state(
                        scope,
                        credential_ref,
                        expected_version=meta.secret_version,
                        expected_states=frozenset({"ROTATING"}),
                        target_state="ACTIVE",
                        bump_version=False,
                    )
                    return CredentialStatus(
                        available=False,
                        status="UNAVAILABLE",
                        credential_ref=meta.credential_ref,
                        reason_code=result.error_code or "REFRESH_PRE_SEND_FAILED",
                    )
                self.store.cas_set_credential_state(
                    scope,
                    credential_ref,
                    expected_version=meta.secret_version,
                    expected_states=frozenset({"ROTATING"}),
                    target_state="AUTH_REQUIRED",
                    bump_version=True,
                )
                return CredentialStatus(
                    available=False,
                    status="AUTH_REQUIRED",
                    credential_ref=meta.credential_ref,
                    reason_code=result.error_code or "REFRESH_FAILED",
                )
            next_scopes = result.granted_scopes if result.granted_scopes is not None else meta.granted_scopes
            if not set(next_scopes).issubset(set(meta.granted_scopes)):
                self.store.cas_set_credential_state(
                    scope,
                    credential_ref,
                    expected_version=meta.secret_version,
                    expected_states=frozenset({"ROTATING"}),
                    target_state="AUTH_REQUIRED",
                    bump_version=True,
                )
                raise CredentialAccessError(
                    "EXCESSIVE_OAUTH_SCOPE", "refresh attempted to widen scopes", http_status=403
                )
            new_material = SecretMaterial(
                credential_type=meta.credential_type,
                _access_token=result.access_token,
                _refresh_token=result.refresh_token or material.refresh_token_value(),
                header_name=material.header_name,
                header_prefix=material.header_prefix,
                client_id=material.client_id,
                _client_secret=material.client_secret_value(),
            )
            try:
                rotated = self.rotate(
                    scope,
                    credential_ref,
                    new_material,
                    expected_version=meta.secret_version,
                    granted_scopes=next_scopes,
                    expires_at=result.expires_at,
                )
            except ConnectorError as exc:
                if exc.code == "AUTH_REVOKED":
                    return CredentialStatus(
                        available=False,
                        status="REVOKED",
                        credential_ref=meta.credential_ref,
                        reason_code="AUTH_REVOKED",
                    )
                if exc.code == "CREDENTIAL_VERSION_CONFLICT":
                    latest = self.store.get_sealed_credential(scope, credential_ref)
                    if latest is not None and latest[0].state == "REVOKED":
                        return CredentialStatus(
                            available=False,
                            status="REVOKED",
                            credential_ref=meta.credential_ref,
                            reason_code="AUTH_REVOKED",
                        )
                raise
            return CredentialStatus(
                available=True,
                status="ACTIVE",
                credential_ref=rotated.credential_ref,
                bound_origin=rotated.bound_origin,
                granted_scopes=rotated.granted_scopes,
                secret_version=rotated.secret_version,
                expires_at=rotated.expires_at,
            )

    def store_secret(
        self,
        scope: ConnectorScope,
        *,
        provider_id: str,
        bound_origin: str,
        granted_scopes: tuple[str, ...],
        material: SecretMaterial,
        expires_at: str | None = None,
        credential_ref: str | None = None,
    ) -> CredentialRefMetadata:
        _, _, _, canonical_origin = normalize_origin_parts(
            bound_origin,
            allow_insecure_for_tests=(config.profile() != "production"),
        )
        if not granted_scopes:
            raise CredentialAccessError("INVALID_SCOPE", "granted_scopes must be non-empty", http_status=422)
        cref = credential_ref or f"cred_{uuid7()}"
        ts = utc_now_iso()
        version = 1
        aad = self.crypto.aad_for_credential(
            scope,
            cref,
            provider_id,
            canonical_origin,
            self.crypto.active_key_id,
            version,
        )
        key_version, nonce, ciphertext = self.crypto.seal(material.to_sealed_json(), aad)
        meta = CredentialRefMetadata(
            credential_ref=cref,
            tenant_id=scope.tenant_id,
            owner_user_id=scope.owner_user_id,
            workspace_id=scope.workspace_id,
            provider_id=provider_id,
            credential_type=material.credential_type,
            bound_origin=canonical_origin,
            granted_scopes=tuple(granted_scopes),
            secret_version=version,
            key_version=key_version,
            state="ACTIVE",
            expires_at=expires_at,
            created_at=ts,
            updated_at=ts,
        )
        return self.store.put_sealed_credential(scope, meta, nonce, ciphertext)

    def rotate(
        self,
        scope: ConnectorScope,
        credential_ref: str,
        material: SecretMaterial,
        *,
        expected_version: int,
        granted_scopes: tuple[str, ...] | None = None,
        expires_at: str | None = None,
    ) -> CredentialRefMetadata:
        loaded = self.store.get_sealed_credential(scope, credential_ref)
        if loaded is None:
            raise CredentialAccessError("CREDENTIAL_NOT_FOUND", "credential unavailable", http_status=404)
        old_meta, _, _ = loaded
        next_version = expected_version + 1
        next_scopes = tuple(granted_scopes) if granted_scopes is not None else old_meta.granted_scopes
        aad = self.crypto.aad_for_credential(
            scope,
            old_meta.credential_ref,
            old_meta.provider_id,
            old_meta.bound_origin,
            self.crypto.active_key_id,
            next_version,
        )
        key_version, nonce, ciphertext = self.crypto.seal(material.to_sealed_json(), aad)
        new_meta = old_meta.model_copy(
            update={
                "granted_scopes": next_scopes,
                "secret_version": next_version,
                "key_version": key_version,
                "state": "ACTIVE",
                "expires_at": expires_at if expires_at is not None else old_meta.expires_at,
                "updated_at": utc_now_iso(),
            }
        )
        return self.store.cas_rotate_sealed_credential(
            scope,
            credential_ref,
            expected_version=expected_version,
            new_meta=new_meta,
            sealed_nonce=nonce,
            sealed_ciphertext=ciphertext,
        )

    def rotate_vault_key(self, scope: ConnectorScope, credential_ref: str) -> CredentialRefMetadata:
        """Re-seal an active credential under `crypto.active_key_id` using CAS version bump."""
        loaded = self.store.get_sealed_credential(scope, credential_ref)
        if loaded is None:
            raise CredentialAccessError("CREDENTIAL_NOT_FOUND", "credential unavailable", http_status=404)
        meta, nonce, ct = loaded
        if meta.state == "REVOKED":
            raise CredentialAccessError("AUTH_REVOKED", "cannot rekey revoked credential", http_status=401)
        if nonce is None or ct is None:
            raise CredentialAccessError("AUTH_REQUIRED", "missing credential payload", http_status=401)
        old_aad = self.crypto.aad_for_credential(
            scope,
            meta.credential_ref,
            meta.provider_id,
            meta.bound_origin,
            meta.key_version,
            meta.secret_version,
        )
        material = SecretMaterial.from_sealed_json(self.crypto.unseal(meta.key_version, nonce, ct, old_aad))
        return self.rotate(
            scope,
            credential_ref,
            material,
            expected_version=meta.secret_version,
        )

    def oauth_client_for_credential(self, scope: ConnectorScope, credential_ref: str) -> OAuthClientConfig | None:
        """Internal egress-time lookup for sealed OAuth client_id/client_secret; never exposed to model/logs."""
        loaded = self.store.get_sealed_credential(scope, credential_ref)
        if loaded is None:
            return None
        meta, nonce, ct = loaded
        if meta.state == "REVOKED" or nonce is None or ct is None:
            return None
        aad = self.crypto.aad_for_credential(
            scope,
            meta.credential_ref,
            meta.provider_id,
            meta.bound_origin,
            meta.key_version,
            meta.secret_version,
        )
        mat = SecretMaterial.from_sealed_json(self.crypto.unseal(meta.key_version, nonce, ct, aad))
        if not mat.client_id and not mat.client_secret_value():
            return None
        return OAuthClientConfig(client_id=mat.client_id, _client_secret=mat.client_secret_value())

    def revoke(self, scope: ConnectorScope, credential_ref: str) -> CredentialRefMetadata | None:
        return self.store.revoke_credential_ref(scope, credential_ref)


def create_pkce_s256_pair() -> tuple[str, str]:
    """Generate RFC 7636 PKCE verifier and S256 challenge."""
    verifier = secrets.token_urlsafe(48)
    digest_bytes = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest_bytes).decode("ascii").rstrip("=")
    return verifier, challenge


def verify_pkce_s256(code_verifier: str, expected_challenge: str) -> bool:
    if not code_verifier or not (43 <= len(code_verifier) <= 128):
        return False
    digest_bytes = hashlib.sha256(code_verifier.encode("ascii")).digest()
    actual = base64.urlsafe_b64encode(digest_bytes).decode("ascii").rstrip("=")
    return hmac.compare_digest(actual, expected_challenge)


class OAuthPkceFlowManager:
    """OAuth2 PKCE (S256) flow with strict state binding, redirect allowlist, and minimal scope enforcement."""

    def __init__(
        self,
        store: ConnectorStore,
        crypto: CredentialVaultCrypto,
        broker: CredentialBrokerPort,
        *,
        state_hmac_key: bytes | None = None,
        client_configs: Mapping[str, OAuthClientConfig] | None = None,
        allowed_redirect_uris: Sequence[str] | None = None,
    ) -> None:
        self.store = store
        self.crypto = crypto
        self.broker = broker
        self._client_configs = dict(client_configs or {})
        self._extra_redirect_uris = tuple(
            str(u).strip() for u in (allowed_redirect_uris or ()) if isinstance(u, str) and str(u).strip()
        )
        if state_hmac_key is not None:
            self._state_key = state_hmac_key
        else:
            raw_secret = config.secret("AIAGENT_CONNECTOR_OAUTH_STATE_KEY", required=False)
            if raw_secret is not None:
                raw_hex = raw_secret.reveal().strip()
                try:
                    kb = bytes.fromhex(raw_hex)
                except ValueError as exc:
                    raise CredentialAccessError(
                        "OAUTH_STATE_KEY_UNAVAILABLE",
                        "invalid AIAGENT_CONNECTOR_OAUTH_STATE_KEY",
                        http_status=503,
                    ) from exc
                if len(kb) != 32:
                    raise CredentialAccessError(
                        "OAUTH_STATE_KEY_UNAVAILABLE",
                        "AIAGENT_CONNECTOR_OAUTH_STATE_KEY must be 32 bytes",
                        http_status=503,
                    )
                register_secret(raw_hex)
                self._state_key = kb
            elif config.profile() == "test":
                self._state_key = secrets.token_bytes(32)
            else:
                raise CredentialAccessError(
                    "OAUTH_STATE_KEY_UNAVAILABLE",
                    "AIAGENT_CONNECTOR_OAUTH_STATE_KEY is required outside test profile",
                    http_status=503,
                )

    def resolve_client_config(self, manifest: ConnectorManifest) -> OAuthClientConfig | None:
        cfg = resolve_oauth_client_for_provider(manifest.provider_id, configured=self._client_configs)
        if cfg is not None:
            return cfg
        if manifest.oauth_config is not None and manifest.oauth_config.client_id:
            return OAuthClientConfig(client_id=manifest.oauth_config.client_id)
        return None

    def effective_redirect_uris(self, manifest: ConnectorManifest) -> tuple[str, ...]:
        cfg = manifest.oauth_config
        if cfg is None:
            return ()
        allow_insecure = manifest.allow_insecure_for_tests or cfg.allow_insecure_for_tests
        _, env_global = load_oauth_client_configs_from_env()
        client_cfg = self.resolve_client_config(manifest)
        public_origin_candidates: list[str] = []
        raw_pub = os.environ.get("AIAGENT_PUBLIC_ORIGIN", "").strip().rstrip("/")
        if raw_pub:
            public_origin_candidates.append(f"{raw_pub}/v1/connectors/providers/{manifest.provider_id}/oauth/callback")
        candidates = (
            list(cfg.allowed_redirect_uris)
            + public_origin_candidates
            + list(self._extra_redirect_uris)
            + list(env_global)
            + (list(client_cfg.allowed_redirect_uris) if client_cfg is not None else [])
        )
        out: list[str] = []
        seen: set[str] = set()
        for raw in candidates:
            if not raw or raw in seen:
                continue
            ru = urlsplit(raw)
            if ru.fragment or ru.username or ru.password:
                continue
            try:
                normalize_origin_parts(f"{ru.scheme}://{ru.netloc}", allow_insecure_for_tests=allow_insecure)
            except ConnectorError:
                continue
            seen.add(raw)
            out.append(raw)
        return tuple(out)

    def _state_mac(self, scope: ConnectorScope, provider_id: str, nonce: str) -> str:
        msg = f"{scope.tenant_id}|{scope.owner_user_id}|{scope.workspace_id}|{provider_id}|{nonce}".encode()
        return hmac.new(self._state_key, msg, hashlib.sha256).hexdigest()

    def start_authorization(
        self,
        scope: ConnectorScope,
        *,
        manifest: ConnectorManifest,
        redirect_uri: str,
        requested_scopes: tuple[str, ...],
        ttl_s: int = 300,
    ) -> dict[str, Any]:
        cfg = manifest.oauth_config
        if cfg is None:
            raise CredentialAccessError("OAUTH_NOT_CONFIGURED", "provider does not support OAuth", http_status=400)
        allowed_redirects = self.effective_redirect_uris(manifest)
        if redirect_uri not in allowed_redirects:
            raise CredentialAccessError(
                "INVALID_REDIRECT_URI", "redirect_uri not in manifest allowlist", http_status=400
            )
        if not requested_scopes:
            raise CredentialAccessError("INVALID_SCOPE", "requested_scopes must be non-empty", http_status=400)
        allowed_set = set(cfg.allowed_scopes)
        if not set(requested_scopes).issubset(allowed_set):
            raise CredentialAccessError(
                "EXCESSIVE_SCOPE", "requested_scopes exceed allowlisted minimal scopes", http_status=403
            )

        nonce = secrets.token_urlsafe(24)
        state = f"{nonce}.{self._state_mac(scope, manifest.provider_id, nonce)}"
        state_sha = hashlib.sha256(state.encode("utf-8")).hexdigest()
        verifier, challenge = create_pkce_s256_pair()
        register_secret(verifier)
        aad = self.crypto.aad_for_oauth_verifier(scope, manifest.provider_id, state_sha, self.crypto.active_key_id)
        key_ver, seal_nonce, seal_ct = self.crypto.seal(verifier.encode("ascii"), aad)
        expires_at = (datetime.now(UTC) + timedelta(seconds=ttl_s)).isoformat().replace("+00:00", "Z")
        self.store.save_oauth_state(
            scope,
            state_token_sha256=state_sha,
            provider_id=manifest.provider_id,
            redirect_uri=redirect_uri,
            requested_scopes=tuple(requested_scopes),
            code_challenge=challenge,
            code_challenge_method="S256",
            sealed_verifier_nonce=seal_nonce,
            sealed_verifier_ciphertext=seal_ct,
            key_version=key_ver,
            expires_at=expires_at,
        )
        auth_params: dict[str, str] = {
            "response_type": "code",
            "redirect_uri": redirect_uri,
            "scope": " ".join(requested_scopes),
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        client_cfg = self.resolve_client_config(manifest)
        if client_cfg is not None and client_cfg.client_id:
            auth_params["client_id"] = client_cfg.client_id
        qs = urlencode(auth_params)
        return {
            "providerId": manifest.provider_id,
            "authorizationUrl": f"{cfg.authorization_url}?{qs}",
            "state": state,
            "codeChallengeMethod": "S256",
            "requestedScopes": list(requested_scopes),
            "expiresAt": expires_at,
        }

    async def complete_callback(
        self,
        scope: ConnectorScope,
        *,
        manifest: ConnectorManifest,
        state: str,
        code: str,
        redirect_uri: str,
        returned_scopes: tuple[str, ...] | None = None,
        code_verifier_override: str | None = None,
        exchange_fn: Callable[[str, str, str, str], Awaitable[dict[str, Any]]] | None = None,
    ) -> CredentialRefMetadata:
        cfg = manifest.oauth_config
        if cfg is None:
            raise CredentialAccessError("OAUTH_NOT_CONFIGURED", "provider does not support OAuth", http_status=400)
        allowed_redirects = self.effective_redirect_uris(manifest)
        if redirect_uri not in allowed_redirects:
            raise CredentialAccessError("INVALID_REDIRECT_URI", "redirect_uri not in allowlist", http_status=400)
        if not code or not code.strip():
            raise CredentialAccessError("INVALID_OAUTH_CODE", "authorization code required", http_status=400)
        if "." not in state:
            raise CredentialAccessError("INVALID_OAUTH_STATE", "malformed OAuth state", http_status=400)
        nonce, _, mac = state.partition(".")
        expected_mac = self._state_mac(scope, manifest.provider_id, nonce)
        if not hmac.compare_digest(mac, expected_mac):
            raise CredentialAccessError("INVALID_OAUTH_STATE", "OAuth state binding mismatch", http_status=403)

        state_sha = hashlib.sha256(state.encode("utf-8")).hexdigest()
        consumed = self.store.consume_oauth_state(scope, provider_id=manifest.provider_id, state_token_sha256=state_sha)
        if consumed is None:
            raise CredentialAccessError(
                "INVALID_OAUTH_STATE", "OAuth state unknown, expired, or already used", http_status=400
            )
        if consumed["redirect_uri"] != redirect_uri:
            raise CredentialAccessError(
                "INVALID_REDIRECT_URI", "redirect_uri does not match authorization request", http_status=400
            )

        aad = self.crypto.aad_for_oauth_verifier(scope, manifest.provider_id, state_sha, str(consumed["key_version"]))
        verifier = self.crypto.unseal(
            str(consumed["key_version"]),
            consumed["sealed_verifier_nonce"],
            consumed["sealed_verifier_ciphertext"],
            aad,
        ).decode("ascii")
        if code_verifier_override is not None:
            if not verify_pkce_s256(code_verifier_override, str(consumed["code_challenge"])):
                raise CredentialAccessError("PKCE_VERIFICATION_FAILED", "invalid PKCE code_verifier", http_status=403)
        elif not verify_pkce_s256(verifier, str(consumed["code_challenge"])):
            raise CredentialAccessError("PKCE_VERIFICATION_FAILED", "sealed PKCE challenge mismatch", http_status=403)

        requested_scopes = tuple(consumed["requested_scopes"])
        effective_scopes = tuple(returned_scopes) if returned_scopes is not None else requested_scopes
        if not effective_scopes or not set(effective_scopes).issubset(set(requested_scopes)):
            raise CredentialAccessError(
                "EXCESSIVE_SCOPE", "returned scopes exceed requested minimal scopes", http_status=403
            )

        if exchange_fn is None:
            raise CredentialAccessError(
                "AUTH_REQUIRED",
                "no Sentinel-mediated OAuth token exchange transport configured; refusing to fabricate token",
                http_status=503,
            )

        token_data = await exchange_fn(cfg.token_url, code, redirect_uri, verifier)
        access_token = str(token_data.get("access_token") or "")
        refresh_token = str(token_data.get("refresh_token") or "")
        if not access_token:
            raise CredentialAccessError(
                "AUTH_REQUIRED", "OAuth token exchange yielded no access_token", http_status=401
            )
        token_scopes_raw = token_data.get("scope")
        if isinstance(token_scopes_raw, str) and token_scopes_raw.strip():
            token_scopes = tuple(s for s in token_scopes_raw.split() if s)
            if not set(token_scopes).issubset(set(requested_scopes)):
                raise CredentialAccessError(
                    "EXCESSIVE_SCOPE", "token response scopes exceed requested scopes", http_status=403
                )
            effective_scopes = token_scopes
        expires_in = token_data.get("expires_in")
        expires_at: str | None = None
        if isinstance(expires_in, (int, float)) and expires_in > 0:
            expires_at = (datetime.now(UTC) + timedelta(seconds=float(expires_in))).isoformat().replace("+00:00", "Z")

        client_cfg = self.resolve_client_config(manifest)
        material = SecretMaterial(
            credential_type="oauth2",
            _access_token=access_token,
            _refresh_token=refresh_token,
            client_id=client_cfg.client_id if client_cfg is not None else "",
            _client_secret=client_cfg.client_secret_value() if client_cfg is not None else "",
        )
        return self.broker.store_secret(
            scope,
            provider_id=manifest.provider_id,
            bound_origin=manifest.origin,
            granted_scopes=effective_scopes,
            material=material,
            expires_at=expires_at,
        )
