"""X-P02: PostgreSQL Browser Handoff Bridge connecting XBrowserHandoffService to `agent.browser_sessions`.

Binds `(handoff_id, browser_session_id, tenant_id, owner_id, workspace_id, provider_id, purpose, expires_at)`,
verifies owner/tenant isolation, decrypts AEAD-sealed Playwright `storage_state` using AAD
`browser-storage-v1|{tenant_id}|{owner_id}|{task_id}|{browser_session_id}`, enforces single-use
consumption, and immediately wipes storage & closes the browser session on completion or abort.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import secrets
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from aiagent_core import config
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from aiagent_connectors.x_v2.contracts import (
    XErrorCode,
    XProviderError,
    XProviderId,
    parse_utc_iso,
)

DEFAULT_BRIDGE_HANDOFF_TTL_S = 600.0


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def browser_storage_aad(*, tenant_id: str, owner_id: str, task_id: str, browser_session_id: str) -> bytes:
    """Canonical AAD matching `aiagent_api.app._encrypt_browser_storage_state`."""
    return f"browser-storage-v1|{tenant_id}|{owner_id}|{task_id}|{browser_session_id}".encode()


def _resolve_storage_key(storage_keyring: Any | None, key_id: str | None = None) -> tuple[str, AESGCM]:
    if storage_keyring is not None:
        if hasattr(storage_keyring, "active") and hasattr(storage_keyring, "cipher"):
            kid = key_id or str(storage_keyring.active)
            return kid, storage_keyring.cipher(kid)
        if isinstance(storage_keyring, Mapping):
            if key_id is not None:
                raw_k = storage_keyring.get(key_id)
                if raw_k is None:
                    raise XProviderError(XErrorCode.BLOCKED_POLICY, f"Unknown browser storage key_id {key_id!r}")
                kb = bytes(raw_k) if isinstance(raw_k, (bytes, bytearray)) else bytes.fromhex(str(raw_k).strip())
                return key_id, AESGCM(kb)
            if not storage_keyring:
                raise XProviderError(XErrorCode.BLOCKED_POLICY, "Empty browser storage keyring")
            first_kid, first_val = next(iter(storage_keyring.items()))
            kb = (
                bytes(first_val) if isinstance(first_val, (bytes, bytearray)) else bytes.fromhex(str(first_val).strip())
            )
            return str(first_kid), AESGCM(kb)

    ring_secret = config.secret("AIAGENT_BROWSER_STORAGE_KEYS", required=False)
    if ring_secret is not None:
        doc = json.loads(ring_secret.reveal())
        if isinstance(doc, dict) and isinstance(doc.get("keys"), dict) and doc.get("active"):
            kid = key_id or str(doc["active"])
            raw_hex = doc["keys"].get(kid)
            if raw_hex is None:
                raise XProviderError(XErrorCode.BLOCKED_POLICY, f"Missing browser storage key_id {kid!r}")
            return kid, AESGCM(bytes.fromhex(str(raw_hex).strip()))

    single = config.secret("AIAGENT_BROWSER_STORAGE_KEY", required=False)
    if single is not None:
        kb = bytes.fromhex(single.reveal().strip())
        if len(kb) != 32:
            raise XProviderError(XErrorCode.BLOCKED_POLICY, "Invalid browser storage key length")
        return key_id or "v1", AESGCM(kb)

    raise XProviderError(XErrorCode.BLOCKED_POLICY, "BROWSER_STORAGE_KEY_UNAVAILABLE")


def encrypt_browser_storage_state(
    state_dict: Mapping[str, Any],
    *,
    storage_keyring: Any | None,
    tenant_id: str,
    owner_id: str,
    task_id: str,
    browser_session_id: str,
) -> tuple[bytes, bytes, str, str]:
    """Encrypt Playwright `storage_state` using AES-256-GCM bound to session AAD."""
    key_id, cipher = _resolve_storage_key(storage_keyring)
    plaintext = json.dumps(dict(state_dict), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    aad = browser_storage_aad(
        tenant_id=tenant_id,
        owner_id=owner_id,
        task_id=task_id,
        browser_session_id=browser_session_id,
    )
    nonce = os.urandom(12)
    ciphertext = cipher.encrypt(nonce, plaintext, aad)
    digest = hashlib.sha256(plaintext).hexdigest()
    return nonce, ciphertext, key_id, digest


def decrypt_browser_storage_state(
    *,
    nonce: bytes,
    ciphertext: bytes,
    key_id: str,
    expected_sha256: str,
    storage_keyring: Any | None,
    tenant_id: str,
    owner_id: str,
    task_id: str,
    browser_session_id: str,
) -> dict[str, Any]:
    """Decrypt and integrity-verify Playwright `storage_state` from `agent.browser_sessions`."""
    _, cipher = _resolve_storage_key(storage_keyring, key_id=key_id)
    aad = browser_storage_aad(
        tenant_id=tenant_id,
        owner_id=owner_id,
        task_id=task_id,
        browser_session_id=browser_session_id,
    )
    try:
        plaintext = cipher.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise XProviderError(
            XErrorCode.TENANT_ISOLATION_VIOLATION,
            "Browser storage_state AEAD verification failed",
        ) from exc
    actual_sha = hashlib.sha256(plaintext).hexdigest()
    if not hmac.compare_digest(actual_sha, expected_sha256):
        raise XProviderError(
            XErrorCode.PARSE_ERROR,
            "Browser storage_state SHA-256 integrity mismatch",
        )
    parsed = json.loads(plaintext.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise XProviderError(XErrorCode.PARSE_ERROR, "Decrypted browser storage_state is not a JSON object")
    return parsed


def _is_non_pg_double_error(exc: Exception) -> bool:
    sqlstate = getattr(exc, "sqlstate", None)
    return sqlstate == "42P01" or isinstance(exc, (AttributeError, NotImplementedError, TypeError))


@dataclass(slots=True)
class HandoffBinding:
    """Single-use binding between an X handoff ticket and a PostgreSQL `agent.browser_sessions` row."""

    handoff_id: str
    browser_session_id: str
    tenant_id: str
    owner_id: str
    workspace_id: str
    provider_id: XProviderId
    purpose: str
    task_id: str
    expires_at: str
    consumed: bool = False
    verifying: bool = False
    requested_scope: str = "read"
    session_mode: str = "shared_serialized"
    expected_account_id: str | None = None
    written_permission_attested: bool = False
    user_consent_attested: bool = True
    created_at: str | None = None
    pending_credential_ref: str | None = None
    claim_token: str | None = None
    claim_generation: int = 0
    claim_expires_at: str | None = None


@dataclass(frozen=True, slots=True)
class HandoffClaim:
    """Atomic worker ownership claim acquired on PostgreSQL before handoff verification (R19-02)."""

    handoff_id: str
    claim_token: str
    claim_generation: int
    claim_expires_at: str
    provider_id: XProviderId
    browser_session_id: str


DEFAULT_HANDOFF_CLAIM_TTL_S: float = 120.0


class PostgresBrowserHandoffBridge:
    """Server-side bridge binding X browser handoffs to `agent.browser_sessions` SQL takeover functions."""

    def __init__(
        self,
        *,
        db: Any,
        storage_keyring: Any | None = None,
        handoff_ttl_s: float = DEFAULT_BRIDGE_HANDOFF_TTL_S,
        claim_ttl_s: float = DEFAULT_HANDOFF_CLAIM_TTL_S,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._db = db
        self._storage_keyring = storage_keyring
        self._handoff_ttl_s = handoff_ttl_s
        self._claim_ttl_s = claim_ttl_s
        self._clock = clock
        self._bindings: dict[str, HandoffBinding] = {}
        self._local_lock = threading.RLock()

    @staticmethod
    def _binding_provider_key(handoff_id: str) -> str:
        digest = hashlib.sha256(handoff_id.encode("utf-8")).hexdigest()[:24]
        return f"x-handoff-{digest}"

    @staticmethod
    def _encode_binding_scopes(binding: HandoffBinding, *, phase: str | None = None) -> list[str]:
        eff_phase = phase or ("verifying" if binding.verifying else "pending")
        scopes = [
            f"handoff_id={binding.handoff_id}",
            f"browser_session_id={binding.browser_session_id}",
            f"provider_id={binding.provider_id}",
            f"purpose={binding.purpose}",
            f"task_id={binding.task_id}",
            f"expires_at={binding.expires_at}",
            f"phase={eff_phase}",
            f"requested_scope={binding.requested_scope}",
            f"session_mode={binding.session_mode}",
            f"written_permission_attested={'1' if binding.written_permission_attested else '0'}",
            f"user_consent_attested={'1' if binding.user_consent_attested else '0'}",
        ]
        if binding.created_at:
            scopes.append(f"created_at={binding.created_at}")
        if binding.expected_account_id:
            scopes.append(f"expected_account_id={binding.expected_account_id}")
        if binding.pending_credential_ref:
            scopes.append(f"credential_ref={binding.pending_credential_ref}")
        if binding.claim_token:
            scopes.append(f"claim_token={binding.claim_token}")
        if binding.claim_generation > 0:
            scopes.append(f"claim_generation={binding.claim_generation}")
        if binding.claim_expires_at:
            scopes.append(f"claim_expires_at={binding.claim_expires_at}")
        return scopes

    @staticmethod
    def _decode_binding_row(row: Mapping[str, Any]) -> HandoffBinding | None:
        scopes = row.get("granted_scopes")
        if not isinstance(scopes, (list, tuple)):
            return None
        kv: dict[str, str] = {}
        for item in scopes:
            if isinstance(item, str) and "=" in item:
                k, v = item.split("=", 1)
                kv[k] = v
        if not {"handoff_id", "browser_session_id", "provider_id", "task_id", "expires_at"}.issubset(kv):
            return None
        pid_raw = kv["provider_id"]
        pid: XProviderId = (
            "twscrape" if pid_raw == "twscrape" else ("official_x_api" if pid_raw == "official_x_api" else "twifork")
        )
        return HandoffBinding(
            handoff_id=kv["handoff_id"],
            browser_session_id=kv["browser_session_id"],
            tenant_id=str(row["tenant_id"]),
            owner_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            provider_id=pid,
            purpose=kv.get("purpose", "x_research"),
            task_id=kv["task_id"],
            expires_at=kv["expires_at"],
            consumed=str(row.get("status", "")) != "active",
            verifying=(kv.get("phase") == "verifying"),
            requested_scope=kv.get("requested_scope", "read"),
            session_mode=kv.get("session_mode", "shared_serialized"),
            expected_account_id=kv.get("expected_account_id") or None,
            written_permission_attested=(kv.get("written_permission_attested", "0") == "1"),
            user_consent_attested=(kv.get("user_consent_attested", "1") == "1"),
            created_at=kv.get("created_at") or None,
            pending_credential_ref=kv.get("credential_ref") or None,
            claim_token=kv.get("claim_token") or None,
            claim_generation=int(kv["claim_generation"]) if kv.get("claim_generation", "").isdigit() else 0,
            claim_expires_at=kv.get("claim_expires_at") or None,
        )

    def _persist_binding_in_tx(self, c: Any, binding: HandoffBinding) -> None:
        from aiagent_domain import uuid7

        pkey = self._binding_provider_key(binding.handoff_id)
        scopes = self._encode_binding_scopes(binding)
        c.execute(
            "INSERT INTO agent.connector_connections("
            " tenant_id, id, owner_user_id, workspace_id, provider_id,"
            " credential_ref, credential_type, bound_origin, granted_scopes, status, enabled"
            ") VALUES (%s, %s, %s, %s, %s, NULL, 'none', 'https://x.com', %s, 'active', true)"
            " ON CONFLICT (tenant_id, owner_user_id, workspace_id, provider_id)"
            " DO UPDATE SET granted_scopes=EXCLUDED.granted_scopes, status='active',"
            "  enabled=true, updated_at=now(), version=agent.connector_connections.version + 1",
            (
                binding.tenant_id,
                uuid7(),
                binding.owner_id,
                binding.workspace_id,
                pkey,
                scopes,
            ),
        )

    def _load_binding_in_tx(
        self,
        c: Any,
        handoff_id: str,
        *,
        tenant_id: str,
        for_update: bool = False,
    ) -> tuple[HandoffBinding | None, str | None]:
        pkey = self._binding_provider_key(handoff_id)
        sql = (
            "SELECT id, tenant_id, owner_user_id, workspace_id, granted_scopes, status"
            " FROM agent.connector_connections"
            " WHERE tenant_id=%s AND provider_id=%s" + (" FOR UPDATE" if for_update else "")
        )
        row = c.execute(sql, (tenant_id, pkey)).fetchone()
        if row is None or not isinstance(row, Mapping):
            return None, None
        decoded = self._decode_binding_row(row)
        if decoded is None:
            return None, None
        return decoded, str(row["id"])

    def _get_verified_binding(
        self,
        handoff_id: str,
        *,
        tenant_id: str,
        owner_id: str,
        browser_session_id: str | None = None,
        workspace_id: str | None = None,
    ) -> HandoffBinding:
        binding = self._bindings.get(handoff_id)
        if binding is None:
            try:
                with self._db.tx(tenant=tenant_id) as c:
                    pg_binding, _ = self._load_binding_in_tx(c, handoff_id, tenant_id=tenant_id, for_update=False)
                if pg_binding is not None:
                    binding = pg_binding
            except Exception as exc:
                if not _is_non_pg_double_error(exc):
                    raise
                binding = None
        if binding is None:
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                f"Browser handoff binding {handoff_id!r} not found",
            )
        if binding.tenant_id != tenant_id or binding.owner_id != owner_id:
            raise XProviderError(
                XErrorCode.TENANT_ISOLATION_VIOLATION,
                "Browser handoff binding belongs to a different tenant or owner",
                provider_id=binding.provider_id,
            )
        if workspace_id is not None and binding.workspace_id != workspace_id:
            raise XProviderError(
                XErrorCode.TENANT_ISOLATION_VIOLATION,
                "Browser handoff binding belongs to a different workspace",
                provider_id=binding.provider_id,
            )
        if browser_session_id is not None and binding.browser_session_id != browser_session_id:
            raise XProviderError(
                XErrorCode.TENANT_ISOLATION_VIOLATION,
                "Browser session ID does not match handoff binding",
                provider_id=binding.provider_id,
            )
        if binding.consumed or binding.verifying:
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                f"Browser handoff {handoff_id!r} has already been consumed or is being verified",
                provider_id=binding.provider_id,
            )
        exp_dt = parse_utc_iso(binding.expires_at)
        if exp_dt is None or self._clock() >= exp_dt:
            try:
                self.abort_handoff(
                    handoff_id=handoff_id,
                    tenant_id=tenant_id,
                    owner_id=owner_id,
                    workspace_id=workspace_id,
                )
            except Exception as exc:
                if not _is_non_pg_double_error(exc):
                    raise
                binding.consumed = True
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                f"Browser handoff {handoff_id!r} has expired",
                provider_id=binding.provider_id,
            )
        return binding

    def provision_handoff_browser_session(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        provider_id: XProviderId,
        purpose: str = "chat",
        login_url: str = "https://x.com/i/flow/login",
    ) -> str:
        """Provision a dedicated PostgreSQL `agent.browser_sessions` row via `agent.browser_session_register` (R17-05).

        Allows users to start X account connection without already holding a `browser_session_id`,
        strictly through the formal Browser infrastructure (never accepting raw cookies/passwords from UI).
        """
        from aiagent_domain import uuid7

        task_id = str(uuid7())
        run_id = str(uuid7())
        session_id = str(uuid7())
        with self._db.tx(tenant=tenant_id) as c:
            c.execute(
                "SELECT agent.browser_session_provision_handoff(%s,%s,%s,%s,%s,%s,%s,%s)",
                (tenant_id, owner_id, workspace_id, session_id, task_id, run_id, provider_id, login_url),
            )
        return session_id

    def start_takeover_handoff(
        self,
        *,
        handoff_id: str,
        browser_session_id: str,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        provider_id: XProviderId,
        purpose: str = "x_research",
        reason: str = "X_BROWSER_HANDOFF",
        expires_at: str | None = None,
        requested_scope: str = "read",
        session_mode: str = "shared_serialized",
        expected_account_id: str | None = None,
        written_permission_attested: bool = False,
        user_consent_attested: bool = True,
        created_at: str | None = None,
    ) -> HandoffBinding:
        """Start human takeover on `agent.browser_sessions` and bind it 1-to-1 to `handoff_id`."""
        with self._db.tx(tenant=tenant_id) as c:
            session_row = c.execute(
                "SELECT id, tenant_id, owner_user_id, task_id, state"
                " FROM agent.browser_sessions"
                " WHERE id=%s AND closed_at IS NULL",
                (browser_session_id,),
            ).fetchone()
            if session_row is None:
                raise XProviderError(
                    XErrorCode.LOGIN_REQUIRED,
                    f"Active browser session {browser_session_id!r} not found",
                    provider_id=provider_id,
                )
            if str(session_row["tenant_id"]) != tenant_id or str(session_row["owner_user_id"]) != owner_id:
                raise XProviderError(
                    XErrorCode.TENANT_ISOLATION_VIOLATION,
                    "Browser session belongs to a different tenant or owner",
                    provider_id=provider_id,
                )
            started = c.execute(
                "SELECT generation, goal_revision, lease_epoch, state, mode"
                " FROM agent.browser_session_takeover_start(%s,%s,%s,%s)",
                (tenant_id, browser_session_id, owner_id, reason[:128]),
            ).fetchone()
            if started is None:
                raise XProviderError(
                    XErrorCode.LOGIN_REQUIRED,
                    f"Browser session {browser_session_id!r} cannot enter human takeover",
                    provider_id=provider_id,
                )
            task_id = str(session_row["task_id"])
            resolved_exp = expires_at or _iso_utc(self._clock() + timedelta(seconds=self._handoff_ttl_s))
            binding = HandoffBinding(
                handoff_id=handoff_id,
                browser_session_id=browser_session_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                provider_id=provider_id,
                purpose=purpose,
                task_id=task_id,
                expires_at=resolved_exp,
                consumed=False,
                requested_scope=requested_scope,
                session_mode=session_mode,
                expected_account_id=expected_account_id,
                written_permission_attested=written_permission_attested,
                user_consent_attested=user_consent_attested,
                created_at=created_at or _iso_utc(self._clock()),
            )
            try:
                self._persist_binding_in_tx(c, binding)
            except Exception as exc:
                if not _is_non_pg_double_error(exc):
                    raise

        self._bindings[handoff_id] = binding
        return binding

    def store_takeover_storage_state(
        self,
        *,
        handoff_id: str,
        tenant_id: str,
        owner_id: str,
        storage_state: Mapping[str, Any],
        current_url: str | None = None,
    ) -> None:
        """AEAD-seal `storage_state` and persist via `agent.browser_session_takeover_set_storage`."""
        binding = self._get_verified_binding(handoff_id, tenant_id=tenant_id, owner_id=owner_id)
        nonce, ciphertext, key_id, sha_hex = encrypt_browser_storage_state(
            storage_state,
            storage_keyring=self._storage_keyring,
            tenant_id=binding.tenant_id,
            owner_id=binding.owner_id,
            task_id=binding.task_id,
            browser_session_id=binding.browser_session_id,
        )
        with self._db.tx(tenant=binding.tenant_id) as c:
            row = c.execute(
                "SELECT agent.browser_session_takeover_set_storage(%s,%s,%s,%s,%s,%s,%s,NULL,false,%s) AS ok",
                (
                    binding.tenant_id,
                    binding.browser_session_id,
                    binding.owner_id,
                    nonce,
                    ciphertext,
                    key_id,
                    sha_hex,
                    current_url,
                ),
            ).fetchone()
        if not (row and row.get("ok")):
            raise XProviderError(
                XErrorCode.LOGIN_REQUIRED,
                "Failed to persist encrypted browser takeover storage_state",
                provider_id=binding.provider_id,
            )

    def rehydrate_handoff_session(
        self,
        handoff_id: str,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str = "default",
    ) -> Any | None:
        """Rehydrate an XHandoffSession from durable PostgreSQL binding across API restarts/workers (R16-DUR-01)."""
        from aiagent_connectors.x_v2.auth_lifecycle import X_LOGIN_URL, XHandoffSession
        from aiagent_connectors.x_v2.contracts import XConnectionState

        try:
            with self._db.tx(tenant=tenant_id) as c:
                binding, _ = self._load_binding_in_tx(c, handoff_id, tenant_id=tenant_id, for_update=False)
        except Exception as exc:
            if not _is_non_pg_double_error(exc):
                raise
            binding = self._bindings.get(handoff_id)
        if binding is None:
            return None
        if binding.tenant_id != tenant_id or binding.owner_id != owner_id or binding.workspace_id != workspace_id:
            raise XProviderError(
                XErrorCode.TENANT_ISOLATION_VIOLATION,
                "Browser handoff session belongs to a different tenant/owner/workspace",
                provider_id=binding.provider_id,
            )
        if binding.consumed or binding.verifying:
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                f"Browser handoff {handoff_id!r} has already been consumed or is being verified",
                provider_id=binding.provider_id,
            )
        req_scope = "read_write" if binding.requested_scope == "read_write" else "read"
        sess_mode = (
            "separated_per_provider" if binding.session_mode == "separated_per_provider" else "shared_serialized"
        )
        return XHandoffSession(
            handoff_id=binding.handoff_id,
            tenant_id=binding.tenant_id,
            owner_id=binding.owner_id,
            workspace_id=binding.workspace_id,
            provider_id=binding.provider_id,
            login_url=X_LOGIN_URL,
            state=XConnectionState.WAITING_USER_LOGIN,
            requested_scope=req_scope,  # type: ignore[arg-type]
            session_mode=sess_mode,  # type: ignore[arg-type]
            expected_account_id=binding.expected_account_id,
            browser_session_id=binding.browser_session_id,
            created_at=binding.created_at or binding.expires_at,
            expires_at=binding.expires_at,
            written_permission_attested=binding.written_permission_attested,
            user_consent_attested=binding.user_consent_attested,
        )

    def _claim_and_fetch_sync(
        self,
        handoff_id: str,
        *,
        tenant_id: str,
        owner_id: str,
        browser_session_id: str | None = None,
        workspace_id: str | None = None,
    ) -> tuple[HandoffClaim, dict[str, Any]]:
        deferred_error: XProviderError | None = None
        mark_consumed_local = False
        mark_verifying_local = False
        acquired_claim: HandoffClaim | None = None
        nonce = b""
        ciphertext = b""
        key_id = ""
        sha_hex = ""
        task_id = ""
        binding: HandoffBinding | None = None

        with self._db.tx(tenant=tenant_id) as c:
            pg_binding: HandoffBinding | None = None
            pg_row_id: str | None = None
            try:
                pg_binding, pg_row_id = self._load_binding_in_tx(c, handoff_id, tenant_id=tenant_id, for_update=True)
            except Exception as exc:
                if not _is_non_pg_double_error(exc):
                    raise
                pg_binding, pg_row_id = None, None

            if pg_binding is not None:
                binding = pg_binding
                if binding.tenant_id != tenant_id or binding.owner_id != owner_id:
                    raise XProviderError(
                        XErrorCode.TENANT_ISOLATION_VIOLATION,
                        "Browser handoff binding belongs to a different tenant or owner",
                        provider_id=binding.provider_id,
                    )
                if workspace_id is not None and binding.workspace_id != workspace_id:
                    raise XProviderError(
                        XErrorCode.TENANT_ISOLATION_VIOLATION,
                        "Browser handoff binding belongs to a different workspace",
                        provider_id=binding.provider_id,
                    )
                if browser_session_id is not None and binding.browser_session_id != browser_session_id:
                    raise XProviderError(
                        XErrorCode.TENANT_ISOLATION_VIOLATION,
                        "Browser session ID does not match handoff binding",
                        provider_id=binding.provider_id,
                    )
                if binding.consumed or binding.verifying:
                    raise XProviderError(
                        XErrorCode.AUTH_EXPIRED,
                        f"Browser handoff {handoff_id!r} has already been consumed or is being verified",
                        provider_id=binding.provider_id,
                    )
                exp_dt = parse_utc_iso(binding.expires_at)
                if exp_dt is None or self._clock() >= exp_dt:
                    # Persist revocation AND abort expired browser session cleanly before raising (R16-DUR-02)
                    exp_scopes = self._encode_binding_scopes(binding, phase="expired")
                    c.execute(
                        "UPDATE agent.connector_connections"
                        " SET status='revoked', enabled=false, revoked_at=now(), granted_scopes=%s,"
                        "     updated_at=now(), version=version+1"
                        " WHERE tenant_id=%s AND id=%s",
                        (exp_scopes, tenant_id, pg_row_id),
                    )
                    c.execute(
                        "SELECT agent.browser_session_takeover_abort(%s,%s,%s) AS ok",
                        (binding.tenant_id, binding.browser_session_id, binding.owner_id),
                    ).fetchone()
                    mark_consumed_local = True
                    deferred_error = XProviderError(
                        XErrorCode.AUTH_EXPIRED,
                        f"Browser handoff {handoff_id!r} has expired",
                        provider_id=binding.provider_id,
                    )
                else:
                    # R18-03 / R19-02: Atomically claim handoff ownership under FOR UPDATE while keeping
                    # status='active' so Sentinel authorizes user_session_verify and concurrent/duplicate
                    # requests are rejected without altering the winner's state.
                    now_dt = self._clock()
                    claim_exp_dt = min(exp_dt, now_dt + timedelta(seconds=self._claim_ttl_s))
                    claim_tok = secrets.token_urlsafe(18)
                    claim_gen = binding.claim_generation + 1
                    claim_exp_iso = _iso_utc(claim_exp_dt)
                    binding.verifying = True
                    binding.claim_token = claim_tok
                    binding.claim_generation = claim_gen
                    binding.claim_expires_at = claim_exp_iso
                    verifying_scopes = self._encode_binding_scopes(binding, phase="verifying")
                    c.execute(
                        "UPDATE agent.connector_connections"
                        " SET granted_scopes=%s, updated_at=now(), version=version+1"
                        " WHERE tenant_id=%s AND id=%s",
                        (verifying_scopes, tenant_id, pg_row_id),
                    )
                    acquired_claim = HandoffClaim(
                        handoff_id=binding.handoff_id,
                        claim_token=claim_tok,
                        claim_generation=claim_gen,
                        claim_expires_at=claim_exp_iso,
                        provider_id=binding.provider_id,
                        browser_session_id=binding.browser_session_id,
                    )
                    mark_verifying_local = True
            else:
                with self._local_lock:
                    binding = self._get_verified_binding(
                        handoff_id,
                        tenant_id=tenant_id,
                        owner_id=owner_id,
                        browser_session_id=browser_session_id,
                        workspace_id=workspace_id,
                    )
                    exp_dt_local = parse_utc_iso(binding.expires_at) or (
                        self._clock() + timedelta(seconds=self._claim_ttl_s)
                    )
                    claim_exp_dt = min(exp_dt_local, self._clock() + timedelta(seconds=self._claim_ttl_s))
                    claim_tok = secrets.token_urlsafe(18)
                    claim_gen = binding.claim_generation + 1
                    claim_exp_iso = _iso_utc(claim_exp_dt)
                    binding.verifying = True
                    binding.claim_token = claim_tok
                    binding.claim_generation = claim_gen
                    binding.claim_expires_at = claim_exp_iso
                    acquired_claim = HandoffClaim(
                        handoff_id=binding.handoff_id,
                        claim_token=claim_tok,
                        claim_generation=claim_gen,
                        claim_expires_at=claim_exp_iso,
                        provider_id=binding.provider_id,
                        browser_session_id=binding.browser_session_id,
                    )
                    mark_verifying_local = True

            if deferred_error is None:
                assert binding is not None
                row = c.execute(
                    "SELECT task_id, storage_state_nonce, storage_state_ciphertext,"
                    " storage_state_key_id, storage_state_sha256"
                    " FROM agent.browser_sessions"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND id=%s AND closed_at IS NULL",
                    (binding.tenant_id, binding.owner_id, binding.browser_session_id),
                ).fetchone()
                if row is None or row.get("storage_state_ciphertext") is None:
                    # Commit revocation + abort cleanly before raising (R16-DUR-02 / R18-03)
                    if pg_row_id is not None:
                        fail_scopes = self._encode_binding_scopes(binding, phase="failed")
                        c.execute(
                            "UPDATE agent.connector_connections"
                            " SET status='revoked', enabled=false, revoked_at=now(), granted_scopes=%s,"
                            "     updated_at=now(), version=version+1"
                            " WHERE tenant_id=%s AND id=%s",
                            (fail_scopes, tenant_id, pg_row_id),
                        )
                    c.execute(
                        "SELECT agent.browser_session_takeover_abort(%s,%s,%s) AS ok",
                        (binding.tenant_id, binding.browser_session_id, binding.owner_id),
                    ).fetchone()
                    mark_consumed_local = True
                    mark_verifying_local = False
                    deferred_error = XProviderError(
                        XErrorCode.LOGIN_REQUIRED,
                        "No encrypted browser storage_state found for handoff session",
                        provider_id=binding.provider_id,
                    )
                else:
                    nonce = bytes(row["storage_state_nonce"])
                    ciphertext = bytes(row["storage_state_ciphertext"])
                    key_id = str(row["storage_state_key_id"])
                    sha_hex = str(row["storage_state_sha256"])
                    task_id = str(row["task_id"])

                    # Complete takeover transition, then immediately wipe storage & close session so cookies do not linger.
                    c.execute(
                        "SELECT generation, goal_revision, lease_epoch, state, mode"
                        " FROM agent.browser_session_takeover_complete(%s,%s,%s)",
                        (binding.tenant_id, binding.browser_session_id, binding.owner_id),
                    ).fetchone()
                    c.execute(
                        "SELECT agent.browser_session_takeover_abort(%s,%s,%s) AS ok",
                        (binding.tenant_id, binding.browser_session_id, binding.owner_id),
                    ).fetchone()

        # Transaction committed cleanly! Update local cache and raise any deferred error.
        if mark_consumed_local:
            if binding is not None:
                binding.consumed = True
                binding.verifying = False
            if handoff_id in self._bindings:
                self._bindings[handoff_id].consumed = True
                self._bindings[handoff_id].verifying = False
        elif mark_verifying_local:
            with self._local_lock:
                if binding is not None:
                    binding.verifying = True
                if handoff_id in self._bindings and acquired_claim is not None:
                    self._bindings[handoff_id].verifying = True
                    self._bindings[handoff_id].claim_token = acquired_claim.claim_token
                    self._bindings[handoff_id].claim_generation = acquired_claim.claim_generation
                    self._bindings[handoff_id].claim_expires_at = acquired_claim.claim_expires_at
        if deferred_error is not None:
            raise deferred_error
        assert binding is not None
        assert acquired_claim is not None

        try:
            decrypted = decrypt_browser_storage_state(
                nonce=nonce,
                ciphertext=ciphertext,
                key_id=key_id,
                expected_sha256=sha_hex,
                storage_keyring=self._storage_keyring,
                tenant_id=binding.tenant_id,
                owner_id=binding.owner_id,
                task_id=task_id,
                browser_session_id=binding.browser_session_id,
            )
        except Exception:
            self.finalize_handoff(
                handoff_id=handoff_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                succeeded=False,
                claim_token=acquired_claim.claim_token,
                claim_generation=acquired_claim.claim_generation,
            )
            raise
        return acquired_claim, decrypted

    async def claim_and_fetch_storage_state(
        self,
        handoff_id: str,
        tenant_id: str,
        owner_id: str,
        browser_session_id: str | None = None,
        *,
        workspace_id: str | None = None,
    ) -> tuple[HandoffClaim, dict[str, Any]]:
        """Atomically claim handoff processing ownership on PG and fetch encrypted storage_state (R19-02)."""
        return await asyncio.to_thread(
            self._claim_and_fetch_sync,
            handoff_id,
            tenant_id=tenant_id,
            owner_id=owner_id,
            browser_session_id=browser_session_id,
            workspace_id=workspace_id,
        )

    async def storage_state_fetcher(
        self,
        handoff_id: str,
        tenant_id: str,
        owner_id: str,
        browser_session_id: str | None = None,
        *,
        workspace_id: str | None = None,
    ) -> dict[str, Any]:
        """Async fetcher compatible with `XBrowserHandoffService` and `XAccountLifecycleManager`."""
        _claim, decrypted = await self.claim_and_fetch_storage_state(
            handoff_id,
            tenant_id=tenant_id,
            owner_id=owner_id,
            browser_session_id=browser_session_id,
            workspace_id=workspace_id,
        )
        return decrypted

    def _assert_claim_owner(
        self,
        binding: HandoffBinding,
        *,
        claim_token: str | None,
        claim_generation: int | None,
        check_expiry: bool = True,
    ) -> None:
        """Enforce that caller holds the active, unexpired handoff claim (R19-02)."""
        if not binding.claim_token or not claim_token or not hmac.compare_digest(claim_token, binding.claim_token):
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                f"Caller does not hold active handoff claim for {binding.handoff_id!r}",
                provider_id=binding.provider_id,
            )
        if claim_generation is None or binding.claim_generation < 1 or binding.claim_generation != claim_generation:
            raise XProviderError(
                XErrorCode.AUTH_EXPIRED,
                f"Missing or stale handoff claim generation for {binding.handoff_id!r}",
                provider_id=binding.provider_id,
            )
        if check_expiry:
            if not binding.claim_expires_at:
                raise XProviderError(
                    XErrorCode.AUTH_EXPIRED,
                    f"Handoff claim for {binding.handoff_id!r} is missing claim_expires_at",
                    provider_id=binding.provider_id,
                )
            claim_exp = parse_utc_iso(binding.claim_expires_at)
            if claim_exp is None or self._clock() >= claim_exp:
                raise XProviderError(
                    XErrorCode.AUTH_EXPIRED,
                    f"Handoff claim for {binding.handoff_id!r} has expired",
                    provider_id=binding.provider_id,
                )

    def bind_pending_credential(
        self,
        *,
        handoff_id: str,
        tenant_id: str,
        owner_id: str,
        workspace_id: str | None = None,
        credential_ref: str,
        claim_token: str | None = None,
        claim_generation: int | None = None,
    ) -> None:
        """Bind a pending_verify credential_ref to an active phase=verifying handoff row (R18-03)."""
        with self._db.tx(tenant=tenant_id) as c:
            binding = self._bindings.get(handoff_id)
            pg_row_id: str | None = None
            try:
                pg_binding, pg_row_id = self._load_binding_in_tx(c, handoff_id, tenant_id=tenant_id, for_update=True)
                if pg_binding is not None:
                    binding = pg_binding
            except Exception as exc:
                if not _is_non_pg_double_error(exc):
                    raise
                pg_row_id = None
            if binding is None:
                return
            if (
                binding.tenant_id != tenant_id
                or binding.owner_id != owner_id
                or (workspace_id is not None and binding.workspace_id != workspace_id)
            ):
                raise XProviderError(
                    XErrorCode.TENANT_ISOLATION_VIOLATION,
                    "Cannot bind credential to handoff belonging to another tenant, owner, or workspace",
                    provider_id=binding.provider_id,
                )
            if binding.consumed or not binding.verifying:
                raise XProviderError(
                    XErrorCode.AUTH_EXPIRED,
                    f"Browser handoff {handoff_id!r} has already been consumed, aborted, or not claimed",
                    provider_id=binding.provider_id,
                )
            self._assert_claim_owner(binding, claim_token=claim_token, claim_generation=claim_generation)
            binding.pending_credential_ref = credential_ref
            binding.verifying = True
            if pg_row_id is not None:
                scopes = self._encode_binding_scopes(binding, phase="verifying")
                c.execute(
                    "UPDATE agent.connector_connections"
                    " SET granted_scopes=%s, updated_at=now(), version=version+1"
                    " WHERE tenant_id=%s AND id=%s AND status='active'",
                    (scopes, tenant_id, pg_row_id),
                )
        with self._local_lock:
            if handoff_id in self._bindings:
                self._bindings[handoff_id].pending_credential_ref = credential_ref
                self._bindings[handoff_id].verifying = True

    def finalize_handoff(
        self,
        *,
        handoff_id: str,
        tenant_id: str,
        owner_id: str,
        workspace_id: str | None = None,
        succeeded: bool,
        claim_token: str | None = None,
        claim_generation: int | None = None,
    ) -> bool:
        """Atomically finalize a verifying handoff as completed ('disconnected') or failed ('revoked') (R18-03)."""
        target_status = "disconnected" if succeeded else "revoked"
        target_phase = "completed" if succeeded else "failed"
        with self._db.tx(tenant=tenant_id) as c:
            binding = self._bindings.get(handoff_id)
            pg_row_id: str | None = None
            try:
                pg_binding, pg_row_id = self._load_binding_in_tx(c, handoff_id, tenant_id=tenant_id, for_update=True)
                if pg_binding is not None:
                    binding = pg_binding
            except Exception as exc:
                if not _is_non_pg_double_error(exc):
                    raise
                pg_row_id = None
            if binding is None:
                return False
            if (
                binding.tenant_id != tenant_id
                or binding.owner_id != owner_id
                or (workspace_id is not None and binding.workspace_id != workspace_id)
            ):
                raise XProviderError(
                    XErrorCode.TENANT_ISOLATION_VIOLATION,
                    "Cannot finalize browser handoff belonging to another tenant, owner, or workspace",
                    provider_id=binding.provider_id,
                )
            if succeeded or binding.claim_token is not None:
                # R19-02 / R19-F06: Only the active claim holder may finalize (or fail a claimed handoff).
                # Duplicate requests without the matching claim are rejected without modifying state.
                self._assert_claim_owner(
                    binding,
                    claim_token=claim_token,
                    claim_generation=claim_generation,
                    check_expiry=succeeded,
                )
            if succeeded:
                exp_dt = parse_utc_iso(binding.expires_at)
                if binding.consumed or not binding.verifying or exp_dt is None or self._clock() >= exp_dt:
                    raise XProviderError(
                        XErrorCode.AUTH_EXPIRED,
                        f"Browser handoff {handoff_id!r} cannot be finalized after abort, expiry, or non-verifying state",
                        provider_id=binding.provider_id,
                    )
            elif binding.consumed:
                return False
            binding.consumed = True
            binding.verifying = False
            binding.claim_token = None
            binding.claim_expires_at = None
            if pg_row_id is not None:
                final_scopes = self._encode_binding_scopes(binding, phase=target_phase)
                if succeeded:
                    cur = c.execute(
                        "UPDATE agent.connector_connections"
                        " SET status=%s, enabled=false, granted_scopes=%s, updated_at=now(), version=version+1"
                        " WHERE tenant_id=%s AND id=%s AND status='active'",
                        (target_status, final_scopes, tenant_id, pg_row_id),
                    )
                    if getattr(cur, "rowcount", 1) == 0:
                        raise XProviderError(
                            XErrorCode.AUTH_EXPIRED,
                            f"Browser handoff {handoff_id!r} was aborted before completion",
                            provider_id=binding.provider_id,
                        )
                else:
                    c.execute(
                        "UPDATE agent.connector_connections"
                        " SET status=%s, enabled=false, revoked_at=COALESCE(revoked_at, now()),"
                        "     granted_scopes=%s, updated_at=now(), version=version+1"
                        " WHERE tenant_id=%s AND id=%s",
                        (target_status, final_scopes, tenant_id, pg_row_id),
                    )
        with self._local_lock:
            if handoff_id in self._bindings:
                self._bindings[handoff_id].consumed = True
                self._bindings[handoff_id].verifying = False
                self._bindings[handoff_id].claim_token = None
                self._bindings[handoff_id].claim_expires_at = None
        return True

    def abort_handoff(
        self,
        *,
        handoff_id: str,
        tenant_id: str,
        owner_id: str,
        workspace_id: str | None = None,
        provider_id: XProviderId | None = None,
        browser_session_id: str | None = None,
    ) -> bool:
        """Abort a pending handoff, immediately wiping storage and closing the browser session."""
        with self._db.tx(tenant=tenant_id) as c:
            binding = self._bindings.get(handoff_id)
            pg_row_id: str | None = None
            try:
                pg_binding, pg_row_id = self._load_binding_in_tx(c, handoff_id, tenant_id=tenant_id, for_update=True)
                if pg_binding is not None:
                    binding = pg_binding
            except Exception as exc:
                if not _is_non_pg_double_error(exc):
                    raise
                pg_row_id = None
            if binding is None:
                return False
            if (
                binding.tenant_id != tenant_id
                or binding.owner_id != owner_id
                or (workspace_id is not None and binding.workspace_id != workspace_id)
                or (provider_id is not None and binding.provider_id != provider_id)
                or (browser_session_id is not None and binding.browser_session_id != browser_session_id)
            ):
                raise XProviderError(
                    XErrorCode.TENANT_ISOLATION_VIOLATION,
                    "Cannot abort browser handoff belonging to another tenant, owner, workspace, provider, or browser session",
                    provider_id=binding.provider_id,
                )
            if binding.consumed:
                return False
            binding.consumed = True
            binding.verifying = False
            binding.claim_token = None
            binding.claim_expires_at = None
            if pg_row_id is not None:
                abort_scopes = self._encode_binding_scopes(binding, phase="aborted")
                cur = c.execute(
                    "UPDATE agent.connector_connections"
                    " SET status='revoked', enabled=false, revoked_at=COALESCE(revoked_at, now()),"
                    "     granted_scopes=%s, updated_at=now(), version=version+1"
                    " WHERE tenant_id=%s AND id=%s AND status='active'",
                    (abort_scopes, tenant_id, pg_row_id),
                )
                if getattr(cur, "rowcount", 1) == 0:
                    return False
            row = c.execute(
                "SELECT agent.browser_session_takeover_abort(%s,%s,%s) AS ok",
                (binding.tenant_id, binding.browser_session_id, binding.owner_id),
            ).fetchone()
        with self._local_lock:
            if handoff_id in self._bindings:
                self._bindings[handoff_id].consumed = True
                self._bindings[handoff_id].verifying = False
                self._bindings[handoff_id].claim_token = None
                self._bindings[handoff_id].claim_expires_at = None
        return bool(row and row.get("ok"))
