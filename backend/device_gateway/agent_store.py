"""PostgreSQL-backed device connection store bound to `agent.device_*` (`0033` + `0041`).

Only trusts `public_key` persisted at pairing approval in `agent.device_identities`;
never accepts self-asserted public keys. Updates `online`, `connection_generation`,
and `last_seen_at` in `agent.device_identities` across WSS connect/heartbeat/disconnect.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import uuid
from contextlib import contextmanager
from typing import Any

import psycopg

try:
    from psycopg_pool import ConnectionPool as _ConnectionPool
except ImportError:  # pragma: no cover
    _ConnectionPool = None  # type: ignore[assignment,misc]
from nacl.bindings import crypto_core_ed25519_is_valid_point
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.signing import VerifyKey
from psycopg.rows import dict_row

from .connections import (
    CHALLENGE_TTL_MS,
    HEARTBEAT_DOMAIN,
    INT64_MAX,
    SESSION_TTL_MS,
    Challenge,
    ConnectionChannel,
    ConnectionRejected,
    Session,
    connection_proof_bytes,
)
from .pairing import (
    MAX_FAILURES as PAIRING_MAX_FAILURES,
)
from .pairing import (
    DeviceCode,
    PairingRejected,
    pairing_proof_v2,
    server_binding_digest,
)


def _require_uuid(value: str) -> uuid.UUID:
    try:
        parsed = uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise ConnectionRejected() from exc
    if parsed.int == 0:
        raise ConnectionRejected()
    return parsed


class _DsnPool:
    """Lazy thread-safe psycopg connection pool for standalone DSN usage in device_gateway."""

    def __init__(self, dsn: str, *, name: str) -> None:
        self._dsn = dsn
        self._name = name
        self._lock = threading.Lock()
        self._pool: Any = None

    @contextmanager
    def connection(self) -> Any:
        if _ConnectionPool is None:
            with psycopg.connect(self._dsn, autocommit=True, row_factory=dict_row, connect_timeout=5) as conn:
                yield conn
            return
        pool = self._pool
        if pool is None:
            with self._lock:
                if self._pool is None:
                    self._pool = _ConnectionPool(
                        self._dsn,
                        min_size=1,
                        max_size=4,
                        name=self._name,
                        open=True,
                        kwargs={"autocommit": True, "row_factory": dict_row, "connect_timeout": 5},
                        max_idle=300.0,
                        max_lifetime=3600.0,
                        timeout=10.0,
                    )
                pool = self._pool
        with pool.connection() as conn:
            yield conn

    def close(self) -> None:
        with self._lock:
            if self._pool is not None:
                self._pool.close()
                self._pool = None


class AgentPostgresDeviceStore:
    """Production/integration store connecting `DeviceWss` to `agent.device_*` tables."""

    def __init__(self, dsn_or_db: str | Any, *, restore_incarnation: int = 0) -> None:
        if type(restore_incarnation) is not int or not 0 <= restore_incarnation <= INT64_MAX:
            raise ValueError("invalid restore incarnation")
        if not isinstance(dsn_or_db, str) and not hasattr(dsn_or_db, "tx"):
            raise ValueError("dsn_or_db must be a DSN string or Database instance")
        mixed_order = bytes([0x95]) + bytes([0x99]) * 31
        if crypto_core_ed25519_is_valid_point(bytes(32)) or crypto_core_ed25519_is_valid_point(mixed_order):
            raise RuntimeError("UNSAFE_ED25519_BACKEND")
        self._dsn = dsn_or_db if isinstance(dsn_or_db, str) else None
        self._db = None if isinstance(dsn_or_db, str) else dsn_or_db
        self._dsn_pool = _DsnPool(self._dsn, name="device_gateway_store") if self._dsn is not None else None
        self._restore = restore_incarnation

    def close(self) -> None:
        if self._dsn_pool is not None:
            self._dsn_pool.close()

    def __enter__(self) -> Any:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    @contextmanager
    def _tx(self, tenant: str, owner: str) -> Any:
        _require_uuid(tenant)
        _require_uuid(owner)
        if self._db is not None:
            with self._db.tx() as conn:
                conn.execute(
                    "SELECT set_config('lock_timeout', '2s', true), "
                    "set_config('statement_timeout', '5s', true), "
                    "set_config('aiagent.tenant_id', %s, true), "
                    "set_config('aiagent.owner_id', %s, true)",
                    (tenant, owner),
                )
                yield conn
        else:
            assert self._dsn_pool is not None
            with (
                self._dsn_pool.connection() as conn,
                conn.transaction(),
            ):
                conn.execute(
                    "SELECT set_config('lock_timeout', '2s', true), "
                    "set_config('statement_timeout', '5s', true), "
                    "set_config('aiagent.tenant_id', %s, true), "
                    "set_config('aiagent.owner_id', %s, true)",
                    (tenant, owner),
                )
                yield conn

    @staticmethod
    def _now_ms(conn: Any) -> int:
        row = conn.execute("SELECT floor(extract(epoch from clock_timestamp()) * 1000)::bigint AS n").fetchone()
        return int(row["n"])

    def challenge(
        self, tenant_hint: str, owner_hint: str, identity_id: uuid.UUID, channel: ConnectionChannel
    ) -> Challenge:
        if not channel._bind(tenant_hint, owner_hint, identity_id):
            raise ConnectionRejected()
        if not channel._consume_challenge_budget():
            raise ConnectionRejected()
        result: Challenge | None = None
        with self._tx(tenant_hint, owner_hint) as conn:
            identity = conn.execute(
                "SELECT * FROM agent.device_identities WHERE tenant_id=%s AND owner_user_id=%s AND id=%s FOR UPDATE",
                (tenant_hint, owner_hint, str(identity_id)),
            ).fetchone()
            if identity is not None and (identity["revoked"] or identity["emergency_stopped"]):
                conn.execute(
                    "UPDATE agent.device_connection_sessions SET valid=false, updated_at=now()"
                    " WHERE tenant_id=%s AND identity_id=%s AND valid=true",
                    (tenant_hint, str(identity_id)),
                )
            elif identity is not None:
                conn.execute(
                    "UPDATE agent.device_connection_sessions SET valid=false, updated_at=now()"
                    " WHERE tenant_id=%s AND identity_id=%s AND valid=true"
                    " AND (restore_incarnation <> %s OR revocation_generation <> %s)",
                    (
                        tenant_hint,
                        str(identity_id),
                        identity["authority_incarnation"],
                        identity["revocation_generation"],
                    ),
                )
            now = self._now_ms(conn)
            pub = bytes(identity["public_key"]) if identity is not None and identity["public_key"] is not None else b""
            bind = (
                bytes(identity["binding_digest"])
                if identity is not None and identity["binding_digest"] is not None
                else b""
            )
            if (
                identity is not None
                and channel._active(tenant_hint, owner_hint, identity_id)
                and not identity["revoked"]
                and not identity["emergency_stopped"]
                and len(pub) == 32
                and len(bind) == 32
                and crypto_core_ed25519_is_valid_point(pub)
                and int(identity["connection_generation"]) < INT64_MAX
                and int(identity["authority_incarnation"]) <= self._restore
            ):
                next_generation = int(identity["connection_generation"]) + 1
                pending = conn.execute(
                    "SELECT * FROM agent.device_connection_challenges"
                    " WHERE tenant_id=%s AND identity_id=%s AND channel_digest=%s FOR UPDATE",
                    (tenant_hint, str(identity_id), channel._digest),
                ).fetchone()
                if pending is not None and int(pending["issued_ms"]) > now:
                    result = None
                elif (
                    pending is not None
                    and not pending["used"]
                    and int(pending["expires_ms"]) > now
                    and int(pending["generation"]) == next_generation
                    and hmac.compare_digest(bytes(pending["channel_digest"]), channel._digest)
                    and int(pending["restore_incarnation"]) == self._restore
                    and int(pending["revocation_generation"]) == int(identity["revocation_generation"])
                ):
                    result = Challenge(
                        bytes(pending["nonce"]),
                        bytes(pending["channel_digest"]),
                        int(pending["generation"]),
                        int(pending["issued_ms"]),
                        int(pending["expires_ms"]),
                    )
                else:
                    conn.execute(
                        "DELETE FROM agent.device_connection_challenges"
                        " WHERE tenant_id=%s AND identity_id=%s AND expires_ms<=%s",
                        (tenant_hint, str(identity_id), now),
                    )
                    count = int(
                        conn.execute(
                            "SELECT count(*) AS n FROM agent.device_connection_challenges"
                            " WHERE tenant_id=%s AND identity_id=%s",
                            (tenant_hint, str(identity_id)),
                        ).fetchone()["n"]
                    )
                    if pending is None and count >= 64:
                        result = channel._overflow(
                            next_generation, self._restore, int(identity["revocation_generation"]), now
                        )
                        if result is None:
                            raise ConnectionRejected()
                        return result
                    nonce = secrets.token_bytes(32)
                    conn.execute(
                        "INSERT INTO agent.device_connection_challenges"
                        " (tenant_id, owner_user_id, identity_id, nonce, channel_digest, generation,"
                        "  issued_ms, expires_ms, restore_incarnation, revocation_generation, used)"
                        " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,false)"
                        " ON CONFLICT (tenant_id, identity_id, channel_digest) DO UPDATE SET"
                        "  nonce=excluded.nonce, generation=excluded.generation, channel_digest=excluded.channel_digest,"
                        "  issued_ms=excluded.issued_ms, expires_ms=excluded.expires_ms,"
                        "  restore_incarnation=excluded.restore_incarnation,"
                        "  revocation_generation=excluded.revocation_generation, used=false",
                        (
                            tenant_hint,
                            owner_hint,
                            str(identity_id),
                            nonce,
                            channel._digest,
                            next_generation,
                            now,
                            now + CHALLENGE_TTL_MS,
                            self._restore,
                            int(identity["revocation_generation"]),
                        ),
                    )
                    result = Challenge(nonce, channel._digest, next_generation, now, now + CHALLENGE_TTL_MS)
        if result is None:
            raise ConnectionRejected()
        return result

    def authenticate(
        self, tenant_hint: str, owner_hint: str, identity_id: uuid.UUID, channel: ConnectionChannel, signature: bytes
    ) -> Session:
        result: Session | None = None
        with self._tx(tenant_hint, owner_hint) as conn:
            identity = conn.execute(
                "SELECT * FROM agent.device_identities WHERE tenant_id=%s AND owner_user_id=%s AND id=%s FOR UPDATE",
                (tenant_hint, owner_hint, str(identity_id)),
            ).fetchone()
            challenge = conn.execute(
                "SELECT * FROM agent.device_connection_challenges"
                " WHERE tenant_id=%s AND identity_id=%s AND channel_digest=%s FOR UPDATE",
                (tenant_hint, str(identity_id), channel._digest),
            ).fetchone()
            if challenge is None:
                overflow = channel._get_overflow()
                if overflow is not None:
                    pending, restore, revocation = overflow
                    challenge = {
                        "nonce": pending.nonce,
                        "channel_digest": pending.channel_digest,
                        "generation": pending.generation,
                        "issued_ms": pending.issued_ms,
                        "expires_ms": pending.expires_ms,
                        "restore_incarnation": restore,
                        "revocation_generation": revocation,
                        "used": False,
                    }
            now = self._now_ms(conn)
            if (
                identity is not None
                and channel._active(tenant_hint, owner_hint, identity_id)
                and challenge is not None
                and not identity["revoked"]
                and not identity["emergency_stopped"]
                and int(identity["authority_incarnation"]) <= self._restore
                and not challenge["used"]
                and int(challenge["issued_ms"]) <= now
                and int(challenge["expires_ms"]) > now
                and int(challenge["generation"]) == int(identity["connection_generation"]) + 1
                and int(challenge["restore_incarnation"]) == self._restore
                and int(challenge["revocation_generation"]) == int(identity["revocation_generation"])
                and hmac.compare_digest(bytes(challenge["channel_digest"]), channel._digest)
            ):
                try:
                    if not isinstance(signature, bytes) or len(signature) != 64:
                        raise ConnectionRejected()
                    if identity["public_key"] is None or identity["binding_digest"] is None:
                        raise ConnectionRejected()
                    public = bytes(identity["public_key"])
                    binding = bytes(identity["binding_digest"])
                    if len(public) != 32 or len(binding) != 32 or not crypto_core_ed25519_is_valid_point(public):
                        raise ConnectionRejected()
                    message = connection_proof_bytes(
                        binding,
                        public,
                        bytes(challenge["nonce"]),
                        bytes(challenge["channel_digest"]),
                        int(challenge["generation"]),
                        int(challenge["issued_ms"]),
                        int(challenge["expires_ms"]),
                    )
                    VerifyKey(public).verify(message, signature)
                except (ValueError, BadSignatureError, CryptoError, ConnectionRejected):
                    pass
                else:
                    token = secrets.token_bytes(32)
                    conn.execute(
                        "DELETE FROM agent.device_connection_challenges WHERE tenant_id=%s AND identity_id=%s",
                        (tenant_hint, str(identity_id)),
                    )
                    conn.execute(
                        "UPDATE agent.device_identities"
                        " SET connection_generation=%s, authority_incarnation=%s,"
                        "     online=true, last_seen_at=now(), updated_at=now()"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND id=%s",
                        (int(challenge["generation"]), self._restore, tenant_hint, owner_hint, str(identity_id)),
                    )
                    conn.execute(
                        "INSERT INTO agent.device_connection_sessions"
                        " (tenant_id, owner_user_id, identity_id, generation, token_digest, channel_digest,"
                        "  expires_ms, last_heartbeat_ms, restore_incarnation, revocation_generation, valid)"
                        " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,true)"
                        " ON CONFLICT (tenant_id, identity_id) DO UPDATE SET"
                        "  generation=excluded.generation, token_digest=excluded.token_digest,"
                        "  channel_digest=excluded.channel_digest, expires_ms=excluded.expires_ms,"
                        "  last_heartbeat_ms=excluded.last_heartbeat_ms, heartbeat_sequence=0,"
                        "  restore_incarnation=excluded.restore_incarnation,"
                        "  revocation_generation=excluded.revocation_generation, valid=true, updated_at=now()",
                        (
                            tenant_hint,
                            owner_hint,
                            str(identity_id),
                            int(challenge["generation"]),
                            hashlib.sha256(token).digest(),
                            channel._digest,
                            now + SESSION_TTL_MS,
                            now,
                            self._restore,
                            int(identity["revocation_generation"]),
                        ),
                    )
                    result = Session(token, int(challenge["generation"]), now + SESSION_TTL_MS)
        if result is None:
            raise ConnectionRejected()
        channel._clear_overflow()
        return result

    def signed_heartbeat(
        self,
        tenant: str,
        owner: str,
        identity_id: uuid.UUID,
        channel: ConnectionChannel,
        generation: int,
        token: bytes,
        sequence: int,
        signature: bytes,
    ) -> None:
        accepted = False
        with self._tx(tenant, owner) as conn:
            row = conn.execute(
                "SELECT i.revoked, i.emergency_stopped, i.revocation_generation AS current_revocation,"
                " i.connection_generation, i.authority_incarnation, i.public_key, i.binding_digest, s.*"
                " FROM agent.device_identities i"
                " JOIN agent.device_connection_sessions s"
                "  ON (i.tenant_id, i.owner_user_id, i.id) = (s.tenant_id, s.owner_user_id, s.identity_id)"
                " WHERE i.tenant_id=%s AND i.owner_user_id=%s AND i.id=%s FOR UPDATE OF i, s",
                (tenant, owner, str(identity_id)),
            ).fetchone()
            now = self._now_ms(conn)
            if (
                row is not None
                and channel._active(tenant, owner, identity_id)
                and type(generation) is int
                and type(sequence) is int
                and 0 < generation <= INT64_MAX
                and 0 < sequence <= INT64_MAX
                and isinstance(token, bytes)
                and len(token) == 32
                and isinstance(signature, bytes)
                and len(signature) == 64
                and row["valid"]
                and not row["revoked"]
                and not row["emergency_stopped"]
                and int(row["authority_incarnation"]) == self._restore
                and int(row["last_heartbeat_ms"]) <= now < int(row["expires_ms"])
                and int(row["generation"]) == generation == int(row["connection_generation"])
                and sequence == int(row["heartbeat_sequence"]) + 1
                and int(row["restore_incarnation"]) == self._restore
                and int(row["revocation_generation"]) == int(row["current_revocation"])
                and hmac.compare_digest(bytes(row["channel_digest"]), channel._digest)
                and hmac.compare_digest(hashlib.sha256(token).digest(), bytes(row["token_digest"]))
                and row["public_key"] is not None
                and row["binding_digest"] is not None
            ):
                pub = bytes(row["public_key"])
                bind = bytes(row["binding_digest"])
                message = (
                    HEARTBEAT_DOMAIN
                    + bind
                    + pub
                    + channel._digest
                    + generation.to_bytes(8, "big")
                    + sequence.to_bytes(8, "big")
                )
                try:
                    if len(pub) != 32 or not crypto_core_ed25519_is_valid_point(pub):
                        raise ConnectionRejected()
                    VerifyKey(pub).verify(message, signature)
                except (ValueError, BadSignatureError, CryptoError, ConnectionRejected):
                    pass
                else:
                    conn.execute(
                        "UPDATE agent.device_connection_sessions"
                        " SET last_heartbeat_ms=%s, heartbeat_sequence=%s, updated_at=now()"
                        " WHERE tenant_id=%s AND identity_id=%s",
                        (now, sequence, tenant, str(identity_id)),
                    )
                    conn.execute(
                        "UPDATE agent.device_identities"
                        " SET online=true,"
                        "     presence_lease_expires_at=now() + make_interval(secs => 120),"
                        "     last_seen_at=now(),"
                        "     updated_at=now()"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND id=%s",
                        (tenant, owner, str(identity_id)),
                    )
                    accepted = True
            elif row is not None and (
                row["revoked"]
                or row["emergency_stopped"]
                or int(row["restore_incarnation"]) != int(row["authority_incarnation"])
                or int(row["revocation_generation"]) != int(row["current_revocation"])
            ):
                conn.execute(
                    "UPDATE agent.device_connection_sessions SET valid=false, updated_at=now()"
                    " WHERE tenant_id=%s AND identity_id=%s AND valid=true",
                    (tenant, str(identity_id)),
                )
        if not accepted:
            raise ConnectionRejected()

    def persist_capabilities(
        self,
        tenant: str,
        owner: str,
        device_id: str,
        *,
        revision: int,
        capabilities: list[str],
        lease_ttl_s: int = 120,
        connection_generation: int | None = None,
        restore_incarnation: int | None = None,
        device_claim_epoch: int | None = None,
        revocation_generation: int | None = None,
    ) -> bool:
        """Persist live WSS CAPABILITY_UPDATE with epoch fencing and same-revision conflict detection."""
        clean_caps = sorted({str(c).strip() for c in capabilities if str(c).strip()})
        cap_digest = hashlib.sha256(
            json.dumps({"capabilities": clean_caps}, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        with self._tx(tenant, owner) as conn:
            row = conn.execute(
                "SELECT di.id, di.revoked, di.emergency_stopped, di.capability_revision,"
                "       di.capability_digest, di.connection_generation, di.device_claim_epoch,"
                "       di.revocation_generation, di.authority_incarnation"
                " FROM agent.device_identities di"
                " WHERE di.tenant_id=%s AND di.owner_user_id=%s AND di.device_id=%s FOR UPDATE",
                (tenant, owner, device_id),
            ).fetchone()
            if row is None or row["revoked"] or row["emergency_stopped"]:
                return False
            if connection_generation is not None and int(connection_generation) != int(row["connection_generation"]):
                return False
            if device_claim_epoch is not None and int(device_claim_epoch) != int(row["device_claim_epoch"]):
                return False
            if revocation_generation is not None and int(revocation_generation) != int(row["revocation_generation"]):
                return False
            if (
                restore_incarnation is not None
                and row["authority_incarnation"] is not None
                and int(restore_incarnation) != int(row["authority_incarnation"])
            ):
                return False
            cur_rev = int(row["capability_revision"])
            if int(revision) < cur_rev:
                return False
            if int(revision) == cur_rev:
                existing_digest = row.get("capability_digest")
                if existing_digest is not None and str(existing_digest) != cap_digest:
                    return False
                # Identical content for same revision -> idempotent refresh of presence lease
            conn.execute(
                "UPDATE agent.device_identities"
                " SET advertised_capabilities=%s,"
                "     capability_revision=%s,"
                "     capability_digest=%s,"
                "     presence_lease_expires_at=now() + make_interval(secs => %s),"
                "     online=true,"
                "     last_seen_at=now(),"
                "     updated_at=now()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s",
                (
                    clean_caps,
                    int(revision),
                    cap_digest,
                    max(1, min(int(lease_ttl_s), 3600)),
                    tenant,
                    owner,
                    device_id,
                ),
            )
        return True

    def disconnect(self, tenant_hint: str, owner_hint: str, identity_id: uuid.UUID, channel: ConnectionChannel) -> None:
        if not channel._close(tenant_hint, owner_hint, identity_id):
            raise ConnectionRejected()
        with self._tx(tenant_hint, owner_hint) as conn:
            identity = conn.execute(
                "SELECT id FROM agent.device_identities WHERE tenant_id=%s AND owner_user_id=%s AND id=%s FOR UPDATE",
                (tenant_hint, owner_hint, str(identity_id)),
            ).fetchone()
            if identity is None:
                return
            conn.execute(
                "UPDATE agent.device_connection_sessions SET valid=false, updated_at=now()"
                " WHERE tenant_id=%s AND identity_id=%s AND channel_digest=%s",
                (tenant_hint, str(identity_id), channel._digest),
            )
            conn.execute(
                "DELETE FROM agent.device_connection_challenges"
                " WHERE tenant_id=%s AND identity_id=%s AND channel_digest=%s",
                (tenant_hint, str(identity_id), channel._digest),
            )
            active = conn.execute(
                "SELECT 1 FROM agent.device_connection_sessions"
                " WHERE tenant_id=%s AND identity_id=%s AND valid=true LIMIT 1",
                (tenant_hint, str(identity_id)),
            ).fetchone()
            if active is None:
                conn.execute(
                    "UPDATE agent.device_identities SET online=false, updated_at=now()"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND id=%s",
                    (tenant_hint, owner_hint, str(identity_id)),
                )

    def device_id_for_identity(self, tenant: str, owner: str, identity_id: uuid.UUID) -> uuid.UUID | None:
        with self._tx(tenant, owner) as conn:
            row = conn.execute(
                "SELECT device_id FROM agent.device_identities WHERE tenant_id=%s AND owner_user_id=%s AND id=%s",
                (tenant, owner, str(identity_id)),
            ).fetchone()
            if row is None:
                return None
            raw = row["device_id"]
            return raw if isinstance(raw, uuid.UUID) else uuid.UUID(str(raw))

    def public_key_for_identity(self, tenant: str, owner: str, identity_id: uuid.UUID) -> bytes | None:
        """Return only the Ed25519 public key persisted in `agent.device_identities` at pairing approval."""
        with self._tx(tenant, owner) as conn:
            row = conn.execute(
                "SELECT public_key, revoked, emergency_stopped FROM agent.device_identities"
                " WHERE tenant_id=%s AND owner_user_id=%s AND id=%s",
                (tenant, owner, str(identity_id)),
            ).fetchone()
            if row is None or row["revoked"] or row["emergency_stopped"] or row["public_key"] is None:
                return None
            pub = bytes(row["public_key"])
            if len(pub) != 32 or not crypto_core_ed25519_is_valid_point(pub):
                return None
            return pub


class AgentPostgresPairingBridge:
    """Production PostgreSQL pairing bridge unifying API Pairing (`agent.device_pairing_requests`)
    and Device Gateway WSS Pairing (`/v1/device/pair`: ATTACH -> CODE -> API approve -> CONSUME -> PAIRED).
    """

    def __init__(self, dsn_or_db: str | Any) -> None:
        if not isinstance(dsn_or_db, str) and not hasattr(dsn_or_db, "tx"):
            raise ValueError("dsn_or_db must be a DSN string or Database instance")
        mixed_order = bytes([0x95]) + bytes([0x99]) * 31
        if crypto_core_ed25519_is_valid_point(bytes(32)) or crypto_core_ed25519_is_valid_point(mixed_order):
            raise RuntimeError("UNSAFE_ED25519_BACKEND")
        self._dsn = dsn_or_db if isinstance(dsn_or_db, str) else None
        self._db = None if isinstance(dsn_or_db, str) else dsn_or_db
        self._dsn_pool = _DsnPool(self._dsn, name="device_gateway_pairing") if self._dsn is not None else None

    def close(self) -> None:
        if self._dsn_pool is not None:
            self._dsn_pool.close()

    def __enter__(self) -> Any:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    @contextmanager
    def _tx(self, tenant: str, owner: str) -> Any:
        try:
            _require_uuid(tenant)
            _require_uuid(owner)
        except ConnectionRejected as exc:
            raise PairingRejected() from exc
        if self._db is not None:
            with self._db.tx() as conn:
                conn.execute(
                    "SELECT set_config('lock_timeout', '2s', true), "
                    "set_config('statement_timeout', '5s', true), "
                    "set_config('aiagent.tenant_id', %s, true), "
                    "set_config('aiagent.owner_id', %s, true)",
                    (tenant, owner),
                )
                yield conn
        else:
            assert self._dsn_pool is not None
            with (
                self._dsn_pool.connection() as conn,
                conn.transaction(),
            ):
                conn.execute(
                    "SELECT set_config('lock_timeout', '2s', true), "
                    "set_config('statement_timeout', '5s', true), "
                    "set_config('aiagent.tenant_id', %s, true), "
                    "set_config('aiagent.owner_id', %s, true)",
                    (tenant, owner),
                )
                yield conn

    def attach(
        self,
        tenant: str,
        owner: str,
        request_id: uuid.UUID,
        token: bytes,
        public_key: bytes,
        binding_digest: bytes,
        signature: bytes,
        local_commitment: bytes,
    ) -> DeviceCode:
        if (
            not isinstance(request_id, uuid.UUID)
            or request_id.int == 0
            or not all(
                isinstance(v, bytes) and len(v) == 32 for v in (token, public_key, binding_digest, local_commitment)
            )
            or not isinstance(signature, bytes)
            or len(signature) != 64
        ):
            raise PairingRejected()
        token_digest = hashlib.sha256(token).digest()
        code = f"{secrets.randbelow(100_000_000):08d}"
        code_digest = hashlib.sha256(code.encode("utf-8")).digest()
        rejected = False

        with self._tx(tenant, owner) as conn:
            row = conn.execute(
                "SELECT id, identity_id, device_id, origin, token_digest, nonce, state, failures,"
                " issued_at, expires_at, expires_at <= clock_timestamp() AS expired"
                " FROM agent.device_pairing_requests"
                " WHERE tenant_id=%s AND owner_user_id=%s AND id=%s FOR UPDATE",
                (tenant, owner, str(request_id)),
            ).fetchone()
            if (
                row is None
                or row["state"] == "LOCKED"
                or int(row["failures"]) >= PAIRING_MAX_FAILURES
                or row["expired"]
                or row["state"] != "WAITING_DEVICE"
            ):
                raise PairingRejected()

            def _record_failure() -> None:
                nonlocal rejected
                next_failures = min(int(row["failures"]) + 1, PAIRING_MAX_FAILURES)
                next_state = "LOCKED" if next_failures >= PAIRING_MAX_FAILURES else str(row["state"])
                conn.execute(
                    "UPDATE agent.device_pairing_requests SET failures=%s, state=%s WHERE tenant_id=%s AND id=%s",
                    (next_failures, next_state, tenant, str(request_id)),
                )
                rejected = True

            if not hmac.compare_digest(
                bytes(row["token_digest"]), token_digest
            ) or not crypto_core_ed25519_is_valid_point(public_key):
                _record_failure()
            else:
                try:
                    expected_binding = server_binding_digest(
                        local_commitment,
                        tenant,
                        owner,
                        str(row["identity_id"]),
                        str(row["device_id"]),
                        str(row["origin"]),
                        0,
                    )
                    binding_ok = hmac.compare_digest(binding_digest, expected_binding)
                except PairingRejected:
                    binding_ok = False
                if not binding_ok:
                    _record_failure()
                else:
                    expires_ms = int(row["expires_at"].timestamp() * 1000)
                    issued_ms = int(row["issued_at"].timestamp() * 1000)
                    if expires_ms - issued_ms > 120_000:
                        issued_ms = expires_ms - 120_000
                    try:
                        proof = pairing_proof_v2(
                            request_id,
                            binding_digest,
                            public_key,
                            bytes(row["nonce"]),
                            issued_ms,
                            expires_ms,
                            tenant,
                            owner,
                            str(row["identity_id"]),
                            str(row["device_id"]),
                            str(row["origin"]),
                            0,
                        )
                        VerifyKey(public_key).verify(proof, signature)
                    except (PairingRejected, ValueError, BadSignatureError, CryptoError):
                        _record_failure()
                    else:
                        conn.execute(
                            "UPDATE agent.device_pairing_requests"
                            " SET public_key=%s, binding_digest=%s, verification_code_digest=%s,"
                            "     state='WAITING_APPROVAL'"
                            " WHERE tenant_id=%s AND id=%s",
                            (public_key, binding_digest, code_digest, tenant, str(request_id)),
                        )

        if rejected:
            raise PairingRejected()
        return DeviceCode(
            code=code,
            public_key_sha256=hashlib.sha256(public_key).hexdigest(),
            binding_digest=binding_digest,
        )

    def consume(self, tenant: str, owner: str, request_id: uuid.UUID, token: bytes) -> tuple[uuid.UUID, uuid.UUID]:
        if (
            not isinstance(request_id, uuid.UUID)
            or request_id.int == 0
            or not isinstance(token, bytes)
            or len(token) != 32
        ):
            raise PairingRejected()
        token_digest = hashlib.sha256(token).digest()
        result: tuple[uuid.UUID, uuid.UUID] | None = None
        with self._tx(tenant, owner) as conn:
            row = conn.execute(
                "SELECT id, identity_id, device_id, token_digest, public_key, binding_digest, state,"
                " wss_consumed_at, expires_at <= clock_timestamp() AS expired"
                " FROM agent.device_pairing_requests"
                " WHERE tenant_id=%s AND owner_user_id=%s AND id=%s FOR UPDATE",
                (tenant, owner, str(request_id)),
            ).fetchone()
            if (
                row is None
                or row["expired"]
                or row["wss_consumed_at"] is not None
                or row["state"] not in ("APPROVED", "CONSUMED")
                or not hmac.compare_digest(bytes(row["token_digest"]), token_digest)
                or row["public_key"] is None
                or row["binding_digest"] is None
            ):
                raise PairingRejected()

            identity = conn.execute(
                "SELECT id, device_id, public_key, binding_digest, revoked, emergency_stopped"
                " FROM agent.device_identities"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s FOR UPDATE",
                (tenant, owner, str(row["device_id"])),
            ).fetchone()
            if (
                identity is None
                or identity["revoked"]
                or identity["emergency_stopped"]
                or identity["public_key"] is None
                or identity["binding_digest"] is None
                or not hmac.compare_digest(bytes(identity["public_key"]), bytes(row["public_key"]))
                or not hmac.compare_digest(bytes(identity["binding_digest"]), bytes(row["binding_digest"]))
            ):
                raise PairingRejected()

            conn.execute(
                "UPDATE agent.device_pairing_requests"
                " SET state='CONSUMED', consumed_at=COALESCE(consumed_at, now()), wss_consumed_at=now()"
                " WHERE tenant_id=%s AND id=%s",
                (tenant, str(request_id)),
            )
            ident_uuid = identity["id"] if isinstance(identity["id"], uuid.UUID) else uuid.UUID(str(identity["id"]))
            dev_uuid = (
                identity["device_id"]
                if isinstance(identity["device_id"], uuid.UUID)
                else uuid.UUID(str(identity["device_id"]))
            )
            result = (ident_uuid, dev_uuid)
        if result is None:
            raise PairingRejected()
        return result
