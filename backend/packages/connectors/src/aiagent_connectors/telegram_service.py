"""Production bidirectional Telegram Bot API channel service (R3 / R8-01 / R8-03 / R8-04 / R8-05).

Security & durability invariants:
- ALL outbound Telegram Bot API calls route through CanonicalChannelEgress (Sentinel Permit +
  ForwardProxyConnectorTransport) with fixed production origin https://api.telegram.org.
- Real Telegram Bot Update one-time challenge verification (/pair <nonce> <token> or /start <nonce>:<token>)
  proves actual Telegram account ownership; client-supplied telegram_user_id alone is never trusted.
- Strict numeric binding: (bot_ref, tenant_id, owner_user_id, workspace_id, chat_id, telegram_user_id,
  pairing_generation, bot_config_generation). Blocks cross-owner/workspace overwrite on both bot configs
  and pairings. Legacy NULL telegram_user_id pairings fail closed with TELEGRAM_PAIRING_REAUTH_REQUIRED on
  Bot API ingress and in production.
- Durable update inbox lifecycle (RECEIVED / CLAIMED / EXECUTED / REJECTED / RETRY / UNKNOWN) closes the
  crash window between update dedup and command execution. Persists EXECUTED result before Bot API reply;
  reply failure or UNKNOWN egress never double-executes commands or unconditionally resends.
- TelegramPollingWorker connects directly into EventWorkerSupervisor (no extra daemon), enforces webhook/polling
  mutual exclusion, durable lease + generation fencing, contiguous offset advancement (never skipping retryable
  updates), bounded backoff, and immediate stop on pause/revoke/mode change/attestation revocation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from aiagent_core import commands, config
from aiagent_core.commands import CommandError, Scope
from aiagent_core.db import Database
from aiagent_core.logging import redact as redact_secrets
from aiagent_core.logging import register_secret
from aiagent_domain.ids import uuid7
from psycopg.types.json import Jsonb

from .channel_egress import (
    CANONICAL_CHANNEL_ORIGINS,
    CanonicalChannelEgress,
    ChannelEgressError,
    ChannelPermitIssuer,
    validate_channel_base_url,
)

_LOG = logging.getLogger("aiagent.connectors.telegram_service")

DEFAULT_TELEGRAM_API_BASE = CANONICAL_CHANNEL_ORIGINS["telegram_bot"]
_VALID_MODES = frozenset({"webhook", "polling"})
_STALE_CLAIM_SECONDS = 30


class _TxScopedDb:
    """Adapter that runs Database.tx() inside an existing psycopg transaction via SAVEPOINT (R9-01)."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    @contextmanager
    def tx(self, tenant: str | None = None) -> Iterator[Any]:
        with self._conn.transaction():
            if tenant is not None:
                self._conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant,))
            yield self._conn


class TelegramChannelError(Exception):
    def __init__(self, code: str, *, http_status: int = 400, detail: str = "", retryable: bool = False) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.http_status = http_status
        self.detail = detail
        self.retryable = retryable


@dataclass(frozen=True, slots=True)
class TelegramReplyResult:
    attempted: bool
    delivered: bool
    http_status: int | None = None
    error_code: str | None = None
    outcome_unknown: bool = False


def _sha256_str(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _telegram_pairing_secret() -> bytes:
    raw = os.environ.get("AIAGENT_TELEGRAM_PAIRING_SECRET", "").strip()
    if raw:
        return raw.encode("utf-8")
    if config.profile() == "production":
        raise TelegramChannelError("TELEGRAM_PAIRING_SECRET_UNCONFIGURED", http_status=503)
    return b"dev-telegram-pairing-secret"


def _compute_pairing_hmac(tenant_id: str, user_id: str, workspace_id: str, nonce: str) -> str:
    return hmac.new(
        _telegram_pairing_secret(),
        f"{tenant_id}|{user_id}|{workspace_id}|{nonce}".encode(),
        hashlib.sha256,
    ).hexdigest()


def _get_bot_token_ring(*, profile: str | None = None) -> Any:
    from aiagent_event_ingestion.hmac_verify import load_secret_ring_from_env

    return load_secret_ring_from_env(profile=profile or config.profile())


def _encrypt_bot_token(token: str, *, tenant_id: str, bot_ref: str) -> tuple[bytes, bytes, str]:
    register_secret(token)
    ring = _get_bot_token_ring()
    nonce, ct, kid, _ = ring.encrypt_secret(
        token, tenant_id=tenant_id, subscription_id=f"tgbot:{bot_ref}", secret_version=1
    )
    return nonce, ct, kid


def _decrypt_bot_token(
    *,
    nonce: bytes | None,
    ciphertext: bytes | None,
    key_id: str | None,
    tenant_id: str,
    bot_ref: str,
) -> str | None:
    if not nonce or not ciphertext or not key_id:
        return None
    ring = _get_bot_token_ring()
    tok = str(
        ring.decrypt_secret(
            nonce=bytes(nonce),
            ciphertext=bytes(ciphertext),
            key_id=str(key_id),
            tenant_id=tenant_id,
            subscription_id=f"tgbot:{bot_ref}",
            secret_version=1,
        )
    )
    if tok:
        register_secret(tok)
    return tok


def _redact_reply(text: str, *, bot_token: str | None = None) -> str:
    cleaned = redact_secrets(text)
    if bot_token:
        cleaned = cleaned.replace(bot_token, "[REDACTED]")
    return cleaned[:1000]


def _parse_kv_args(tokens: list[str]) -> tuple[list[str], dict[str, str]]:
    positional: list[str] = []
    kv: dict[str, str] = {}
    for tok in tokens:
        if "=" in tok:
            k, v = tok.split("=", 1)
            kv[k.strip().lower()] = v.strip()
        else:
            positional.append(tok)
    return positional, kv


class TelegramChannelService:
    """Durable bidirectional Telegram Bot API service backed by PostgreSQL & CanonicalChannelEgress."""

    def __init__(
        self,
        db: Database,
        *,
        egress_proxy_url: str | None = None,
        permit_issuer: ChannelPermitIssuer | None = None,
        transport: Any | None = None,
        quota_port: Any | None = None,
        profile: str | None = None,
        process_role: str = "api",
        allow_local_http: bool = False,
        http_requester: Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, bytes]] | None = None,
    ) -> None:
        self._db = db
        self._profile = (profile if profile is not None else config.profile()).strip().lower()
        self._allow_local_http = allow_local_http and (self._profile != "production")
        self._quota_port = quota_port

        dev_fn = None
        if http_requester is not None and self._profile != "production":

            def _wrapped_req(
                method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float
            ) -> tuple[int, dict[str, str], bytes]:
                st, raw = http_requester(method, url, headers, body, timeout)
                return st, {}, raw

            dev_fn = _wrapped_req

        self._egress = CanonicalChannelEgress(
            provider_id="telegram_bot",
            control_operation="telegram_channel_api",
            process_role=process_role,
            profile=self._profile,
            egress_proxy_url=egress_proxy_url,
            transport=transport,
            permit_issuer=permit_issuer,
            allow_local_fixture=self._allow_local_http,
            dev_test_http_fn=dev_fn,
        )

    def _bot_api_call(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        api_base_url: str,
        bot_token: str,
        method_name: str,
        payload: dict[str, Any] | None = None,
        http_method: str = "POST",
        timeout_s: float = 10.0,
    ) -> tuple[int, dict[str, Any], bool]:
        """Execute a Telegram Bot API call via CanonicalChannelEgress.

        Returns `(http_status, parsed_json, outcome_unknown)`.
        """
        register_secret(bot_token)
        if self._quota_port is not None:
            check_fn = getattr(self._quota_port, "check_and_consume", None)
            if callable(check_fn):
                ok_q, _ = check_fn(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    provider="telegram_bot",
                    units=1,
                    workspace_id=workspace_id,
                    operation_id=f"telegram.{method_name}",
                )
                if not ok_q:
                    return 429, {"ok": False, "error": "RATE_LIMITED"}, False

        path = f"/bot{bot_token}/{method_name}"
        headers = {"Accept": "application/json", "User-Agent": "aiagent-telegram-channel/1.0"}
        body_bytes: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")

        try:
            resp = self._egress.send(
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                base_url=api_base_url,
                method=http_method,
                path_and_query=path,
                headers=headers,
                body=body_bytes,
                timeout_s=timeout_s,
                max_response_bytes=512 * 1024,
                secret_values=(bot_token,),
            )
        except ChannelEgressError as exc:
            _LOG.warning("telegram_egress_blocked method=%s code=%s", method_name, redact_secrets(exc.code))
            return int(exc.http_status or 403), {"ok": False, "error": exc.code}, False
        except Exception as exc:
            _LOG.warning("telegram_egress_error method=%s err=%s", method_name, type(exc).__name__)
            return 503, {"ok": False, "error": "transport_error"}, True

        if resp.outcome_unknown:
            return int(resp.status or 504), {"ok": False, "error": "transport_unknown"}, True

        parsed: dict[str, Any] = {}
        if resp.body:
            try:
                val = json.loads(resp.body.decode("utf-8", errors="replace"))
                if isinstance(val, dict):
                    parsed = val
            except ValueError:
                parsed = {}
        return int(resp.status), parsed, False

    def send_reply(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        chat_id: int,
        text: str,
        idempotency_key: str | None = None,
        claim_owner: str | None = None,
        pairing_generation: int | None = None,
    ) -> TelegramReplyResult:
        """Send a Telegram reply through durable `agent.telegram_reply_outbox` (W4-I03 / H-FINAL-01).

        Acquires an atomic `PENDING -> SENDING` claim bound to `(claim_owner, claim_epoch,
        bot_generation, pairing_generation)` before egress. Concurrent workers cannot send the
        same reply twice; lost ACK / post-send crash transitions to `UNKNOWN`; unconditional
        retry from `SENDING` or `UNKNOWN` is strictly forbidden.
        """
        eff_owner = (claim_owner or f"tg-worker:{os.getpid()}").strip()[:120]
        with self._db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT owner_user_id::text, workspace_id::text, config_generation,"
                "       bot_token_nonce, bot_token_ciphertext, bot_token_key_id, api_base_url, active"
                " FROM agent.telegram_bot_configs WHERE tenant_id=%s::uuid AND bot_ref=%s",
                (tenant_id, bot_ref),
            ).fetchone()
            if row is None or not bool(row["active"]):
                return TelegramReplyResult(attempted=False, delivered=False, error_code="BOT_NOT_CONFIGURED")
            bot_gen = int(row["config_generation"] or 1)
            eff_pair_gen = pairing_generation
            if eff_pair_gen is None:
                prow = c.execute(
                    "SELECT pairing_generation FROM agent.telegram_pairings"
                    " WHERE tenant_id=%s::uuid AND bot_ref=%s AND chat_id=%s AND active=TRUE"
                    " ORDER BY pairing_generation DESC LIMIT 1",
                    (tenant_id, bot_ref, chat_id),
                ).fetchone()
                eff_pair_gen = int(prow["pairing_generation"]) if prow is not None else 0

            eff_key = (
                idempotency_key.strip()[:200]
                if idempotency_key and idempotency_key.strip()
                else f"reply:{bot_ref}:{chat_id}:{bot_gen}:{eff_pair_gen}:{uuid7()}"
            )
            c.execute(
                """
                INSERT INTO agent.telegram_reply_outbox (
                    reply_id, tenant_id, owner_user_id, workspace_id, bot_ref, chat_id,
                    idempotency_key, bot_generation, pairing_generation, status
                ) VALUES (
                    %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s, %s,
                    %s, %s, %s, 'PENDING'
                )
                ON CONFLICT (tenant_id, bot_ref, idempotency_key) DO NOTHING
                """,
                (
                    uuid7(),
                    tenant_id,
                    str(row["owner_user_id"]),
                    str(row["workspace_id"]),
                    bot_ref,
                    chat_id,
                    eff_key,
                    bot_gen,
                    eff_pair_gen,
                ),
            )
            claimed = c.execute(
                """
                UPDATE agent.telegram_reply_outbox
                   SET status = 'SENDING',
                       claim_owner = %s,
                       claim_epoch = claim_epoch + 1,
                       claimed_at = now(),
                       updated_at = now()
                 WHERE tenant_id = %s::uuid
                   AND bot_ref = %s
                   AND idempotency_key = %s
                   AND status = 'PENDING'
                   AND bot_generation = %s
                   AND pairing_generation = %s
                RETURNING reply_id::text, claim_epoch
                """,
                (eff_owner, tenant_id, bot_ref, eff_key, bot_gen, eff_pair_gen),
            ).fetchone()
            if claimed is None:
                existing = c.execute(
                    "SELECT status, bot_generation, pairing_generation, http_status, error_code"
                    " FROM agent.telegram_reply_outbox"
                    " WHERE tenant_id=%s::uuid AND bot_ref=%s AND idempotency_key=%s",
                    (tenant_id, bot_ref, eff_key),
                ).fetchone()
                if existing is None:
                    return TelegramReplyResult(attempted=False, delivered=False, error_code="REPLY_OUTBOX_MISSING")
                st = str(existing["status"])
                if st == "SENT":
                    return TelegramReplyResult(
                        attempted=False,
                        delivered=True,
                        http_status=existing.get("http_status") or 200,
                        error_code="REPLY_ALREADY_SENT",
                        outcome_unknown=False,
                    )
                if st in ("SENDING", "UNKNOWN"):
                    return TelegramReplyResult(
                        attempted=False,
                        delivered=False,
                        http_status=existing.get("http_status"),
                        error_code=f"REPLY_IN_{st}_STATE",
                        outcome_unknown=True,
                    )
                if int(existing["bot_generation"]) != bot_gen or int(existing["pairing_generation"]) != eff_pair_gen:
                    return TelegramReplyResult(
                        attempted=False,
                        delivered=False,
                        error_code="REPLY_GENERATION_MISMATCH",
                        outcome_unknown=False,
                    )
                return TelegramReplyResult(
                    attempted=False,
                    delivered=False,
                    http_status=existing.get("http_status"),
                    error_code=str(existing.get("error_code") or f"REPLY_NOT_CLAIMABLE:{st}"),
                    outcome_unknown=False,
                )
            reply_id = str(claimed["reply_id"])
            claim_epoch = int(claimed["claim_epoch"])

        token = _decrypt_bot_token(
            nonce=row["bot_token_nonce"],
            ciphertext=row["bot_token_ciphertext"],
            key_id=row["bot_token_key_id"],
            tenant_id=tenant_id,
            bot_ref=bot_ref,
        )
        if not token:
            with self._db.tx(tenant=tenant_id) as c:
                c.execute(
                    "UPDATE agent.telegram_reply_outbox"
                    " SET status='FAILED', error_code='BOT_TOKEN_MISSING', updated_at=now()"
                    " WHERE tenant_id=%s::uuid AND reply_id=%s::uuid AND claim_owner=%s AND claim_epoch=%s",
                    (tenant_id, reply_id, eff_owner, claim_epoch),
                )
            return TelegramReplyResult(attempted=False, delivered=False, error_code="BOT_TOKEN_MISSING")

        safe_text = _redact_reply(text, bot_token=token)
        try:
            status, resp, unknown = self._bot_api_call(
                tenant_id=tenant_id,
                owner_user_id=str(row["owner_user_id"]),
                workspace_id=str(row["workspace_id"]),
                api_base_url=str(row["api_base_url"] or DEFAULT_TELEGRAM_API_BASE),
                bot_token=token,
                method_name="sendMessage",
                payload={"chat_id": chat_id, "text": safe_text},
            )
        except Exception:
            with self._db.tx(tenant=tenant_id) as c:
                c.execute(
                    "UPDATE agent.telegram_reply_outbox"
                    " SET status='UNKNOWN', error_code='TELEGRAM_POST_SEND_EXCEPTION', updated_at=now()"
                    " WHERE tenant_id=%s::uuid AND reply_id=%s::uuid AND claim_owner=%s AND claim_epoch=%s",
                    (tenant_id, reply_id, eff_owner, claim_epoch),
                )
            return TelegramReplyResult(
                attempted=True,
                delivered=False,
                error_code="TELEGRAM_POST_SEND_EXCEPTION",
                outcome_unknown=True,
            )

        if unknown:
            with self._db.tx(tenant=tenant_id) as c:
                c.execute(
                    "UPDATE agent.telegram_reply_outbox"
                    " SET status='UNKNOWN', http_status=%s, error_code='TELEGRAM_DELIVERY_UNKNOWN', updated_at=now()"
                    " WHERE tenant_id=%s::uuid AND reply_id=%s::uuid AND claim_owner=%s AND claim_epoch=%s",
                    (status, tenant_id, reply_id, eff_owner, claim_epoch),
                )
            return TelegramReplyResult(
                attempted=True,
                delivered=False,
                http_status=status,
                error_code="TELEGRAM_DELIVERY_UNKNOWN",
                outcome_unknown=True,
            )

        ok = status == 200 and bool(resp.get("ok", True))
        final_status = "SENT" if ok else "FAILED"
        final_err = None if ok else f"TELEGRAM_HTTP_{status}"
        with self._db.tx(tenant=tenant_id) as c:
            c.execute(
                "UPDATE agent.telegram_reply_outbox"
                " SET status=%s, http_status=%s, error_code=%s, updated_at=now()"
                " WHERE tenant_id=%s::uuid AND reply_id=%s::uuid AND claim_owner=%s AND claim_epoch=%s",
                (final_status, status, final_err, tenant_id, reply_id, eff_owner, claim_epoch),
            )
        return TelegramReplyResult(
            attempted=True,
            delivered=ok,
            http_status=status,
            error_code=final_err,
            outcome_unknown=False,
        )

    def configure_bot(
        self,
        sc: Scope,
        *,
        bot_ref: str,
        mode: str,
        bot_token: str,
        webhook_secret: str | None = None,
        api_base_url: str | None = None,
        revoke_existing_pairings_on_reconfig: bool = True,
    ) -> dict[str, Any]:
        """Configure or update a Telegram bot with strict owner/workspace ownership fencing & generation bump."""
        if mode not in _VALID_MODES:
            raise TelegramChannelError("INVALID_BOT_MODE", http_status=422, detail="mode must be webhook or polling")
        if mode == "webhook" and (not webhook_secret or len(webhook_secret) < 16):
            raise TelegramChannelError(
                "WEBHOOK_SECRET_REQUIRED",
                http_status=422,
                detail="webhook mode requires a secret token of at least 16 characters",
            )
        if not bot_token or len(bot_token.strip()) < 8:
            raise TelegramChannelError("INVALID_BOT_TOKEN", http_status=422)
        try:
            base_url, _ = validate_channel_base_url(
                "telegram_bot",
                api_base_url,
                profile=self._profile,
                allow_local_fixture=self._allow_local_http,
            )
        except ChannelEgressError as exc:
            raise TelegramChannelError(exc.code, http_status=422, detail=str(exc)) from exc

        nonce, ct, kid = _encrypt_bot_token(bot_token.strip(), tenant_id=str(sc.tenant_id), bot_ref=bot_ref)
        secret_hash = _sha256_str(webhook_secret) if (mode == "webhook" and webhook_secret) else None

        with self._db.tx(tenant=sc.tenant_id) as c:
            existing = c.execute(
                """
                SELECT owner_user_id::text, workspace_id::text, config_generation
                  FROM agent.telegram_bot_configs
                 WHERE tenant_id = %s::uuid AND bot_ref = %s
                 FOR UPDATE
                """,
                (str(sc.tenant_id), bot_ref),
            ).fetchone()
            if existing is not None and (
                str(existing["owner_user_id"]) != str(sc.user_id)
                or str(existing["workspace_id"]) != str(sc.workspace_id)
            ):
                raise TelegramChannelError(
                    "BOT_CONFIG_OWNERSHIP_CONFLICT",
                    http_status=403,
                    detail="cannot overwrite another owner or workspace bot configuration",
                )

            row = c.execute(
                """
                INSERT INTO agent.telegram_bot_configs(
                  tenant_id, bot_ref, owner_user_id, workspace_id, mode, active, config_generation,
                  bot_token_nonce, bot_token_ciphertext, bot_token_key_id,
                  webhook_secret_sha256, api_base_url, poll_lease_owner, poll_lease_expires_at,
                  consecutive_poll_failures, poll_backoff_until, revoked_at, updated_at
                )
                VALUES (%s::uuid, %s, %s::uuid, %s::uuid, %s, true, 1, %s, %s, %s, %s, %s, NULL, NULL, 0, NULL, NULL, now())
                ON CONFLICT (tenant_id, bot_ref) DO UPDATE SET
                  mode = EXCLUDED.mode,
                  active = true,
                  config_generation = agent.telegram_bot_configs.config_generation + 1,
                  bot_token_nonce = EXCLUDED.bot_token_nonce,
                  bot_token_ciphertext = EXCLUDED.bot_token_ciphertext,
                  bot_token_key_id = EXCLUDED.bot_token_key_id,
                  webhook_secret_sha256 = EXCLUDED.webhook_secret_sha256,
                  api_base_url = EXCLUDED.api_base_url,
                  poll_lease_owner = NULL,
                  poll_lease_expires_at = NULL,
                  consecutive_poll_failures = 0,
                  poll_backoff_until = NULL,
                  revoked_at = NULL,
                  updated_at = now()
                WHERE agent.telegram_bot_configs.owner_user_id = EXCLUDED.owner_user_id
                  AND agent.telegram_bot_configs.workspace_id = EXCLUDED.workspace_id
                RETURNING config_generation
                """,
                (
                    str(sc.tenant_id),
                    bot_ref,
                    str(sc.user_id),
                    str(sc.workspace_id),
                    mode,
                    nonce,
                    ct,
                    kid,
                    secret_hash,
                    base_url,
                ),
            ).fetchone()
            if row is None:
                raise TelegramChannelError("BOT_CONFIG_OWNERSHIP_CONFLICT", http_status=403)
            new_gen = int(row["config_generation"])

            # R8-03: On reconfig (generation > 1), invalidate all pending approval callbacks and revoke old pairings.
            if existing is not None:
                c.execute(
                    """
                    UPDATE agent.telegram_approval_callbacks
                       SET consumed_at = now()
                     WHERE tenant_id = %s::uuid AND bot_ref = %s AND consumed_at IS NULL
                    """,
                    (str(sc.tenant_id), bot_ref),
                )
                if revoke_existing_pairings_on_reconfig:
                    c.execute(
                        """
                        UPDATE agent.telegram_pairings
                           SET active = false, revoked_at = now(), reauth_required = true
                         WHERE tenant_id = %s::uuid AND bot_ref = %s AND active = true
                           AND bot_config_generation < %s
                        """,
                        (str(sc.tenant_id), bot_ref, new_gen),
                    )
        return {
            "configured": True,
            "botRef": bot_ref,
            "mode": mode,
            "active": True,
            "configGeneration": new_gen,
        }

    def register_webhook(
        self,
        sc: Scope,
        *,
        bot_ref: str,
        webhook_url: str,
        webhook_secret: str,
    ) -> dict[str, Any]:
        """Register webhook URL with Telegram Bot API setWebhook via CanonicalChannelEgress (R8-05)."""
        if not webhook_url.startswith("https://") and self._profile == "production":
            raise TelegramChannelError("INVALID_WEBHOOK_URL", http_status=422, detail="webhook URL must be https://")
        with self._db.tx(tenant=sc.tenant_id) as c:
            row = c.execute(
                """
                SELECT mode, active, bot_token_nonce, bot_token_ciphertext, bot_token_key_id,
                       api_base_url, webhook_secret_sha256
                  FROM agent.telegram_bot_configs
                 WHERE tenant_id = %s::uuid AND bot_ref = %s
                   AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                """,
                (str(sc.tenant_id), bot_ref, str(sc.user_id), str(sc.workspace_id)),
            ).fetchone()
        if row is None or not bool(row["active"]):
            raise TelegramChannelError("TELEGRAM_BOT_NOT_FOUND", http_status=404)
        if str(row["mode"]) != "webhook":
            raise TelegramChannelError("TELEGRAM_WEBHOOK_MODE_CONFLICT", http_status=409)
        if not hmac.compare_digest(_sha256_str(webhook_secret), str(row["webhook_secret_sha256"] or "")):
            raise TelegramChannelError("TELEGRAM_WEBHOOK_SECRET_MISMATCH", http_status=403)
        token = _decrypt_bot_token(
            nonce=row["bot_token_nonce"],
            ciphertext=row["bot_token_ciphertext"],
            key_id=row["bot_token_key_id"],
            tenant_id=str(sc.tenant_id),
            bot_ref=bot_ref,
        )
        if not token:
            raise TelegramChannelError("BOT_TOKEN_MISSING", http_status=500)

        status, resp, unknown = self._bot_api_call(
            tenant_id=str(sc.tenant_id),
            owner_user_id=str(sc.user_id),
            workspace_id=str(sc.workspace_id),
            api_base_url=str(row["api_base_url"] or DEFAULT_TELEGRAM_API_BASE),
            bot_token=token,
            method_name="setWebhook",
            payload={"url": webhook_url, "secret_token": webhook_secret},
        )
        if unknown or status != 200 or not bool(resp.get("ok", False)):
            raise TelegramChannelError(
                "TELEGRAM_SET_WEBHOOK_FAILED",
                http_status=502,
                detail=f"status={status}",
            )
        with self._db.tx(tenant=sc.tenant_id) as c:
            c.execute(
                """
                UPDATE agent.telegram_bot_configs
                   SET webhook_url = %s, webhook_registered_at = now(), updated_at = now()
                 WHERE tenant_id = %s::uuid AND bot_ref = %s
                """,
                (webhook_url[:512], str(sc.tenant_id), bot_ref),
            )
        return {"registered": True, "botRef": bot_ref, "webhookUrl": webhook_url}

    def revoke_bot(self, sc: Scope, *, bot_ref: str) -> dict[str, Any]:
        """Deactivate a bot config, invalidate pending callbacks, and revoke active pairings (R8-03/R8-05)."""
        with self._db.tx(tenant=sc.tenant_id) as c:
            row = c.execute(
                """
                UPDATE agent.telegram_bot_configs
                   SET active = false, revoked_at = now(),
                       config_generation = config_generation + 1,
                       poll_lease_owner = NULL, poll_lease_expires_at = NULL,
                       updated_at = now()
                 WHERE tenant_id = %s::uuid AND bot_ref = %s
                   AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                RETURNING bot_ref, config_generation
                """,
                (str(sc.tenant_id), bot_ref, str(sc.user_id), str(sc.workspace_id)),
            ).fetchone()
            if row is None:
                raise TelegramChannelError("TELEGRAM_BOT_NOT_FOUND", http_status=404)
            c.execute(
                """
                UPDATE agent.telegram_pairings
                   SET active = false, revoked_at = now(), reauth_required = true
                 WHERE tenant_id = %s::uuid AND bot_ref = %s AND active = true
                """,
                (str(sc.tenant_id), bot_ref),
            )
            c.execute(
                """
                UPDATE agent.telegram_approval_callbacks
                   SET consumed_at = now()
                 WHERE tenant_id = %s::uuid AND bot_ref = %s AND consumed_at IS NULL
                """,
                (str(sc.tenant_id), bot_ref),
            )
        return {"revoked": True, "botRef": bot_ref, "configGeneration": int(row["config_generation"])}

    def revoke_pairing(self, sc: Scope, *, chat_id: int) -> dict[str, Any]:
        with self._db.tx(tenant=sc.tenant_id) as c:
            row = c.execute(
                """
                UPDATE agent.telegram_pairings
                   SET active = false, revoked_at = now()
                 WHERE tenant_id = %s::uuid AND chat_id = %s
                   AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                   AND active = true
                RETURNING chat_id, bot_ref, pairing_generation
                """,
                (str(sc.tenant_id), chat_id, str(sc.user_id), str(sc.workspace_id)),
            ).fetchone()
            c.execute(
                """
                UPDATE agent.telegram_approval_callbacks
                   SET consumed_at = now()
                 WHERE tenant_id = %s::uuid AND chat_id = %s
                   AND owner_user_id = %s::uuid AND consumed_at IS NULL
                """,
                (str(sc.tenant_id), chat_id, str(sc.user_id)),
            )
        if row is None:
            raise TelegramChannelError("PAIRING_NOT_FOUND", http_status=404)
        return {
            "revoked": True,
            "chatId": int(row["chat_id"]),
            "botRef": str(row["bot_ref"]),
            "pairingGeneration": int(row["pairing_generation"]),
        }

    def get_status(self, sc: Scope) -> dict[str, Any]:
        with self._db.tx(tenant=sc.tenant_id) as c:
            bots = c.execute(
                """
                SELECT bot_ref, mode, active, config_generation, last_update_id,
                       webhook_url, webhook_registered_at, updated_at, revoked_at
                  FROM agent.telegram_bot_configs
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                 ORDER BY bot_ref ASC
                """,
                (str(sc.tenant_id), str(sc.user_id), str(sc.workspace_id)),
            ).fetchall()
            pairings = c.execute(
                """
                SELECT chat_id, bot_ref, telegram_user_id, chat_type, active,
                       pairing_generation, bot_config_generation, verified_via_bot_update,
                       reauth_required, paired_at, revoked_at, last_command_at
                  FROM agent.telegram_pairings
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                 ORDER BY paired_at DESC
                """,
                (str(sc.tenant_id), str(sc.user_id), str(sc.workspace_id)),
            ).fetchall()
        return {
            "bots": [
                {
                    "botRef": str(b["bot_ref"]),
                    "mode": str(b["mode"]),
                    "active": bool(b["active"]),
                    "configGeneration": int(b["config_generation"]),
                    "lastUpdateId": int(b["last_update_id"]),
                    "webhookRegistered": b["webhook_registered_at"] is not None,
                    "updatedAt": b["updated_at"].isoformat() if b["updated_at"] else None,
                    "revokedAt": b["revoked_at"].isoformat() if b["revoked_at"] else None,
                }
                for b in bots
            ],
            "pairings": [
                {
                    "chatId": int(p["chat_id"]),
                    "botRef": str(p["bot_ref"]),
                    "telegramUserId": int(p["telegram_user_id"]) if p["telegram_user_id"] is not None else None,
                    "chatType": str(p["chat_type"]),
                    "active": bool(p["active"]),
                    "pairingGeneration": int(p["pairing_generation"]),
                    "botConfigGeneration": int(p["bot_config_generation"]),
                    "verifiedViaBotUpdate": bool(p["verified_via_bot_update"]),
                    "reauthRequired": bool(p["reauth_required"]) or (p["telegram_user_id"] is None),
                    "pairedAt": p["paired_at"].isoformat() if p["paired_at"] else None,
                    "revokedAt": p["revoked_at"].isoformat() if p["revoked_at"] else None,
                    "lastCommandAt": p["last_command_at"].isoformat() if p["last_command_at"] else None,
                }
                for p in pairings
            ],
        }

    def issue_approval_callback(
        self,
        sc: Scope,
        *,
        bot_ref: str,
        chat_id: int,
        telegram_user_id: int,
        approval_id: str,
        intent_digest: str,
        goal_revision: int = 1,
        ttl_seconds: int = 600,
    ) -> str:
        """Mint a single-use opaque callback token bound to (bot, config_gen, chat, user, pairing_gen, approval, digest, rev)."""
        token = f"apv:{secrets.token_urlsafe(24)}"
        tok_hash = _sha256_str(token)
        exp = datetime.now(UTC) + timedelta(seconds=max(30, min(int(ttl_seconds), 3600)))
        with self._db.tx(tenant=sc.tenant_id) as c:
            pairing = self._load_active_pairing(
                c,
                tenant_id=str(sc.tenant_id),
                bot_ref=bot_ref,
                chat_id=chat_id,
                telegram_user_id=telegram_user_id,
                expected_scope=sc,
                require_verified_user_id=True,
            )
            c.execute(
                """
                INSERT INTO agent.telegram_approval_callbacks(
                  tenant_id, callback_token_sha256, bot_ref, chat_id, telegram_user_id,
                  owner_user_id, workspace_id, approval_id, intent_digest, goal_revision,
                  pairing_generation, bot_config_generation, expires_at
                )
                VALUES (%s::uuid, %s, %s, %s, %s, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s, %s, %s)
                """,
                (
                    str(sc.tenant_id),
                    tok_hash,
                    bot_ref,
                    chat_id,
                    telegram_user_id,
                    str(sc.user_id),
                    str(sc.workspace_id),
                    approval_id,
                    intent_digest,
                    max(1, int(goal_revision)),
                    int(pairing["pairing_generation"]),
                    int(pairing["bot_config_generation"]),
                    exp,
                ),
            )
        return token

    def verify_webhook_and_process(
        self,
        *,
        bot_ref: str,
        secret_token_header: str | None,
        update: dict[str, Any],
    ) -> dict[str, Any]:
        """Verify X-Telegram-Bot-Api-Secret-Token in constant time and process a real Bot API Update."""
        with self._db.conn() as c:
            bot = c.execute(
                "SELECT * FROM agent.resolve_telegram_bot_webhook(%s)",
                (bot_ref,),
            ).fetchone()
        if bot is None or not bool(bot["active"]):
            raise TelegramChannelError("TELEGRAM_BOT_NOT_FOUND", http_status=404)
        if str(bot["mode"]) != "webhook":
            raise TelegramChannelError(
                "TELEGRAM_WEBHOOK_MODE_CONFLICT",
                http_status=409,
                detail="bot is configured for polling mode; webhook ingress rejected",
            )
        stored_hash = str(bot["webhook_secret_sha256"] or "")
        if not secret_token_header or not stored_hash:
            raise TelegramChannelError("TELEGRAM_WEBHOOK_SECRET_INVALID", http_status=401)
        provided_hash = _sha256_str(secret_token_header)
        if not hmac.compare_digest(provided_hash, stored_hash):
            raise TelegramChannelError("TELEGRAM_WEBHOOK_SECRET_INVALID", http_status=401)

        return self.process_bot_update(
            tenant_id=str(bot["tenant_id"]),
            bot_ref=str(bot["bot_ref"]),
            update=update,
            expected_config_generation=int(bot["config_generation"]),
        )

    def _handle_pair_update(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        update_id: int,
        chat_id: int,
        tg_user_id: int,
        chat_type: str,
        text: str,
    ) -> dict[str, Any]:
        """Bind a one-time pairing challenge to a REAL Telegram Bot Update (R8-03)."""
        raw_parts = text.strip().split()
        head = raw_parts[0].split("@", 1)[0].lower()
        nonce = ""
        token = ""
        if head == "/pair" and len(raw_parts) >= 3:
            nonce, token = raw_parts[1].strip(), raw_parts[2].strip()
        elif head == "/start" and len(raw_parts) >= 2 and ":" in raw_parts[1]:
            nonce, token = raw_parts[1].split(":", 1)
            nonce, token = nonce.strip(), token.strip()
        if not nonce or not token:
            raise TelegramChannelError("INVALID_PAIR_COMMAND", http_status=400)

        eff_chat_type = chat_type if chat_type in ("private", "group", "supergroup") else "private"
        with self._db.tx(tenant=tenant_id) as c:
            bot_row = c.execute(
                """
                SELECT owner_user_id::text, workspace_id::text, active, config_generation
                  FROM agent.telegram_bot_configs
                 WHERE tenant_id = %s::uuid AND bot_ref = %s
                """,
                (tenant_id, bot_ref),
            ).fetchone()
            if bot_row is None or not bool(bot_row["active"]):
                raise TelegramChannelError("TELEGRAM_BOT_NOT_FOUND", http_status=404)
            bot_gen = int(bot_row["config_generation"])

            ch = c.execute(
                """
                SELECT owner_user_id::text, workspace_id::text, bot_ref, expires_at < now() AS expired, consumed_at
                  FROM agent.telegram_pairing_challenges
                 WHERE tenant_id = %s::uuid AND nonce = %s
                 FOR UPDATE
                """,
                (tenant_id, nonce),
            ).fetchone()
            if ch is None or ch["consumed_at"] is not None or bool(ch["expired"]):
                raise TelegramChannelError("PAIRING_CHALLENGE_INVALID_OR_EXPIRED", http_status=403)
            if str(ch["bot_ref"]) != bot_ref:
                raise TelegramChannelError("PAIRING_BOT_MISMATCH", http_status=403)
            owner_uid = str(ch["owner_user_id"])
            ws_id = str(ch["workspace_id"])
            if owner_uid != str(bot_row["owner_user_id"]) or ws_id != str(bot_row["workspace_id"]):
                raise TelegramChannelError("PAIRING_CROSS_OWNER_DENIED", http_status=403)

            expected_tok = _compute_pairing_hmac(tenant_id, owner_uid, ws_id, nonce)
            if not hmac.compare_digest(expected_tok, token):
                raise TelegramChannelError("PAIRING_TOKEN_INVALID", http_status=403)

            # Block cross-owner / cross-workspace overwrite of an existing active pairing for the same chat_id.
            existing_pair = c.execute(
                """
                SELECT owner_user_id::text, workspace_id::text, active
                  FROM agent.telegram_pairings
                 WHERE tenant_id = %s::uuid AND chat_id = %s
                 FOR UPDATE
                """,
                (tenant_id, chat_id),
            ).fetchone()
            if (
                existing_pair is not None
                and bool(existing_pair["active"])
                and (str(existing_pair["owner_user_id"]) != owner_uid or str(existing_pair["workspace_id"]) != ws_id)
            ):
                raise TelegramChannelError("PAIRING_OWNERSHIP_CONFLICT", http_status=403)

            c.execute(
                """
                UPDATE agent.telegram_pairing_challenges
                   SET consumed_at = now(),
                       verified_chat_id = %s,
                       verified_telegram_user_id = %s,
                       verified_chat_type = %s,
                       verified_update_id = %s,
                       verified_at = now()
                 WHERE tenant_id = %s::uuid AND nonce = %s
                """,
                (chat_id, tg_user_id, eff_chat_type, update_id, tenant_id, nonce),
            )
            p_row = c.execute(
                """
                INSERT INTO agent.telegram_pairings (
                  tenant_id, chat_id, owner_user_id, workspace_id,
                  bot_ref, telegram_user_id, chat_type, active,
                  pairing_generation, bot_config_generation,
                  verified_via_bot_update, reauth_required, paired_at, revoked_at
                )
                VALUES (%s::uuid, %s, %s::uuid, %s::uuid, %s, %s, %s, true, 1, %s, true, false, now(), NULL)
                ON CONFLICT (tenant_id, chat_id) DO UPDATE
                   SET owner_user_id = EXCLUDED.owner_user_id,
                       workspace_id = EXCLUDED.workspace_id,
                       bot_ref = EXCLUDED.bot_ref,
                       telegram_user_id = EXCLUDED.telegram_user_id,
                       chat_type = EXCLUDED.chat_type,
                       active = true,
                       pairing_generation = agent.telegram_pairings.pairing_generation + 1,
                       bot_config_generation = EXCLUDED.bot_config_generation,
                       verified_via_bot_update = true,
                       reauth_required = false,
                       paired_at = now(),
                       revoked_at = NULL
                RETURNING pairing_generation
                """,
                (tenant_id, chat_id, owner_uid, ws_id, bot_ref, tg_user_id, eff_chat_type, bot_gen),
            ).fetchone()
            assert p_row is not None
            pair_gen = int(p_row["pairing_generation"])

        reply = self.send_reply(
            tenant_id=tenant_id,
            bot_ref=bot_ref,
            chat_id=chat_id,
            text=f"Paired successfully (bot={bot_ref}, generation={pair_gen}).",
            idempotency_key=f"pair:{chat_id}:{pair_gen}",
            pairing_generation=pair_gen,
        )
        return {
            "paired": True,
            "verifiedViaBotUpdate": True,
            "botRef": bot_ref,
            "chatId": chat_id,
            "telegramUserId": tg_user_id,
            "pairingGeneration": pair_gen,
            "botConfigGeneration": bot_gen,
            "replyDelivered": reply.delivered,
        }

    def process_bot_update(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        update: dict[str, Any],
        expected_config_generation: int | None = None,
        worker_id: str = "webhook",
    ) -> dict[str, Any]:
        """Process a raw Telegram Bot API Update (pair, message command, or callback_query) with strict numeric binding."""
        raw_uid = update.get("update_id")
        if not isinstance(raw_uid, int) or raw_uid < 0:
            raise TelegramChannelError("INVALID_UPDATE_ID", http_status=422)

        cb = update.get("callback_query")
        if isinstance(cb, dict):
            return self._handle_callback_query(
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                update_id=raw_uid,
                cb=cb,
                expected_config_generation=expected_config_generation,
                worker_id=worker_id,
            )

        msg = update.get("message") or update.get("edited_message")
        if not isinstance(msg, dict):
            return {"executed": False, "ignored": True, "reason": "UNSUPPORTED_UPDATE_TYPE"}
        chat = msg.get("chat") or {}
        sender = msg.get("from") or {}
        chat_id = chat.get("id")
        tg_user_id = sender.get("id")
        chat_type = str(chat.get("type") or "private").lower()
        text = str(msg.get("text") or "").strip()
        if not isinstance(chat_id, int) or not isinstance(tg_user_id, int):
            raise TelegramChannelError("MISSING_NUMERIC_IDENTITY", http_status=403)
        if not text:
            return {"executed": False, "ignored": True, "reason": "EMPTY_MESSAGE"}

        head = text.split(maxsplit=1)[0].split("@", 1)[0].lower()
        if head in ("/pair", "/start") and (head == "/pair" or (len(text.split()) >= 2 and ":" in text.split()[1])):
            return self._handle_pair_update(
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                update_id=raw_uid,
                chat_id=chat_id,
                tg_user_id=tg_user_id,
                chat_type=chat_type,
                text=text,
            )

        return self.execute_paired_command(
            tenant_id=tenant_id,
            bot_ref=bot_ref,
            chat_id=chat_id,
            telegram_user_id=tg_user_id,
            update_id=raw_uid,
            text=text,
            send_bot_reply=True,
            require_verified_user_id=True,
            expected_config_generation=expected_config_generation,
            worker_id=worker_id,
            raise_on_duplicate=False,
        )

    def _claim_update_inbox(
        self,
        conn: Any,
        *,
        tenant_id: str,
        bot_ref: str,
        chat_id: int,
        update_id: int,
        worker_id: str,
        payload_digest: str,
        pairing_generation: int,
        bot_config_generation: int,
        raise_on_duplicate: bool,
    ) -> tuple[str, dict[str, Any] | None, int]:
        """Atomically claim a Telegram update in durable inbox (R8-04 / R9-01).

        Binds inbox identity to (tenant_id, bot_ref, chat_id, update_id, payload_digest),
        tracks claim_epoch for finalize CAS, and forbids rebinding old updates to newer
        pairing/bot generations.
        Returns `("CLAIMED", None, claim_epoch)` or `("REPLAY", cached_result, claim_epoch)`.
        """
        ins = conn.execute(
            """
            INSERT INTO agent.telegram_seen_updates (
              tenant_id, bot_ref, chat_id, update_id, status, claimed_by, claimed_at,
              claim_epoch, payload_digest, attempt_count, pairing_generation,
              bot_config_generation, updated_at
            )
            VALUES (%s::uuid, %s, %s, %s, 'CLAIMED', %s, now(), 1, %s, 1, %s, %s, now())
            ON CONFLICT (tenant_id, bot_ref, chat_id, update_id) DO NOTHING
            RETURNING claim_epoch
            """,
            (
                tenant_id,
                bot_ref,
                chat_id,
                update_id,
                worker_id[:128],
                payload_digest,
                pairing_generation,
                bot_config_generation,
            ),
        ).fetchone()
        if ins is not None:
            return "CLAIMED", None, int(ins["claim_epoch"])

        # Existing row: lock & inspect durable lifecycle state (crash recovery / replay / in-flight fence).
        cur = conn.execute(
            """
            SELECT status, claimed_by, claimed_at, claim_epoch, payload_digest,
                   result_json, last_error_code, reply_status,
                   pairing_generation, bot_config_generation,
                   (claimed_at IS NULL OR claimed_at <= now() - make_interval(secs => %s)) AS claim_stale
              FROM agent.telegram_seen_updates
             WHERE tenant_id = %s::uuid AND bot_ref = %s AND chat_id = %s AND update_id = %s
             FOR UPDATE
            """,
            (_STALE_CLAIM_SECONDS, tenant_id, bot_ref, chat_id, update_id),
        ).fetchone()
        if cur is None:
            raise TelegramChannelError("DUPLICATE_UPDATE_ID", http_status=409)

        stored_digest = cur["payload_digest"]
        if stored_digest is not None and not hmac.compare_digest(str(stored_digest), payload_digest):
            raise TelegramChannelError("UPDATE_PAYLOAD_DIGEST_MISMATCH", http_status=409)

        st = str(cur["status"] or "EXECUTED")
        cur_epoch = int(cur["claim_epoch"] or 0)
        if st == "EXECUTED":
            if raise_on_duplicate:
                raise TelegramChannelError("DUPLICATE_UPDATE_ID", http_status=409)
            cached = dict(cur["result_json"] or {})
            cached["duplicate"] = True
            cached["replyStatus"] = str(cur["reply_status"] or "SENT")
            return "REPLAY", cached, cur_epoch
        if st == "UNKNOWN":
            if raise_on_duplicate:
                raise TelegramChannelError("UPDATE_OUTCOME_UNKNOWN", http_status=409)
            return "REPLAY", {"executed": False, "status": "UNKNOWN", "duplicate": True}, cur_epoch
        if st == "REJECTED":
            raise TelegramChannelError(str(cur["last_error_code"] or "DUPLICATE_UPDATE_ID"), http_status=409)

        # R9-01: Never rebind an old update to a newer pairing or bot config generation.
        stored_pg = cur["pairing_generation"]
        stored_bg = cur["bot_config_generation"]
        if (stored_pg is not None and int(stored_pg) != int(pairing_generation)) or (
            stored_bg is not None and int(stored_bg) != int(bot_config_generation)
        ):
            conn.execute(
                """
                UPDATE agent.telegram_seen_updates
                   SET status = 'REJECTED',
                       last_error_code = 'STALE_GENERATION_REBIND_FORBIDDEN',
                       reply_status = 'SKIPPED',
                       updated_at = now()
                 WHERE tenant_id = %s::uuid AND bot_ref = %s AND chat_id = %s AND update_id = %s
                   AND claim_epoch = %s
                """,
                (tenant_id, bot_ref, chat_id, update_id, cur_epoch),
            )
            raise TelegramChannelError("STALE_GENERATION_REBIND_FORBIDDEN", http_status=409)

        # RETRY or stale CLAIMED (worker crashed mid-execution) -> safely reclaim with incremented claim_epoch!
        stale = st in {"RETRY", "RECEIVED"} or (st == "CLAIMED" and bool(cur["claim_stale"]))
        if not stale:
            raise TelegramChannelError("UPDATE_IN_FLIGHT", http_status=409, retryable=True)

        reclaimed = conn.execute(
            """
            UPDATE agent.telegram_seen_updates
               SET status = 'CLAIMED',
                   claimed_by = %s,
                   claimed_at = now(),
                   claim_epoch = claim_epoch + 1,
                   payload_digest = COALESCE(payload_digest, %s),
                   attempt_count = attempt_count + 1,
                   updated_at = now()
             WHERE tenant_id = %s::uuid
               AND bot_ref = %s
               AND chat_id = %s
               AND update_id = %s
               AND claim_epoch = %s
            RETURNING claim_epoch
            """,
            (worker_id[:128], payload_digest, tenant_id, bot_ref, chat_id, update_id, cur_epoch),
        ).fetchone()
        if reclaimed is None:
            raise TelegramChannelError("UPDATE_IN_FLIGHT", http_status=409, retryable=True)
        return "CLAIMED", None, int(reclaimed["claim_epoch"])

    def _finalize_update_inbox(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        chat_id: int,
        update_id: int,
        status: str,
        expected_claim_epoch: int,
        expected_claimed_by: str | None = None,
        expected_statuses: tuple[str, ...] = ("CLAIMED",),
        result_json: dict[str, Any] | None = None,
        error_code: str | None = None,
        reply_status: str | None = None,
        pending_reply_text: str | None = None,
        clear_pending_reply: bool = False,
    ) -> bool:
        """CAS-protected inbox state transition (R9-01)."""
        with self._db.tx(tenant=tenant_id) as c:
            if expected_claimed_by is not None:
                row = c.execute(
                    """
                    UPDATE agent.telegram_seen_updates
                       SET status = %s,
                           result_json = COALESCE(%s, result_json),
                           last_error_code = COALESCE(%s, last_error_code),
                           reply_status = COALESCE(%s, reply_status),
                           pending_reply_text = CASE WHEN %s THEN NULL ELSE COALESCE(%s, pending_reply_text) END,
                           updated_at = now()
                     WHERE tenant_id = %s::uuid
                       AND bot_ref = %s
                       AND chat_id = %s
                       AND update_id = %s
                       AND claim_epoch = %s
                       AND claimed_by = %s
                       AND status = ANY(%s)
                    RETURNING claim_epoch
                    """,
                    (
                        status,
                        Jsonb(result_json) if result_json is not None else None,
                        error_code[:128] if error_code else None,
                        reply_status,
                        clear_pending_reply,
                        pending_reply_text[:4096] if pending_reply_text is not None else None,
                        tenant_id,
                        bot_ref,
                        chat_id,
                        update_id,
                        expected_claim_epoch,
                        expected_claimed_by[:128],
                        list(expected_statuses),
                    ),
                ).fetchone()
            else:
                row = c.execute(
                    """
                    UPDATE agent.telegram_seen_updates
                       SET status = %s,
                           result_json = COALESCE(%s, result_json),
                           last_error_code = COALESCE(%s, last_error_code),
                           reply_status = COALESCE(%s, reply_status),
                           pending_reply_text = CASE WHEN %s THEN NULL ELSE COALESCE(%s, pending_reply_text) END,
                           updated_at = now()
                     WHERE tenant_id = %s::uuid
                       AND bot_ref = %s
                       AND chat_id = %s
                       AND update_id = %s
                       AND claim_epoch = %s
                       AND status = ANY(%s)
                    RETURNING claim_epoch
                    """,
                    (
                        status,
                        Jsonb(result_json) if result_json is not None else None,
                        error_code[:128] if error_code else None,
                        reply_status,
                        clear_pending_reply,
                        pending_reply_text[:4096] if pending_reply_text is not None else None,
                        tenant_id,
                        bot_ref,
                        chat_id,
                        update_id,
                        expected_claim_epoch,
                        list(expected_statuses),
                    ),
                ).fetchone()
        return row is not None

    def _update_reply_status_cas(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        chat_id: int,
        update_id: int,
        claim_epoch: int,
        new_reply_status: str,
    ) -> bool:
        """Transition reply_status from PENDING -> SENT|FAILED|UNKNOWN|SKIPPED via CAS (R9-01).

        Never transitions out of UNKNOWN or SENT so undetermined replies are never unconditionally resent.
        """
        clear_text = new_reply_status in ("SENT", "UNKNOWN", "SKIPPED")
        with self._db.tx(tenant=tenant_id) as c:
            row = c.execute(
                """
                UPDATE agent.telegram_seen_updates
                   SET reply_status = %s,
                       pending_reply_text = CASE WHEN %s THEN NULL ELSE pending_reply_text END,
                       updated_at = now()
                 WHERE tenant_id = %s::uuid
                   AND bot_ref = %s
                   AND chat_id = %s
                   AND update_id = %s
                   AND status = 'EXECUTED'
                   AND claim_epoch = %s
                   AND reply_status = 'PENDING'
                RETURNING update_id
                """,
                (new_reply_status, clear_text, tenant_id, bot_ref, chat_id, update_id, claim_epoch),
            ).fetchone()
        return row is not None

    def reconcile_pending_replies(
        self,
        *,
        tenant_id: str,
        bot_ref: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Reconcile durably EXECUTED updates whose reply_status is still PENDING (R9-01).

        Strictly skips reply_status='UNKNOWN' (never resends undetermined replies) and skips
        replies whose pairing or bot config generation was revoked/rotated after execution.
        """
        with self._db.tx(tenant=tenant_id) as c:
            if bot_ref is not None:
                rows = c.execute(
                    """
                    SELECT bot_ref, chat_id, update_id, claim_epoch,
                           pairing_generation, bot_config_generation, pending_reply_text
                      FROM agent.telegram_seen_updates
                     WHERE tenant_id = %s::uuid
                       AND bot_ref = %s
                       AND status = 'EXECUTED'
                       AND reply_status = 'PENDING'
                       AND pending_reply_text IS NOT NULL
                     ORDER BY updated_at ASC
                     LIMIT %s
                    """,
                    (tenant_id, bot_ref, max(1, min(int(limit), 100))),
                ).fetchall()
            else:
                rows = c.execute(
                    """
                    SELECT bot_ref, chat_id, update_id, claim_epoch,
                           pairing_generation, bot_config_generation, pending_reply_text
                      FROM agent.telegram_seen_updates
                     WHERE tenant_id = %s::uuid
                       AND status = 'EXECUTED'
                       AND reply_status = 'PENDING'
                       AND pending_reply_text IS NOT NULL
                     ORDER BY updated_at ASC
                     LIMIT %s
                    """,
                    (tenant_id, max(1, min(int(limit), 100))),
                ).fetchall()

        sent = 0
        skipped = 0
        unknown = 0
        failed = 0
        for row in rows:
            b_ref = str(row["bot_ref"])
            cid = int(row["chat_id"])
            uid = int(row["update_id"])
            ce = int(row["claim_epoch"])
            pg = row["pairing_generation"]
            bg = row["bot_config_generation"]
            txt = str(row["pending_reply_text"] or "")

            # Re-verify pairing & bot generation are still active & unchanged before sending reply.
            try:
                with self._db.tx(tenant=tenant_id) as c:
                    cur_p = self._load_active_pairing(
                        c,
                        tenant_id=tenant_id,
                        bot_ref=b_ref,
                        chat_id=cid,
                        telegram_user_id=None,
                        require_verified_user_id=False,
                        allow_missing_user_id_for_reconcile=True,
                    )
                    if (pg is not None and int(cur_p["pairing_generation"]) != int(pg)) or (
                        bg is not None and int(cur_p["bot_config_generation"]) != int(bg)
                    ):
                        raise TelegramChannelError("TELEGRAM_PAIRING_GENERATION_STALE", http_status=409)
            except TelegramChannelError:
                self._update_reply_status_cas(
                    tenant_id=tenant_id,
                    bot_ref=b_ref,
                    chat_id=cid,
                    update_id=uid,
                    claim_epoch=ce,
                    new_reply_status="SKIPPED",
                )
                skipped += 1
                continue

            reply = self.send_reply(
                tenant_id=tenant_id,
                bot_ref=b_ref,
                chat_id=cid,
                text=txt,
                idempotency_key=f"upd:{uid}:reply",
                claim_owner=f"reconciler:{os.getpid()}",
                pairing_generation=int(pg) if pg is not None else None,
            )
            rep_state = "SENT" if reply.delivered else ("UNKNOWN" if reply.outcome_unknown else "FAILED")
            self._update_reply_status_cas(
                tenant_id=tenant_id,
                bot_ref=b_ref,
                chat_id=cid,
                update_id=uid,
                claim_epoch=ce,
                new_reply_status=rep_state,
            )
            if rep_state == "SENT":
                sent += 1
            elif rep_state == "UNKNOWN":
                unknown += 1
            else:
                failed += 1
        return {"checked": len(rows), "sent": sent, "skipped": skipped, "unknown": unknown, "failed": failed}

    def _handle_callback_query(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        update_id: int,
        cb: dict[str, Any],
        expected_config_generation: int | None = None,
        worker_id: str = "webhook",
    ) -> dict[str, Any]:
        sender = cb.get("from") or {}
        msg = cb.get("message") or {}
        chat = msg.get("chat") or {}
        tg_user_id = sender.get("id")
        chat_id = chat.get("id")
        data = str(cb.get("data") or "").strip()
        if not isinstance(chat_id, int) or not isinstance(tg_user_id, int):
            raise TelegramChannelError("MISSING_NUMERIC_IDENTITY", http_status=403)

        if ":" not in data:
            raise TelegramChannelError("FORGED_CALLBACK_PAYLOAD", http_status=403)
        action_raw, token = data.split(":", 1)
        action = action_raw.strip().lower()
        if action not in ("approve", "reject"):
            raise TelegramChannelError("FORGED_CALLBACK_PAYLOAD", http_status=403)

        tok_hash = _sha256_str(token.strip())
        payload_digest = _sha256_str(f"cb:{bot_ref}:{chat_id}:{tg_user_id}:{update_id}:{action}:{tok_hash}")

        # Phase 1: Durably claim inbox row with pairing/bot generation snapshot.
        with self._db.tx(tenant=tenant_id) as c:
            pairing = self._load_active_pairing(
                c,
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                chat_id=chat_id,
                telegram_user_id=tg_user_id,
                require_verified_user_id=True,
                expected_config_generation=expected_config_generation,
                for_share=True,
            )
            claim_state, cached, claim_epoch = self._claim_update_inbox(
                c,
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                chat_id=chat_id,
                update_id=update_id,
                worker_id=worker_id,
                payload_digest=payload_digest,
                pairing_generation=int(pairing["pairing_generation"]),
                bot_config_generation=int(pairing["bot_config_generation"]),
                raise_on_duplicate=False,
            )
            if claim_state == "REPLAY":
                assert cached is not None
                return cached

        sc = Scope(
            tenant_id=tenant_id,
            user_id=str(pairing["owner_user_id"]),
            workspace_id=str(pairing["workspace_id"]),
        )
        expected_pg = int(pairing["pairing_generation"])
        expected_bg = int(pairing["bot_config_generation"])

        # Phase 2 (R9-01): Single atomic transaction locking pairing+bot FOR SHARE, inbox FOR UPDATE,
        # callback row FOR UPDATE, executing canonical approval CAS, consuming callback, and finalizing
        # inbox to EXECUTED + reply_status='PENDING' + pending_reply_text.
        try:
            with self._db.tx(tenant=tenant_id) as c:
                cur_pairing = self._load_active_pairing(
                    c,
                    tenant_id=tenant_id,
                    bot_ref=bot_ref,
                    chat_id=chat_id,
                    telegram_user_id=tg_user_id,
                    require_verified_user_id=True,
                    expected_config_generation=expected_config_generation,
                    for_share=True,
                )
                if int(cur_pairing["pairing_generation"]) != expected_pg:
                    raise TelegramChannelError("TELEGRAM_PAIRING_GENERATION_STALE", http_status=409)
                if int(cur_pairing["bot_config_generation"]) != expected_bg:
                    raise TelegramChannelError("TELEGRAM_BOT_CONFIG_STALE", http_status=409)

                inbox_lock = c.execute(
                    """
                    SELECT status, claimed_by, claim_epoch
                      FROM agent.telegram_seen_updates
                     WHERE tenant_id = %s::uuid AND bot_ref = %s AND chat_id = %s AND update_id = %s
                     FOR UPDATE
                    """,
                    (tenant_id, bot_ref, chat_id, update_id),
                ).fetchone()
                if (
                    inbox_lock is None
                    or str(inbox_lock["status"]) != "CLAIMED"
                    or str(inbox_lock["claimed_by"]) != worker_id[:128]
                    or int(inbox_lock["claim_epoch"]) != claim_epoch
                ):
                    raise TelegramChannelError("UPDATE_CLAIM_LOST", http_status=409)

                cb_row = c.execute(
                    """
                    SELECT approval_id::text, intent_digest, goal_revision,
                           pairing_generation, bot_config_generation,
                           consumed_at, decision_applied_at, expires_at < now() AS expired
                      FROM agent.telegram_approval_callbacks
                     WHERE tenant_id = %s::uuid
                       AND callback_token_sha256 = %s
                       AND bot_ref = %s
                       AND chat_id = %s
                       AND telegram_user_id = %s
                       AND owner_user_id = %s::uuid
                       AND workspace_id = %s::uuid
                     FOR UPDATE
                    """,
                    (
                        tenant_id,
                        tok_hash,
                        bot_ref,
                        chat_id,
                        tg_user_id,
                        str(cur_pairing["owner_user_id"]),
                        str(cur_pairing["workspace_id"]),
                    ),
                ).fetchone()
                if (
                    cb_row is None
                    or bool(cb_row["expired"])
                    or cb_row["consumed_at"] is not None
                    or int(cb_row["pairing_generation"]) != expected_pg
                    or int(cb_row["bot_config_generation"]) != expected_bg
                ):
                    raise TelegramChannelError("FORGED_OR_EXPIRED_CALLBACK", http_status=403)

                tx_db: Any = _TxScopedDb(c)
                res = self._execute_approval_cas(
                    sc=sc,
                    approval_id=str(cb_row["approval_id"]),
                    decision="APPROVED" if action == "approve" else "REJECTED",
                    expected_digest=str(cb_row["intent_digest"]),
                    expected_goal_revision=int(cb_row["goal_revision"]),
                    idempotency_key=f"tg-cb:{bot_ref}:{chat_id}:{update_id}",
                    db_override=tx_db,
                )
                result_payload = {"executed": True, "kind": action, "result": res}
                reply_text = f"Approval {cb_row['approval_id']}: {res.get('status', action.upper())}"

                consumed = c.execute(
                    """
                    UPDATE agent.telegram_approval_callbacks
                       SET consumed_at = now(), decision_applied_at = now()
                     WHERE tenant_id = %s::uuid
                       AND callback_token_sha256 = %s
                       AND consumed_at IS NULL
                    RETURNING approval_id
                    """,
                    (tenant_id, tok_hash),
                ).fetchone()
                if consumed is None:
                    raise TelegramChannelError("FORGED_OR_EXPIRED_CALLBACK", http_status=403)

                fin = c.execute(
                    """
                    UPDATE agent.telegram_seen_updates
                       SET status = 'EXECUTED',
                           result_json = %s,
                           reply_status = 'PENDING',
                           pending_reply_text = %s,
                           updated_at = now()
                     WHERE tenant_id = %s::uuid
                       AND bot_ref = %s
                       AND chat_id = %s
                       AND update_id = %s
                       AND status = 'CLAIMED'
                       AND claimed_by = %s
                       AND claim_epoch = %s
                    RETURNING claim_epoch
                    """,
                    (
                        Jsonb(result_payload),
                        reply_text[:4096],
                        tenant_id,
                        bot_ref,
                        chat_id,
                        update_id,
                        worker_id[:128],
                        claim_epoch,
                    ),
                ).fetchone()
                if fin is None:
                    raise TelegramChannelError("INBOX_FINALIZE_CAS_CONFLICT", http_status=409)
        except TelegramChannelError as exc:
            if exc.code not in ("UPDATE_CLAIM_LOST", "INBOX_FINALIZE_CAS_CONFLICT"):
                self._finalize_update_inbox(
                    tenant_id=tenant_id,
                    bot_ref=bot_ref,
                    chat_id=chat_id,
                    update_id=update_id,
                    status="RETRY" if exc.retryable else "REJECTED",
                    expected_claim_epoch=claim_epoch,
                    expected_claimed_by=worker_id,
                    error_code=exc.code,
                    reply_status="SKIPPED",
                    clear_pending_reply=True,
                )
            raise

        reply = self.send_reply(
            tenant_id=tenant_id,
            bot_ref=bot_ref,
            chat_id=chat_id,
            text=reply_text,
            idempotency_key=f"upd:{update_id}:reply",
            claim_owner=worker_id,
        )
        rep_state = "SENT" if reply.delivered else ("UNKNOWN" if reply.outcome_unknown else "FAILED")
        self._update_reply_status_cas(
            tenant_id=tenant_id,
            bot_ref=bot_ref,
            chat_id=chat_id,
            update_id=update_id,
            claim_epoch=claim_epoch,
            new_reply_status=rep_state,
        )
        return {**result_payload, "replyDelivered": reply.delivered, "replyStatus": rep_state}

    def _load_active_pairing(
        self,
        conn: Any,
        *,
        tenant_id: str,
        bot_ref: str,
        chat_id: int,
        telegram_user_id: int | None,
        expected_scope: Scope | None = None,
        require_verified_user_id: bool = False,
        expected_config_generation: int | None = None,
        for_share: bool = False,
        allow_missing_user_id_for_reconcile: bool = False,
    ) -> dict[str, Any]:
        lock_clause = " FOR SHARE" if for_share else ""
        row = conn.execute(
            f"""
            SELECT owner_user_id::text, workspace_id::text, bot_ref, telegram_user_id,
                   chat_type, active, pairing_generation, bot_config_generation,
                   verified_via_bot_update, reauth_required
              FROM agent.telegram_pairings
             WHERE tenant_id = %s::uuid AND chat_id = %s{lock_clause}
            """,
            (tenant_id, chat_id),
        ).fetchone()
        if row is None or not bool(row["active"]):
            raise TelegramChannelError("TELEGRAM_NOT_PAIRED_OR_REVOKED", http_status=403)
        if str(row["bot_ref"]) != bot_ref:
            raise TelegramChannelError("TELEGRAM_BOT_MISMATCH", http_status=403)

        # R8-03: Legacy NULL telegram_user_id or flagged reauth_required fails closed on Bot API ingress & production.
        bound_uid = row["telegram_user_id"]
        if bool(row.get("reauth_required")):
            raise TelegramChannelError("TELEGRAM_PAIRING_REAUTH_REQUIRED", http_status=403)
        if bound_uid is None and (require_verified_user_id or self._profile == "production"):
            raise TelegramChannelError("TELEGRAM_PAIRING_REAUTH_REQUIRED", http_status=403)
        if not allow_missing_user_id_for_reconcile:
            if bound_uid is not None and telegram_user_id is not None and int(bound_uid) != int(telegram_user_id):
                raise TelegramChannelError("TELEGRAM_USER_IDENTITY_MISMATCH", http_status=403)
            if bound_uid is not None and telegram_user_id is None:
                raise TelegramChannelError("TELEGRAM_USER_IDENTITY_REQUIRED", http_status=403)

        if expected_scope is not None and (
            str(row["owner_user_id"]) != str(expected_scope.user_id)
            or str(row["workspace_id"]) != str(expected_scope.workspace_id)
        ):
            raise TelegramChannelError("TELEGRAM_CROSS_WORKSPACE_DENIED", http_status=403)

        # If a bot config exists for bot_ref, enforce active bot + matching config_generation!
        bot_row = conn.execute(
            f"""
            SELECT active, config_generation
              FROM agent.telegram_bot_configs
             WHERE tenant_id = %s::uuid AND bot_ref = %s{lock_clause}
            """,
            (tenant_id, bot_ref),
        ).fetchone()
        if bot_row is not None:
            if not bool(bot_row["active"]):
                raise TelegramChannelError("TELEGRAM_BOT_REVOKED", http_status=403)
            cur_gen = int(bot_row["config_generation"])
            if expected_config_generation is not None and cur_gen != int(expected_config_generation):
                raise TelegramChannelError("TELEGRAM_BOT_CONFIG_STALE", http_status=409)
            if int(row["bot_config_generation"]) != cur_gen:
                raise TelegramChannelError("TELEGRAM_PAIRING_REAUTH_REQUIRED", http_status=403)

        return dict(row)

    def _assert_pairing_still_current(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        chat_id: int,
        telegram_user_id: int | None,
        expected_pairing_generation: int,
        expected_bot_config_generation: int,
    ) -> None:
        with self._db.tx(tenant=tenant_id) as c:
            cur = self._load_active_pairing(
                c,
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                chat_id=chat_id,
                telegram_user_id=telegram_user_id,
                require_verified_user_id=(telegram_user_id is not None),
                for_share=True,
            )
            if int(cur["pairing_generation"]) != int(expected_pairing_generation):
                raise TelegramChannelError("TELEGRAM_PAIRING_GENERATION_STALE", http_status=409)
            if int(cur["bot_config_generation"]) != int(expected_bot_config_generation):
                raise TelegramChannelError("TELEGRAM_BOT_CONFIG_STALE", http_status=409)

    def _execute_approval_cas(
        self,
        *,
        sc: Scope,
        approval_id: str,
        decision: str,
        expected_digest: str | None,
        expected_goal_revision: int | None,
        idempotency_key: str,
        db_override: Any | None = None,
    ) -> dict[str, Any]:
        target_db = db_override if db_override is not None else self._db
        with target_db.tx(tenant=sc.tenant_id) as c:
            row = c.execute(
                """
                SELECT a.id::text, a.decision_code, a.request_sha256, a.record_version,
                       a.expires_at < now() AS expired, t.goal_revision AS task_goal_revision,
                       t.workspace_id::text AS task_workspace_id
                  FROM agent.approval_records a
                  JOIN agent.tasks t ON t.tenant_id = a.tenant_id AND t.id = a.task_id
                 WHERE a.tenant_id = %s::uuid AND a.id = %s::uuid AND a.owner_user_id = %s::uuid
                """,
                (sc.tenant_id, approval_id, sc.user_id),
            ).fetchone()
        if row is None:
            raise TelegramChannelError("APPROVAL_NOT_FOUND", http_status=404)
        if str(row["task_workspace_id"]) != str(sc.workspace_id):
            raise TelegramChannelError("APPROVAL_CROSS_WORKSPACE_DENIED", http_status=403)
        if bool(row["expired"]):
            raise TelegramChannelError("APPROVAL_EXPIRED", http_status=409)
        stored_digest = str(row["request_sha256"])
        if expected_digest is not None and not hmac.compare_digest(expected_digest, stored_digest):
            raise TelegramChannelError("APPROVAL_DIGEST_MISMATCH", http_status=409)
        if expected_goal_revision is not None and int(row["task_goal_revision"]) != int(expected_goal_revision):
            raise TelegramChannelError("STALE_GOAL_REVISION", http_status=409)
        try:
            return commands.decide_approval(
                target_db,
                sc,
                approval_id,
                decision,
                stored_digest,
                int(row["record_version"]),
                idempotency_key=idempotency_key,
            )
        except CommandError as exc:
            raise TelegramChannelError(exc.code, http_status=exc.http) from exc

    def execute_paired_command(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        chat_id: int,
        telegram_user_id: int | None,
        update_id: int,
        text: str,
        expected_scope: Scope | None = None,
        send_bot_reply: bool = True,
        require_verified_user_id: bool = False,
        expected_config_generation: int | None = None,
        worker_id: str = "api",
        raise_on_duplicate: bool = True,
    ) -> dict[str, Any]:
        """Validate pairing + durable inbox claim, execute /task|/approve|/reject|/cancel|/pause|/resume CAS, and reply."""
        payload_digest = _sha256_str(f"msg:{bot_ref}:{chat_id}:{telegram_user_id}:{update_id}:{text.strip()}")

        # Phase 1: Durably claim inbox row with pairing/bot generation snapshot.
        with self._db.tx(tenant=tenant_id) as c:
            pairing = self._load_active_pairing(
                c,
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                chat_id=chat_id,
                telegram_user_id=telegram_user_id,
                expected_scope=expected_scope,
                require_verified_user_id=require_verified_user_id,
                expected_config_generation=expected_config_generation,
                for_share=True,
            )
            claim_state, cached, claim_epoch = self._claim_update_inbox(
                c,
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                chat_id=chat_id,
                update_id=update_id,
                worker_id=worker_id,
                payload_digest=payload_digest,
                pairing_generation=int(pairing["pairing_generation"]),
                bot_config_generation=int(pairing["bot_config_generation"]),
                raise_on_duplicate=raise_on_duplicate,
            )
            if claim_state == "REPLAY":
                assert cached is not None
                return cached
            c.execute(
                "UPDATE agent.telegram_pairings SET last_command_at = now()"
                " WHERE tenant_id = %s::uuid AND chat_id = %s",
                (tenant_id, chat_id),
            )

        sc = Scope(
            tenant_id=tenant_id,
            user_id=str(pairing["owner_user_id"]),
            workspace_id=str(pairing["workspace_id"]),
        )
        expected_pg = int(pairing["pairing_generation"])
        expected_bg = int(pairing["bot_config_generation"])

        parts = text.strip().split(maxsplit=1)
        if not parts:
            self._finalize_update_inbox(
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                chat_id=chat_id,
                update_id=update_id,
                status="REJECTED",
                expected_claim_epoch=claim_epoch,
                expected_claimed_by=worker_id,
                error_code="EMPTY_COMMAND",
                reply_status="SKIPPED",
                clear_pending_reply=True,
            )
            raise TelegramChannelError("EMPTY_COMMAND", http_status=400)
        head = parts[0].split("@", 1)[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""
        idem = f"tg:{bot_ref}:{chat_id}:{update_id}"

        result_payload: dict[str, Any]
        reply_text: str

        # Phase 2 (R9-01): Execute pairing/bot FOR SHARE verification + inbox FOR UPDATE CAS +
        # canonical command + inbox EXECUTED finalization atomically in ONE PG transaction!
        try:
            with self._db.tx(tenant=tenant_id) as c:
                cur_pairing = self._load_active_pairing(
                    c,
                    tenant_id=tenant_id,
                    bot_ref=bot_ref,
                    chat_id=chat_id,
                    telegram_user_id=telegram_user_id,
                    expected_scope=expected_scope,
                    require_verified_user_id=require_verified_user_id,
                    expected_config_generation=expected_config_generation,
                    for_share=True,
                )
                if int(cur_pairing["pairing_generation"]) != expected_pg:
                    raise TelegramChannelError("TELEGRAM_PAIRING_GENERATION_STALE", http_status=409)
                if int(cur_pairing["bot_config_generation"]) != expected_bg:
                    raise TelegramChannelError("TELEGRAM_BOT_CONFIG_STALE", http_status=409)

                inbox_lock = c.execute(
                    """
                    SELECT status, claimed_by, claim_epoch
                      FROM agent.telegram_seen_updates
                     WHERE tenant_id = %s::uuid AND bot_ref = %s AND chat_id = %s AND update_id = %s
                     FOR UPDATE
                    """,
                    (tenant_id, bot_ref, chat_id, update_id),
                ).fetchone()
                if (
                    inbox_lock is None
                    or str(inbox_lock["status"]) != "CLAIMED"
                    or str(inbox_lock["claimed_by"]) != worker_id[:128]
                    or int(inbox_lock["claim_epoch"]) != claim_epoch
                ):
                    raise TelegramChannelError("UPDATE_CLAIM_LOST", http_status=409)

                # R8-03: In group/supergroup chats, approvals strictly require verified numeric owner identity.
                if str(cur_pairing.get("chat_type") or "private") in ("group", "supergroup") and head in (
                    "/approve",
                    "/reject",
                ):
                    if cur_pairing.get("telegram_user_id") is None or telegram_user_id is None:
                        raise TelegramChannelError("GROUP_APPROVAL_IDENTITY_REQUIRED", http_status=403)
                    if int(cur_pairing["telegram_user_id"]) != int(telegram_user_id):
                        raise TelegramChannelError("GROUP_APPROVAL_OWNER_MISMATCH", http_status=403)

                tx_db: Any = _TxScopedDb(c)
                if head == "/task":
                    if not rest:
                        raise TelegramChannelError("MISSING_GOAL_TEXT", http_status=400)
                    created = commands.submit_task(tx_db, sc, goal=rest, idempotency_key=idem)
                    result_payload = {
                        "executed": True,
                        "kind": "task",
                        "taskId": created["taskId"],
                        "runId": created["runId"],
                    }
                    reply_text = f"Task queued: {created['taskId']}"
                elif head == "/cancel":
                    if not rest:
                        raise TelegramChannelError("MISSING_TASK_ID", http_status=400)
                    task_id = rest.split()[0]
                    try:
                        res = commands.cancel(tx_db, sc, task_id, idempotency_key=idem)
                    except CommandError as exc:
                        raise TelegramChannelError(exc.code, http_status=exc.http) from exc
                    result_payload = {"executed": True, "kind": "cancel", "result": res}
                    reply_text = f"Task {task_id}: cancel requested"
                elif head == "/pause":
                    if not rest:
                        raise TelegramChannelError("MISSING_TASK_ID", http_status=400)
                    task_id = rest.split()[0]
                    try:
                        res = commands.pause(tx_db, sc, task_id, idempotency_key=idem)
                    except CommandError as exc:
                        raise TelegramChannelError(exc.code, http_status=exc.http) from exc
                    result_payload = {"executed": True, "kind": "pause", "result": res}
                    reply_text = f"Task {task_id}: pause requested"
                elif head == "/resume":
                    if not rest:
                        raise TelegramChannelError("MISSING_TASK_ID", http_status=400)
                    task_id = rest.split()[0]
                    try:
                        res = commands.resume(tx_db, sc, task_id, idempotency_key=idem)
                    except CommandError as exc:
                        raise TelegramChannelError(exc.code, http_status=exc.http) from exc
                    result_payload = {"executed": True, "kind": "resume", "result": res}
                    reply_text = f"Task {task_id}: resumed"
                elif head in ("/approve", "/reject"):
                    pos, kv = _parse_kv_args(rest.split())
                    if not pos:
                        raise TelegramChannelError("MISSING_APPROVAL_ID", http_status=400)
                    approval_id = pos[0]
                    expected_digest = kv.get("digest") or (pos[1] if len(pos) > 1 and not pos[1].isdigit() else None)
                    expected_rev_raw = kv.get("rev") or kv.get("revision")
                    expected_rev = int(expected_rev_raw) if (expected_rev_raw and expected_rev_raw.isdigit()) else None
                    if head == "/approve" and not expected_digest:
                        raise TelegramChannelError(
                            "APPROVAL_DIGEST_REQUIRED",
                            http_status=422,
                            detail="/approve requires digest=<request_sha256>",
                        )
                    res = self._execute_approval_cas(
                        sc=sc,
                        approval_id=approval_id,
                        decision="APPROVED" if head == "/approve" else "REJECTED",
                        expected_digest=expected_digest,
                        expected_goal_revision=expected_rev,
                        idempotency_key=idem,
                        db_override=tx_db,
                    )
                    kind = "approve" if head == "/approve" else "reject"
                    result_payload = {"executed": True, "kind": kind, "result": res}
                    reply_text = f"Approval {approval_id}: {kind}d"
                else:
                    raise TelegramChannelError("UNSUPPORTED_TELEGRAM_COMMAND", http_status=400)

                # Durably persist EXECUTED + reply_status='PENDING' + pending_reply_text in SAME tx!
                fin = c.execute(
                    """
                    UPDATE agent.telegram_seen_updates
                       SET status = 'EXECUTED',
                           result_json = %s,
                           reply_status = %s,
                           pending_reply_text = %s,
                           updated_at = now()
                     WHERE tenant_id = %s::uuid
                       AND bot_ref = %s
                       AND chat_id = %s
                       AND update_id = %s
                       AND status = 'CLAIMED'
                       AND claimed_by = %s
                       AND claim_epoch = %s
                    RETURNING claim_epoch
                    """,
                    (
                        Jsonb(result_payload),
                        "PENDING" if send_bot_reply else "SKIPPED",
                        reply_text[:4096] if send_bot_reply else None,
                        tenant_id,
                        bot_ref,
                        chat_id,
                        update_id,
                        worker_id[:128],
                        claim_epoch,
                    ),
                ).fetchone()
                if fin is None:
                    raise TelegramChannelError("INBOX_FINALIZE_CAS_CONFLICT", http_status=409)
        except TelegramChannelError as exc:
            if exc.code not in ("UPDATE_CLAIM_LOST", "INBOX_FINALIZE_CAS_CONFLICT"):
                self._finalize_update_inbox(
                    tenant_id=tenant_id,
                    bot_ref=bot_ref,
                    chat_id=chat_id,
                    update_id=update_id,
                    status="RETRY" if exc.retryable else "REJECTED",
                    expected_claim_epoch=claim_epoch,
                    expected_claimed_by=worker_id,
                    error_code=exc.code,
                    reply_status="SKIPPED",
                    clear_pending_reply=True,
                )
            raise
        except Exception as exc:
            self._finalize_update_inbox(
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                chat_id=chat_id,
                update_id=update_id,
                status="RETRY",
                expected_claim_epoch=claim_epoch,
                expected_claimed_by=worker_id,
                error_code=type(exc).__name__,
                reply_status="SKIPPED",
                clear_pending_reply=True,
            )
            raise TelegramChannelError("COMMAND_EXECUTION_RETRYABLE", http_status=503, retryable=True) from exc

        if send_bot_reply:
            reply = self.send_reply(
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                chat_id=chat_id,
                text=reply_text,
                idempotency_key=f"upd:{update_id}:reply",
                claim_owner=worker_id,
            )
            rep_state = "SENT" if reply.delivered else ("UNKNOWN" if reply.outcome_unknown else "FAILED")
            self._update_reply_status_cas(
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                chat_id=chat_id,
                update_id=update_id,
                claim_epoch=claim_epoch,
                new_reply_status=rep_state,
            )
            result_payload["replyAttempted"] = reply.attempted
            result_payload["replyDelivered"] = reply.delivered
            result_payload["replyStatus"] = rep_state
        return result_payload


class TelegramPollingWorker:
    """Fenced getUpdates long-polling worker wired into EventWorkerSupervisor (R8-05)."""

    def __init__(
        self,
        db: Database,
        service: TelegramChannelService,
        *,
        worker_id: str = "telegram-poller",
        process_role: str = "api",
        lease_seconds: int = 30,
        governor: Any | None = None,
    ) -> None:
        self._db = db
        self._service = service
        self._worker_id = worker_id[:128]
        self._process_role = process_role
        self._lease_seconds = max(10, min(int(lease_seconds), 300))
        self._governor = governor

    def poll_active_bots_for_tenant(
        self,
        *,
        tenant_id: str,
        max_bots: int = 4,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Discover and poll active mode='polling' bots for a tenant under durable lease + attestation + governor."""
        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        admit = config.check_untrusted_admission_allowed(self._process_role)
        if not admit.allowed:
            return {"polledBots": 0, "processed": 0, "skippedReason": admit.revoked_reason or "ATTESTATION_DENIED"}
        if self._governor is not None:
            can_claim, reason = self._governor.can_claim()
            if not can_claim:
                return {"polledBots": 0, "processed": 0, "skippedReason": reason}

        with self._db.tx(tenant=tenant_id) as c:
            rows = c.execute(
                """
                SELECT bot_ref
                  FROM agent.telegram_bot_configs
                 WHERE tenant_id = %s::uuid
                   AND mode = 'polling'
                   AND active = true
                   AND (poll_backoff_until IS NULL OR poll_backoff_until <= %s)
                 ORDER BY updated_at ASC
                 LIMIT %s
                """,
                (tenant_id, eval_now, max(1, min(int(max_bots), 20))),
            ).fetchall()

        polled_bots = 0
        total_processed = 0
        for row in rows:
            res = self.poll_bot_once(tenant_id=tenant_id, bot_ref=str(row["bot_ref"]), now=eval_now)
            if res.get("polled"):
                polled_bots += 1
            total_processed += int(res.get("processed", 0))
        return {"polledBots": polled_bots, "processed": total_processed}

    def _verify_lease_and_bot_active(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        lease_epoch: int,
        config_generation: int,
        now: datetime | None = None,
    ) -> bool:
        admit = config.check_untrusted_admission_allowed(self._process_role)
        if not admit.allowed:
            return False
        with self._db.tx(tenant=tenant_id) as c:
            if now is None:
                row = c.execute(
                    """
                    SELECT 1
                      FROM agent.telegram_bot_configs
                     WHERE tenant_id = %s::uuid
                       AND bot_ref = %s
                       AND mode = 'polling'
                       AND active = true
                       AND config_generation = %s
                       AND poll_lease_owner = %s
                       AND poll_lease_epoch = %s
                       AND poll_lease_expires_at IS NOT NULL
                       AND poll_lease_expires_at > now()
                    """,
                    (tenant_id, bot_ref, config_generation, self._worker_id, lease_epoch),
                ).fetchone()
            else:
                row = c.execute(
                    """
                    SELECT 1
                      FROM agent.telegram_bot_configs
                     WHERE tenant_id = %s::uuid
                       AND bot_ref = %s
                       AND mode = 'polling'
                       AND active = true
                       AND config_generation = %s
                       AND poll_lease_owner = %s
                       AND poll_lease_epoch = %s
                       AND poll_lease_expires_at IS NOT NULL
                       AND poll_lease_expires_at > %s
                    """,
                    (tenant_id, bot_ref, config_generation, self._worker_id, lease_epoch, now),
                ).fetchone()
        return row is not None

    def poll_bot_once(self, *, tenant_id: str, bot_ref: str, now: datetime | None = None) -> dict[str, Any]:
        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
        admit = config.check_untrusted_admission_allowed(self._process_role)
        if not admit.allowed:
            return {"polled": False, "reason": admit.revoked_reason or "ATTESTATION_DENIED", "processed": 0}
        if self._governor is not None:
            can_claim, reason = self._governor.can_claim()
            if not can_claim:
                return {"polled": False, "reason": reason, "processed": 0}

        exp = eval_now + timedelta(seconds=self._lease_seconds)
        with self._db.tx(tenant=tenant_id) as c:
            row = c.execute(
                """
                UPDATE agent.telegram_bot_configs
                   SET poll_lease_owner = %s,
                       poll_lease_expires_at = %s,
                       poll_lease_epoch = poll_lease_epoch + 1,
                       updated_at = now()
                 WHERE tenant_id = %s::uuid
                   AND bot_ref = %s
                   AND mode = 'polling'
                   AND active = true
                   AND (poll_backoff_until IS NULL OR poll_backoff_until <= %s)
                   AND (poll_lease_expires_at IS NULL OR poll_lease_expires_at <= %s OR poll_lease_owner = %s)
                RETURNING owner_user_id::text, workspace_id::text, config_generation,
                          bot_token_nonce, bot_token_ciphertext, bot_token_key_id,
                          api_base_url, last_update_id, poll_lease_epoch, consecutive_poll_failures
                """,
                (self._worker_id, exp, tenant_id, bot_ref, eval_now, eval_now, self._worker_id),
            ).fetchone()
        if row is None:
            return {"polled": False, "reason": "NOT_POLLING_OR_LEASE_HELD", "processed": 0}

        lease_epoch = int(row["poll_lease_epoch"])
        config_gen = int(row["config_generation"])
        last_update_id = int(row["last_update_id"])
        prev_failures = int(row["consecutive_poll_failures"] or 0)
        try:
            token = _decrypt_bot_token(
                nonce=row["bot_token_nonce"],
                ciphertext=row["bot_token_ciphertext"],
                key_id=row["bot_token_key_id"],
                tenant_id=tenant_id,
                bot_ref=bot_ref,
            )
            if not token:
                return {"polled": False, "reason": "BOT_TOKEN_MISSING", "processed": 0}

            status, body, unknown = self._service._bot_api_call(
                tenant_id=tenant_id,
                owner_user_id=str(row["owner_user_id"]),
                workspace_id=str(row["workspace_id"]),
                api_base_url=str(row["api_base_url"] or DEFAULT_TELEGRAM_API_BASE),
                bot_token=token,
                method_name="getUpdates",
                payload={"offset": last_update_id + 1, "limit": 25, "timeout": 0},
            )
            if unknown or status != 200 or not bool(body.get("ok", False)):
                next_fail = prev_failures + 1
                backoff_s = min(300, 5 * (2 ** min(next_fail - 1, 6)))
                with self._db.tx(tenant=tenant_id) as c:
                    c.execute(
                        """
                        UPDATE agent.telegram_bot_configs
                           SET consecutive_poll_failures = %s,
                               poll_backoff_until = %s,
                               updated_at = now()
                         WHERE tenant_id = %s::uuid AND bot_ref = %s
                           AND poll_lease_owner = %s AND poll_lease_epoch = %s
                        """,
                        (
                            next_fail,
                            eval_now + timedelta(seconds=backoff_s),
                            tenant_id,
                            bot_ref,
                            self._worker_id,
                            lease_epoch,
                        ),
                    )
                return {
                    "polled": True,
                    "processed": 0,
                    "errorCode": "TELEGRAM_TRANSPORT_UNKNOWN" if unknown else f"TELEGRAM_HTTP_{status}",
                    "backoffSeconds": backoff_s,
                }

            updates = [u for u in list(body.get("result") or []) if isinstance(u, dict)]
            updates.sort(key=lambda u: int(u.get("update_id") or 0))
            processed = 0
            contiguous_acked_uid = last_update_id
            blocked_retryable = False
            errors: list[str] = []

            for upd in updates:
                # R8-05: Immediately stop if lease expired, mode changed, paused/revoked, or attestation revoked.
                if not self._verify_lease_and_bot_active(
                    tenant_id=tenant_id,
                    bot_ref=bot_ref,
                    lease_epoch=lease_epoch,
                    config_generation=config_gen,
                    now=None,
                ):
                    errors.append("POLL_LEASE_OR_BOT_STALE")
                    blocked_retryable = True
                    break

                uid = upd.get("update_id")
                try:
                    self._service.process_bot_update(
                        tenant_id=tenant_id,
                        bot_ref=bot_ref,
                        update=upd,
                        expected_config_generation=config_gen,
                        worker_id=self._worker_id,
                    )
                    processed += 1
                    if not blocked_retryable and isinstance(uid, int) and uid > contiguous_acked_uid:
                        contiguous_acked_uid = uid
                except TelegramChannelError as exc:
                    errors.append(exc.code)
                    if exc.retryable:
                        # R8-05: Never skip retryable updates; stop advancing offset before this update_id!
                        blocked_retryable = True
                        break
                    if not blocked_retryable and isinstance(uid, int) and uid > contiguous_acked_uid:
                        contiguous_acked_uid = uid

            with self._db.tx(tenant=tenant_id) as c:
                if contiguous_acked_uid > last_update_id:
                    upd_row = c.execute(
                        """
                        UPDATE agent.telegram_bot_configs
                           SET last_update_id = GREATEST(last_update_id, %s),
                               consecutive_poll_failures = 0,
                               poll_backoff_until = NULL,
                               updated_at = now()
                         WHERE tenant_id = %s::uuid AND bot_ref = %s
                           AND mode = 'polling' AND active = true AND config_generation = %s
                           AND poll_lease_owner = %s AND poll_lease_epoch = %s
                           AND poll_lease_expires_at > now()
                        RETURNING last_update_id
                        """,
                        (contiguous_acked_uid, tenant_id, bot_ref, config_gen, self._worker_id, lease_epoch),
                    ).fetchone()
                    if upd_row is None:
                        errors.append("OFFSET_CAS_FENCED")
                elif not blocked_retryable:
                    c.execute(
                        """
                        UPDATE agent.telegram_bot_configs
                           SET consecutive_poll_failures = 0, poll_backoff_until = NULL, updated_at = now()
                         WHERE tenant_id = %s::uuid AND bot_ref = %s
                           AND poll_lease_owner = %s AND poll_lease_epoch = %s
                        """,
                        (tenant_id, bot_ref, self._worker_id, lease_epoch),
                    )
            reconciled = self._service.reconcile_pending_replies(tenant_id=tenant_id, bot_ref=bot_ref)
            return {
                "polled": True,
                "processed": processed,
                "lastUpdateId": contiguous_acked_uid,
                "blockedRetryable": blocked_retryable,
                "reconciledReplies": reconciled,
                "errors": errors,
            }
        finally:
            with self._db.tx(tenant=tenant_id) as c:
                c.execute(
                    """
                    UPDATE agent.telegram_bot_configs
                       SET poll_lease_owner = NULL, poll_lease_expires_at = NULL, updated_at = now()
                     WHERE tenant_id = %s::uuid AND bot_ref = %s
                       AND poll_lease_owner = %s AND poll_lease_epoch = %s
                    """,
                    (tenant_id, bot_ref, self._worker_id, lease_epoch),
                )
