"""Production bidirectional Telegram Bot API channel service (R3 / SPEC-GAP-0052).

Supports mutually exclusive Bot API webhook (constant-time X-Telegram-Bot-Api-Secret-Token verification)
or fenced getUpdates long polling, strict numeric (bot_ref, tenant_id, chat_id, telegram_user_id) binding
(never trusting @usernames or caller-supplied principals), idempotent update_id deduplication,
replay/forged callback rejection, full /task /approve /reject /cancel /pause /resume CAS dispatch via
aiagent_core.commands, immediate unpair/revoke, and redacted Bot API sendMessage replies.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from aiagent_core import commands, config
from aiagent_core.commands import CommandError, Scope
from aiagent_core.db import Database
from aiagent_core.logging import redact as redact_secrets

_LOG = logging.getLogger("aiagent.connectors.telegram_service")

DEFAULT_TELEGRAM_API_BASE = "https://api.telegram.org"
_VALID_MODES = frozenset({"webhook", "polling"})


class TelegramChannelError(Exception):
    def __init__(self, code: str, *, http_status: int = 400, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.http_status = http_status
        self.detail = detail


@dataclass(frozen=True, slots=True)
class TelegramReplyResult:
    attempted: bool
    delivered: bool
    http_status: int | None = None
    error_code: str | None = None


def _sha256_str(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _is_loopback_url(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


def _validate_api_base(api_base_url: str | None, *, allow_local_http: bool = False) -> str:
    raw = (api_base_url or DEFAULT_TELEGRAM_API_BASE).strip().rstrip("/")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise TelegramChannelError("INVALID_API_BASE_URL", http_status=422)
    if parsed.username is not None or parsed.password is not None:
        raise TelegramChannelError("INVALID_API_BASE_URL", http_status=422)
    if parsed.scheme == "http":
        env_local = os.environ.get("AIAGENT_TELEGRAM_ALLOW_LOCAL_FIXTURE", "0").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        if not ((allow_local_http or env_local) and _is_loopback_url(raw)):
            raise TelegramChannelError("INSECURE_API_BASE_URL", http_status=422)
    return raw


def _get_bot_token_ring(*, profile: str | None = None) -> Any:
    from aiagent_event_ingestion.hmac_verify import load_secret_ring_from_env

    return load_secret_ring_from_env(profile=profile or config.profile())


def _encrypt_bot_token(token: str, *, tenant_id: str, bot_ref: str) -> tuple[bytes, bytes, str]:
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
    return str(
        ring.decrypt_secret(
            nonce=bytes(nonce),
            ciphertext=bytes(ciphertext),
            key_id=str(key_id),
            tenant_id=tenant_id,
            subscription_id=f"tgbot:{bot_ref}",
            secret_version=1,
        )
    )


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
    """Durable bidirectional Telegram Bot API service backed by PostgreSQL."""

    def __init__(
        self,
        db: Database,
        *,
        egress_proxy_url: str | None = None,
        allow_local_http: bool = False,
        http_requester: Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, bytes]] | None = None,
    ) -> None:
        self._db = db
        self._egress_proxy_url = egress_proxy_url or os.environ.get("AIAGENT_EGRESS_PROXY")
        self._allow_local_http = allow_local_http
        self._http_requester = http_requester

    def _bot_api_call(
        self,
        *,
        api_base_url: str,
        bot_token: str,
        method_name: str,
        payload: dict[str, Any] | None = None,
        http_method: str = "POST",
        timeout_s: float = 10.0,
    ) -> tuple[int, dict[str, Any]]:
        url = f"{api_base_url}/bot{bot_token}/{method_name}"
        headers = {"Accept": "application/json", "User-Agent": "aiagent-telegram-channel/1.0"}
        body_bytes: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")

        if self._http_requester is not None:
            status, raw = self._http_requester(http_method, url, headers, body_bytes, timeout_s)
        else:
            req = urllib.request.Request(url, data=body_bytes, headers=headers, method=http_method)  # noqa: S310
            handlers: list[Any] = []
            if self._egress_proxy_url and not _is_loopback_url(url):
                handlers.append(
                    urllib.request.ProxyHandler({"http": self._egress_proxy_url, "https": self._egress_proxy_url})
                )
            opener = urllib.request.build_opener(*handlers)
            try:
                with opener.open(req, timeout=timeout_s) as resp:
                    status = int(getattr(resp, "status", 200))
                    raw = resp.read(512 * 1024)
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                raw = exc.read(64 * 1024) if exc.fp is not None else b""
            except Exception as exc:
                _LOG.warning("telegram_egress_error method=%s err=%s", method_name, type(exc).__name__)
                return 503, {"ok": False, "error": "transport_error"}
        parsed: dict[str, Any] = {}
        if raw:
            try:
                val = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(val, dict):
                    parsed = val
            except ValueError:
                parsed = {}
        return status, parsed

    def send_reply(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        chat_id: int,
        text: str,
    ) -> TelegramReplyResult:
        with self._db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT bot_token_nonce, bot_token_ciphertext, bot_token_key_id, api_base_url, active"
                " FROM agent.telegram_bot_configs WHERE tenant_id=%s::uuid AND bot_ref=%s",
                (tenant_id, bot_ref),
            ).fetchone()
        if row is None or not bool(row["active"]):
            return TelegramReplyResult(attempted=False, delivered=False, error_code="BOT_NOT_CONFIGURED")
        token = _decrypt_bot_token(
            nonce=row["bot_token_nonce"],
            ciphertext=row["bot_token_ciphertext"],
            key_id=row["bot_token_key_id"],
            tenant_id=tenant_id,
            bot_ref=bot_ref,
        )
        if not token:
            return TelegramReplyResult(attempted=False, delivered=False, error_code="BOT_TOKEN_MISSING")
        safe_text = _redact_reply(text, bot_token=token)
        status, resp = self._bot_api_call(
            api_base_url=str(row["api_base_url"] or DEFAULT_TELEGRAM_API_BASE),
            bot_token=token,
            method_name="sendMessage",
            payload={"chat_id": chat_id, "text": safe_text},
        )
        ok = status == 200 and bool(resp.get("ok", True))
        return TelegramReplyResult(
            attempted=True,
            delivered=ok,
            http_status=status,
            error_code=None if ok else f"TELEGRAM_HTTP_{status}",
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
    ) -> dict[str, Any]:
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
        base_url = _validate_api_base(api_base_url, allow_local_http=self._allow_local_http)
        nonce, ct, kid = _encrypt_bot_token(bot_token.strip(), tenant_id=str(sc.tenant_id), bot_ref=bot_ref)
        secret_hash = _sha256_str(webhook_secret) if (mode == "webhook" and webhook_secret) else None
        with self._db.tx(tenant=sc.tenant_id) as c:
            c.execute(
                """
                INSERT INTO agent.telegram_bot_configs(
                  tenant_id, bot_ref, owner_user_id, workspace_id, mode, active,
                  bot_token_nonce, bot_token_ciphertext, bot_token_key_id,
                  webhook_secret_sha256, api_base_url, revoked_at, updated_at
                )
                VALUES (%s::uuid, %s, %s::uuid, %s::uuid, %s, true, %s, %s, %s, %s, %s, NULL, now())
                ON CONFLICT (tenant_id, bot_ref) DO UPDATE SET
                  owner_user_id = EXCLUDED.owner_user_id,
                  workspace_id = EXCLUDED.workspace_id,
                  mode = EXCLUDED.mode,
                  active = true,
                  bot_token_nonce = EXCLUDED.bot_token_nonce,
                  bot_token_ciphertext = EXCLUDED.bot_token_ciphertext,
                  bot_token_key_id = EXCLUDED.bot_token_key_id,
                  webhook_secret_sha256 = EXCLUDED.webhook_secret_sha256,
                  api_base_url = EXCLUDED.api_base_url,
                  revoked_at = NULL,
                  updated_at = now()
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
            )
        return {"configured": True, "botRef": bot_ref, "mode": mode, "active": True}

    def revoke_pairing(self, sc: Scope, *, chat_id: int) -> dict[str, Any]:
        with self._db.tx(tenant=sc.tenant_id) as c:
            row = c.execute(
                """
                UPDATE agent.telegram_pairings
                   SET active = false, revoked_at = now()
                 WHERE tenant_id = %s::uuid AND chat_id = %s
                   AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                   AND active = true
                RETURNING chat_id, bot_ref
                """,
                (str(sc.tenant_id), chat_id, str(sc.user_id), str(sc.workspace_id)),
            ).fetchone()
            # Also immediately invalidate any pending approval callbacks for this chat.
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
        return {"revoked": True, "chatId": int(row["chat_id"]), "botRef": str(row["bot_ref"])}

    def get_status(self, sc: Scope) -> dict[str, Any]:
        with self._db.tx(tenant=sc.tenant_id) as c:
            bots = c.execute(
                """
                SELECT bot_ref, mode, active, last_update_id, updated_at, revoked_at
                  FROM agent.telegram_bot_configs
                 WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND workspace_id = %s::uuid
                 ORDER BY bot_ref ASC
                """,
                (str(sc.tenant_id), str(sc.user_id), str(sc.workspace_id)),
            ).fetchall()
            pairings = c.execute(
                """
                SELECT chat_id, bot_ref, telegram_user_id, chat_type, active, paired_at, revoked_at, last_command_at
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
                    "lastUpdateId": int(b["last_update_id"]),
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
        telegram_user_id: int | None,
        approval_id: str,
        intent_digest: str,
        goal_revision: int = 1,
        ttl_seconds: int = 600,
    ) -> str:
        """Mint a single-use opaque callback token bound to (bot, chat, user, approval, intent_digest, goal_revision)."""
        token = f"apv:{secrets.token_urlsafe(24)}"
        tok_hash = _sha256_str(token)
        exp = datetime.now(UTC) + timedelta(seconds=max(30, min(int(ttl_seconds), 3600)))
        with self._db.tx(tenant=sc.tenant_id) as c:
            c.execute(
                """
                INSERT INTO agent.telegram_approval_callbacks(
                  tenant_id, callback_token_sha256, bot_ref, chat_id, telegram_user_id,
                  owner_user_id, workspace_id, approval_id, intent_digest, goal_revision, expires_at
                )
                VALUES (%s::uuid, %s, %s, %s, %s, %s::uuid, %s::uuid, %s::uuid, %s, %s, %s)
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
        )

    def process_bot_update(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        update: dict[str, Any],
    ) -> dict[str, Any]:
        """Process a raw Telegram Bot API Update (message command or callback_query) with strict numeric binding."""
        raw_uid = update.get("update_id")
        if not isinstance(raw_uid, int) or raw_uid < 0:
            raise TelegramChannelError("INVALID_UPDATE_ID", http_status=422)

        cb = update.get("callback_query")
        if isinstance(cb, dict):
            return self._handle_callback_query(tenant_id=tenant_id, bot_ref=bot_ref, update_id=raw_uid, cb=cb)

        msg = update.get("message") or update.get("edited_message")
        if not isinstance(msg, dict):
            return {"executed": False, "ignored": True, "reason": "UNSUPPORTED_UPDATE_TYPE"}
        chat = msg.get("chat") or {}
        sender = msg.get("from") or {}
        chat_id = chat.get("id")
        tg_user_id = sender.get("id")
        text = str(msg.get("text") or "").strip()
        if not isinstance(chat_id, int) or not isinstance(tg_user_id, int):
            raise TelegramChannelError("MISSING_NUMERIC_IDENTITY", http_status=403)
        if not text:
            return {"executed": False, "ignored": True, "reason": "EMPTY_MESSAGE"}

        return self.execute_paired_command(
            tenant_id=tenant_id,
            bot_ref=bot_ref,
            chat_id=chat_id,
            telegram_user_id=tg_user_id,
            update_id=raw_uid,
            text=text,
            send_bot_reply=True,
        )

    def _handle_callback_query(
        self,
        *,
        tenant_id: str,
        bot_ref: str,
        update_id: int,
        cb: dict[str, Any],
    ) -> dict[str, Any]:
        sender = cb.get("from") or {}
        msg = cb.get("message") or {}
        chat = msg.get("chat") or {}
        tg_user_id = sender.get("id")
        chat_id = chat.get("id")
        data = str(cb.get("data") or "").strip()
        if not isinstance(chat_id, int) or not isinstance(tg_user_id, int):
            raise TelegramChannelError("MISSING_NUMERIC_IDENTITY", http_status=403)

        # Format: "<approve|reject>:<opaque_token>"
        if ":" not in data:
            raise TelegramChannelError("FORGED_CALLBACK_PAYLOAD", http_status=403)
        action_raw, token = data.split(":", 1)
        action = action_raw.strip().lower()
        if action not in ("approve", "reject"):
            raise TelegramChannelError("FORGED_CALLBACK_PAYLOAD", http_status=403)

        tok_hash = _sha256_str(token.strip())
        with self._db.tx(tenant=tenant_id) as c:
            pairing = self._load_active_pairing(
                c, tenant_id=tenant_id, bot_ref=bot_ref, chat_id=chat_id, telegram_user_id=tg_user_id
            )
            ins = c.execute(
                """
                INSERT INTO agent.telegram_seen_updates (tenant_id, chat_id, update_id, bot_ref)
                VALUES (%s::uuid, %s, %s, %s)
                ON CONFLICT DO NOTHING
                RETURNING update_id
                """,
                (tenant_id, chat_id, update_id, bot_ref),
            ).fetchone()
            if ins is None:
                raise TelegramChannelError("DUPLICATE_UPDATE_ID", http_status=409)

            cb_row = c.execute(
                """
                UPDATE agent.telegram_approval_callbacks
                   SET consumed_at = now()
                 WHERE tenant_id = %s::uuid
                   AND callback_token_sha256 = %s
                   AND bot_ref = %s
                   AND chat_id = %s
                   AND (telegram_user_id IS NULL OR telegram_user_id = %s)
                   AND owner_user_id = %s::uuid
                   AND workspace_id = %s::uuid
                   AND consumed_at IS NULL
                   AND expires_at > now()
                RETURNING approval_id::text, intent_digest, goal_revision
                """,
                (
                    tenant_id,
                    tok_hash,
                    bot_ref,
                    chat_id,
                    tg_user_id,
                    str(pairing["owner_user_id"]),
                    str(pairing["workspace_id"]),
                ),
            ).fetchone()
            if cb_row is None:
                raise TelegramChannelError("FORGED_OR_EXPIRED_CALLBACK", http_status=403)

        sc = Scope(
            tenant_id=tenant_id,
            user_id=str(pairing["owner_user_id"]),
            workspace_id=str(pairing["workspace_id"]),
        )
        res = self._execute_approval_cas(
            sc=sc,
            approval_id=str(cb_row["approval_id"]),
            decision="APPROVED" if action == "approve" else "REJECTED",
            expected_digest=str(cb_row["intent_digest"]),
            expected_goal_revision=int(cb_row["goal_revision"]),
            idempotency_key=f"tg-cb:{bot_ref}:{chat_id}:{update_id}",
        )
        reply_text = f"Approval {cb_row['approval_id']}: {res.get('status', action.upper())}"
        reply = self.send_reply(tenant_id=tenant_id, bot_ref=bot_ref, chat_id=chat_id, text=reply_text)
        return {"executed": True, "kind": action, "result": res, "replyDelivered": reply.delivered}

    def _load_active_pairing(
        self,
        conn: Any,
        *,
        tenant_id: str,
        bot_ref: str,
        chat_id: int,
        telegram_user_id: int | None,
        expected_scope: Scope | None = None,
    ) -> dict[str, Any]:
        row = conn.execute(
            """
            SELECT owner_user_id::text, workspace_id::text, bot_ref, telegram_user_id, active
              FROM agent.telegram_pairings
             WHERE tenant_id = %s::uuid AND chat_id = %s
            """,
            (tenant_id, chat_id),
        ).fetchone()
        if row is None or not bool(row["active"]):
            raise TelegramChannelError("TELEGRAM_NOT_PAIRED_OR_REVOKED", http_status=403)
        if str(row["bot_ref"]) != bot_ref:
            raise TelegramChannelError("TELEGRAM_BOT_MISMATCH", http_status=403)
        bound_uid = row["telegram_user_id"]
        if bound_uid is not None and telegram_user_id is not None and int(bound_uid) != int(telegram_user_id):
            raise TelegramChannelError("TELEGRAM_USER_IDENTITY_MISMATCH", http_status=403)
        if bound_uid is not None and telegram_user_id is None:
            raise TelegramChannelError("TELEGRAM_USER_IDENTITY_REQUIRED", http_status=403)
        if expected_scope is not None and (
            str(row["owner_user_id"]) != str(expected_scope.user_id)
            or str(row["workspace_id"]) != str(expected_scope.workspace_id)
        ):
            raise TelegramChannelError("TELEGRAM_CROSS_WORKSPACE_DENIED", http_status=403)
        return dict(row)

    def _execute_approval_cas(
        self,
        *,
        sc: Scope,
        approval_id: str,
        decision: str,
        expected_digest: str | None,
        expected_goal_revision: int | None,
        idempotency_key: str,
    ) -> dict[str, Any]:
        with self._db.tx(tenant=sc.tenant_id) as c:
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
                self._db,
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
    ) -> dict[str, Any]:
        """Validate pairing + idempotent update_id, execute /task|/approve|/reject|/cancel|/pause|/resume CAS, and send redacted reply."""
        with self._db.tx(tenant=tenant_id) as c:
            pairing = self._load_active_pairing(
                c,
                tenant_id=tenant_id,
                bot_ref=bot_ref,
                chat_id=chat_id,
                telegram_user_id=telegram_user_id,
                expected_scope=expected_scope,
            )
            ins = c.execute(
                """
                INSERT INTO agent.telegram_seen_updates (tenant_id, chat_id, update_id, bot_ref)
                VALUES (%s::uuid, %s, %s, %s)
                ON CONFLICT DO NOTHING
                RETURNING update_id
                """,
                (tenant_id, chat_id, update_id, bot_ref),
            ).fetchone()
            if ins is None:
                raise TelegramChannelError("DUPLICATE_UPDATE_ID", http_status=409)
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
        parts = text.strip().split(maxsplit=1)
        if not parts:
            raise TelegramChannelError("EMPTY_COMMAND", http_status=400)
        head = parts[0].split("@", 1)[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""
        idem = f"tg:{bot_ref}:{chat_id}:{update_id}"

        result_payload: dict[str, Any]
        reply_text: str

        if head == "/task":
            if not rest:
                raise TelegramChannelError("MISSING_GOAL_TEXT", http_status=400)
            created = commands.submit_task(self._db, sc, goal=rest, idempotency_key=idem)
            result_payload = {"executed": True, "kind": "task", "taskId": created["taskId"], "runId": created["runId"]}
            reply_text = f"Task queued: {created['taskId']}"
        elif head == "/cancel":
            if not rest:
                raise TelegramChannelError("MISSING_TASK_ID", http_status=400)
            task_id = rest.split()[0]
            try:
                res = commands.cancel(self._db, sc, task_id, idempotency_key=idem)
            except CommandError as exc:
                raise TelegramChannelError(exc.code, http_status=exc.http) from exc
            result_payload = {"executed": True, "kind": "cancel", "result": res}
            reply_text = f"Task {task_id}: cancel requested"
        elif head == "/pause":
            if not rest:
                raise TelegramChannelError("MISSING_TASK_ID", http_status=400)
            task_id = rest.split()[0]
            try:
                res = commands.pause(self._db, sc, task_id, idempotency_key=idem)
            except CommandError as exc:
                raise TelegramChannelError(exc.code, http_status=exc.http) from exc
            result_payload = {"executed": True, "kind": "pause", "result": res}
            reply_text = f"Task {task_id}: pause requested"
        elif head == "/resume":
            if not rest:
                raise TelegramChannelError("MISSING_TASK_ID", http_status=400)
            task_id = rest.split()[0]
            try:
                res = commands.resume(self._db, sc, task_id, idempotency_key=idem)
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
            # For /approve, digest binding is strictly required to prevent blind approval of mutated intents.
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
            )
            kind = "approve" if head == "/approve" else "reject"
            result_payload = {"executed": True, "kind": kind, "result": res}
            reply_text = f"Approval {approval_id}: {kind}d"
        else:
            raise TelegramChannelError("UNSUPPORTED_TELEGRAM_COMMAND", http_status=400)

        if send_bot_reply:
            reply = self.send_reply(tenant_id=tenant_id, bot_ref=bot_ref, chat_id=chat_id, text=reply_text)
            result_payload["replyAttempted"] = reply.attempted
            result_payload["replyDelivered"] = reply.delivered
        return result_payload


class TelegramPollingWorker:
    """Fenced getUpdates long-polling worker (mutually exclusive with webhook mode)."""

    def __init__(
        self,
        db: Database,
        service: TelegramChannelService,
        *,
        worker_id: str = "telegram-poller",
        lease_seconds: int = 30,
    ) -> None:
        self._db = db
        self._service = service
        self._worker_id = worker_id[:128]
        self._lease_seconds = max(10, min(int(lease_seconds), 300))

    def poll_bot_once(self, *, tenant_id: str, bot_ref: str, now: datetime | None = None) -> dict[str, Any]:
        eval_now = (now or datetime.now(UTC)).astimezone(UTC)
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
                   AND (poll_lease_expires_at IS NULL OR poll_lease_expires_at <= %s OR poll_lease_owner = %s)
                RETURNING bot_token_nonce, bot_token_ciphertext, bot_token_key_id,
                          api_base_url, last_update_id, poll_lease_epoch
                """,
                (self._worker_id, exp, tenant_id, bot_ref, eval_now, self._worker_id),
            ).fetchone()
        if row is None:
            return {"polled": False, "reason": "NOT_POLLING_OR_LEASE_HELD", "processed": 0}

        lease_epoch = int(row["poll_lease_epoch"])
        last_update_id = int(row["last_update_id"])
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

            status, body = self._service._bot_api_call(
                api_base_url=str(row["api_base_url"] or DEFAULT_TELEGRAM_API_BASE),
                bot_token=token,
                method_name="getUpdates",
                payload={"offset": last_update_id + 1, "limit": 25, "timeout": 0},
            )
            if status != 200 or not bool(body.get("ok", False)):
                return {"polled": True, "processed": 0, "errorCode": f"TELEGRAM_HTTP_{status}"}

            updates = list(body.get("result") or [])
            processed = 0
            max_uid = last_update_id
            errors: list[str] = []
            for upd in updates:
                if not isinstance(upd, dict):
                    continue
                uid = upd.get("update_id")
                if isinstance(uid, int) and uid > max_uid:
                    max_uid = uid
                try:
                    self._service.process_bot_update(tenant_id=tenant_id, bot_ref=bot_ref, update=upd)
                    processed += 1
                except TelegramChannelError as exc:
                    errors.append(exc.code)

            if max_uid > last_update_id:
                with self._db.tx(tenant=tenant_id) as c:
                    c.execute(
                        """
                        UPDATE agent.telegram_bot_configs
                           SET last_update_id = GREATEST(last_update_id, %s), updated_at = now()
                         WHERE tenant_id = %s::uuid AND bot_ref = %s
                           AND poll_lease_owner = %s AND poll_lease_epoch = %s
                        """,
                        (max_uid, tenant_id, bot_ref, self._worker_id, lease_epoch),
                    )
            return {"polled": True, "processed": processed, "lastUpdateId": max_uid, "errors": errors}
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
