"""Bidirectional Telegram Channel Adapter with identity pairing, replay defense, and control routing (BE-36)."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from enum import StrEnum


class TelegramCommandKind(StrEnum):
    TASK = "task"
    APPROVE = "approve"
    REJECT = "reject"
    CANCEL = "cancel"
    PAUSE = "pause"
    RESUME = "resume"


class TelegramAuthError(PermissionError):
    """Raised when an unpaired chat, invalid signature, or replayed update is received."""


@dataclass(frozen=True, slots=True)
class PairedChat:
    chat_id: int
    tenant_id: str
    user_id: str
    active: bool = True


@dataclass(frozen=True, slots=True)
class ParsedTelegramCommand:
    update_id: int
    chat_id: int
    tenant_id: str
    user_id: str
    kind: TelegramCommandKind
    target_id: str | None
    text: str


class TelegramBidirectionalAdapter:
    """Authenticates Telegram pairings, prevents replay/duplicate updates, and parses control commands."""

    def __init__(self, *, pairing_secret: str) -> None:
        if len(pairing_secret) < 16:
            raise ValueError("pairing_secret must be at least 16 characters")
        self._secret = pairing_secret.encode("utf-8")
        self._paired: dict[int, PairedChat] = {}
        self._seen_update_ids: set[int] = set()

    def issue_pairing_token(self, *, tenant_id: str, user_id: str, nonce: str) -> str:
        msg = f"{tenant_id}|{user_id}|{nonce}".encode()
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def complete_pairing(self, *, chat_id: int, tenant_id: str, user_id: str, nonce: str, token: str) -> PairedChat:
        expected = self.issue_pairing_token(tenant_id=tenant_id, user_id=user_id, nonce=nonce)
        if not hmac.compare_digest(expected, token):
            raise TelegramAuthError("invalid pairing token")
        paired = PairedChat(chat_id=chat_id, tenant_id=tenant_id, user_id=user_id, active=True)
        self._paired[chat_id] = paired
        return paired

    def revoke_chat(self, chat_id: int) -> None:
        if chat_id in self._paired:
            cur = self._paired[chat_id]
            self._paired[chat_id] = PairedChat(cur.chat_id, cur.tenant_id, cur.user_id, active=False)

    def handle_inbound(self, *, update_id: int, chat_id: int, text: str) -> ParsedTelegramCommand:
        if update_id in self._seen_update_ids:
            raise TelegramAuthError(f"replayed or duplicate update_id={update_id}")
        paired = self._paired.get(chat_id)
        if paired is None or not paired.active:
            raise TelegramAuthError(f"chat_id={chat_id} is not paired or has been revoked")

        stripped = text.strip()
        if not stripped:
            raise ValueError("empty telegram command")

        parts = stripped.split(maxsplit=1)
        head = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""

        cmd_map: dict[str, TelegramCommandKind] = {
            "/task": TelegramCommandKind.TASK,
            "/approve": TelegramCommandKind.APPROVE,
            "/reject": TelegramCommandKind.REJECT,
            "/cancel": TelegramCommandKind.CANCEL,
            "/pause": TelegramCommandKind.PAUSE,
            "/resume": TelegramCommandKind.RESUME,
        }
        kind = cmd_map.get(head)
        if kind is None:
            raise ValueError(f"unsupported command: {head!r}")
        if kind != TelegramCommandKind.TASK and not rest:
            raise ValueError(f"command {head!r} requires a target_id")
        if kind == TelegramCommandKind.TASK and not rest:
            raise ValueError("/task requires non-empty prompt text")

        self._seen_update_ids.add(update_id)
        return ParsedTelegramCommand(
            update_id=update_id,
            chat_id=chat_id,
            tenant_id=paired.tenant_id,
            user_id=paired.user_id,
            kind=kind,
            target_id=None if kind == TelegramCommandKind.TASK else rest.split()[0],
            text=rest,
        )
