"""AES-256-GCM credential sealing with key rotation and strict AAD binding for AI connections."""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from aiagent_core import config
from cryptography.exceptions import InvalidTag

from .context_keys import KeyRing, KeyRingError

NONCE_BYTES = 12
TAG_BYTES = 16
REQUIRED_AAD_FIELDS: tuple[str, ...] = (
    "tenant_id",
    "owner_user_id",
    "workspace_id",
    "connection_id",
    "generation",
    "purpose",
)

_ENV_KEY_NAMES: tuple[str, ...] = (
    "AIAGENT_AI_CONNECTION_KEYS",
    "AIAGENT_CONNECTOR_KEYS",
    "AIAGENT_CONTEXT_KEYS",
    "AIAGENT_CONTEXT_ARTIFACT_KEYS",
)


class AiConnectionCryptoError(RuntimeError):
    """Fail-closed cryptographic error for AI connection secret storage (never contains plaintext)."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


def _canonicalize_aad(aad: Mapping[str, Any]) -> bytes:
    if not isinstance(aad, Mapping):
        raise AiConnectionCryptoError("INVALID_AAD", "AAD must be a mapping")
    missing = [k for k in REQUIRED_AAD_FIELDS if k not in aad]
    if missing:
        raise AiConnectionCryptoError("INVALID_AAD", f"missing required AAD fields: {', '.join(missing)}")
    extra = [k for k in aad if k not in REQUIRED_AAD_FIELDS]
    if extra:
        raise AiConnectionCryptoError("INVALID_AAD", f"unexpected AAD fields: {', '.join(sorted(extra))}")

    tenant_id = aad["tenant_id"]
    owner_user_id = aad["owner_user_id"]
    workspace_id = aad["workspace_id"]
    connection_id = aad["connection_id"]
    generation = aad["generation"]
    purpose = aad["purpose"]

    for name, value in (
        ("tenant_id", tenant_id),
        ("owner_user_id", owner_user_id),
        ("connection_id", connection_id),
        ("purpose", purpose),
    ):
        if not isinstance(value, str) or not value.strip():
            raise AiConnectionCryptoError("INVALID_AAD", f"AAD field {name!r} must be a non-empty string")

    if workspace_id is not None and (not isinstance(workspace_id, str) or not workspace_id.strip()):
        raise AiConnectionCryptoError("INVALID_AAD", "AAD field 'workspace_id' must be a non-empty string or None")

    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
        raise AiConnectionCryptoError("INVALID_AAD", "AAD field 'generation' must be a positive integer")

    canonical = {
        "tenant_id": tenant_id,
        "owner_user_id": owner_user_id,
        "workspace_id": workspace_id,
        "connection_id": connection_id,
        "generation": generation,
        "purpose": purpose,
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _parse_keyring_text(text: str) -> KeyRing:
    cleaned = text.strip()
    if cleaned.startswith("{"):
        return KeyRing.from_json(cleaned)
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise KeyRingError("key value must be a JSON keyring or 64-char hex 256-bit key") from exc
    return KeyRing.single(raw, key_id="legacy")


def load_ai_connection_keyring(env: Mapping[str, str] | None = None) -> KeyRing:
    """Load the AI connection keyring from env/files; fail closed in production if unconfigured."""
    environ = env if env is not None else os.environ
    prof = config.profile(environ)

    for base_name in _ENV_KEY_NAMES:
        file_var = f"{base_name}_FILE"
        file_path = (environ.get(file_var) or "").strip()
        if file_path:
            try:
                content = Path(file_path).read_text(encoding="utf-8")
                return _parse_keyring_text(content)
            except (OSError, KeyRingError, ValueError) as exc:
                raise AiConnectionCryptoError("KEY_RING_INVALID", f"invalid keyring in {file_var}") from exc

        inline_val = (environ.get(base_name) or "").strip()
        if inline_val:
            if prof == "production":
                raise AiConnectionCryptoError(
                    "INLINE_KEY_FORBIDDEN",
                    f"{base_name} must be provided via {file_var} in production",
                )
            try:
                return _parse_keyring_text(inline_val)
            except (KeyRingError, ValueError) as exc:
                raise AiConnectionCryptoError("KEY_RING_INVALID", f"invalid keyring in {base_name}") from exc

    if prof == "production":
        raise AiConnectionCryptoError(
            "KEY_RING_UNCONFIGURED",
            "AIAGENT_AI_CONNECTION_KEYS_FILE (or fallback keyring file) is required in production",
        )

    return KeyRing.single(os.urandom(32), key_id="ephemeral-dev")


class AiConnectionCrypto:
    """AES-256-GCM encryption/decryption with key rotation and strict AAD binding."""

    def __init__(self, key_ring: KeyRing) -> None:
        self._key_ring = key_ring

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> AiConnectionCrypto:
        return cls(load_ai_connection_keyring(env))

    @property
    def active_key_id(self) -> str:
        return self._key_ring.active

    def seal(self, plaintext: str, *, aad: dict[str, Any]) -> tuple[bytes, str]:
        if not isinstance(plaintext, str):
            raise AiConnectionCryptoError("INVALID_PLAINTEXT", "plaintext must be a string")
        aad_bytes = _canonicalize_aad(aad)
        key_id = self._key_ring.active
        cipher = self._key_ring.cipher(key_id)
        nonce = os.urandom(NONCE_BYTES)
        ct = cipher.encrypt(nonce, plaintext.encode("utf-8"), aad_bytes)
        return nonce + ct, key_id

    def unseal(self, ciphertext: bytes, *, key_id: str, aad: dict[str, Any]) -> str:
        if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) < NONCE_BYTES + TAG_BYTES:
            raise AiConnectionCryptoError("INVALID_CIPHERTEXT", "ciphertext is malformed or truncated")
        aad_bytes = _canonicalize_aad(aad)
        try:
            cipher = self._key_ring.cipher(key_id)
        except KeyError as exc:
            raise AiConnectionCryptoError("KEY_UNAVAILABLE", f"key_id {key_id!r} is not in keyring") from exc
        nonce = bytes(ciphertext[:NONCE_BYTES])
        body = bytes(ciphertext[NONCE_BYTES:])
        try:
            plain_bytes = cipher.decrypt(nonce, body, aad_bytes)
        except InvalidTag as exc:
            raise AiConnectionCryptoError("DECRYPTION_FAILED", "ciphertext authentication failed") from exc
        try:
            return plain_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AiConnectionCryptoError("DECRYPTION_FAILED", "decrypted payload is not valid UTF-8") from exc


def redact_secrets(text: str, secrets: Iterable[str]) -> str:
    """Replace all occurrences of provided secret strings with '[REDACTED]'."""
    if not text:
        return text
    unique = sorted({s for s in secrets if isinstance(s, str) and s}, key=len, reverse=True)
    redacted = text
    for secret in unique:
        if secret in redacted:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted
