"""Raw-bytes webhook signature verification, timestamp freshness, and key rotation (AI-08 / EDA-004)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from email.message import Message

from aiagent_core import config
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .contracts import (
    MAX_WEBHOOK_BODY_BYTES,
    EventPayloadTooLargeError,
    EventSignatureError,
    EventUnavailableError,
    EventUnsupportedMediaTypeError,
    EventValidationError,
    ProviderKind,
)

DEFAULT_TIMESTAMP_TOLERANCE_SECONDS = 300
MAX_TIMESTAMP_TOLERANCE_SECONDS = 600
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
# Development/test-only fallback key when no secret ring env var is configured.
_DEV_FALLBACK_KEY = hashlib.sha256(b"aiagent-dev-event-ingestion-secret-ring-v1").digest()


@dataclass(frozen=True, slots=True)
class KeyCandidate:
    key_version: int
    secret: bytes
    expires_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class VerifiedWebhook:
    provider: ProviderKind
    delivery_id: str
    event_type: str
    content_type: str
    body_sha256: str
    signature_key_version: int
    used_previous_key: bool
    timestamp_checked: bool
    source_timestamp: datetime | None


class SecretEncryptionRing:
    """AES-GCM encryption ring for subscription webhook signing secrets."""

    def __init__(self, active_key_id: str, keys: dict[str, bytes]) -> None:
        if not active_key_id or active_key_id not in keys:
            raise ValueError("active_key_id must exist in keys")
        for kid, kb in keys.items():
            if not kid or len(kb) != 32:
                raise ValueError("each encryption key must be 32 bytes")
        self.active = active_key_id
        self._keys = dict(keys)

    @staticmethod
    def _aad(tenant_id: str, subscription_id: str, secret_version: int) -> bytes:
        return f"event-sub-secret-v1|{tenant_id}|{subscription_id}|{secret_version}".encode()

    def encrypt_secret(
        self,
        signing_secret: str,
        *,
        tenant_id: str,
        subscription_id: str,
        secret_version: int,
    ) -> tuple[bytes, bytes, str, str]:
        raw = signing_secret.encode("utf-8")
        nonce = os.urandom(12)
        aad = self._aad(tenant_id, subscription_id, secret_version)
        ciphertext = AESGCM(self._keys[self.active]).encrypt(nonce, raw, aad)
        return nonce, ciphertext, self.active, hashlib.sha256(raw).hexdigest()

    def decrypt_secret(
        self,
        *,
        nonce: bytes,
        ciphertext: bytes,
        key_id: str,
        expected_sha256: str | None = None,
        tenant_id: str,
        subscription_id: str,
        secret_version: int,
    ) -> str:
        key_bytes = self._keys.get(key_id)
        if key_bytes is None:
            raise EventUnavailableError("EVENT_SECRET_KEY_UNAVAILABLE")
        aad = self._aad(tenant_id, subscription_id, secret_version)
        plain = AESGCM(key_bytes).decrypt(nonce, ciphertext, aad)
        if expected_sha256 is not None and hashlib.sha256(plain).hexdigest() != expected_sha256:
            raise EventUnavailableError("EVENT_SECRET_INTEGRITY_MISMATCH")
        return plain.decode("utf-8")


def _parse_keyring_json(raw_json: str) -> SecretEncryptionRing:
    try:
        doc = json.loads(raw_json)
        active = str(doc["active"])
        raw_keys = doc["keys"]
        if not isinstance(raw_keys, dict) or active not in raw_keys:
            raise ValueError("missing active key")
        keys_map = {str(kid): bytes.fromhex(str(khex)) for kid, khex in raw_keys.items()}
        return SecretEncryptionRing(active, keys_map)
    except (ValueError, KeyError, TypeError) as exc:
        raise config.ConfigError("invalid event ingestion secret key ring") from exc


def load_secret_ring_from_env(*, profile: str | None = None) -> SecretEncryptionRing:
    eff_profile = (profile if profile is not None else config.profile()).strip().lower()
    raw = config.secret("AIAGENT_EVENT_INGESTION_SECRET_KEYS", required=False)
    if raw is not None:
        return _parse_keyring_json(raw.reveal())
    if eff_profile != "test":
        raise EventUnavailableError("EVENT_SECRET_KEY_UNAVAILABLE")
    notif_raw = config.secret("AIAGENT_NOTIFICATION_SECRET_KEYS", required=False)
    if notif_raw is not None:
        return _parse_keyring_json(notif_raw.reveal())
    return SecretEncryptionRing("dev-v1", {"dev-v1": _DEV_FALLBACK_KEY})


def parse_json_content_type(header_value: str | None) -> str:
    """Validate Content-Type is application/json or application/*+json before reading/parsing."""
    if not header_value or not header_value.strip():
        raise EventUnsupportedMediaTypeError("MISSING_CONTENT_TYPE")
    msg = Message()
    msg["content-type"] = header_value
    media_type = msg.get_content_type().lower()
    if media_type == "application/json" or (media_type.startswith("application/") and media_type.endswith("+json")):
        return media_type
    raise EventUnsupportedMediaTypeError("UNSUPPORTED_MEDIA_TYPE")


def _lower_headers(headers: Mapping[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.strip().lower()
        if lk and lk not in out:
            out[lk] = v.strip()
    return out


def _parse_timestamp(raw: str) -> datetime:
    val = raw.strip()
    if not val:
        raise EventSignatureError("MISSING_TIMESTAMP")
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", val):
        try:
            return datetime.fromtimestamp(float(val), tz=UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise EventSignatureError("INVALID_TIMESTAMP") from exc
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EventSignatureError("INVALID_TIMESTAMP") from exc
    if dt.tzinfo is None:
        raise EventSignatureError("INVALID_TIMESTAMP")
    return dt.astimezone(UTC)


def sign_github_body(secret: str | bytes, raw_body: bytes) -> str:
    """Helper for generating a GitHub-style `X-Hub-Signature-256` header value."""
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    digest = hmac.new(key, raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def sign_standard_webhook(secret: str | bytes, delivery_id: str, timestamp: str | int, raw_body: bytes) -> str:
    """Helper for generating a timestamped `{id}.{timestamp}.{rawBody}` HMAC-SHA256 signature."""
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    signed_bytes = f"{delivery_id}.{timestamp}.".encode() + raw_body
    mac = base64.b64encode(hmac.new(key, signed_bytes, hashlib.sha256).digest()).decode("ascii")
    return f"v1,{mac}"


def _verify_github_signature(secret_bytes: bytes, raw_body: bytes, sig_header: str) -> bool:
    if not sig_header.startswith("sha256="):
        return False
    provided_hex = sig_header[7:].strip().lower()
    if not _HEX64_RE.match(provided_hex):
        return False
    expected_hex = hmac.new(secret_bytes, raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_hex, provided_hex)


def _verify_standard_signature(
    secret_bytes: bytes,
    delivery_id: str,
    raw_timestamp: str,
    raw_body: bytes,
    sig_header: str,
) -> bool:
    signed_bytes = f"{delivery_id}.{raw_timestamp}.".encode() + raw_body
    expected_b64 = base64.b64encode(hmac.new(secret_bytes, signed_bytes, hashlib.sha256).digest()).decode("ascii")
    for token in sig_header.split():
        if token.startswith("v1,"):
            provided_b64 = token[3:].strip()
            if provided_b64 and hmac.compare_digest(expected_b64, provided_b64):
                return True
    return False


def verify_webhook_request(
    *,
    provider: ProviderKind,
    raw_body: bytes,
    headers: Mapping[str, str],
    current_key: KeyCandidate | None,
    previous_key: KeyCandidate | None = None,
    now: datetime | None = None,
    tolerance_seconds: int = DEFAULT_TIMESTAMP_TOLERANCE_SECONDS,
    require_timestamp: bool = False,
) -> VerifiedWebhook:
    """Verify body cap, Content-Type, timestamp freshness, and raw-bytes HMAC before any JSON parsing."""
    if len(raw_body) > MAX_WEBHOOK_BODY_BYTES:
        raise EventPayloadTooLargeError("PAYLOAD_TOO_LARGE")

    hdr = _lower_headers(headers)
    media_type = parse_json_content_type(hdr.get("content-type"))

    if current_key is None or not current_key.secret or not current_key.secret.strip():
        raise EventSignatureError("MISSING_SIGNING_SECRET")

    if tolerance_seconds <= 0 or tolerance_seconds > MAX_TIMESTAMP_TOLERANCE_SECONDS:
        raise EventValidationError("INVALID_TIMESTAMP_TOLERANCE")

    eval_now = (now or datetime.now(UTC)).astimezone(UTC)

    sig_hub = hdr.get("x-hub-signature-256", "")
    sig_std = hdr.get("webhook-signature", "")
    raw_ts = hdr.get("webhook-timestamp") or hdr.get("x-webhook-timestamp") or ""

    if provider == "github":
        delivery_id = hdr.get("x-github-delivery") or ""
        if not delivery_id or len(delivery_id) > 256 or any(ord(c) < 32 for c in delivery_id):
            raise EventSignatureError("MISSING_DELIVERY_ID")
        source_ts: datetime | None = None
        timestamp_checked = False
        if raw_ts:
            source_ts = _parse_timestamp(raw_ts)
            delta = abs((eval_now - source_ts).total_seconds())
            if delta > tolerance_seconds:
                raise EventSignatureError("TIMESTAMP_EXPIRED")
            timestamp_checked = True
        elif require_timestamp:
            raise EventSignatureError("MISSING_TIMESTAMP")
        if not sig_hub:
            raise EventSignatureError("MISSING_SIGNATURE")
        event_type = hdr.get("x-github-event") or ""

        def _matches(secret_bytes: bytes) -> bool:
            return _verify_github_signature(secret_bytes, raw_body, sig_hub)

    elif provider == "webhook":
        delivery_id = hdr.get("webhook-id") or hdr.get("x-delivery-id") or ""
        if not delivery_id or len(delivery_id) > 256 or any(ord(c) < 32 for c in delivery_id):
            raise EventSignatureError("MISSING_DELIVERY_ID")
        if not raw_ts:
            raise EventSignatureError("MISSING_TIMESTAMP")
        source_ts = _parse_timestamp(raw_ts)
        delta = abs((eval_now - source_ts).total_seconds())
        if delta > tolerance_seconds:
            raise EventSignatureError("TIMESTAMP_EXPIRED")
        timestamp_checked = True
        if not sig_std:
            raise EventSignatureError("MISSING_SIGNATURE")
        event_type = hdr.get("webhook-event") or hdr.get("x-event-type") or "webhook.event"

        def _matches(secret_bytes: bytes) -> bool:
            return _verify_standard_signature(secret_bytes, delivery_id, raw_ts, raw_body, sig_std)

    else:
        raise EventSignatureError("UNSUPPORTED_WEBHOOK_PROVIDER")

    matched_version: int | None = None
    used_prev = False
    if _matches(current_key.secret):
        matched_version = current_key.key_version
    elif (
        previous_key is not None
        and previous_key.secret
        and previous_key.expires_at is not None
        and eval_now <= previous_key.expires_at.astimezone(UTC)
        and _matches(previous_key.secret)
    ):
        matched_version = previous_key.key_version
        used_prev = True

    if matched_version is None:
        raise EventSignatureError("INVALID_SIGNATURE")

    if not event_type or len(event_type) > 128 or any(ord(c) < 32 for c in event_type):
        raise EventValidationError("MISSING_EVENT_TYPE")

    return VerifiedWebhook(
        provider=provider,
        delivery_id=delivery_id,
        event_type=event_type,
        content_type=media_type,
        body_sha256=hashlib.sha256(raw_body).hexdigest(),
        signature_key_version=matched_version,
        used_previous_key=used_prev,
        timestamp_checked=timestamp_checked,
        source_timestamp=source_ts,
    )
