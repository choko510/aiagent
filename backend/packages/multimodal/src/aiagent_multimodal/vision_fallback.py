"""External Vision Fallback policy, crop redaction, hardened consent, and ModelGateway adapter (SPEC-GAP-0069, R16-02).

Fail-closed design:
- Local-first: if local parsing/OCR already resolved all requested fields cleanly,
  zero external calls are made and the decision is ``LOCAL_SUFFICIENT``.
- Mandatory gates checked in deterministic order before any external gateway call:
  1. Explicit, cryptographically signed, scope-bound, non-expired, non-revoked user consent
     bound to (user_id, tenant_id, workspace_id, artifact_id, provider_id, scope, expires_at)
     -> ``VISION_CONSENT_REQUIRED``
  2. Attested & authorized provider capability via ModelGateway (NO direct provider HTTP)
     -> ``VISION_PROVIDER_UNAVAILABLE``
  3. Pricing & retry-safe atomic budget reservation (``<= $0.20`` hard cap and
     ``MmiLimits.max_vision_cost_usd`` / ``max_vision_tokens`` via Cost Guard) -> ``MODEL_BUDGET``
  4. Data retention policy (``zero_retention`` or explicitly consented policy inside signed token)
     -> ``VISION_RETENTION_POLICY_BLOCKED``
  5. Image scope & redaction (``<= 3`` crops, ``<= 4MP`` per crop, ALL EXIF/GPS stripped,
     PII/region redaction boxes blacked out via Pillow before hashing/sending, explicit
     ``redaction_scope`` & ``residual_pii_risk_disclosed=True``, never marking PII fully removed)
  6. Result provenance & re-anchoring: every vision proposal carries full gateway provenance
     and starts as ``verification="unverified"`` until independently re-anchored.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import threading
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any, Final, Protocol, runtime_checkable

from .contracts import MmiCandidate, MmiRequestV1, MmiSourceLocator
from .errors import MmiError
from .limits import MmiLimits
from .parsers.base import Document
from .vision_authority import (
    DurableVisionConsentRecord,
    DurableVisionConsentStore,
    compute_crop_scope_hash,
)

HARD_MAX_VISION_COST_USD: Final[Decimal] = Decimal("0.20")
HARD_MAX_VISION_CROPS: Final[int] = 3
HARD_MAX_CROP_PIXELS: Final[int] = 4_000_000
DEFAULT_LOW_CONFIDENCE_THRESHOLD: Final[float] = 60.0
ZERO_RETENTION_POLICY: Final[str] = "zero_retention"
DEFAULT_VISION_CONSENT_SCOPE: Final[str] = "external_vision"

DECISION_LOCAL_SUFFICIENT: Final[str] = "LOCAL_SUFFICIENT"
DECISION_ALLOWED: Final[str] = "ALLOWED"
DECISION_CONSENT_REQUIRED: Final[str] = "VISION_CONSENT_REQUIRED"
DECISION_PROVIDER_UNAVAILABLE: Final[str] = "VISION_PROVIDER_UNAVAILABLE"
DECISION_MODEL_BUDGET: Final[str] = "MODEL_BUDGET"
DECISION_RETENTION_BLOCKED: Final[str] = "VISION_RETENTION_POLICY_BLOCKED"
DECISION_SCOPE_EXCEEDED: Final[str] = "VISION_SCOPE_EXCEEDED"
DECISION_CROP_TOO_LARGE: Final[str] = "VISION_CROP_TOO_LARGE"
DECISION_INVALID_IMAGE: Final[str] = "VISION_INVALID_IMAGE"

_PROCESS_EPHEMERAL_CONSENT_SECRET: Final[bytes] = secrets.token_bytes(32)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _parse_iso_utc(value: str | None) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def _to_decimal(value: Decimal | str | int | float | None) -> Decimal | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError):
        return None
    if not dec.is_finite():
        return None
    return dec


def _validate_normalized_bbox(bbox: Sequence[float]) -> tuple[float, float, float, float]:
    if len(bbox) != 4:
        raise ValueError("normalized_bbox must have 4 coordinates [x0, y0, x1, y1]")
    x0, y0, x1, y1 = (float(v) for v in bbox)
    if any(v < 0.0 or v > 1.0 for v in (x0, y0, x1, y1)) or x1 <= x0 or y1 <= y0:
        raise ValueError("normalized_bbox must lie in [0, 1]^4 with x1 > x0 and y1 > y0")
    return (x0, y0, x1, y1)


def _parse_consent_token_envelope(token: str) -> tuple[dict[str, Any], bytes, str] | None:
    """Parse ``v1.<b64u_payload>.<b64u_sig>`` into (payload_dict, sig_bytes, payload_b64)."""
    if not isinstance(token, str) or not token.startswith("v1."):
        return None
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "v1" or not parts[1] or not parts[2]:
        return None
    try:
        payload_bytes = _b64u_decode(parts[1])
        sig_bytes = _b64u_decode(parts[2])
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict) or len(sig_bytes) != 32:
        return None
    if payload.get("v") != 1:
        return None
    required_str_fields = (
        "cid",
        "user_id",
        "tenant_id",
        "workspace_id",
        "artifact_id",
        "provider_id",
        "scope",
        "expires_at",
    )
    for key in required_str_fields:
        val = payload.get(key)
        if not isinstance(val, str) or not val.strip() or val.strip() == "*":
            return None
    return payload, sig_bytes, parts[1]


class VisionConsentRevocationRegistry:
    """Thread-safe revocation registry for vision consent IDs and token digests."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._revoked_cids: dict[str, str] = {}
        self._revoked_token_hashes: dict[str, str] = {}

    def revoke(
        self,
        *,
        consent_id: str | None = None,
        consent_token: str | None = None,
        reason: str = "user_revoked",
    ) -> None:
        if not consent_id and not consent_token:
            raise ValueError("revoke requires consent_id or consent_token")
        with self._lock:
            if consent_id:
                self._revoked_cids[consent_id.strip()] = reason
            if consent_token:
                tok_hash = hashlib.sha256(consent_token.encode("utf-8")).hexdigest()
                self._revoked_token_hashes[tok_hash] = reason
                parsed = _parse_consent_token_envelope(consent_token)
                if parsed is not None:
                    self._revoked_cids[str(parsed[0]["cid"])] = reason

    def is_revoked(self, *, consent_id: str | None = None, consent_token: str | None = None) -> bool:
        with self._lock:
            if consent_id and consent_id.strip() in self._revoked_cids:
                return True
            if consent_token:
                tok_hash = hashlib.sha256(consent_token.encode("utf-8")).hexdigest()
                if tok_hash in self._revoked_token_hashes:
                    return True
                parsed = _parse_consent_token_envelope(consent_token)
                if parsed is not None and str(parsed[0]["cid"]) in self._revoked_cids:
                    return True
            return False

    def clear(self) -> None:
        with self._lock:
            self._revoked_cids.clear()
            self._revoked_token_hashes.clear()


DEFAULT_CONSENT_REVOCATION_REGISTRY: Final[VisionConsentRevocationRegistry] = VisionConsentRevocationRegistry()


@dataclass(frozen=True, slots=True)
class VisionConsent:
    """Explicit, cryptographically bound user consent envelope required before any external vision call."""

    granted: bool = False
    consent_token: str = ""
    consented_retention_policies: tuple[str, ...] = ()
    granted_by_user_id: str | None = None
    tenant_id: str | None = None
    workspace_id: str | None = None
    artifact_id: str | None = None
    provider_id: str | None = None
    scope: str = DEFAULT_VISION_CONSENT_SCOPE
    expires_at: str | None = None
    consent_id: str | None = None
    content_hash: str | None = None
    crop_scope_hash: str | None = None

    @property
    def is_valid(self) -> bool:
        """Structural & expiry check; NEVER accepts arbitrary non-empty token strings."""
        if not self.granted or not isinstance(self.consent_token, str):
            return False
        parsed = _parse_consent_token_envelope(self.consent_token)
        if parsed is None:
            return False
        payload, _, _ = parsed
        exp = _parse_iso_utc(payload.get("expires_at"))
        if exp is None or exp <= _utc_now():
            return False
        if self.granted_by_user_id and payload["user_id"] != self.granted_by_user_id:
            return False
        if self.tenant_id and payload["tenant_id"] != self.tenant_id:
            return False
        if self.workspace_id and payload["workspace_id"] != self.workspace_id:
            return False
        if self.artifact_id and payload["artifact_id"] != self.artifact_id:
            return False
        if self.provider_id and payload["provider_id"] != self.provider_id:
            return False
        if self.scope and payload["scope"] != self.scope:
            return False
        return not (self.consent_id and payload["cid"] != self.consent_id)

    def allows_retention_policy(self, policy: str | None) -> bool:
        if not policy or not isinstance(policy, str):
            return False
        normalized = policy.strip().lower()
        if normalized == ZERO_RETENTION_POLICY:
            return True
        parsed = _parse_consent_token_envelope(self.consent_token)
        if parsed is not None:
            token_policies = {
                str(p).strip().lower() for p in (parsed[0].get("retention_policies") or ()) if isinstance(p, str)
            }
            return normalized in token_policies
        return False


class VisionConsentVerifier:
    """Issues and cryptographically verifies HMAC-SHA256 bound VisionConsent tokens with durable revocation checks (R17-02)."""

    def __init__(
        self,
        *,
        secret: bytes | str | None = None,
        revocation_registry: VisionConsentRevocationRegistry | None = None,
        consent_store: DurableVisionConsentStore | None = None,
        profile: str | None = None,
        require_configured_secret: bool | None = None,
    ) -> None:
        eff_profile = (
            (profile if profile is not None else os.environ.get("AIAGENT_PROFILE", "development")).strip().lower()
        )
        must_secret = (
            (eff_profile == "production") if require_configured_secret is None else bool(require_configured_secret)
        )
        if secret is None:
            env_secret = os.environ.get("AIAGENT_VISION_CONSENT_SECRET", "").strip()
            if env_secret:
                self._secret = env_secret.encode("utf-8")
            elif must_secret:
                raise ValueError(
                    "AIAGENT_VISION_CONSENT_SECRET is required in production (ephemeral fallback forbidden)"
                )
            else:
                self._secret = _PROCESS_EPHEMERAL_CONSENT_SECRET
        elif isinstance(secret, str):
            if not secret.strip():
                raise ValueError("consent signing secret must be non-empty")
            self._secret = secret.encode("utf-8")
        else:
            if not secret:
                raise ValueError("consent signing secret must be non-empty")
            self._secret = bytes(secret)
        self._profile = eff_profile
        self.consent_store = consent_store
        self.revocation_registry = (
            revocation_registry if revocation_registry is not None else DEFAULT_CONSENT_REVOCATION_REGISTRY
        )

    def _sign(self, payload_b64: str) -> bytes:
        return hmac.new(self._secret, f"v1.{payload_b64}".encode("ascii"), hashlib.sha256).digest()

    def issue_consent(
        self,
        *,
        user_id: str,
        tenant_id: str,
        workspace_id: str,
        artifact_id: str,
        provider_id: str,
        scope: str = DEFAULT_VISION_CONSENT_SCOPE,
        expires_at: str | None = None,
        ttl_seconds: int = 300,
        consented_retention_policies: Sequence[str] = (),
        consent_id: str | None = None,
        content_hash: str | None = None,
        crop_scope_hash: str | None = None,
        policy_revision: str = "policy:default",
        issuer_id: str | None = None,
        approver_id: str | None = None,
        consent_revision: int = 1,
    ) -> VisionConsent:
        for name, val in (
            ("user_id", user_id),
            ("tenant_id", tenant_id),
            ("workspace_id", workspace_id),
            ("artifact_id", artifact_id),
            ("provider_id", provider_id),
            ("scope", scope),
        ):
            if not isinstance(val, str) or not val.strip() or val.strip() == "*":
                raise ValueError(f"{name} must be a non-empty non-wildcard string")
        now = _utc_now()
        exp_iso = expires_at if expires_at is not None else _iso_utc(now + timedelta(seconds=max(1, int(ttl_seconds))))
        if _parse_iso_utc(exp_iso) is None:
            raise ValueError("expires_at must be a valid ISO-8601 UTC timestamp")
        cid = consent_id or f"vc_{uuid.uuid4().hex}"
        norm_policies = tuple(
            dict.fromkeys(p.strip().lower() for p in consented_retention_policies if isinstance(p, str) and p.strip())
        )
        payload = {
            "v": 1,
            "cid": cid,
            "user_id": user_id.strip(),
            "tenant_id": tenant_id.strip(),
            "workspace_id": workspace_id.strip(),
            "artifact_id": artifact_id.strip(),
            "provider_id": provider_id.strip(),
            "scope": scope.strip(),
            "retention_policies": list(norm_policies),
            "issued_at": _iso_utc(now),
            "expires_at": exp_iso,
            "policy_revision": policy_revision.strip() or "policy:default",
            "issuer_id": (issuer_id or user_id).strip(),
            "approver_id": (approver_id or user_id).strip(),
            "consent_revision": max(1, int(consent_revision)),
        }
        if content_hash:
            payload["content_hash"] = content_hash.strip().lower()
        if crop_scope_hash:
            payload["crop_scope_hash"] = crop_scope_hash.strip().lower()
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload_b64 = _b64u_encode(canonical)
        sig_b64 = _b64u_encode(self._sign(payload_b64))
        token = f"v1.{payload_b64}.{sig_b64}"
        eff_content_hash = content_hash.strip().lower() if content_hash else None
        eff_crop_hash = crop_scope_hash.strip().lower() if crop_scope_hash else None
        if self.consent_store is not None:
            self.consent_store.save_consent(
                DurableVisionConsentRecord(
                    consent_id=cid,
                    tenant_id=tenant_id.strip(),
                    owner_user_id=user_id.strip(),
                    workspace_id=workspace_id.strip(),
                    artifact_id=artifact_id.strip(),
                    content_hash=eff_content_hash or ("0" * 64),
                    provider_id=provider_id.strip(),
                    scope=scope.strip(),
                    crop_scope_hash=eff_crop_hash or ("0" * 64),
                    retention_policies=norm_policies,
                    policy_revision=str(payload["policy_revision"]),
                    issuer_id=str(payload["issuer_id"]),
                    approver_id=str(payload["approver_id"]),
                    consent_revision=max(1, int(consent_revision)),
                    token_sha256=hashlib.sha256(token.encode("utf-8")).hexdigest(),
                    expires_at=exp_iso,
                )
            )
        return VisionConsent(
            granted=True,
            consent_token=token,
            consented_retention_policies=norm_policies,
            granted_by_user_id=user_id.strip(),
            tenant_id=tenant_id.strip(),
            workspace_id=workspace_id.strip(),
            artifact_id=artifact_id.strip(),
            provider_id=provider_id.strip(),
            scope=scope.strip(),
            expires_at=exp_iso,
            consent_id=cid,
            content_hash=eff_content_hash,
            crop_scope_hash=eff_crop_hash,
        )

    def revoke(
        self,
        *,
        consent_id: str | None = None,
        consent_token: str | None = None,
        tenant_id: str | None = None,
        reason: str = "user_revoked",
    ) -> None:
        self.revocation_registry.revoke(consent_id=consent_id, consent_token=consent_token, reason=reason)
        if self.consent_store is not None:
            tok_sha = hashlib.sha256(consent_token.encode("utf-8")).hexdigest() if consent_token else None
            eff_cid = consent_id
            eff_tid = tenant_id
            if consent_token:
                parsed = _parse_consent_token_envelope(consent_token)
                if parsed is not None:
                    eff_cid = eff_cid or str(parsed[0]["cid"])
                    eff_tid = eff_tid or str(parsed[0]["tenant_id"])
            if eff_tid or eff_cid or tok_sha:
                self.consent_store.revoke_consent(
                    tenant_id=eff_tid,
                    consent_id=eff_cid,
                    token_sha256=tok_sha,
                    reason=reason,
                )

    def verify(
        self,
        consent: VisionConsent | None,
        *,
        expected_user_id: str | None,
        expected_tenant_id: str | None,
        expected_workspace_id: str | None,
        expected_artifact_id: str,
        expected_provider_id: str,
        expected_scope: str = DEFAULT_VISION_CONSENT_SCOPE,
        expected_content_hash: str | None = None,
        expected_crop_scope_hash: str | None = None,
        now: datetime | None = None,
    ) -> tuple[bool, str]:
        if consent is None or not consent.granted:
            return False, "explicit user consent (granted=True) is required"
        parsed = _parse_consent_token_envelope(consent.consent_token)
        if parsed is None:
            return False, "vision consent token is malformed or unsigned (arbitrary tokens are forbidden)"
        payload, sig_bytes, payload_b64 = parsed

        expected_sig = self._sign(payload_b64)
        if not hmac.compare_digest(sig_bytes, expected_sig):
            return False, "vision consent token signature verification failed (forged or tampered)"

        check_now = now or _utc_now()
        exp = _parse_iso_utc(payload.get("expires_at"))
        if exp is None or exp <= check_now:
            return False, "vision consent token has expired"

        cid = str(payload["cid"])
        tok_sha = hashlib.sha256(consent.consent_token.encode("utf-8")).hexdigest()
        if self.revocation_registry.is_revoked(consent_id=cid, consent_token=consent.consent_token):
            return False, "vision consent token has been revoked"
        if self.consent_store is not None and self.consent_store.is_revoked(
            tenant_id=str(payload["tenant_id"]),
            consent_id=cid,
            token_sha256=tok_sha,
        ):
            return False, "vision consent token has been revoked (durable store)"

        # Require caller principal context for full binding verification (fail closed).
        if not expected_user_id or not expected_tenant_id or not expected_workspace_id:
            return False, "user_id, tenant_id, and workspace_id binding context is required for external vision"

        bindings = (
            ("user_id", expected_user_id, consent.granted_by_user_id),
            ("tenant_id", expected_tenant_id, consent.tenant_id),
            ("workspace_id", expected_workspace_id, consent.workspace_id),
            ("artifact_id", expected_artifact_id, consent.artifact_id),
            ("provider_id", expected_provider_id, consent.provider_id),
            ("scope", expected_scope, consent.scope),
        )
        for field_name, expected_val, declared_val in bindings:
            token_val = payload.get(field_name)
            if token_val != expected_val:
                return False, f"vision consent {field_name} mismatch"
            if declared_val and declared_val != token_val:
                return False, f"vision consent envelope {field_name} disagrees with signed token"

        tok_content_hash = payload.get("content_hash")
        if (
            expected_content_hash
            and tok_content_hash
            and str(tok_content_hash).lower() != expected_content_hash.strip().lower()
        ):
            return False, "vision consent content_hash mismatch (artifact modified)"
        tok_crop_hash = payload.get("crop_scope_hash")
        if (
            expected_crop_scope_hash
            and tok_crop_hash
            and str(tok_crop_hash).lower() != expected_crop_scope_hash.strip().lower()
        ):
            return False, "vision consent crop_scope_hash mismatch (crop scope changed)"
        if self.consent_store is not None:
            stored = self.consent_store.get_consent(str(payload["tenant_id"]), cid)
            if stored is not None:
                if stored.revoked_at is not None:
                    return False, "vision consent has been revoked"
                if (
                    expected_content_hash
                    and stored.content_hash != "0" * 64
                    and stored.content_hash != expected_content_hash.strip().lower()
                ):
                    return False, "vision consent content_hash mismatch against durable record"
                if (
                    expected_crop_scope_hash
                    and stored.crop_scope_hash != "0" * 64
                    and stored.crop_scope_hash != expected_crop_scope_hash.strip().lower()
                ):
                    return False, "vision consent crop_scope_hash mismatch against durable record"
                if stored.provider_id != expected_provider_id:
                    return False, "vision consent provider_id mismatch against durable record"
        return True, "consent verified"


@dataclass(frozen=True, slots=True)
class VisionProviderAttestation:
    """Provider capability, authorization, pricing & retention attestation issued by ModelGateway."""

    available: bool
    provider: str = ""
    model: str = ""
    via_model_gateway: bool = True
    supports_vision: bool = True
    authorized: bool = True
    retention_policy: str = ""
    estimated_cost_usd: Decimal | str | None = None
    estimated_tokens: int = 0
    reason: str = ""

    @property
    def is_attested(self) -> bool:
        return bool(
            self.available
            and self.authorized
            and self.via_model_gateway
            and self.supports_vision
            and self.provider.strip()
            and self.model.strip()
        )


@dataclass(frozen=True, slots=True)
class VisionFallbackPolicy:
    """Fail-closed policy governing external vision fallback (SPEC-GAP-0069)."""

    local_first: bool = True
    require_explicit_consent: bool = True
    require_model_gateway: bool = True
    max_cost_usd: Decimal = HARD_MAX_VISION_COST_USD
    max_tokens: int = 4_096
    max_crops: int = HARD_MAX_VISION_CROPS
    max_crop_pixels: int = HARD_MAX_CROP_PIXELS
    require_zero_retention_or_consent: bool = True
    require_exif_strip: bool = True
    require_pii_redaction: bool = True
    low_confidence_threshold: float = DEFAULT_LOW_CONFIDENCE_THRESHOLD

    def __post_init__(self) -> None:
        cost = _to_decimal(self.max_cost_usd)
        if cost is None or cost < Decimal("0") or cost > HARD_MAX_VISION_COST_USD:
            raise ValueError(f"max_cost_usd must be within [0, {HARD_MAX_VISION_COST_USD}]")
        if self.max_crops < 1 or self.max_crops > HARD_MAX_VISION_CROPS:
            raise ValueError(f"max_crops must be within 1..{HARD_MAX_VISION_CROPS}")
        if self.max_crop_pixels < 1 or self.max_crop_pixels > HARD_MAX_CROP_PIXELS:
            raise ValueError(f"max_crop_pixels must be within 1..{HARD_MAX_CROP_PIXELS}")
        if self.max_tokens < 1:
            raise ValueError("max_tokens must be >= 1")

    def effective_max_cost_usd(self, limits: MmiLimits) -> Decimal:
        limit_cost = _to_decimal(limits.max_vision_cost_usd)
        if limit_cost is None or limit_cost < Decimal("0"):
            return Decimal("0.00")
        return min(self.max_cost_usd, limit_cost, HARD_MAX_VISION_COST_USD)

    def effective_max_tokens(self, limits: MmiLimits) -> int:
        return min(self.max_tokens, int(limits.max_vision_tokens))

    def effective_max_crops(self, limits: MmiLimits) -> int:
        return min(self.max_crops, int(limits.max_vision_crops), HARD_MAX_VISION_CROPS)

    def effective_max_crop_pixels(self, limits: MmiLimits) -> int:
        return min(self.max_crop_pixels, int(limits.max_render_pixels_per_page), HARD_MAX_CROP_PIXELS)

    def to_capability_dict(self, *, enabled: bool, reason: str) -> dict[str, Any]:
        return {
            "enabled": bool(enabled),
            "reason": reason,
            "localFirst": self.local_first,
            "requiresExplicitConsent": self.require_explicit_consent,
            "requiresModelGateway": self.require_model_gateway,
            "directProviderHttpAllowed": False,
            "maxCostUsd": f"{self.max_cost_usd:.2f}",
            "maxTokens": self.max_tokens,
            "maxCrops": self.max_crops,
            "maxCropPixels": self.max_crop_pixels,
            "retentionPolicy": "zero_retention_or_explicit_consent",
            "exifStrippingRequired": self.require_exif_strip,
            "piiRedactionRequired": self.require_pii_redaction,
            "residualPiiRiskDisclosed": True,
            "verificationPolicy": "unverified_until_independently_reanchored",
        }


@dataclass(frozen=True, slots=True)
class VisionFallbackDecision:
    """Auditable gate verdict for an external vision fallback attempt."""

    allowed: bool
    code: str
    reason: str
    invoked: bool = False
    provider: str | None = None
    model: str | None = None
    estimated_cost_usd: str | None = None
    estimated_tokens: int = 0
    crop_count: int = 0
    crop_sha256s: tuple[str, ...] = ()
    gate_failed: str | None = None
    redaction_scope: str | None = None
    residual_pii_risk_disclosed: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "code": self.code,
            "reason": self.reason,
            "invoked": self.invoked,
            "provider": self.provider,
            "model": self.model,
            "estimatedCostUsd": self.estimated_cost_usd,
            "estimatedTokens": self.estimated_tokens,
            "cropCount": self.crop_count,
            "cropSha256s": list(self.crop_sha256s),
            "gateFailed": self.gate_failed,
            "redactionScope": self.redaction_scope,
            "residualPiiRiskDisclosed": self.residual_pii_risk_disclosed,
        }


@dataclass(frozen=True, slots=True)
class CropSpec:
    """Normalized crop specification prior to redaction & EXIF stripping."""

    crop_id: str
    normalized_bbox: tuple[float, float, float, float] = (0.0, 0.0, 1.0, 1.0)
    redacted_regions: tuple[tuple[float, float, float, float], ...] = ()
    page1: int | None = None


@dataclass(frozen=True, slots=True)
class RedactedCrop:
    """EXIF/GPS-stripped, redaction-annotated image crop safe to forward to ModelGateway."""

    crop_id: str
    image_bytes: bytes
    width_px: int
    height_px: int
    crop_sha256: str
    source_artifact_id: str
    source_sha256: str
    normalized_bbox: tuple[float, float, float, float] = (0.0, 0.0, 1.0, 1.0)
    redacted_regions: tuple[tuple[float, float, float, float], ...] = ()
    mime_type: str = "image/png"
    exif_stripped: bool = True
    redacted: bool = False
    redaction_scope: str = "none_applied"
    residual_pii_risk_disclosed: bool = True
    pii_fully_removed: bool = False
    page1: int | None = None

    def __post_init__(self) -> None:
        if self.width_px < 1 or self.height_px < 1:
            raise ValueError("crop dimensions must be positive")
        if self.pixels > HARD_MAX_CROP_PIXELS:
            raise ValueError(f"crop exceeds 4MP ceiling ({self.pixels} > {HARD_MAX_CROP_PIXELS})")
        if not self.exif_stripped:
            raise ValueError("RedactedCrop must be EXIF-stripped")
        if not self.residual_pii_risk_disclosed:
            raise ValueError("residual_pii_risk_disclosed must always be True")
        if self.pii_fully_removed:
            raise ValueError("pii_fully_removed must never be True; undetected PII risk always remains")
        if self.redacted and not self.redacted_regions:
            raise ValueError("redacted cannot be True when redacted_regions is empty")
        expected_sha = hashlib.sha256(self.image_bytes).hexdigest()
        if self.crop_sha256 != expected_sha:
            raise ValueError("crop_sha256 must match sha256(image_bytes)")

    @property
    def pixels(self) -> int:
        return self.width_px * self.height_px


def prepare_redacted_crop(
    raw_image_bytes: bytes,
    *,
    crop_id: str,
    source_artifact_id: str,
    source_sha256: str,
    normalized_bbox: Sequence[float] = (0.0, 0.0, 1.0, 1.0),
    redacted_regions: Sequence[Sequence[float]] = (),
    max_crop_pixels: int = HARD_MAX_CROP_PIXELS,
    page1: int | None = None,
) -> RedactedCrop:
    """Crop an image, strip ALL EXIF/GPS/auxiliary metadata, and black out redacted PII boxes.

    Redacted regions are specified in normalized ``[x0, y0, x1, y1]`` coordinates relative
    to the cropped region (each coordinate in ``[0.0, 1.0]``). Explicitly records
    ``redaction_scope`` and ``residual_pii_risk_disclosed=True``, and NEVER marks PII as
    fully removed (especially when ``redacted_regions`` is empty).
    """
    bbox = _validate_normalized_bbox(normalized_bbox)
    validated_redactions = tuple(_validate_normalized_bbox(r) for r in redacted_regions)
    pixel_limit = min(int(max_crop_pixels), HARD_MAX_CROP_PIXELS)

    from PIL import Image, ImageDraw, ImageOps
    from PIL.PngImagePlugin import PngInfo

    try:
        with Image.open(io.BytesIO(raw_image_bytes)) as opened:
            # Apply EXIF orientation to pixels, then discard all metadata by creating a clean RGB copy.
            oriented = ImageOps.exif_transpose(opened)
            rgb = oriented.convert("RGB")
            full_w, full_h = rgb.size
            x0 = max(0, min(full_w - 1, round(bbox[0] * full_w)))
            y0 = max(0, min(full_h - 1, round(bbox[1] * full_h)))
            x1 = max(x0 + 1, min(full_w, round(bbox[2] * full_w)))
            y1 = max(y0 + 1, min(full_h, round(bbox[3] * full_h)))
            cropped = rgb.crop((x0, y0, x1, y1))
            crop_w, crop_h = cropped.size
            if crop_w * crop_h > pixel_limit:
                raise MmiError(
                    "PIXEL_LIMIT",
                    f"vision crop exceeds pixel limit ({crop_w * crop_h} > {pixel_limit})",
                )
            # Copy raw pixels into a brand-new Image so zero EXIF/GPS/ICC/XMP metadata can survive.
            clean = Image.new("RGB", (crop_w, crop_h))
            clean.paste(cropped, (0, 0))
    except MmiError:
        raise
    except Exception as exc:
        raise MmiError("BAD_ARCHIVE", "failed to decode image for vision redaction") from exc

    if validated_redactions:
        draw = ImageDraw.Draw(clean)
        for rx0, ry0, rx1, ry1 in validated_redactions:
            px0 = max(0, min(crop_w - 1, round(rx0 * crop_w)))
            py0 = max(0, min(crop_h - 1, round(ry0 * crop_h)))
            px1 = max(px0 + 1, min(crop_w, round(rx1 * crop_w)))
            py1 = max(py0 + 1, min(crop_h, round(ry1 * crop_h)))
            draw.rectangle([px0, py0, px1, py1], fill=(0, 0, 0))

    buf = io.BytesIO()
    clean.save(buf, format="PNG", pnginfo=PngInfo())
    sanitized_bytes = buf.getvalue()
    crop_sha = hashlib.sha256(sanitized_bytes).hexdigest()
    has_boxes = bool(validated_redactions)
    return RedactedCrop(
        crop_id=crop_id,
        image_bytes=sanitized_bytes,
        width_px=crop_w,
        height_px=crop_h,
        crop_sha256=crop_sha,
        source_artifact_id=source_artifact_id,
        source_sha256=source_sha256,
        normalized_bbox=bbox,
        redacted_regions=validated_redactions,
        mime_type="image/png",
        exif_stripped=True,
        redacted=has_boxes,
        redaction_scope="user_specified_boxes" if has_boxes else "none_applied",
        residual_pii_risk_disclosed=True,
        pii_fully_removed=False,
        page1=page1,
    )


@dataclass(frozen=True, slots=True)
class VisionProposal:
    """Raw structured proposal returned by the ModelGateway vision callback."""

    field_key: str
    raw_text: str | None
    normalized: Mapping[str, Any] | None = None
    confidence: float | None = None
    crop_id: str | None = None
    conditions: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class VisionGatewayResponse:
    """Structured response from ModelGateway's vision execution callback."""

    proposals: tuple[VisionProposal, ...] = ()
    actual_cost_usd: Decimal | str | None = None
    actual_tokens: int = 0
    attempt_id: str | None = None


@dataclass(frozen=True, slots=True)
class VisionFallbackResult:
    decision: VisionFallbackDecision
    candidates: tuple[MmiCandidate, ...] = ()
    crops: tuple[RedactedCrop, ...] = ()
    actual_cost_usd: str | None = None
    actual_tokens: int = 0


@runtime_checkable
class ModelGatewayCostGuard(Protocol):
    """Protocol for ModelGateway Cost Guard budget checks."""

    def check_vision_budget(
        self,
        *,
        estimated_cost_usd: Decimal,
        estimated_tokens: int,
        max_cost_usd: Decimal,
        max_tokens: int,
        provider: str,
        model: str,
    ) -> tuple[bool, str]: ...


class AtomicVisionCostGuard:
    """Thread-safe, retry-safe atomic budget reservation guard capped at HARD_MAX_VISION_COST_USD ($0.20)."""

    def __init__(self, *, max_total_usd: Decimal = HARD_MAX_VISION_COST_USD) -> None:
        cap = _to_decimal(max_total_usd)
        if cap is None or cap < Decimal("0") or cap > HARD_MAX_VISION_COST_USD:
            raise ValueError(f"max_total_usd must be within [0, {HARD_MAX_VISION_COST_USD}]")
        self._hard_cap = cap
        self._lock = threading.Lock()
        # budget_key -> {reservation_id: Decimal(reserved_or_spent)}
        self._ledger: dict[str, dict[str, Decimal]] = {}
        # (budget_key, attempt_key) -> list of reservation_ids (audit trail; every dispatch consumes a fresh slice)
        self._attempts: dict[tuple[str, str], list[str]] = {}

    def check_vision_budget(
        self,
        *,
        estimated_cost_usd: Decimal,
        estimated_tokens: int,
        max_cost_usd: Decimal,
        max_tokens: int,
        provider: str,
        model: str,
    ) -> tuple[bool, str]:
        _ = (provider, model)
        eff_cap = min(self._hard_cap, max_cost_usd, HARD_MAX_VISION_COST_USD)
        if estimated_cost_usd < Decimal("0") or estimated_cost_usd > eff_cap:
            return False, f"estimated vision cost ${estimated_cost_usd:.4f} exceeds hard cap ${eff_cap:.2f}"
        if estimated_tokens < 0 or estimated_tokens > max_tokens:
            return False, f"estimated vision tokens {estimated_tokens} exceeds cap {max_tokens}"
        return True, "budget approved"

    def reserve(
        self,
        *,
        budget_key: str,
        attempt_key: str | None,
        estimated_cost_usd: Decimal,
        estimated_tokens: int,
        max_cost_usd: Decimal,
        max_tokens: int,
        provider: str,
        model: str,
    ) -> tuple[bool, str, str | None]:
        ok, reason = self.check_vision_budget(
            estimated_cost_usd=estimated_cost_usd,
            estimated_tokens=estimated_tokens,
            max_cost_usd=max_cost_usd,
            max_tokens=max_tokens,
            provider=provider,
            model=model,
        )
        if not ok:
            return False, reason, None
        eff_cap = min(self._hard_cap, max_cost_usd, HARD_MAX_VISION_COST_USD)
        with self._lock:
            bucket = self._ledger.setdefault(budget_key, {})
            current_total = sum(bucket.values(), Decimal("0"))
            if current_total + estimated_cost_usd > eff_cap:
                return (
                    False,
                    (
                        f"cumulative vision budget ${current_total + estimated_cost_usd:.4f} "
                        f"would exceed hard cap ${eff_cap:.2f}"
                    ),
                    None,
                )
            # Every actual upstream dispatch MUST consume its own budget slice against the hard cap;
            # never reuse an existing reservation for a repeated attempt_key at zero additional cost.
            res_id = f"vres_{uuid.uuid4().hex[:16]}"
            bucket[res_id] = estimated_cost_usd
            if attempt_key:
                self._attempts.setdefault((budget_key, attempt_key), []).append(res_id)
            return True, "budget reserved", res_id

    def commit(self, *, budget_key: str, reservation_id: str, actual_cost_usd: Decimal | None) -> None:
        with self._lock:
            bucket = self._ledger.get(budget_key)
            if bucket is None or reservation_id not in bucket:
                return
            if actual_cost_usd is not None and actual_cost_usd >= Decimal("0"):
                # Never allow actual cost accounting to drop below 0 or hide spend
                bucket[reservation_id] = max(bucket[reservation_id], actual_cost_usd)

    def total_reserved_or_spent(self, budget_key: str) -> Decimal:
        with self._lock:
            bucket = self._ledger.get(budget_key)
            if not bucket:
                return Decimal("0.00")
            return sum(bucket.values(), Decimal("0.00"))


class _GatewayVisionDeniedError(RuntimeError):
    """Raised internally when ModelGateway rejects a vision_invoke RPC call."""

    def __init__(self, code: str, reason: str) -> None:
        self.code = code
        self.reason = reason
        super().__init__(f"{code}: {reason}")


class ModelGatewayVisionAdapter:
    """Adapter routing vision fallback exclusively through ModelGateway callbacks or gateway HTTP client.

    This adapter NEVER performs direct provider HTTP calls. All provider capability
    attestation, cost guard reservations, and model invocations go through ModelGateway.
    """

    def __init__(
        self,
        *,
        attest_fn: Callable[[], VisionProviderAttestation] | None = None,
        invoke_fn: Callable[[Sequence[RedactedCrop], Sequence[str], VisionProviderAttestation], VisionGatewayResponse]
        | None = None,
        gateway_client: Any = None,
        gateway_url: str | None = None,
        gateway_auth_token: str | None = None,
        gateway_timeout_seconds: float = 15.0,
        cost_guard: ModelGatewayCostGuard | Callable[..., tuple[bool, str]] | None = None,
        atomic_cost_guard: AtomicVisionCostGuard | None = None,
        policy: VisionFallbackPolicy | None = None,
        consent_verifier: VisionConsentVerifier | None = None,
        profile: str | None = None,
    ) -> None:
        eff_profile = (
            (profile if profile is not None else os.environ.get("AIAGENT_PROFILE", "development")).strip().lower()
        )
        if gateway_url and eff_profile == "production":
            raise ValueError(
                "untrusted HTTP gateway_url is forbidden in production; use ModelGatewayVisionAdapter.from_rpc_client()"
            )
        if gateway_client is not None and (attest_fn is None or invoke_fn is None):
            if attest_fn is None and hasattr(gateway_client, "attest_vision"):
                attest_fn = gateway_client.attest_vision
            if invoke_fn is None and hasattr(gateway_client, "invoke_vision"):
                invoke_fn = gateway_client.invoke_vision
        elif gateway_url and (attest_fn is None or invoke_fn is None):
            http_attest, http_invoke = _build_gateway_http_callables(
                gateway_url,
                auth_token=gateway_auth_token,
                timeout_seconds=gateway_timeout_seconds,
            )
            attest_fn = attest_fn or http_attest
            invoke_fn = invoke_fn or http_invoke

        self._attest_fn = attest_fn
        self._invoke_fn = invoke_fn
        self._cost_guard = cost_guard
        self._atomic_guard = (
            atomic_cost_guard
            if atomic_cost_guard is not None
            else (cost_guard if isinstance(cost_guard, AtomicVisionCostGuard) else AtomicVisionCostGuard())
        )
        self.policy = policy or VisionFallbackPolicy()
        self.consent_verifier = consent_verifier or VisionConsentVerifier()

    @classmethod
    def from_rpc_client(
        cls,
        rpc_client: Any,
        *,
        tenant_id: str | None = None,
        owner_user_id: str | None = None,
        workspace_id: str | None = None,
        artifact_id: str | None = None,
        job_id: str | None = None,
        task_id: str | None = None,
        run_id: str | None = None,
        consent_verifier: VisionConsentVerifier | None = None,
        policy: VisionFallbackPolicy | None = None,
        atomic_cost_guard: AtomicVisionCostGuard | None = None,
    ) -> ModelGatewayVisionAdapter:
        """Create an adapter wired to the real ModelGateway over authenticated internal RPC (R17-01)."""
        import asyncio as _asyncio

        def _call_sync(method: str, payload: dict[str, Any]) -> dict[str, Any]:
            coro = rpc_client.call(method, payload)
            try:
                _asyncio.get_running_loop()
            except RuntimeError:
                return dict(_asyncio.run(coro))
            import concurrent.futures as _cf

            with _cf.ThreadPoolExecutor(max_workers=1) as pool:
                return dict(pool.submit(_asyncio.run, coro).result())

        def _rpc_attest() -> VisionProviderAttestation:
            try:
                data = _call_sync(
                    "model.vision_attest",
                    {
                        "tenantId": tenant_id or "*",
                        "ownerUserId": owner_user_id or "",
                        "workspaceId": workspace_id or "",
                    },
                )
            except Exception as exc:
                return VisionProviderAttestation(
                    available=False,
                    via_model_gateway=True,
                    supports_vision=False,
                    authorized=False,
                    reason=f"ModelGateway RPC vision_attest failed: {type(exc).__name__}",
                )
            return VisionProviderAttestation(
                available=bool(data.get("available", False)),
                provider=str(data.get("provider") or ""),
                model=str(data.get("model") or ""),
                via_model_gateway=bool(data.get("viaModelGateway", True)),
                supports_vision=bool(data.get("supportsVision", False)),
                authorized=bool(data.get("authorized", False)),
                retention_policy=str(data.get("retentionPolicy") or ""),
                estimated_cost_usd=data.get("estimatedCostUsd"),
                estimated_tokens=int(data.get("estimatedTokens", 0) or 0),
                reason=str(data.get("reason") or ""),
            )

        def _rpc_invoke(
            crops: Sequence[RedactedCrop],
            requested_fields: Sequence[str],
            attestation: VisionProviderAttestation,
            context: Mapping[str, Any] | None = None,
        ) -> VisionGatewayResponse:
            ctx = context or {}
            body = {
                "tenantId": ctx.get("tenantId") or tenant_id or "",
                "ownerUserId": ctx.get("ownerUserId") or owner_user_id or "",
                "workspaceId": ctx.get("workspaceId") or workspace_id or "",
                "artifactId": ctx.get("artifactId") or artifact_id or "",
                "contentHash": ctx.get("contentHash") or "",
                "jobId": ctx.get("jobId") or job_id or "",
                "taskId": ctx.get("taskId") or task_id,
                "runId": ctx.get("runId") or run_id,
                "consentToken": ctx.get("consentToken") or "",
                "consentId": ctx.get("consentId"),
                "consentedRetentionPolicies": list(ctx.get("consentedRetentionPolicies") or ()),
                "effectId": ctx.get("effectId"),
                "maxCostUsd": ctx.get("maxCostUsd"),
                "maxTokens": ctx.get("maxTokens"),
                "provider": attestation.provider,
                "model": attestation.model,
                "requestedFields": list(requested_fields),
                "crops": [
                    {
                        "cropId": c.crop_id,
                        "page1": c.page1,
                        "mimeType": c.mime_type,
                        "imageBase64": base64.b64encode(c.image_bytes).decode("ascii"),
                        "widthPx": c.width_px,
                        "heightPx": c.height_px,
                        "cropSha256": c.crop_sha256,
                        "normalizedBbox": list(c.normalized_bbox),
                        "redactedRegions": [list(r) for r in c.redacted_regions],
                        "redacted": c.redacted,
                        "redactionScope": c.redaction_scope,
                        "residualPiiRiskDisclosed": c.residual_pii_risk_disclosed,
                        "piiFullyRemoved": c.pii_fully_removed,
                        "exifStripped": c.exif_stripped,
                    }
                    for c in crops
                ],
            }
            try:
                data = _call_sync("model.vision_invoke", body)
            except Exception as exc:
                err_code = getattr(exc, "code", None)
                if isinstance(err_code, str) and err_code:
                    raise _GatewayVisionDeniedError(err_code, str(exc)) from None
                raise
            if data.get("allowed") is False:
                raise _GatewayVisionDeniedError(
                    str(data.get("code") or DECISION_PROVIDER_UNAVAILABLE),
                    str(data.get("reason") or "ModelGateway denied vision_invoke"),
                )
            proposals: list[VisionProposal] = []
            for item in data.get("proposals") or ():
                if not isinstance(item, dict):
                    continue
                proposals.append(
                    VisionProposal(
                        field_key=str(item.get("fieldKey") or item.get("field_key") or "unknown"),
                        raw_text=item.get("rawText", item.get("raw_text")),
                        normalized=item.get("normalized"),
                        confidence=item.get("confidence"),
                        crop_id=item.get("cropId", item.get("crop_id")),
                        conditions=tuple(str(x) for x in (item.get("conditions") or ())),
                    )
                )
            return VisionGatewayResponse(
                proposals=tuple(proposals),
                actual_cost_usd=data.get("actualCostUsd", data.get("actual_cost_usd")),
                actual_tokens=int(data.get("actualTokens", data.get("actual_tokens", 0)) or 0),
                attempt_id=data.get("attemptId", data.get("attempt_id")),
            )

        _rpc_invoke._accepts_context = True  # type: ignore[attr-defined]

        return cls(
            attest_fn=_rpc_attest,
            invoke_fn=_rpc_invoke,
            policy=policy,
            consent_verifier=consent_verifier,
            atomic_cost_guard=atomic_cost_guard,
        )

    @classmethod
    def from_gateway_url(
        cls,
        gateway_url: str,
        *,
        auth_token: str | None = None,
        timeout_seconds: float = 15.0,
        cost_guard: ModelGatewayCostGuard | Callable[..., tuple[bool, str]] | None = None,
        atomic_cost_guard: AtomicVisionCostGuard | None = None,
        policy: VisionFallbackPolicy | None = None,
        consent_verifier: VisionConsentVerifier | None = None,
        profile: str | None = None,
    ) -> ModelGatewayVisionAdapter:
        """Create an adapter wired to a test/dev HTTP fixture (forbidden in production; use from_rpc_client)."""
        eff_profile = (
            (profile if profile is not None else os.environ.get("AIAGENT_PROFILE", "development")).strip().lower()
        )
        if eff_profile == "production":
            raise ValueError(
                "untrusted HTTP gateway_url is forbidden in production; use ModelGatewayVisionAdapter.from_rpc_client()"
            )
        return cls(
            gateway_url=gateway_url,
            gateway_auth_token=auth_token,
            gateway_timeout_seconds=timeout_seconds,
            cost_guard=cost_guard,
            atomic_cost_guard=atomic_cost_guard,
            policy=policy,
            consent_verifier=consent_verifier,
            profile=eff_profile,
        )

    def attest_capability(self) -> VisionProviderAttestation:
        if self._attest_fn is None:
            return VisionProviderAttestation(
                available=False,
                via_model_gateway=True,
                supports_vision=False,
                authorized=False,
                reason="no vision provider attested in ModelGateway",
            )
        att = self._attest_fn()
        if not isinstance(att, VisionProviderAttestation):
            return VisionProviderAttestation(
                available=False,
                via_model_gateway=False,
                supports_vision=False,
                authorized=False,
                reason="invalid provider attestation returned by ModelGateway",
            )
        return att

    def is_ready(self) -> bool:
        """Truthful readiness probe for `/v1/multimodal/capabilities`."""
        if self._attest_fn is None or self._invoke_fn is None:
            return False
        att = self.attest_capability()
        if not att.is_attested:
            return False
        return bool(att.retention_policy and att.retention_policy.strip())

    def capability_metadata(self) -> tuple[bool, dict[str, Any]]:
        ready = self.is_ready()
        if not ready:
            att = self.attest_capability()
            reason = att.reason or DECISION_PROVIDER_UNAVAILABLE
            return False, self.policy.to_capability_dict(enabled=False, reason=reason)
        att = self.attest_capability()
        meta = self.policy.to_capability_dict(enabled=True, reason="READY")
        meta["provider"] = att.provider
        meta["model"] = att.model
        meta["attestedRetentionPolicy"] = att.retention_policy
        return True, meta

    def check_budget(
        self,
        *,
        attestation: VisionProviderAttestation,
        limits: MmiLimits,
        policy: VisionFallbackPolicy | None = None,
    ) -> tuple[bool, str, Decimal, int]:
        eff_policy = policy or self.policy
        max_cost = eff_policy.effective_max_cost_usd(limits)
        max_tokens = eff_policy.effective_max_tokens(limits)
        est_cost = _to_decimal(attestation.estimated_cost_usd)
        est_tokens = int(attestation.estimated_tokens)

        if est_cost is None or est_cost < Decimal("0"):
            return False, "vision pricing unknown or invalid (fail closed)", Decimal("0.00"), est_tokens
        if est_cost > max_cost:
            return False, f"estimated vision cost ${est_cost:.4f} exceeds ceiling ${max_cost:.2f}", est_cost, est_tokens
        if est_tokens < 0 or est_tokens > max_tokens:
            return False, f"estimated vision tokens {est_tokens} exceeds ceiling {max_tokens}", est_cost, est_tokens

        if self._cost_guard is not None and self._cost_guard is not self._atomic_guard:
            if isinstance(self._cost_guard, ModelGatewayCostGuard):
                allowed, guard_reason = self._cost_guard.check_vision_budget(
                    estimated_cost_usd=est_cost,
                    estimated_tokens=est_tokens,
                    max_cost_usd=max_cost,
                    max_tokens=max_tokens,
                    provider=attestation.provider,
                    model=attestation.model,
                )
            else:
                allowed, guard_reason = self._cost_guard(
                    estimated_cost_usd=est_cost,
                    estimated_tokens=est_tokens,
                    max_cost_usd=max_cost,
                    max_tokens=max_tokens,
                    provider=attestation.provider,
                    model=attestation.model,
                )
            if not allowed:
                return False, guard_reason or "rejected by ModelGateway Cost Guard", est_cost, est_tokens

        return True, "budget approved", est_cost, est_tokens

    def run_fallback(
        self,
        *,
        request: MmiRequestV1,
        local_sufficient: bool,
        consent: VisionConsent | None,
        crops: Sequence[RedactedCrop],
        limits: MmiLimits,
        source_artifact_id: str,
        source_sha256: str,
        parser_build_digest: str,
        policy: VisionFallbackPolicy | None = None,
        tenant_id: str | None = None,
        user_id: str | None = None,
        workspace_id: str | None = None,
        budget_key: str | None = None,
        attempt_key: str | None = None,
    ) -> VisionFallbackResult:
        eff_policy = policy or self.policy

        # Gate 0: Local-first preference
        if eff_policy.local_first and local_sufficient:
            return VisionFallbackResult(
                decision=VisionFallbackDecision(
                    allowed=False,
                    code=DECISION_LOCAL_SUFFICIENT,
                    reason="local parser/OCR already resolved requested fields cleanly; zero external calls made",
                    invoked=False,
                )
            )

        # Gate 1a: Explicit request flag & presence of consent envelope
        if not request.allow_external_vision or consent is None or not consent.granted:
            return VisionFallbackResult(
                decision=VisionFallbackDecision(
                    allowed=False,
                    code=DECISION_CONSENT_REQUIRED,
                    reason="explicit allow_external_vision=True and valid signed user consent are required",
                    invoked=False,
                    gate_failed="user_consent",
                )
            )

        # Gate 2: Provider authorization & capability attested via ModelGateway
        attestation = self.attest_capability()
        if self._invoke_fn is None or not attestation.is_attested:
            return VisionFallbackResult(
                decision=VisionFallbackDecision(
                    allowed=False,
                    code=DECISION_PROVIDER_UNAVAILABLE,
                    reason=attestation.reason or "no authorized vision provider attested via ModelGateway",
                    invoked=False,
                    provider=attestation.provider or None,
                    model=attestation.model or None,
                    gate_failed="provider_capability",
                )
            )

        # Gate 1b: Full cryptographic, revocation, expiry & structural binding verification
        crop_scope_hash = compute_crop_scope_hash(crops)
        consent_ok, consent_reason = self.consent_verifier.verify(
            consent,
            expected_user_id=user_id,
            expected_tenant_id=tenant_id,
            expected_workspace_id=workspace_id,
            expected_artifact_id=source_artifact_id,
            expected_provider_id=attestation.provider,
            expected_scope=DEFAULT_VISION_CONSENT_SCOPE,
            expected_content_hash=source_sha256,
            expected_crop_scope_hash=crop_scope_hash,
        )
        if not consent_ok:
            return VisionFallbackResult(
                decision=VisionFallbackDecision(
                    allowed=False,
                    code=DECISION_CONSENT_REQUIRED,
                    reason=consent_reason,
                    invoked=False,
                    provider=attestation.provider,
                    model=attestation.model,
                    gate_failed="user_consent",
                )
            )

        # Gate 3: Pricing & budget check (custom guard + hard cap)
        budget_ok, budget_reason, est_cost, est_tokens = self.check_budget(
            attestation=attestation,
            limits=limits,
            policy=eff_policy,
        )
        if not budget_ok:
            return VisionFallbackResult(
                decision=VisionFallbackDecision(
                    allowed=False,
                    code=DECISION_MODEL_BUDGET,
                    reason=budget_reason,
                    invoked=False,
                    provider=attestation.provider,
                    model=attestation.model,
                    estimated_cost_usd=f"{est_cost:.4f}",
                    estimated_tokens=est_tokens,
                    gate_failed="pricing_budget",
                )
            )

        # Gate 4: Data retention policy
        if eff_policy.require_zero_retention_or_consent and not consent.allows_retention_policy(
            attestation.retention_policy
        ):
            return VisionFallbackResult(
                decision=VisionFallbackDecision(
                    allowed=False,
                    code=DECISION_RETENTION_BLOCKED,
                    reason=(
                        f"provider retention policy {attestation.retention_policy!r} is neither "
                        "zero_retention nor explicitly consented"
                    ),
                    invoked=False,
                    provider=attestation.provider,
                    model=attestation.model,
                    estimated_cost_usd=f"{est_cost:.4f}",
                    estimated_tokens=est_tokens,
                    gate_failed="data_retention_policy",
                )
            )

        # Gate 5: Image scope, EXIF stripping & redaction disclosure verification
        max_crops = eff_policy.effective_max_crops(limits)
        max_pixels = eff_policy.effective_max_crop_pixels(limits)
        if not crops:
            return VisionFallbackResult(
                decision=VisionFallbackDecision(
                    allowed=False,
                    code=DECISION_INVALID_IMAGE,
                    reason="no sanitized image crops available for external vision",
                    invoked=False,
                    provider=attestation.provider,
                    model=attestation.model,
                    gate_failed="image_scope",
                )
            )
        if len(crops) > max_crops:
            return VisionFallbackResult(
                decision=VisionFallbackDecision(
                    allowed=False,
                    code=DECISION_SCOPE_EXCEEDED,
                    reason=f"crop count {len(crops)} exceeds limit {max_crops}",
                    invoked=False,
                    provider=attestation.provider,
                    model=attestation.model,
                    crop_count=len(crops),
                    gate_failed="image_scope",
                )
            )
        for crop in crops:
            if crop.pixels > max_pixels:
                return VisionFallbackResult(
                    decision=VisionFallbackDecision(
                        allowed=False,
                        code=DECISION_CROP_TOO_LARGE,
                        reason=f"crop {crop.crop_id!r} exceeds pixel limit ({crop.pixels} > {max_pixels})",
                        invoked=False,
                        provider=attestation.provider,
                        model=attestation.model,
                        crop_count=len(crops),
                        gate_failed="image_scope",
                    )
                )
            if not crop.exif_stripped or not crop.residual_pii_risk_disclosed or crop.pii_fully_removed:
                return VisionFallbackResult(
                    decision=VisionFallbackDecision(
                        allowed=False,
                        code=DECISION_INVALID_IMAGE,
                        reason=f"crop {crop.crop_id!r} failed EXIF stripping or residual PII disclosure invariant",
                        invoked=False,
                        provider=attestation.provider,
                        model=attestation.model,
                        crop_count=len(crops),
                        gate_failed="image_redaction",
                    )
                )

        # Atomic retry-safe budget reservation BEFORE external dispatch
        eff_budget_key = budget_key or f"{tenant_id or 'default'}:{source_artifact_id}"
        max_cost = eff_policy.effective_max_cost_usd(limits)
        max_tokens = eff_policy.effective_max_tokens(limits)
        reserved, res_reason, reservation_id = self._atomic_guard.reserve(
            budget_key=eff_budget_key,
            attempt_key=attempt_key,
            estimated_cost_usd=est_cost,
            estimated_tokens=est_tokens,
            max_cost_usd=max_cost,
            max_tokens=max_tokens,
            provider=attestation.provider,
            model=attestation.model,
        )
        if not reserved or reservation_id is None:
            return VisionFallbackResult(
                decision=VisionFallbackDecision(
                    allowed=False,
                    code=DECISION_MODEL_BUDGET,
                    reason=res_reason,
                    invoked=False,
                    provider=attestation.provider,
                    model=attestation.model,
                    estimated_cost_usd=f"{est_cost:.4f}",
                    estimated_tokens=est_tokens,
                    crop_count=len(crops),
                    gate_failed="pricing_budget",
                )
            )

        # Invoke via ModelGateway callback (reservation stays charged even if downstream fails on retry)
        crop_tuple = tuple(crops)
        crop_by_id = {c.crop_id: c for c in crop_tuple}
        try:
            if getattr(self._invoke_fn, "_accepts_context", False):
                rpc_ctx = {
                    "tenantId": tenant_id or "",
                    "ownerUserId": user_id or "",
                    "workspaceId": workspace_id or "",
                    "artifactId": source_artifact_id,
                    "contentHash": source_sha256,
                    "jobId": attempt_key or source_artifact_id,
                    "consentToken": consent.consent_token,
                    "consentId": consent.consent_id,
                    "consentedRetentionPolicies": list(consent.consented_retention_policies),
                    "effectId": attempt_key or reservation_id,
                    "maxCostUsd": f"{max_cost:.6f}",
                    "maxTokens": max_tokens,
                }
                response = self._invoke_fn(crop_tuple, tuple(request.requested_fields), attestation, rpc_ctx)  # type: ignore[call-arg]
            else:
                response = self._invoke_fn(crop_tuple, tuple(request.requested_fields), attestation)
        except _GatewayVisionDeniedError as denied:
            return VisionFallbackResult(
                decision=VisionFallbackDecision(
                    allowed=False,
                    code=denied.code,
                    reason=denied.reason,
                    invoked=False,
                    provider=attestation.provider,
                    model=attestation.model,
                    estimated_cost_usd=f"{est_cost:.4f}",
                    estimated_tokens=est_tokens,
                    crop_count=len(crop_tuple),
                    gate_failed="model_gateway",
                )
            )

        actual_cost_dec = _to_decimal(response.actual_cost_usd) if response.actual_cost_usd is not None else est_cost
        self._atomic_guard.commit(
            budget_key=eff_budget_key,
            reservation_id=reservation_id,
            actual_cost_usd=actual_cost_dec,
        )

        # Gate 6: Result provenance & mandatory unverified initial state
        candidates: list[MmiCandidate] = []
        for proposal in response.proposals:
            crop = crop_by_id.get(proposal.crop_id or "") or crop_tuple[0]
            locator = MmiSourceLocator(
                kind="image",
                artifact_id=source_artifact_id,
                source_sha256=source_sha256,
                source_width_px=crop.width_px,
                source_height_px=crop.height_px,
                normalized_bbox=crop.normalized_bbox,
                layer="vision",
            )
            provenance: dict[str, Any] = {
                "source": "external_vision_gateway",
                "provider": attestation.provider,
                "model": attestation.model,
                "crop_sha256": crop.crop_sha256,
                "redacted": bool(crop.redacted_regions),
                "redaction_scope": crop.redaction_scope,
                "redaction_box_count": len(crop.redacted_regions),
                "residual_pii_risk_disclosed": True,
                "pii_fully_removed": False,
                "exif_stripped": True,
                "retention_policy": attestation.retention_policy,
                "sourceSha256": source_sha256,
                "parserBuildDigest": parser_build_digest,
                "normalizerVersion": "vision-fallback/1.0",
                "budgetReservationId": reservation_id,
            }
            if response.attempt_id:
                provenance["gatewayAttemptId"] = response.attempt_id

            conditions = tuple(dict.fromkeys((*proposal.conditions, "vision_unverified")))
            value_state = "unknown" if proposal.normalized is None else "estimated"
            confidence_raw: float | None = None
            if proposal.confidence is not None:
                cval = float(proposal.confidence)
                confidence_raw = cval * 100.0 if 0.0 <= cval <= 1.0 else max(0.0, min(100.0, cval))

            candidates.append(
                MmiCandidate(
                    field_key=proposal.field_key,
                    raw_text=proposal.raw_text,
                    value_state=value_state,
                    normalized=dict(proposal.normalized) if proposal.normalized is not None else None,
                    conditions=conditions,
                    locator=locator,
                    extraction_method="vision",
                    recognition_confidence_raw=confidence_raw,
                    verification="unverified",
                    provenance=provenance,
                )
            )

        actual_tokens = int(response.actual_tokens) if response.actual_tokens else est_tokens
        scopes = sorted({c.redaction_scope for c in crop_tuple})
        summary_scope = scopes[0] if len(scopes) == 1 else "mixed"
        decision = VisionFallbackDecision(
            allowed=True,
            code=DECISION_ALLOWED,
            reason="external vision executed via ModelGateway; proposals marked unverified pending re-anchoring",
            invoked=True,
            provider=attestation.provider,
            model=attestation.model,
            estimated_cost_usd=f"{est_cost:.4f}",
            estimated_tokens=est_tokens,
            crop_count=len(crop_tuple),
            crop_sha256s=tuple(c.crop_sha256 for c in crop_tuple),
            redaction_scope=summary_scope,
            residual_pii_risk_disclosed=True,
        )
        return VisionFallbackResult(
            decision=decision,
            candidates=tuple(candidates),
            crops=crop_tuple,
            actual_cost_usd=f"{actual_cost_dec:.4f}" if actual_cost_dec is not None else None,
            actual_tokens=actual_tokens,
        )


def _build_gateway_http_callables(
    gateway_url: str,
    *,
    auth_token: str | None = None,
    timeout_seconds: float = 15.0,
) -> tuple[
    Callable[[], VisionProviderAttestation],
    Callable[[Sequence[RedactedCrop], Sequence[str], VisionProviderAttestation], VisionGatewayResponse],
]:
    base = gateway_url.rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"gateway_url must use http or https scheme with host: {gateway_url!r}")

    def _headers(*, json_body: bool = False) -> dict[str, str]:
        hdrs: dict[str, str] = {"Accept": "application/json"}
        if json_body:
            hdrs["Content-Type"] = "application/json"
        if auth_token:
            hdrs["Authorization"] = f"Bearer {auth_token}"
        return hdrs

    def _attest() -> VisionProviderAttestation:
        req = urllib.request.Request(f"{base}/v1/vision/attest", headers=_headers(), method="GET")  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:  # noqa: S310
                data = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            return VisionProviderAttestation(
                available=False,
                via_model_gateway=True,
                supports_vision=False,
                authorized=False,
                reason=f"ModelGateway vision attestation failed: {type(exc).__name__}",
            )
        if not isinstance(data, dict):
            return VisionProviderAttestation(
                available=False,
                via_model_gateway=False,
                supports_vision=False,
                authorized=False,
                reason="invalid ModelGateway attestation payload",
            )
        return VisionProviderAttestation(
            available=bool(data.get("available", False)),
            provider=str(data.get("provider") or ""),
            model=str(data.get("model") or ""),
            via_model_gateway=bool(data.get("viaModelGateway", data.get("via_model_gateway", True))),
            supports_vision=bool(data.get("supportsVision", data.get("supports_vision", False))),
            authorized=bool(data.get("authorized", True)),
            retention_policy=str(data.get("retentionPolicy", data.get("retention_policy", "")) or ""),
            estimated_cost_usd=data.get("estimatedCostUsd", data.get("estimated_cost_usd")),
            estimated_tokens=int(data.get("estimatedTokens", data.get("estimated_tokens", 0)) or 0),
            reason=str(data.get("reason") or ""),
        )

    def _invoke(
        crops: Sequence[RedactedCrop],
        requested_fields: Sequence[str],
        attestation: VisionProviderAttestation,
    ) -> VisionGatewayResponse:
        body = {
            "provider": attestation.provider,
            "model": attestation.model,
            "requestedFields": list(requested_fields),
            "crops": [
                {
                    "cropId": c.crop_id,
                    "mimeType": c.mime_type,
                    "imageBase64": base64.b64encode(c.image_bytes).decode("ascii"),
                    "widthPx": c.width_px,
                    "heightPx": c.height_px,
                    "cropSha256": c.crop_sha256,
                    "normalizedBbox": list(c.normalized_bbox),
                    "redactedRegions": [list(r) for r in c.redacted_regions],
                    "redacted": c.redacted,
                    "redactionScope": c.redaction_scope,
                    "residualPiiRiskDisclosed": c.residual_pii_risk_disclosed,
                    "piiFullyRemoved": c.pii_fully_removed,
                    "exifStripped": c.exif_stripped,
                }
                for c in crops
            ],
        }
        req = urllib.request.Request(  # noqa: S310
            f"{base}/v1/vision/invoke",
            data=json.dumps(body).encode("utf-8"),
            headers=_headers(json_body=True),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
        proposals: list[VisionProposal] = []
        for item in data.get("proposals") or ():
            if not isinstance(item, dict):
                continue
            proposals.append(
                VisionProposal(
                    field_key=str(item.get("fieldKey") or item.get("field_key") or "unknown"),
                    raw_text=item.get("rawText", item.get("raw_text")),
                    normalized=item.get("normalized"),
                    confidence=item.get("confidence"),
                    crop_id=item.get("cropId", item.get("crop_id")),
                    conditions=tuple(str(x) for x in (item.get("conditions") or ())),
                )
            )
        return VisionGatewayResponse(
            proposals=tuple(proposals),
            actual_cost_usd=data.get("actualCostUsd", data.get("actual_cost_usd")),
            actual_tokens=int(data.get("actualTokens", data.get("actual_tokens", 0)) or 0),
            attempt_id=data.get("attemptId", data.get("attempt_id")),
        )

    return _attest, _invoke


def is_local_result_sufficient(
    *,
    document: Document,
    candidates: Sequence[MmiCandidate],
    missing_fields: Sequence[str],
    policy: VisionFallbackPolicy,
) -> bool:
    """Return True when local parsing/OCR cleanly resolved all requested fields."""
    if document.partial or missing_fields or not candidates:
        return False
    for cand in candidates:
        if cand.value_state in {"unknown", "estimated"}:
            return False
        if cand.verification != "anchored":
            return False
        if (
            cand.recognition_confidence_raw is not None
            and float(cand.recognition_confidence_raw) < policy.low_confidence_threshold
        ):
            return False
    return True


def reanchor_vision_candidate(
    candidate: MmiCandidate,
    *,
    anchor_verified: bool,
    reason: str,
    verifier_authority: str | None = None,
) -> MmiCandidate:
    """Transition an unverified vision candidate to anchored or contradicted after independent re-anchoring."""
    if candidate.extraction_method != "vision":
        raise ValueError("reanchor_vision_candidate only applies to extraction_method='vision'")
    new_state = "anchored" if anchor_verified else "contradicted"
    new_provenance = dict(candidate.provenance)
    new_provenance["reanchored"] = anchor_verified
    new_provenance["reanchorReason"] = reason[:500]
    if verifier_authority:
        new_provenance["verifierAuthority"] = verifier_authority
    new_conditions = (
        tuple(c for c in candidate.conditions if c != "vision_unverified") if anchor_verified else candidate.conditions
    )
    new_value_state = "observed" if (anchor_verified and candidate.normalized is not None) else candidate.value_state
    return replace(
        candidate,
        verification=new_state,
        value_state=new_value_state,
        conditions=new_conditions,
        provenance=new_provenance,
    )


__all__ = [
    "DECISION_ALLOWED",
    "DECISION_CONSENT_REQUIRED",
    "DECISION_CROP_TOO_LARGE",
    "DECISION_INVALID_IMAGE",
    "DECISION_LOCAL_SUFFICIENT",
    "DECISION_MODEL_BUDGET",
    "DECISION_PROVIDER_UNAVAILABLE",
    "DECISION_RETENTION_BLOCKED",
    "DECISION_SCOPE_EXCEEDED",
    "DEFAULT_CONSENT_REVOCATION_REGISTRY",
    "DEFAULT_VISION_CONSENT_SCOPE",
    "HARD_MAX_CROP_PIXELS",
    "HARD_MAX_VISION_COST_USD",
    "HARD_MAX_VISION_CROPS",
    "ZERO_RETENTION_POLICY",
    "AtomicVisionCostGuard",
    "CropSpec",
    "ModelGatewayCostGuard",
    "ModelGatewayVisionAdapter",
    "RedactedCrop",
    "VisionConsent",
    "VisionConsentRevocationRegistry",
    "VisionConsentVerifier",
    "VisionFallbackDecision",
    "VisionFallbackPolicy",
    "VisionFallbackResult",
    "VisionGatewayResponse",
    "VisionProposal",
    "VisionProviderAttestation",
    "is_local_result_sufficient",
    "prepare_redacted_crop",
    "reanchor_vision_candidate",
]
