"""API routes for paired local device management, explicit granular consent, and immediate pause/stop/revocation.

All routes inherit authenticated session/bearer + CSRF enforcement via `auth_scope`,
apply PostgreSQL tenant RLS (`get_db().tx(tenant=s.tenant_id)`), and enforce strict
`owner_user_id` + `workspace_id` ownership predicates. Missing or cross-owner records
always fail closed with 404. Real device driver execution remains default-OFF unless
`AIAGENT_DEVICE_REAL_DRIVERS_ENABLED=1` and verified in non-production or attested.
"""

import asyncio
import base64
import concurrent.futures
import hashlib
import hmac
import json
import os
import secrets
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from aiagent_core import config
from aiagent_core.audit import record_audit
from aiagent_core.commands import Scope
from aiagent_domain import uuid7
from aiagent_gateways.device_dispatch import (
    DeviceAuthoritySigner,
    build_signed_handoff_grant,
)
from aiagent_gateways.device_executor import (
    RpcKeyConfigError,
    device_gateway_wired,
    device_real_drivers_enabled,
    evaluate_device_production_gates,
    is_valid_gateway_endpoint,
    resolve_control_signing_key,
    resolve_rpc_key_for_caller,
)
from aiagent_gateways.device_routing import (
    ExecutionRequirement,
    HandoffError,
    LocalCloudRouter,
    PostgresDeviceRoutingStore,
    RoutingPolicy,
)
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator

ALLOWED_CAPABILITY_KINDS = frozenset(
    {
        "desktop_enumerate",
        "desktop_capture_roi",
        "desktop_ocr",
        "desktop_save",
        "desktop_cloud_send",
        "desktop_input",
        "cua_action",
        "chrome_action",
        "build_recipe",
        "android_adb",
        "workspace_read_native",
    }
)

MAX_PAIRING_FAILURES = 5
PAIRING_TTL_MS = 115_000
PAIRING_PROOF_V2_DOMAIN = b"aiagent-device-pairing-proof-candidate-v2"
PAIRING_SERVER_BINDING_DOMAIN = b"aiagent-device-server-binding-v1"

# Known small-order and mixed-order Ed25519 points rejected even without PyNaCl.
_FORBIDDEN_ED25519_POINTS = frozenset(
    {
        bytes(32),
        bytes([0x01]) + bytes(31),
        bytes([0xEC]) + bytes([0xFF]) * 30 + bytes([0x7F]),
        bytes([0x00]) + bytes(30) + bytes([0x80]),
        bytes([0x01]) + bytes(30) + bytes([0x80]),
        bytes([0x95]) + bytes([0x99]) * 31,
    }
)


def validate_ed25519_public_key(public_key: bytes) -> bool:
    """Validate a 32-byte Ed25519 public key curve point (rejecting identity and mixed/small-order points)."""
    if not isinstance(public_key, bytes) or len(public_key) != 32 or public_key in _FORBIDDEN_ED25519_POINTS:
        return False
    try:
        from nacl.bindings import crypto_core_ed25519_is_valid_point  # type: ignore[import-not-found]

        mixed_order = bytes([0x95]) + bytes([0x99]) * 31
        if crypto_core_ed25519_is_valid_point(bytes(32)) or crypto_core_ed25519_is_valid_point(mixed_order):
            return False
        if not crypto_core_ed25519_is_valid_point(public_key):
            return False
    except ImportError:
        pass
    try:
        Ed25519PublicKey.from_public_bytes(public_key)
    except ValueError:
        return False
    return True


def pairing_server_binding_digest(
    local_commitment: bytes,
    tenant_id: str,
    owner_user_id: str,
    identity_id: str,
    device_id: str,
    origin: str,
    revocation_generation: int = 0,
) -> bytes:
    """Compute canonical server-verifiable pairing binding digest matching `PairingService`."""
    if not isinstance(local_commitment, bytes) or len(local_commitment) != 32 or local_commitment == bytes(32):
        raise ValueError("invalid local commitment")
    if type(revocation_generation) is not int or not 0 <= revocation_generation < 2**63:
        raise ValueError("invalid revocation generation")
    digest = hashlib.sha256(PAIRING_SERVER_BINDING_DOMAIN + local_commitment)
    for part in (tenant_id, owner_user_id, identity_id, device_id, origin):
        if not isinstance(part, str) or not part or len(part.encode("utf-8")) > 512:
            raise ValueError("invalid binding field")
        encoded = part.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    digest.update(revocation_generation.to_bytes(8, "big"))
    return digest.digest()


def pairing_attach_proof_bytes(
    pairing_id: uuid.UUID,
    binding_digest: bytes,
    public_key: bytes,
    nonce: bytes,
    issued_ms: int,
    expires_ms: int,
    tenant_id: str,
    owner_user_id: str,
    identity_id: str,
    device_id: str,
    origin: str,
    revocation_generation: int = 0,
) -> bytes:
    """Canonical Ed25519 PoP transcript over pairing binding/challenge matching `pairing_proof_v2`."""
    if (
        not isinstance(pairing_id, uuid.UUID)
        or pairing_id.int == 0
        or not all(isinstance(v, bytes) for v in (binding_digest, public_key, nonce))
        or type(issued_ms) is not int
        or type(expires_ms) is not int
        or len(binding_digest) != 32
        or len(public_key) != 32
        or len(nonce) != 32
        or nonce == bytes(32)
        or not 0 <= issued_ms < expires_ms < 2**63
        or expires_ms - issued_ms > PAIRING_TTL_MS
        or type(revocation_generation) is not int
        or not 0 <= revocation_generation < 2**63
    ):
        raise ValueError("invalid pairing proof inputs")
    parts = (tenant_id, owner_user_id, identity_id, device_id, origin)
    if any(not isinstance(part, str) or not part or len(part.encode("utf-8")) > 512 for part in parts):
        raise ValueError("invalid pairing proof scope fields")
    transcript = bytearray(PAIRING_PROOF_V2_DOMAIN)
    transcript.extend(pairing_id.bytes)
    transcript.extend(binding_digest)
    transcript.extend(public_key)
    transcript.extend(nonce)
    transcript.extend(issued_ms.to_bytes(8, "big"))
    transcript.extend(expires_ms.to_bytes(8, "big"))
    for part in parts:
        encoded = part.encode("utf-8")
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
    transcript.extend(revocation_generation.to_bytes(8, "big"))
    return bytes(transcript)


def _verify_ed25519_pop(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64 or not validate_ed25519_public_key(public_key):
        return False
    try:
        from nacl.exceptions import BadSignatureError, CryptoError  # type: ignore[import-not-found]
        from nacl.signing import VerifyKey  # type: ignore[import-not-found]

        try:
            VerifyKey(public_key).verify(message, signature)
            return True
        except (ValueError, BadSignatureError, CryptoError):
            return False
    except ImportError:
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
            return True
        except (ValueError, InvalidSignature):
            return False


def _check_clean_str(value: str, *, field_name: str, max_len: int) -> str:
    cleaned = value.strip()
    if not cleaned or len(cleaned) > max_len:
        raise ValueError(f"{field_name} length out of bounds")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError(f"{field_name} contains control characters")
    return cleaned


def _validate_uuid(value: str, *, field_name: str) -> str:
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise ValueError(f"invalid {field_name} UUID") from exc
    return str(parsed)


class PairStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    deviceId: str | None = None
    displayName: str = Field(min_length=1, max_length=128)
    origin: str = Field(default="https://localhost", min_length=1, max_length=512)

    @field_validator("deviceId")
    @classmethod
    def _val_device_id(cls, v: str | None) -> str | None:
        return None if v is None else _validate_uuid(v, field_name="deviceId")

    @field_validator("displayName")
    @classmethod
    def _val_display_name(cls, v: str) -> str:
        return _check_clean_str(v, field_name="displayName", max_len=128)

    @field_validator("origin")
    @classmethod
    def _val_origin(cls, v: str) -> str:
        return _check_clean_str(v, field_name="origin", max_len=512)


class PairAttachRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pairingId: str
    pairingTokenHex: str = Field(min_length=64, max_length=64)
    publicKeyHex: str = Field(min_length=64, max_length=64)
    bindingDigestHex: str = Field(min_length=64, max_length=64)
    signatureHex: str | None = Field(default=None, min_length=128, max_length=128)
    localCommitmentHex: str | None = Field(default=None, min_length=64, max_length=64)

    @field_validator("pairingId")
    @classmethod
    def _val_pairing_id(cls, v: str) -> str:
        return _validate_uuid(v, field_name="pairingId")

    @field_validator("pairingTokenHex", "publicKeyHex", "bindingDigestHex")
    @classmethod
    def _val_hex32(cls, v: str) -> str:
        raw = bytes.fromhex(v)
        if len(raw) != 32:
            raise ValueError("expected 32-byte hex string")
        return v.lower()

    @field_validator("localCommitmentHex")
    @classmethod
    def _val_opt_hex32(cls, v: str | None) -> str | None:
        if v is None:
            return None
        raw = bytes.fromhex(v)
        if len(raw) != 32:
            raise ValueError("expected 32-byte hex string")
        return v.lower()

    @field_validator("signatureHex")
    @classmethod
    def _val_opt_hex64(cls, v: str | None) -> str | None:
        if v is None:
            return None
        raw = bytes.fromhex(v)
        if len(raw) != 64:
            raise ValueError("expected 64-byte hex string")
        return v.lower()


class PairApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pairingId: str
    verificationCode: str = Field(min_length=6, max_length=16)
    expectedPublicKeySha256: str | None = Field(default=None, min_length=64, max_length=64)
    expectedBindingDigestHex: str | None = Field(default=None, min_length=64, max_length=64)

    @field_validator("pairingId")
    @classmethod
    def _val_pairing_id(cls, v: str) -> str:
        return _validate_uuid(v, field_name="pairingId")

    @field_validator("verificationCode")
    @classmethod
    def _val_code(cls, v: str) -> str:
        return _check_clean_str(v, field_name="verificationCode", max_len=16)

    @field_validator("expectedPublicKeySha256", "expectedBindingDigestHex")
    @classmethod
    def _val_opt_digest32(cls, v: str | None) -> str | None:
        if v is None:
            return None
        raw = bytes.fromhex(v)
        if len(raw) != 32:
            raise ValueError("expected 32-byte hex string")
        return v.lower()


class ConsentUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    capabilityKind: str
    granted: bool
    targetScope: dict[str, Any] = Field(default_factory=dict)
    ttlSeconds: int | None = Field(default=3600, ge=60, le=86400)

    @field_validator("capabilityKind")
    @classmethod
    def _val_cap(cls, v: str) -> str:
        if v not in ALLOWED_CAPABILITY_KINDS:
            raise ValueError("unsupported capabilityKind")
        return v


def _serialize_device(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "deviceId": str(row["device_id"]),
        "identityId": str(row["id"]),
        "displayName": str(row["display_name"]),
        "origin": str(row["origin"]),
        "deviceClaimEpoch": int(row["device_claim_epoch"]),
        "connectionGeneration": int(row["connection_generation"]),
        "revocationGeneration": int(row["revocation_generation"]),
        "online": bool(row["online"]),
        "paused": bool(row["paused"]),
        "emergencyStopped": bool(row["emergency_stopped"]),
        "revoked": bool(row["revoked"]),
        "lastSeenAt": row["last_seen_at"].isoformat() if row["last_seen_at"] is not None else None,
        "updatedAt": row["updated_at"].isoformat() if row["updated_at"] is not None else None,
    }


def _serialize_consent(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "capabilityKind": str(row["capability_kind"]),
        "granted": bool(row["granted"]),
        "targetScope": dict(row["target_scope_json"] or {}),
        "consentVersion": int(row["consent_version"]),
        "expiresAt": row["expires_at"].isoformat() if row["expires_at"] is not None else None,
        "revokedAt": row["revoked_at"].isoformat() if row["revoked_at"] is not None else None,
        "updatedAt": row["updated_at"].isoformat() if row["updated_at"] is not None else None,
    }


def _serialize_dispatch(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "dispatchId": str(row["id"]),
        "toolIntentId": str(row["tool_intent_id"]),
        "operation": str(row["operation"]),
        "status": str(row["status"]),
        "windowIdentity": row.get("window_identity"),
        "windowGeneration": row.get("window_generation"),
        "receiptRef": row.get("receipt_ref"),
        "expiresAt": row["expires_at"].isoformat() if row["expires_at"] is not None else None,
        "createdAt": row["created_at"].isoformat() if row["created_at"] is not None else None,
        "updatedAt": row["updated_at"].isoformat() if row["updated_at"] is not None else None,
    }


class CapabilityAdBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    capabilityRevision: int = Field(ge=0)
    advertisedCapabilities: list[str] = Field(default_factory=list, max_length=64)
    osName: str = Field(default="windows", min_length=1, max_length=64)
    sdkTags: list[str] = Field(default_factory=list, max_length=64)
    hasGpu: bool = False
    usbDevices: list[str] = Field(default_factory=list, max_length=64)
    freeRamMb: int = Field(default=2048, ge=0, le=1_048_576)
    healthy: bool = True
    leaseTtlSeconds: int = Field(default=120, ge=1, le=3600)


class RouteRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    requiredCapability: str = Field(min_length=1, max_length=128)
    taskId: str | None = None
    requiredOs: str | None = Field(default=None, max_length=64)
    requiredSdks: list[str] = Field(default_factory=list, max_length=64)
    requiresGpu: bool = False
    requiresUsb: bool = False
    minRamMb: int = Field(default=512, ge=0, le=1_048_576)
    allowCloudFallback: bool = False
    routingPolicy: str = Field(default="local_only")
    changesPrivacyOrBillingOnCloud: bool = False


class RegisterHandoffBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    taskId: str = Field(min_length=1, max_length=128)
    runId: str | None = None
    activeDeviceId: str | None = None
    workspaceRevision: str = Field(min_length=1, max_length=128)
    checkpointId: str = Field(min_length=1, max_length=128)
    checkpointSha256: str = Field(min_length=64, max_length=64)
    artifactRefs: list[dict[str, Any]] = Field(default_factory=list, max_length=128)
    routingPolicy: str = Field(default="local_only")


class PrepareHandoffBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fromDeviceId: str = Field(min_length=1, max_length=128)
    toDeviceId: str = Field(min_length=1, max_length=128)
    expectedRevision: int = Field(ge=1)
    newCheckpointId: str = Field(min_length=1, max_length=128)
    newCheckpointSha256: str = Field(min_length=64, max_length=64)
    artifactRefs: list[dict[str, Any]] | None = None
    transferPayload: dict[str, Any] | None = None
    handoffGrant: dict[str, Any] | None = None
    grantTtlMs: int = Field(default=60_000, ge=1_000, le=300_000)
    goalRevision: int | None = None
    leaseEpoch: int | None = None
    restoreIncarnation: int | None = None
    expectedWorkspaceDigest: str | None = Field(default=None, min_length=64, max_length=64)


class TransferredHandoffBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expectedRevision: int = Field(ge=1)


class CommitHandoffBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expectedRevision: int = Field(ge=1)
    newCheckpointId: str = Field(min_length=1, max_length=128)
    newCheckpointSha256: str = Field(min_length=64, max_length=64)
    restoredWorkspaceDigest: str = Field(min_length=64, max_length=64)
    expectedWorkspaceDigest: str | None = Field(default=None, min_length=64, max_length=64)
    restoreReceipt: dict[str, Any] | None = None
    goalRevision: int | None = None
    leaseEpoch: int | None = None
    restoreIncarnation: int | None = None


class TransferHandoffBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fromDeviceId: str = Field(min_length=1, max_length=128)
    toDeviceId: str = Field(min_length=1, max_length=128)
    expectedRevision: int = Field(ge=1)
    newCheckpointId: str = Field(min_length=1, max_length=128)
    newCheckpointSha256: str = Field(min_length=64, max_length=64)
    artifactRefs: list[dict[str, Any]] | None = None
    transferPayload: dict[str, Any] | None = None
    grantExpiresAtMs: int | None = None
    handoffGrant: dict[str, Any] | None = None
    restoreReceipt: dict[str, Any] | None = None
    restoredWorkspaceDigest: str | None = Field(default=None, min_length=64, max_length=64)
    expectedWorkspaceDigest: str | None = Field(default=None, min_length=64, max_length=64)
    goalRevision: int | None = None
    leaseEpoch: int | None = None
    restoreIncarnation: int | None = None


def device_screenshot_receipt_bytes(
    *,
    device_id: str,
    dispatch_id: str,
    tool_intent_id: str,
    task_id: str,
    run_id: str,
    goal_revision: int,
    lease_epoch: int,
    restore_incarnation: int,
    window_identity: str,
    window_generation: str,
    content_sha256: str,
    byte_length: int,
) -> bytes:
    """Canonical Ed25519-signed payload binding Device Capture Evidence to identity, dispatch, RunFence & digest."""
    payload = (
        f"aiagent-device-screenshot-v1|{device_id}|{dispatch_id}|{tool_intent_id}|"
        f"{task_id}|{run_id}|{goal_revision}|{lease_epoch}|{restore_incarnation}|"
        f"{window_identity}|{window_generation}|{content_sha256}|{byte_length}"
    ).encode()
    return b"aiagent-device-receipt-v1\x00" + payload


class ScreenshotArtifactUploadBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pngBase64: str = Field(min_length=16, max_length=14_500_000)
    evidenceSource: Literal["device_capture", "user_upload"] = "device_capture"
    taskId: str | None = None
    runId: str | None = None
    dispatchId: str | None = None
    toolIntentId: str | None = None
    windowIdentity: str = Field(default="", max_length=256)
    windowGeneration: str = Field(default="", max_length=128)
    roi: dict[str, int] = Field(default_factory=dict)
    retentionSeconds: int = Field(default=3600, ge=60, le=604800)
    goalRevision: int | None = None
    leaseEpoch: int | None = None
    restoreIncarnation: int | None = None
    contentSha256: str | None = Field(default=None, max_length=64)
    deviceReceiptSignature: str | None = Field(default=None, max_length=256)
    deviceReceipt: str | None = Field(default=None, max_length=120)


_NONPROD_FALLBACK_SIGNER: DeviceAuthoritySigner | None = None


def _resolve_handoff_signer() -> DeviceAuthoritySigner:
    global _NONPROD_FALLBACK_SIGNER
    prof = config.profile()
    resolved = resolve_control_signing_key(required=(prof == "production"))
    if resolved is not None:
        return DeviceAuthoritySigner(resolved.to_ed25519_private_key())
    if _NONPROD_FALLBACK_SIGNER is None:
        _NONPROD_FALLBACK_SIGNER = DeviceAuthoritySigner()
    return _NONPROD_FALLBACK_SIGNER


def _serialize_handoff(rec: Any) -> dict[str, Any]:
    return {
        "taskId": rec.task_id,
        "workspaceId": rec.workspace_id,
        "runId": rec.run_id,
        "activeDeviceId": rec.active_device_id or None,
        "pendingTargetDeviceId": rec.pending_target_device_id,
        "routingPolicy": rec.routing_policy.value,
        "workspaceRevision": rec.workspace_revision,
        "handoffRevision": rec.handoff_revision,
        "checkpointId": rec.checkpoint_id,
        "checkpointSha256": rec.checkpoint_sha256,
        "artifactRefs": list(rec.artifact_refs),
        "transferState": rec.transfer_state,
        "handoffGrantDigest": rec.handoff_grant_digest,
        "restoredWorkspaceDigest": rec.restored_workspace_digest,
        "status": rec.status,
        "hasUnknownEffect": rec.has_unknown_effect,
    }


def build_device_router(
    get_db: Callable[[], Any],
    auth_scope: Callable[..., Any],
) -> APIRouter:
    """Construct the `/v1/devices` FastAPI router with tenant and owner fencing."""
    router = APIRouter(prefix="/v1/devices", tags=["devices"])
    S = Annotated[Scope, Depends(auth_scope)]

    def _require_non_production_management() -> None:
        if config.profile() == "production":
            gate_status = evaluate_device_production_gates(profile="production", service_role="api")
            if not gate_status.device_enabled:
                raise HTTPException(
                    503,
                    detail={
                        "error": "DEVICE_MANAGEMENT_DISABLED_IN_PRODUCTION",
                        "remainingGates": list(gate_status.remaining_gates),
                    },
                )
            if not gate_status.allowed:
                raise HTTPException(
                    503,
                    detail={
                        "error": "DEVICE_PRODUCTION_GATES_UNMET",
                        "remainingGates": list(gate_status.remaining_gates),
                    },
                )

    @router.get("/capabilities")
    def device_capabilities(_: S) -> dict[str, Any]:
        prof = config.profile()
        gate_status = evaluate_device_production_gates(profile=prof, service_role="api")
        flag_ok, flag_reason = device_real_drivers_enabled(profile=prof, service_role="api")
        wired = device_gateway_wired(caller="api")
        if prof == "production":
            enabled = bool(gate_status.allowed and wired)
            management_available = bool(gate_status.allowed)
            production_ready = enabled
            if enabled:
                reason = "ok"
                state = "READY_PRODUCTION"
            elif not gate_status.device_enabled:
                reason = "DEVICE_PRODUCTION_DISABLED"
                state = "DISABLED"
            elif not gate_status.allowed:
                reason = "DEVICE_PRODUCTION_GATES_UNMET"
                state = "GATES_UNMET"
            else:
                reason = "DEVICE_REAL_DRIVERS_UNWIRED"
                state = "UNWIRED"
            real_drivers_wired = enabled
        else:
            enabled = bool(flag_ok and wired)
            management_available = True
            production_ready = False
            reason = "ok" if enabled else (flag_reason if not flag_ok else "DEVICE_REAL_DRIVERS_UNWIRED")
            state = "READY_DEV" if enabled else ("UNWIRED" if flag_ok and not wired else "DISABLED")
            real_drivers_wired = bool(wired)
        return {
            "state": state,
            "enabled": enabled,
            "reason": reason,
            "deviceEnabled": gate_status.device_enabled,
            "realDriversFlagEnabled": flag_ok,
            "managementAvailable": management_available,
            "profile": prof,
            "realDriversDefaultOff": True,
            "realDriversWired": real_drivers_wired,
            "mode": "live_relay" if enabled else "foundation_disabled",
            "productionReady": production_ready,
            "productionGates": gate_status.to_capabilities_dict(),
            "remainingGates": list(gate_status.remaining_gates),
        }

    @router.get("")
    def list_devices(s: S) -> dict[str, Any]:
        _require_non_production_management()
        with get_db().tx(tenant=s.tenant_id) as c:
            rows = c.execute(
                "SELECT id, device_id, display_name, origin, device_claim_epoch, connection_generation,"
                " revocation_generation, online, paused, emergency_stopped, revoked, last_seen_at, updated_at"
                " FROM agent.device_identities"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                " ORDER BY created_at DESC LIMIT 50",
                (s.tenant_id, s.user_id, s.workspace_id),
            ).fetchall()
        return {"devices": [_serialize_device(dict(r)) for r in rows]}

    @router.post("/pair/start")
    def start_pairing(body: PairStartRequest, s: S) -> dict[str, Any]:
        _require_non_production_management()
        pairing_id = uuid7()
        identity_id = uuid7()
        device_id = body.deviceId or uuid7()
        token_raw = secrets.token_bytes(32)
        nonce_raw = secrets.token_bytes(32)
        token_digest = hashlib.sha256(token_raw).digest()
        issued_at = datetime.now(tz=UTC).replace(microsecond=0)
        expires_at = issued_at + timedelta(milliseconds=PAIRING_TTL_MS)
        issued_ms = int(issued_at.timestamp() * 1000)
        expires_ms = int(expires_at.timestamp() * 1000)
        with get_db().tx(tenant=s.tenant_id) as c:
            c.execute(
                "INSERT INTO agent.device_pairing_requests"
                " (tenant_id, id, owner_user_id, workspace_id, identity_id, device_id, display_name, origin,"
                "  token_digest, nonce, state, issued_at, expires_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'WAITING_DEVICE',%s,%s)",
                (
                    s.tenant_id,
                    pairing_id,
                    s.user_id,
                    s.workspace_id,
                    identity_id,
                    device_id,
                    body.displayName,
                    body.origin,
                    token_digest,
                    nonce_raw,
                    issued_at,
                    expires_at,
                ),
            )
        return {
            "pairingId": pairing_id,
            "identityId": identity_id,
            "deviceId": device_id,
            "pairingTokenHex": token_raw.hex(),
            "nonceHex": nonce_raw.hex(),
            "origin": body.origin,
            "issuedAt": issued_at.isoformat(),
            "issuedMs": issued_ms,
            "expiresMs": expires_ms,
            "expiresAt": expires_at.isoformat(),
        }

    @router.post("/pair/attach")
    def attach_pairing(body: PairAttachRequest, s: S) -> dict[str, Any]:
        _require_non_production_management()
        token_digest = hashlib.sha256(bytes.fromhex(body.pairingTokenHex)).digest()
        pub_bytes = bytes.fromhex(body.publicKeyHex)
        binding_bytes = bytes.fromhex(body.bindingDigestHex)
        code = f"{secrets.randbelow(900_000) + 100_000}"
        code_digest = hashlib.sha256(code.encode("utf-8")).digest()
        require_pop = (
            config.profile() == "production"
            or body.signatureHex is not None
            or body.localCommitmentHex is not None
            or os.environ.get("AIAGENT_DEVICE_PAIRING_REQUIRE_POP", "0").strip().lower() in {"1", "true", "yes", "on"}
        )

        error_resp: tuple[int, dict[str, Any]] | None = None
        with get_db().tx(tenant=s.tenant_id) as c:
            row = c.execute(
                "SELECT id, identity_id, device_id, origin, token_digest, nonce, state, failures, expires_at,"
                " expires_at <= clock_timestamp() AS expired"
                " FROM agent.device_pairing_requests"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id=%s FOR UPDATE",
                (s.tenant_id, s.user_id, s.workspace_id, body.pairingId),
            ).fetchone()
            if row is None:
                error_resp = (404, {"error": "PAIRING_NOT_FOUND"})
            elif row["state"] == "LOCKED" or int(row["failures"]) >= MAX_PAIRING_FAILURES:
                error_resp = (409, {"error": "PAIRING_LOCKED"})
            elif row["expired"] or row["state"] != "WAITING_DEVICE":
                error_resp = (409, {"error": "PAIRING_NOT_ATTACHABLE"})
            else:

                def _fail_attach(err_code: str) -> None:
                    nonlocal error_resp
                    next_failures = min(int(row["failures"]) + 1, MAX_PAIRING_FAILURES)
                    next_state = "LOCKED" if next_failures >= MAX_PAIRING_FAILURES else str(row["state"])
                    c.execute(
                        "UPDATE agent.device_pairing_requests SET failures=%s, state=%s WHERE tenant_id=%s AND id=%s",
                        (next_failures, next_state, s.tenant_id, body.pairingId),
                    )
                    error_resp = (
                        403,
                        {"error": err_code, "failures": next_failures, "locked": next_state == "LOCKED"},
                    )

                if not hmac.compare_digest(bytes(row["token_digest"]), token_digest):
                    _fail_attach("PAIRING_TOKEN_INVALID")
                elif not validate_ed25519_public_key(pub_bytes):
                    _fail_attach("PAIRING_PUBLIC_KEY_INVALID")
                elif require_pop:
                    if body.signatureHex is None:
                        _fail_attach("PAIRING_PROOF_REQUIRED")
                    elif body.localCommitmentHex is None:
                        _fail_attach("PAIRING_BINDING_REQUIRED")
                    else:
                        try:
                            expected_binding = pairing_server_binding_digest(
                                bytes.fromhex(body.localCommitmentHex),
                                s.tenant_id,
                                s.user_id,
                                str(row["identity_id"]),
                                str(row["device_id"]),
                                str(row["origin"]),
                                0,
                            )
                            binding_ok = hmac.compare_digest(binding_bytes, expected_binding)
                        except ValueError:
                            binding_ok = False
                        if not binding_ok:
                            _fail_attach("PAIRING_BINDING_MISMATCH")
                        else:
                            expires_ms = int(row["expires_at"].timestamp() * 1000)
                            issued_ms = expires_ms - PAIRING_TTL_MS
                            try:
                                proof_msg = pairing_attach_proof_bytes(
                                    uuid.UUID(body.pairingId),
                                    binding_bytes,
                                    pub_bytes,
                                    bytes(row["nonce"]),
                                    issued_ms,
                                    expires_ms,
                                    s.tenant_id,
                                    s.user_id,
                                    str(row["identity_id"]),
                                    str(row["device_id"]),
                                    str(row["origin"]),
                                    0,
                                )
                                sig_ok = _verify_ed25519_pop(pub_bytes, proof_msg, bytes.fromhex(body.signatureHex))
                            except ValueError:
                                sig_ok = False
                            if not sig_ok:
                                _fail_attach("PAIRING_PROOF_INVALID")

                if error_resp is None:
                    c.execute(
                        "UPDATE agent.device_pairing_requests"
                        " SET public_key=%s, binding_digest=%s, verification_code_digest=%s, state='WAITING_APPROVAL'"
                        " WHERE tenant_id=%s AND id=%s",
                        (pub_bytes, binding_bytes, code_digest, s.tenant_id, body.pairingId),
                    )

        if error_resp is not None:
            raise HTTPException(error_resp[0], detail=error_resp[1])
        return {
            "pairingId": body.pairingId,
            "verificationCode": code,
            "publicKeySha256": hashlib.sha256(pub_bytes).hexdigest(),
            "bindingDigestHex": binding_bytes.hex(),
            "state": "WAITING_APPROVAL",
        }

    @router.post("/pair/approve")
    def approve_pairing(body: PairApproveRequest, s: S) -> dict[str, Any]:
        _require_non_production_management()
        candidate_digest = hashlib.sha256(body.verificationCode.encode("utf-8")).digest()
        error_resp: tuple[int, dict[str, Any]] | None = None
        dev: dict[str, Any] | None = None
        with get_db().tx(tenant=s.tenant_id) as c:
            row = c.execute(
                "SELECT id, owner_user_id, workspace_id, identity_id, device_id, display_name, origin,"
                " public_key, binding_digest, verification_code_digest, state, failures,"
                " expires_at <= clock_timestamp() AS expired"
                " FROM agent.device_pairing_requests"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND id=%s FOR UPDATE",
                (s.tenant_id, s.user_id, s.workspace_id, body.pairingId),
            ).fetchone()
            if row is None:
                error_resp = (404, {"error": "PAIRING_NOT_FOUND"})
            elif row["state"] == "LOCKED" or int(row["failures"]) >= MAX_PAIRING_FAILURES:
                error_resp = (409, {"error": "PAIRING_LOCKED"})
            elif row["expired"] or row["state"] not in ("WAITING_APPROVAL",):
                error_resp = (409, {"error": "PAIRING_NOT_APPROVABLE"})
            else:
                expected_digest = row["verification_code_digest"]
                code_ok = expected_digest is not None and hmac.compare_digest(bytes(expected_digest), candidate_digest)
                pubkey_ok = True
                if body.expectedPublicKeySha256 is not None:
                    actual_pub = row["public_key"]
                    pubkey_ok = actual_pub is not None and hmac.compare_digest(
                        hashlib.sha256(bytes(actual_pub)).hexdigest(),
                        body.expectedPublicKeySha256,
                    )
                binding_ok = True
                if body.expectedBindingDigestHex is not None:
                    actual_bind = row["binding_digest"]
                    binding_ok = actual_bind is not None and hmac.compare_digest(
                        bytes(actual_bind).hex(),
                        body.expectedBindingDigestHex,
                    )
                if not (code_ok and pubkey_ok and binding_ok):
                    next_failures = min(int(row["failures"]) + 1, MAX_PAIRING_FAILURES)
                    next_state = "LOCKED" if next_failures >= MAX_PAIRING_FAILURES else str(row["state"])
                    c.execute(
                        "UPDATE agent.device_pairing_requests SET failures=%s, state=%s WHERE tenant_id=%s AND id=%s",
                        (next_failures, next_state, s.tenant_id, body.pairingId),
                    )
                    err_code = "VERIFICATION_CODE_MISMATCH" if not code_ok else "PAIRING_BINDING_MISMATCH"
                    error_resp = (
                        403,
                        {"error": err_code, "failures": next_failures, "locked": next_state == "LOCKED"},
                    )
                else:
                    c.execute(
                        "UPDATE agent.device_pairing_requests SET state='CONSUMED', consumed_at=now()"
                        " WHERE tenant_id=%s AND id=%s",
                        (s.tenant_id, body.pairingId),
                    )
                    c.execute(
                        "INSERT INTO agent.device_identities"
                        " (tenant_id, id, owner_user_id, workspace_id, device_id, display_name, origin,"
                        "  public_key, binding_digest, online, paused, emergency_stopped, revoked)"
                        " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,false,false,false,false)"
                        " ON CONFLICT (tenant_id, owner_user_id, device_id) DO UPDATE"
                        " SET display_name=excluded.display_name, origin=excluded.origin,"
                        "     public_key=excluded.public_key, binding_digest=excluded.binding_digest,"
                        "     device_claim_epoch=agent.device_identities.device_claim_epoch + 1,"
                        "     revoked=false, emergency_stopped=false, paused=false, updated_at=now()",
                        (
                            s.tenant_id,
                            row["identity_id"],
                            s.user_id,
                            s.workspace_id,
                            row["device_id"],
                            row["display_name"],
                            row["origin"],
                            row["public_key"],
                            row["binding_digest"],
                        ),
                    )
                    dev_row = c.execute(
                        "SELECT id, device_id, display_name, origin, device_claim_epoch, connection_generation,"
                        " revocation_generation, online, paused, emergency_stopped, revoked, last_seen_at, updated_at"
                        " FROM agent.device_identities"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s",
                        (s.tenant_id, s.user_id, row["device_id"]),
                    ).fetchone()
                    dev = dict(dev_row) if dev_row is not None else None
        if error_resp is not None:
            raise HTTPException(error_resp[0], detail=error_resp[1])
        assert dev is not None
        return {"pairingId": body.pairingId, "state": "CONSUMED", "device": _serialize_device(dev)}

    def _require_owned_device(c: Any, s: S, device_id: str, *, for_update: bool = False) -> dict[str, Any]:
        dev_uuid = _validate_uuid(device_id, field_name="device_id")
        lock_sql = " FOR UPDATE" if for_update else ""
        row = c.execute(
            "SELECT id, device_id, display_name, origin, public_key, device_claim_epoch, connection_generation,"
            " revocation_generation, online, paused, emergency_stopped, revoked, last_seen_at, updated_at"
            " FROM agent.device_identities"
            " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND device_id=%s" + lock_sql,
            (s.tenant_id, s.user_id, s.workspace_id, dev_uuid),
        ).fetchone()
        if row is None:
            raise HTTPException(404, detail={"error": "DEVICE_NOT_FOUND"})
        return dict(row)

    @router.get("/{device_id}")
    def get_device(device_id: str, s: S) -> dict[str, Any]:
        _require_non_production_management()
        with get_db().tx(tenant=s.tenant_id) as c:
            dev = _require_owned_device(c, s, device_id)
            consents = c.execute(
                "SELECT capability_kind, granted, target_scope_json, consent_version, expires_at, revoked_at, updated_at"
                " FROM agent.device_consents"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s ORDER BY capability_kind",
                (s.tenant_id, s.user_id, dev["device_id"]),
            ).fetchall()
            dispatches = c.execute(
                "SELECT id, tool_intent_id, operation, status, window_identity, window_generation,"
                " receipt_ref, expires_at, created_at, updated_at"
                " FROM agent.device_dispatches"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s"
                " ORDER BY created_at DESC LIMIT 30",
                (s.tenant_id, s.user_id, dev["device_id"]),
            ).fetchall()
        dispatch_items = [_serialize_dispatch(dict(r)) for r in dispatches]
        unknown_count = sum(1 for item in dispatch_items if item["status"] == "UNKNOWN")
        return {
            "device": _serialize_device(dev),
            "consents": [_serialize_consent(dict(r)) for r in consents],
            "dispatches": dispatch_items,
            "unknownCount": unknown_count,
        }

    @router.post("/{device_id}/consents")
    def update_consent(device_id: str, body: ConsentUpdateRequest, s: S) -> dict[str, Any]:
        _require_non_production_management()
        encoded_scope = json.dumps(body.targetScope, separators=(",", ":"))
        if len(encoded_scope.encode("utf-8")) > 16384:
            raise HTTPException(422, detail={"error": "CONSENT_SCOPE_TOO_LARGE"})
        expires_at = datetime.now(tz=UTC) + timedelta(seconds=body.ttlSeconds) if body.ttlSeconds is not None else None
        with get_db().tx(tenant=s.tenant_id) as c:
            dev = _require_owned_device(c, s, device_id, for_update=True)
            if dev["revoked"] or dev["emergency_stopped"]:
                raise HTTPException(409, detail={"error": "DEVICE_STOPPED_OR_REVOKED"})
            revoked_at = None if body.granted else datetime.now(tz=UTC)
            consent_id = uuid7()
            c.execute(
                "INSERT INTO agent.device_consents"
                " (tenant_id, id, owner_user_id, workspace_id, device_id, capability_kind,"
                "  target_scope_json, granted, expires_at, revoked_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s)"
                " ON CONFLICT (tenant_id, owner_user_id, device_id, capability_kind) DO UPDATE"
                " SET target_scope_json=excluded.target_scope_json,"
                "     granted=excluded.granted,"
                "     expires_at=excluded.expires_at,"
                "     revoked_at=excluded.revoked_at,"
                "     consent_version=agent.device_consents.consent_version + 1,"
                "     updated_at=now()",
                (
                    s.tenant_id,
                    consent_id,
                    s.user_id,
                    s.workspace_id,
                    dev["device_id"],
                    body.capabilityKind,
                    encoded_scope,
                    body.granted,
                    expires_at,
                    revoked_at,
                ),
            )
            if not body.granted:
                c.execute(
                    "UPDATE agent.device_identities"
                    " SET device_claim_epoch=device_claim_epoch + 1,"
                    "     revocation_generation=revocation_generation + 1, updated_at=now()"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s",
                    (s.tenant_id, s.user_id, dev["device_id"]),
                )
            row = c.execute(
                "SELECT capability_kind, granted, target_scope_json, consent_version, expires_at, revoked_at, updated_at"
                " FROM agent.device_consents"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s AND capability_kind=%s",
                (s.tenant_id, s.user_id, dev["device_id"], body.capabilityKind),
            ).fetchone()
        assert row is not None
        return {"consent": _serialize_consent(dict(row))}

    @router.post("/{device_id}/pause")
    def pause_device(device_id: str, s: S) -> dict[str, Any]:
        _require_non_production_management()
        with get_db().tx(tenant=s.tenant_id) as c:
            dev = _require_owned_device(c, s, device_id, for_update=True)
            c.execute(
                "UPDATE agent.device_identities"
                " SET paused=true, device_claim_epoch=device_claim_epoch + 1, updated_at=now()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s",
                (s.tenant_id, s.user_id, dev["device_id"]),
            )
            updated = _require_owned_device(c, s, device_id)
        return {"device": _serialize_device(updated)}

    @router.post("/{device_id}/resume")
    def resume_device(device_id: str, s: S) -> dict[str, Any]:
        _require_non_production_management()
        with get_db().tx(tenant=s.tenant_id) as c:
            dev = _require_owned_device(c, s, device_id, for_update=True)
            if dev["revoked"] or dev["emergency_stopped"]:
                raise HTTPException(409, detail={"error": "DEVICE_STOPPED_OR_REVOKED"})
            c.execute(
                "UPDATE agent.device_identities"
                " SET paused=false, device_claim_epoch=device_claim_epoch + 1, updated_at=now()"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s",
                (s.tenant_id, s.user_id, dev["device_id"]),
            )
            updated = _require_owned_device(c, s, device_id)
        return {"device": _serialize_device(updated)}

    def _stop_or_revoke(c: Any, s: S, device_id: str, *, revoke: bool) -> dict[str, Any]:
        dev = _require_owned_device(c, s, device_id, for_update=True)
        c.execute(
            "UPDATE agent.device_identities"
            " SET emergency_stopped=true, paused=true, online=false,"
            "     revoked=(revoked OR %s),"
            "     revocation_generation=revocation_generation + 1,"
            "     device_claim_epoch=device_claim_epoch + 1,"
            "     updated_at=now()"
            " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s",
            (revoke, s.tenant_id, s.user_id, dev["device_id"]),
        )
        c.execute(
            "UPDATE agent.device_consents SET granted=false, revoked_at=now(), updated_at=now()"
            " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s AND granted=true",
            (s.tenant_id, s.user_id, dev["device_id"]),
        )
        c.execute(
            "UPDATE agent.device_connection_sessions SET valid=false, updated_at=now()"
            " WHERE tenant_id=%s AND identity_id=%s AND valid=true",
            (s.tenant_id, dev["id"]),
        )
        c.execute(
            "UPDATE agent.device_connection_challenges SET used=true"
            " WHERE tenant_id=%s AND identity_id=%s AND used=false",
            (s.tenant_id, dev["id"]),
        )
        # Never guess whether an already-DISPATCHED action ran: mark PERMITTED as REVOKED,
        # and move in-flight DISPATCHED actions to UNKNOWN so they cannot be auto-retried.
        c.execute(
            "UPDATE agent.device_dispatches SET status='REVOKED', updated_at=now()"
            " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s AND status='PERMITTED'",
            (s.tenant_id, s.user_id, dev["device_id"]),
        )
        c.execute(
            "UPDATE agent.device_dispatches SET status='UNKNOWN', updated_at=now()"
            " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s AND status='DISPATCHED'",
            (s.tenant_id, s.user_id, dev["device_id"]),
        )
        return _require_owned_device(c, s, device_id)

    def _best_effort_disconnect_gateway(
        tenant_id: str, owner_user_id: str, device_id: str, *, reason: str = "DEVICE_STOPPED_OR_REVOKED"
    ) -> dict[str, Any]:
        endpoint = os.environ.get("AIAGENT_DEVICE_GATEWAY_ENDPOINT", "").strip()
        if not endpoint:
            return {
                "attempted": False,
                "disconnected": False,
                "status": "NOT_CONFIGURED",
                "error": None,
            }
        if not is_valid_gateway_endpoint(endpoint):
            return {
                "attempted": False,
                "disconnected": False,
                "status": "CONFIG_ERROR",
                "error": "INVALID_GATEWAY_ENDPOINT",
            }
        try:
            rpc_key = resolve_rpc_key_for_caller("api", required=True)
        except RpcKeyConfigError as exc:
            return {
                "attempted": False,
                "disconnected": False,
                "status": "CONFIG_ERROR",
                "error": str(exc)[:120],
            }
        assert rpc_key is not None
        from aiagent_core.rpc import RpcClient

        async def _send() -> dict[str, Any]:
            client = RpcClient(endpoint, "api", rpc_key, timeout_s=2.0)
            res = await client.call(
                "device.disconnect",
                {
                    "tenantId": tenant_id,
                    "ownerUserId": owner_user_id,
                    "deviceId": device_id,
                    "reason": reason,
                },
            )
            return dict(res) if isinstance(res, dict) else {}

        def _run_sync() -> dict[str, Any]:
            return asyncio.run(_send())

        try:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                rpc_res = _run_sync()
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    rpc_res = pool.submit(_run_sync).result(timeout=3.0)
        except Exception as exc:
            return {
                "attempted": True,
                "disconnected": False,
                "status": "FAILED",
                "error": f"{type(exc).__name__}:{str(exc)[:100]}",
            }

        disconnected = bool(rpc_res.get("disconnected"))
        return {
            "attempted": True,
            "disconnected": disconnected,
            "status": "DISCONNECTED" if disconnected else "DEVICE_NOT_CONNECTED",
            "error": None,
        }

    def _record_stop_revoke_audit(
        s: S,
        updated: dict[str, Any],
        *,
        revoke: bool,
        gateway_disconnect: dict[str, Any],
    ) -> None:
        with get_db().tx(tenant=s.tenant_id) as c:
            record_audit(
                c,
                tenant_id=s.tenant_id,
                action_code="DEVICE_REVOKED" if revoke else "DEVICE_EMERGENCY_STOPPED",
                target_type="device",
                subject_ref=s.user_id,
                target_ref=str(updated["device_id"]),
                detail={
                    "workspaceId": s.workspace_id,
                    "revocationGeneration": int(updated["revocation_generation"]),
                    "deviceClaimEpoch": int(updated["device_claim_epoch"]),
                    "profile": config.profile(),
                    "gatewayDisconnect": gateway_disconnect,
                },
            )

    @router.post("/{device_id}/emergency-stop")
    def emergency_stop_device(device_id: str, s: S) -> dict[str, Any]:
        with get_db().tx(tenant=s.tenant_id) as c:
            updated = _stop_or_revoke(c, s, device_id, revoke=False)
        disconnect_status = _best_effort_disconnect_gateway(
            s.tenant_id, s.user_id, str(updated["device_id"]), reason="EMERGENCY_STOP"
        )
        _record_stop_revoke_audit(s, updated, revoke=False, gateway_disconnect=disconnect_status)
        return {"device": _serialize_device(updated), "gatewayDisconnect": disconnect_status}

    @router.post("/{device_id}/revoke")
    def revoke_device(device_id: str, s: S) -> dict[str, Any]:
        with get_db().tx(tenant=s.tenant_id) as c:
            updated = _stop_or_revoke(c, s, device_id, revoke=True)
        disconnect_status = _best_effort_disconnect_gateway(
            s.tenant_id, s.user_id, str(updated["device_id"]), reason="REVOKED"
        )
        _record_stop_revoke_audit(s, updated, revoke=True, gateway_disconnect=disconnect_status)
        return {"device": _serialize_device(updated), "gatewayDisconnect": disconnect_status}

    @router.get("/{device_id}/dispatches")
    def list_dispatches(device_id: str, s: S) -> dict[str, Any]:
        _require_non_production_management()
        with get_db().tx(tenant=s.tenant_id) as c:
            dev = _require_owned_device(c, s, device_id)
            rows = c.execute(
                "SELECT id, tool_intent_id, operation, status, window_identity, window_generation,"
                " receipt_ref, expires_at, created_at, updated_at"
                " FROM agent.device_dispatches"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s"
                " ORDER BY created_at DESC LIMIT 50",
                (s.tenant_id, s.user_id, dev["device_id"]),
            ).fetchall()
        items = [_serialize_dispatch(dict(r)) for r in rows]
        return {
            "dispatches": items,
            "unknownCount": sum(1 for item in items if item["status"] == "UNKNOWN"),
        }

    @router.post("/{device_id}/capabilities")
    def publish_device_capabilities(device_id: str, body: CapabilityAdBody, s: S) -> dict[str, Any]:
        _require_non_production_management()
        store = PostgresDeviceRoutingStore(get_db(), router=LocalCloudRouter())
        try:
            ad = store.publish_capability_ad(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                device_id=device_id,
                capability_revision=body.capabilityRevision,
                advertised_capabilities=body.advertisedCapabilities,
                os_name=body.osName,
                sdk_tags=body.sdkTags,
                has_gpu=body.hasGpu,
                usb_devices=body.usbDevices,
                free_ram_mb=body.freeRamMb,
                healthy=body.healthy,
                lease_ttl_s=body.leaseTtlSeconds,
                allow_mark_online=False,
                workspace_id=s.workspace_id,
            )
        except HandoffError as exc:
            msg = str(exc)
            if msg == "DEVICE_NOT_FOUND":
                raise HTTPException(404, detail={"error": msg}) from exc
            raise HTTPException(409, detail={"error": msg}) from exc
        except ValueError as exc:
            raise HTTPException(400, detail={"error": str(exc)}) from exc
        return {"advertisement": ad}

    @router.post("/route")
    def route_device_execution(body: RouteRequestBody, s: S) -> dict[str, Any]:
        _require_non_production_management()
        try:
            policy = RoutingPolicy(body.routingPolicy.strip().lower())
        except ValueError as exc:
            raise HTTPException(400, detail={"error": "INVALID_ROUTING_POLICY"}) from exc
        store = PostgresDeviceRoutingStore(get_db(), router=LocalCloudRouter())
        decision = store.route_for_task(
            req=ExecutionRequirement(
                tenant_id=s.tenant_id,
                owner_id=s.user_id,
                required_capability=body.requiredCapability,
                required_os=body.requiredOs,
                required_sdks=frozenset(body.requiredSdks),
                requires_gpu=body.requiresGpu,
                requires_usb=body.requiresUsb,
                min_ram_mb=body.minRamMb,
                allow_cloud_fallback=body.allowCloudFallback,
                workspace_id=s.workspace_id,
                routing_policy=policy,
                changes_privacy_or_billing_on_cloud=body.changesPrivacyOrBillingOnCloud,
            ),
            task_id=body.taskId,
        )
        return {
            "target": decision.target.value,
            "selectedDeviceId": decision.selected_device_id,
            "reason": decision.reason,
            "provenance": decision.provenance,
        }

    @router.post("/handoffs")
    def register_task_handoff(body: RegisterHandoffBody, s: S) -> dict[str, Any]:
        _require_non_production_management()
        try:
            policy = RoutingPolicy(body.routingPolicy.strip().lower())
        except ValueError as exc:
            raise HTTPException(400, detail={"error": "INVALID_ROUTING_POLICY"}) from exc
        store = PostgresDeviceRoutingStore(get_db(), router=LocalCloudRouter())
        try:
            rec = store.register_task_handoff(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                workspace_id=s.workspace_id,
                task_id=body.taskId,
                active_device_id=body.activeDeviceId,
                workspace_revision=body.workspaceRevision,
                checkpoint_id=body.checkpointId,
                checkpoint_sha256=body.checkpointSha256,
                artifact_refs=body.artifactRefs,
                routing_policy=policy,
                run_id=body.runId,
            )
        except HandoffError as exc:
            msg = str(exc)
            code = 404 if msg in ("DEVICE_NOT_FOUND", "TASK_SCOPE_MISMATCH") else 409
            raise HTTPException(code, detail={"error": msg}) from exc
        return {"handoff": _serialize_handoff(rec)}

    @router.get("/handoffs/{task_id}")
    def get_task_handoff(task_id: str, s: S) -> dict[str, Any]:
        _require_non_production_management()
        store = PostgresDeviceRoutingStore(get_db(), router=LocalCloudRouter())
        rec = store.get_task_handoff(
            tenant_id=s.tenant_id, owner_user_id=s.user_id, task_id=task_id, workspace_id=s.workspace_id
        )
        if rec is None:
            raise HTTPException(404, detail={"error": "HANDOFF_NOT_FOUND"})
        return {"handoff": _serialize_handoff(rec)}

    def _mint_or_use_handoff_grant(
        store: PostgresDeviceRoutingStore,
        s: S,
        *,
        task_id: str,
        from_device_id: str,
        to_device_id: str,
        expected_revision: int,
        new_checkpoint_id: str,
        new_checkpoint_sha256: str,
        artifact_refs: list[dict[str, Any]] | None,
        provided_grant: dict[str, Any] | None,
        grant_ttl_ms: int = 60_000,
        goal_revision: int | None = None,
        lease_epoch: int | None = None,
        restore_incarnation: int | None = None,
        expected_workspace_digest: str | None = None,
    ) -> tuple[dict[str, Any], bytes]:
        signer = _resolve_handoff_signer()
        if provided_grant is not None:
            return provided_grant, signer.public_key_bytes()
        existing = store.get_task_handoff(
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            task_id=task_id,
            workspace_id=s.workspace_id,
        )
        if existing is None:
            raise HTTPException(404, detail={"error": "HANDOFF_NOT_FOUND"})
        eff_refs = artifact_refs if artifact_refs is not None else list(existing.artifact_refs)
        # Resolve canonical RunFence from DB if caller omitted them so grant binds live fence.
        with get_db().tx(tenant=s.tenant_id) as c:
            task_row = c.execute(
                "SELECT t.goal_revision, s.restore_incarnation AS current_incarnation"
                " FROM agent.tasks t CROSS JOIN agent.schema_control s"
                " WHERE t.tenant_id=%s AND t.id=%s AND t.owner_user_id=%s AND t.workspace_id=%s",
                (s.tenant_id, task_id, s.user_id, s.workspace_id),
            ).fetchone()
            if task_row is None:
                raise HTTPException(404, detail={"error": "TASK_SCOPE_MISMATCH"})
            eff_goal = int(goal_revision) if goal_revision is not None else int(task_row["goal_revision"])
            eff_inc = (
                int(restore_incarnation) if restore_incarnation is not None else int(task_row["current_incarnation"])
            )
            eff_lease = lease_epoch
            if eff_lease is None and existing.run_id is not None:
                rrow = c.execute(
                    "SELECT lease_epoch FROM agent.runs WHERE tenant_id=%s AND id=%s AND task_id=%s",
                    (s.tenant_id, existing.run_id, task_id),
                ).fetchone()
                if rrow is not None:
                    eff_lease = int(rrow["lease_epoch"])
        refs_sha = hashlib.sha256(
            json.dumps(eff_refs, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        minted = build_signed_handoff_grant(
            signer,
            tenant_id=s.tenant_id,
            owner_user_id=s.user_id,
            workspace_id=s.workspace_id,
            task_id=task_id,
            run_id=existing.run_id,
            from_device_id=from_device_id,
            to_device_id=to_device_id,
            expected_revision=expected_revision,
            checkpoint_id=new_checkpoint_id,
            checkpoint_sha256=new_checkpoint_sha256,
            artifact_refs_sha256=refs_sha,
            goal_revision=eff_goal,
            lease_epoch=eff_lease,
            restore_incarnation=eff_inc,
            expected_workspace_digest=expected_workspace_digest,
            ttl_ms=grant_ttl_ms,
        )
        return minted, signer.public_key_bytes()

    @router.post("/handoffs/{task_id}/prepare")
    def prepare_task_handoff(task_id: str, body: PrepareHandoffBody, s: S) -> dict[str, Any]:
        _require_non_production_management()
        store = PostgresDeviceRoutingStore(get_db(), router=LocalCloudRouter())
        try:
            grant, verify_key = _mint_or_use_handoff_grant(
                store,
                s,
                task_id=task_id,
                from_device_id=body.fromDeviceId,
                to_device_id=body.toDeviceId,
                expected_revision=body.expectedRevision,
                new_checkpoint_id=body.newCheckpointId,
                new_checkpoint_sha256=body.newCheckpointSha256,
                artifact_refs=body.artifactRefs,
                provided_grant=body.handoffGrant,
                grant_ttl_ms=body.grantTtlMs,
                goal_revision=body.goalRevision,
                lease_epoch=body.leaseEpoch,
                restore_incarnation=body.restoreIncarnation,
                expected_workspace_digest=body.expectedWorkspaceDigest,
            )
            rec = store.begin_handoff_transfer(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                task_id=task_id,
                from_device_id=body.fromDeviceId,
                to_device_id=body.toDeviceId,
                expected_revision=body.expectedRevision,
                new_checkpoint_id=body.newCheckpointId,
                new_checkpoint_sha256=body.newCheckpointSha256,
                workspace_id=s.workspace_id,
                artifact_refs=body.artifactRefs,
                transfer_payload=body.transferPayload,
                handoff_grant=grant,
                grant_verifying_key=verify_key,
                goal_revision=body.goalRevision,
                lease_epoch=body.leaseEpoch,
                restore_incarnation=body.restoreIncarnation,
                expected_workspace_digest=body.expectedWorkspaceDigest,
            )
        except HandoffError as exc:
            msg = str(exc)
            code = 404 if "not found" in msg.lower() else 409
            raise HTTPException(code, detail={"error": msg}) from exc
        except ValueError as exc:
            raise HTTPException(400, detail={"error": str(exc)}) from exc
        return {"handoff": _serialize_handoff(rec), "handoffGrant": grant}

    @router.post("/handoffs/{task_id}/transferred")
    def mark_task_handoff_transferred(task_id: str, body: TransferredHandoffBody, s: S) -> dict[str, Any]:
        _require_non_production_management()
        store = PostgresDeviceRoutingStore(get_db(), router=LocalCloudRouter())
        try:
            rec = store.mark_handoff_transferred(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                task_id=task_id,
                expected_revision=body.expectedRevision,
                workspace_id=s.workspace_id,
            )
        except HandoffError as exc:
            msg = str(exc)
            code = 404 if "not found" in msg.lower() else 409
            raise HTTPException(code, detail={"error": msg}) from exc
        return {"handoff": _serialize_handoff(rec)}

    @router.post("/handoffs/{task_id}/commit")
    def commit_task_handoff(task_id: str, body: CommitHandoffBody, s: S) -> dict[str, Any]:
        _require_non_production_management()
        store = PostgresDeviceRoutingStore(get_db(), router=LocalCloudRouter())
        try:
            rec = store.verify_and_commit_handoff(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                task_id=task_id,
                expected_revision=body.expectedRevision,
                new_checkpoint_id=body.newCheckpointId,
                new_checkpoint_sha256=body.newCheckpointSha256,
                restored_workspace_digest=body.restoredWorkspaceDigest,
                workspace_id=s.workspace_id,
                expected_workspace_digest=body.expectedWorkspaceDigest,
                restore_receipt=body.restoreReceipt,
                goal_revision=body.goalRevision,
                lease_epoch=body.leaseEpoch,
                restore_incarnation=body.restoreIncarnation,
            )
        except HandoffError as exc:
            msg = str(exc)
            code = 404 if "not found" in msg.lower() else 409
            raise HTTPException(code, detail={"error": msg}) from exc
        return {"handoff": _serialize_handoff(rec)}

    @router.post("/handoffs/{task_id}/unknown")
    def mark_task_handoff_unknown(task_id: str, s: S) -> dict[str, Any]:
        _require_non_production_management()
        store = PostgresDeviceRoutingStore(get_db(), router=LocalCloudRouter())
        try:
            rec = store.mark_handoff_unknown(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                task_id=task_id,
                workspace_id=s.workspace_id,
            )
        except HandoffError as exc:
            msg = str(exc)
            code = 404 if "not found" in msg.lower() else 409
            raise HTTPException(code, detail={"error": msg}) from exc
        return {"handoff": _serialize_handoff(rec)}

    @router.post("/handoffs/{task_id}/transfer")
    def transfer_task_handoff(task_id: str, body: TransferHandoffBody, s: S) -> dict[str, Any]:
        _require_non_production_management()
        if config.profile() == "production":
            raise HTTPException(
                409,
                detail={"error": "DIRECT_HANDOFF_COMMIT_FORBIDDEN_IN_PRODUCTION"},
            )
        store = PostgresDeviceRoutingStore(get_db(), router=LocalCloudRouter())
        try:
            rec = store.handoff_task(
                tenant_id=s.tenant_id,
                owner_user_id=s.user_id,
                task_id=task_id,
                from_device_id=body.fromDeviceId,
                to_device_id=body.toDeviceId,
                expected_revision=body.expectedRevision,
                new_checkpoint_id=body.newCheckpointId,
                new_checkpoint_sha256=body.newCheckpointSha256,
                artifact_refs=body.artifactRefs,
                transfer_payload=body.transferPayload,
                grant_expires_at_ms=body.grantExpiresAtMs,
                workspace_id=s.workspace_id,
            )
        except HandoffError as exc:
            msg = str(exc)
            code = 404 if "not found" in msg.lower() else 409
            raise HTTPException(code, detail={"error": msg}) from exc
        return {"handoff": _serialize_handoff(rec)}

    def _screenshot_blob_store() -> Any:
        from aiagent_artifact_generation.store import ArtifactGenBlobStore, load_artgen_key_ring_from_env

        from aiagent_api.artifact_gen_routes import resolve_artifact_gen_blob_root

        prof = config.profile()
        root = resolve_artifact_gen_blob_root(profile=prof)
        keyring = load_artgen_key_ring_from_env(profile=prof)
        return ArtifactGenBlobStore(
            root,
            max_file_bytes=10 * 1024 * 1024,
            encryption_keys=keyring[0] if keyring is not None else None,
            active_key_id=keyring[1] if keyring is not None else None,
            require_encryption=(prof == "production"),
        )

    @router.post("/{device_id}/artifacts/screenshot")
    def upload_device_screenshot_artifact(device_id: str, body: ScreenshotArtifactUploadBody, s: S) -> dict[str, Any]:
        """R9-04: Canonical Screenshot PNG transport into `agent.generated_artifacts` + encrypted blob store."""
        _require_non_production_management()
        try:
            raw_png = base64.b64decode(body.pngBase64, validate=True)
        except Exception as exc:
            raise HTTPException(422, detail={"error": "INVALID_PNG_BASE64"}) from exc
        if len(raw_png) < 8 or len(raw_png) > 10 * 1024 * 1024 or not raw_png.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(422, detail={"error": "INVALID_PNG_PAYLOAD"})

        task_uuid = _validate_uuid(body.taskId, field_name="taskId") if body.taskId is not None else None
        run_uuid = _validate_uuid(body.runId, field_name="runId") if body.runId is not None else None
        sha256_hex = hashlib.sha256(raw_png).hexdigest()
        artifact_id = uuid7()
        version_group_id = uuid7()
        from aiagent_artifact_generation.store import Principal

        principal = Principal(tenant_id=s.tenant_id, owner_user_id=s.user_id, workspace_id=s.workspace_id)
        expires_at = datetime.now(tz=UTC) + timedelta(seconds=body.retentionSeconds)
        blobs = _screenshot_blob_store()

        with get_db().tx(tenant=s.tenant_id) as c:
            dev = _require_owned_device(c, s, device_id, for_update=False)
            if dev["revoked"] or dev["emergency_stopped"] or dev["paused"]:
                raise HTTPException(409, detail={"error": "DEVICE_STOPPED_OR_REVOKED"})
            # Enforce Capture + Save + Cloud Send consents on this device.
            required_consents = ("desktop_capture_roi", "desktop_save", "desktop_cloud_send")
            consent_rows = c.execute(
                "SELECT capability_kind FROM agent.device_consents"
                " WHERE tenant_id=%s AND owner_user_id=%s AND device_id=%s"
                "   AND capability_kind = ANY(%s)"
                "   AND granted = true AND revoked_at IS NULL"
                "   AND (expires_at IS NULL OR expires_at > clock_timestamp())",
                (s.tenant_id, s.user_id, dev["device_id"], list(required_consents)),
            ).fetchall()
            granted_set = {str(r["capability_kind"]) for r in consent_rows}
            missing = [cap for cap in required_consents if cap not in granted_set]
            if missing:
                raise HTTPException(
                    403,
                    detail={"error": "SCREENSHOT_CONSENT_REQUIRED", "missingConsents": missing},
                )
            if task_uuid is not None:
                trow = c.execute(
                    "SELECT id FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s",
                    (s.tenant_id, task_uuid, s.user_id, s.workspace_id),
                ).fetchone()
                if trow is None:
                    raise HTTPException(404, detail={"error": "TASK_SCOPE_MISMATCH"})
            run_row: dict[str, Any] | None = None
            if run_uuid is not None:
                rrow = c.execute(
                    "SELECT r.id, t.goal_revision, r.lease_epoch FROM agent.runs r"
                    " JOIN agent.tasks t ON t.tenant_id=r.tenant_id AND t.id=r.task_id"
                    " WHERE r.tenant_id=%s AND r.id=%s AND t.owner_user_id=%s AND t.workspace_id=%s"
                    + (" AND r.task_id=%s" if task_uuid is not None else ""),
                    (
                        (s.tenant_id, run_uuid, s.user_id, s.workspace_id, task_uuid)
                        if task_uuid is not None
                        else (s.tenant_id, run_uuid, s.user_id, s.workspace_id)
                    ),
                ).fetchone()
                if rrow is None:
                    raise HTTPException(404, detail={"error": "RUN_SCOPE_MISMATCH"})
                run_row = dict(rrow)
            inc_row = c.execute("SELECT restore_incarnation FROM agent.schema_control LIMIT 1").fetchone()
            restore_inc = int(inc_row["restore_incarnation"]) if inc_row is not None else 0

            if body.contentSha256 is not None and not hmac.compare_digest(body.contentSha256.lower(), sha256_hex):
                raise HTTPException(422, detail={"error": "CONTENT_DIGEST_MISMATCH"})

            device_receipt_verified = False
            verified_receipt_sig: str | None = None
            if body.evidenceSource == "device_capture":
                # FINAL-02: Bind device capture evidence to authenticated device key, dispatchId, RunFence, consent & digest.
                # Arbitrary unsigned deviceReceipt strings or server-generated strings are NEVER accepted as device evidence.
                if (
                    not (body.dispatchId or "").strip()
                    or task_uuid is None
                    or run_uuid is None
                    or run_row is None
                    or body.goalRevision is None
                    or body.leaseEpoch is None
                    or body.restoreIncarnation is None
                    or not (body.deviceReceiptSignature or "").strip()
                ):
                    raise HTTPException(403, detail={"error": "DEVICE_CAPTURE_EVIDENCE_BINDING_REQUIRED"})
                if (
                    int(body.goalRevision) != int(run_row["goal_revision"])
                    or int(body.leaseEpoch) != int(run_row["lease_epoch"])
                    or int(body.restoreIncarnation) != restore_inc
                ):
                    raise HTTPException(409, detail={"error": "DEVICE_CAPTURE_RUN_FENCE_MISMATCH"})
                raw_pub = dev.get("public_key")
                if raw_pub is None or not validate_ed25519_public_key(bytes(raw_pub)):
                    raise HTTPException(403, detail={"error": "DEVICE_PUBLIC_KEY_UNAVAILABLE"})
                try:
                    sig_bytes = base64.b64decode(str(body.deviceReceiptSignature), validate=True)
                except Exception as exc:
                    raise HTTPException(403, detail={"error": "DEVICE_RECEIPT_SIGNATURE_INVALID"}) from exc
                if len(sig_bytes) != 64:
                    raise HTTPException(403, detail={"error": "DEVICE_RECEIPT_SIGNATURE_INVALID"})
                receipt_msg = device_screenshot_receipt_bytes(
                    device_id=str(dev["device_id"]),
                    dispatch_id=str(body.dispatchId),
                    tool_intent_id=str(body.toolIntentId or ""),
                    task_id=str(task_uuid),
                    run_id=str(run_uuid),
                    goal_revision=int(body.goalRevision),
                    lease_epoch=int(body.leaseEpoch),
                    restore_incarnation=int(body.restoreIncarnation),
                    window_identity=body.windowIdentity,
                    window_generation=body.windowGeneration,
                    content_sha256=sha256_hex,
                    byte_length=len(raw_png),
                )
                try:
                    Ed25519PublicKey.from_public_bytes(bytes(raw_pub)).verify(sig_bytes, receipt_msg)
                except InvalidSignature as exc:
                    raise HTTPException(403, detail={"error": "DEVICE_RECEIPT_SIGNATURE_INVALID"}) from exc
                device_receipt_verified = True
                verified_receipt_sig = str(body.deviceReceiptSignature)

            # Write encrypted blob before inserting metadata row.
            storage_key, sha256_hex, _ = blobs.put_blob(principal, artifact_id, raw_png)
            manifest = {
                "kind": "device_screenshot_roi"
                if body.evidenceSource == "device_capture"
                else "user_uploaded_screenshot",
                "evidenceSource": body.evidenceSource,
                "deviceReceiptVerified": device_receipt_verified,
                "deviceId": str(dev["device_id"]),
                "dispatchId": body.dispatchId,
                "toolIntentId": body.toolIntentId,
                "windowIdentity": body.windowIdentity,
                "windowGeneration": body.windowGeneration,
                "roi": dict(body.roi),
                "restoreIncarnation": restore_inc,
                "runFence": (
                    {
                        "goalRevision": int(body.goalRevision),
                        "leaseEpoch": int(body.leaseEpoch),
                        "restoreIncarnation": int(body.restoreIncarnation),
                    }
                    if body.evidenceSource == "device_capture"
                    and body.goalRevision is not None
                    and body.leaseEpoch is not None
                    and body.restoreIncarnation is not None
                    else None
                ),
                "receiptSignature": verified_receipt_sig,
                "scope": f"tenant={s.tenant_id};workspace={s.workspace_id};device={dev['device_id']}",
            }
            c.execute(
                "INSERT INTO agent.generated_artifacts"
                " (tenant_id, id, owner_user_id, workspace_id, task_id, run_id,"
                "  version_group_id, version_number, format, mime_type, file_name,"
                "  byte_length, content_sha256, storage_key, renderer, renderer_version,"
                "  font_status, status, manifest_json, inspection_json, plan_json, expires_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,1,'png','image/png',%s,%s,%s,%s,"
                "         'windows-device-roi','1.0','n/a','verified',%s::jsonb,'{}'::jsonb,'{}'::jsonb,%s)",
                (
                    s.tenant_id,
                    artifact_id,
                    s.user_id,
                    s.workspace_id,
                    task_uuid,
                    run_uuid,
                    version_group_id,
                    f"roi-{artifact_id}.png",
                    len(raw_png),
                    sha256_hex,
                    storage_key,
                    json.dumps(manifest, separators=(",", ":")),
                    expires_at,
                ),
            )
            record_audit(
                c,
                tenant_id=s.tenant_id,
                action_code="DEVICE_SCREENSHOT_ARTIFACT_STORED",
                target_type="artifact",
                subject_ref=s.user_id,
                target_ref=artifact_id,
                detail={"deviceId": str(dev["device_id"]), "byteLength": len(raw_png), "sha256": sha256_hex},
            )
        return {
            "artifactId": artifact_id,
            "sha256": sha256_hex,
            "mediaType": "image/png",
            "evidenceSource": body.evidenceSource,
            "deviceReceiptVerified": device_receipt_verified,
            "byteLength": len(raw_png),
            "scope": f"tenant={s.tenant_id};workspace={s.workspace_id};device={dev['device_id']}",
            "receipt": verified_receipt_sig,
            "expiresAt": expires_at.isoformat(),
        }

    @router.get("/artifacts/{artifact_id}")
    def get_device_screenshot_artifact(artifact_id: str, s: S) -> Response:
        """R9-04: Retrieve screenshot PNG enforcing Owner/Workspace/Retention/Privacy Erasure/Revoke/Restore ACL."""
        _require_non_production_management()
        art_uuid = _validate_uuid(artifact_id, field_name="artifact_id")
        with get_db().tx(tenant=s.tenant_id) as c:
            row = c.execute(
                "SELECT id, owner_user_id, workspace_id, content_sha256, storage_key, mime_type,"
                " status, revoked_at, manifest_json, (expires_at <= clock_timestamp()) AS expired"
                " FROM agent.generated_artifacts"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s"
                "   AND manifest_json->>'kind' IN ('device_screenshot_roi', 'user_uploaded_screenshot')",
                (s.tenant_id, art_uuid, s.user_id, s.workspace_id),
            ).fetchone()
            if row is None:
                raise HTTPException(404, detail={"error": "ARTIFACT_NOT_FOUND"})
            if str(row["status"]) == "revoked" or row["revoked_at"] is not None:
                raise HTTPException(410, detail={"error": "ARTIFACT_REVOKED_OR_ERASED"})
            if bool(row["expired"]):
                raise HTTPException(410, detail={"error": "ARTIFACT_EXPIRED"})
            manifest = dict(row["manifest_json"] or {})
            inc_row = c.execute("SELECT restore_incarnation FROM agent.schema_control LIMIT 1").fetchone()
            current_inc = int(inc_row["restore_incarnation"]) if inc_row is not None else 0
            captured_inc = manifest.get("restoreIncarnation")
            if captured_inc is not None and int(captured_inc) != current_inc:
                raise HTTPException(410, detail={"error": "ARTIFACT_RESTORE_FENCED"})
            src_dev_id = manifest.get("deviceId")
            if isinstance(src_dev_id, str) and src_dev_id:
                drow = c.execute(
                    "SELECT revoked FROM agent.device_identities"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND device_id=%s",
                    (s.tenant_id, s.user_id, s.workspace_id, src_dev_id),
                ).fetchone()
                if drow is None or bool(drow["revoked"]):
                    raise HTTPException(410, detail={"error": "ARTIFACT_SOURCE_DEVICE_REVOKED"})
            storage_key = str(row["storage_key"])
            expected_sha = str(row["content_sha256"]).lower()
            mime_type = str(row["mime_type"])
        from aiagent_artifact_generation.store import Principal

        principal = Principal(tenant_id=s.tenant_id, owner_user_id=s.user_id, workspace_id=s.workspace_id)
        blobs = _screenshot_blob_store()
        try:
            raw = blobs.read_blob(principal, art_uuid, storage_key, expected_sha)
        except Exception as exc:
            raise HTTPException(410, detail={"error": "ARTIFACT_BLOB_UNAVAILABLE"}) from exc
        return Response(
            content=raw,
            media_type=mime_type,
            headers={"X-Artifact-Sha256": expected_sha, "X-Artifact-Id": art_uuid},
        )

    @router.post("/artifacts/{artifact_id}/revoke")
    def revoke_device_screenshot_artifact(artifact_id: str, s: S) -> dict[str, Any]:
        """R9-04: Revoke screenshot artifact metadata and delete its encrypted blob."""
        _require_non_production_management()
        art_uuid = _validate_uuid(artifact_id, field_name="artifact_id")
        with get_db().tx(tenant=s.tenant_id) as c:
            row = c.execute(
                "UPDATE agent.generated_artifacts"
                " SET status='revoked', revoked_at=COALESCE(revoked_at, now())"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s"
                " RETURNING storage_key",
                (s.tenant_id, art_uuid, s.user_id, s.workspace_id),
            ).fetchone()
            if row is None:
                raise HTTPException(404, detail={"error": "ARTIFACT_NOT_FOUND"})
            storage_key = str(row["storage_key"])
            record_audit(
                c,
                tenant_id=s.tenant_id,
                action_code="DEVICE_SCREENSHOT_ARTIFACT_REVOKED",
                target_type="artifact",
                subject_ref=s.user_id,
                target_ref=art_uuid,
                detail={"workspaceId": s.workspace_id},
            )
        from aiagent_artifact_generation.store import Principal

        principal = Principal(tenant_id=s.tenant_id, owner_user_id=s.user_id, workspace_id=s.workspace_id)
        blobs = _screenshot_blob_store()
        blobs.delete_blob(principal, storage_key)
        return {"artifactId": art_uuid, "status": "revoked"}

    return router
