"""Authenticated device action grant/permit signing and active WSS dispatch bridge.

Signatures use Ed25519 with domain `DRIVER_AUTHORITY_DOMAIN` matching
`client/windows/device-drivers/src/authority_gate.rs`.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .device_routing import CrossDeviceHandoffManager, LocalCloudRouter

DRIVER_AUTHORITY_DOMAIN = b"aiagent-device-driver-authority-v1\0"
DEVICE_RECEIPT_DOMAIN = b"aiagent-device-receipt-v1\0"
HANDOFF_GRANT_DOMAIN = b"aiagent-handoff-grant-v1\0"
HANDOFF_RESTORE_RECEIPT_DOMAIN = b"aiagent-handoff-restore-receipt-v1\0"
MAX_HANDOFF_GRANT_TTL_MS = 300_000
MAX_GRANT_TTL_MS = 120_000
MAX_PERMIT_TTL_MS = 15_000


class DeviceDispatchError(Exception):
    """Pre-dispatch denial or offline failure (no effect sent to device)."""


class DeviceOutcomeUnknown(Exception):
    """Post-send timeout, disconnect, or malformed receipt (effect may have occurred)."""


class DeviceChannelSender(Protocol):
    async def send_dispatch(self, payload: dict[str, Any]) -> dict[str, Any]: ...
    async def query_receipt(self, tool_intent_id: str) -> dict[str, Any] | None: ...


class DeviceDispatcher(Protocol):
    async def dispatch_to_device(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        device_id: str,
        envelope: dict[str, Any],
        timeout_s: float = 15.0,
    ) -> dict[str, Any]: ...

    async def lookup_receipt(
        self, tenant_id: str, owner_user_id: str, device_id: str, tool_intent_id: str
    ) -> dict[str, Any] | None: ...


@dataclass(frozen=True, slots=True)
class DeviceAuthorityPayload:
    kind: str
    device_id: str
    user_id: str
    tenant_id: str
    workspace_id: str
    run_id: str
    attempt_id: str
    tool_intent_id: str
    operation: str
    window_identity: str
    window_generation: str
    args_digest: str
    device_claim_epoch: int
    lease_epoch: int
    goal_revision: int
    restore_incarnation: int
    connection_generation: int
    policy_revision: int
    revocation_generation: int
    issued_at_ms: int
    expires_at_ms: int
    grant_nonce: str
    permit_nonce: str | None = None
    handoff_revision: int | None = None

    def to_wire(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "deviceId": self.device_id,
            "userId": self.user_id,
            "tenantId": self.tenant_id,
            "workspaceId": self.workspace_id,
            "runId": self.run_id,
            "attemptId": self.attempt_id,
            "toolIntentId": self.tool_intent_id,
            "operation": self.operation,
            "windowIdentity": self.window_identity,
            "windowGeneration": self.window_generation,
            "argsDigest": self.args_digest,
            "deviceClaimEpoch": str(self.device_claim_epoch),
            "leaseEpoch": str(self.lease_epoch),
            "goalRevision": str(self.goal_revision),
            "restoreIncarnation": str(self.restore_incarnation),
            "connectionGeneration": str(self.connection_generation),
            "policyRevision": str(self.policy_revision),
            "revocationGeneration": str(self.revocation_generation),
            "issuedAtMs": str(self.issued_at_ms),
            "expiresAtMs": str(self.expires_at_ms),
            "grantNonce": self.grant_nonce,
            "permitNonce": self.permit_nonce,
            **({"handoffRevision": int(self.handoff_revision)} if self.handoff_revision is not None else {}),
        }

    def canonical_bytes(self) -> bytes:
        return json.dumps(self.to_wire(), separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class DeviceAuthoritySigner:
    """Signs `CLOUD_GRANT` and `START_PERMIT` envelopes with Ed25519."""

    def __init__(self, private_key: Ed25519PrivateKey | None = None) -> None:
        self._private = private_key or Ed25519PrivateKey.generate()

    @classmethod
    def from_seed_bytes(cls, seed: bytes) -> DeviceAuthoritySigner:
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    def public_key_bytes(self) -> bytes:
        return self._private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def public_key(self) -> Ed25519PublicKey:
        return self._private.public_key()

    def sign(self, payload: DeviceAuthorityPayload) -> tuple[bytes, bytes]:
        raw = payload.canonical_bytes()
        sig = self._private.sign(DRIVER_AUTHORITY_DOMAIN + raw)
        return raw, sig


def canonical_args_sha256(args: dict[str, Any]) -> str:
    encoded = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_signed_grant_and_permit(
    signer: DeviceAuthoritySigner,
    *,
    device_id: str,
    user_id: str,
    tenant_id: str,
    workspace_id: str,
    run_id: str,
    attempt_id: str,
    tool_intent_id: str,
    operation: str,
    window_identity: str,
    window_generation: str,
    args_digest: str,
    device_claim_epoch: int,
    lease_epoch: int,
    goal_revision: int,
    restore_incarnation: int,
    connection_generation: int,
    policy_revision: int = 1,
    revocation_generation: int = 0,
    now_ms: int | None = None,
    grant_ttl_ms: int = 30_000,
    permit_ttl_ms: int = 10_000,
    handoff_revision: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Mint a short-lived signed CLOUD_GRANT and single-use START_PERMIT."""
    if not 1 <= grant_ttl_ms <= MAX_GRANT_TTL_MS:
        raise ValueError("grant TTL out of bounds")
    if not 1 <= permit_ttl_ms <= MAX_PERMIT_TTL_MS or permit_ttl_ms > grant_ttl_ms:
        raise ValueError("permit TTL out of bounds")
    now = int(time.time() * 1000) if now_ms is None else now_ms
    grant_nonce = secrets.token_hex(32)
    permit_nonce = secrets.token_hex(32)

    grant = DeviceAuthorityPayload(
        kind="CLOUD_GRANT",
        device_id=device_id,
        user_id=user_id,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        run_id=run_id,
        attempt_id=attempt_id,
        tool_intent_id=tool_intent_id,
        operation=operation,
        window_identity=window_identity,
        window_generation=window_generation,
        args_digest=args_digest,
        device_claim_epoch=device_claim_epoch,
        lease_epoch=lease_epoch,
        goal_revision=goal_revision,
        restore_incarnation=restore_incarnation,
        connection_generation=connection_generation,
        policy_revision=policy_revision,
        revocation_generation=revocation_generation,
        issued_at_ms=now,
        expires_at_ms=now + grant_ttl_ms,
        grant_nonce=grant_nonce,
        permit_nonce=None,
        handoff_revision=handoff_revision,
    )
    permit = DeviceAuthorityPayload(
        kind="START_PERMIT",
        device_id=device_id,
        user_id=user_id,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        run_id=run_id,
        attempt_id=attempt_id,
        tool_intent_id=tool_intent_id,
        operation=operation,
        window_identity=window_identity,
        window_generation=window_generation,
        args_digest=args_digest,
        device_claim_epoch=device_claim_epoch,
        lease_epoch=lease_epoch,
        goal_revision=goal_revision,
        restore_incarnation=restore_incarnation,
        connection_generation=connection_generation,
        policy_revision=policy_revision,
        revocation_generation=revocation_generation,
        issued_at_ms=now,
        expires_at_ms=now + permit_ttl_ms,
        grant_nonce=grant_nonce,
        permit_nonce=permit_nonce,
        handoff_revision=handoff_revision,
    )
    grant_raw, grant_sig = signer.sign(grant)
    permit_raw, permit_sig = signer.sign(permit)
    return (
        {"payload": grant_raw.decode("utf-8"), "signatureHex": grant_sig.hex()},
        {"payload": permit_raw.decode("utf-8"), "signatureHex": permit_sig.hex()},
        permit_nonce,
    )


class ActiveDeviceRegistry:
    """Async registry mapping `(tenant_id, owner_user_id, device_id)` to active device channels."""

    def __init__(self) -> None:
        self._channels: dict[tuple[str, str, str], DeviceChannelSender] = {}
        self._receipts: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self._lock = asyncio.Lock()

    async def register(self, tenant_id: str, owner_user_id: str, device_id: str, sender: DeviceChannelSender) -> None:
        async with self._lock:
            self._channels[(tenant_id, owner_user_id, device_id)] = sender

    async def unregister(
        self, tenant_id: str, owner_user_id: str, device_id: str, sender: DeviceChannelSender | None = None
    ) -> None:
        async with self._lock:
            key = (tenant_id, owner_user_id, device_id)
            if sender is None or self._channels.get(key) is sender:
                self._channels.pop(key, None)

    async def get(self, tenant_id: str, owner_user_id: str, device_id: str) -> DeviceChannelSender | None:
        async with self._lock:
            return self._channels.get((tenant_id, owner_user_id, device_id))

    async def record_receipt(
        self,
        tenant_id: str,
        tool_intent_id: str,
        receipt: dict[str, Any],
        *,
        owner_user_id: str | None = None,
        device_id: str | None = None,
    ) -> None:
        eff_owner = str(owner_user_id or receipt.get("ownerUserId") or "")
        eff_device = str(device_id or receipt.get("deviceId") or "")
        if not eff_owner or not eff_device:
            return
        async with self._lock:
            self._receipts[(tenant_id, eff_owner, eff_device, tool_intent_id)] = dict(receipt)

    async def lookup_receipt(
        self, tenant_id: str, owner_user_id: str, device_id: str, tool_intent_id: str
    ) -> dict[str, Any] | None:
        async with self._lock:
            cached = self._receipts.get((tenant_id, owner_user_id, device_id, tool_intent_id))
            if cached is not None:
                return dict(cached)
            chan = self._channels.get((tenant_id, owner_user_id, device_id))
        if chan is None:
            return None
        try:
            return await chan.query_receipt(tool_intent_id)
        except Exception:
            return None

    async def dispatch_to_device(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        device_id: str,
        envelope: dict[str, Any],
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        chan = await self.get(tenant_id, owner_user_id, device_id)
        if chan is None:
            raise DeviceDispatchError("DEVICE_OFFLINE")
        try:
            res = await asyncio.wait_for(chan.send_dispatch(envelope), timeout=timeout_s)
        except DeviceDispatchError:
            raise
        except TimeoutError as exc:
            raise DeviceOutcomeUnknown("DEVICE_DISPATCH_TIMEOUT") from exc
        except Exception as exc:
            raise DeviceOutcomeUnknown(f"DEVICE_DISPATCH_LOST: {type(exc).__name__}") from exc
        if not isinstance(res, dict):
            raise DeviceOutcomeUnknown("INVALID_DEVICE_RECEIPT")
        status = res.get("status")
        if status == "REJECTED_PRE_SEND":
            raise DeviceDispatchError(str(res.get("error") or "DEVICE_REJECTED_PRE_SEND"))
        if status != "COMPLETED":
            raise DeviceOutcomeUnknown(str(res.get("error") or "DEVICE_OUTCOME_UNKNOWN"))
        receipt = res.get("receipt")
        if not isinstance(receipt, str) or not receipt.strip() or len(receipt) > 120:
            raise DeviceOutcomeUnknown("MISSING_VALID_DEVICE_RECEIPT")
        intent_id = str(envelope.get("toolIntentId") or "")
        expected_dispatch_id = str(envelope.get("dispatchId") or "")
        if res.get("toolIntentId") is not None and str(res.get("toolIntentId")) != intent_id:
            raise DeviceOutcomeUnknown("DEVICE_RECEIPT_MISMATCH")
        if (
            res.get("dispatchId") is not None
            and expected_dispatch_id
            and str(res.get("dispatchId")) != expected_dispatch_id
        ):
            raise DeviceOutcomeUnknown("DEVICE_RECEIPT_MISMATCH")
        if intent_id:
            entry: dict[str, Any] = {
                "sent": True,
                "status": "COMPLETED",
                "receipt": receipt,
                "ownerUserId": owner_user_id,
                "deviceId": device_id,
                "toolIntentId": intent_id,
                "dispatchId": expected_dispatch_id or str(res.get("dispatchId") or ""),
            }
            if isinstance(res.get("receiptPayload"), str):
                entry["receiptPayload"] = res["receiptPayload"]
            if isinstance(res.get("receiptSignatureHex"), str):
                entry["receiptSignatureHex"] = res["receiptSignatureHex"]
            await self.record_receipt(
                tenant_id,
                intent_id,
                entry,
                owner_user_id=owner_user_id,
                device_id=device_id,
            )
        return res


def _strict_json_loads(raw: str) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k}")
            out[k] = v
        return out

    def _invalid_const(tok: str) -> Any:
        raise ValueError(f"invalid JSON constant: {tok}")

    return json.loads(raw, object_pairs_hook=_unique, parse_constant=_invalid_const)


def verify_device_signed_receipt(
    public_key_bytes: bytes,
    res: dict[str, Any],
    *,
    expected_tenant_id: str,
    expected_owner_user_id: str,
    expected_device_id: str,
    expected_tool_intent_id: str,
    expected_dispatch_id: str,
    expected_operation: str | None = None,
    expected_args_sha256: str | None = None,
    expected_handoff_revision: int | None = None,
) -> None:
    """Verify Ed25519 signature and strict payload binding on a device dispatch receipt."""
    if not isinstance(public_key_bytes, (bytes, bytearray, memoryview)) or len(public_key_bytes) != 32:
        raise DeviceOutcomeUnknown("DEVICE_RECEIPT_KEY_MISSING")
    if "publicKey" in res or "publicKeyHex" in res:
        raise DeviceOutcomeUnknown("SELF_ASSERTED_DEVICE_KEY_REJECTED")
    payload_raw = res.get("receiptPayload")
    sig_hex = res.get("receiptSignatureHex")
    if not isinstance(payload_raw, str) or not isinstance(sig_hex, str) or len(sig_hex) != 128:
        raise DeviceOutcomeUnknown("MISSING_SIGNED_DEVICE_RECEIPT")
    try:
        sig_bytes = bytes.fromhex(sig_hex)
        key = Ed25519PublicKey.from_public_bytes(bytes(public_key_bytes))
        key.verify(sig_bytes, DEVICE_RECEIPT_DOMAIN + payload_raw.encode("utf-8"))
        parsed = _strict_json_loads(payload_raw)
    except (ValueError, InvalidSignature, RecursionError) as exc:
        raise DeviceOutcomeUnknown("DEVICE_RECEIPT_SIGNATURE_INVALID") from exc
    if not isinstance(parsed, dict) or parsed.get("version") != "1.0":
        raise DeviceOutcomeUnknown("DEVICE_RECEIPT_MISMATCH")
    if (
        parsed.get("tenantId") != expected_tenant_id
        or parsed.get("ownerUserId") != expected_owner_user_id
        or parsed.get("deviceId") != expected_device_id
        or parsed.get("toolIntentId") != expected_tool_intent_id
        or parsed.get("dispatchId") != expected_dispatch_id
        or parsed.get("status") != "COMPLETED"
        or parsed.get("receipt") != res.get("receipt")
    ):
        raise DeviceOutcomeUnknown("DEVICE_RECEIPT_MISMATCH")
    if expected_operation is not None and (
        not isinstance(parsed.get("operation"), str) or parsed["operation"] != expected_operation
    ):
        raise DeviceOutcomeUnknown("DEVICE_RECEIPT_MISMATCH")
    if expected_args_sha256 is not None and (
        not isinstance(parsed.get("argsSha256"), str) or parsed["argsSha256"] != expected_args_sha256
    ):
        raise DeviceOutcomeUnknown("DEVICE_RECEIPT_MISMATCH")
    if expected_handoff_revision is not None:
        raw_hr = parsed.get("handoffRevision")
        if raw_hr is None or int(raw_hr) != int(expected_handoff_revision):
            raise DeviceOutcomeUnknown("DEVICE_RECEIPT_HANDOFF_REVISION_MISMATCH")


def build_signed_handoff_grant(
    signer: DeviceAuthoritySigner,
    *,
    tenant_id: str,
    owner_user_id: str,
    workspace_id: str,
    task_id: str,
    run_id: str | None,
    from_device_id: str,
    to_device_id: str,
    expected_revision: int,
    checkpoint_id: str,
    checkpoint_sha256: str,
    artifact_refs_sha256: str,
    goal_revision: int | None = None,
    lease_epoch: int | None = None,
    restore_incarnation: int | None = None,
    expected_workspace_digest: str | None = None,
    now_ms: int | None = None,
    ttl_ms: int = 60_000,
) -> dict[str, str]:
    """Mint an Ed25519-signed cross-device HANDOFF_GRANT with server-enforced TTL cap and RunFence bindings."""
    if not 1 <= ttl_ms <= MAX_HANDOFF_GRANT_TTL_MS:
        raise ValueError("handoff grant TTL out of bounds")
    now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    payload: dict[str, Any] = {
        "kind": "HANDOFF_GRANT",
        "tenantId": tenant_id,
        "ownerUserId": owner_user_id,
        "workspaceId": workspace_id,
        "taskId": task_id,
        "runId": run_id or "",
        "fromDeviceId": from_device_id,
        "toDeviceId": to_device_id,
        "expectedRevision": int(expected_revision),
        "checkpointId": checkpoint_id,
        "checkpointSha256": checkpoint_sha256.strip().lower(),
        "artifactRefsSha256": artifact_refs_sha256.strip().lower(),
        "issuedAtMs": now,
        "expiresAtMs": now + ttl_ms,
        "nonce": secrets.token_hex(32),
    }
    if goal_revision is not None:
        payload["goalRevision"] = int(goal_revision)
    if lease_epoch is not None:
        payload["leaseEpoch"] = int(lease_epoch)
    if restore_incarnation is not None:
        payload["restoreIncarnation"] = int(restore_incarnation)
    if expected_workspace_digest is not None:
        payload["expectedWorkspaceDigest"] = expected_workspace_digest.strip().lower()
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig = signer._private.sign(HANDOFF_GRANT_DOMAIN + raw)
    return {
        "payload": raw.decode("utf-8"),
        "signatureHex": sig.hex(),
        "digest": hashlib.sha256(raw).hexdigest(),
    }


def verify_signed_handoff_grant(
    public_key_bytes: bytes,
    grant: dict[str, Any],
    *,
    expected_tenant_id: str,
    expected_owner_user_id: str,
    expected_workspace_id: str,
    expected_task_id: str,
    expected_from_device_id: str,
    expected_to_device_id: str,
    expected_revision: int,
    expected_checkpoint_id: str,
    expected_checkpoint_sha256: str,
    expected_artifact_refs_sha256: str,
    expected_run_id: str | None = None,
    expected_goal_revision: int | None = None,
    expected_lease_epoch: int | None = None,
    expected_restore_incarnation: int | None = None,
    expected_workspace_digest: str | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Verify Ed25519 signature, server TTL cap, and canonical scope bindings on a HANDOFF_GRANT."""
    if not isinstance(public_key_bytes, (bytes, bytearray, memoryview)) or len(public_key_bytes) != 32:
        raise ValueError("HANDOFF_GRANT_KEY_MISSING")
    if not isinstance(grant, dict):
        raise ValueError("HANDOFF_GRANT_REQUIRED")
    raw_str = grant.get("payload")
    sig_hex = grant.get("signatureHex")
    if not isinstance(raw_str, str) or not isinstance(sig_hex, str) or len(sig_hex) != 128:
        raise ValueError("HANDOFF_GRANT_MALFORMED")
    raw_bytes = raw_str.encode("utf-8")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes(public_key_bytes))
        key.verify(bytes.fromhex(sig_hex), HANDOFF_GRANT_DOMAIN + raw_bytes)
        parsed = _strict_json_loads(raw_str)
    except (ValueError, InvalidSignature, RecursionError) as exc:
        raise ValueError("HANDOFF_GRANT_SIGNATURE_INVALID") from exc
    if not isinstance(parsed, dict) or parsed.get("kind") != "HANDOFF_GRANT":
        raise ValueError("HANDOFF_GRANT_KIND_INVALID")
    now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    issued = int(parsed.get("issuedAtMs", 0))
    expires = int(parsed.get("expiresAtMs", 0))
    if issued <= 0 or expires <= issued or (expires - issued) > MAX_HANDOFF_GRANT_TTL_MS:
        raise ValueError("HANDOFF_GRANT_TTL_INVALID")
    if now >= expires:
        raise ValueError("EXPIRED_GRANT")
    if (
        parsed.get("tenantId") != expected_tenant_id
        or parsed.get("ownerUserId") != expected_owner_user_id
        or parsed.get("workspaceId") != expected_workspace_id
        or parsed.get("taskId") != expected_task_id
        or parsed.get("fromDeviceId") != expected_from_device_id
        or parsed.get("toDeviceId") != expected_to_device_id
        or int(parsed.get("expectedRevision", -1)) != int(expected_revision)
        or parsed.get("checkpointId") != expected_checkpoint_id
        or str(parsed.get("checkpointSha256", "")).lower() != expected_checkpoint_sha256.strip().lower()
        or str(parsed.get("artifactRefsSha256", "")).lower() != expected_artifact_refs_sha256.strip().lower()
    ):
        raise ValueError("HANDOFF_GRANT_SCOPE_MISMATCH")
    if expected_run_id is not None and str(parsed.get("runId") or "") != expected_run_id:
        raise ValueError("HANDOFF_GRANT_RUN_MISMATCH")
    if expected_goal_revision is not None:
        raw_gr = parsed.get("goalRevision")
        if raw_gr is None or int(raw_gr) != int(expected_goal_revision):
            raise ValueError("HANDOFF_GRANT_GOAL_REVISION_MISMATCH")
    if expected_lease_epoch is not None:
        raw_le = parsed.get("leaseEpoch")
        if raw_le is None or int(raw_le) != int(expected_lease_epoch):
            raise ValueError("HANDOFF_GRANT_LEASE_EPOCH_MISMATCH")
    if expected_restore_incarnation is not None:
        raw_ri = parsed.get("restoreIncarnation")
        if raw_ri is None or int(raw_ri) != int(expected_restore_incarnation):
            raise ValueError("HANDOFF_GRANT_RESTORE_INCARNATION_MISMATCH")
    if expected_workspace_digest is not None:
        raw_wd = parsed.get("expectedWorkspaceDigest")
        if raw_wd is None or str(raw_wd).strip().lower() != expected_workspace_digest.strip().lower():
            raise ValueError("HANDOFF_GRANT_WORKSPACE_DIGEST_MISMATCH")
    return {
        "parsed": parsed,
        "digest": hashlib.sha256(raw_bytes).hexdigest(),
        "expiresAtMs": expires,
    }


def build_signed_handoff_restore_receipt(
    device_private_key: Ed25519PrivateKey,
    *,
    tenant_id: str,
    owner_user_id: str,
    workspace_id: str,
    task_id: str,
    run_id: str | None,
    to_device_id: str,
    handoff_revision: int,
    checkpoint_id: str,
    checkpoint_sha256: str,
    restored_workspace_digest: str,
    handoff_grant_digest: str,
    goal_revision: int | None = None,
    lease_epoch: int | None = None,
    restore_incarnation: int | None = None,
    now_ms: int | None = None,
) -> dict[str, str]:
    """Sign a target-device HANDOFF_RESTORE_RECEIPT with the target device's Ed25519 identity key."""
    now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    payload: dict[str, Any] = {
        "kind": "HANDOFF_RESTORE_RECEIPT",
        "version": "1.0",
        "tenantId": tenant_id,
        "ownerUserId": owner_user_id,
        "workspaceId": workspace_id,
        "taskId": task_id,
        "runId": run_id or "",
        "toDeviceId": to_device_id,
        "handoffRevision": int(handoff_revision),
        "checkpointId": checkpoint_id,
        "checkpointSha256": checkpoint_sha256.strip().lower(),
        "restoredWorkspaceDigest": restored_workspace_digest.strip().lower(),
        "handoffGrantDigest": handoff_grant_digest.strip().lower(),
        "issuedAtMs": now,
    }
    if goal_revision is not None:
        payload["goalRevision"] = int(goal_revision)
    if lease_epoch is not None:
        payload["leaseEpoch"] = int(lease_epoch)
    if restore_incarnation is not None:
        payload["restoreIncarnation"] = int(restore_incarnation)
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig = device_private_key.sign(HANDOFF_RESTORE_RECEIPT_DOMAIN + raw)
    return {
        "payload": raw.decode("utf-8"),
        "signatureHex": sig.hex(),
        "digest": hashlib.sha256(raw).hexdigest(),
    }


def verify_signed_handoff_restore_receipt(
    target_device_public_key: bytes,
    receipt: dict[str, Any],
    *,
    expected_tenant_id: str,
    expected_owner_user_id: str,
    expected_workspace_id: str,
    expected_task_id: str,
    expected_to_device_id: str,
    expected_handoff_revision: int,
    expected_checkpoint_id: str,
    expected_checkpoint_sha256: str,
    expected_workspace_digest: str,
    expected_handoff_grant_digest: str | None = None,
    expected_run_id: str | None = None,
    expected_goal_revision: int | None = None,
    expected_lease_epoch: int | None = None,
    expected_restore_incarnation: int | None = None,
) -> dict[str, Any]:
    """Verify Ed25519 signature and canonical scope/RunFence bindings on a target-device HANDOFF_RESTORE_RECEIPT."""
    if not isinstance(target_device_public_key, (bytes, bytearray, memoryview)) or len(target_device_public_key) != 32:
        raise ValueError("TARGET_DEVICE_PUBLIC_KEY_MISSING")
    if not isinstance(receipt, dict):
        raise ValueError("HANDOFF_RESTORE_RECEIPT_REQUIRED")
    if "publicKey" in receipt or "publicKeyHex" in receipt:
        raise ValueError("SELF_ASSERTED_DEVICE_KEY_REJECTED")
    raw_str = receipt.get("payload")
    sig_hex = receipt.get("signatureHex")
    if not isinstance(raw_str, str) or not isinstance(sig_hex, str) or len(sig_hex) != 128:
        raise ValueError("HANDOFF_RESTORE_RECEIPT_MALFORMED")
    raw_bytes = raw_str.encode("utf-8")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes(target_device_public_key))
        key.verify(bytes.fromhex(sig_hex), HANDOFF_RESTORE_RECEIPT_DOMAIN + raw_bytes)
        parsed = _strict_json_loads(raw_str)
    except (ValueError, InvalidSignature, RecursionError) as exc:
        raise ValueError("HANDOFF_RESTORE_RECEIPT_SIGNATURE_INVALID") from exc
    if (
        not isinstance(parsed, dict)
        or parsed.get("kind") != "HANDOFF_RESTORE_RECEIPT"
        or parsed.get("version") != "1.0"
    ):
        raise ValueError("HANDOFF_RESTORE_RECEIPT_KIND_INVALID")
    if (
        parsed.get("tenantId") != expected_tenant_id
        or parsed.get("ownerUserId") != expected_owner_user_id
        or parsed.get("workspaceId") != expected_workspace_id
        or parsed.get("taskId") != expected_task_id
        or parsed.get("toDeviceId") != expected_to_device_id
        or int(parsed.get("handoffRevision", -1)) != int(expected_handoff_revision)
        or parsed.get("checkpointId") != expected_checkpoint_id
        or str(parsed.get("checkpointSha256", "")).lower() != expected_checkpoint_sha256.strip().lower()
        or str(parsed.get("restoredWorkspaceDigest", "")).lower() != expected_workspace_digest.strip().lower()
    ):
        raise ValueError("HANDOFF_RESTORE_RECEIPT_MISMATCH")
    if (
        expected_handoff_grant_digest is not None
        and str(parsed.get("handoffGrantDigest", "")).lower() != expected_handoff_grant_digest.strip().lower()
    ):
        raise ValueError("HANDOFF_RESTORE_RECEIPT_GRANT_MISMATCH")
    if expected_run_id is not None and str(parsed.get("runId") or "") != expected_run_id:
        raise ValueError("HANDOFF_RESTORE_RECEIPT_RUN_MISMATCH")
    if expected_goal_revision is not None:
        raw_gr = parsed.get("goalRevision")
        if raw_gr is None or int(raw_gr) != int(expected_goal_revision):
            raise ValueError("HANDOFF_RESTORE_RECEIPT_GOAL_REVISION_MISMATCH")
    if expected_lease_epoch is not None:
        raw_le = parsed.get("leaseEpoch")
        if raw_le is None or int(raw_le) != int(expected_lease_epoch):
            raise ValueError("HANDOFF_RESTORE_RECEIPT_LEASE_EPOCH_MISMATCH")
    if expected_restore_incarnation is not None:
        raw_ri = parsed.get("restoreIncarnation")
        if raw_ri is None or int(raw_ri) != int(expected_restore_incarnation):
            raise ValueError("HANDOFF_RESTORE_RECEIPT_RESTORE_INCARNATION_MISMATCH")
    issued_ms = parsed.get("issuedAtMs")
    now_ms = int(time.time() * 1000)
    if not isinstance(issued_ms, int) or isinstance(issued_ms, bool) or issued_ms <= 0 or issued_ms > now_ms + 60_000:
        raise ValueError("HANDOFF_RESTORE_RECEIPT_ISSUED_AT_INVALID")
    return {
        "parsed": parsed,
        "digest": hashlib.sha256(raw_bytes).hexdigest(),
    }


class RpcDeviceDispatcher:
    """Cross-process HMAC RPC dispatcher talking to `backend/device_gateway/relay_rpc.py`."""

    def __init__(
        self,
        endpoint: str,
        rpc_key: bytes,
        *,
        caller: str = "tool_gateway",
        timeout_s: float = 20.0,
    ) -> None:
        if not endpoint or not isinstance(endpoint, str):
            raise ValueError("device gateway endpoint required")
        if not isinstance(rpc_key, bytes) or len(rpc_key) < 32:
            raise ValueError("device gateway RPC key must be at least 32 bytes")
        self._endpoint = endpoint
        self._rpc_key = rpc_key
        self._caller = caller
        self._timeout_s = timeout_s
        self.router = LocalCloudRouter()
        self.handoff_manager = CrossDeviceHandoffManager()

    async def dispatch_to_device(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        device_id: str,
        envelope: dict[str, Any],
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        if device_id in self.router._emergency_stopped:
            raise DeviceDispatchError(f"device {device_id!r} is emergency-stopped")
        from aiagent_core.rpc import RpcClient
        from aiagent_domain.rpcwire import RpcAuthError, RpcError

        client = RpcClient(
            self._endpoint,
            self._caller,
            self._rpc_key,
            timeout_s=max(self._timeout_s, timeout_s + 5.0),
        )
        try:
            rpc_res = await client.call(
                "device.dispatch",
                {
                    "tenantId": tenant_id,
                    "ownerUserId": owner_user_id,
                    "deviceId": device_id,
                    "envelope": envelope,
                    "timeoutS": timeout_s,
                },
            )
        except ConnectionRefusedError as exc:
            raise DeviceDispatchError("DEVICE_GATEWAY_UNAVAILABLE") from exc
        except (RpcError, RpcAuthError, OSError, EOFError, TimeoutError) as exc:
            raise DeviceOutcomeUnknown(f"DEVICE_RELAY_RPC_LOST: {type(exc).__name__}") from exc

        outcome = rpc_res.get("outcome")
        if outcome == "REJECTED_PRE_SEND":
            raise DeviceDispatchError(str(rpc_res.get("error") or "DEVICE_REJECTED_PRE_SEND"))
        if outcome != "COMPLETED":
            raise DeviceOutcomeUnknown(str(rpc_res.get("error") or "DEVICE_OUTCOME_UNKNOWN"))
        res = rpc_res.get("response")
        if not isinstance(res, dict) or res.get("status") != "COMPLETED":
            raise DeviceOutcomeUnknown("INVALID_DEVICE_RECEIPT")
        if "publicKey" in res or "publicKeyHex" in res:
            raise DeviceOutcomeUnknown("SELF_ASSERTED_DEVICE_KEY_REJECTED")
        receipt = res.get("receipt")
        if not isinstance(receipt, str) or not receipt.strip() or len(receipt) > 120:
            raise DeviceOutcomeUnknown("MISSING_VALID_DEVICE_RECEIPT")
        intent_id = str(envelope.get("toolIntentId") or "")
        expected_dispatch_id = str(envelope.get("dispatchId") or "")
        if res.get("toolIntentId") is not None and str(res.get("toolIntentId")) != intent_id:
            raise DeviceOutcomeUnknown("DEVICE_RECEIPT_MISMATCH")
        if (
            res.get("dispatchId") is not None
            and expected_dispatch_id
            and str(res.get("dispatchId")) != expected_dispatch_id
        ):
            raise DeviceOutcomeUnknown("DEVICE_RECEIPT_MISMATCH")
        return res

    async def lookup_receipt(
        self, tenant_id: str, owner_user_id: str, device_id: str, tool_intent_id: str
    ) -> dict[str, Any] | None:
        from aiagent_core.rpc import RpcClient
        from aiagent_domain.rpcwire import RpcAuthError, RpcError

        client = RpcClient(self._endpoint, self._caller, self._rpc_key, timeout_s=min(self._timeout_s, 10.0))
        try:
            res = await client.call(
                "device.lookup_receipt",
                {
                    "tenantId": tenant_id,
                    "ownerUserId": owner_user_id,
                    "deviceId": device_id,
                    "toolIntentId": tool_intent_id,
                },
            )
        except (RpcError, RpcAuthError, OSError, EOFError, TimeoutError):
            return None
        rec = res.get("receipt")
        return dict(rec) if isinstance(rec, dict) else None
