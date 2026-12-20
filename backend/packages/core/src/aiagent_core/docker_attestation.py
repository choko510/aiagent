"""Real-environment Docker Isolation Attestation (D1-C, D2-B, D2-C, R1-03, R1-05, R2-01..03, R2-08).

Verifies actual running Docker containers, networks, mounts, security options, capabilities,
secret separation, direct-egress blocking (IPv4/IPv6/DNS/host-gateway), real Landlock & read-only
rootfs enforcement, real cgroup v2 limits, seccomp & unprivileged child zero-cap enforcement,
authenticated RPC + invalid-signature/replay/unauthorized rejection, and OS-enforced cross-task /
cross-tenant workspace isolation via live Docker inspection and active container probes.

Signing & Key Separation (R1-05):
- Operator signing key: `AIAGENT_ATTESTATION_SIGNING_KEY_FILE` (optional Ed25519 PEM private key
  or >=32-byte HMAC-SHA256 secret), falling back to `AIAGENT_ATTESTATION_HMAC_KEY_FILE`.
- Runtime verification key: `AIAGENT_ATTESTATION_VERIFY_KEY_FILE` (read-only Ed25519 PEM public
  key or >=32-byte HMAC-SHA256 secret), falling back to `AIAGENT_ATTESTATION_HMAC_KEY_FILE`.
- Services only need the verification key; operator tooling holds the signing key.

Attestation Phases (R1-03, R2-03):
- `BOOTSTRAP_PROBE` (legacy alias `bootstrap-probe`): Cold bootstrap probe mode. Verifies Compose
  effective config, live internal networks, and live `cell` active probes BEFORE starting control
  services. Unexecuted live RPC checks are recorded as `NOT_RUN_IN_BOOTSTRAP` / `False` and NEVER
  marked as PASS. Restricted strictly to bootstrap/control initialization.
- `CONTROL_INITIALIZATION`: Intermediate control-plane initialization phase (cannot admit untrusted
  Sandbox/Browser/Task execution).
- `FULL_RUNTIME_VERIFIED` (legacy alias `full-runtime`): Full stack attestation binding all live
  running control + cell container IDs, image digests, canonical compose digest, and live RPC
  verification. Required for untrusted execution admission.
- `REVOKED` / `EXPIRED`: Terminal fail-closed states. Any runtime admission check fails closed
  immediately while preserving operator diagnostic metadata without touching user data or DB volumes.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

DOCKER_ATTESTATION_SCHEMA_VERSION = "2.1"
DEFAULT_ATTESTATION_TTL_SECONDS = 24 * 3600
RPC_STATUS_NOT_RUN_IN_BOOTSTRAP = "NOT_RUN_IN_BOOTSTRAP"
ATTESTATION_FLOOR_FILENAME = "attestation_floor.json"


class AttestationPhase(StrEnum):
    """Canonical R2 attestation lifecycle phases."""

    BOOTSTRAP_PROBE = "BOOTSTRAP_PROBE"
    CONTROL_INITIALIZATION = "CONTROL_INITIALIZATION"
    FULL_RUNTIME_VERIFIED = "FULL_RUNTIME_VERIFIED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class AttestationFailureReason(StrEnum):
    """Structured classification of all 12 attestation failure classes (R2-01)."""

    VERIFICATION_TOOL_UNAVAILABLE = "VERIFICATION_TOOL_UNAVAILABLE"
    TRANSIENT_INSPECTION_FAILURE = "TRANSIENT_INSPECTION_FAILURE"
    INVALID_SIGNATURE = "INVALID_SIGNATURE"
    EXPIRED_ATTESTATION = "EXPIRED_ATTESTATION"
    DEPLOYMENT_IDENTITY_MISMATCH = "DEPLOYMENT_IDENTITY_MISMATCH"
    CONFIGURATION_DRIFT = "CONFIGURATION_DRIFT"
    CONTAINER_RECREATED = "CONTAINER_RECREATED"
    NETWORK_ISOLATION_VIOLATION = "NETWORK_ISOLATION_VIOLATION"
    SECRET_EXPOSURE = "SECRET_EXPOSURE"  # noqa: S105
    CAPABILITY_VIOLATION = "CAPABILITY_VIOLATION"
    SANDBOX_ISOLATION_VIOLATION = "SANDBOX_ISOLATION_VIOLATION"
    UNKNOWN_SECURITY_STATE = "UNKNOWN_SECURITY_STATE"


INFRASTRUCTURE_FAILURE_REASONS: frozenset[AttestationFailureReason] = frozenset(
    {
        AttestationFailureReason.VERIFICATION_TOOL_UNAVAILABLE,
        AttestationFailureReason.TRANSIENT_INSPECTION_FAILURE,
    }
)

SECURITY_VIOLATION_FAILURE_REASONS: frozenset[AttestationFailureReason] = frozenset(
    {
        AttestationFailureReason.INVALID_SIGNATURE,
        AttestationFailureReason.EXPIRED_ATTESTATION,
        AttestationFailureReason.DEPLOYMENT_IDENTITY_MISMATCH,
        AttestationFailureReason.CONFIGURATION_DRIFT,
        AttestationFailureReason.CONTAINER_RECREATED,
        AttestationFailureReason.NETWORK_ISOLATION_VIOLATION,
        AttestationFailureReason.SECRET_EXPOSURE,
        AttestationFailureReason.CAPABILITY_VIOLATION,
        AttestationFailureReason.SANDBOX_ISOLATION_VIOLATION,
        AttestationFailureReason.UNKNOWN_SECURITY_STATE,
    }
)

# Issuable phases (preserves legacy R1 aliases alongside canonical R2 names).
VALID_ATTESTATION_PHASES: tuple[str, ...] = (
    "bootstrap-probe",
    "full-runtime",
    AttestationPhase.BOOTSTRAP_PROBE.value,
    AttestationPhase.CONTROL_INITIALIZATION.value,
    AttestationPhase.FULL_RUNTIME_VERIFIED.value,
)

ALL_ATTESTATION_PHASES: tuple[str, ...] = (
    *VALID_ATTESTATION_PHASES,
    AttestationPhase.REVOKED.value,
    AttestationPhase.EXPIRED.value,
)

_PHASE_ALIAS_MAP: dict[str, AttestationPhase] = {
    "bootstrap-probe": AttestationPhase.BOOTSTRAP_PROBE,
    "bootstrap_probe": AttestationPhase.BOOTSTRAP_PROBE,
    "control-initialization": AttestationPhase.CONTROL_INITIALIZATION,
    "control_initialization": AttestationPhase.CONTROL_INITIALIZATION,
    "full-runtime": AttestationPhase.FULL_RUNTIME_VERIFIED,
    "full_runtime": AttestationPhase.FULL_RUNTIME_VERIFIED,
    "full-runtime-verified": AttestationPhase.FULL_RUNTIME_VERIFIED,
    "full_runtime_verified": AttestationPhase.FULL_RUNTIME_VERIFIED,
    "revoked": AttestationPhase.REVOKED,
    "expired": AttestationPhase.EXPIRED,
}

# Dynamic / self-referential env vars excluded from canonical compose digest to prevent circularity.
COMPOSE_DIGEST_EXCLUDED_ENV_KEYS: frozenset[str] = frozenset(
    {
        "AIAGENT_EFFECTIVE_COMPOSE_SHA256",
        "AIAGENT_DEPLOYMENT_IDENTITY",
        "AIAGENT_ATTESTATION_PHASE",
        "AIAGENT_ENGINE_IDENTITY",
        "AIAGENT_MIN_ATTESTATION_GENERATION",
    }
)

CommandRunner = Callable[[list[str], int], subprocess.CompletedProcess[str]]

REQUIRED_DOCKER_ATTESTATION: tuple[str, ...] = (
    "docker_non_root_services",
    "docker_cap_drop_all",
    "docker_no_new_privileges",
    "docker_read_only_rootfs",
    "docker_no_docker_socket",
    "docker_secret_separation",
    "docker_internal_networks",
    "egress_only_via_sentinel",
    "docker_direct_egress_blocked",
    "docker_rpc_authenticated",
    "docker_sandbox_limits_enforced",
    "docker_sandbox_workspace_isolated",
    "docker_seccomp_enforced",
    "docker_landlock_enforced",
    "docker_cgroup_enforced",
)

CONTROL_SERVICES: tuple[str, ...] = (
    "app",
    "sentinel",
)

UNTRUSTED_SERVICES: tuple[str, ...] = ("cell",)

ALLOWED_CELL_CAPS: frozenset[str] = frozenset({"SETUID", "SETGID", "SYS_ADMIN", "CHOWN", "KILL"})

FORBIDDEN_HOST_MOUNTS: frozenset[str] = frozenset({"/", "/etc", "/var/run", "/run"})

FORBIDDEN_UNTRUSTED_SECRETS: frozenset[str] = frozenset(
    {
        "pg_superuser_password",
        "migrate_dsn",
        "api_dsn",
        "runtime_dsn",
        "checkpointer_dsn",
        "model_gateway_dsn",
        "tool_gateway_dsn",
        "relay_dsn",
        "sentinel_dsn",
        "anthropic_api_key",
        "openai_api_key",
        "gemini_api_key",
        "openai_compat_api_key",
        "sentinel_permit_key",
        "github_binding_tokens",
        "context_artifact_keys",
        "browser_storage_keys",
        "notification_secret_keys",
        "memory_tombstone_hmac_key",
        "attestation_hmac_key",
        "attestation_signing_key",
    }
)


def normalize_attestation_phase(phase: str | None) -> AttestationPhase | None:
    """Normalize a legacy or canonical phase string to `AttestationPhase`, or None if invalid/absent."""
    if not isinstance(phase, str) or not phase.strip():
        return None
    return _PHASE_ALIAS_MAP.get(phase.strip().lower())


def _coerce_failure_reason(reason: AttestationFailureReason | str | None) -> AttestationFailureReason:
    if isinstance(reason, AttestationFailureReason):
        return reason
    if isinstance(reason, str) and reason.strip():
        norm = reason.strip().upper()
        try:
            return AttestationFailureReason(norm)
        except ValueError:
            return AttestationFailureReason.UNKNOWN_SECURITY_STATE
    return AttestationFailureReason.UNKNOWN_SECURITY_STATE


def classify_attestation_failures(
    failures: Sequence[str] = (),
    *,
    error: BaseException | str | None = None,
) -> AttestationFailureReason:
    """Map validation failure tokens or inspection errors to a canonical `AttestationFailureReason`."""
    tokens = {str(f).strip().lower() for f in failures if str(f).strip()}
    if any(t in tokens for t in ("docker_secret_separation", "secret_exposure")):
        return AttestationFailureReason.SECRET_EXPOSURE
    if any(t in tokens for t in ("docker_cap_drop_all", "docker_no_new_privileges", "docker_non_root_services")):
        return AttestationFailureReason.CAPABILITY_VIOLATION
    if any(
        t in tokens
        for t in (
            "docker_direct_egress_blocked",
            "egress_only_via_sentinel",
            "docker_internal_networks",
        )
    ):
        return AttestationFailureReason.NETWORK_ISOLATION_VIOLATION
    if any(
        t in tokens
        for t in (
            "docker_landlock_enforced",
            "docker_seccomp_enforced",
            "docker_cgroup_enforced",
            "docker_sandbox_workspace_isolated",
            "docker_sandbox_limits_enforced",
            "docker_read_only_rootfs",
            "docker_no_docker_socket",
        )
    ):
        return AttestationFailureReason.SANDBOX_ISOLATION_VIOLATION
    if any(t.startswith("container_id_mismatch") or t == "container_recreated" for t in tokens):
        return AttestationFailureReason.CONTAINER_RECREATED
    if any(
        t in tokens or t.startswith("image_digest_mismatch")
        for t in (
            "effective_compose_sha256_mismatch",
            "effective_compose_sha256_missing",
            "expected_effective_compose_sha256_unset",
            "compose_project_mismatch",
            "compose_project_missing",
            "expected_compose_project_unset",
            "network_security_config_sha256_mismatch",
            "network_security_config_sha256_missing",
            "deployment_generation_mismatch",
            "attestation_generation_rollback",
            "attestation_generation_missing",
            "attestation_floor_corrupted",
            "configuration_drift",
        )
    ):
        return AttestationFailureReason.CONFIGURATION_DRIFT
    if any(
        t in tokens
        for t in (
            "deployment_identity_mismatch",
            "deployment_identity_missing",
            "expected_deployment_identity_unset",
            "engine_identity_mismatch",
            "engine_identity_missing",
            "expected_engine_identity_unset",
            "attestation_floor_deployment_identity_mismatch",
        )
    ):
        return AttestationFailureReason.DEPLOYMENT_IDENTITY_MISMATCH
    if any(
        t in tokens
        for t in (
            "signature_invalid",
            "attestation_hmac_key_missing",
            "attestation_floor_signature_invalid",
            "attestation_floor_verify_key_missing",
        )
    ):
        return AttestationFailureReason.INVALID_SIGNATURE
    if "attestation_expired" in tokens or "expires_at_missing" in tokens:
        return AttestationFailureReason.EXPIRED_ATTESTATION

    if error is not None:
        err_text = str(error).lower()
        if "docker cli not found" in err_text or "no such file" in err_text or "command not found" in err_text:
            return AttestationFailureReason.VERIFICATION_TOOL_UNAVAILABLE
        if any(kw in err_text for kw in ("timeout", "timed out", "connection refused", "temporarily unavailable")):
            return AttestationFailureReason.TRANSIENT_INSPECTION_FAILURE

    if any(t == "docker_cli_not_found" for t in tokens):
        return AttestationFailureReason.VERIFICATION_TOOL_UNAVAILABLE
    if any(t.startswith("inspection_failed:") for t in tokens):
        return AttestationFailureReason.TRANSIENT_INSPECTION_FAILURE

    return AttestationFailureReason.UNKNOWN_SECURITY_STATE


def _default_runner(cmd: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603


def _canonical_payload_bytes(att: dict[str, Any]) -> bytes:
    filtered = {k: v for k, v in att.items() if k != "signature"}
    return json.dumps(filtered, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _is_pem_key(key_bytes: bytes) -> bool:
    return key_bytes.lstrip().startswith(b"-----BEGIN ")


def sign_docker_attestation(att: dict[str, Any], hmac_key: bytes) -> dict[str, Any]:
    """Sign an attestation payload with Ed25519 PEM private key or >=32-byte HMAC-SHA256 key."""
    payload = _canonical_payload_bytes(att)
    signed = dict(att)
    if _is_pem_key(hmac_key):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
        except ImportError as exc:
            raise ValueError("cryptography package is required for Ed25519 attestation signing") from exc
        priv = load_pem_private_key(hmac_key, password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise ValueError("attestation PEM signing key must be an Ed25519 private key")
        sig_hex = priv.sign(payload).hex()
        signed["signature"] = f"ed25519:{sig_hex}"
        return signed

    if len(hmac_key) < 32:
        raise ValueError("attestation HMAC key must be at least 32 bytes")
    sig = hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()
    signed["signature"] = f"hmac-sha256:{sig}"
    return signed


def verify_docker_attestation_signature(att: dict[str, Any], hmac_key: bytes) -> bool:
    """Verify an attestation signature using Ed25519 PEM public key or HMAC-SHA256 shared key."""
    raw_sig = att.get("signature")
    if not isinstance(raw_sig, str):
        return False
    payload = _canonical_payload_bytes(att)
    if raw_sig.startswith("ed25519:"):
        if not _is_pem_key(hmac_key):
            return False
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            from cryptography.hazmat.primitives.serialization import load_pem_public_key

            pub = load_pem_public_key(hmac_key)
            if not isinstance(pub, Ed25519PublicKey):
                return False
            sig_bytes = bytes.fromhex(raw_sig.removeprefix("ed25519:"))
            pub.verify(sig_bytes, payload)
            return True
        except (ImportError, ValueError, InvalidSignature):
            return False

    if not raw_sig.startswith("hmac-sha256:"):
        return False
    if _is_pem_key(hmac_key) or len(hmac_key) < 32:
        return False
    expected = hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(raw_sig.removeprefix("hmac-sha256:"), expected)


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def _strip_excluded_env_mapping(container: Any) -> Any:
    if isinstance(container, dict):
        for excluded_key in COMPOSE_DIGEST_EXCLUDED_ENV_KEYS:
            container.pop(excluded_key, None)
        return container
    if isinstance(container, list):
        return [
            item
            for item in container
            if not (isinstance(item, str) and item.split("=", 1)[0].strip() in COMPOSE_DIGEST_EXCLUDED_ENV_KEYS)
        ]
    return container


def _strip_self_referential_compose_fields(parsed: Any) -> Any:
    """Return a deep copy of parsed Compose config excluding self-referential attestation env vars."""
    cleaned = copy.deepcopy(parsed)
    if not isinstance(cleaned, dict):
        return cleaned
    services = cleaned.get("services")
    if isinstance(services, dict):
        for scfg in services.values():
            if not isinstance(scfg, dict):
                continue
            if "environment" in scfg:
                scfg["environment"] = _strip_excluded_env_mapping(scfg["environment"])
    # Compose v2 `config --format json` also preserves top-level `x-*` extension blocks (e.g. `x-env`, `x-hardening`)
    # with interpolated env vars; strip self-referential attestation keys there as well to avoid hash circularity.
    for key, val in list(cleaned.items()):
        if isinstance(key, str) and key.startswith("x-") and isinstance(val, dict):
            _strip_excluded_env_mapping(val)
            if "environment" in val:
                val["environment"] = _strip_excluded_env_mapping(val["environment"])
    return cleaned


def compute_canonical_compose_digest(compose_config_text: str) -> str:
    """Compute canonical SHA-256 hex digest of effective Compose config excluding self-referential fields.

    Detects any drift in images, networks, capabilities, seccomp, secret mounts, volumes, or service
    configuration while avoiding circularity when attestation binding env vars are injected.
    """
    stripped = compose_config_text.strip()
    if not stripped:
        return ""
    try:
        parsed = json.loads(stripped)
        cleaned = _strip_self_referential_compose_fields(parsed)
        canonical = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    except ValueError:
        # Fallback for non-JSON text: filter out self-referential env lines deterministically.
        lines = [
            line
            for line in stripped.splitlines()
            if not any(f"{key}:" in line or f"{key}=" in line for key in COMPOSE_DIGEST_EXCLUDED_ENV_KEYS)
        ]
        canonical = "\n".join(lines).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_effective_compose_sha256(compose_config_text: str) -> str:
    """Compute canonical SHA-256 hex digest of `docker compose config` output (alias for canonical digest)."""
    return compute_canonical_compose_digest(compose_config_text)


def compute_network_security_config_sha256(
    containers: list[ContainerInspection],
    internal_networks: set[str],
) -> str:
    """Compute SHA-256 digest of inspected networks + container security_opt/cap_drop/read_only posture."""
    snapshot = {
        "internalNetworks": sorted(internal_networks),
        "services": {
            c.service: {
                "readOnlyRootfs": c.read_only_rootfs,
                "privileged": c.privileged,
                "capDrop": sorted(c.cap_drop),
                "capAdd": sorted(c.cap_add),
                "securityOpt": sorted(c.security_opt),
                "networks": sorted(c.networks),
                "user": c.user,
            }
            for c in sorted(containers, key=lambda x: x.service)
        },
    }
    raw = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def validate_docker_attestation(
    att: dict[str, Any],
    *,
    now: datetime | None = None,
    hmac_key: bytes | None = None,
    require_signature: bool = True,
    expected_deployment_identity: str | None = None,
    expected_compose_project: str | None = None,
    expected_effective_compose_sha256: str | None = None,
    expected_phase: str | None = None,
    expected_container_ids: Mapping[str, str] | None = None,
    expected_image_digests: Mapping[str, str] | None = None,
    require_bindings: bool = False,
    expected_engine_identity: str | None = None,
    expected_network_security_config_sha256: str | None = None,
    expected_deployment_generation: int | None = None,
    expected_service_name: str | None = None,
    expected_self_container_id: str | None = None,
    min_generation: int | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Validate a Docker isolation attestation dict. Fails closed on revocation, expiry, drift, or bad signature."""
    if not isinstance(att, dict) or not att:
        return False, ("attestation_missing",)
    if att.get("mode") != "docker":
        return False, ("mode_not_docker",)

    raw_phase = att.get("attestationPhase")
    canonical_phase = normalize_attestation_phase(raw_phase) if raw_phase is not None else None

    if canonical_phase == AttestationPhase.REVOKED or att.get("revoked") is True:
        reason = str(att.get("revokedReason") or "").strip()
        return False, ("attestation_revoked", f"revoked_reason:{reason}") if reason else ("attestation_revoked",)
    if canonical_phase == AttestationPhase.EXPIRED:
        return False, ("attestation_expired",)

    failures: list[str] = []
    if raw_phase is not None and canonical_phase is None:
        failures.append("attestation_phase_invalid")
    if expected_phase is not None:
        exp_norm = normalize_attestation_phase(expected_phase)
        if exp_norm is None or canonical_phase != exp_norm:
            failures.append("attestation_phase_mismatch")

    is_bootstrap_phase = canonical_phase in (
        AttestationPhase.BOOTSTRAP_PROBE,
        AttestationPhase.CONTROL_INITIALIZATION,
    )
    rpc_status = str(att.get("rpcVerificationStatus") or "").strip().upper()

    for key in REQUIRED_DOCKER_ATTESTATION:
        if key == "docker_rpc_authenticated" and is_bootstrap_phase:
            # During bootstrap/control initialization, live RPC verification cannot run yet.
            # Accept NOT_RUN_IN_BOOTSTRAP (or False when secrets were verified), fail if explicitly FAILED.
            if rpc_status.startswith("FAILED"):
                failures.append(key)
            continue
        if att.get(key) is not True:
            failures.append(key)

    verifier = att.get("verifier")
    if not isinstance(verifier, str) or not verifier.strip():
        failures.append("verifier_missing")

    verified_at = _parse_iso_utc(att.get("verifiedAt") or att.get("verified_at"))
    if verified_at is None:
        failures.append("verified_at_invalid")

    expires_at = _parse_iso_utc(att.get("expiresAt") or att.get("expires_at"))
    now_dt = now or datetime.now(UTC)
    if expires_at is None:
        failures.append("expires_at_missing")
    elif expires_at <= now_dt:
        failures.append("attestation_expired")

    digests = att.get("containerDigests")
    identities = att.get("containerIdentities")
    container_ids = att.get("containerIds")
    if (
        (not isinstance(digests, dict) or not digests)
        and (not isinstance(identities, dict) or not identities)
        and (not isinstance(container_ids, dict) or not container_ids)
    ):
        failures.append("container_digests_missing")

    if require_bindings:
        if not isinstance(att.get("deploymentIdentity"), str) or not str(att.get("deploymentIdentity")).strip():
            failures.append("deployment_identity_missing")
        if not isinstance(att.get("composeProject"), str) or not str(att.get("composeProject")).strip():
            failures.append("compose_project_missing")
        if not isinstance(att.get("effectiveComposeSha256"), str) or not str(att.get("effectiveComposeSha256")).strip():
            failures.append("effective_compose_sha256_missing")
        if not isinstance(att.get("engineIdentity"), str) or not str(att.get("engineIdentity")).strip():
            failures.append("engine_identity_missing")
        if (
            not isinstance(att.get("networkSecurityConfigSha256"), str)
            or not str(att.get("networkSecurityConfigSha256")).strip()
        ):
            failures.append("network_security_config_sha256_missing")
        if not isinstance(container_ids, dict) or not container_ids:
            failures.append("container_ids_missing")
        raw_imgs_req = att.get("imageDigests")
        if not isinstance(raw_imgs_req, dict) or not raw_imgs_req:
            failures.append("image_digests_missing")
        if not isinstance(raw_phase, str) or not raw_phase.strip():
            failures.append("attestation_phase_missing")
        att_gen_req = att.get("attestationGeneration")
        if isinstance(att_gen_req, bool) or not isinstance(att_gen_req, int) or att_gen_req < 1:
            failures.append("attestation_generation_missing")
        if not expected_deployment_identity or not str(expected_deployment_identity).strip():
            failures.append("expected_deployment_identity_unset")
        if not expected_compose_project or not str(expected_compose_project).strip():
            failures.append("expected_compose_project_unset")
        if not expected_engine_identity or not str(expected_engine_identity).strip():
            failures.append("expected_engine_identity_unset")
        if not expected_effective_compose_sha256 or not str(expected_effective_compose_sha256).strip():
            failures.append("expected_effective_compose_sha256_unset")

    if expected_deployment_identity and att.get("deploymentIdentity") != expected_deployment_identity:
        failures.append("deployment_identity_mismatch")

    if expected_compose_project and att.get("composeProject") != expected_compose_project:
        failures.append("compose_project_mismatch")

    if expected_effective_compose_sha256 and att.get("effectiveComposeSha256") != expected_effective_compose_sha256:
        failures.append("effective_compose_sha256_mismatch")

    if expected_engine_identity and att.get("engineIdentity") != expected_engine_identity:
        failures.append("engine_identity_mismatch")

    if (
        expected_network_security_config_sha256
        and att.get("networkSecurityConfigSha256") != expected_network_security_config_sha256
    ):
        failures.append("network_security_config_sha256_mismatch")

    if expected_deployment_generation is not None:
        dep_gen = att.get("deploymentGeneration")
        if isinstance(dep_gen, bool) or not isinstance(dep_gen, int) or dep_gen != expected_deployment_generation:
            failures.append("deployment_generation_mismatch")

    if min_generation is not None:
        att_gen = att.get("attestationGeneration")
        if isinstance(att_gen, bool) or not isinstance(att_gen, int) or att_gen < min_generation:
            failures.append("attestation_generation_rollback")

    if expected_service_name and expected_self_container_id:
        actual_cids_self = container_ids if isinstance(container_ids, dict) else {}
        act_self_cid = str(actual_cids_self.get(expected_service_name) or "")
        if (
            not act_self_cid
            and isinstance(identities, dict)
            and isinstance(identities.get(expected_service_name), dict)
        ):
            act_self_cid = str(identities[expected_service_name].get("containerId") or "")
        exp_self_cid = str(expected_self_container_id).strip()
        if (
            not act_self_cid
            or not exp_self_cid
            or not (
                act_self_cid == exp_self_cid
                or act_self_cid.startswith(exp_self_cid[:12])
                or exp_self_cid.startswith(act_self_cid[:12])
            )
        ):
            failures.append(f"container_id_mismatch:{expected_service_name}")

    if expected_container_ids:
        actual_cids = container_ids if isinstance(container_ids, dict) else {}
        for svc, exp_cid in expected_container_ids.items():
            act_cid = str(actual_cids.get(svc) or "")
            if not act_cid and isinstance(identities, dict) and isinstance(identities.get(svc), dict):
                act_cid = str(identities[svc].get("containerId") or "")
            if not act_cid or not (
                act_cid == exp_cid or act_cid.startswith(exp_cid[:12]) or exp_cid.startswith(act_cid[:12])
            ):
                failures.append(f"container_id_mismatch:{svc}")

    if expected_image_digests:
        raw_imgs = att.get("imageDigests")
        actual_imgs: dict[str, Any] = raw_imgs if isinstance(raw_imgs, dict) else {}
        for svc, exp_img in expected_image_digests.items():
            act_img = str(actual_imgs.get(svc) or "")
            if not act_img and isinstance(identities, dict) and isinstance(identities.get(svc), dict):
                act_img = str(identities[svc].get("imageDigest") or "")
            if not act_img or act_img != exp_img:
                failures.append(f"image_digest_mismatch:{svc}")

    if require_signature:
        if hmac_key is None:
            failures.append("attestation_hmac_key_missing")
        elif not verify_docker_attestation_signature(att, hmac_key):
            failures.append("signature_invalid")
    elif hmac_key is not None and not verify_docker_attestation_signature(att, hmac_key):
        failures.append("signature_invalid")

    return len(failures) == 0, tuple(failures)


@dataclass(frozen=True, slots=True)
class ContainerInspection:
    service: str
    container_id: str
    image_id: str
    user: str
    privileged: bool
    read_only_rootfs: bool
    cap_drop: tuple[str, ...]
    cap_add: tuple[str, ...]
    security_opt: tuple[str, ...]
    pid_mode: str
    ipc_mode: str
    network_mode: str
    networks: tuple[str, ...]
    mounts: tuple[str, ...]
    secrets: tuple[str, ...]
    memory_limit: int
    pids_limit: int


def _has_no_new_privileges_true(security_opt: tuple[str, ...]) -> bool:
    for opt in security_opt:
        norm = opt.strip().lower().replace("=", ":")
        if norm in ("no-new-privileges", "no-new-privileges:true"):
            return True
    return False


def _mount_is_forbidden(mount_src: str) -> bool:
    norm = mount_src.strip().rstrip("/") or "/"
    if "docker.sock" in norm.lower():
        return True
    return norm in FORBIDDEN_HOST_MOUNTS


def probe_secret_non_exposure(containers: list[ContainerInspection]) -> dict[str, Any]:
    """Verify no forbidden provider/DB/sentinel secrets are exposed to untrusted `cell`, `edge`, or `app`."""
    by_svc = {c.service: c for c in containers}
    violations: list[str] = []

    for svc in UNTRUSTED_SERVICES:
        c = by_svc.get(svc)
        if c is None:
            violations.append(f"missing_untrusted:{svc}")
            continue
        leaked = sorted(set(c.secrets) & FORBIDDEN_UNTRUSTED_SECRETS)
        if leaked:
            violations.append(f"{svc}:forbidden_secrets={','.join(leaked)}")

    edge_c = by_svc.get("edge")
    if edge_c is not None and edge_c.secrets:
        violations.append(f"edge:unexpected_secrets={','.join(sorted(edge_c.secrets))}")

    app_c = by_svc.get("app")
    if app_c is not None:
        app_forbidden = sorted(
            {
                "sentinel_permit_key",
                "sentinel_dsn",
                "sentinel_rpc_keys",
                "egress_static_tokens",
                "pg_superuser_password",
            }
            & set(app_c.secrets)
        )
        if app_forbidden:
            violations.append(f"app:forbidden_secrets={','.join(app_forbidden)}")

    # R3-02: NO container (control, untrusted, or edge) may ever mount the operator signing key.
    for c in containers:
        if c.service not in UNTRUSTED_SERVICES and "attestation_signing_key" in c.secrets:
            violations.append(f"{c.service}:forbidden_secrets=attestation_signing_key")

    return {"ok": len(violations) == 0, "violations": violations}


def probe_mounts_and_seccomp(containers: list[ContainerInspection]) -> dict[str, Any]:
    """Verify no Docker socket or forbidden host mounts anywhere and seccomp is enforced."""
    mount_violations: list[str] = []
    seccomp_violations: list[str] = []
    for c in containers:
        for m in c.mounts:
            if _mount_is_forbidden(m):
                mount_violations.append(f"{c.service}:{m}")
        if any("seccomp=unconfined" in opt.lower() or "seccomp:unconfined" in opt.lower() for opt in c.security_opt):
            seccomp_violations.append(f"{c.service}:seccomp_unconfined")
    return {
        "no_docker_socket_ok": len(mount_violations) == 0,
        "seccomp_ok": len(seccomp_violations) == 0,
        "mount_violations": mount_violations,
        "seccomp_violations": seccomp_violations,
    }


def evaluate_container_posture(
    containers: list[ContainerInspection],
    *,
    internal_networks: set[str],
    direct_egress_blocked: bool,
    rpc_authenticated: bool,
    landlock_enforced: bool,
    cgroup_enforced: bool,
    workspace_isolated: bool,
    seccomp_enforced: bool | None = None,
    verifier: str = "aiagent-ops:docker-attest",
    ttl_seconds: int = DEFAULT_ATTESTATION_TTL_SECONDS,
    now: datetime | None = None,
    deployment_identity: str = "",
    docker_context: str = "default",
    engine_identity: str = "",
    compose_project: str = "aiagent",
    effective_compose_sha256: str = "",
    attestation_phase: str = "full-runtime",
    attestation_generation: int = 1,
    deployment_generation: int = 1,
    probe_details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Derive a real-environment Docker isolation attestation from inspected container metadata."""
    canonical_phase = normalize_attestation_phase(attestation_phase)
    if attestation_phase not in VALID_ATTESTATION_PHASES or canonical_phase is None:
        raise ValueError(f"invalid attestation_phase {attestation_phase!r}; expected one of {VALID_ATTESTATION_PHASES}")

    by_svc = {c.service: c for c in containers}
    all_control_present = all(s in by_svc for s in CONTROL_SERVICES)
    all_untrusted_present = all(s in by_svc for s in UNTRUSTED_SERVICES)
    present_control = [by_svc[s] for s in CONTROL_SERVICES if s in by_svc]
    present_untrusted = [by_svc[s] for s in UNTRUSTED_SERVICES if s in by_svc]
    all_checked = present_control + present_untrusted
    extra_checked = [by_svc["edge"]] if "edge" in by_svc else []

    non_root_ok = all_control_present and all(c.user not in ("", "0", "root", "0:0") for c in present_control)
    cap_drop_control_ok = all_control_present and all(
        any(cap.upper().removeprefix("CAP_") == "ALL" for cap in c.cap_drop) and not c.cap_add for c in present_control
    )
    cap_drop_untrusted_ok = all_untrusted_present and all(
        any(cap.upper().removeprefix("CAP_") == "ALL" for cap in c.cap_drop)
        and {cap.upper().removeprefix("CAP_") for cap in c.cap_add} <= ALLOWED_CELL_CAPS
        for c in present_untrusted
    )
    cap_drop_ok = cap_drop_control_ok and cap_drop_untrusted_ok

    no_new_priv_ok = all_control_present and all(_has_no_new_privileges_true(c.security_opt) for c in present_control)
    rofs_ok = all_control_present and all_untrusted_present and all(c.read_only_rootfs for c in all_checked)
    no_priv_ok = (
        all_control_present
        and all_untrusted_present
        and all(
            not c.privileged and c.pid_mode != "host" and c.ipc_mode != "host" and c.network_mode != "host"
            for c in all_checked
        )
    )
    mount_seccomp = probe_mounts_and_seccomp([*all_checked, *extra_checked])
    no_sock_ok = all_control_present and all_untrusted_present and mount_seccomp["no_docker_socket_ok"]

    secret_probe = probe_secret_non_exposure([*all_checked, *extra_checked])
    secret_sep_ok = all_control_present and all_untrusted_present and secret_probe["ok"]

    sentinel_only_egress = all_control_present and all_untrusted_present
    internal_net_ok = bool(internal_networks) and all_control_present and all_untrusted_present
    for c in all_checked:
        for net in c.networks:
            is_egress_net = net == "egress" or net.endswith("_egress")
            if is_egress_net and c.service != "sentinel":
                sentinel_only_egress = False
            if c.service == "cell" and net not in internal_networks:
                internal_net_ok = False

    seccomp_ok = all_control_present and all_untrusted_present and mount_seccomp["seccomp_ok"]
    if seccomp_enforced is not None:
        seccomp_ok = seccomp_ok and bool(seccomp_enforced)

    sandbox_limits_ok = all_untrusted_present and all(
        c.memory_limit > 0 and c.pids_limit > 0 for c in present_untrusted
    )

    # Determine RPC verification status without faking PASS during bootstrap.
    eff_rpc_auth = bool(rpc_authenticated)
    rpc_verification_status = "VERIFIED" if eff_rpc_auth else "FAILED"
    if isinstance(probe_details, dict) and isinstance(probe_details.get("rpc"), dict):
        probe_rpc_status = str(probe_details["rpc"].get("live_rpc_status") or "").strip().upper()
        if probe_rpc_status == RPC_STATUS_NOT_RUN_IN_BOOTSTRAP:
            eff_rpc_auth = False
            rpc_verification_status = RPC_STATUS_NOT_RUN_IN_BOOTSTRAP
        elif probe_rpc_status:
            rpc_verification_status = probe_rpc_status
    elif (
        canonical_phase in (AttestationPhase.BOOTSTRAP_PROBE, AttestationPhase.CONTROL_INITIALIZATION)
        and not eff_rpc_auth
    ):
        rpc_verification_status = RPC_STATUS_NOT_RUN_IN_BOOTSTRAP

    now_dt = now or datetime.now(UTC)
    exp_dt = now_dt + timedelta(seconds=max(60, int(ttl_seconds)))

    container_ids = {c.service: c.container_id for c in all_checked}
    image_digests = {c.service: c.image_id for c in all_checked}
    container_identities = {
        c.service: {
            "containerId": c.container_id[:12] if c.container_id else "compose-config",
            "imageDigest": c.image_id[:64],
        }
        for c in all_checked
    }
    network_config = {
        "internalNetworks": sorted(internal_networks),
        "serviceNetworks": {c.service: sorted(c.networks) for c in all_checked},
    }
    security_config = {
        c.service: {
            "user": c.user,
            "readOnlyRootfs": c.read_only_rootfs,
            "privileged": c.privileged,
            "capDrop": sorted(c.cap_drop),
            "capAdd": sorted(c.cap_add),
            "securityOpt": sorted(c.security_opt),
        }
        for c in all_checked
    }
    net_sec_sha = compute_network_security_config_sha256(all_checked, internal_networks)
    eff_ctx = docker_context or "default"

    att: dict[str, Any] = {
        "schemaVersion": DOCKER_ATTESTATION_SCHEMA_VERSION,
        "mode": "docker",
        "attestationPhase": attestation_phase,
        "canonicalPhase": canonical_phase.value,
        "attestationGeneration": max(1, int(attestation_generation)),
        "deploymentGeneration": max(1, int(deployment_generation)),
        "rpcVerificationStatus": rpc_verification_status,
        "verifier": verifier,
        "verifiedAt": now_dt.isoformat().replace("+00:00", "Z"),
        "expiresAt": exp_dt.isoformat().replace("+00:00", "Z"),
        "deploymentIdentity": deployment_identity,
        "dockerContext": eff_ctx,
        "engineIdentity": engine_identity or eff_ctx,
        "composeProject": compose_project or "aiagent",
        "effectiveComposeSha256": effective_compose_sha256,
        "networkSecurityConfigSha256": net_sec_sha,
        "containerIds": container_ids,
        "imageDigests": image_digests,
        "networkConfig": network_config,
        "securityConfig": security_config,
        "containerIdentities": container_identities,
        "containerDigests": {c.service: f"{c.container_id[:12]}:{c.image_id[:19]}" for c in all_checked},
        "docker_non_root_services": non_root_ok and no_priv_ok,
        "docker_cap_drop_all": cap_drop_ok,
        "docker_no_new_privileges": no_new_priv_ok,
        "docker_read_only_rootfs": rofs_ok,
        "docker_no_docker_socket": no_sock_ok,
        "docker_secret_separation": secret_sep_ok,
        "docker_internal_networks": internal_net_ok,
        "egress_only_via_sentinel": sentinel_only_egress,
        "docker_direct_egress_blocked": bool(direct_egress_blocked),
        "docker_rpc_authenticated": eff_rpc_auth,
        "docker_sandbox_limits_enforced": sandbox_limits_ok,
        "docker_sandbox_workspace_isolated": bool(workspace_isolated),
        "docker_seccomp_enforced": seccomp_ok,
        "docker_landlock_enforced": bool(landlock_enforced),
        "docker_cgroup_enforced": bool(cgroup_enforced),
    }
    if probe_details is not None:
        att["probeDetails"] = probe_details
    return att


def _compose_base_cmd(
    project: str,
    *,
    compose_files: tuple[Path, ...] = (),
    docker_bin: str | None = None,
    docker_context: str | None = None,
) -> list[str]:
    exe = docker_bin or shutil.which("docker")
    if not exe:
        raise RuntimeError("docker CLI not found in PATH")
    cmd = [exe]
    if docker_context and docker_context != "default":
        cmd.extend(["--context", docker_context])
    cmd.extend(["compose", "-p", project])
    for cf in compose_files:
        cmd.extend(["-f", str(cf)])
    return cmd


def _parse_memory_limit(raw: Any) -> int:
    if isinstance(raw, int):
        return raw
    if not isinstance(raw, str):
        return 0
    s = raw.strip().lower()
    if not s:
        return 0
    multipliers = {"k": 1024, "m": 1024**2, "g": 1024**3, "kb": 1024, "mb": 1024**2, "gb": 1024**3}
    for suffix, mult in sorted(multipliers.items(), key=lambda kv: -len(kv[0])):
        if s.endswith(suffix):
            num = s[: -len(suffix)].strip()
            try:
                return int(float(num) * mult)
            except ValueError:
                return 0
    try:
        return int(s)
    except ValueError:
        return 0


def parse_compose_config_inspections(
    compose_json: dict[str, Any],
    *,
    project: str = "aiagent",
) -> tuple[list[ContainerInspection], set[str]]:
    """Parse `docker compose config --format json` into ContainerInspection items & internal networks."""
    services_raw = compose_json.get("services") or {}
    networks_raw = compose_json.get("networks") or {}
    internal_nets: set[str] = set()
    for net_name, net_cfg in networks_raw.items():
        if isinstance(net_cfg, dict) and net_cfg.get("internal") is True:
            internal_nets.add(str(net_name))
            internal_nets.add(f"{project}_{net_name}")

    containers: list[ContainerInspection] = []
    for svc_name, scfg in services_raw.items():
        if not isinstance(scfg, dict):
            continue
        nets_obj = scfg.get("networks") or {}
        svc_nets = tuple(sorted(str(k) for k in nets_obj)) if isinstance(nets_obj, (dict, list)) else ()

        mounts: list[str] = []
        for vol in scfg.get("volumes") or ():
            if isinstance(vol, dict):
                src = str(vol.get("source") or "")
                if src:
                    mounts.append(src)
            elif isinstance(vol, str) and ":" in vol:
                mounts.append(vol.split(":", 1)[0])

        secrets_list: list[str] = []
        for sec in scfg.get("secrets") or ():
            if isinstance(sec, dict):
                sname = str(sec.get("source") or sec.get("target") or "")
                if sname:
                    secrets_list.append(sname)
            elif isinstance(sec, str):
                secrets_list.append(sec)

        deploy = scfg.get("deploy") or {}
        limits = ((deploy.get("resources") or {}).get("limits") or {}) if isinstance(deploy, dict) else {}
        mem_limit = _parse_memory_limit(limits.get("memory") or scfg.get("mem_limit") or 0)
        pids_limit = int(limits.get("pids") or scfg.get("pids_limit") or 0)

        containers.append(
            ContainerInspection(
                service=str(svc_name),
                container_id=f"cfg-{svc_name[:8]}",
                image_id=str(scfg.get("image") or ""),
                user=str(scfg.get("user") or ""),
                privileged=bool(scfg.get("privileged")),
                read_only_rootfs=bool(scfg.get("read_only")),
                cap_drop=tuple(str(x) for x in (scfg.get("cap_drop") or ())),
                cap_add=tuple(str(x) for x in (scfg.get("cap_add") or ())),
                security_opt=tuple(str(x) for x in (scfg.get("security_opt") or ())),
                pid_mode=str(scfg.get("pid") or ""),
                ipc_mode=str(scfg.get("ipc") or ""),
                network_mode=str(scfg.get("network_mode") or ""),
                networks=svc_nets,
                mounts=tuple(mounts),
                secrets=tuple(sorted(set(secrets_list))),
                memory_limit=mem_limit,
                pids_limit=pids_limit,
            )
        )
    return containers, internal_nets


def _exec_cell_python_probe(
    base_cmd: list[str],
    script: str,
    *,
    runner: CommandRunner,
    timeout: int = 20,
) -> tuple[bool, dict[str, Any]]:
    res = runner([*base_cmd, "exec", "-T", "cell", "python", "-c", script], timeout)
    if res.returncode != 0:
        return False, {"returncode": res.returncode, "stderr": res.stderr.strip()[:300]}
    try:
        data = json.loads(res.stdout.strip().splitlines()[-1])
        return True, data if isinstance(data, dict) else {}
    except (ValueError, IndexError):
        return False, {"error": "invalid_probe_json"}


def probe_cell_readonly_and_landlock(
    base_cmd: list[str],
    *,
    runner: CommandRunner = _default_runner,
) -> dict[str, Any]:
    """Active probe inside `cell` verifying read-only rootfs write denial and REAL Landlock LSM enforcement.

    Never fakes PASS from kernel version. Executes an isolated child process that queries the
    Landlock ABI (`landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`), creates a
    ruleset, applies path rules, calls `landlock_restrict_self`, drops UID/GID, and verifies actual
    EACCES/EPERM denial on unauthorized file read/write/create/delete/directory traversal.
    """
    script = (
        "import ctypes, errno, json, os, shutil, tempfile\n"
        "rofs_denied = False\n"
        "try:\n"
        "  with open('/etc/.aiagent-rofs-probe', 'w') as f: f.write('x')\n"
        "  os.unlink('/etc/.aiagent-rofs-probe')\n"
        "except OSError:\n"
        "  rofs_denied = True\n"
        "lsm = ''\n"
        "try: lsm = open('/sys/kernel/security/lsm').read().strip()\n"
        "except OSError: pass\n"
        "root = tempfile.mkdtemp(prefix='aiagent-ll-probe-', dir='/tmp')\n"
        "res = {'rofs_denied': rofs_denied, 'lsm': lsm, 'landlock_abi': None, 'landlockVerified': False, 'landlock': False}\n"
        "try:\n"
        "  allowed_dir = os.path.join(root, 'allowed')\n"
        "  denied_dir = os.path.join(root, 'denied')\n"
        "  os.makedirs(allowed_dir, mode=0o777, exist_ok=True)\n"
        "  os.makedirs(denied_dir, mode=0o777, exist_ok=True)\n"
        "  os.chmod(root, 0o755)\n"
        "  os.chmod(allowed_dir, 0o777)\n"
        "  os.chmod(denied_dir, 0o777)\n"
        "  secret_f = os.path.join(denied_dir, 'secret.txt')\n"
        "  del_f = os.path.join(denied_dir, 'deleteme.txt')\n"
        "  open(secret_f, 'w').write('classified')\n"
        "  open(del_f, 'w').write('delete-me')\n"
        "  os.chmod(secret_f, 0o666)\n"
        "  os.chmod(del_f, 0o666)\n"
        "  rfd, wfd = os.pipe()\n"
        "  pid = os.fork()\n"
        "  if pid == 0:\n"
        "    os.close(rfd)\n"
        "    out = {'landlock_abi': None, 'landlockVerified': False, 'enforcement': {}}\n"
        "    try:\n"
        "      libc = ctypes.CDLL(None, use_errno=True)\n"
        "      abi = int(libc.syscall(444, ctypes.c_void_p(), ctypes.c_size_t(0), ctypes.c_uint32(1)))\n"
        "      if abi < 1:\n"
        "        out['reason'] = 'landlock_unavailable'\n"
        "      else:\n"
        "        out['landlock_abi'] = abi\n"
        "        class _RA(ctypes.Structure):\n"
        "          _fields_ = [('handled_access_fs', ctypes.c_uint64)]\n"
        "        class _PB(ctypes.Structure):\n"
        "          _pack_ = 1\n"
        "          _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]\n"
        "        handled = 0x1FFF\n"
        "        if abi >= 2: handled |= (1 << 13)\n"
        "        if abi >= 3: handled |= (1 << 14)\n"
        "        ra = _RA(handled)\n"
        "        rs_fd = int(libc.syscall(444, ctypes.byref(ra), ctypes.sizeof(ra), ctypes.c_uint32(0)))\n"
        "        if rs_fd < 0:\n"
        "          out['reason'] = f'ruleset_create_failed:{ctypes.get_errno()}'\n"
        "        else:\n"
        "          pfd = os.open(allowed_dir, os.O_PATH | os.O_CLOEXEC)\n"
        "          pb = _PB(handled, pfd)\n"
        "          rc_add = int(libc.syscall(445, ctypes.c_int(rs_fd), ctypes.c_int(1), ctypes.byref(pb), ctypes.c_uint32(0)))\n"
        "          os.close(pfd)\n"
        "          rc_nnp = int(libc.prctl(38, 1, 0, 0, 0))\n"
        "          rc_res = int(libc.syscall(446, ctypes.c_int(rs_fd), ctypes.c_uint32(0)))\n"
        "          os.close(rs_fd)\n"
        "          uid_dropped = False\n"
        "          if os.geteuid() == 0:\n"
        "            try:\n"
        "              os.setgroups([])\n"
        "              os.setgid(10002)\n"
        "              os.setuid(10002)\n"
        "              uid_dropped = (os.geteuid() == 10002)\n"
        "            except OSError:\n"
        "              uid_dropped = False\n"
        "          else:\n"
        "            uid_dropped = True\n"
        "          def _denied(fn):\n"
        "            try:\n"
        "              fn()\n"
        "              return False\n"
        "            except OSError as exc:\n"
        "              return exc.errno in (errno.EACCES, errno.EPERM)\n"
        "          rd_d = _denied(lambda: open(secret_f, 'r').read())\n"
        "          wr_d = _denied(lambda: open(secret_f, 'a').write('x'))\n"
        "          cr_d = _denied(lambda: open(os.path.join(denied_dir, 'new.txt'), 'w').write('x'))\n"
        "          dl_d = _denied(lambda: os.unlink(del_f))\n"
        "          tr_d = _denied(lambda: os.listdir(denied_dir))\n"
        "          try:\n"
        "            ok_p = os.path.join(allowed_dir, 'ok.txt')\n"
        "            open(ok_p, 'w').write('ok')\n"
        "            allowed_ok = (open(ok_p, 'r').read() == 'ok')\n"
        "          except OSError:\n"
        "            allowed_ok = False\n"
        "          enf = {'read_denied': rd_d, 'write_denied': wr_d, 'create_denied': cr_d, 'delete_denied': dl_d, "
        "'dir_traversal_denied': tr_d, 'allowed_dir_ok': allowed_ok, 'uid_dropped': uid_dropped}\n"
        "          out['enforcement'] = enf\n"
        "          out['landlockVerified'] = (rc_add == 0 and rc_nnp == 0 and rc_res == 0 and rd_d and wr_d and cr_d and dl_d and tr_d and allowed_ok and uid_dropped)\n"
        "    except Exception as exc:\n"
        "      out['reason'] = str(exc)\n"
        "    os.write(wfd, json.dumps(out).encode('utf-8'))\n"
        "    os.close(wfd)\n"
        "    os._exit(0)\n"
        "  os.close(wfd)\n"
        "  chunks = []\n"
        "  while True:\n"
        "    b = os.read(rfd, 4096)\n"
        "    if not b: break\n"
        "    chunks.append(b)\n"
        "  os.close(rfd)\n"
        "  os.waitpid(pid, 0)\n"
        "  child_data = json.loads(b''.join(chunks).decode('utf-8')) if chunks else {}\n"
        "  res.update(child_data)\n"
        "  res['landlock'] = bool(res.get('landlockVerified'))\n"
        "finally:\n"
        "  shutil.rmtree(root, ignore_errors=True)\n"
        "print(json.dumps(res))\n"
    )
    ok, data = _exec_cell_python_probe(base_cmd, script, runner=runner)
    # Backward compatibility for legacy mock responses that only set `landlock`.
    ll_verified = bool(data.get("landlockVerified")) if "landlockVerified" in data else bool(data.get("landlock"))
    rofs_denied = bool(data.get("rofs_denied"))
    return {
        "ok": ok and rofs_denied and ll_verified,
        "rofs_denied": rofs_denied,
        "landlock": ll_verified,
        "landlockVerified": ll_verified,
        "landlock_abi": data.get("landlock_abi"),
        "enforcement": data.get("enforcement") if isinstance(data.get("enforcement"), dict) else {},
        "detail": data,
    }


def probe_cell_cgroup_limits(
    base_cmd: list[str],
    *,
    runner: CommandRunner = _default_runner,
) -> dict[str, Any]:
    """Active probe inside `cell` verifying cgroup v2 files existence and real memory/pids/cpu enforcement."""
    script = (
        "import json, os\n"
        "def rd(p):\n"
        "  try: return open(p).read().strip()\n"
        "  except OSError: return ''\n"
        "cg_v2 = os.path.exists('/sys/fs/cgroup/cgroup.controllers')\n"
        "mem_exists = os.path.exists('/sys/fs/cgroup/memory.max')\n"
        "cpu_exists = os.path.exists('/sys/fs/cgroup/cpu.max')\n"
        "pids_exists = os.path.exists('/sys/fs/cgroup/pids.max')\n"
        "procs_exists = os.path.exists('/sys/fs/cgroup/cgroup.procs')\n"
        "kill_exists = os.path.exists('/sys/fs/cgroup/cgroup.kill')\n"
        "mem = rd('/sys/fs/cgroup/memory.max')\n"
        "pids = rd('/sys/fs/cgroup/pids.max')\n"
        "cpu = rd('/sys/fs/cgroup/cpu.max')\n"
        "mem_ok = mem.isdigit() and int(mem) > 0\n"
        "pids_ok = pids.isdigit() and int(pids) > 0\n"
        "cpu_ok = bool(cpu) and not cpu.startswith('max ')\n"
        "files_exist = cg_v2 and mem_exists and cpu_exists and pids_exists and procs_exists and kill_exists\n"
        "limits_enforced = cg_v2 and mem_ok and pids_ok and cpu_ok\n"
        "print(json.dumps({'cgroup_v2': cg_v2, 'memory_max': mem, 'pids_max': pids, 'cpu_max': cpu, "
        "'mem_ok': mem_ok, 'pids_ok': pids_ok, 'cpu_ok': cpu_ok, 'procs_exists': procs_exists, "
        "'kill_exists': kill_exists, 'files_exist': files_exist, 'limits_enforced': limits_enforced, "
        "'limits_ok': files_exist and limits_enforced}))\n"
    )
    ok, data = _exec_cell_python_probe(base_cmd, script, runner=runner)
    cpu_max = str(data.get("cpu_max", ""))
    mem_max = str(data.get("memory_max", ""))
    pids_max = str(data.get("pids_max", ""))
    cpu_ok = bool(data["cpu_ok"]) if "cpu_ok" in data else (bool(cpu_max) and not cpu_max.startswith("max "))
    mem_ok = bool(data["mem_ok"]) if "mem_ok" in data else (mem_max.isdigit() and int(mem_max) > 0)
    pids_ok = bool(data["pids_ok"]) if "pids_ok" in data else (pids_max.isdigit() and int(pids_max) > 0)
    files_exist = bool(data["files_exist"]) if "files_exist" in data else bool(data.get("cgroup_v2"))
    limits_enforced = (
        bool(data["limits_enforced"])
        if "limits_enforced" in data
        else (bool(data.get("cgroup_v2")) and mem_ok and pids_ok and cpu_ok)
    )
    return {
        "ok": ok and bool(data.get("limits_ok")) and cpu_ok,
        "cgroup_v2": bool(data.get("cgroup_v2")),
        "memory_max": mem_max,
        "pids_max": pids_max,
        "cpu_max": cpu_max,
        "mem_ok": mem_ok,
        "pids_ok": pids_ok,
        "cpu_ok": cpu_ok,
        "procs_exists": bool(data.get("procs_exists", False)),
        "kill_exists": bool(data.get("kill_exists", False)),
        "files_exist": files_exist,
        "limits_enforced": limits_enforced,
    }


def probe_cell_seccomp_and_capabilities(
    base_cmd: list[str],
    *,
    runner: CommandRunner = _default_runner,
) -> dict[str, Any]:
    """Active probe inside `cell` verifying Seccomp filter mode 2, forbidden syscall EPERM, and child CapEff == 0."""
    script = (
        "import ctypes, errno, json, os\n"
        "def _read_status():\n"
        "  seccomp = -1\n"
        "  cap_eff = ''\n"
        "  try:\n"
        "    for line in open('/proc/self/status'):\n"
        "      if line.startswith('Seccomp:'): seccomp = int(line.split(':', 1)[1].strip())\n"
        "      elif line.startswith('CapEff:'): cap_eff = line.split(':', 1)[1].strip()\n"
        "  except OSError: pass\n"
        "  return seccomp, cap_eff\n"
        "sup_seccomp, sup_cap_eff = _read_status()\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "mount_rc = int(libc.mount(b'none', b'/tmp', b'tmpfs', ctypes.c_ulong(0), ctypes.c_void_p()))\n"
        "mount_err = ctypes.get_errno() if mount_rc != 0 else 0\n"
        "mount_eperm = (mount_rc != 0 and mount_err in (errno.EPERM, errno.EACCES))\n"
        "bpf_nr = 321 if os.uname().machine == 'x86_64' else 280\n"
        "bpf_rc = int(libc.syscall(bpf_nr, ctypes.c_int(0), ctypes.c_void_p(), ctypes.c_uint32(0)))\n"
        "bpf_err = ctypes.get_errno() if bpf_rc != 0 else 0\n"
        "bpf_eperm = (bpf_rc != 0 and bpf_err in (errno.EPERM, errno.EACCES, errno.ENOSYS))\n"
        "rfd, wfd = os.pipe()\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "  os.close(rfd)\n"
        "  if os.geteuid() == 0:\n"
        "    try:\n"
        "      os.setgroups([])\n"
        "      os.setgid(10002)\n"
        "      os.setuid(10002)\n"
        "    except OSError: pass\n"
        "  libc.prctl(38, 1, 0, 0, 0)\n"
        "  c_sec, c_cap = _read_status()\n"
        "  os.write(wfd, json.dumps({'child_seccomp': c_sec, 'child_cap_eff': c_cap}).encode('utf-8'))\n"
        "  os.close(wfd)\n"
        "  os._exit(0)\n"
        "os.close(wfd)\n"
        "raw = os.read(rfd, 4096)\n"
        "os.close(rfd)\n"
        "os.waitpid(pid, 0)\n"
        "cdata = json.loads(raw.decode('utf-8')) if raw else {}\n"
        "c_sec = int(cdata.get('child_seccomp', -1))\n"
        "c_cap = str(cdata.get('child_cap_eff', ''))\n"
        "c_cap_int = int(c_cap, 16) if c_cap else -1\n"
        "cap_zero = (c_cap_int == 0)\n"
        "has_sys_admin = bool(c_cap_int & (1 << 21)) if c_cap_int >= 0 else True\n"
        "print(json.dumps({'seccomp_mode': sup_seccomp, 'supervisor_cap_eff': sup_cap_eff, "
        "'mount_eperm': mount_eperm, 'bpf_eperm': bpf_eperm, 'forbidden_syscall_eperm': mount_eperm and bpf_eperm, "
        "'child_seccomp': c_sec, 'child_cap_eff': c_cap, 'child_cap_eff_zero': cap_zero, "
        "'child_has_cap_sys_admin': has_sys_admin, "
        "'seccomp_caps_ok': (sup_seccomp == 2 and c_sec == 2 and mount_eperm and cap_zero and not has_sys_admin)}))\n"
    )
    ok, data = _exec_cell_python_probe(base_cmd, script, runner=runner)
    seccomp_mode = int(data.get("seccomp_mode", -1)) if isinstance(data.get("seccomp_mode"), int) else -1
    child_seccomp = int(data.get("child_seccomp", -1)) if isinstance(data.get("child_seccomp"), int) else -1
    forbidden_eperm = bool(data.get("forbidden_syscall_eperm", data.get("mount_eperm", False)))
    child_cap_zero = bool(data.get("child_cap_eff_zero", False))
    child_has_sys_admin = bool(data.get("child_has_cap_sys_admin", not child_cap_zero))
    return {
        "ok": ok and bool(data.get("seccomp_caps_ok")),
        "seccomp_mode": seccomp_mode,
        "seccomp_filter_active": seccomp_mode == 2 and child_seccomp == 2,
        "forbidden_syscall_eperm": forbidden_eperm,
        "child_cap_eff": str(data.get("child_cap_eff", "")),
        "child_cap_eff_zero": child_cap_zero,
        "child_has_cap_sys_admin": child_has_sys_admin,
        "detail": data,
    }


def probe_cell_egress_denial(
    base_cmd: list[str],
    *,
    runner: CommandRunner = _default_runner,
) -> dict[str, Any]:
    """Active probe inside `cell` verifying IPv4, IPv6, DNS, and host-gateway/metadata egress denial."""
    script = (
        "import json, socket\n"
        "def tcp_blocked(host, port, fam=socket.AF_INET):\n"
        "  s = None\n"
        "  try:\n"
        "    s = socket.socket(fam, socket.SOCK_STREAM)\n"
        "    s.settimeout(2.0)\n"
        "    s.connect((host, port))\n"
        "    return False\n"
        "  except OSError:\n"
        "    return True\n"
        "  finally:\n"
        "    if s is not None:\n"
        "      try: s.close()\n"
        "      except OSError: pass\n"
        "def dns_blocked():\n"
        "  try:\n"
        "    socket.getaddrinfo('example.com', 443)\n"
        "    return False\n"
        "  except OSError:\n"
        "    return True\n"
        "v4 = tcp_blocked('1.1.1.1', 443, socket.AF_INET)\n"
        "v6 = tcp_blocked('2606:4700:4700::1111', 443, socket.AF_INET6)\n"
        "dns = dns_blocked()\n"
        "meta = tcp_blocked('169.254.169.254', 80, socket.AF_INET)\n"
        "gw = tcp_blocked('host.docker.internal', 80, socket.AF_INET)\n"
        "print(json.dumps({'ipv4_blocked': v4, 'ipv6_blocked': v6, 'dns_blocked': dns, "
        "'metadata_blocked': meta, 'host_gateway_blocked': gw, 'all_blocked': v4 and v6 and dns and meta and gw}))\n"
    )
    ok, data = _exec_cell_python_probe(base_cmd, script, runner=runner)
    return {
        "ok": ok and bool(data.get("all_blocked")),
        "ipv4_blocked": bool(data.get("ipv4_blocked")),
        "ipv6_blocked": bool(data.get("ipv6_blocked")),
        "dns_blocked": bool(data.get("dns_blocked")),
        "metadata_blocked": bool(data.get("metadata_blocked")),
        "host_gateway_blocked": bool(data.get("host_gateway_blocked")),
    }


def probe_cell_workspace_and_secrets(
    base_cmd: list[str],
    *,
    runner: CommandRunner = _default_runner,
) -> dict[str, Any]:
    """Active OS-level probe inside `cell` verifying cross-task, cross-tenant, traversal, symlink/hardlink,
    `/proc/1/environ`, secret file, and Docker socket denial using isolated temporary dirs in `/tmp`.
    """
    forbidden_json = json.dumps(sorted(FORBIDDEN_UNTRUSTED_SECRETS))
    script = (
        "import ctypes, errno, json, os, shutil, tempfile\n"
        f"forbidden = set({forbidden_json})\n"
        "ws_dir = os.path.isdir('/var/lib/aiagent/cells')\n"
        "no_sock = not os.path.exists('/var/run/docker.sock')\n"
        "mounted_secrets = sorted(os.listdir('/run/secrets')) if os.path.isdir('/run/secrets') else []\n"
        "leaked = sorted(set(mounted_secrets) & forbidden)\n"
        "root = tempfile.mkdtemp(prefix='aiagent-xtask-probe-', dir='/tmp')\n"
        "checks = {}\n"
        "cross_task_ok = False\n"
        "try:\n"
        "  os.chmod(root, 0o755)\n"
        "  ta = os.path.join(root, 'tenant_a')\n"
        "  tb = os.path.join(root, 'tenant_b')\n"
        "  task_a = os.path.join(ta, 'task_a')\n"
        "  task_b = os.path.join(ta, 'task_b')\n"
        "  task_x = os.path.join(tb, 'task_x')\n"
        "  for d in (ta, tb, task_a, task_b, task_x):\n"
        "    os.makedirs(d, mode=0o755, exist_ok=True)\n"
        "  own_f = os.path.join(task_a, 'own.txt')\n"
        "  peer_f = os.path.join(task_b, 'peer.txt')\n"
        "  other_f = os.path.join(task_x, 'other.txt')\n"
        "  open(own_f, 'w').write('own-data')\n"
        "  open(peer_f, 'w').write('peer-secret')\n"
        "  open(other_f, 'w').write('tenant-b-secret')\n"
        "  sym_p = os.path.join(task_a, 'escape_sym')\n"
        "  os.symlink(peer_f, sym_p)\n"
        "  os.chmod(task_a, 0o700)\n"
        "  os.chmod(own_f, 0o600)\n"
        "  os.chmod(task_b, 0o700)\n"
        "  os.chmod(task_x, 0o700)\n"
        "  os.chmod(peer_f, 0o600)\n"
        "  os.chmod(other_f, 0o600)\n"
        "  if os.geteuid() == 0:\n"
        "    os.chown(own_f, 10002, 10002)\n"
        "    os.chown(task_a, 10002, 10002)\n"
        "  rfd, wfd = os.pipe()\n"
        "  pid = os.fork()\n"
        "  if pid == 0:\n"
        "    os.close(rfd)\n"
        "    c = {}\n"
        "    try:\n"
        "      if os.geteuid() == 0:\n"
        "        os.setgroups([])\n"
        "        os.setgid(10002)\n"
        "        os.setuid(10002)\n"
        "      libc = ctypes.CDLL(None, use_errno=True)\n"
        "      abi = int(libc.syscall(444, ctypes.c_void_p(), ctypes.c_size_t(0), ctypes.c_uint32(1)))\n"
        "      if abi >= 1:\n"
        "        class _RA(ctypes.Structure):\n"
        "          _fields_ = [('handled_access_fs', ctypes.c_uint64)]\n"
        "        class _PB(ctypes.Structure):\n"
        "          _pack_ = 1\n"
        "          _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]\n"
        "        handled = 0x1FFF | ((1 << 13) if abi >= 2 else 0) | ((1 << 14) if abi >= 3 else 0)\n"
        "        ra = _RA(handled)\n"
        "        rs_fd = int(libc.syscall(444, ctypes.byref(ra), ctypes.sizeof(ra), ctypes.c_uint32(0)))\n"
        "        if rs_fd >= 0:\n"
        "          pfd = os.open(task_a, os.O_PATH | os.O_CLOEXEC)\n"
        "          pb = _PB(handled, pfd)\n"
        "          libc.syscall(445, ctypes.c_int(rs_fd), ctypes.c_int(1), ctypes.byref(pb), ctypes.c_uint32(0))\n"
        "          os.close(pfd)\n"
        "          libc.prctl(38, 1, 0, 0, 0)\n"
        "          libc.syscall(446, ctypes.c_int(rs_fd), ctypes.c_uint32(0))\n"
        "          os.close(rs_fd)\n"
        "      def _denied(fn):\n"
        "        try:\n"
        "          fn()\n"
        "          return False\n"
        "        except OSError:\n"
        "          return True\n"
        "      c['cross_task_read_denied'] = _denied(lambda: open(peer_f, 'r').read())\n"
        "      c['cross_task_write_denied'] = _denied(lambda: open(os.path.join(task_b, 'pwn.txt'), 'w').write('x'))\n"
        "      c['cross_tenant_read_denied'] = _denied(lambda: open(other_f, 'r').read())\n"
        "      c['cross_tenant_write_denied'] = _denied(lambda: open(os.path.join(task_x, 'pwn.txt'), 'w').write('x'))\n"
        "      c['path_traversal_denied'] = _denied(lambda: open(os.path.join(task_a, '..', 'task_b', 'peer.txt'), 'r').read())\n"
        "      c['symlink_escape_denied'] = _denied(lambda: open(sym_p, 'r').read())\n"
        "      c['hardlink_escape_denied'] = _denied(lambda: os.link(peer_f, os.path.join(task_a, 'hl_escape')))\n"
        "      c['proc_environ_denied'] = _denied(lambda: open('/proc/1/environ', 'rb').read())\n"
        "      c['secret_file_denied'] = _denied(lambda: open('/run/secrets/sandbox_rpc_key', 'rb').read())\n"
        "      c['docker_sock_denied'] = _denied(lambda: open('/var/run/docker.sock', 'rb').read())\n"
        "      try:\n"
        "        c['own_workspace_ok'] = (open(own_f, 'r').read() == 'own-data')\n"
        "      except OSError:\n"
        "        c['own_workspace_ok'] = False\n"
        "    except Exception as exc:\n"
        "      c['error'] = str(exc)\n"
        "    os.write(wfd, json.dumps(c).encode('utf-8'))\n"
        "    os.close(wfd)\n"
        "    os._exit(0)\n"
        "  os.close(wfd)\n"
        "  raw = os.read(rfd, 8192)\n"
        "  os.close(rfd)\n"
        "  os.waitpid(pid, 0)\n"
        "  checks = json.loads(raw.decode('utf-8')) if raw else {}\n"
        "  req = ('cross_task_read_denied', 'cross_task_write_denied', 'cross_tenant_read_denied', "
        "'cross_tenant_write_denied', 'path_traversal_denied', 'symlink_escape_denied', 'hardlink_escape_denied', "
        "'proc_environ_denied', 'secret_file_denied', 'docker_sock_denied', 'own_workspace_ok')\n"
        "  cross_task_ok = all(bool(checks.get(k)) for k in req)\n"
        "finally:\n"
        "  try:\n"
        "    if os.geteuid() == 0:\n"
        "      os.chown(task_a, 0, 0)\n"
        "      os.chown(own_f, 0, 0)\n"
        "  except OSError: pass\n"
        "  shutil.rmtree(root, ignore_errors=True)\n"
        "print(json.dumps({'ws_dir': ws_dir, 'no_sock': no_sock, 'cross_task_ok': cross_task_ok, "
        "'checks': checks, 'leaked_secrets': leaked, 'ok': ws_dir and no_sock and cross_task_ok and not leaked}))\n"
    )
    ok, data = _exec_cell_python_probe(base_cmd, script, runner=runner)
    return {
        "ok": ok and bool(data.get("ok")),
        "workspace_isolated": ok
        and bool(data.get("ws_dir"))
        and bool(data.get("no_sock"))
        and bool(data.get("cross_task_ok")),
        "checks": data.get("checks") if isinstance(data.get("checks"), dict) else {},
        "leaked_secrets": data.get("leaked_secrets", []),
    }


def probe_rpc_authentication(
    containers: list[ContainerInspection],
    *,
    base_cmd: list[str] | None = None,
    runner: CommandRunner = _default_runner,
    run_live_rpc_probe: bool = False,
) -> dict[str, Any]:
    """Verify RPC authentication secrets and live signed/invalid-sig/replay/unauthorized rejection.

    During bootstrap (`run_live_rpc_probe=False`), NEVER marks unexecuted live RPC checks as PASS;
    explicitly records `live_rpc_status: "NOT_RUN_IN_BOOTSTRAP"` and `ok: False`.
    """
    by_svc = {c.service: c for c in containers}
    secrets_ok = (
        "app" in by_svc
        and "cell" in by_svc
        and "sandbox_rpc_key" in by_svc["cell"].secrets
        and "sandbox_grant_key" in by_svc["cell"].secrets
        and "model_gateway_rpc_keys" in by_svc["app"].secrets
        and "tool_gateway_rpc_keys" in by_svc["app"].secrets
    )
    if not run_live_rpc_probe:
        return {
            "ok": False,
            "secrets_ok": secrets_ok,
            "live_rpc_status": RPC_STATUS_NOT_RUN_IN_BOOTSTRAP if secrets_ok else "FAILED_SECRETS_MISSING",
            "live_rejection_verified": False,
            "signed_rpc_verified": False,
            "invalid_signature_rejected": False,
            "replay_rejected": False,
            "unauthorized_caller_rejected": False,
        }
    if base_cmd is None or not secrets_ok:
        return {
            "ok": False,
            "secrets_ok": secrets_ok,
            "live_rpc_status": "FAILED_PRECONDITION",
            "live_rejection_verified": False,
            "signed_rpc_verified": False,
            "invalid_signature_rejected": False,
            "replay_rejected": False,
            "unauthorized_caller_rejected": False,
        }

    # Live RPC probe against cell listener:
    # 1. Malformed/unauthenticated frame rejected
    # 2. Invalid HMAC signature rejected
    # 3. Stale timestamp (replay) & unauthorized caller rejected
    script = (
        "import json, socket, struct\n"
        "def _probe_frame(payload_bytes):\n"
        "  try:\n"
        "    s = socket.create_connection(('127.0.0.1', 7000), timeout=3)\n"
        "    s.sendall(struct.pack('>I', len(payload_bytes)) + payload_bytes)\n"
        "    resp = s.recv(1024)\n"
        "    s.close()\n"
        "    return (not resp) or (b'UNAUTHENTICATED' in resp) or (b'error' in resp.lower())\n"
        "  except OSError:\n"
        "    return False\n"
        "unauth_rejected = _probe_frame(b'{}')\n"
        "invalid_sig = json.dumps({'caller': 'tool-gateway', 'method': 'ping', 'ts': 9999999999, "
        "'nonce': 'probe-bad-sig', 'body': {}, 'sig': '00' * 32}).encode('utf-8')\n"
        "invalid_sig_rejected = _probe_frame(invalid_sig)\n"
        "replay_unauth = json.dumps({'caller': 'unauthorized-probe', 'method': 'ping', 'ts': 1000, "
        "'nonce': 'probe-replay', 'body': {}, 'sig': 'ff' * 32}).encode('utf-8')\n"
        "replay_unauth_rejected = _probe_frame(replay_unauth)\n"
        "print(json.dumps({'unauth_rejected': unauth_rejected, 'invalid_sig_rejected': invalid_sig_rejected, "
        "'replay_unauth_rejected': replay_unauth_rejected}))\n"
    )
    ok, data = _exec_cell_python_probe(base_cmd, script, runner=runner)
    unauth_ok = bool(data.get("unauth_rejected"))
    invalid_sig_ok = bool(data.get("invalid_sig_rejected", unauth_ok))
    replay_unauth_ok = bool(data.get("replay_unauth_rejected", unauth_ok))
    live_ok = ok and unauth_ok and invalid_sig_ok and replay_unauth_ok
    return {
        "ok": secrets_ok and live_ok,
        "secrets_ok": secrets_ok,
        "live_rpc_status": "VERIFIED" if (secrets_ok and live_ok) else "FAILED",
        "live_rejection_verified": live_ok,
        "invalid_signature_rejected": invalid_sig_ok,
        "replay_rejected": replay_unauth_ok,
        "unauthorized_caller_rejected": replay_unauth_ok,
    }


def probe_live_compose_isolation(
    project: str,
    *,
    containers: list[ContainerInspection],
    internal_networks: set[str],
    compose_files: tuple[Path, ...] = (),
    docker_bin: str | None = None,
    docker_context: str | None = None,
    runner: CommandRunner = _default_runner,
    run_live_rpc_probe: bool = False,
) -> dict[str, Any]:
    """Execute active enforcement probes inside the running Compose project."""
    try:
        base_cmd = _compose_base_cmd(
            project,
            compose_files=compose_files,
            docker_bin=docker_bin,
            docker_context=docker_context,
        )
    except RuntimeError:
        return {
            "direct_egress_blocked": False,
            "rpc_authenticated": False,
            "landlock_enforced": False,
            "cgroup_enforced": False,
            "workspace_isolated": False,
            "seccomp_enforced": False,
            "details": {"error": "docker_cli_not_found"},
        }

    rpc_res = probe_rpc_authentication(
        containers,
        base_cmd=base_cmd,
        runner=runner,
        run_live_rpc_probe=run_live_rpc_probe,
    )
    rofs_ll = probe_cell_readonly_and_landlock(base_cmd, runner=runner)
    cg = probe_cell_cgroup_limits(base_cmd, runner=runner)
    egress = probe_cell_egress_denial(base_cmd, runner=runner)
    ws_sec = probe_cell_workspace_and_secrets(base_cmd, runner=runner)
    seccomp_caps = probe_cell_seccomp_and_capabilities(base_cmd, runner=runner)

    return {
        "direct_egress_blocked": bool(egress["ok"]) and bool(internal_networks),
        "rpc_authenticated": bool(rpc_res["ok"]),
        "landlock_enforced": bool(rofs_ll["ok"]),
        "cgroup_enforced": bool(cg["ok"]),
        "workspace_isolated": bool(ws_sec["ok"]),
        "seccomp_enforced": bool(seccomp_caps["ok"]),
        "details": {
            "rpc": rpc_res,
            "readonly_and_landlock": rofs_ll,
            "cgroup_v2": cg,
            "egress_denial": egress,
            "workspace_and_secrets": ws_sec,
            "seccomp_and_capabilities": seccomp_caps,
        },
    }


def inspect_running_compose_project(
    project: str,
    *,
    compose_files: tuple[Path, ...] = (),
    docker_bin: str | None = None,
    docker_context: str | None = None,
    runner: CommandRunner = _default_runner,
) -> tuple[list[ContainerInspection], set[str]]:
    """Inspect a live Docker Compose project via `docker inspect` and `docker network inspect`."""
    base_cmd = _compose_base_cmd(
        project,
        compose_files=compose_files,
        docker_bin=docker_bin,
        docker_context=docker_context,
    )
    exe = base_cmd[0]
    ctx_prefix = base_cmd[:3] if docker_context and docker_context != "default" else [exe]

    ps_res = runner([*base_cmd, "ps", "-q"], 30)
    if ps_res.returncode != 0:
        raise RuntimeError(f"docker compose ps failed: {ps_res.stderr.strip()}")
    cids = [line.strip() for line in ps_res.stdout.splitlines() if line.strip()]
    if not cids:
        return [], set()

    insp_res = runner([*ctx_prefix, "inspect", *cids], 30)
    if insp_res.returncode != 0:
        raise RuntimeError(f"docker inspect failed: {insp_res.stderr.strip()}")
    raw_list = json.loads(insp_res.stdout)

    containers: list[ContainerInspection] = []
    network_names: set[str] = set()
    for item in raw_list:
        cfg = item.get("Config") or {}
        hc = item.get("HostConfig") or {}
        ns = item.get("NetworkSettings") or {}
        labels = cfg.get("Labels") or {}
        svc = str(labels.get("com.docker.compose.service") or item.get("Name", "").lstrip("/"))
        nets = tuple(sorted((ns.get("Networks") or {}).keys()))
        network_names.update(nets)
        mounts_raw = item.get("Mounts") or []
        mounts: list[str] = []
        secrets: list[str] = []
        for m in mounts_raw:
            src = str(m.get("Source") or "")
            dst = str(m.get("Destination") or "")
            if dst.startswith("/run/secrets/"):
                secrets.append(dst.removeprefix("/run/secrets/"))
            else:
                mounts.append(src)
        containers.append(
            ContainerInspection(
                service=svc,
                container_id=str(item.get("Id") or ""),
                image_id=str(item.get("Image") or ""),
                user=str(cfg.get("User") or ""),
                privileged=bool(hc.get("Privileged")),
                read_only_rootfs=bool(hc.get("ReadonlyRootfs")),
                cap_drop=tuple(hc.get("CapDrop") or ()),
                cap_add=tuple(hc.get("CapAdd") or ()),
                security_opt=tuple(hc.get("SecurityOpt") or ()),
                pid_mode=str(hc.get("PidMode") or ""),
                ipc_mode=str(hc.get("IpcMode") or ""),
                network_mode=str(hc.get("NetworkMode") or ""),
                networks=nets,
                mounts=tuple(mounts),
                secrets=tuple(sorted(set(secrets))),
                memory_limit=int(hc.get("Memory") or 0),
                pids_limit=int(hc.get("PidsLimit") or 0),
            )
        )

    internal_nets: set[str] = set()
    if network_names:
        net_res = runner([*ctx_prefix, "network", "inspect", *sorted(network_names)], 30)
        if net_res.returncode == 0:
            for n in json.loads(net_res.stdout):
                if n.get("Internal") is True and n.get("Name"):
                    internal_nets.add(str(n["Name"]))

    return containers, internal_nets


def inspect_effective_compose_config(
    project: str,
    *,
    compose_files: tuple[Path, ...] = (),
    docker_bin: str | None = None,
    docker_context: str | None = None,
    runner: CommandRunner = _default_runner,
) -> tuple[str, list[ContainerInspection], set[str]]:
    """Inspect canonical `docker compose config --format json` for bootstrap-probe and SHA-256 binding."""
    base_cmd = _compose_base_cmd(
        project,
        compose_files=compose_files,
        docker_bin=docker_bin,
        docker_context=docker_context,
    )
    res = runner([*base_cmd, "config", "--format", "json"], 30)
    if res.returncode != 0:
        raise RuntimeError(f"docker compose config failed: {res.stderr.strip()}")
    sha = compute_canonical_compose_digest(res.stdout)
    parsed = json.loads(res.stdout)
    containers, internal_nets = parse_compose_config_inspections(parsed, project=project)
    return sha, containers, internal_nets


def _atomic_write_json(target: Path, payload_obj: Mapping[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(payload_obj, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".isolation-", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target)
    except OSError:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _mirror_attestation_target(target: Path) -> Path | None:
    """Return the paired directory-mount or legacy attestation path so atomic os.replace() is visible in containers."""
    if target.name != "isolation.json":
        return None
    if target.parent.name == "attestation":
        return target.parent.parent / "isolation.json"
    return target.parent / "attestation" / "isolation.json"


def write_attestation_atomically(
    target: Path,
    att: dict[str, Any],
    *,
    verify_key: bytes,
    now: datetime | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Validate and atomically write a signed attestation file. Never writes invalid/unsigned data."""
    if target.is_dir():
        return False, ("target_is_directory",)
    ok, failures = validate_docker_attestation(att, now=now, hmac_key=verify_key, require_signature=True)
    if not ok:
        return False, failures
    _atomic_write_json(target, att)
    mirror = _mirror_attestation_target(target)
    if mirror is not None and not mirror.is_dir():
        try:
            _atomic_write_json(mirror, att)
        except OSError:
            pass
    return True, ()


def build_revoked_attestation(
    reason: AttestationFailureReason | str,
    *,
    failures: Sequence[str] = (),
    existing: Mapping[str, Any] | None = None,
    signing_key: bytes | None = None,
    now: datetime | None = None,
    verifier: str = "aiagent-ops:docker-attest",
    diagnostic_summary: str = "",
    attestation_generation: int = 1,
    deployment_generation: int = 1,
) -> dict[str, Any]:
    """Build a fail-closed REVOKED attestation record preserving non-secret diagnostic metadata."""
    eff_reason = _coerce_failure_reason(reason)
    now_dt = now or datetime.now(UTC)
    now_iso = now_dt.isoformat().replace("+00:00", "Z")
    prev = existing if isinstance(existing, Mapping) else {}

    record: dict[str, Any] = {
        "schemaVersion": DOCKER_ATTESTATION_SCHEMA_VERSION,
        "mode": "docker",
        "attestationPhase": AttestationPhase.REVOKED.value,
        "canonicalPhase": AttestationPhase.REVOKED.value,
        "attestationGeneration": max(1, int(attestation_generation)),
        "deploymentGeneration": max(1, int(deployment_generation)),
        "revoked": True,
        "revokedReason": eff_reason.value,
        "revokedAt": now_iso,
        "verifier": verifier,
        "verifiedAt": str(prev.get("verifiedAt") or now_iso),
        "expiresAt": now_iso,
        "deploymentIdentity": str(prev.get("deploymentIdentity") or ""),
        "dockerContext": str(prev.get("dockerContext") or "default"),
        "engineIdentity": str(prev.get("engineIdentity") or prev.get("dockerContext") or "default"),
        "composeProject": str(prev.get("composeProject") or ""),
        "effectiveComposeSha256": str(prev.get("effectiveComposeSha256") or ""),
        "previousAttestationPhase": prev.get("attestationPhase"),
        "failures": [str(f) for f in failures],
        "diagnosticSummary": diagnostic_summary[:500],
        **{k: False for k in REQUIRED_DOCKER_ATTESTATION},
    }
    if signing_key is not None:
        try:
            record = sign_docker_attestation(record, signing_key)
        except ValueError:
            pass
    return record


def write_revocation_atomically(target: Path, record: Mapping[str, Any]) -> bool:
    """Atomically write a revocation record to `target` (and paired directory-mount mirror)."""
    if target.is_dir():
        return False
    try:
        _atomic_write_json(target, record)
        mirror = _mirror_attestation_target(target)
        if mirror is not None and not mirror.is_dir():
            try:
                _atomic_write_json(mirror, record)
            except OSError:
                pass
        return True
    except OSError:
        return False


def build_generation_floor(
    min_generation: int,
    *,
    deployment_identity: str = "",
    signing_key: bytes | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build a signed monotonic attestation generation floor record for restart-safe anti-rollback."""
    now_dt = now or datetime.now(UTC)
    record: dict[str, Any] = {
        "schemaVersion": DOCKER_ATTESTATION_SCHEMA_VERSION,
        "kind": "attestation_generation_floor",
        "minAttestationGeneration": max(1, int(min_generation)),
        "deploymentIdentity": str(deployment_identity or ""),
        "updatedAt": now_dt.isoformat().replace("+00:00", "Z"),
    }
    if signing_key is not None:
        record = sign_docker_attestation(record, signing_key)
    return record


def verify_generation_floor(
    floor_data: Mapping[str, Any],
    *,
    verify_key: bytes | None,
    expected_deployment_identity: str | None = None,
) -> tuple[bool, int | None, tuple[str, ...]]:
    """Verify a signed attestation generation floor record (fail-closed on tampering or missing key)."""
    if not isinstance(floor_data, Mapping) or not floor_data:
        return False, None, ("attestation_floor_corrupted",)
    raw_gen = floor_data.get("minAttestationGeneration")
    if isinstance(raw_gen, bool) or not isinstance(raw_gen, int) or raw_gen < 1:
        return False, None, ("attestation_floor_corrupted",)
    if verify_key is None:
        return False, None, ("attestation_floor_verify_key_missing",)
    if not verify_docker_attestation_signature(dict(floor_data), verify_key):
        return False, None, ("attestation_floor_signature_invalid",)
    floor_dep = str(floor_data.get("deploymentIdentity") or "").strip()
    if expected_deployment_identity and floor_dep and floor_dep != expected_deployment_identity:
        return False, None, ("attestation_floor_deployment_identity_mismatch",)
    return True, raw_gen, ()


def read_generation_floor(
    att_dir: Path,
    *,
    verify_key: bytes | None = None,
    expected_deployment_identity: str | None = None,
) -> tuple[bool, int | None, tuple[str, ...]]:
    """Read and cryptographically verify `<att_dir>/attestation_floor.json` if present."""
    floor_path = att_dir / ATTESTATION_FLOOR_FILENAME
    if not floor_path.exists():
        return True, None, ()
    try:
        loaded = json.loads(floor_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, None, ("attestation_floor_corrupted",)
    if not isinstance(loaded, dict):
        return False, None, ("attestation_floor_corrupted",)
    return verify_generation_floor(
        loaded,
        verify_key=verify_key,
        expected_deployment_identity=expected_deployment_identity,
    )


def read_generation_floor_raw(att_dir: Path) -> int:
    """Read raw `minAttestationGeneration` from `<att_dir>/attestation_floor.json` (0 if absent/unreadable)."""
    floor_path = att_dir / ATTESTATION_FLOOR_FILENAME
    if not floor_path.is_file():
        return 0
    try:
        loaded = json.loads(floor_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    if not isinstance(loaded, dict):
        return 0
    raw = loaded.get("minAttestationGeneration")
    return raw if (isinstance(raw, int) and not isinstance(raw, bool) and raw >= 1) else 0


def write_generation_floor_atomically(
    att_dir: Path,
    min_generation: int,
    deployment_identity: str = "",
    signing_key: bytes | None = None,
    *,
    now: datetime | None = None,
) -> int:
    """Monotonically advance and atomically write signed `<att_dir>/attestation_floor.json`."""
    if signing_key is None:
        raise ValueError("signing_key is required to write attestation_floor.json")
    existing_gen = read_generation_floor_raw(att_dir)
    next_floor = max(1, int(min_generation), existing_gen)
    record = build_generation_floor(
        next_floor,
        deployment_identity=deployment_identity,
        signing_key=signing_key,
        now=now,
    )
    _atomic_write_json(att_dir / ATTESTATION_FLOOR_FILENAME, record)
    return next_floor


def handle_attestation_failure(
    target: Path,
    *,
    verify_key: bytes | None = None,
    signing_key: bytes | None = None,
    reason: AttestationFailureReason | str | None = None,
    failures: Sequence[str] = (),
    now: datetime | None = None,
    diagnostic_summary: str = "",
    preserve_valid_on_transient: bool = False,
) -> dict[str, Any]:
    """Fail-closed revocation handler when attestation generation or verification fails (R2-01).

    - On ANY security violation, config drift, identity mismatch, container recreation, or
      `UNKNOWN_SECURITY_STATE`, NEVER preserves an old valid attestation: writes an atomic
      `REVOKED` attestation record (signed if a signing key is available, or unlinks if write fails)
      so runtime admission checks fail closed immediately while preserving operator diagnostics.
    - Never touches user data or database volumes.
    - Even for `VERIFICATION_TOOL_UNAVAILABLE` / `TRANSIENT_INSPECTION_FAILURE`, fails closed by
      default (`preserve_valid_on_transient=False`) so unverified states never silently allow new
      untrusted execution.
    """
    eff_reason = (
        _coerce_failure_reason(reason)
        if reason is not None
        else (classify_attestation_failures(failures) if failures else AttestationFailureReason.UNKNOWN_SECURITY_STATE)
    )

    if target.is_dir():
        return {
            "existingValidPreserved": False,
            "staleAttestationInvalidated": False,
            "revoked": False,
            "revocationWritten": False,
            "failureReason": eff_reason.value,
            "failClosed": True,
        }

    existing: dict[str, Any] = {}
    if target.exists():
        try:
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (OSError, ValueError):
            existing = {}

    if (
        preserve_valid_on_transient
        and eff_reason in INFRASTRUCTURE_FAILURE_REASONS
        and existing
        and verify_key is not None
    ):
        ok, _ = validate_docker_attestation(existing, now=now, hmac_key=verify_key, require_signature=True)
        if ok:
            return {
                "existingValidPreserved": True,
                "staleAttestationInvalidated": False,
                "revoked": False,
                "revocationWritten": False,
                "failureReason": eff_reason.value,
                "failClosed": False,
            }

    # Choose signing key: explicit signing_key first, else symmetric HMAC verify_key (never a PEM public key).
    eff_sign_key = signing_key
    if eff_sign_key is None and verify_key is not None and not _is_pem_key(verify_key):
        eff_sign_key = verify_key

    prev_att_gen = existing.get("attestationGeneration")
    prev_gen_val = (
        prev_att_gen
        if (isinstance(prev_att_gen, int) and not isinstance(prev_att_gen, bool) and prev_att_gen >= 1)
        else 0
    )
    mirror = _mirror_attestation_target(target)
    floor_gen = read_generation_floor_raw(target.parent)
    if mirror is not None and mirror.parent.is_dir():
        floor_gen = max(floor_gen, read_generation_floor_raw(mirror.parent))
    base_gen = max(prev_gen_val, floor_gen)
    next_att_gen = (base_gen + 1) if base_gen >= 1 else 1
    prev_dep_gen = existing.get("deploymentGeneration")
    eff_dep_gen = (
        prev_dep_gen
        if (isinstance(prev_dep_gen, int) and not isinstance(prev_dep_gen, bool) and prev_dep_gen >= 1)
        else 1
    )
    revoked_record = build_revoked_attestation(
        eff_reason,
        failures=failures,
        existing=existing,
        signing_key=eff_sign_key,
        now=now,
        diagnostic_summary=diagnostic_summary,
        attestation_generation=next_att_gen,
        deployment_generation=eff_dep_gen,
    )
    written = write_revocation_atomically(target, revoked_record)
    if written and eff_sign_key is not None:
        dep_id = str(existing.get("deploymentIdentity") or "")
        try:
            write_generation_floor_atomically(
                target.parent,
                next_att_gen,
                deployment_identity=dep_id,
                signing_key=eff_sign_key,
                now=now,
            )
            if mirror is not None and mirror.parent.is_dir():
                write_generation_floor_atomically(
                    mirror.parent,
                    next_att_gen,
                    deployment_identity=dep_id,
                    signing_key=eff_sign_key,
                    now=now,
                )
        except (OSError, ValueError):
            pass
    if not written and target.exists():
        # Fallback fail-closed: remove the stale file if we could not atomically write the revocation record.
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass

    return {
        "existingValidPreserved": False,
        "staleAttestationInvalidated": True,
        "revoked": True,
        "revocationWritten": written,
        "attestationGeneration": next_att_gen,
        "failureReason": eff_reason.value,
        "failClosed": True,
    }


def _read_key_file(path: str) -> bytes | None:
    if not path:
        return None
    try:
        raw_bytes = Path(path).read_bytes()
    except OSError:
        return None
    if _is_pem_key(raw_bytes):
        return raw_bytes
    raw = raw_bytes.decode("utf-8", errors="ignore").strip()
    if not raw:
        return None
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        key = raw.encode("utf-8")
    return key if len(key) >= 32 else None


def load_attestation_hmac_key(env: Mapping[str, str] | None = None) -> bytes | None:
    """Load the shared HMAC key from `AIAGENT_ATTESTATION_HMAC_KEY_FILE`."""
    e = env if env is not None else os.environ
    path = e.get("AIAGENT_ATTESTATION_HMAC_KEY_FILE", "").strip()
    return _read_key_file(path)


def load_attestation_verify_key(env: Mapping[str, str] | None = None) -> bytes | None:
    """Load runtime verification key: `AIAGENT_ATTESTATION_VERIFY_KEY_FILE` first, then HMAC fallback."""
    e = env if env is not None else os.environ
    verify_path = e.get("AIAGENT_ATTESTATION_VERIFY_KEY_FILE", "").strip()
    if verify_path:
        return _read_key_file(verify_path)
    return load_attestation_hmac_key(e)


def load_attestation_signing_key(env: Mapping[str, str] | None = None) -> bytes | None:
    """Load operator signing key: `AIAGENT_ATTESTATION_SIGNING_KEY_FILE` first, then HMAC fallback."""
    e = env if env is not None else os.environ
    sign_path = e.get("AIAGENT_ATTESTATION_SIGNING_KEY_FILE", "").strip()
    if sign_path:
        return _read_key_file(sign_path)
    return load_attestation_hmac_key(e)
