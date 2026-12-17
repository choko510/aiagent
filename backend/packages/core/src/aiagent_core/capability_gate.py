"""Unified Production Capability Gate & Fail-Closed Profile Resolution (CAMP-K / R2 & R16-06).

Consolidates production activation contracts for all gated capabilities
(SPEC-GAP-0108, SPEC-GAP-0109, SPEC-GAP-0115) without blanket-unlocking
unimplemented features or regressing already-enabled PR #172/#173/#175/#177
capabilities.

Design invariants (R16-06):
- Never trust a static ``production_ready`` boolean as runtime readiness.
  Every ``live_runtime_gated`` and ``gated_by_contract`` capability evaluates
  live environment flags and live runtime prerequisites (delegating to
  existing subsystem safety gates where applicable).
- ``intentional_safety_gate`` and ``unimplemented_or_pending_campaign``
  capabilities remain strictly fail-closed in ``production`` regardless of
  runtime probes or bare env self-assertions.
- Owning campaign assignments are cross-checked against the canonical
  SPEC-AUDIT-01 baseline (``development-campaigns.md`` / ``findings.json``).
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from aiagent_core import config as _core_config
from aiagent_core.config import PROFILES, ConfigError
from aiagent_core.config import profile as _config_profile
from aiagent_core.docker_attestation import (
    AttestationPhase,
    load_attestation_verify_key,
    normalize_attestation_phase,
    sign_docker_attestation,
    verify_docker_attestation_signature,
)

CapabilityCategory = Literal[
    "live_runtime_gated",
    "gated_by_contract",
    "intentional_safety_gate",
    "unimplemented_or_pending_campaign",
]

RuntimeProbe = Callable[[str, Mapping[str, str]], tuple[bool, str, tuple[str, ...]]]

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


@dataclass(frozen=True, slots=True)
class ActivationContract:
    """Declarative production activation contract for a single capability."""

    feature_id: str
    category: CapabilityCategory
    disabled_reason: str
    required_gates: tuple[str, ...]
    owner_campaign: str
    description: str
    runtime_delegation: str = ""


@dataclass(frozen=True, slots=True)
class CapabilityDecision:
    """Machine-readable admission decision returned by evaluate_capability()."""

    feature_id: str
    allowed: bool
    reason: str
    profile: str
    category: CapabilityCategory
    unmet_gates: tuple[str, ...]
    owner_campaign: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "featureId": self.feature_id,
            "allowed": self.allowed,
            "reason": self.reason,
            "profile": self.profile,
            "category": self.category,
            "unmetGates": list(self.unmet_gates),
            "ownerCampaign": self.owner_campaign,
        }


class CapabilityDeniedError(RuntimeError):
    """Raised by require_capability() / assert_capability_enabled() when admission is denied."""

    def __init__(self, decision: CapabilityDecision, *, http_status: int = 503) -> None:
        self.decision = decision
        self.feature_id = decision.feature_id
        self.reason = decision.reason
        self.profile = decision.profile
        self.unmet_gates = decision.unmet_gates
        self.http_status = http_status
        super().__init__(
            f"capability {decision.feature_id!r} denied in profile {decision.profile!r}: {decision.reason}"
        )


def resolve_effective_profile(
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Fail-closed profile resolver: defaults to 'production' when AIAGENT_PROFILE is unset."""
    if profile is not None:
        p = profile.strip().lower()
        if p not in PROFILES:
            raise ConfigError(f"unknown AIAGENT_PROFILE {profile!r}")
        return p
    return _config_profile(env)


def _effective_env(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return env if env is not None else os.environ


def _has_secret_in_env(env: Mapping[str, str], name: str) -> bool:
    """Check whether a secret env var or its *_FILE counterpart is non-empty without leaking its value."""
    direct = env.get(name, "").strip()
    if direct:
        return True
    file_path = env.get(f"{name}_FILE", "").strip()
    if not file_path:
        return False
    try:
        path = Path(file_path)
        return path.is_file() and bool(path.read_text(encoding="utf-8").strip())
    except OSError:
        return False


def _read_secret_value(env: Mapping[str, str], name: str) -> str:
    direct = env.get(name, "").strip()
    if direct:
        return direct
    file_path = env.get(f"{name}_FILE", "").strip()
    if not file_path:
        return ""
    try:
        path = Path(file_path)
        if not path.is_file():
            return ""
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _evaluate_x_connector_v2_live(
    eff_profile: str,
    env: Mapping[str, str],
    gates_satisfied: Mapping[str, bool] | None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Live runtime probe mirroring X Connector 2.0 fail-closed Vault + Sentinel egress gates (PR #172)."""
    raw_enabled = env.get("AIAGENT_X_CONNECTOR_ENABLED", "").strip().lower()
    if raw_enabled in _FALSY:
        return False, "X_CONNECTOR_V2_DISABLED", ("x_connector_enabled",)
    if eff_profile != "production":
        return True, "ok", ()
    satisfied = gates_satisfied or {}
    unmet: list[str] = []
    vault_ok = bool(satisfied.get("x_vault_key_configured")) or (
        _has_secret_in_env(env, "AIAGENT_CONNECTOR_KEYS") or _has_secret_in_env(env, "AIAGENT_CONNECTOR_KEY")
    )
    if not vault_ok:
        unmet.append("x_vault_key_configured")
    egress_ok = bool(satisfied.get("sentinel_egress_proxy_configured")) or bool(
        env.get("AIAGENT_EGRESS_PROXY", "").strip()
    )
    if not egress_ok:
        unmet.append("sentinel_egress_proxy_configured")
    if unmet:
        return False, "X_CONNECTOR_V2_UNAVAILABLE", tuple(unmet)
    return True, "ok", ()


def _evaluate_kanaria_asr_worker_live(
    eff_profile: str,
    env: Mapping[str, str],
    gates_satisfied: Mapping[str, bool] | None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Live runtime probe mirroring aiagent_multimodal.limits.asr_worker_production_ready() (PR #175)."""
    raw_enabled = env.get("AIAGENT_ASR_ENABLED", "").strip().lower()
    if eff_profile != "production":
        if raw_enabled in _FALSY:
            return False, "KANARIA_ASR_DISABLED", ("asr_enabled",)
        return True, "ok", ()
    satisfied = gates_satisfied or {}
    unmet: list[str] = []
    if not (bool(satisfied.get("asr_enabled")) or raw_enabled in {"1", "true"}):
        unmet.append("asr_enabled")
    if not (
        bool(satisfied.get("asr_worker_mode")) or env.get("AIAGENT_ASR_EXECUTION_MODE", "").strip().lower() == "worker"
    ):
        unmet.append("asr_worker_mode")
    if not (
        bool(satisfied.get("asr_worker_endpoint_configured"))
        or bool(env.get("AIAGENT_ASR_WORKER_ENDPOINT", "").strip())
    ):
        unmet.append("asr_worker_endpoint_configured")
    key_ok = bool(satisfied.get("asr_worker_rpc_key_valid"))
    if not key_ok:
        raw_key = _read_secret_value(env, "AIAGENT_API_ASR_RPC_KEY")
        if raw_key:
            try:
                key_ok = len(bytes.fromhex(raw_key)) >= 32
            except ValueError:
                key_ok = False
    if not key_ok:
        unmet.append("asr_worker_rpc_key_valid")
    if unmet:
        return False, "KANARIA_ASR_UNAVAILABLE", tuple(unmet)
    return True, "ok", ()


def _evaluate_universal_connectivity_live(
    eff_profile: str,
    env: Mapping[str, str],
    gates_satisfied: Mapping[str, bool] | None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Live runtime probe validating edge origin, trusted proxy CIDRs, allowed hosts, and production TLS (PR #177)."""
    satisfied = gates_satisfied or {}
    if not bool(satisfied.get("connectivity_origin_and_proxy_config_valid")):
        try:
            origin = _core_config.public_origin(env)
            _core_config.allowed_hosts(env)
            _core_config.trusted_proxy_cidrs(env)
        except ConfigError:
            return False, "CONNECTIVITY_CONFIG_INVALID", ("connectivity_origin_and_proxy_config_valid",)
    else:
        origin = env.get("AIAGENT_PUBLIC_ORIGIN", "").strip() or None

    if eff_profile == "production" and origin and not bool(satisfied.get("production_tls_origin_valid")):
        parsed = urlsplit(origin)
        host = (parsed.hostname or "").strip().lower()
        if parsed.scheme.lower() != "https" and host not in _LOOPBACK_HOSTS:
            return False, "CONNECTIVITY_TLS_REQUIRED", ("production_tls_origin_valid",)
    return True, "ok", ()


def _evaluate_device_control_live(
    eff_profile: str,
    env: Mapping[str, str],
    gates_satisfied: Mapping[str, bool] | None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Delegate live device control readiness to aiagent_gateways.device_gates.evaluate_device_production_gates()."""
    if gates_satisfied is not None:
        required = CAPABILITY_CONTRACTS["device_control"].required_gates
        unmet = tuple(g for g in required if not gates_satisfied.get(g, False))
        if unmet:
            return False, "DEVICE_PRODUCTION_DISABLED", unmet
        return True, "ok", ()
    try:
        from aiagent_gateways.device_gates import evaluate_device_production_gates

        status = evaluate_device_production_gates(profile=eff_profile, env=env)
        return status.allowed, status.reason, status.remaining_gates
    except ImportError:
        return False, "DEVICE_PRODUCTION_DISABLED", CAPABILITY_CONTRACTS["device_control"].required_gates


def _evaluate_memory_semantic_live(
    eff_profile: str,
    env: Mapping[str, str],
    gates_satisfied: Mapping[str, bool] | None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Delegate live Mem0 semantic memory readiness to aiagent_core.config.semantic_memory_availability_decision()."""
    if gates_satisfied is not None:
        required = CAPABILITY_CONTRACTS["memory_semantic"].required_gates
        unmet = tuple(g for g in required if not gates_satisfied.get(g, False))
        if unmet:
            return False, "MEMORY_SEMANTIC_PRODUCTION_DISABLED", unmet
        return True, "ok", ()
    env_dict = dict(env)
    allowed, reason = _core_config.semantic_memory_availability_decision(profile=eff_profile, env=env_dict)
    if allowed:
        return True, reason, ()
    if reason == "MEMORY_SEMANTIC_PRODUCTION_PRECONDITIONS_UNMET":
        _ok, missing = _core_config.verify_mem0_production_preconditions(env=env_dict)
        return False, reason, missing or ("production_mem0_activation_context",)
    if eff_profile == "production":
        return False, "MEMORY_SEMANTIC_PRODUCTION_DISABLED", ("production_mem0_activation_context",)
    return False, reason, ("memory_semantic_enabled",)


_INVALID_CELL_IDS = frozenset({"", "0", "false", "no", "off", "none", "null", "default", "true", "1"})
_FORBIDDEN_ISOLATION_MODES = frozenset(
    {
        "in_process",
        "inprocess",
        "in_process_dev",
        "none",
        "unisolated",
        "non_isolated",
        "non-isolated",
        "python_i",
        "python_i_only",
        "python_-i",
        "python -i",
        "env_stripping",
        "env_strip_only",
        "subprocess_only",
        "subprocess_python_i",
    }
)


def has_cross_subsystem_worker_identity_collision(env: Mapping[str, str]) -> bool:
    """Return True when artifact-generation and multimodal-parser worker identities collide (R16-C-002)."""
    artgen_id = env.get("AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY", "").strip()
    parser_id = env.get("AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY", "").strip()
    return bool(artgen_id and parser_id and artgen_id == parser_id)


def _parse_attestation_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def _read_attestation_from_env(env: Mapping[str, str], direct_var: str, file_var: str) -> str:
    direct = env.get(direct_var, "").strip()
    if direct:
        return direct
    file_path = env.get(file_var, "").strip()
    if not file_path:
        return ""
    try:
        p = Path(file_path)
        if not p.is_file():
            return ""
        return p.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def issue_worker_isolation_attestation(
    *,
    signing_key: bytes,
    worker_identity: str,
    deployment_identity: str,
    container_id: str,
    runtime_config_digest: str,
    worker_endpoint: str,
    cell_id: str | None = None,
    non_root_uid: int = 10001,
    network_isolated: bool = True,
    read_only_rootfs: bool = True,
    seccomp_enforced: bool = True,
    landlock_enforced: bool = True,
    cpu_limit: float = 2.0,
    memory_limit_mb: int = 512,
    pid_limit: int = 64,
    phase: str = AttestationPhase.FULL_RUNTIME_VERIFIED.value,
    revoked: bool = False,
    isolation_mode: str = "isolated_worker",
    no_new_privileges: bool = True,
    issuer_id: str = "docker-first-attestor",
    attestation_id: str | None = None,
    ttl_seconds: int = 3600,
    now: datetime | None = None,
    issued_at: str | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    """Issue and cryptographically sign a Worker Isolation Attestation payload (R16-01)."""
    now_dt = now or datetime.now(UTC)
    issued_str = issued_at or now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    expires_str = expires_at or (now_dt + timedelta(seconds=ttl_seconds)).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "worker_identity": worker_identity,
        "deployment_identity": deployment_identity,
        "container_id": container_id,
        "cell_id": cell_id if cell_id is not None else container_id,
        "issued_at": issued_str,
        "expires_at": expires_str,
        "runtime_config_digest": runtime_config_digest,
        "non_root_uid": non_root_uid,
        "network_isolated": network_isolated,
        "read_only_rootfs": read_only_rootfs,
        "seccomp_enforced": seccomp_enforced,
        "landlock_enforced": landlock_enforced,
        "cpu_limit": cpu_limit,
        "memory_limit_mb": memory_limit_mb,
        "pid_limit": pid_limit,
        "worker_endpoint": worker_endpoint,
        "phase": phase,
        "revoked": revoked,
        "isolation_mode": isolation_mode,
        "no_new_privileges": bool(no_new_privileges),
        "issuer_id": issuer_id,
        "attestation_id": attestation_id or f"att:{worker_identity}:{container_id}:{issued_str}",
    }
    return sign_docker_attestation(payload, signing_key)


def verify_isolated_worker_attestation(
    raw: str | Mapping[str, Any] | None,
    *,
    verify_key: bytes | None = None,
    env: Mapping[str, str] | None = None,
    now: datetime | None = None,
    expected_worker_identity: str | None = None,
    expected_deployment_identity: str | None = None,
    expected_runtime_config_digest: str | None = None,
    expected_worker_endpoint: str | None = None,
    trusted_issuers: frozenset[str] | tuple[str, ...] | None = None,
    revocation_checker: Callable[[str], bool] | None = None,
    require_bindings: bool = True,
) -> tuple[bool, tuple[str, ...]]:
    """Cryptographically verify a signed Worker Isolation Attestation (R16-01 / SPEC-GAP-0066).

    Strictly rejects bare env self-assertions, arbitrary key=value strings, unsigned JSON,
    forged signatures, expired/revoked attestations, cross-worker reuse, config drift,
    non-isolated executors, and python -I / env-stripping-only claims. Fails closed when
    the verification key or attestation is missing or invalid.
    """
    eff_env = _effective_env(env)
    parsed: dict[str, Any]
    if isinstance(raw, Mapping):
        parsed = dict(raw)
    else:
        text = (raw or "").strip()
        if not text or text.lower() in _TRUTHY or text.lower() in _FALSY:
            return False, ("attestation_missing",)
        if not text.startswith("{"):
            return False, ("invalid_attestation_format",)
        try:
            loaded = json.loads(text)
        except (ValueError, TypeError):
            return False, ("invalid_attestation_format",)
        if not isinstance(loaded, dict) or not loaded:
            return False, ("invalid_attestation_format",)
        parsed = loaded

    eff_key = verify_key if verify_key is not None else load_attestation_verify_key(eff_env)
    if eff_key is None:
        return False, ("verify_key_missing",)

    unmet: list[str] = []

    raw_sig = parsed.get("signature")
    if (
        not isinstance(raw_sig, str)
        or not (raw_sig.startswith("hmac-sha256:") or raw_sig.startswith("ed25519:"))
        or not verify_docker_attestation_signature(parsed, eff_key)
    ):
        unmet.append("invalid_signature")

    def _get(snake: str, camel: str | None = None) -> Any:
        if snake in parsed:
            return parsed[snake]
        if camel is not None and camel in parsed:
            return parsed[camel]
        return None

    raw_phase = _get("phase", "attestationPhase")
    canonical_phase = normalize_attestation_phase(raw_phase) if isinstance(raw_phase, str) else None

    revoked_val = _get("revoked")
    if revoked_val is True or canonical_phase == AttestationPhase.REVOKED:
        unmet.append("attestation_revoked")
    elif revoked_val is not False:
        unmet.append("revoked_flag_missing")

    if canonical_phase != AttestationPhase.FULL_RUNTIME_VERIFIED:
        unmet.append("phase_not_full_runtime_verified")

    now_dt = now or datetime.now(UTC)
    issued_dt = _parse_attestation_iso_utc(_get("issued_at", "issuedAt"))
    if issued_dt is None or issued_dt > now_dt + timedelta(seconds=300):
        unmet.append("issued_at_invalid")

    expires_dt = _parse_attestation_iso_utc(_get("expires_at", "expiresAt"))
    if expires_dt is None:
        unmet.append("expires_at_invalid")
    elif expires_dt <= now_dt:
        unmet.append("attestation_expired")
    elif issued_dt is not None and expires_dt <= issued_dt:
        unmet.append("expires_at_invalid")

    def _valid_id(val: Any) -> str:
        if not isinstance(val, str):
            return ""
        s = val.strip()
        return "" if (not s or s.lower() in _INVALID_CELL_IDS) else s

    worker_identity = _valid_id(_get("worker_identity", "workerIdentity"))
    if not worker_identity:
        unmet.append("worker_identity_missing")

    deployment_identity = _valid_id(_get("deployment_identity", "deploymentIdentity"))
    if not deployment_identity:
        unmet.append("deployment_identity_missing")

    container_id = _valid_id(_get("container_id", "containerId"))
    cell_id = _valid_id(_get("cell_id", "cellId"))
    if not container_id and not cell_id:
        unmet.append("container_or_cell_id_missing")

    raw_digest = _get("runtime_config_digest", "runtimeConfigDigest")
    runtime_config_digest = (
        raw_digest.strip()
        if isinstance(raw_digest, str)
        and len(raw_digest.strip()) >= 16
        and not any(c.isspace() for c in raw_digest.strip())
        else ""
    )
    if not runtime_config_digest:
        unmet.append("runtime_config_digest_missing")

    worker_endpoint = _valid_id(_get("worker_endpoint", "workerEndpoint"))
    if not worker_endpoint:
        unmet.append("worker_endpoint_missing")

    non_root_uid = _get("non_root_uid", "nonRootUid")
    if isinstance(non_root_uid, bool) or not isinstance(non_root_uid, int) or non_root_uid <= 0:
        unmet.append("non_root_uid_invalid")

    if _get("network_isolated", "networkIsolated") is not True:
        unmet.append("network_not_isolated")

    if _get("read_only_rootfs", "readOnlyRootfs") is not True:
        unmet.append("rootfs_not_read_only")

    seccomp_ok = _get("seccomp_enforced", "seccompEnforced") is True
    landlock_ok = _get("landlock_enforced", "landlockEnforced") is True
    if not (seccomp_ok or landlock_ok):
        unmet.append("kernel_confinement_missing")

    cpu_limit = _get("cpu_limit", "cpuLimit")
    if isinstance(cpu_limit, bool) or not isinstance(cpu_limit, (int, float)) or cpu_limit <= 0:
        unmet.append("cpu_limit_invalid")

    memory_limit_mb = _get("memory_limit_mb", "memoryLimitMb")
    if isinstance(memory_limit_mb, bool) or not isinstance(memory_limit_mb, (int, float)) or memory_limit_mb <= 0:
        unmet.append("memory_limit_mb_invalid")

    pid_limit = _get("pid_limit", "pidLimit")
    if isinstance(pid_limit, bool) or not isinstance(pid_limit, int) or pid_limit <= 0:
        unmet.append("pid_limit_invalid")

    for mode_key in ("isolation_mode", "isolationMode", "executor_type", "executorType", "sandbox_mode", "sandboxMode"):
        raw_mode = parsed.get(mode_key)
        if isinstance(raw_mode, str) and raw_mode.strip().lower() in _FORBIDDEN_ISOLATION_MODES:
            unmet.append("non_isolated_executor_rejected")
            break
    if parsed.get("isolated") is False and "non_isolated_executor_rejected" not in unmet:
        unmet.append("non_isolated_executor_rejected")

    eff_expected_worker = (expected_worker_identity or "").strip()
    eff_expected_dep = (expected_deployment_identity or "").strip()
    if not eff_expected_dep:
        eff_expected_dep = eff_env.get("AIAGENT_DEPLOYMENT_IDENTITY", "").strip()
    eff_expected_digest = (expected_runtime_config_digest or "").strip()

    if require_bindings:
        if not eff_expected_worker:
            unmet.append("expected_worker_identity_missing")
        if not eff_expected_dep:
            unmet.append("expected_deployment_identity_missing")
        if not eff_expected_digest:
            unmet.append("expected_runtime_config_digest_missing")

    if eff_expected_worker and worker_identity and worker_identity != eff_expected_worker:
        unmet.append("worker_identity_mismatch")
    if eff_expected_dep and deployment_identity and deployment_identity != eff_expected_dep:
        unmet.append("deployment_identity_mismatch")
    if eff_expected_digest and runtime_config_digest and runtime_config_digest != eff_expected_digest:
        unmet.append("runtime_config_digest_drift")

    eff_expected_ep = (expected_worker_endpoint or "").strip()
    if eff_expected_ep and worker_endpoint and worker_endpoint != eff_expected_ep:
        unmet.append("worker_endpoint_mismatch")

    nnp_val = _get("no_new_privileges", "noNewPrivileges")
    if nnp_val is not True:
        unmet.append("no_new_privileges_disabled")

    issuer_val = _get("issuer_id", "issuerId")
    env_issuers_raw = eff_env.get("AIAGENT_ATTESTATION_TRUSTED_ISSUERS", "").strip()
    if trusted_issuers is not None:
        eff_trusted_issuers = frozenset(s.strip() for s in trusted_issuers if s.strip())
    elif env_issuers_raw:
        eff_trusted_issuers = frozenset(s.strip() for s in env_issuers_raw.split(",") if s.strip())
    else:
        eff_trusted_issuers = frozenset({"docker-first-attestor"})
    if not isinstance(issuer_val, str) or not issuer_val.strip() or issuer_val.strip() not in eff_trusted_issuers:
        unmet.append("untrusted_issuer")

    if has_cross_subsystem_worker_identity_collision(eff_env):
        unmet.append("cross_subsystem_worker_identity_collision")

    att_id = _valid_id(_get("attestation_id", "attestationId"))
    revoked_env = {s.strip() for s in eff_env.get("AIAGENT_REVOKED_ATTESTATION_IDS", "").split(",") if s.strip()}
    candidates = [x for x in (att_id, container_id, worker_identity) if x]
    if any(c in revoked_env for c in candidates) and "attestation_revoked" not in unmet:
        unmet.append("attestation_revoked")
    if (
        revocation_checker is not None
        and any(revocation_checker(c) for c in candidates)
        and "attestation_revoked" not in unmet
    ):
        unmet.append("attestation_revoked")

    if unmet:
        return False, tuple(unmet)
    return True, ()


def _evaluate_artifact_generation_live(
    eff_profile: str,
    env: Mapping[str, str],
    gates_satisfied: Mapping[str, bool] | None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Live runtime probe mirroring aiagent_artifact_generation.contracts.artgen_availability_decision()."""
    enabled = env.get("AIAGENT_ARTIFACT_GEN_ENABLED", "0").strip().lower() in _TRUTHY
    if eff_profile != "production":
        if not enabled:
            return False, "ARTGEN_DISABLED", ("artifact_gen_enabled",)
        return True, "OK", ()
    if gates_satisfied is not None:
        required = CAPABILITY_CONTRACTS["artifact_generation"].required_gates
        unmet = tuple(g for g in required if not gates_satisfied.get(g, False))
        if unmet:
            return False, "ARTGEN_PRODUCTION_DISABLED", unmet
        return True, "OK_ISOLATED_WORKER", ()
    unmet_live: list[str] = []
    if not enabled:
        unmet_live.append("artifact_gen_enabled")
    isolated_flag = env.get("AIAGENT_ARTIFACT_GEN_ISOLATED_WORKER", "").strip().lower() in _TRUTHY
    raw_att = _read_attestation_from_env(
        env,
        "AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION",
        "AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION_FILE",
    )
    if has_cross_subsystem_worker_identity_collision(env):
        attested_ok = False
    else:
        attested_ok, _attested_unmet = verify_isolated_worker_attestation(
            raw_att,
            env=env,
            expected_worker_identity=env.get("AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY", "").strip() or None,
            expected_deployment_identity=env.get("AIAGENT_DEPLOYMENT_IDENTITY", "").strip() or None,
            expected_runtime_config_digest=env.get("AIAGENT_ARTIFACT_GEN_RUNTIME_CONFIG_DIGEST", "").strip() or None,
            require_bindings=True,
        )
    if not (isolated_flag and attested_ok):
        unmet_live.append("isolated_worker_attested")
    if unmet_live:
        return False, "ARTGEN_PRODUCTION_DISABLED", tuple(unmet_live)
    return True, "OK_ISOLATED_WORKER", ()


def _evaluate_multimodal_general_live(
    eff_profile: str,
    env: Mapping[str, str],
    gates_satisfied: Mapping[str, bool] | None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Live runtime probe mirroring aiagent_multimodal.limits.mmi_availability_decision()."""
    tool_raw = env.get("AIAGENT_MULTIMODAL_TOOL_ENABLED")
    if tool_raw is not None and tool_raw.strip() != "1":
        return False, "MMI_TOOL_DISABLED", ("multimodal_tool_enabled",)
    if eff_profile != "production":
        return True, "OK", ()
    if gates_satisfied is not None:
        required = CAPABILITY_CONTRACTS["multimodal_general"].required_gates
        unmet = tuple(g for g in required if not gates_satisfied.get(g, False))
        if unmet:
            return False, "MMI_PRODUCTION_DISABLED", unmet
        return True, "ok", ()
    isolated_parser = env.get("AIAGENT_MULTIMODAL_ISOLATED_PARSER", "").strip().lower() in _TRUTHY
    raw_att = _read_attestation_from_env(
        env,
        "AIAGENT_MULTIMODAL_PARSER_ATTESTATION",
        "AIAGENT_MULTIMODAL_PARSER_ATTESTATION_FILE",
    )
    if has_cross_subsystem_worker_identity_collision(env):
        parser_attested = False
    else:
        parser_attested, _parser_unmet = verify_isolated_worker_attestation(
            raw_att,
            env=env,
            expected_worker_identity=env.get("AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY", "").strip() or None,
            expected_deployment_identity=env.get("AIAGENT_DEPLOYMENT_IDENTITY", "").strip() or None,
            expected_runtime_config_digest=env.get("AIAGENT_MULTIMODAL_PARSER_RUNTIME_CONFIG_DIGEST", "").strip()
            or None,
            require_bindings=True,
        )
    if isolated_parser and parser_attested:
        return True, "OK_ISOLATED_PARSER", ()
    asr_ok, _asr_reason, _asr_unmet = _evaluate_kanaria_asr_worker_live(eff_profile, env, None)
    if asr_ok:
        return True, "OK_ASR_WORKER_ONLY", ()
    return False, "MMI_PRODUCTION_DISABLED", ("isolated_parser_sandbox_or_asr_worker_rpc",)


def _evaluate_browser_live_observe_live(
    eff_profile: str,
    env: Mapping[str, str],
    gates_satisfied: Mapping[str, bool] | None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Delegate live Browser Live Observation readiness to aiagent_browser.live_observe (CAMP-D R9/R13)."""
    if gates_satisfied is not None:
        required = CAPABILITY_CONTRACTS["browser_live_observe"].required_gates
        unmet = tuple(g for g in required if not gates_satisfied.get(g, False))
        if unmet:
            return False, "BROWSER_LIVE_OBSERVE_PRODUCTION_DISABLED", unmet
        return True, "ok", ()
    try:
        from aiagent_browser.live_observe import evaluate_browser_live_observe_production_gates

        return evaluate_browser_live_observe_production_gates(env=env)
    except ImportError:
        return (
            False,
            "BROWSER_LIVE_OBSERVE_PRODUCTION_DISABLED",
            CAPABILITY_CONTRACTS["browser_live_observe"].required_gates,
        )


def _evaluate_web_extraction_live(
    eff_profile: str,
    env: Mapping[str, str],
    gates_satisfied: Mapping[str, bool] | None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Delegate live Web Extraction readiness to aiagent_web_extraction.service (CAMP-D R12/R13)."""
    if gates_satisfied is not None:
        required = CAPABILITY_CONTRACTS["web_extraction"].required_gates
        unmet = tuple(g for g in required if not gates_satisfied.get(g, False))
        if unmet:
            return False, "WEB_EXTRACTION_PRODUCTION_DISABLED", unmet
        return True, "ok", ()
    try:
        from aiagent_web_extraction.service import evaluate_web_extraction_production_gates

        return evaluate_web_extraction_production_gates(env=env)
    except ImportError:
        return (
            False,
            "WEB_EXTRACTION_PRODUCTION_DISABLED",
            CAPABILITY_CONTRACTS["web_extraction"].required_gates,
        )


CAPABILITY_CONTRACTS: dict[str, ActivationContract] = {
    # --- Intentional permanent safety gates in production ---
    "fake_embedding": ActivationContract(
        feature_id="fake_embedding",
        category="intentional_safety_gate",
        disabled_reason="FAKE_EMBEDDING_PRODUCTION_DISABLED",
        required_gates=("non_production_profile",),
        owner_campaign="CAMP-K",
        description="Deterministic fake embedding provider is forbidden in production.",
        runtime_delegation="aiagent_gateways.model_gateway + aiagent_gateways.memory_indexer",
    ),
    "fault_injection": ActivationContract(
        feature_id="fault_injection",
        category="intentional_safety_gate",
        disabled_reason="FAULT_INJECTION_PRODUCTION_DISABLED",
        required_gates=("test_profile_only",),
        owner_campaign="CAMP-K",
        description="AIAGENT_FAULT process termination is restricted strictly to AIAGENT_PROFILE=test.",
        runtime_delegation="aiagent_core.fault_injection.maybe_fault + validate_fault_injection_config",
    ),
    "memory_autosave": ActivationContract(
        feature_id="memory_autosave",
        category="intentional_safety_gate",
        disabled_reason="MEMORY_AUTOSAVE_PRODUCTION_DISABLED",
        required_gates=("explicit_consent_and_privacy_contract",),
        owner_campaign="CAMP-B",
        description="Unconsented background memory autosave remains gated in production (SPEC-AUDIT-01: CAMP-B).",
        runtime_delegation="aiagent_core.config.semantic_autosave_availability_decision",
    ),
    # --- Gated by explicit production activation contracts (live runtime evaluated) ---
    "device_control": ActivationContract(
        feature_id="device_control",
        category="gated_by_contract",
        disabled_reason="DEVICE_PRODUCTION_DISABLED",
        required_gates=("device_enabled", "device_production_gates_met", "device_gateway_wired"),
        owner_campaign="CAMP-J",
        description="Native device execution gated by evaluate_device_production_gates() (PR #173/#177; SPEC-AUDIT-01: CAMP-J).",
        runtime_delegation="aiagent_gateways.device_gates.evaluate_device_production_gates",
    ),
    "memory_semantic": ActivationContract(
        feature_id="memory_semantic",
        category="gated_by_contract",
        disabled_reason="MEMORY_SEMANTIC_PRODUCTION_DISABLED",
        required_gates=("production_mem0_activation_context",),
        owner_campaign="CAMP-B",
        description="Semantic Mem0 memory requires live opt-in + 16 server preconditions (SPEC-AUDIT-01: CAMP-B).",
        runtime_delegation="aiagent_core.config.semantic_memory_availability_decision + aiagent_memory.managed_mem0.evaluate_conditional_production_activation",
    ),
    "multimodal_general": ActivationContract(
        feature_id="multimodal_general",
        category="gated_by_contract",
        disabled_reason="MMI_PRODUCTION_DISABLED",
        required_gates=("isolated_parser_sandbox_or_asr_worker_rpc",),
        owner_campaign="CAMP-G",
        description="General MMI parsing gated; Kanaria audio/video ASR worker RPC enabled via PR #175 (SPEC-AUDIT-01: CAMP-G).",
        runtime_delegation="aiagent_multimodal.limits.mmi_availability_decision",
    ),
    # --- Shipped subsystems from merged PRs (evaluated live against runtime prerequisites, never static True) ---
    "x_connector_v2": ActivationContract(
        feature_id="x_connector_v2",
        category="live_runtime_gated",
        disabled_reason="X_CONNECTOR_V2_UNAVAILABLE",
        required_gates=("x_vault_key_configured", "sentinel_egress_proxy_configured"),
        owner_campaign="CAMP-H",
        description="X Connector 2.0 / TwiFork / Sentinel authority (PR #172; SPEC-AUDIT-01: CAMP-H).",
        runtime_delegation="aiagent_connectors.x_v2.composition.resolve_x_vault_crypto + SentinelEgressPolicy",
    ),
    "kanaria_asr_worker": ActivationContract(
        feature_id="kanaria_asr_worker",
        category="live_runtime_gated",
        disabled_reason="KANARIA_ASR_UNAVAILABLE",
        required_gates=(
            "asr_enabled",
            "asr_worker_mode",
            "asr_worker_endpoint_configured",
            "asr_worker_rpc_key_valid",
        ),
        owner_campaign="CAMP-G",
        description="Kanaria ASR / audio-video worker RPC & low-memory control (PR #175; SPEC-AUDIT-01: CAMP-G).",
        runtime_delegation="aiagent_multimodal.limits.asr_worker_production_ready",
    ),
    "universal_connectivity": ActivationContract(
        feature_id="universal_connectivity",
        category="live_runtime_gated",
        disabled_reason="CONNECTIVITY_UNAVAILABLE",
        required_gates=("connectivity_origin_and_proxy_config_valid", "production_tls_origin_valid"),
        owner_campaign="CAMP-J",
        description="Universal Connectivity / Device Gateway / Remote Access TLS (PR #177; SPEC-AUDIT-01: CAMP-J).",
        runtime_delegation="aiagent_core.config.{public_origin,allowed_hosts,trusted_proxy_cidrs} + aiagent_api.connectivity",
    ),
    # --- Unimplemented or pending domain campaigns (MUST remain closed in production) ---
    "artifact_generation": ActivationContract(
        feature_id="artifact_generation",
        category="gated_by_contract",
        disabled_reason="ARTGEN_PRODUCTION_DISABLED",
        required_gates=("artifact_gen_enabled", "isolated_worker_attested"),
        owner_campaign="CAMP-G",
        description="Artifact generation requires AIAGENT_ARTIFACT_GEN_ENABLED=1 and attested non-root/no-network/resource-bounded isolated worker confinement in production (CAMP-G / SPEC-GAP-0066).",
        runtime_delegation="aiagent_artifact_generation.contracts.artgen_availability_decision",
    ),
    "browser_live_observe": ActivationContract(
        feature_id="browser_live_observe",
        category="gated_by_contract",
        disabled_reason="BROWSER_LIVE_OBSERVE_PRODUCTION_DISABLED",
        required_gates=(
            "live_observe_enabled",
            "browser_sandbox_enforced",
            "egress_proxy_configured",
            "tool_gateway_rpc_key_valid",
            "allowed_origins_configured",
        ),
        owner_campaign="CAMP-D",
        description="Browser live observation gated by browser isolation, Sentinel egress, RPC key, and origin allowlist (CAMP-D R9/R13).",
        runtime_delegation="aiagent_browser.live_observe.evaluate_browser_live_observe_production_gates",
    ),
    "change_intelligence": ActivationContract(
        feature_id="change_intelligence",
        category="unimplemented_or_pending_campaign",
        disabled_reason="CHANGE_INTELLIGENCE_PRODUCTION_DISABLED",
        required_gates=("camp_h_change_intelligence_closure",),
        owner_campaign="CAMP-H",
        description="Change intelligence remains production-disabled until CAMP-H (SPEC-GAP-0057).",
        runtime_delegation="aiagent_api.change_routes.change_intelligence_availability_decision",
    ),
    "connectors_generic": ActivationContract(
        feature_id="connectors_generic",
        category="gated_by_contract",
        disabled_reason="CONNECTORS_PRODUCTION_DISABLED",
        required_gates=(
            "connectors_enabled",
            "production_provider_allowlist_configured",
            "vault_keyring_ready",
            "sentinel_egress_configured",
        ),
        owner_campaign="CAMP-F",
        description="Per-provider production capability gate for Commerce & Travel Connectors (CAMP-F / SPEC-GAP-0044; X Connector 2.0 stays separate).",
        runtime_delegation="aiagent_connectors.production_gate.evaluate_connectors_generic_production_gate",
    ),
    "event_ingestion": ActivationContract(
        feature_id="event_ingestion",
        category="unimplemented_or_pending_campaign",
        disabled_reason="EVENT_INGESTION_PRODUCTION_DISABLED",
        required_gates=("camp_h_event_ingestion_closure",),
        owner_campaign="CAMP-H",
        description="Event ingestion remains production-disabled until CAMP-H (SPEC-GAP-0051/0057).",
        runtime_delegation="aiagent_event_ingestion.contracts.event_ingestion_availability_decision",
    ),
    "intelligence": ActivationContract(
        feature_id="intelligence",
        category="unimplemented_or_pending_campaign",
        disabled_reason="INTELLIGENCE_PRODUCTION_DISABLED",
        required_gates=("camp_c_intelligence_closure",),
        owner_campaign="CAMP-C",
        description="Intelligence subsystem remains production-disabled until CAMP-C (SPEC-GAP-0055/0056).",
        runtime_delegation="aiagent_intelligence.contracts.intelligence_availability_decision",
    ),
    "marketplace": ActivationContract(
        feature_id="marketplace",
        category="unimplemented_or_pending_campaign",
        disabled_reason="MARKETPLACE_PRODUCTION_DISABLED",
        required_gates=("camp_i_marketplace_closure",),
        owner_campaign="CAMP-I",
        description="Marketplace remains production-disabled until CAMP-I (SPEC-GAP-0088/0092).",
        runtime_delegation="aiagent_api.marketplace_routes.marketplace_availability_decision",
    ),
    "mcp_vault": ActivationContract(
        feature_id="mcp_vault",
        category="gated_by_contract",
        disabled_reason="MCP_VAULT_PRODUCTION_DISABLED",
        required_gates=(
            "mcp_enabled",
            "mcp_adapter_enabled",
            "mcp_vault_production_enabled",
            "vault_keyring_ready",
            "sentinel_egress_configured",
        ),
        owner_campaign="CAMP-F",
        description="Authenticated read-only MCP Vault & separate approval-gated write rollout (CAMP-F / SPEC-GAP-0054).",
        runtime_delegation="aiagent_gateways.mcp_rollout.evaluate_mcp_vault_production_gate",
    ),
    "watch_auto_dispatch": ActivationContract(
        feature_id="watch_auto_dispatch",
        category="unimplemented_or_pending_campaign",
        disabled_reason="WATCH_AUTO_DISPATCH_PRODUCTION_DISABLED",
        required_gates=("camp_h_watch_runner_closure",),
        owner_campaign="CAMP-H",
        description="Watch auto-dispatch remains production-disabled until CAMP-H (SPEC-GAP-0057; relay wiring tracked in CAMP-J SPEC-GAP-0098).",
        runtime_delegation="aiagent_automation.watch_runner.watch_auto_dispatch_availability_decision",
    ),
    "web_extraction": ActivationContract(
        feature_id="web_extraction",
        category="gated_by_contract",
        disabled_reason="WEB_EXTRACTION_PRODUCTION_DISABLED",
        required_gates=(
            "web_extraction_enabled",
            "artifact_encryption_key_ring",
            "isolated_subprocess_worker",
            "sentinel_egress_proxy",
        ),
        owner_campaign="CAMP-D",
        description="Web extraction and automatic artifact sinks gated by encryption key ring, isolated subprocess worker, and Sentinel egress (CAMP-D R12/R13).",
        runtime_delegation="aiagent_web_extraction.service.evaluate_web_extraction_production_gates",
    ),
}


def _evaluate_connectors_generic_live(
    profile: str,
    env: Mapping[str, str],
    gates_satisfied: Mapping[str, bool] | None,
) -> tuple[bool, str, tuple[str, ...]]:
    del gates_satisfied
    try:
        from aiagent_connectors.production_gate import evaluate_connectors_generic_production_gate

        dec = evaluate_connectors_generic_production_gate(profile=profile, env=env)
        return dec.allowed, dec.reason, dec.unmet_gates
    except Exception:
        return False, "CONNECTORS_PRODUCTION_DISABLED", ("connectors_production_gate_unavailable",)


def _evaluate_mcp_vault_live(
    profile: str,
    env: Mapping[str, str],
    gates_satisfied: Mapping[str, bool] | None,
) -> tuple[bool, str, tuple[str, ...]]:
    del gates_satisfied
    try:
        from aiagent_gateways.mcp_rollout import evaluate_mcp_vault_env_readiness

        dec = evaluate_mcp_vault_env_readiness(profile=profile, env=env)
        return dec.allowed, dec.reason, dec.unmet_gates
    except Exception:
        return False, "MCP_VAULT_PRODUCTION_DISABLED", ("mcp_vault_rollout_gate_unavailable",)


_LIVE_EVALUATORS: dict[
    str,
    Callable[[str, Mapping[str, str], Mapping[str, bool] | None], tuple[bool, str, tuple[str, ...]]],
] = {
    "x_connector_v2": _evaluate_x_connector_v2_live,
    "kanaria_asr_worker": _evaluate_kanaria_asr_worker_live,
    "universal_connectivity": _evaluate_universal_connectivity_live,
    "device_control": _evaluate_device_control_live,
    "memory_semantic": _evaluate_memory_semantic_live,
    "multimodal_general": _evaluate_multimodal_general_live,
    "artifact_generation": _evaluate_artifact_generation_live,
    "browser_live_observe": _evaluate_browser_live_observe_live,
    "web_extraction": _evaluate_web_extraction_live,
    "connectors_generic": _evaluate_connectors_generic_live,
    "mcp_vault": _evaluate_mcp_vault_live,
}


def evaluate_capability(
    feature_id: str,
    *,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
    gates_satisfied: Mapping[str, bool] | None = None,
    runtime_probe: RuntimeProbe | None = None,
) -> CapabilityDecision:
    """Evaluate a capability against its ActivationContract using live runtime checks and fail-closed defaults."""
    eff_env = _effective_env(env)
    eff_profile = resolve_effective_profile(profile=profile, env=eff_env)
    contract = CAPABILITY_CONTRACTS.get(feature_id)
    if contract is None:
        return CapabilityDecision(
            feature_id=feature_id,
            allowed=False,
            reason="UNKNOWN_CAPABILITY_FAIL_CLOSED",
            profile=eff_profile,
            category="intentional_safety_gate",
            unmet_gates=("registered_capability_contract",),
            owner_campaign="CAMP-K",
        )

    if feature_id != "fault_injection" and _core_config.unlock_all_enabled(eff_env):
        if runtime_probe is not None:
            probe_res = runtime_probe(eff_profile, eff_env)
            if not probe_res[0]:
                return CapabilityDecision(
                    feature_id=feature_id,
                    allowed=False,
                    reason=probe_res[1],
                    profile=eff_profile,
                    category=contract.category,
                    unmet_gates=probe_res[2] or contract.required_gates,
                    owner_campaign=contract.owner_campaign,
                )
        return CapabilityDecision(
            feature_id=feature_id,
            allowed=True,
            reason="OK_UNLOCK_ALL",
            profile=eff_profile,
            category=contract.category,
            unmet_gates=(),
            owner_campaign=contract.owner_campaign,
        )

    probe_result: tuple[bool, str, tuple[str, ...]] | None = None
    if runtime_probe is not None:
        probe_result = runtime_probe(eff_profile, eff_env)

    # Live-runtime-gated capabilities (PR #172/#175/#177) ALWAYS evaluate live env/prerequisites, never static True.
    if contract.category == "live_runtime_gated":
        evaluator = _LIVE_EVALUATORS[feature_id]
        allowed, reason, unmet = evaluator(eff_profile, eff_env, gates_satisfied)
        if not allowed:
            return CapabilityDecision(
                feature_id=feature_id,
                allowed=False,
                reason=reason,
                profile=eff_profile,
                category=contract.category,
                unmet_gates=unmet,
                owner_campaign=contract.owner_campaign,
            )
        if probe_result is not None and not probe_result[0]:
            return CapabilityDecision(
                feature_id=feature_id,
                allowed=False,
                reason=probe_result[1],
                profile=eff_profile,
                category=contract.category,
                unmet_gates=probe_result[2] or contract.required_gates,
                owner_campaign=contract.owner_campaign,
            )
        return CapabilityDecision(
            feature_id=feature_id,
            allowed=True,
            reason=probe_result[1] if probe_result is not None else reason,
            profile=eff_profile,
            category=contract.category,
            unmet_gates=(),
            owner_campaign=contract.owner_campaign,
        )

    if eff_profile != "production":
        if feature_id == "fault_injection" and eff_profile != "test":
            return CapabilityDecision(
                feature_id=feature_id,
                allowed=False,
                reason=contract.disabled_reason,
                profile=eff_profile,
                category=contract.category,
                unmet_gates=contract.required_gates,
                owner_campaign=contract.owner_campaign,
            )
        if probe_result is not None:
            if not probe_result[0]:
                return CapabilityDecision(
                    feature_id=feature_id,
                    allowed=False,
                    reason=probe_result[1],
                    profile=eff_profile,
                    category=contract.category,
                    unmet_gates=probe_result[2] or ("runtime_prerequisite_unmet",),
                    owner_campaign=contract.owner_campaign,
                )
            return CapabilityDecision(
                feature_id=feature_id,
                allowed=True,
                reason=probe_result[1],
                profile=eff_profile,
                category=contract.category,
                unmet_gates=(),
                owner_campaign=contract.owner_campaign,
            )
        return CapabilityDecision(
            feature_id=feature_id,
            allowed=True,
            reason="ok",
            profile=eff_profile,
            category=contract.category,
            unmet_gates=(),
            owner_campaign=contract.owner_campaign,
        )

    # Production profile: strict fail-closed enforcement for intentional safety gates and pending campaigns.
    # Even if a runtime_probe claims allowed=True, production remains unconditionally fail-closed.
    if contract.category in ("intentional_safety_gate", "unimplemented_or_pending_campaign"):
        if probe_result is not None and not probe_result[0]:
            return CapabilityDecision(
                feature_id=feature_id,
                allowed=False,
                reason=probe_result[1],
                profile=eff_profile,
                category=contract.category,
                unmet_gates=probe_result[2] or contract.required_gates,
                owner_campaign=contract.owner_campaign,
            )
        return CapabilityDecision(
            feature_id=feature_id,
            allowed=False,
            reason=contract.disabled_reason,
            profile=eff_profile,
            category=contract.category,
            unmet_gates=contract.required_gates,
            owner_campaign=contract.owner_campaign,
        )

    # gated_by_contract in production: delegate to live evaluator (or explicit gates_satisfied) + optional probe.
    live_evaluator = _LIVE_EVALUATORS.get(feature_id)
    if live_evaluator is not None:
        allowed, reason, unmet = live_evaluator(eff_profile, eff_env, gates_satisfied)
        if not allowed:
            if probe_result is not None and not probe_result[0]:
                return CapabilityDecision(
                    feature_id=feature_id,
                    allowed=False,
                    reason=probe_result[1],
                    profile=eff_profile,
                    category=contract.category,
                    unmet_gates=probe_result[2] or unmet or contract.required_gates,
                    owner_campaign=contract.owner_campaign,
                )
            return CapabilityDecision(
                feature_id=feature_id,
                allowed=False,
                reason=reason,
                profile=eff_profile,
                category=contract.category,
                unmet_gates=unmet or contract.required_gates,
                owner_campaign=contract.owner_campaign,
            )
        if probe_result is not None and not probe_result[0]:
            return CapabilityDecision(
                feature_id=feature_id,
                allowed=False,
                reason=probe_result[1],
                profile=eff_profile,
                category=contract.category,
                unmet_gates=probe_result[2] or contract.required_gates,
                owner_campaign=contract.owner_campaign,
            )
        return CapabilityDecision(
            feature_id=feature_id,
            allowed=True,
            reason=probe_result[1] if probe_result is not None else reason,
            profile=eff_profile,
            category=contract.category,
            unmet_gates=(),
            owner_campaign=contract.owner_campaign,
        )

    satisfied = gates_satisfied or {}
    unmet = tuple(g for g in contract.required_gates if not satisfied.get(g, False))
    if unmet:
        return CapabilityDecision(
            feature_id=feature_id,
            allowed=False,
            reason=contract.disabled_reason,
            profile=eff_profile,
            category=contract.category,
            unmet_gates=unmet,
            owner_campaign=contract.owner_campaign,
        )
    return CapabilityDecision(
        feature_id=feature_id,
        allowed=True,
        reason="ok",
        profile=eff_profile,
        category=contract.category,
        unmet_gates=(),
        owner_campaign=contract.owner_campaign,
    )


def require_capability(
    feature_id: str,
    *,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
    gates_satisfied: Mapping[str, bool] | None = None,
    runtime_probe: RuntimeProbe | None = None,
    http_status: int = 503,
) -> CapabilityDecision:
    """Evaluate a capability and raise CapabilityDeniedError if admission is denied."""
    decision = evaluate_capability(
        feature_id,
        profile=profile,
        env=env,
        gates_satisfied=gates_satisfied,
        runtime_probe=runtime_probe,
    )
    if not decision.allowed:
        raise CapabilityDeniedError(decision, http_status=http_status)
    return decision


def assert_capability_enabled(
    feature_id: str,
    *,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
    gates_satisfied: Mapping[str, bool] | None = None,
    runtime_probe: RuntimeProbe | None = None,
) -> CapabilityDecision:
    """Assert that a capability is enabled in the current runtime context or raise CapabilityDeniedError."""
    return require_capability(
        feature_id,
        profile=profile,
        env=env,
        gates_satisfied=gates_satisfied,
        runtime_probe=runtime_probe,
    )


def capability_matrix(
    *,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Return the complete machine-readable capability matrix for the effective profile and live env."""
    eff_env = _effective_env(env)
    eff_profile = resolve_effective_profile(profile=profile, env=eff_env)
    return [
        evaluate_capability(fid, profile=eff_profile, env=eff_env).to_dict() for fid in sorted(CAPABILITY_CONTRACTS)
    ]
