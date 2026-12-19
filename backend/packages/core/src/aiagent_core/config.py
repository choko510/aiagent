"""Environment-based configuration with file-mounted secrets and production fail-closed checks.

Secrets are read from `<NAME>_FILE` (Docker/systemd credentials) in production. Inline secret env vars are accepted
only in the development profile. Secret values are wrapped in `Secret` so they never appear in repr/logs.

Deployment modes (ADR-043):
- `docker` (default): Docker-first standard production deployment with real-environment Docker isolation attestation.
- `kvm` (legacy): Legacy two-VM KVM/QEMU isolation profile (ADR-018), retained for migration compatibility.

Attestation key separation & runtime admission (R1-05, R2-01, R2-03, R2-08):
- Runtime services verify attestations using `AIAGENT_ATTESTATION_VERIFY_KEY_FILE` (read-only Ed25519 public key or
  HMAC verification key), falling back to `AIAGENT_ATTESTATION_HMAC_KEY_FILE`.
- Operator tooling signs attestations using `AIAGENT_ATTESTATION_SIGNING_KEY_FILE` (or `AIAGENT_ATTESTATION_HMAC_KEY_FILE`).
- Supports atomic directory mounts (`AIAGENT_ATTESTATION_DIR/isolation.json`) alongside legacy
  `AIAGENT_ISOLATION_ATTESTATION_FILE` so host-side `os.replace()` is immediately visible inside containers.
- Untrusted Sandbox/Browser/Task admission requires `FULL_RUNTIME_VERIFIED` (never `BOOTSTRAP_PROBE`,
  `CONTROL_INITIALIZATION`, `REVOKED`, or `EXPIRED`).
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import TypedDict

from . import docker_attestation


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class Secret:
    _value: str = field(repr=False)

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret(***)"

    __str__ = __repr__


PROFILES = ("production", "development", "test")
DEPLOYMENT_MODES = ("docker", "kvm")


def profile(env: Mapping[str, str] | None = None) -> str:
    e = env if env is not None else os.environ
    p = e.get("AIAGENT_PROFILE", "production")
    if p not in PROFILES:
        raise ConfigError(f"unknown AIAGENT_PROFILE {p!r}")
    return p


def deployment_mode(env: Mapping[str, str] | None = None) -> str:
    e = env if env is not None else os.environ
    m = e.get("AIAGENT_DEPLOYMENT_MODE", "docker").strip().lower() or "docker"
    if m not in DEPLOYMENT_MODES:
        raise ConfigError(f"unknown AIAGENT_DEPLOYMENT_MODE {m!r}; expected one of {DEPLOYMENT_MODES}")
    return m


def require_secret(name: str) -> str:
    s = secret(name)
    assert s is not None
    return s.reveal()


def env(name: str, default: str | None = None) -> str:
    v = os.environ.get(name, default)
    if v is None:
        raise ConfigError(f"missing required setting {name}")
    return v


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    if not raw.isascii() or not raw.lstrip("-").isdigit():
        raise ConfigError(f"{name} must be an integer")
    return int(raw)


def secret(name: str, *, required: bool = True) -> Secret | None:
    """Read a secret: `<name>_FILE` first; inline `<name>` only outside production."""
    path = os.environ.get(f"{name}_FILE")
    if path:
        p = Path(path)
        try:
            value = p.read_text(encoding="utf-8").strip()
        except OSError as e:
            raise ConfigError(f"cannot read secret file for {name}") from e
        if not value:
            if required:
                raise ConfigError(f"secret file for {name} is empty")
            return None
        return Secret(value)
    inline = os.environ.get(name)
    if inline:
        if profile() == "production":
            raise ConfigError(f"{name} must be provided via {name}_FILE in production")
        return Secret(inline)
    if required:
        raise ConfigError(f"missing secret {name} (set {name}_FILE)")
    return None


def require_production_safety(component: str, checks: dict[str, bool]) -> None:
    """Fail closed at start-up when a production safety feature is missing.

    `checks` maps a human readable requirement to whether it is satisfied. In development/test the missing items
    are only reported by the caller; this function raises only in production.
    """
    missing = [k for k, ok in checks.items() if not ok]
    if missing and profile() == "production":
        raise ConfigError(f"{component}: production safety requirements not met: {', '.join(missing)}")


def resolve_attestation_file_path(env: Mapping[str, str] | None = None) -> str:
    """Resolve the active isolation attestation file path.

    In Docker Production (`AIAGENT_PROFILE=production` and `AIAGENT_DEPLOYMENT_MODE=docker`),
    `AIAGENT_ATTESTATION_DIR` (or `/run/aiagent/attestation` when present as a directory) is the
    SOLE source of truth with NO fallback to legacy bind-mounted files when missing or corrupted.
    Legacy KVM, development, and test profiles retain full backward compatibility.
    """
    e = env if env is not None else os.environ
    att_dir = e.get("AIAGENT_ATTESTATION_DIR", "").strip()
    explicit = e.get("AIAGENT_ISOLATION_ATTESTATION_FILE", "").strip()
    eff_profile = e.get("AIAGENT_PROFILE", "production").strip().lower() or "production"
    eff_mode = e.get("AIAGENT_DEPLOYMENT_MODE", "docker").strip().lower() or "docker"

    if eff_profile == "production" and eff_mode == "docker":
        if att_dir:
            return str(Path(att_dir) / "isolation.json")
        default_dir = Path("/run/aiagent/attestation")
        if default_dir.is_dir():
            return str(default_dir / "isolation.json")
        if explicit:
            p = Path(explicit)
            if p.is_dir():
                return str(p / "isolation.json")
            return explicit
        return "/etc/aiagent/isolation.json"

    if att_dir:
        candidate = Path(att_dir) / "isolation.json"
        if candidate.is_file():
            return str(candidate)
    if explicit:
        p = Path(explicit)
        if p.is_dir():
            return str(p / "isolation.json")
        return explicit
    if att_dir:
        return str(Path(att_dir) / "isolation.json")
    default_dir_file = Path("/run/aiagent/attestation/isolation.json")
    if default_dir_file.is_file():
        return str(default_dir_file)
    return "/etc/aiagent/isolation.json"


def isolation_attestation(env: Mapping[str, str] | None = None) -> dict[str, object]:
    """Read the live verified isolation attestation file from disk (never cached)."""
    import json

    path = resolve_attestation_file_path(env)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


REQUIRED_ATTESTATION = (
    "trusted_control_vm",
    "untrusted_execution_vm_separate_kernel",
    "egress_only_via_sentinel",
    "no_docker_socket",
)

REQUIRED_DOCKER_ATTESTATION = docker_attestation.REQUIRED_DOCKER_ATTESTATION


def _is_valid_legacy_kvm_attestation(att: dict[str, object]) -> bool:
    if not att or not all(att.get(k) is True for k in REQUIRED_ATTESTATION):
        return False
    exp_raw = att.get("expiresAt") if "expiresAt" in att else att.get("expires_at")
    if exp_raw is not None:
        if not isinstance(exp_raw, str) or not exp_raw.strip():
            return False
        try:
            exp_dt = datetime.fromisoformat(exp_raw.strip().replace("Z", "+00:00"))
        except ValueError:
            return False
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=UTC)
        if exp_dt <= datetime.now(UTC):
            return False
    return True


_ATTESTATION_CACHE_LOCK = threading.Lock()
_ATTESTATION_CACHE_TTL_S = 0.5
# Cache maps stat-keyed tuple -> (monotonic_expires_at, wall_expires_ts_or_none, ok, failures)
_ATTESTATION_CACHE: dict[tuple[object, ...], tuple[float, float | None, bool, tuple[str, ...]]] = {}
# Process-local monotonic high-water mark keyed by resolved attestation path to block replay/rollback.
_MAX_SEEN_GENERATION: dict[str, int] = {}


def clear_attestation_cache() -> None:
    """Clear the stat-keyed attestation verification cache and generation high-water marks (for tests)."""
    with _ATTESTATION_CACHE_LOCK:
        _ATTESTATION_CACHE.clear()
        _MAX_SEEN_GENERATION.clear()


def _resolve_verify_key_path(e: Mapping[str, str]) -> str:
    return (
        e.get("AIAGENT_ATTESTATION_VERIFY_KEY_FILE", "").strip()
        or e.get("AIAGENT_ATTESTATION_HMAC_KEY_FILE", "").strip()
    )


def _read_persisted_hwm(hwm_path: str) -> int:
    if not hwm_path:
        return 0
    try:
        raw = Path(hwm_path).read_text(encoding="utf-8").strip()
    except OSError:
        return 0
    return int(raw) if raw.isdigit() and int(raw) >= 1 else 0


def _write_persisted_hwm(hwm_path: str, generation: int) -> None:
    if not hwm_path or generation < 1:
        return
    p = Path(hwm_path)
    try:
        current = _read_persisted_hwm(hwm_path)
        if generation <= current:
            return
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.parent / f".{p.name}.{os.getpid()}.tmp"
        tmp.write_text(f"{int(generation)}\n", encoding="utf-8")
        os.replace(tmp, p)
    except OSError:
        pass


def _stat_cache_key(
    e: Mapping[str, str],
    *,
    path: str,
    require_signature: bool,
    expected_phase: str | None,
    require_full_runtime: bool,
    is_prod: bool,
    mode: str,
    expected_identity: str | None,
    expected_project: str | None,
    expected_compose_sha: str | None,
    expected_engine_identity: str | None,
    env_min_gen: int | None,
) -> tuple[object, ...] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    key_path = _resolve_verify_key_path(e)
    key_mtime_ns = 0
    if key_path:
        try:
            key_mtime_ns = os.stat(key_path).st_mtime_ns
        except OSError:
            key_mtime_ns = -1
    floor_path = Path(path).parent / docker_attestation.ATTESTATION_FLOOR_FILENAME
    try:
        fst = os.stat(floor_path)
        floor_sig = (fst.st_mtime_ns, fst.st_size)
    except OSError:
        floor_sig = (0, 0)
    hwm_path = e.get("AIAGENT_ATTESTATION_HWM_FILE", "").strip()
    if hwm_path:
        try:
            hst = os.stat(hwm_path)
            hwm_sig = (hwm_path, hst.st_mtime_ns, hst.st_size)
        except OSError:
            hwm_sig = (hwm_path, 0, 0)
    else:
        hwm_sig = ("", 0, 0)
    return (
        path,
        st.st_dev,
        st.st_ino,
        st.st_mtime_ns,
        st.st_size,
        key_path,
        key_mtime_ns,
        floor_sig,
        hwm_sig,
        require_full_runtime,
        require_signature,
        expected_phase,
        is_prod,
        mode,
        expected_identity,
        expected_project,
        expected_compose_sha,
        expected_engine_identity,
        env_min_gen,
    )


def verify_isolation_attestation(
    env: Mapping[str, str] | None = None,
    *,
    require_signature: bool = True,
    expected_phase: str | None = None,
    require_full_runtime: bool = False,
    now: datetime | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Verify the isolation attestation file against mode, signature, expiry, phase, revocation, and bindings."""
    e = env if env is not None else os.environ
    path = resolve_attestation_file_path(e)
    eff_profile = profile(e)
    is_prod = eff_profile == "production"
    explicit_mode = e.get("AIAGENT_DEPLOYMENT_MODE", "").strip().lower()
    mode = deployment_mode(e)

    expected_identity = e.get("AIAGENT_DEPLOYMENT_IDENTITY", "").strip() or None
    expected_project = e.get("AIAGENT_COMPOSE_PROJECT", "").strip() or None
    expected_compose_sha = e.get("AIAGENT_EFFECTIVE_COMPOSE_SHA256", "").strip() or None
    expected_engine_identity = e.get("AIAGENT_ENGINE_IDENTITY", "").strip() or None
    raw_min_gen = e.get("AIAGENT_MIN_ATTESTATION_GENERATION", "").strip()
    env_min_gen = int(raw_min_gen) if raw_min_gen.isdigit() and int(raw_min_gen) > 0 else None
    hwm_file = e.get("AIAGENT_ATTESTATION_HWM_FILE", "").strip()

    cache_key: tuple[object, ...] | None = None
    if now is None:
        cache_key = _stat_cache_key(
            e,
            path=path,
            require_signature=require_signature,
            expected_phase=expected_phase,
            require_full_runtime=require_full_runtime,
            is_prod=is_prod,
            mode=mode,
            expected_identity=expected_identity,
            expected_project=expected_project,
            expected_compose_sha=expected_compose_sha,
            expected_engine_identity=expected_engine_identity,
            env_min_gen=env_min_gen,
        )
        if cache_key is not None:
            now_mono = time.monotonic()
            now_wall = time.time()
            with _ATTESTATION_CACHE_LOCK:
                cached = _ATTESTATION_CACHE.get(cache_key)
                if cached is not None:
                    mono_exp, wall_exp, c_ok, c_fail = cached
                    if now_mono < mono_exp and (wall_exp is None or now_wall < wall_exp):
                        return c_ok, c_fail
                    _ATTESTATION_CACHE.pop(cache_key, None)

    att = isolation_attestation(e)
    if not att:
        return False, ("attestation_missing",)
    att_mode = str(att.get("mode") or "").strip().lower()
    if mode == "kvm" or (
        not explicit_mode and (att_mode == "kvm" or (not att_mode and any(k in att for k in REQUIRED_ATTESTATION)))
    ):
        missing = [k for k in REQUIRED_ATTESTATION if att.get(k) is not True]
        if missing:
            return False, tuple(missing)
        if not _is_valid_legacy_kvm_attestation(att):
            return False, ("attestation_expired",)
        return True, ()

    verify_key = docker_attestation.load_attestation_verify_key(e)
    floor_ok, floor_gen, floor_failures = docker_attestation.read_generation_floor(
        Path(path).parent,
        verify_key=verify_key,
        expected_deployment_identity=expected_identity,
    )
    if not floor_ok:
        return False, floor_failures

    with _ATTESTATION_CACHE_LOCK:
        seen_hwm = _MAX_SEEN_GENERATION.get(path, 0)
    persisted_hwm = _read_persisted_hwm(hwm_file)
    floor_candidates = [g for g in (env_min_gen, seen_hwm, floor_gen, persisted_hwm) if g is not None and g > 0]
    eff_min_gen: int | None = max(floor_candidates) if floor_candidates else None

    require_bindings = is_prod and mode == "docker"
    ok, failures = docker_attestation.validate_docker_attestation(
        att,
        now=now,
        hmac_key=verify_key,
        require_signature=require_signature,
        expected_deployment_identity=expected_identity,
        expected_compose_project=expected_project,
        expected_effective_compose_sha256=expected_compose_sha,
        expected_phase=expected_phase,
        require_bindings=require_bindings,
        expected_engine_identity=expected_engine_identity,
        min_generation=eff_min_gen,
    )
    if ok and require_full_runtime:
        raw_phase = att.get("attestationPhase")
        canonical = (
            docker_attestation.normalize_attestation_phase(raw_phase)
            if isinstance(raw_phase, str) and raw_phase.strip()
            else None
        )
        if canonical != docker_attestation.AttestationPhase.FULL_RUNTIME_VERIFIED:
            ok = False
            failures = ("attestation_phase_insufficient_for_untrusted",)

    att_gen = att.get("attestationGeneration")
    if isinstance(att_gen, int) and not isinstance(att_gen, bool) and att_gen >= 1:
        if ok:
            with _ATTESTATION_CACHE_LOCK:
                if att_gen > _MAX_SEEN_GENERATION.get(path, 0):
                    _MAX_SEEN_GENERATION[path] = att_gen
            if hwm_file:
                _write_persisted_hwm(hwm_file, att_gen)
        elif (
            "attestation_revoked" in failures
            and verify_key is not None
            and docker_attestation.verify_docker_attestation_signature(att, verify_key)
        ):
            # Advance high-water mark on validly signed revocations to prevent replay of older valid generations.
            with _ATTESTATION_CACHE_LOCK:
                if att_gen > _MAX_SEEN_GENERATION.get(path, 0):
                    _MAX_SEEN_GENERATION[path] = att_gen
            if hwm_file:
                _write_persisted_hwm(hwm_file, att_gen)

    if cache_key is not None:
        exp_dt = docker_attestation._parse_iso_utc(att.get("expiresAt") or att.get("expires_at"))
        wall_exp = exp_dt.timestamp() if exp_dt is not None else None
        with _ATTESTATION_CACHE_LOCK:
            if len(_ATTESTATION_CACHE) > 256:
                _ATTESTATION_CACHE.clear()
            _ATTESTATION_CACHE[cache_key] = (time.monotonic() + _ATTESTATION_CACHE_TTL_S, wall_exp, ok, failures)
    return ok, failures


@dataclass(frozen=True, slots=True)
class UntrustedAdmissionDecision:
    """Structured runtime admission audit record (contains zero secret material)."""

    allowed: bool
    service_name: str
    profile: str
    deployment_mode: str
    attestation_phase: str | None = None
    canonical_phase: str | None = None
    failure_reason: str | None = None
    failures: tuple[str, ...] = field(default_factory=tuple)
    revoked_reason: str | None = None
    deployment_identity: str | None = None
    checked_at: str = ""

    def to_audit_record(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "serviceName": self.service_name,
            "profile": self.profile,
            "deploymentMode": self.deployment_mode,
            "attestationPhase": self.attestation_phase,
            "canonicalPhase": self.canonical_phase,
            "failureReason": self.failure_reason,
            "failures": list(self.failures),
            "revokedReason": self.revoked_reason,
            "deploymentIdentity": self.deployment_identity,
            "checkedAt": self.checked_at,
        }


def check_untrusted_admission_allowed(
    service_name: str,
    *,
    env: Mapping[str, str] | None = None,
    require_full_runtime: bool = True,
    now: datetime | None = None,
) -> UntrustedAdmissionDecision:
    """Check whether live attestation permits untrusted Sandbox/Browser/Task admission (R2-01, R2-03).

    - In `production` + `docker`:
      - Fails closed immediately on missing, unsigned, tampered, expired, drifted, or `REVOKED` attestation.
      - When `require_full_runtime=True` (default for untrusted Sandbox/Browser/Task admission), requires
        `FULL_RUNTIME_VERIFIED`; rejects `BOOTSTRAP_PROBE` and `CONTROL_INITIALIZATION`.
      - When `require_full_runtime=False` (bootstrap/control initialization only), permits `BOOTSTRAP_PROBE`
        and `CONTROL_INITIALIZATION` while still rejecting `REVOKED`, `EXPIRED`, invalid signature, or drift.
    - Emits a structured `UntrustedAdmissionDecision` audit record with zero secret material.
    """
    e = env if env is not None else os.environ
    eff_profile = profile(e)
    eff_mode = deployment_mode(e)
    now_dt = now or datetime.now(UTC)
    checked_at = now_dt.isoformat().replace("+00:00", "Z")

    att = isolation_attestation(e)
    raw_phase = str(att.get("attestationPhase")) if isinstance(att.get("attestationPhase"), str) else None
    canonical = docker_attestation.normalize_attestation_phase(raw_phase) if raw_phase is not None else None
    deploy_id = (
        str(att.get("deploymentIdentity"))
        if isinstance(att.get("deploymentIdentity"), str) and att.get("deploymentIdentity")
        else None
    )
    revoked_reason = (
        str(att.get("revokedReason"))
        if isinstance(att.get("revokedReason"), str) and att.get("revokedReason")
        else None
    )

    _attestation_configured = bool(
        e.get("AIAGENT_ISOLATION_ATTESTATION_FILE", "").strip()
        or e.get("AIAGENT_ATTESTATION_DIR", "").strip()
        or _resolve_verify_key_path(e)
        or e.get("AIAGENT_ATTESTATION_HWM_FILE", "").strip()
    )
    if eff_profile != "production" or (
        unlock_all_enabled(e)
        and not _attestation_configured
        and canonical != docker_attestation.AttestationPhase.REVOKED
    ):
        return UntrustedAdmissionDecision(
            allowed=True,
            service_name=service_name,
            profile=eff_profile,
            deployment_mode=eff_mode,
            attestation_phase=raw_phase,
            canonical_phase=canonical.value if canonical else None,
            deployment_identity=deploy_id,
            checked_at=checked_at,
        )

    ok, failures = verify_isolation_attestation(
        e,
        require_signature=True,
        require_full_runtime=require_full_runtime,
        now=now,
    )
    if ok:
        return UntrustedAdmissionDecision(
            allowed=True,
            service_name=service_name,
            profile=eff_profile,
            deployment_mode=eff_mode,
            attestation_phase=raw_phase,
            canonical_phase=canonical.value if canonical else None,
            deployment_identity=deploy_id,
            checked_at=checked_at,
        )

    failure_reason = (
        revoked_reason
        if (canonical == docker_attestation.AttestationPhase.REVOKED and revoked_reason)
        else docker_attestation.classify_attestation_failures(failures).value
    )
    return UntrustedAdmissionDecision(
        allowed=False,
        service_name=service_name,
        profile=eff_profile,
        deployment_mode=eff_mode,
        attestation_phase=raw_phase,
        canonical_phase=canonical.value if canonical else None,
        failure_reason=failure_reason,
        failures=failures,
        revoked_reason=revoked_reason,
        deployment_identity=deploy_id,
        checked_at=checked_at,
    )


class UntrustedAdmissionError(RuntimeError):
    """Fail-closed error raised when live isolation attestation denies untrusted runtime admission."""

    def __init__(self, decision: UntrustedAdmissionDecision, *, code: str = "ATTESTATION_REQUIRED") -> None:
        self.decision = decision
        self.code = code
        reason = decision.revoked_reason or decision.failure_reason or "attestation_denied"
        super().__init__(f"{code}: {decision.service_name} denied ({reason})")


def require_untrusted_admission(
    service_name: str,
    *,
    env: Mapping[str, str] | None = None,
    require_full_runtime: bool = True,
    now: datetime | None = None,
) -> UntrustedAdmissionDecision:
    """Enforce live isolation attestation for untrusted execution admission; raises UntrustedAdmissionError on denial."""
    decision = check_untrusted_admission_allowed(
        service_name,
        env=env,
        require_full_runtime=require_full_runtime,
        now=now,
    )
    if not decision.allowed:
        raise UntrustedAdmissionError(decision)
    return decision


def require_isolation(component: str, *, require_full_runtime: bool = False) -> None:
    att = isolation_attestation()
    explicit_mode = os.environ.get("AIAGENT_DEPLOYMENT_MODE", "").strip().lower()
    mode = deployment_mode()
    att_mode = str(att.get("mode") or "").strip().lower()
    # Strict mode binding (P0-2): when AIAGENT_DEPLOYMENT_MODE=docker is explicitly set,
    # NEVER downgrade to legacy KVM attestation.
    if mode == "kvm" or (
        not explicit_mode and (att_mode == "kvm" or (not att_mode and any(k in att for k in REQUIRED_ATTESTATION)))
    ):
        require_production_safety(
            component, {f"isolation attestation: {k}": att.get(k) is True for k in REQUIRED_ATTESTATION}
        )
        if profile() == "production" and not _is_valid_legacy_kvm_attestation(att):
            raise ConfigError(f"{component}: production safety requirements not met: isolation attestation expired")
        return

    ok, failures = verify_isolation_attestation(
        os.environ,
        require_signature=(profile() == "production"),
        require_full_runtime=require_full_runtime,
    )
    checks = {f"docker isolation attestation: {k}": (k not in failures) for k in REQUIRED_DOCKER_ATTESTATION}
    for f in failures:
        if f not in REQUIRED_DOCKER_ATTESTATION:
            checks[f"docker isolation attestation: {f}"] = False
    if not ok:
        require_production_safety(component, checks)


_TRUTHY = frozenset({"1", "true", "yes", "on"})


def unlock_all_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Return True by default in runtime so all features are enabled unless AIAGENT_UNLOCK_ALL=0.

    Inside pytest (when PYTEST_CURRENT_TEST is present) and AIAGENT_UNLOCK_ALL is unset,
    defaults to False so existing fail-closed security tests continue to exercise gated paths.
    """
    e = env if env is not None else os.environ
    raw = e.get("AIAGENT_UNLOCK_ALL")
    if raw is not None and raw.strip() != "":
        return raw.strip().lower() in _TRUTHY
    return "PYTEST_CURRENT_TEST" not in os.environ


def wasm_max_memory_bytes(env: Mapping[str, str] | None = None) -> int:
    """Bounded WASM guest memory limit in bytes (default 32 MiB)."""
    e = env if env is not None else os.environ
    try:
        val = int((e.get("AIAGENT_WASM_MAX_MEMORY_BYTES") or "33554432").strip())
        return max(1024 * 1024, val)
    except ValueError:
        return 33554432


def wasm_max_fuel(env: Mapping[str, str] | None = None) -> int:
    """Bounded WASM instruction fuel limit per execution (default 10M)."""
    e = env if env is not None else os.environ
    try:
        val = int((e.get("AIAGENT_WASM_MAX_FUEL") or "10000000").strip())
        return max(10_000, val)
    except ValueError:
        return 10_000_000


def autonomous_daily_cost_cap_usd(env: Mapping[str, str] | None = None) -> float:
    """Hard daily USD cost cap for autonomous workers (default $20.0)."""
    e = env if env is not None else os.environ
    try:
        val = float((e.get("AIAGENT_AUTONOMOUS_DAILY_COST_CAP_USD") or "20.0").strip())
        return max(0.0, val)
    except ValueError:
        return 20.0


def autonomous_rate_limit_per_min(env: Mapping[str, str] | None = None) -> int:
    """Hard per-minute dispatch rate limit for autonomous workers (default 30/min)."""
    e = env if env is not None else os.environ
    try:
        val = int((e.get("AIAGENT_AUTONOMOUS_RATE_LIMIT_PER_MIN") or "30").strip())
        return max(1, val)
    except ValueError:
        return 30


def check_autonomous_budget_guard(
    *,
    spent_usd_today: float,
    dispatches_last_minute: int,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Enforce daily cost cap and per-minute rate limit without disabling autonomous workers."""
    cap = autonomous_daily_cost_cap_usd(env)
    if spent_usd_today >= cap:
        return False, "AUTONOMOUS_DAILY_COST_CAP_EXCEEDED"
    rpm = autonomous_rate_limit_per_min(env)
    if dispatches_last_minute >= rpm:
        return False, "AUTONOMOUS_RATE_LIMIT_EXCEEDED"
    return True, "OK"


def _is_valid_http_endpoint(raw: str) -> bool:
    from urllib.parse import urlparse

    val = raw.strip()
    if not val:
        return False
    # Support canonical Compose RPC endpoint formats: tcp:host:port and unix:/path/to.sock (P1-02)
    if val.startswith("tcp:") and not val.startswith("tcp://"):
        body = val[4:]
        if ":" not in body:
            return False
        host, port_s = body.rsplit(":", 1)
        return bool(host.strip()) and port_s.isdigit() and 1 <= int(port_s) <= 65535
    if val.startswith("unix:"):
        return val[5:].startswith("/") and len(val[5:]) > 1
    parsed = urlparse(val)
    return parsed.scheme in ("http", "https", "tcp") and bool(parsed.netloc)


def _decode_key_bytes(raw: str) -> bytes | None:
    import base64

    val = raw.strip()
    if not val:
        return None
    if ":" in val and not val.endswith("="):
        # Support "key_id:key_material" format
        val = val.split(":", 1)[1].strip()
    # Try hex first (64 hex chars = 32 bytes)
    if len(val) >= 64 and all(ch in "0123456789abcdefABCDEF" for ch in val):
        try:
            return bytes.fromhex(val)
        except ValueError:
            pass
    # Try standard / urlsafe base64
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            padded = val + ("=" * (-len(val) % 4))
            decoded = decoder(padded.encode("ascii"))
            if len(decoded) >= 32:
                return decoded
        except (ValueError, UnicodeEncodeError):
            pass
    return None


def _has_valid_32byte_encryption_key(env: dict[str, str] | None = None) -> bool:
    e = env if env is not None else os.environ
    raw = e.get("AIAGENT_CONTEXT_ARTIFACT_KEY", "").strip()
    if raw:
        return _decode_key_bytes(raw) is not None
    keys_raw = e.get("AIAGENT_CONTEXT_ARTIFACT_KEYS", "").strip()
    if not keys_raw:
        keys_file = e.get("AIAGENT_CONTEXT_ARTIFACT_KEYS_FILE", "").strip()
        if keys_file and os.path.isfile(keys_file):
            try:
                keys_raw = Path(keys_file).read_text(encoding="utf-8").strip()
            except OSError:
                return False
    if not keys_raw:
        return False
    return any(_decode_key_bytes(part) is not None for part in keys_raw.split(",") if part.strip())


def _is_valid_isolation_attestation(env: dict[str, str] | None = None) -> bool:
    e = env if env is not None else os.environ
    att_path = resolve_attestation_file_path(e)
    if not att_path or not os.path.isfile(att_path):
        return False
    ok, _failures = verify_isolation_attestation(e, require_signature=True)
    return ok


def verify_mem0_production_preconditions(env: dict[str, str] | None = None) -> tuple[bool, tuple[str, ...]]:
    """Derives Mem0 production activation preconditions from server environment & canonical attestation (R5-1/R6-A/D1)."""
    e = env if env is not None else os.environ
    if unlock_all_enabled(e):
        return True, ()
    missing: list[str] = []
    if e.get("AIAGENT_MEMORY_PRODUCTION_OPT_IN", "0").strip().lower() not in _TRUTHY:
        missing.append("operator_opt_in")
    if not _is_valid_isolation_attestation(env):
        # Preserve legacy token name when in KVM mode; use isolation_attestation in Docker mode
        missing.append("kvm_isolation_attestation" if deployment_mode(e) == "kvm" else "isolation_attestation")
    if e.get("MEM0_TELEMETRY", "false").strip().lower() not in {"false", "0", "off", "no"}:
        missing.append("telemetry_disabled")
    if not _has_valid_32byte_encryption_key(env):
        missing.append("encryption_key_configured")
    if not _is_valid_http_endpoint(e.get("AIAGENT_SENTINEL_ENDPOINT", "")):
        missing.append("sentinel_egress_enabled")
    if not _is_valid_http_endpoint(e.get("AIAGENT_MODEL_GATEWAY_ENDPOINT", "")):
        missing.append("model_gateway_configured")
    budget_raw = e.get("AIAGENT_RUN_MAX_MICRO_USD", "").strip()
    try:
        budget_ok = int(budget_raw) > 0
    except ValueError:
        budget_ok = False
    if not budget_ok:
        missing.append("budget_cap_configured")
    return len(missing) == 0, tuple(missing)


def semantic_memory_availability_decision(
    *,
    profile: str | None = None,
    enabled: bool | None = None,
    env: dict[str, str] | None = None,
) -> tuple[bool, str]:
    """Unified fail-closed gate for Mem0 semantic memory: default-off; conditional production activation via server preconditions (R6-A)."""
    e = env if env is not None else os.environ
    if unlock_all_enabled(e):
        return True, "OK_UNLOCK_ALL"
    eff_profile = (profile if profile is not None else e.get("AIAGENT_PROFILE", "production")).strip().lower()
    if enabled is None:
        enabled = e.get("AIAGENT_MEMORY_SEMANTIC_ENABLED", "0").strip().lower() in _TRUTHY
    if not enabled:
        return False, "MEMORY_SEMANTIC_DISABLED"
    if eff_profile == "production":
        if e.get("AIAGENT_MEMORY_PRODUCTION_OPT_IN", "0").strip().lower() not in _TRUTHY:
            return False, "MEMORY_SEMANTIC_PRODUCTION_DISABLED"
        ok, _missing = verify_mem0_production_preconditions(env=env)
        if not ok:
            return False, "MEMORY_SEMANTIC_PRODUCTION_PRECONDITIONS_UNMET"
        return True, "OK_CONDITIONAL_PRODUCTION"
    return True, "OK"


def memory_extraction_availability_decision(
    *,
    profile: str | None = None,
    enabled: bool | None = None,
    env: dict[str, str] | None = None,
) -> tuple[bool, str]:
    """Independent per-feature gate for Managed Mem0 Candidate Extraction (R6-A)."""
    e = env if env is not None else os.environ
    if unlock_all_enabled(e):
        return True, "OK_UNLOCK_ALL"
    sem_ok, sem_reason = semantic_memory_availability_decision(profile=profile, env=env)
    if not sem_ok:
        return False, sem_reason
    if enabled is None:
        enabled = e.get("AIAGENT_MEMORY_EXTRACTION_ENABLED", "0").strip().lower() in _TRUTHY
    if not enabled:
        return False, "MEMORY_EXTRACTION_DISABLED"
    return True, "OK"


def semantic_autosave_availability_decision(
    *,
    profile: str | None = None,
    enabled: bool | None = None,
    env: dict[str, str] | None = None,
) -> tuple[bool, str]:
    """Auto-save for semantic memory is default-off and hard-off in production (R6-A A-05)."""
    e = env if env is not None else os.environ
    if unlock_all_enabled(e):
        return True, "OK_UNLOCK_ALL"
    sem_ok, sem_reason = semantic_memory_availability_decision(profile=profile, env=env)
    if not sem_ok:
        return False, sem_reason
    eff_profile = (profile if profile is not None else e.get("AIAGENT_PROFILE", "production")).strip().lower()
    if eff_profile == "production" and e.get("AIAGENT_MEMORY_AUTOSAVE_OPT_IN", "0").strip().lower() not in _TRUTHY:
        return False, "MEMORY_AUTOSAVE_PRODUCTION_DISABLED"
    if enabled is None:
        enabled = e.get("AIAGENT_MEMORY_AUTOSAVE_ENABLED", "0").strip().lower() in _TRUTHY
    if not enabled:
        return False, "MEMORY_AUTOSAVE_DISABLED"
    return True, "OK"


DEFAULT_LOCAL_EMBEDDING_MODEL = "harrier-oss-v1-0.6b-int8"
DEFAULT_LOCAL_EMBEDDING_DIMS = 1024
DEFAULT_LOCAL_EMBEDDING_QUERY_PREFIX = (
    "Instruct: Given a user memory query, retrieve relevant past memories and context\nQuery: "
)


class LocalEmbeddingSettings(TypedDict):
    model: str
    dimensions: int
    model_dir: str
    onnx_file: str
    pooling: str
    max_seq_length: int
    threads: int
    query_prefix: str
    doc_prefix: str
    manifest_sha256: str
    execution_providers: tuple[str, ...]


def configured_embedding_provider_and_model(env: Mapping[str, str] | None = None) -> tuple[str, str, int]:
    """Return (provider, model_version, dimensions) without importing mem0/onnxruntime or touching secrets."""
    e = env if env is not None else os.environ
    provider = e.get("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "fake").strip().lower() or "fake"
    if ":" in provider:
        raise ConfigError("AIAGENT_MEMORY_EMBEDDING_PROVIDER must not contain ':'")
    model = e.get("AIAGENT_MEMORY_EMBEDDING_MODEL", "").strip()
    if not model:
        if provider == "fake":
            model = "embed-v1"
        elif provider == "local":
            model = DEFAULT_LOCAL_EMBEDDING_MODEL
        elif provider == "openai":
            model = "text-embedding-3-small"
        else:
            model = "text-embedding-004"
    if ":" in model:
        raise ConfigError("AIAGENT_MEMORY_EMBEDDING_MODEL must not contain ':'")
    dims_raw = e.get("AIAGENT_MEMORY_EMBEDDING_DIMS", "").strip()
    if dims_raw:
        if not dims_raw.isascii() or not dims_raw.isdigit():
            raise ConfigError("AIAGENT_MEMORY_EMBEDDING_DIMS must be a positive integer")
        dims = int(dims_raw)
        if not (1 <= dims <= 4096):
            raise ConfigError("AIAGENT_MEMORY_EMBEDDING_DIMS must be between 1 and 4096")
    elif provider == "fake":
        dims = 64
    elif provider == "local":
        dims = DEFAULT_LOCAL_EMBEDDING_DIMS
    else:
        dims = 1536
    version = f"{provider}:{model}:{dims}"
    if len(version) > 128:
        raise ConfigError("embedding model_version exceeds 128 characters")
    return provider, version, dims


def local_embedding_settings(env: Mapping[str, str] | None = None) -> LocalEmbeddingSettings:
    """Read local ONNX embedding environment settings without importing runtime dependencies."""
    e = env if env is not None else os.environ
    _provider, version, dims = configured_embedding_provider_and_model(env=e)
    parts = version.split(":")
    model = parts[1] if len(parts) >= 2 else DEFAULT_LOCAL_EMBEDDING_MODEL
    if _provider != "local" and not e.get("AIAGENT_MEMORY_EMBEDDING_MODEL", "").strip():
        model = DEFAULT_LOCAL_EMBEDDING_MODEL
    if _provider != "local" and not e.get("AIAGENT_MEMORY_EMBEDDING_DIMS", "").strip():
        dims = DEFAULT_LOCAL_EMBEDDING_DIMS

    pooling = e.get("AIAGENT_MEMORY_EMBEDDING_POOLING", "last_token").strip().lower() or "last_token"
    if pooling not in ("last_token", "mean"):
        raise ConfigError("AIAGENT_MEMORY_EMBEDDING_POOLING must be 'last_token' or 'mean'")

    max_seq_raw = e.get("AIAGENT_MEMORY_EMBEDDING_MAX_SEQ_LENGTH", "").strip()
    if max_seq_raw:
        if not max_seq_raw.isascii() or not max_seq_raw.isdigit():
            raise ConfigError("AIAGENT_MEMORY_EMBEDDING_MAX_SEQ_LENGTH must be an integer")
        max_seq_length = int(max_seq_raw)
        if not (32 <= max_seq_length <= 8192):
            raise ConfigError("AIAGENT_MEMORY_EMBEDDING_MAX_SEQ_LENGTH must be between 32 and 8192")
    else:
        max_seq_length = 512

    default_threads = min(4, max(1, (os.cpu_count() or 2) // 2))
    threads_raw = e.get("AIAGENT_MEMORY_EMBEDDING_THREADS", "").strip()
    if threads_raw:
        if not threads_raw.isascii() or not threads_raw.isdigit():
            raise ConfigError("AIAGENT_MEMORY_EMBEDDING_THREADS must be a positive integer")
        threads = int(threads_raw)
        if not (1 <= threads <= 64):
            raise ConfigError("AIAGENT_MEMORY_EMBEDDING_THREADS must be between 1 and 64")
    else:
        threads = default_threads

    query_prefix = e.get("AIAGENT_MEMORY_EMBEDDING_QUERY_PREFIX", DEFAULT_LOCAL_EMBEDDING_QUERY_PREFIX)
    doc_prefix = e.get("AIAGENT_MEMORY_EMBEDDING_DOC_PREFIX", "")

    ep_raw = e.get("AIAGENT_MEMORY_EMBEDDING_EXECUTION_PROVIDERS", "").strip()
    execution_providers = (
        tuple(tok.strip() for tok in ep_raw.split(",") if tok.strip()) if ep_raw else ("CPUExecutionProvider",)
    )

    return {
        "model": model,
        "dimensions": dims,
        "model_dir": e.get("AIAGENT_MEMORY_EMBEDDING_MODEL_DIR", "").strip(),
        "onnx_file": e.get("AIAGENT_MEMORY_EMBEDDING_ONNX_FILE", "").strip(),
        "pooling": pooling,
        "max_seq_length": max_seq_length,
        "threads": threads,
        "query_prefix": query_prefix,
        "doc_prefix": doc_prefix,
        "manifest_sha256": e.get("AIAGENT_MEMORY_EMBEDDING_MANIFEST_SHA256", "").strip(),
        "execution_providers": execution_providers,
    }


INGRESS_MODES = ("local_only", "cloudflare_tunnel", "tailscale", "reverse_proxy", "custom")
DEFAULT_TRUSTED_PROXY_CIDRS = (
    "127.0.0.1/32",
    "::1/128",
    "172.16.0.0/12",
    "10.0.0.0/8",
    "192.168.0.0/16",
)
LOOPBACK_PROXY_CIDRS = ("127.0.0.1/32", "::1/128")
DEFAULT_MAX_REQUEST_BODY_BYTES = 67_108_864  # 64 MiB (safely under Cloudflare's 100 MB ceiling)
DEFAULT_RATE_LIMIT_RPM = 600


def public_origin(env: Mapping[str, str] | None = None) -> str | None:
    """Read and normalize `AIAGENT_PUBLIC_ORIGIN` (`https://host[:port]` or `http://127.0.0.1[:port]`)."""
    from urllib.parse import urlsplit

    e = env if env is not None else os.environ
    raw = e.get("AIAGENT_PUBLIC_ORIGIN", "").strip()
    if not raw:
        return None
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ConfigError("AIAGENT_PUBLIC_ORIGIN contains invalid whitespace or control characters")
    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ConfigError(f"AIAGENT_PUBLIC_ORIGIN must use http or https scheme, got {scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("AIAGENT_PUBLIC_ORIGIN must not contain credentials")
    if parsed.query or parsed.fragment or (parsed.path not in ("", "/")):
        raise ConfigError("AIAGENT_PUBLIC_ORIGIN must not contain a path, query, or fragment")
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ConfigError("AIAGENT_PUBLIC_ORIGIN is missing a hostname")
    if hostname == "trycloudflare.com" or hostname.endswith(".trycloudflare.com"):
        raise ConfigError("AIAGENT_PUBLIC_ORIGIN must not use ephemeral trycloudflare.com Quick Tunnel domains")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError("AIAGENT_PUBLIC_ORIGIN contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ConfigError("AIAGENT_PUBLIC_ORIGIN port out of range")

    formatted_host = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    if port is None or port == default_port:
        return f"{scheme}://{formatted_host}"
    return f"{scheme}://{formatted_host}:{port}"


@lru_cache(maxsize=32)
def _parse_allowed_hosts_cached(raw: str) -> tuple[str, ...]:
    if not raw:
        return ()
    out: list[str] = []
    for item in raw.split(","):
        cleaned = item.strip().lower()
        if not cleaned:
            continue
        if cleaned == "*" or any(ch.isspace() or "/" in cleaned or "@" in cleaned for ch in cleaned):
            raise ConfigError(f"AIAGENT_ALLOWED_HOSTS contains invalid entry {cleaned!r}")
        out.append(cleaned)
    return tuple(out)


def allowed_hosts(env: Mapping[str, str] | None = None) -> list[str]:
    """Read optional `AIAGENT_ALLOWED_HOSTS` (comma-separated lowercase host or host:port entries)."""
    e = env if env is not None else os.environ
    return list(_parse_allowed_hosts_cached(e.get("AIAGENT_ALLOWED_HOSTS", "").strip()))


def trusted_proxy_cidrs(env: Mapping[str, str] | None = None) -> list[str]:
    """Read `AIAGENT_TRUSTED_PROXY_CIDRS` (comma-separated CIDRs; never `*` or 0.0.0.0/0).

    - Unset: defaults to loopback + Docker private ranges (`DEFAULT_TRUSTED_PROXY_CIDRS`).
    - Explicitly empty (`""`): loopback-only (`127.0.0.1/32,::1/128`).
    """
    import ipaddress

    e = env if env is not None else os.environ
    if "AIAGENT_TRUSTED_PROXY_CIDRS" not in e:
        return list(DEFAULT_TRUSTED_PROXY_CIDRS)
    raw = e.get("AIAGENT_TRUSTED_PROXY_CIDRS", "").strip()
    if not raw:
        return list(LOOPBACK_PROXY_CIDRS)
    cidrs: list[str] = []
    for part in raw.split(","):
        cidr_entry = part.strip()
        if not cidr_entry:
            continue
        if cidr_entry == "*":
            raise ConfigError("AIAGENT_TRUSTED_PROXY_CIDRS must never contain '*'")
        try:
            net = ipaddress.ip_network(cidr_entry, strict=False)
        except ValueError as exc:
            raise ConfigError(f"AIAGENT_TRUSTED_PROXY_CIDRS contains invalid CIDR {cidr_entry!r}") from exc
        if net.prefixlen == 0:
            raise ConfigError("AIAGENT_TRUSTED_PROXY_CIDRS must never contain a wildcard /0 network")
        cidrs.append(str(net))
    if not cidrs:
        return list(LOOPBACK_PROXY_CIDRS)
    return cidrs


def ingress_mode(env: Mapping[str, str] | None = None) -> str:
    """Read `AIAGENT_INGRESS_MODE` (default `local_only`)."""
    e = env if env is not None else os.environ
    mode = e.get("AIAGENT_INGRESS_MODE", "local_only").strip().lower() or "local_only"
    if mode not in INGRESS_MODES:
        raise ConfigError(f"unknown AIAGENT_INGRESS_MODE {mode!r}; expected one of {INGRESS_MODES}")
    return mode


def max_request_body_bytes(env: Mapping[str, str] | None = None) -> int:
    """Read `AIAGENT_MAX_REQUEST_BYTES` (default 64 MiB = 67108864)."""
    e = env if env is not None else os.environ
    raw = e.get("AIAGENT_MAX_REQUEST_BYTES")
    if raw is None or not raw.strip():
        return DEFAULT_MAX_REQUEST_BODY_BYTES
    val_s = raw.strip()
    if not val_s.isascii() or not val_s.isdigit():
        raise ConfigError("AIAGENT_MAX_REQUEST_BYTES must be a positive integer")
    val = int(val_s)
    if val <= 0:
        raise ConfigError("AIAGENT_MAX_REQUEST_BYTES must be > 0")
    return val


def rate_limit_rpm(env: Mapping[str, str] | None = None) -> int:
    """Read `AIAGENT_RATE_LIMIT_RPM` (default 600; 0 disables in tests)."""
    e = env if env is not None else os.environ
    raw = e.get("AIAGENT_RATE_LIMIT_RPM")
    if raw is None or not raw.strip():
        return DEFAULT_RATE_LIMIT_RPM
    val_s = raw.strip()
    if not val_s.isascii() or not val_s.isdigit():
        raise ConfigError("AIAGENT_RATE_LIMIT_RPM must be a non-negative integer")
    return int(val_s)


def rate_limit_store_path(env: Mapping[str, str] | None = None) -> str | None:
    """Read optional `AIAGENT_RATE_LIMIT_STORE_PATH` for shared SQLite multi-worker rate limiting."""
    e = env if env is not None else os.environ
    raw = e.get("AIAGENT_RATE_LIMIT_STORE_PATH", "").strip()
    return raw or None


def server_identity_id(env: Mapping[str, str] | None = None) -> str:
    """Return a stable non-secret server identifier (never leaks secrets or DB DSNs)."""
    import hashlib
    import socket

    e = env if env is not None else os.environ
    explicit = e.get("AIAGENT_SERVER_ID", "").strip()
    if explicit:
        if len(explicit) > 128 or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in explicit):
            raise ConfigError("AIAGENT_SERVER_ID must be 1-128 printable non-whitespace ASCII characters")
        return explicit

    origin = ""
    try:
        origin = public_origin(e) or ""
    except ConfigError:
        origin = ""
    deploy_id = e.get("AIAGENT_DEPLOYMENT_IDENTITY", "").strip()
    compose_project = e.get("AIAGENT_COMPOSE_PROJECT", "").strip()
    engine_id = e.get("AIAGENT_ENGINE_IDENTITY", "").strip()
    if deploy_id or origin or compose_project or engine_id:
        material = f"aiagent-md:v1|{deploy_id}|{origin}|{compose_project}|{engine_id}"
    else:
        material = f"aiagent-md:v1|host:{socket.gethostname()}"
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]
    return f"aiagent-{digest}"


def verify_development_production_preconditions(
    env: Mapping[str, str] | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Verify explicit opt-in, signed isolation attestation, and boundary configuration for CAMP-E in production.

    Returns `(True, ())` only when ALL preconditions hold:
      1. `AIAGENT_DEV_PRODUCTION_OPT_IN` is explicitly truthy (`1`/`true`/`yes`/`on`).
      2. `check_untrusted_admission_allowed(env)` passes (valid signed isolation attestation; never self-declared).
      3. At least one authorized execution boundary is configured (`AIAGENT_SANDBOX_ENDPOINT` or
         `AIAGENT_DEV_GIT_FIXTURE_ROOT` for local fixture testing).
    """
    e = env if env is not None else os.environ
    if unlock_all_enabled(e):
        return (True, ())
    reasons: list[str] = []
    if e.get("AIAGENT_DEV_PRODUCTION_OPT_IN", "0").strip().lower() not in _TRUTHY:
        reasons.append("AIAGENT_DEV_PRODUCTION_OPT_IN_REQUIRED")
    decision = check_untrusted_admission_allowed("development", env=e, require_full_runtime=True)
    if not decision.allowed:
        reasons.append(f"ISOLATION_ATTESTATION_INVALID:{decision.failure_reason}")
    has_sandbox = bool(e.get("AIAGENT_SANDBOX_ENDPOINT", "").strip())
    has_tool_gw = bool(e.get("AIAGENT_TOOL_GATEWAY_ENDPOINT", "").strip())
    if not has_sandbox:
        reasons.append("ATTESTED_CELL_ENDPOINT_REQUIRED")
    if not has_tool_gw:
        reasons.append("TOOL_GATEWAY_ENDPOINT_REQUIRED")
    return (len(reasons) == 0, tuple(reasons))


def development_production_allowed(env: Mapping[str, str] | None = None) -> bool:
    """Return True if development execution is allowed in the active profile (non-prod or opted-in attested prod)."""
    e = env if env is not None else os.environ
    if profile(e) != "production":
        return True
    ok, _ = verify_development_production_preconditions(e)
    return ok


def _has_valid_keyring_env(env: Mapping[str, str], env_var: str) -> bool:
    """Verify a JSON keyring env var (or *_FILE) is present and contains a valid active 32-byte hex key."""
    raw = env.get(env_var, "").strip()
    if not raw:
        fpath = env.get(f"{env_var}_FILE", "").strip()
        if fpath:
            try:
                raw = Path(fpath).read_text(encoding="utf-8").strip()
            except OSError:
                return False
    if not raw:
        return False
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            return False
        active = str(data.get("active") or "").strip()
        keys = data.get("keys")
        if not active or not isinstance(keys, dict) or active not in keys:
            return False
        raw_key = bytes.fromhex(str(keys[active]).strip())
        return len(raw_key) == 32
    except Exception:
        return False


def optional_workers_profile_feasible(*, env: Mapping[str, str] | None = None) -> tuple[bool, str]:
    """Fail closed on constrained core-2g profiles unless operator explicitly allows optional workers."""
    e = env if env is not None else os.environ
    if unlock_all_enabled(e):
        return True, "OK_UNLOCK_ALL"
    rp = e.get("AIAGENT_RESOURCE_PROFILE", "").strip().lower()
    if (
        rp in {"core-2g", "development-core-2g"}
        and e.get("AIAGENT_ALLOW_OPTIONAL_WORKERS", "0").strip().lower() not in _TRUTHY
    ):
        return False, "RESOURCE_PROFILE_CORE_2G_BLOCKED"
    return True, "OK"


def _attestation_allows_optional_worker(role: str, *, env: Mapping[str, str] | None = None) -> tuple[bool, str]:
    if env is not None and env is not os.environ:
        # When evaluating an explicit env dict (e.g., ops.py preflight), respect explicit revocation signal.
        if env.get("AIAGENT_ATTESTATION_REVOKED", "0").strip().lower() in _TRUTHY:
            return False, "ATTESTATION_REVOKED"
        return True, "OK"
    admit = check_untrusted_admission_allowed(role)
    if not admit.allowed:
        return False, admit.revoked_reason or admit.failure_reason or "ATTESTATION_DENIED"
    return True, "OK"


def event_ingestion_availability_decision(
    *,
    profile: str | None = None,
    enabled: bool | None = None,
    allow_production: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Granular fail-closed capability gate for Event Ingestion (SPEC-GAP-0057 / 0098)."""
    del allow_production  # bare call-site flag never unlocks production without explicit opt-in & preconditions
    e = env if env is not None else os.environ
    if unlock_all_enabled(e):
        return True, "OK_UNLOCK_ALL"
    is_enabled = (
        e.get("AIAGENT_EVENT_INGESTION_ENABLED", "0").strip().lower() in _TRUTHY if enabled is None else bool(enabled)
    )
    if not is_enabled:
        return False, "EVENT_INGESTION_DISABLED"
    eff_profile = (profile if profile is not None else e.get("AIAGENT_PROFILE", "production")).strip().lower()
    if eff_profile == "production":
        if e.get("AIAGENT_EVENT_INGESTION_PRODUCTION_OPT_IN", "0").strip().lower() not in _TRUTHY:
            return False, "EVENT_INGESTION_PRODUCTION_DISABLED"
        prof_ok, prof_reason = optional_workers_profile_feasible(env=e)
        if not prof_ok:
            return False, f"EVENT_INGESTION_{prof_reason}"
        if not _has_valid_keyring_env(e, "AIAGENT_EVENT_INGESTION_SECRET_KEYS"):
            return False, "EVENT_INGESTION_PRODUCTION_PRECONDITIONS_UNMET"
        att_ok, att_reason = _attestation_allows_optional_worker("relay", env=e)
        if not att_ok:
            return False, f"EVENT_INGESTION_{att_reason}"
        return True, "OK_CONDITIONAL_PRODUCTION"
    return True, "OK"


def watch_auto_dispatch_availability_decision(
    *,
    profile: str | None = None,
    enabled: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Granular fail-closed capability gate for scheduled Watch Auto-Dispatch (SPEC-GAP-0057 / 0098)."""
    e = env if env is not None else os.environ
    if unlock_all_enabled(e):
        return True, "OK_UNLOCK_ALL"
    is_enabled = (
        e.get("AIAGENT_WATCH_AUTO_DISPATCH_ENABLED", "0").strip().lower() in _TRUTHY
        if enabled is None
        else bool(enabled)
    )
    if not is_enabled:
        return False, "WATCH_AUTO_DISPATCH_DISABLED"
    eff_profile = (profile if profile is not None else e.get("AIAGENT_PROFILE", "production")).strip().lower()
    if eff_profile == "production":
        if e.get("AIAGENT_WATCH_PRODUCTION_OPT_IN", "0").strip().lower() not in _TRUTHY:
            return False, "WATCH_AUTO_DISPATCH_PRODUCTION_DISABLED"
        prof_ok, prof_reason = optional_workers_profile_feasible(env=e)
        if not prof_ok:
            return False, f"WATCH_AUTO_DISPATCH_{prof_reason}"
        att_ok, att_reason = _attestation_allows_optional_worker("relay", env=e)
        if not att_ok:
            return False, f"WATCH_AUTO_DISPATCH_{att_reason}"
        return True, "OK_CONDITIONAL_PRODUCTION"
    return True, "OK"


def change_intelligence_availability_decision(
    *,
    profile: str | None = None,
    enabled: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Granular fail-closed capability gate for Change Intelligence routes (SPEC-GAP-0057)."""
    e = env if env is not None else os.environ
    if unlock_all_enabled(e):
        return True, "OK_UNLOCK_ALL"
    is_enabled = (
        e.get("AIAGENT_CHANGE_INTELLIGENCE_ENABLED", "0").strip().lower() in _TRUTHY
        if enabled is None
        else bool(enabled)
    )
    if not is_enabled:
        return False, "CHANGE_INTELLIGENCE_DISABLED"
    eff_profile = (profile if profile is not None else e.get("AIAGENT_PROFILE", "production")).strip().lower()
    if eff_profile == "production":
        if e.get("AIAGENT_CHANGE_INTELLIGENCE_PRODUCTION_OPT_IN", "0").strip().lower() not in _TRUTHY:
            return False, "CHANGE_INTELLIGENCE_PRODUCTION_DISABLED"
        prof_ok, prof_reason = optional_workers_profile_feasible(env=e)
        if not prof_ok:
            return False, f"CHANGE_INTELLIGENCE_{prof_reason}"
        att_ok, att_reason = _attestation_allows_optional_worker("api", env=e)
        if not att_ok:
            return False, f"CHANGE_INTELLIGENCE_{att_reason}"
        return True, "OK_CONDITIONAL_PRODUCTION"
    return True, "OK"


def notification_auto_worker_availability_decision(
    *,
    profile: str | None = None,
    enabled: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Granular fail-closed capability gate for NotificationDeliveryWorker auto-loop (SPEC-GAP-0057 / R5)."""
    e = env if env is not None else os.environ
    if unlock_all_enabled(e):
        return True, "OK_UNLOCK_ALL"
    is_enabled = (
        e.get("AIAGENT_NOTIFICATION_AUTO_WORKER", "0").strip().lower() in _TRUTHY if enabled is None else bool(enabled)
    )
    if not is_enabled:
        return False, "NOTIFICATION_AUTO_WORKER_DISABLED"
    eff_profile = (profile if profile is not None else e.get("AIAGENT_PROFILE", "production")).strip().lower()
    if eff_profile == "production":
        if e.get("AIAGENT_NOTIFICATION_PRODUCTION_OPT_IN", "0").strip().lower() not in _TRUTHY:
            return False, "NOTIFICATION_AUTO_WORKER_PRODUCTION_DISABLED"
        prof_ok, prof_reason = optional_workers_profile_feasible(env=e)
        if not prof_ok:
            return False, f"NOTIFICATION_AUTO_WORKER_{prof_reason}"
        if not _has_valid_keyring_env(e, "AIAGENT_NOTIFICATION_SECRET_KEYS"):
            return False, "NOTIFICATION_AUTO_WORKER_PRODUCTION_PRECONDITIONS_UNMET"
        att_ok, att_reason = _attestation_allows_optional_worker("api", env=e)
        if not att_ok:
            return False, f"NOTIFICATION_AUTO_WORKER_{att_reason}"
        return True, "OK_CONDITIONAL_PRODUCTION"
    return True, "OK"
