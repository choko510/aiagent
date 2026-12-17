"""Recovery incarnation fencing, production preflight check, untrusted admission audit, and cost/latency observability (BE-55..59, D1, R1-05, R2-01, R2-03)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime

from . import config, docker_attestation

UntrustedAdmissionDecision = config.UntrustedAdmissionDecision
UntrustedAdmissionError = config.UntrustedAdmissionError


def check_untrusted_admission_allowed(
    service_name: str,
    *,
    env: Mapping[str, str] | None = None,
    require_full_runtime: bool = True,
    now: datetime | None = None,
) -> UntrustedAdmissionDecision:
    """Check live attestation validity, phase (`FULL_RUNTIME_VERIFIED` for untrusted admission), and revocation state."""
    return config.check_untrusted_admission_allowed(
        service_name,
        env=env,
        require_full_runtime=require_full_runtime,
        now=now,
    )


def require_untrusted_admission(
    service_name: str,
    *,
    env: Mapping[str, str] | None = None,
    require_full_runtime: bool = True,
    now: datetime | None = None,
) -> UntrustedAdmissionDecision:
    """Require live attestation for untrusted execution admission; raises UntrustedAdmissionError on denial."""
    return config.require_untrusted_admission(
        service_name,
        env=env,
        require_full_runtime=require_full_runtime,
        now=now,
    )


@dataclass(frozen=True, slots=True)
class ProductionPreflightReport:
    passed: bool
    environment: str
    missing_requirements: tuple[str, ...] = field(default_factory=tuple)
    deployment_mode: str = "docker"
    attestation_phase: str | None = None
    deployment_identity: str | None = None
    attestation_revoked: bool = False


def evaluate_production_preflight(
    *,
    profile: str,
    kvm_attested: bool = False,
    sentinel_reachable: bool,
    rls_enabled: bool,
    production_hard_off_intact: bool,
    docker_attested: bool | None = None,
    deployment_mode: str | None = None,
    attestation_expired: bool = False,
    attestation_phase: str | None = None,
    deployment_identity: str | None = None,
    attestation_revoked: bool = False,
    require_full_runtime: bool = False,
) -> ProductionPreflightReport:
    """Fail-closed production preflight: supports Docker-first and Legacy KVM without downgrading invariants."""
    eff_mode = deployment_mode or ("docker" if docker_attested is not None else "kvm")
    canonical_phase = docker_attestation.normalize_attestation_phase(attestation_phase)
    eff_revoked = bool(attestation_revoked) or canonical_phase == docker_attestation.AttestationPhase.REVOKED
    eff_expired = bool(attestation_expired) or canonical_phase == docker_attestation.AttestationPhase.EXPIRED

    missing: list[str] = []
    if profile == "production":
        if eff_mode == "docker":
            if not bool(docker_attested):
                missing.append("docker_isolation_attestation")
            if eff_revoked:
                missing.append("docker_isolation_attestation_revoked")
            if eff_expired:
                missing.append("docker_isolation_attestation_expired")
            if require_full_runtime and canonical_phase != docker_attestation.AttestationPhase.FULL_RUNTIME_VERIFIED:
                missing.append("docker_isolation_attestation_full_runtime_required")
        elif not kvm_attested:
            missing.append("kvm_isolation_attestation")
        if not sentinel_reachable:
            missing.append("sentinel_authority")
        if not rls_enabled:
            missing.append("postgres_rls")
        if not production_hard_off_intact:
            missing.append("production_hard_off_guard")
    return ProductionPreflightReport(
        passed=len(missing) == 0,
        environment=profile,
        missing_requirements=tuple(missing),
        deployment_mode=eff_mode,
        attestation_phase=attestation_phase,
        deployment_identity=deployment_identity,
        attestation_revoked=eff_revoked,
    )


@dataclass(slots=True)
class RestoreIncarnationFence:
    """Prevents stale pre-restore workers or duplicate deliveries from mutating state after backup/restore."""

    incarnation: int = 1
    _processed_keys: set[str] = field(default_factory=set)
    _revoked_leases: set[str] = field(default_factory=set)

    def bump_incarnation_on_restore(self) -> int:
        self.incarnation += 1
        return self.incarnation

    def revoke_lease(self, lease_id: str) -> None:
        self._revoked_leases.add(lease_id)

    def admit_mutation(self, *, worker_incarnation: int, lease_id: str, idempotency_key: str) -> tuple[bool, str]:
        if worker_incarnation != self.incarnation:
            return False, f"stale incarnation {worker_incarnation} != {self.incarnation}"
        if lease_id in self._revoked_leases:
            return False, f"lease {lease_id!r} revoked"
        if idempotency_key in self._processed_keys:
            return False, f"duplicate delivery {idempotency_key!r}"
        self._processed_keys.add(idempotency_key)
        return True, "admitted"


@dataclass(slots=True)
class CostLatencyRecord:
    task_id: str
    llm_calls: int
    input_tokens: int
    output_tokens: int
    cached_tokens: int
    cost_micro_usd: int
    latency_ms: float


class ObservabilityCostTracer:
    """Aggregates cost, token, cache, and latency metrics per campaign/task."""

    def __init__(self) -> None:
        self._records: list[CostLatencyRecord] = []

    def record(self, rec: CostLatencyRecord) -> None:
        self._records.append(rec)

    def summary(self) -> dict[str, object]:
        if not self._records:
            return {
                "count": 0,
                "total_llm_calls": 0,
                "total_cost_micro_usd": 0,
                "p50_latency_ms": 0.0,
                "p95_latency_ms": 0.0,
            }
        lats = sorted(r.latency_ms for r in self._records)
        p50 = lats[len(lats) // 2]
        p95 = lats[min(len(lats) - 1, int(len(lats) * 0.95))]
        return {
            "count": len(self._records),
            "total_llm_calls": sum(r.llm_calls for r in self._records),
            "total_input_tokens": sum(r.input_tokens for r in self._records),
            "total_output_tokens": sum(r.output_tokens for r in self._records),
            "total_cached_tokens": sum(r.cached_tokens for r in self._records),
            "total_cost_micro_usd": sum(r.cost_micro_usd for r in self._records),
            "p50_latency_ms": round(p50, 2),
            "p95_latency_ms": round(p95, 2),
        }
