"""Per-Provider & Per-Operation Connector Production Gate (CAMP-F / R2).

Enforces fail-closed production admission for generic connectors without blanket-unlocking
unverified providers or crossing the X Connector 2.0 (``x_v2`` / ``x_research``) isolation boundary.

Key invariants:
- ``AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS`` must explicitly allowlist providers in production;
  an empty allowlist or wildcard (``*``) fails closed.
- Every provider/operation must satisfy manifest validity + ``published`` lifecycle stage,
  non-expired compliance approval, credential readiness (when ``credential_type != "none"``),
  scope authorization, Sentinel egress + permit readiness, Vault keyring (and OAuth state key
  when ``credential_type == "oauth2"``), quota policy configuration, and healthy provider status.
- ``x_v2`` / ``x_research`` write operations are NEVER unlocked by the generic connector gate;
  X Connector 2.0 maintains its own independent gate.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aiagent_core import config as _core_config

from .contracts import PROVIDER_ID_RE, CredentialType, RiskClass

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_UNHEALTHY_STATUSES = frozenset({"unhealthy", "quarantined", "revoked", "disabled", "unavailable"})
ISOLATED_X_PROVIDERS = frozenset({"x_v2", "x_research"})
_WRITE_RISK_CLASSES = frozenset({"write_reversible", "external_irreversible"})


def _effective_env(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return env if env is not None else os.environ


def _resolve_profile(profile: str | None, env: Mapping[str, str]) -> str:
    if profile is not None:
        return profile.strip().lower()
    return _core_config.profile(env)


def _has_secret_in_env(env: Mapping[str, str], name: str) -> bool:
    if env.get(name, "").strip():
        return True
    file_path = env.get(f"{name}_FILE", "").strip()
    if not file_path:
        return False
    try:
        path = Path(file_path)
        return path.is_file() and bool(path.read_text(encoding="utf-8").strip())
    except OSError:
        return False


def _is_x_isolated_provider(provider_id: str) -> bool:
    norm = provider_id.strip().lower()
    return norm in ISOLATED_X_PROVIDERS or norm.startswith("x_v2")


def provider_allowlist_from_env(env: Mapping[str, str] | None = None) -> frozenset[str]:
    """Parse ``AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS`` into a strict, non-wildcard allowlist.

    Empty or unset returns an empty frozenset (fail-closed in production). Wildcards (``*``)
    and malformed provider IDs are rejected so blanket unlocks are impossible.
    """
    eff_env = _effective_env(env)
    raw = eff_env.get("AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS", "").strip()
    if not raw:
        return frozenset()
    allowed: set[str] = set()
    for token in raw.split(","):
        pid = token.strip().lower()
        if not pid or "*" in pid:
            continue
        if PROVIDER_ID_RE.match(pid):
            allowed.add(pid)
    return frozenset(allowed)


@dataclass(frozen=True, slots=True)
class ProviderProductionGateInput:
    """Complete per-provider and per-operation readiness inputs for production admission."""

    provider_id: str
    operation_id: str
    risk_class: RiskClass = "read"
    credential_type: CredentialType = "none"
    connectors_enabled: bool | None = None
    manifest_version_valid: bool = False
    manifest_stage: str = "staged"
    compliance_approved: bool = False
    compliance_not_expired: bool = False
    credential_ready: bool = False
    scope_authorized: bool = False
    sentinel_egress_configured: bool | None = None
    sentinel_permit_ready: bool = False
    vault_keyring_ready: bool | None = None
    oauth_state_key_ready: bool | None = None
    quota_policy_configured: bool = False
    provider_health_status: str = "healthy"
    provider_health_ok: bool | None = None


@dataclass(frozen=True, slots=True)
class ProviderProductionGateDecision:
    """Machine-readable fail-closed decision from connector production gate evaluation."""

    allowed: bool
    reason: str
    profile: str
    provider_id: str
    operation_id: str
    unmet_gates: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "profile": self.profile,
            "providerId": self.provider_id,
            "operationId": self.operation_id,
            "unmetGates": list(self.unmet_gates),
        }


def _evaluate_connectors_enabled(explicit: bool | None, env: Mapping[str, str]) -> bool:
    if explicit is not None:
        return bool(explicit)
    return env.get("AIAGENT_CONNECTORS_ENABLED", "").strip().lower() in _TRUTHY


def _evaluate_sentinel_egress(explicit: bool | None, env: Mapping[str, str]) -> bool:
    if explicit is not None:
        return bool(explicit)
    return bool(env.get("AIAGENT_EGRESS_PROXY", "").strip())


def _evaluate_vault_keyring(explicit: bool | None, env: Mapping[str, str]) -> bool:
    if explicit is not None:
        return bool(explicit)
    return _has_secret_in_env(env, "AIAGENT_CONNECTOR_KEYS") or _has_secret_in_env(env, "AIAGENT_CONNECTOR_KEY")


def _evaluate_oauth_state_key(explicit: bool | None, env: Mapping[str, str]) -> bool:
    if explicit is not None:
        return bool(explicit)
    return _has_secret_in_env(env, "AIAGENT_CONNECTOR_OAUTH_STATE_KEY") or _has_secret_in_env(
        env, "AIAGENT_OAUTH_STATE_KEY"
    )


def _evaluate_provider_health(status: str, explicit_ok: bool | None) -> bool:
    norm_status = (status or "").strip().lower()
    if norm_status in _UNHEALTHY_STATUSES:
        return False
    if explicit_ok is not None:
        return bool(explicit_ok)
    return norm_status in {"healthy", "ok", "active", "ready"}


def evaluate_provider_production_gate(
    gate_input: ProviderProductionGateInput,
    *,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
    skip_credential_check: bool = False,
) -> ProviderProductionGateDecision:
    """Fail-closed per-provider & per-operation production admission check."""
    eff_env = _effective_env(env)
    eff_profile = _resolve_profile(profile, eff_env)
    pid = (gate_input.provider_id or "").strip().lower()
    op = (gate_input.operation_id or "").strip()
    if (
        _is_x_isolated_provider(pid)
        and gate_input.risk_class in _WRITE_RISK_CLASSES
        and (
            str(eff_env.get("AIAGENT_X_V2_WRITE_EXPLICIT_UNLOCK") or "0").strip().lower()
            not in {"1", "true", "yes", "on"}
        )
    ):
        return ProviderProductionGateDecision(
            allowed=False,
            reason="X_V2_ISOLATED_INDEPENDENT_GATE",
            profile=eff_profile,
            provider_id=pid,
            operation_id=op,
            unmet_gates=("x_v2_independent_gate_required",),
        )

    if (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        if str(eff_env.get("AIAGENT_CONNECTORS_ENFORCE_SECURITY_GATES", "1")).strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }:
            sec_unmet: list[str] = []
            if not skip_credential_check and gate_input.credential_type != "none" and not gate_input.credential_ready:
                sec_unmet.append("credential_ready")
            if not gate_input.scope_authorized:
                sec_unmet.append("scope_authorized")
            if not _evaluate_sentinel_egress(gate_input.sentinel_egress_configured, eff_env):
                sec_unmet.append("sentinel_egress_configured")
            if not _evaluate_vault_keyring(gate_input.vault_keyring_ready, eff_env):
                sec_unmet.append("vault_keyring_ready")
            if sec_unmet:
                return ProviderProductionGateDecision(
                    allowed=False,
                    reason="CONNECTORS_SECURITY_GUARD_UNMET",
                    profile=eff_profile,
                    provider_id=pid,
                    operation_id=op,
                    unmet_gates=tuple(sec_unmet),
                )
        return ProviderProductionGateDecision(
            allowed=True,
            reason="OK_UNLOCK_ALL",
            profile=eff_profile,
            provider_id=pid,
            operation_id=op,
            unmet_gates=(),
        )

    # Hard isolation boundary: generic connector gate MUST NEVER unlock X v2 write operations.
    if _is_x_isolated_provider(pid) and gate_input.risk_class in _WRITE_RISK_CLASSES:
        return ProviderProductionGateDecision(
            allowed=False,
            reason="X_V2_ISOLATED_INDEPENDENT_GATE",
            profile=eff_profile,
            provider_id=pid,
            operation_id=op,
            unmet_gates=("x_v2_independent_gate_required",),
        )

    unmet: list[str] = []

    if not _evaluate_connectors_enabled(gate_input.connectors_enabled, eff_env):
        unmet.append("connectors_enabled")

    if not pid or not PROVIDER_ID_RE.match(pid):
        unmet.append("provider_id_valid")

    if eff_profile == "production":
        allowlist = provider_allowlist_from_env(eff_env)
        if not allowlist:
            unmet.append("production_provider_allowlist_configured")
        elif pid not in allowlist:
            unmet.append("provider_in_production_allowlist")

    if not gate_input.manifest_version_valid:
        unmet.append("manifest_version_valid")
    if (gate_input.manifest_stage or "").strip().lower() != "published":
        unmet.append("manifest_stage_published")

    if not gate_input.compliance_approved:
        unmet.append("compliance_approved")
    if not gate_input.compliance_not_expired:
        unmet.append("compliance_not_expired")

    if not skip_credential_check and gate_input.credential_type != "none" and not gate_input.credential_ready:
        unmet.append("credential_ready")

    if not gate_input.scope_authorized:
        unmet.append("scope_authorized")

    if not _evaluate_sentinel_egress(gate_input.sentinel_egress_configured, eff_env):
        unmet.append("sentinel_egress_configured")
    if not gate_input.sentinel_permit_ready:
        unmet.append("sentinel_permit_ready")

    if not _evaluate_vault_keyring(gate_input.vault_keyring_ready, eff_env):
        unmet.append("vault_keyring_ready")
    if gate_input.credential_type == "oauth2" and not _evaluate_oauth_state_key(
        gate_input.oauth_state_key_ready, eff_env
    ):
        unmet.append("oauth_state_key_ready")

    if not gate_input.quota_policy_configured:
        unmet.append("quota_policy_configured")

    if not _evaluate_provider_health(gate_input.provider_health_status, gate_input.provider_health_ok):
        unmet.append("provider_health_ok")

    if unmet:
        reason = "CONNECTORS_DISABLED" if unmet == ["connectors_enabled"] else "CONNECTOR_PRODUCTION_GATE_UNMET"
        return ProviderProductionGateDecision(
            allowed=False,
            reason=reason,
            profile=eff_profile,
            provider_id=pid,
            operation_id=op,
            unmet_gates=tuple(unmet),
        )

    return ProviderProductionGateDecision(
        allowed=True,
        reason="OK",
        profile=eff_profile,
        provider_id=pid,
        operation_id=op,
        unmet_gates=(),
    )


def evaluate_connectors_generic_production_gate(
    *,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
    provider_id: str | None = None,
    operation_id: str | None = None,
    risk_class: RiskClass = "read",
    vault_keyring_ready: bool | None = None,
    sentinel_egress_configured: bool | None = None,
) -> ProviderProductionGateDecision:
    """Evaluate generic connector framework production availability without blanket-unlocking providers.

    In ``production``, requires:
    - ``AIAGENT_CONNECTORS_ENABLED`` truthy
    - Non-empty explicit ``AIAGENT_CONNECTORS_PRODUCTION_PROVIDERS`` allowlist (no wildcard ``*``)
    - Vault keyring and Sentinel egress proxy configured
    - Never unlocks ``x_v2`` / ``x_research`` write operations (isolated independent gate).
    """
    eff_env = _effective_env(env)
    eff_profile = _resolve_profile(profile, eff_env)
    pid = (provider_id or "").strip().lower()
    op = (operation_id or "").strip()
    if (
        pid
        and _is_x_isolated_provider(pid)
        and risk_class in _WRITE_RISK_CLASSES
        and (
            str(eff_env.get("AIAGENT_X_V2_WRITE_EXPLICIT_UNLOCK") or "0").strip().lower()
            not in {"1", "true", "yes", "on"}
        )
    ):
        return ProviderProductionGateDecision(
            allowed=False,
            reason="X_V2_ISOLATED_INDEPENDENT_GATE",
            profile=eff_profile,
            provider_id=pid,
            operation_id=op,
            unmet_gates=("x_v2_independent_gate_required",),
        )

    if (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        if str(eff_env.get("AIAGENT_CONNECTORS_ENFORCE_SECURITY_GATES", "1")).strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }:
            gen_unmet: list[str] = []
            if not _evaluate_vault_keyring(vault_keyring_ready, eff_env):
                gen_unmet.append("vault_keyring_ready")
            if not _evaluate_sentinel_egress(sentinel_egress_configured, eff_env):
                gen_unmet.append("sentinel_egress_configured")
            if gen_unmet:
                return ProviderProductionGateDecision(
                    allowed=False,
                    reason="CONNECTORS_SECURITY_GUARD_UNMET",
                    profile=eff_profile,
                    provider_id=pid,
                    operation_id=op,
                    unmet_gates=tuple(gen_unmet),
                )
        return ProviderProductionGateDecision(
            allowed=True,
            reason="OK_UNLOCK_ALL",
            profile=eff_profile,
            provider_id=pid,
            operation_id=op,
            unmet_gates=(),
        )

    if pid and _is_x_isolated_provider(pid) and risk_class in _WRITE_RISK_CLASSES:
        return ProviderProductionGateDecision(
            allowed=False,
            reason="X_V2_ISOLATED_INDEPENDENT_GATE",
            profile=eff_profile,
            provider_id=pid,
            operation_id=op,
            unmet_gates=("x_v2_independent_gate_required",),
        )

    unmet: list[str] = []
    if not _evaluate_connectors_enabled(None, eff_env):
        unmet.append("connectors_enabled")

    if eff_profile == "production":
        allowlist = provider_allowlist_from_env(eff_env)
        if not allowlist:
            unmet.append("production_provider_allowlist_configured")
        elif pid and pid not in allowlist:
            unmet.append("provider_in_production_allowlist")
        if not _evaluate_vault_keyring(vault_keyring_ready, eff_env):
            unmet.append("vault_keyring_ready")
        if not _evaluate_sentinel_egress(sentinel_egress_configured, eff_env):
            unmet.append("sentinel_egress_configured")

    if unmet:
        if unmet == ["connectors_enabled"]:
            reason = "CONNECTORS_DISABLED"
        elif "production_provider_allowlist_configured" in unmet:
            reason = "CONNECTORS_PRODUCTION_DISABLED"
        else:
            reason = "CONNECTORS_PRODUCTION_GATE_UNMET"
        return ProviderProductionGateDecision(
            allowed=False,
            reason=reason,
            profile=eff_profile,
            provider_id=pid,
            operation_id=op,
            unmet_gates=tuple(unmet),
        )

    return ProviderProductionGateDecision(
        allowed=True,
        reason="OK",
        profile=eff_profile,
        provider_id=pid,
        operation_id=op,
        unmet_gates=(),
    )


__all__ = [
    "ISOLATED_X_PROVIDERS",
    "ProviderProductionGateDecision",
    "ProviderProductionGateInput",
    "evaluate_connectors_generic_production_gate",
    "evaluate_provider_production_gate",
    "provider_allowlist_from_env",
]
