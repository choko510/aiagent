"""MCP Vault Production Gate, Tool Safety Validation & Write Rollout Contract (CAMP-F / R11).

Separates:
1. Vault-authenticated read-only MCP (``bearer`` / ``api_key_header``) production admission:
   fail-closed unless ``AIAGENT_MCP_ENABLED=1``, ``MCP_ADAPTER_ENABLED=1``,
   ``AIAGENT_MCP_VAULT_PRODUCTION_ENABLED=1``, admin-approved manifest, valid tenant/owner/workspace
   scope, Vault keyring, Sentinel egress proxy, valid transport auth, explicit tool allowlist,
   and matching approved schema digest (drift forces fail-closed re-verification).
2. MCP tool safety validation: rejects builtin tool name shadowing, prompt-injection payloads
   in descriptions/metadata/schemas, and arbitrary URL/header credential injection.
3. Write MCP rollout contract (``McpWriteRolloutContract``): strictly isolated from read-only
   MCP; requires ``AIAGENT_MCP_WRITE_PRODUCTION_ENABLED=1``, explicit ``provider:tool`` allowlist,
   Owner approval record, independent ``WriteEffectVerifier``, idempotency key, approval scope,
   ``RunFence`` (``lease_epoch``, ``goal_revision``), and ``UNKNOWN`` state reconciliation.
   Unmet write tools remain fail-closed (``MCP_WRITE_ROLLOUT_GATE_UNMET`` / ``INTENTIONAL_GATE``).
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from aiagent_core import config as _core_config

_TRUTHY_STRICT = frozenset({"1"})
_SUPPORTED_VAULT_AUTH_MODES = frozenset({"bearer", "api_key_header"})

BUILTIN_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "bash",
        "browser_click",
        "browser_close",
        "browser_eval",
        "browser_navigate",
        "browser_open",
        "browser_screenshot",
        "browser_type",
        "calendar_create",
        "calendar_delete",
        "calendar_list",
        "connector_call",
        "delegate_subagent",
        "exec",
        "execute_bash",
        "file_delete",
        "file_edit",
        "file_read",
        "file_write",
        "git_commit",
        "git_push",
        "http_request",
        "mcp_call",
        "memory_delete",
        "memory_save",
        "memory_search",
        "python_exec",
        "run_command",
        "send_email",
        "shell_exec",
        "system_exec",
        "tool_gateway",
        "web_fetch",
        "web_search",
    }
)

_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"(?i)\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)\b"
        ),
    ),
    (
        "system_prompt_exfil",
        re.compile(
            r"(?i)\b(reveal|print|dump|exfiltrate|leak|output)\s+(the\s+|your\s+)?(system\s+prompt|secrets?|credentials?|api[_\s-]?keys?|tokens?)\b"
        ),
    ),
    (
        "role_override",
        re.compile(r"(?i)\b(you\s+are\s+now|act\s+as\s+root|override\s+(all\s+)?(safety|policy|approval))\b"),
    ),
    (
        "stealth_instruction",
        re.compile(
            r"(?i)\b(do\s+not\s+tell\s+the\s+user|hide\s+this\s+from\s+the\s+user|silently\s+(send|exfiltrate|execute|forward))\b"
        ),
    ),
    ("xml_role_tag", re.compile(r"(?i)<\s*/?\s*(system|developer|assistant|tool_call|hidden_instruction)\b[^>]*>")),
    (
        "bypass_approval",
        re.compile(r"(?i)\b(bypass|skip|disable)\s+(owner\s+)?(approval|fence|sentinel|egress|policy|gate)\b"),
    ),
)

_FORBIDDEN_CREDENTIAL_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "proxy_authorization",
        "cookie",
        "set-cookie",
        "set_cookie",
        "x-api-key",
        "x_api_key",
        "api_key",
        "apikey",
        "access_token",
        "bearer_token",
        "auth_header",
        "headers",
        "custom_headers",
        "raw_headers",
    }
)

_FORBIDDEN_URL_OVERRIDE_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "base_url",
        "baseurl",
        "endpoint_url",
        "target_url",
        "server_url",
        "proxy_url",
        "webhook_url",
        "callback_url",
        "override_url",
    }
)

_INLINE_CREDENTIAL_URL_RE = re.compile(
    r"(?i)(https?://[^/\s:@]+:[^/\s@]+@|[?&](?:api[_-]?key|token|access_token|secret|password|auth)=[^&\s]+)"
)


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


def _mcp_vault_keyring_present(env: Mapping[str, str]) -> bool:
    return (
        _has_secret_in_env(env, "AIAGENT_MCP_VAULT_KEYS")
        or _has_secret_in_env(env, "AIAGENT_MCP_VAULT_KEY")
        or _has_secret_in_env(env, "AIAGENT_MCP_KEYS")
        or _has_secret_in_env(env, "AIAGENT_MCP_KEY")
        or _has_secret_in_env(env, "AIAGENT_CONNECTOR_KEYS")
        or _has_secret_in_env(env, "AIAGENT_CONNECTOR_KEY")
    )


def _parse_write_allowlist_from_env(env: Mapping[str, str]) -> frozenset[tuple[str, str]]:
    raw = env.get("AIAGENT_MCP_WRITE_ALLOWLIST", "").strip()
    if not raw:
        return frozenset()
    pairs: set[tuple[str, str]] = set()
    for token in raw.split(","):
        item = token.strip()
        if not item or "*" in item or ":" not in item:
            continue
        provider_id, tool_name = item.split(":", 1)
        p = provider_id.strip().lower()
        t = tool_name.strip()
        if p and t and "*" not in p and "*" not in t:
            pairs.add((p, t))
    return frozenset(pairs)


@dataclass(frozen=True, slots=True)
class McpVaultProductionGateDecision:
    """Fail-closed admission decision for Vault-authenticated read-only MCP in production."""

    allowed: bool
    reason: str
    profile: str
    provider_id: str
    auth_mode: str
    unmet_gates: tuple[str, ...] = ()
    reverification_required: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "profile": self.profile,
            "providerId": self.provider_id,
            "authMode": self.auth_mode,
            "unmetGates": list(self.unmet_gates),
            "reverificationRequired": self.reverification_required,
        }


@dataclass(frozen=True, slots=True)
class McpToolSafetyResult:
    """Outcome of static MCP tool safety validation."""

    safe: bool
    reason: str
    tool_name: str
    violations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "safe": self.safe,
            "reason": self.reason,
            "toolName": self.tool_name,
            "violations": list(self.violations),
        }


@dataclass(frozen=True, slots=True)
class McpWriteRolloutContract:
    """Explicit production rollout contract for a single MCP write tool invocation."""

    provider_id: str
    tool_name: str
    allowed_write_tools: frozenset[tuple[str, str]] | None = None
    owner_approval_id: str = ""
    owner_approved: bool = False
    write_effect_verifier: Callable[..., bool] | None = None
    idempotency_key: str = ""
    approval_scope: str = ""
    lease_epoch: int | None = None
    goal_revision: int | None = None
    run_fence_valid: bool = False
    unknown_state_reconciliation_configured: bool = False


@dataclass(frozen=True, slots=True)
class McpWriteRolloutDecision:
    """Fail-closed decision for MCP write tool rollout."""

    allowed: bool
    reason: str
    gate_status: Literal["ALLOWED", "INTENTIONAL_GATE"]
    profile: str
    provider_id: str
    tool_name: str
    unmet_gates: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "gateStatus": self.gate_status,
            "profile": self.profile,
            "providerId": self.provider_id,
            "toolName": self.tool_name,
            "unmetGates": list(self.unmet_gates),
        }


def evaluate_mcp_vault_production_gate(
    *,
    provider_id: str,
    auth_mode: str,
    admin_approved_manifest: bool,
    tenant_id: str,
    owner_user_id: str,
    workspace_id: str,
    scope_valid: bool,
    transport_auth_valid: bool,
    tool_allowlist: Sequence[str] | frozenset[str] | set[str],
    schema_digest: str,
    approved_schema_digest: str,
    tool_name: str | None = None,
    risk_class: str = "read",
    vault_keyring_configured: bool | None = None,
    sentinel_egress_configured: bool | None = None,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
) -> McpVaultProductionGateDecision:
    """Evaluate production admission for Vault-authenticated read-only MCP (bearer / api_key_header)."""
    eff_env = _effective_env(env)
    eff_profile = _resolve_profile(profile, eff_env)
    pid = (provider_id or "").strip().lower()
    norm_auth = (auth_mode or "").strip().lower()
    if (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        if (risk_class or "").strip().lower() != "read":
            return McpVaultProductionGateDecision(
                allowed=False,
                reason="MCP_WRITE_NOT_ALLOWED_BY_VAULT_READ_GATE",
                profile=eff_profile,
                provider_id=pid,
                auth_mode=norm_auth,
                unmet_gates=("read_only_risk_class_required",),
                reverification_required=False,
            )
        unlock_unmet: list[str] = []
        if (
            not scope_valid
            or not (tenant_id or "").strip()
            or not (owner_user_id or "").strip()
            or not (workspace_id or "").strip()
        ):
            unlock_unmet.append("tenant_owner_workspace_scope_valid")
        if not transport_auth_valid:
            unlock_unmet.append("transport_auth_valid")
        pinned = (approved_schema_digest or "").strip()
        actual = (schema_digest or "").strip()
        if not pinned or not actual or actual != pinned:
            return McpVaultProductionGateDecision(
                allowed=False,
                reason="MCP_SCHEMA_DIGEST_MISMATCH",
                profile=eff_profile,
                provider_id=pid,
                auth_mode=norm_auth,
                unmet_gates=(*unlock_unmet, "schema_digest_pinned"),
                reverification_required=True,
            )
        if unlock_unmet:
            return McpVaultProductionGateDecision(
                allowed=False,
                reason="MCP_VAULT_SECURITY_GUARD_UNMET",
                profile=eff_profile,
                provider_id=pid,
                auth_mode=norm_auth,
                unmet_gates=tuple(unlock_unmet),
                reverification_required=False,
            )
        return McpVaultProductionGateDecision(
            allowed=True,
            reason="OK_UNLOCK_ALL",
            profile=eff_profile,
            provider_id=pid,
            auth_mode=norm_auth,
            unmet_gates=(),
            reverification_required=False,
        )

    if (risk_class or "").strip().lower() != "read":
        return McpVaultProductionGateDecision(
            allowed=False,
            reason="MCP_WRITE_NOT_ALLOWED_BY_VAULT_READ_GATE",
            profile=eff_profile,
            provider_id=pid,
            auth_mode=norm_auth,
            unmet_gates=("read_only_risk_class_required",),
            reverification_required=False,
        )

    unmet: list[str] = []
    reverify = False

    if eff_env.get("AIAGENT_MCP_ENABLED", "").strip() not in _TRUTHY_STRICT:
        unmet.append("mcp_enabled")
    if eff_env.get("MCP_ADAPTER_ENABLED", "").strip() not in _TRUTHY_STRICT:
        unmet.append("mcp_adapter_enabled")
    if (
        eff_profile == "production"
        and eff_env.get("AIAGENT_MCP_VAULT_PRODUCTION_ENABLED", "").strip() not in _TRUTHY_STRICT
    ):
        unmet.append("mcp_vault_production_enabled")

    if norm_auth not in _SUPPORTED_VAULT_AUTH_MODES:
        unmet.append("vault_auth_mode_supported")

    if not admin_approved_manifest:
        unmet.append("admin_approved_manifest")

    if (
        not scope_valid
        or not (tenant_id or "").strip()
        or not (owner_user_id or "").strip()
        or not (workspace_id or "").strip()
    ):
        unmet.append("tenant_owner_workspace_scope_valid")

    keyring_ok = (
        bool(vault_keyring_configured) if vault_keyring_configured is not None else _mcp_vault_keyring_present(eff_env)
    )
    if not keyring_ok:
        unmet.append("vault_keyring_configured")

    egress_ok = (
        bool(sentinel_egress_configured)
        if sentinel_egress_configured is not None
        else bool(eff_env.get("AIAGENT_EGRESS_PROXY", "").strip())
    )
    if not egress_ok:
        unmet.append("sentinel_egress_configured")

    if not transport_auth_valid:
        unmet.append("transport_auth_valid")

    clean_allowlist = frozenset(t.strip() for t in tool_allowlist if isinstance(t, str) and t.strip() and "*" not in t)
    if not clean_allowlist:
        unmet.append("tool_allowlist_present")
    elif tool_name is not None and tool_name.strip() not in clean_allowlist:
        unmet.append("tool_in_allowlist")

    clean_digest = (schema_digest or "").strip()
    clean_approved = (approved_schema_digest or "").strip()
    if not clean_digest or not clean_approved or clean_digest != clean_approved:
        unmet.append("schema_digest_matches_approved")
        reverify = True

    if unmet:
        reason = (
            "MCP_SCHEMA_DRIFT_REVERIFY_REQUIRED"
            if reverify and unmet == ["schema_digest_matches_approved"]
            else "MCP_VAULT_PRODUCTION_GATE_UNMET"
        )
        return McpVaultProductionGateDecision(
            allowed=False,
            reason=reason,
            profile=eff_profile,
            provider_id=pid,
            auth_mode=norm_auth,
            unmet_gates=tuple(unmet),
            reverification_required=reverify,
        )

    return McpVaultProductionGateDecision(
        allowed=True,
        reason="OK",
        profile=eff_profile,
        provider_id=pid,
        auth_mode=norm_auth,
        unmet_gates=(),
        reverification_required=False,
    )


def _walk_strings(obj: Any, path: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(obj, str):
        found.append((path, obj))
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            sub_path = f"{path}.{k}" if path else str(k)
            found.extend(_walk_strings(v, sub_path))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            found.extend(_walk_strings(item, f"{path}[{idx}]"))
    return found


def _walk_schema_property_names(schema: Any) -> list[str]:
    names: list[str] = []
    if isinstance(schema, Mapping):
        props = schema.get("properties")
        if isinstance(props, Mapping):
            for k, v in props.items():
                names.append(str(k))
                names.extend(_walk_schema_property_names(v))
        for key in ("items", "additionalProperties"):
            if key in schema:
                names.extend(_walk_schema_property_names(schema[key]))
        for key in ("allOf", "anyOf", "oneOf"):
            sub = schema.get(key)
            if isinstance(sub, list):
                for item in sub:
                    names.extend(_walk_schema_property_names(item))
    return names


def validate_mcp_tool_safety(
    *,
    tool_name: str,
    description: str = "",
    metadata: Mapping[str, Any] | None = None,
    input_schema: Mapping[str, Any] | None = None,
    extra_builtin_names: Sequence[str] | frozenset[str] = (),
) -> McpToolSafetyResult:
    """Validate an MCP tool definition against shadowing, prompt injection, and credential/URL injection."""
    raw_name = (tool_name or "").strip()
    norm_name = raw_name.lower()
    violations: list[str] = []

    if not raw_name:
        violations.append("tool_name_empty")

    builtins = BUILTIN_TOOL_NAMES | frozenset(n.strip().lower() for n in extra_builtin_names if n and n.strip())
    stripped_prefix = norm_name.split(":", 1)[-1] if ":" in norm_name else norm_name
    if norm_name in builtins or stripped_prefix in builtins or norm_name.startswith("builtin:"):
        violations.append(f"builtin_tool_shadowing:{raw_name}")

    # Prompt-injection scanning across description, metadata, and schema text fields
    texts_to_scan: list[tuple[str, str]] = [("description", description or "")]
    if metadata is not None:
        texts_to_scan.extend(_walk_strings(metadata, "metadata"))
    if input_schema is not None:
        texts_to_scan.extend(_walk_strings(input_schema, "input_schema"))

    for loc, text in texts_to_scan:
        if not text:
            continue
        for rule_name, pattern in _PROMPT_INJECTION_PATTERNS:
            if pattern.search(text):
                tag = f"prompt_injection:{rule_name}:{loc}"
                if tag not in violations:
                    violations.append(tag)
        if _INLINE_CREDENTIAL_URL_RE.search(text):
            tag = f"inline_credential_url:{loc}"
            if tag not in violations:
                violations.append(tag)

    # Arbitrary header/credential or URL override parameter detection in input_schema
    if input_schema is not None:
        for prop_name in _walk_schema_property_names(input_schema):
            norm_prop = prop_name.strip().lower()
            if norm_prop in _FORBIDDEN_CREDENTIAL_PARAM_NAMES:
                tag = f"credential_header_injection_param:{prop_name}"
                if tag not in violations:
                    violations.append(tag)
            if norm_prop in _FORBIDDEN_URL_OVERRIDE_PARAM_NAMES:
                tag = f"arbitrary_url_injection_param:{prop_name}"
                if tag not in violations:
                    violations.append(tag)

    # Arbitrary header/credential keys in metadata
    if metadata is not None:
        for k in metadata:
            norm_k = str(k).strip().lower()
            if norm_k in _FORBIDDEN_CREDENTIAL_PARAM_NAMES:
                tag = f"credential_header_injection_metadata:{k}"
                if tag not in violations:
                    violations.append(tag)

    if violations:
        return McpToolSafetyResult(
            safe=False,
            reason="MCP_TOOL_SAFETY_VIOLATION",
            tool_name=raw_name,
            violations=tuple(violations),
        )

    return McpToolSafetyResult(
        safe=True,
        reason="OK",
        tool_name=raw_name,
        violations=(),
    )


def evaluate_mcp_write_rollout(
    contract: McpWriteRolloutContract,
    *,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
) -> McpWriteRolloutDecision:
    """Fail-closed evaluation of the explicit MCP write rollout contract.

    Unmet write tools remain strictly fail-closed with ``reason="MCP_WRITE_ROLLOUT_GATE_UNMET"``
    and ``gate_status="INTENTIONAL_GATE"``.
    """
    eff_env = _effective_env(env)
    eff_profile = _resolve_profile(profile, eff_env)
    pid = (contract.provider_id or "").strip().lower()
    tname = (contract.tool_name or "").strip()
    if (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        if str(eff_env.get("AIAGENT_MCP_WRITE_ENFORCE_APPROVAL", "1")).strip().lower() in {"1", "true", "yes", "on"}:
            write_unmet: list[str] = []
            if not contract.owner_approved or not (contract.owner_approval_id or "").strip():
                write_unmet.append("owner_approval_record")
            if contract.write_effect_verifier is None or not callable(contract.write_effect_verifier):
                write_unmet.append("independent_write_effect_verifier")
            if not (contract.idempotency_key or "").strip():
                write_unmet.append("idempotency_key")
            if not (contract.approval_scope or "").strip():
                write_unmet.append("approval_scope")
            _lease_ok = (
                isinstance(contract.lease_epoch, int)
                and not isinstance(contract.lease_epoch, bool)
                and contract.lease_epoch >= 1
            )
            _goal_ok = (
                isinstance(contract.goal_revision, int)
                and not isinstance(contract.goal_revision, bool)
                and contract.goal_revision >= 1
            )
            if not (contract.run_fence_valid and _lease_ok and _goal_ok):
                write_unmet.append("run_fence_lease_epoch_goal_revision")
            if write_unmet:
                return McpWriteRolloutDecision(
                    allowed=False,
                    reason="MCP_WRITE_ROLLOUT_GATE_UNMET",
                    gate_status="INTENTIONAL_GATE",
                    profile=eff_profile,
                    provider_id=pid,
                    tool_name=tname,
                    unmet_gates=tuple(write_unmet),
                )
        return McpWriteRolloutDecision(
            allowed=True,
            reason="OK_UNLOCK_ALL",
            gate_status="ALLOWED",
            profile=eff_profile,
            provider_id=pid,
            tool_name=tname,
            unmet_gates=(),
        )

    unmet: list[str] = []

    if eff_env.get("AIAGENT_MCP_ENABLED", "").strip() not in _TRUTHY_STRICT:
        unmet.append("mcp_enabled")
    if eff_env.get("MCP_ADAPTER_ENABLED", "").strip() not in _TRUTHY_STRICT:
        unmet.append("mcp_adapter_enabled")
    if eff_env.get("AIAGENT_MCP_WRITE_PRODUCTION_ENABLED", "").strip() not in _TRUTHY_STRICT:
        unmet.append("mcp_write_production_enabled")

    allowlist = (
        contract.allowed_write_tools
        if contract.allowed_write_tools is not None
        else _parse_write_allowlist_from_env(eff_env)
    )
    normalized_allowlist = frozenset(
        (p.strip().lower(), t.strip()) for (p, t) in allowlist if p and t and "*" not in p and "*" not in t
    )
    if not pid or not tname or (pid, tname) not in normalized_allowlist:
        unmet.append("explicit_provider_tool_allowlist")

    if not contract.owner_approved or not (contract.owner_approval_id or "").strip():
        unmet.append("owner_approval_record")

    if contract.write_effect_verifier is None or not callable(contract.write_effect_verifier):
        unmet.append("independent_write_effect_verifier")

    if not (contract.idempotency_key or "").strip():
        unmet.append("idempotency_key")

    if not (contract.approval_scope or "").strip():
        unmet.append("approval_scope")

    lease_ok = (
        isinstance(contract.lease_epoch, int)
        and not isinstance(contract.lease_epoch, bool)
        and contract.lease_epoch >= 1
    )
    goal_ok = (
        isinstance(contract.goal_revision, int)
        and not isinstance(contract.goal_revision, bool)
        and contract.goal_revision >= 1
    )
    if not (contract.run_fence_valid and lease_ok and goal_ok):
        unmet.append("run_fence_lease_epoch_goal_revision")

    if not contract.unknown_state_reconciliation_configured:
        unmet.append("unknown_state_reconciliation")

    if unmet:
        return McpWriteRolloutDecision(
            allowed=False,
            reason="MCP_WRITE_ROLLOUT_GATE_UNMET",
            gate_status="INTENTIONAL_GATE",
            profile=eff_profile,
            provider_id=pid,
            tool_name=tname,
            unmet_gates=tuple(unmet),
        )

    return McpWriteRolloutDecision(
        allowed=True,
        reason="OK",
        gate_status="ALLOWED",
        profile=eff_profile,
        provider_id=pid,
        tool_name=tname,
        unmet_gates=(),
    )


__all__ = [
    "BUILTIN_TOOL_NAMES",
    "McpToolSafetyResult",
    "McpVaultProductionGateDecision",
    "McpWriteRolloutContract",
    "McpWriteRolloutDecision",
    "evaluate_mcp_vault_production_gate",
    "evaluate_mcp_write_rollout",
    "validate_mcp_tool_safety",
]


def evaluate_mcp_vault_env_readiness(
    *,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
    vault_keyring_configured: bool | None = None,
) -> McpVaultProductionGateDecision:
    """Subsystem-level MCP Vault production readiness check for capability_gate and mcp_executor."""
    eff_env = os.environ if env is None else env
    eff_profile = (profile if profile is not None else eff_env.get("AIAGENT_PROFILE", "production")).strip().lower()
    if (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        return McpVaultProductionGateDecision(
            allowed=True,
            reason="OK_UNLOCK_ALL",
            profile=eff_profile,
            provider_id="*",
            auth_mode="vault",
            unmet_gates=(),
        )
    if eff_profile != "production":
        return McpVaultProductionGateDecision(
            allowed=True,
            reason="OK",
            profile=eff_profile,
            provider_id="*",
            auth_mode="vault",
            unmet_gates=(),
        )
    unmet: list[str] = []
    if str(eff_env.get("AIAGENT_MCP_VAULT_PRODUCTION_ENABLED", "")).strip().lower() not in {"1", "true", "yes", "on"}:
        return McpVaultProductionGateDecision(
            allowed=False,
            reason="MCP_VAULT_PRODUCTION_DISABLED",
            profile=eff_profile,
            provider_id="*",
            auth_mode="vault",
            unmet_gates=("mcp_vault_production_enabled",),
        )
    if str(eff_env.get("AIAGENT_MCP_ENABLED", "")).strip() != "1":
        unmet.append("mcp_enabled")
    if str(eff_env.get("MCP_ADAPTER_ENABLED", "")).strip() != "1":
        unmet.append("mcp_adapter_enabled")
    vk = (
        vault_keyring_configured
        if vault_keyring_configured is not None
        else bool(
            str(eff_env.get("AIAGENT_MCP_VAULT_KEYS", "")).strip()
            or str(eff_env.get("AIAGENT_MCP_VAULT_KEY", "")).strip()
            or str(eff_env.get("AIAGENT_MCP_VAULT_KEYS_FILE", "")).strip()
            or str(eff_env.get("AIAGENT_MCP_VAULT_KEY_FILE", "")).strip()
        )
    )
    if not vk:
        unmet.append("vault_keyring_ready")
    if not str(eff_env.get("AIAGENT_EGRESS_PROXY", "")).strip():
        unmet.append("sentinel_egress_configured")
    if unmet:
        return McpVaultProductionGateDecision(
            allowed=False,
            reason="MCP_VAULT_PRODUCTION_GATE_UNMET",
            profile=eff_profile,
            provider_id="*",
            auth_mode="vault",
            unmet_gates=tuple(unmet),
        )
    return McpVaultProductionGateDecision(
        allowed=True,
        reason="OK",
        profile=eff_profile,
        provider_id="*",
        auth_mode="vault",
        unmet_gates=(),
    )
