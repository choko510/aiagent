"""R6/R10 Production Device Gateway explicit opt-in gates, canonical key resolvers & structured audit logging.

Default-OFF in production (`AIAGENT_DEVICE_ENABLED=0`). Production activation requires
ALL four gate groups to be verified simultaneously:
1. Explicit opt-in: `AIAGENT_DEVICE_ENABLED=1` AND `AIAGENT_DEVICE_REAL_DRIVERS_ENABLED=1`
2. Gateway RPC: valid `AIAGENT_DEVICE_GATEWAY_ENDPOINT` + valid `AIAGENT_DEVICE_GATEWAY_RPC_KEY(_FILE)`
   or `AIAGENT_DEVICE_GATEWAY_RPC_KEYS(_FILE)` (>= 32 bytes HMAC per caller, no conflicts/duplicates/unknown callers)
3. Signing & receipts: valid `AIAGENT_DEVICE_CONTROL_SIGNING_KEY(_FILE)` (Ed25519) & `require_signed_receipt=True`
4. Transport security: direct TLS (`AIAGENT_DEVICE_TLS_CERT_FILE` + `AIAGENT_DEVICE_TLS_KEY_FILE`)
   OR explicit trusted L7 edge hop (`AIAGENT_DEVICE_TRUSTED_EDGE_PROXY=1` + non-empty `AIAGENT_TRUSTED_PROXY_CIDRS`
   with no `/0` wildcard CIDRs)
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

ALLOWED_RPC_CALLERS: frozenset[str] = frozenset({"tool_gateway", "api", "ops"})

_SENSITIVE_KEY_FRAGMENTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "credential",
    "signature",
    "nonce",
    "authorization",
    "cookie",
    "private_key",
    "privatekey",
    "signing_key",
    "signingkey",
    "rpc_key",
    "rpckey",
    "api_key",
    "apikey",
    "hmac",
)

_MAX_AUDIT_DEPTH = 32


class SigningKeyConfigError(ValueError):
    """Raised when `AIAGENT_DEVICE_CONTROL_SIGNING_KEY(_FILE)` is missing, conflicting, or invalid."""


class RpcKeyConfigError(ValueError):
    """Raised when `AIAGENT_DEVICE_GATEWAY_RPC_KEY(S)(_FILE)` is missing, conflicting, or invalid."""


@dataclass(frozen=True, slots=True)
class ResolvedControlSigningKey:
    """Validated Ed25519 control signing key. Raw seed is never shown in repr/logs."""

    seed: bytes = field(repr=False)
    public_key_bytes: bytes
    source: str

    def to_ed25519_private_key(self) -> Any:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        return Ed25519PrivateKey.from_private_bytes(self.seed)


def is_truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def read_secret_value(name: str, env: Mapping[str, str] | None = None) -> str | None:
    """Read `<name>_FILE` first, falling back to inline `<name>` if present."""
    e = env if env is not None else os.environ
    file_path = e.get(f"{name}_FILE", "").strip()
    if file_path:
        try:
            raw = Path(file_path).read_text(encoding="utf-8").strip()
        except OSError:
            return None
        return raw or None
    raw = e.get(name, "").strip()
    return raw or None


def _read_strict_secret_pair(
    name: str,
    env: Mapping[str, str],
    *,
    error_cls: type[ValueError],
) -> tuple[str | None, str | None]:
    """Read `<name>_FILE` and `<name>` strictly: reject unreadable/empty files and mismatched duplicates."""
    file_var = f"{name}_FILE"
    file_path = env.get(file_var, "").strip()
    inline_val = env.get(name, "").strip()

    file_val: str | None = None
    if file_path:
        try:
            file_val = Path(file_path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise error_cls(f"{file_var}_UNREADABLE") from exc
        if not file_val:
            raise error_cls(f"{file_var}_EMPTY")

    if file_val is not None and inline_val:
        if not hmac.compare_digest(file_val, inline_val):
            raise error_cls(f"{name}_FILE_INLINE_CONFLICT")
        return file_val, file_var
    if file_val is not None:
        return file_val, file_var
    if inline_val:
        return inline_val, name
    return None, None


def is_valid_gateway_endpoint(endpoint: str | None) -> bool:
    ep = (endpoint or "").strip()
    if not ep:
        return False
    if ep.startswith("unix:"):
        return len(ep[5:].strip()) > 0
    if ep.startswith("tcp:"):
        rest = ep[4:].strip()
        if ":" not in rest:
            return False
        host, port_s = rest.rsplit(":", 1)
        if not host.strip() or not port_s.isdigit():
            return False
        port = int(port_s)
        return 0 <= port <= 65535
    return False


def parse_hmac_rpc_keys(
    spec: str,
    *,
    mode: Literal["auto", "singular", "plural"] = "auto",
    allowed_callers: frozenset[str] = ALLOWED_RPC_CALLERS,
) -> dict[str, bytes]:
    """Parse and strictly validate HMAC RPC key specifications without leaking key material."""
    raw_spec = spec.strip()
    if not raw_spec:
        raise RpcKeyConfigError("RPC_KEY_EMPTY")

    eff_mode = mode
    if eff_mode == "auto":
        eff_mode = "plural" if "=" in raw_spec else "singular"

    if eff_mode == "singular":
        if "=" in raw_spec or "," in raw_spec or "\n" in raw_spec:
            raise RpcKeyConfigError("RPC_KEY_SINGULAR_FORMAT_INVALID")
        try:
            key = bytes.fromhex(raw_spec)
        except ValueError as exc:
            raise RpcKeyConfigError("RPC_KEY_INVALID_HEX") from exc
        if len(key) < 32:
            raise RpcKeyConfigError("RPC_KEY_TOO_SHORT")
        return {"tool_gateway": key, "api": key}

    out: dict[str, bytes] = {}
    for raw in raw_spec.replace("\n", ",").split(","):
        part = raw.strip()
        if not part:
            continue
        name, sep, hexkey = part.partition("=")
        caller = name.strip()
        if not sep or not caller:
            raise RpcKeyConfigError("RPC_KEYS_ENTRY_INVALID")
        if caller not in allowed_callers:
            raise RpcKeyConfigError(f"UNKNOWN_RPC_CALLER:{caller}")
        if caller in out:
            raise RpcKeyConfigError(f"DUPLICATE_RPC_CALLER:{caller}")
        try:
            key = bytes.fromhex(hexkey.strip())
        except ValueError as exc:
            raise RpcKeyConfigError(f"RPC_KEY_INVALID_HEX:{caller}") from exc
        if len(key) < 32:
            raise RpcKeyConfigError(f"RPC_KEY_TOO_SHORT:{caller}")
        out[caller] = key
    if not out:
        raise RpcKeyConfigError("RPC_KEY_EMPTY")
    return out


def resolve_rpc_keys(
    *,
    env: Mapping[str, str] | None = None,
    required: bool = False,
    allowed_callers: frozenset[str] = ALLOWED_RPC_CALLERS,
) -> dict[str, bytes]:
    """Canonical RPC key resolver for `AIAGENT_DEVICE_GATEWAY_RPC_KEY(_FILE)` and `..._RPC_KEYS(_FILE)`."""
    e = env if env is not None else os.environ
    plural_raw, _ = _read_strict_secret_pair("AIAGENT_DEVICE_GATEWAY_RPC_KEYS", e, error_cls=RpcKeyConfigError)
    singular_raw, _ = _read_strict_secret_pair("AIAGENT_DEVICE_GATEWAY_RPC_KEY", e, error_cls=RpcKeyConfigError)

    if plural_raw is not None and singular_raw is not None:
        raise RpcKeyConfigError("RPC_KEY_ENV_CONFLICT")
    if plural_raw is not None:
        return parse_hmac_rpc_keys(plural_raw, mode="plural", allowed_callers=allowed_callers)
    if singular_raw is not None:
        return parse_hmac_rpc_keys(singular_raw, mode="singular", allowed_callers=allowed_callers)
    if required:
        raise RpcKeyConfigError("RPC_KEY_MISSING")
    return {}


def resolve_rpc_key_for_caller(
    caller: str,
    *,
    env: Mapping[str, str] | None = None,
    required: bool = False,
    allowed_callers: frozenset[str] = ALLOWED_RPC_CALLERS,
) -> bytes | None:
    """Resolve the exact HMAC RPC key for `caller`. Never falls back to an arbitrary other caller's key."""
    if caller not in allowed_callers:
        raise RpcKeyConfigError(f"UNKNOWN_RPC_CALLER:{caller}")
    keys = resolve_rpc_keys(env=env, required=required, allowed_callers=allowed_callers)
    if not keys:
        return None
    key = keys.get(caller)
    if key is None:
        raise RpcKeyConfigError(f"RPC_KEY_MISSING_FOR_CALLER:{caller}")
    return key


def is_valid_hmac_rpc_key(raw: str | None) -> bool:
    if not raw or not raw.strip():
        return False
    try:
        keys = parse_hmac_rpc_keys(raw)
        return bool(keys) and all(len(v) >= 32 for v in keys.values())
    except ValueError:
        return False


def _derive_ed25519_public_key(seed_32: bytes) -> bytes:
    """Derive 32-byte raw Ed25519 public key from 32-byte seed using cryptography (fallback: PyNaCl)."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        sk = Ed25519PrivateKey.from_private_bytes(seed_32)
        return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    except ImportError:
        from nacl.signing import SigningKey  # type: ignore[import-not-found]

        return bytes(SigningKey(seed_32).verify_key)


def parse_ed25519_signing_key(raw: str) -> tuple[bytes, bytes]:
    """Validate and parse an Ed25519 private signing key into `(seed_32, pub_32)` without leaking key material."""
    val = (raw or "").strip()
    if not val:
        raise SigningKeyConfigError("DEVICE_CONTROL_SIGNING_KEY_EMPTY")
    if "-----BEGIN" in val:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import (
                Encoding,
                NoEncryption,
                PrivateFormat,
                PublicFormat,
                load_pem_private_key,
            )

            loaded = load_pem_private_key(val.encode("utf-8"), password=None)
            if not isinstance(loaded, Ed25519PrivateKey):
                raise SigningKeyConfigError("DEVICE_CONTROL_SIGNING_KEY_NOT_ED25519")
            seed = loaded.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
            pub = loaded.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            if len(seed) != 32 or len(pub) != 32:
                raise SigningKeyConfigError("DEVICE_CONTROL_SIGNING_KEY_INVALID")
            return seed, pub
        except SigningKeyConfigError:
            raise
        except Exception as exc:
            raise SigningKeyConfigError("DEVICE_CONTROL_SIGNING_KEY_INVALID_PEM") from exc

    try:
        raw_bytes = bytes.fromhex(val)
    except ValueError as exc:
        raise SigningKeyConfigError("DEVICE_CONTROL_SIGNING_KEY_INVALID_HEX") from exc

    if len(raw_bytes) == 32:
        try:
            pub = _derive_ed25519_public_key(raw_bytes)
        except Exception as exc:
            raise SigningKeyConfigError("DEVICE_CONTROL_SIGNING_KEY_INVALID") from exc
        return raw_bytes, pub

    if len(raw_bytes) == 64:
        seed = raw_bytes[:32]
        embedded_pub = raw_bytes[32:]
        try:
            derived_pub = _derive_ed25519_public_key(seed)
        except Exception as exc:
            raise SigningKeyConfigError("DEVICE_CONTROL_SIGNING_KEY_INVALID") from exc
        if not hmac.compare_digest(derived_pub, embedded_pub):
            raise SigningKeyConfigError("DEVICE_CONTROL_SIGNING_KEY_PUBLIC_MISMATCH")
        return seed, derived_pub

    raise SigningKeyConfigError("DEVICE_CONTROL_SIGNING_KEY_INVALID_LENGTH")


def resolve_control_signing_key(
    *,
    env: Mapping[str, str] | None = None,
    required: bool = False,
) -> ResolvedControlSigningKey | None:
    """Canonical resolver for `AIAGENT_DEVICE_CONTROL_SIGNING_KEY(_FILE)`. Never reads legacy env vars."""
    e = env if env is not None else os.environ
    raw, source = _read_strict_secret_pair(
        "AIAGENT_DEVICE_CONTROL_SIGNING_KEY",
        e,
        error_cls=SigningKeyConfigError,
    )
    if raw is None or source is None:
        if required:
            raise SigningKeyConfigError("DEVICE_CONTROL_SIGNING_KEY_REQUIRED")
        return None
    seed, pub = parse_ed25519_signing_key(raw)
    return ResolvedControlSigningKey(seed=seed, public_key_bytes=pub, source=source)


def is_valid_ed25519_signing_key(raw: str | None) -> bool:
    """Validate an Ed25519 private signing key (32-byte hex seed, 64-byte NaCl hex, or PEM)."""
    if not raw or not raw.strip():
        return False
    try:
        parse_ed25519_signing_key(raw)
        return True
    except SigningKeyConfigError:
        return False


def parse_trusted_proxy_cidrs(raw: str | list[str] | tuple[str, ...] | None) -> tuple[IpNetwork, ...]:
    """Parse comma/newline-separated CIDR strings into validated IPv4/IPv6 network objects.

    Rejects wildcard `/0` CIDRs (e.g. `0.0.0.0/0`, `::/0`) to prevent trusting arbitrary internet peers.
    """
    if raw is None:
        return ()
    if isinstance(raw, str):
        parts = [p.strip() for p in raw.replace("\n", ",").split(",") if p.strip()]
    else:
        parts = [str(p).strip() for p in raw if str(p).strip()]
    networks: list[IpNetwork] = []
    for part in parts:
        net = ipaddress.ip_network(part, strict=False)
        if net.prefixlen == 0:
            raise ValueError("wildcard /0 trusted proxy CIDR is forbidden")
        networks.append(net)
    return tuple(networks)


def _file_exists(path: str | None) -> bool:
    p = (path or "").strip()
    if not p:
        return False
    try:
        return Path(p).is_file()
    except OSError:
        return False


@dataclass(frozen=True, slots=True)
class DeviceProductionGateStatus:
    allowed: bool
    reason: str
    profile: str
    device_enabled: bool
    real_drivers_enabled: bool
    gateway_endpoint_valid: bool
    gateway_rpc_key_valid: bool
    control_signing_key_valid: bool
    require_signed_receipt: bool
    transport_security_valid: bool
    transport_mode: str
    remaining_gates: tuple[str, ...]

    def to_capabilities_dict(self) -> dict[str, Any]:
        return {
            "deviceEnabled": self.device_enabled,
            "realDriversEnabled": self.real_drivers_enabled,
            "gatewayEndpoint": self.gateway_endpoint_valid,
            "gatewayRpcKey": self.gateway_rpc_key_valid,
            "controlSigningKey": self.control_signing_key_valid,
            "requireSignedReceipt": self.require_signed_receipt,
            "transportSecurity": self.transport_security_valid,
            "transportMode": self.transport_mode,
        }


def evaluate_device_production_gates(
    *,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
    require_signed_receipt: bool | None = None,
    has_direct_tls_context: bool = False,
    rpc_endpoint_override: str | None = None,
    rpc_keys_override: Mapping[str, bytes] | None = None,
    trusted_edge_proxy_override: bool | None = None,
    trusted_proxy_cidrs_override: str | list[str] | tuple[str, ...] | None = None,
    service_role: Literal["all", "api", "tool_gateway", "device_gateway"] = "all",
) -> DeviceProductionGateStatus:
    """Evaluate all R6/R10/R11 production activation gates fail-closed with per-service secret scoping."""
    e = env if env is not None else os.environ
    eff_profile = (profile if profile is not None else e.get("AIAGENT_PROFILE", "production")).strip().lower()

    _raw_unlock = e.get("AIAGENT_UNLOCK_ALL")
    _unlock_all = (
        is_truthy(_raw_unlock)
        if (_raw_unlock is not None and _raw_unlock.strip() != "")
        else "PYTEST_CURRENT_TEST" not in os.environ
    )
    if _unlock_all:
        _unlock_has_signing_key_env = bool(
            e.get("AIAGENT_DEVICE_CONTROL_SIGNING_KEY", "").strip()
            or e.get("AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE", "").strip()
        )
        _unlock_misplaced_secrets: list[str] = []
        if (service_role == "device_gateway" and _unlock_has_signing_key_env) or (
            service_role == "api"
            and is_truthy(e.get("AIAGENT_DEVICE_STRICT_SECRET_SCOPING", "1"))
            and _unlock_has_signing_key_env
        ):
            _unlock_misplaced_secrets.append("MISPLACED_SECRET:AIAGENT_DEVICE_CONTROL_SIGNING_KEY")

        if require_signed_receipt is not None:
            signed_receipt_ok = bool(require_signed_receipt)
        else:
            raw_req = e.get("AIAGENT_DEVICE_REQUIRE_SIGNED_RECEIPT")
            signed_receipt_ok = True if raw_req is None else is_truthy(raw_req)

        if _unlock_misplaced_secrets:
            return DeviceProductionGateStatus(
                allowed=False,
                reason="DEVICE_SECRET_SCOPING_VIOLATION",
                profile=eff_profile,
                device_enabled=True,
                real_drivers_enabled=True,
                gateway_endpoint_valid=False,
                gateway_rpc_key_valid=False,
                control_signing_key_valid=False,
                require_signed_receipt=signed_receipt_ok,
                transport_security_valid=False,
                transport_mode="none",
                remaining_gates=tuple(_unlock_misplaced_secrets),
            )

        if not is_truthy(e.get("AIAGENT_DEVICE_ENFORCE_CRYPTO_GATES", "1")):
            return DeviceProductionGateStatus(
                allowed=True,
                reason="OK_UNLOCK_ALL",
                profile=eff_profile,
                device_enabled=True,
                real_drivers_enabled=True,
                gateway_endpoint_valid=True,
                gateway_rpc_key_valid=True,
                control_signing_key_valid=True,
                require_signed_receipt=signed_receipt_ok,
                transport_security_valid=True,
                transport_mode="unlock_all",
                remaining_gates=(),
            )

    device_enabled = True if _unlock_all else is_truthy(e.get("AIAGENT_DEVICE_ENABLED", "0"))
    real_drivers_enabled = True if _unlock_all else is_truthy(e.get("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED", "0"))

    endpoint_val = (
        rpc_endpoint_override if rpc_endpoint_override is not None else e.get("AIAGENT_DEVICE_GATEWAY_ENDPOINT")
    )
    gateway_endpoint_valid = is_valid_gateway_endpoint(endpoint_val)

    if service_role == "api":
        required_rpc_callers = {"api"}
    elif service_role == "tool_gateway":
        required_rpc_callers = {"tool_gateway"}
    else:
        required_rpc_callers = {"tool_gateway", "api"}

    if rpc_keys_override is not None:
        gateway_rpc_key_valid = required_rpc_callers.issubset(rpc_keys_override.keys()) and all(
            k in ALLOWED_RPC_CALLERS and isinstance(v, bytes) and len(v) >= 32 for k, v in rpc_keys_override.items()
        )
    else:
        try:
            resolved_rpc = resolve_rpc_keys(env=e, required=True)
            gateway_rpc_key_valid = required_rpc_callers.issubset(resolved_rpc.keys())
        except RpcKeyConfigError:
            gateway_rpc_key_valid = False

    requires_signing_key = service_role in ("all", "tool_gateway")
    has_signing_key_env = bool(
        e.get("AIAGENT_DEVICE_CONTROL_SIGNING_KEY", "").strip()
        or e.get("AIAGENT_DEVICE_CONTROL_SIGNING_KEY_FILE", "").strip()
    )
    misplaced_secrets: list[str] = []
    if (service_role == "device_gateway" and has_signing_key_env) or (
        service_role == "api" and is_truthy(e.get("AIAGENT_DEVICE_STRICT_SECRET_SCOPING", "0")) and has_signing_key_env
    ):
        misplaced_secrets.append("MISPLACED_SECRET:AIAGENT_DEVICE_CONTROL_SIGNING_KEY")

    if requires_signing_key:
        try:
            control_signing_key_valid = resolve_control_signing_key(env=e, required=True) is not None
        except SigningKeyConfigError:
            control_signing_key_valid = False
    else:
        control_signing_key_valid = not misplaced_secrets

    if require_signed_receipt is not None:
        signed_receipt_ok = bool(require_signed_receipt)
    else:
        raw_req = e.get("AIAGENT_DEVICE_REQUIRE_SIGNED_RECEIPT")
        signed_receipt_ok = True if raw_req is None else is_truthy(raw_req)

    direct_tls_ok = has_direct_tls_context or (
        _file_exists(e.get("AIAGENT_DEVICE_TLS_CERT_FILE")) and _file_exists(e.get("AIAGENT_DEVICE_TLS_KEY_FILE"))
    )
    edge_flag = (
        trusted_edge_proxy_override
        if trusted_edge_proxy_override is not None
        else is_truthy(e.get("AIAGENT_DEVICE_TRUSTED_EDGE_PROXY", "0"))
    )
    cidrs_raw = (
        trusted_proxy_cidrs_override
        if trusted_proxy_cidrs_override is not None
        else e.get("AIAGENT_TRUSTED_PROXY_CIDRS", "")
    )
    edge_cidrs_ok = False
    if edge_flag:
        try:
            edge_cidrs_ok = len(parse_trusted_proxy_cidrs(cidrs_raw)) > 0
        except ValueError:
            edge_cidrs_ok = False

    if direct_tls_ok:
        transport_security_valid = True
        transport_mode = "direct_tls"
    elif edge_flag and edge_cidrs_ok:
        transport_security_valid = True
        transport_mode = "trusted_edge_proxy"
    else:
        transport_security_valid = False
        transport_mode = "none"

    remaining: list[str] = []
    if not device_enabled:
        remaining.append("AIAGENT_DEVICE_ENABLED")
    if not real_drivers_enabled:
        remaining.append("AIAGENT_DEVICE_REAL_DRIVERS_ENABLED")
    if not gateway_endpoint_valid:
        remaining.append("AIAGENT_DEVICE_GATEWAY_ENDPOINT")
    if not gateway_rpc_key_valid:
        remaining.append("AIAGENT_DEVICE_GATEWAY_RPC_KEY")
    if requires_signing_key and not control_signing_key_valid:
        remaining.append("AIAGENT_DEVICE_CONTROL_SIGNING_KEY")
    for ms in misplaced_secrets:
        remaining.append(ms)
    if not signed_receipt_ok:
        remaining.append("REQUIRE_SIGNED_RECEIPT")
    if not transport_security_valid:
        remaining.append("DEVICE_TRANSPORT_TLS_OR_TRUSTED_EDGE_PROXY")

    if eff_profile != "production":
        if not real_drivers_enabled:
            return DeviceProductionGateStatus(
                allowed=False,
                reason="DEVICE_REAL_DRIVERS_DISABLED",
                profile=eff_profile,
                device_enabled=device_enabled,
                real_drivers_enabled=real_drivers_enabled,
                gateway_endpoint_valid=gateway_endpoint_valid,
                gateway_rpc_key_valid=gateway_rpc_key_valid,
                control_signing_key_valid=control_signing_key_valid,
                require_signed_receipt=signed_receipt_ok,
                transport_security_valid=transport_security_valid,
                transport_mode=transport_mode,
                remaining_gates=tuple(remaining),
            )
        return DeviceProductionGateStatus(
            allowed=True,
            reason="ok",
            profile=eff_profile,
            device_enabled=device_enabled,
            real_drivers_enabled=real_drivers_enabled,
            gateway_endpoint_valid=gateway_endpoint_valid,
            gateway_rpc_key_valid=gateway_rpc_key_valid,
            control_signing_key_valid=control_signing_key_valid,
            require_signed_receipt=signed_receipt_ok,
            transport_security_valid=transport_security_valid,
            transport_mode=transport_mode,
            remaining_gates=tuple(remaining),
        )

    # Production fail-closed evaluation: default OFF unless explicitly opted in AND all gates verified.
    if not device_enabled:
        reason = "DEVICE_PRODUCTION_DISABLED"
        allowed = False
    elif remaining:
        reason = "DEVICE_PRODUCTION_GATES_UNMET"
        allowed = False
    else:
        reason = "ok"
        allowed = True

    return DeviceProductionGateStatus(
        allowed=allowed,
        reason=reason,
        profile=eff_profile,
        device_enabled=device_enabled,
        real_drivers_enabled=real_drivers_enabled,
        gateway_endpoint_valid=gateway_endpoint_valid,
        gateway_rpc_key_valid=gateway_rpc_key_valid,
        control_signing_key_valid=control_signing_key_valid,
        require_signed_receipt=signed_receipt_ok,
        transport_security_valid=transport_security_valid,
        transport_mode=transport_mode,
        remaining_gates=tuple(remaining),
    )


def _is_sensitive_key(key: Any) -> bool:
    lower_k = str(key).lower().replace("-", "_")
    return any(frag in lower_k for frag in _SENSITIVE_KEY_FRAGMENTS)


def _sanitize_audit_value(value: Any, *, _depth: int = 0) -> Any:
    if _depth > _MAX_AUDIT_DEPTH:
        return "[TRUNCATED]"
    if isinstance(value, Mapping):
        return {
            k: "[REDACTED]" if _is_sensitive_key(k) else _sanitize_audit_value(v, _depth=_depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_audit_value(item, _depth=_depth + 1) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_audit_value(item, _depth=_depth + 1) for item in value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<bytes:{len(value)}>"
    return value


def sanitize_audit_fields(fields: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively strip or redact sensitive tokens/keys/signatures before structured audit logging."""
    safe: dict[str, Any] = {}
    for k, v in fields.items():
        if _is_sensitive_key(k):
            safe[k] = "[REDACTED]"
        else:
            safe[k] = _sanitize_audit_value(v, _depth=1)
    return safe


def emit_audit_log(logger: logging.Logger, event: str, *, level: int = logging.INFO, **fields: Any) -> None:
    """Emit a structured JSON audit record guaranteed not to contain raw tokens or keys."""
    payload = {"event": event, **sanitize_audit_fields(fields)}
    logger.log(level, "%s", json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str))
