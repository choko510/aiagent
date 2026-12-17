"""R3/R11/HF-04/HF-06: Provider-neutral installer & operator connectivity setup, transactional Compose wiring, diagnostics, and rollback."""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import socket
import ssl
import urllib.error
import urllib.request
from collections.abc import Iterator, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

VALID_INGRESS_MODES = (
    "local_only",
    "cloudflare_tunnel",
    "tailscale",
    "reverse_proxy",
    "custom",
)

CONNECTIVITY_STATE_FILENAME = ".aiagent-connectivity.json"
CONNECTIVITY_BACKUP_FILENAME = ".aiagent-connectivity.json.bak"
CONNECTIVITY_ENV_FILENAME = ".aiagent-connectivity.env"
CONNECTIVITY_ENV_BACKUP_FILENAME = ".aiagent-connectivity.env.bak"
CONNECTIVITY_LOCK_FILENAME = ".aiagent-connectivity.lock"

# R11-04 / HF-06: Narrow default pinned subnets & proxy IPs (safe override supported).
# Never trusts broad RFC1918 (/8, /12, /16) or wildcard /0 networks by default.
DEFAULT_WEB_SUBNET = "172.30.241.0/28"
DEFAULT_INGRESS_PROXY_SUBNET = "172.30.242.0/28"
DEFAULT_EDGE_WEB_IP = "172.30.241.10"
DEFAULT_EDGE_INGRESS_IP = "172.30.242.2"
DEFAULT_CLOUDFLARED_IP = "172.30.242.10"
_DEFAULT_TRUSTED_PROXY_CIDRS = (
    "127.0.0.1/32",
    "::1/128",
    f"{DEFAULT_EDGE_WEB_IP}/32",
)


class ConnectivityConfigError(ValueError):
    """Raised when connectivity setup, configuration validation, or live apply/rollback fails."""


@contextlib.contextmanager
def connectivity_config_lock(compose_dir: Path) -> Iterator[None]:
    """Serialize concurrent connectivity configuration mutations via an exclusive flock (HF-04)."""
    compose_dir.mkdir(parents=True, exist_ok=True)
    lock_path = compose_dir / CONNECTIVITY_LOCK_FILENAME
    fh = lock_path.open("a+", encoding="utf-8")
    try:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        if fcntl is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        fh.close()


@dataclass(slots=True)
class ConnectivityConfig:
    schemaVersion: str = "1.2"
    ingressMode: str = "local_only"
    externalExposureEnabled: bool = False
    bindHost: str = "127.0.0.1"
    publicOrigin: str | None = None
    trustedProxyCidrs: list[str] = field(default_factory=lambda: list(_DEFAULT_TRUSTED_PROXY_CIDRS))
    edgeTrustedProxyCidr: str | None = None
    l7EdgeEnabled: bool = True
    deviceGatewayEnabled: bool = False
    webSubnet: str = DEFAULT_WEB_SUBNET
    ingressProxySubnet: str = DEFAULT_INGRESS_PROXY_SUBNET
    edgeWebIp: str = DEFAULT_EDGE_WEB_IP
    edgeIngressIp: str = DEFAULT_EDGE_INGRESS_IP
    cloudflaredIp: str = DEFAULT_CLOUDFLARED_IP
    updatedAt: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ConnectivityConfig:
        if not isinstance(data, dict):
            raise ConnectivityConfigError("connectivity config must be a JSON object")
        raw_cidrs = data.get("trustedProxyCidrs", list(_DEFAULT_TRUSTED_PROXY_CIDRS))
        if not isinstance(raw_cidrs, list):
            raise ConnectivityConfigError("trustedProxyCidrs must be a list of CIDR strings")
        return cls(
            schemaVersion=str(data.get("schemaVersion", "1.2")),
            ingressMode=str(data.get("ingressMode", "local_only")),
            externalExposureEnabled=bool(data.get("externalExposureEnabled", False)),
            bindHost=str(data.get("bindHost", "127.0.0.1")),
            publicOrigin=data.get("publicOrigin"),
            trustedProxyCidrs=[str(c) for c in raw_cidrs],
            edgeTrustedProxyCidr=data.get("edgeTrustedProxyCidr"),
            l7EdgeEnabled=bool(data.get("l7EdgeEnabled", True)),
            deviceGatewayEnabled=bool(data.get("deviceGatewayEnabled", False)),
            webSubnet=str(data.get("webSubnet") or DEFAULT_WEB_SUBNET),
            ingressProxySubnet=str(data.get("ingressProxySubnet") or DEFAULT_INGRESS_PROXY_SUBNET),
            edgeWebIp=str(data.get("edgeWebIp") or DEFAULT_EDGE_WEB_IP),
            edgeIngressIp=str(data.get("edgeIngressIp") or DEFAULT_EDGE_INGRESS_IP),
            cloudflaredIp=str(data.get("cloudflaredIp") or DEFAULT_CLOUDFLARED_IP),
            updatedAt=str(data.get("updatedAt") or datetime.now(UTC).isoformat()),
        )


def _is_loopback_host(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _validate_cidr_entry(raw_cidr: str, *, field_name: str = "trustedProxyCidrs") -> str:
    c = str(raw_cidr).strip()
    if c == "*":
        raise ConnectivityConfigError(f"wildcard '*' is forbidden in {field_name}")
    try:
        net = ipaddress.ip_network(c, strict=False)
    except ValueError as exc:
        raise ConnectivityConfigError(f"invalid CIDR in {field_name}: {c!r}") from exc
    if net.prefixlen == 0:
        raise ConnectivityConfigError(f"unrestricted '/0' CIDR is forbidden in {field_name}: {c!r}")
    return str(net)


def detect_subnet_conflicts(
    web_subnet: str,
    ingress_proxy_subnet: str,
    *,
    existing_subnets: Sequence[str] = (),
) -> list[str]:
    """Detect overlaps between configured pinned subnets and any existing host/Docker subnets (HF-06)."""
    conflicts: list[str] = []
    web_net = ipaddress.ip_network(web_subnet, strict=False)
    ingress_net = ipaddress.ip_network(ingress_proxy_subnet, strict=False)
    if web_net.overlaps(ingress_net):
        conflicts.append(f"SUBNET_OVERLAP:web({web_net})<->ingress_proxy({ingress_net})")
    for raw_ext in existing_subnets:
        ext_s = str(raw_ext).strip()
        if not ext_s:
            continue
        try:
            ext_net = ipaddress.ip_network(ext_s, strict=False)
        except ValueError:
            continue
        if ext_net.version != web_net.version:
            continue
        if web_net.overlaps(ext_net):
            conflicts.append(f"SUBNET_CONFLICT:web({web_net})<->existing({ext_net})")
        if ingress_net.overlaps(ext_net):
            conflicts.append(f"SUBNET_CONFLICT:ingress_proxy({ingress_net})<->existing({ext_net})")
    return conflicts


def normalize_public_origin(raw: str | None) -> str | None:
    if raw is None:
        return None
    s = raw.strip()
    if not s:
        return None
    if "://" not in s:
        s = f"https://{s}"
    parsed = urlsplit(s)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host or scheme not in ("http", "https"):
        raise ConnectivityConfigError(f"invalid publicOrigin URL: {raw!r}")
    if parsed.username or parsed.password or parsed.query or parsed.fragment or (parsed.path and parsed.path != "/"):
        raise ConnectivityConfigError(
            "publicOrigin must only contain scheme, host, and optional port (no path, query, or userinfo)"
        )
    if host.endswith(".trycloudflare.com") or host == "trycloudflare.com":
        raise ConnectivityConfigError(
            "Cloudflare Quick Tunnels (trycloudflare.com) do not support SSE and are not supported; "
            "use a Cloudflare Named Tunnel with your own domain"
        )
    if scheme == "http" and not _is_loopback_host(host):
        raise ConnectivityConfigError(
            "non-loopback publicOrigin must use https:// (plaintext http:// is restricted to loopback)"
        )
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    netloc = f"[{host}]" if ":" in host else host
    if port and port != default_port:
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}"


def default_edge_trusted_proxy_cidr_for_mode(mode: str, *, cloudflared_ip: str = DEFAULT_CLOUDFLARED_IP) -> str:
    """Return the canonical edge trusted proxy CIDR for a given ingress mode (HF-04 proxy trust recalculation)."""
    if mode == "cloudflare_tunnel":
        return f"{cloudflared_ip}/32"
    return "127.0.0.1/32"


def validate_connectivity_config(
    cfg: ConnectivityConfig,
    *,
    existing_subnets: Sequence[str] = (),
) -> ConnectivityConfig:
    if cfg.ingressMode not in VALID_INGRESS_MODES:
        raise ConnectivityConfigError(f"invalid ingressMode {cfg.ingressMode!r}; expected one of {VALID_INGRESS_MODES}")
    cfg.publicOrigin = normalize_public_origin(cfg.publicOrigin)
    if cfg.ingressMode == "local_only":
        cfg.externalExposureEnabled = False
        if not cfg.bindHost:
            cfg.bindHost = "127.0.0.1"
    else:
        cfg.externalExposureEnabled = True
        if cfg.ingressMode in ("cloudflare_tunnel", "reverse_proxy") and not cfg.publicOrigin:
            raise ConnectivityConfigError(f"ingressMode={cfg.ingressMode!r} requires --public-origin")

    # Validate pinned subnets & container IPs (HF-06)
    try:
        web_net = ipaddress.IPv4Network(str(cfg.webSubnet).strip(), strict=False)
    except ValueError as exc:
        raise ConnectivityConfigError(f"invalid webSubnet: {cfg.webSubnet!r}") from exc
    try:
        ingress_net = ipaddress.IPv4Network(str(cfg.ingressProxySubnet).strip(), strict=False)
    except ValueError as exc:
        raise ConnectivityConfigError(f"invalid ingressProxySubnet: {cfg.ingressProxySubnet!r}") from exc
    cfg.webSubnet = str(web_net)
    cfg.ingressProxySubnet = str(ingress_net)

    try:
        edge_web_ip = ipaddress.IPv4Address(str(cfg.edgeWebIp).strip())
        edge_ingress_ip = ipaddress.IPv4Address(str(cfg.edgeIngressIp).strip())
        cf_ip = ipaddress.IPv4Address(str(cfg.cloudflaredIp).strip())
    except ValueError as exc:
        raise ConnectivityConfigError(f"invalid pinned container IP: {exc}") from exc
    if edge_web_ip not in web_net:
        raise ConnectivityConfigError(f"edgeWebIp {edge_web_ip} is outside webSubnet {web_net}")
    if edge_ingress_ip not in ingress_net:
        raise ConnectivityConfigError(f"edgeIngressIp {edge_ingress_ip} is outside ingressProxySubnet {ingress_net}")
    if cf_ip not in ingress_net:
        raise ConnectivityConfigError(f"cloudflaredIp {cf_ip} is outside ingressProxySubnet {ingress_net}")
    if edge_ingress_ip == cf_ip:
        raise ConnectivityConfigError("edgeIngressIp and cloudflaredIp must be distinct addresses")
    cfg.edgeWebIp = str(edge_web_ip)
    cfg.edgeIngressIp = str(edge_ingress_ip)
    cfg.cloudflaredIp = str(cf_ip)

    subnet_conflicts = detect_subnet_conflicts(cfg.webSubnet, cfg.ingressProxySubnet, existing_subnets=existing_subnets)
    if subnet_conflicts:
        raise ConnectivityConfigError("; ".join(subnet_conflicts))

    cleaned_cidrs: list[str] = []
    for raw_cidr in cfg.trustedProxyCidrs:
        c = str(raw_cidr).strip()
        if not c:
            continue
        cleaned_cidrs.append(_validate_cidr_entry(c, field_name="trustedProxyCidrs"))
    if not cleaned_cidrs:
        cleaned_cidrs = ["127.0.0.1/32", "::1/128", f"{cfg.edgeWebIp}/32"]
    elif f"{cfg.edgeWebIp}/32" not in cleaned_cidrs:
        cleaned_cidrs.append(f"{cfg.edgeWebIp}/32")
    cfg.trustedProxyCidrs = cleaned_cidrs

    if cfg.edgeTrustedProxyCidr is not None and str(cfg.edgeTrustedProxyCidr).strip():
        cfg.edgeTrustedProxyCidr = _validate_cidr_entry(
            str(cfg.edgeTrustedProxyCidr), field_name="edgeTrustedProxyCidr"
        )
    else:
        cfg.edgeTrustedProxyCidr = default_edge_trusted_proxy_cidr_for_mode(
            cfg.ingressMode, cloudflared_ip=cfg.cloudflaredIp
        )

    cfg.updatedAt = datetime.now(UTC).isoformat()
    return cfg


def resolve_connectivity_compose_plan(
    cfg: ConnectivityConfig,
    *,
    repo_root: Path | None = None,
    require_existing_overlays: bool = False,
) -> dict[str, Any]:
    """Derive exact Compose overlays, profiles, managed sidecars, proxy boundary, and env vars for `cfg`."""
    validated = validate_connectivity_config(ConnectivityConfig.from_dict(cfg.to_dict()))
    overlays: list[str] = []
    profiles: list[str] = []
    managed_sidecars: list[str] = []

    needs_l7_edge = bool(validated.l7EdgeEnabled) and (
        validated.ingressMode != "local_only" or validated.deviceGatewayEnabled
    )
    if needs_l7_edge:
        overlays.append("deploy/compose/compose.edge-l7.yaml")

    if validated.ingressMode == "cloudflare_tunnel":
        overlays.append("deploy/ingress/cloudflare-tunnel/compose.cloudflared.yaml")
        profiles.append("cloudflare")
        managed_sidecars.append("cloudflared")
        proxy_management = "aiagent_managed_sidecar"
    elif validated.ingressMode == "local_only":
        proxy_management = "none_local_only"
    else:
        proxy_management = "user_managed_external_proxy"

    if validated.deviceGatewayEnabled:
        overlays.append("deploy/compose/compose.device-gateway.yaml")
        profiles.append("device")
        managed_sidecars.append("device-gateway")

    edge_cidr = validated.edgeTrustedProxyCidr or default_edge_trusted_proxy_cidr_for_mode(
        validated.ingressMode, cloudflared_ip=validated.cloudflaredIp
    )
    env_map: dict[str, str] = {
        "AIAGENT_INGRESS_MODE": validated.ingressMode,
        "AIAGENT_EXTERNAL_EXPOSURE_ENABLED": "1" if validated.externalExposureEnabled else "0",
        "AIAGENT_BIND_HOST": validated.bindHost,
        "AIAGENT_PUBLIC_ORIGIN": validated.publicOrigin or "",
        "AIAGENT_TRUSTED_PROXY_CIDRS": ",".join(validated.trustedProxyCidrs),
        "AIAGENT_EDGE_TRUSTED_PROXY_CIDR": edge_cidr,
        "AIAGENT_DEVICE_ENABLED": "1" if validated.deviceGatewayEnabled else "0",
        "AIAGENT_DEVICE_REAL_DRIVERS_ENABLED": "1" if validated.deviceGatewayEnabled else "0",
        "AIAGENT_DEVICE_TRUSTED_PROXY_CIDRS": f"{validated.edgeWebIp}/32",
        "AIAGENT_WEB_SUBNET": validated.webSubnet,
        "AIAGENT_INGRESS_PROXY_SUBNET": validated.ingressProxySubnet,
        "AIAGENT_EDGE_WEB_IP": validated.edgeWebIp,
        "AIAGENT_EDGE_INGRESS_IP": validated.edgeIngressIp,
        "AIAGENT_CLOUDFLARED_IP": validated.cloudflaredIp,
        "COMPOSE_PROFILES": ",".join(profiles),
    }

    resolved_paths = [str((repo_root / rel).resolve()) if repo_root is not None else rel for rel in overlays]
    if require_existing_overlays and repo_root is not None:
        missing = [rel for rel, full in zip(overlays, resolved_paths, strict=True) if not Path(full).is_file()]
        if missing:
            raise ConnectivityConfigError(f"required Compose overlay file(s) missing: {', '.join(missing)}")

    return {
        "ingressMode": validated.ingressMode,
        "externalExposureEnabled": validated.externalExposureEnabled,
        "proxyManagement": proxy_management,
        "overlays": overlays,
        "resolvedOverlayPaths": resolved_paths,
        "profiles": profiles,
        "managedSidecars": managed_sidecars,
        "env": env_map,
    }


def connectivity_state_path(compose_dir: Path) -> Path:
    return compose_dir / CONNECTIVITY_STATE_FILENAME


def connectivity_env_path(compose_dir: Path) -> Path:
    return compose_dir / CONNECTIVITY_ENV_FILENAME


def load_connectivity_config(compose_dir: Path) -> ConnectivityConfig | None:
    path = connectivity_state_path(compose_dir)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConnectivityConfigError(f"corrupted connectivity config {path}: {exc}") from exc
    return ConnectivityConfig.from_dict(data)


def parse_connectivity_env_file(compose_dir: Path) -> dict[str, str] | None:
    env_path = connectivity_env_path(compose_dir)
    if not env_path.is_file():
        return None
    parsed: dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        k, _, v = stripped.partition("=")
        parsed[k.strip()] = v.strip()
    return parsed


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, path)


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    _atomic_write_text(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n", mode=0o600)


def write_connectivity_env_file(compose_dir: Path, cfg: ConnectivityConfig) -> Path:
    plan = resolve_connectivity_compose_plan(cfg)
    lines = ["# Managed by aiagent-ops connectivity (R11-03/HF-04). Do not edit manually."]
    for key in sorted(plan["env"]):
        val = str(plan["env"][key]).replace("\r", "").replace("\n", "")
        lines.append(f"{key}={val}")
    env_path = connectivity_env_path(compose_dir)
    _atomic_write_text(env_path, "\n".join(lines) + "\n", mode=0o600)
    return env_path


def detect_connectivity_drift(
    compose_dir: Path,
    *,
    running_services: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Detect mismatches between `.aiagent-connectivity.json`, `.aiagent-connectivity.env`, and live services."""
    cfg = load_connectivity_config(compose_dir) or ConnectivityConfig()
    plan = resolve_connectivity_compose_plan(cfg)
    drifts: list[str] = []

    env_map = parse_connectivity_env_file(compose_dir)
    if env_map is None:
        drifts.append("MISSING_CONNECTIVITY_ENV_FILE")
    else:
        for key, expected in plan["env"].items():
            actual = env_map.get(key)
            if actual != expected:
                drifts.append(f"ENV_DRIFT:{key}:expected={expected!r},actual={actual!r}")

    if running_services is not None:
        running = {s.strip() for s in running_services if s and s.strip()}
        if "cloudflared" in running and cfg.ingressMode != "cloudflare_tunnel":
            drifts.append("UNEXPECTED_SIDECAR_RUNNING:cloudflared")
        if cfg.ingressMode == "cloudflare_tunnel" and "cloudflared" not in running:
            drifts.append("REQUIRED_SIDECAR_NOT_RUNNING:cloudflared")
        if "device-gateway" in running and not cfg.deviceGatewayEnabled:
            drifts.append("UNEXPECTED_SERVICE_RUNNING:device-gateway")
        if cfg.deviceGatewayEnabled and "device-gateway" not in running:
            drifts.append("REQUIRED_SERVICE_NOT_RUNNING:device-gateway")

    return {
        "inSync": len(drifts) == 0,
        "drifts": drifts,
        "expectedPlan": plan,
    }


def save_connectivity_config_with_rollback(
    compose_dir: Path,
    new_cfg: ConnectivityConfig,
    *,
    apply_fn: Any | None = None,
    rollback_fn: Any | None = None,
) -> dict[str, Any]:
    """Transactionally persist & apply ConnectivityConfig under exclusive flock with full live rollback (HF-04)."""
    with connectivity_config_lock(compose_dir):
        path = connectivity_state_path(compose_dir)
        bak_path = compose_dir / CONNECTIVITY_BACKUP_FILENAME
        env_path = connectivity_env_path(compose_dir)
        env_bak_path = compose_dir / CONNECTIVITY_ENV_BACKUP_FILENAME

        # Fail closed if existing config is corrupted — never silently clobber a corrupted state file.
        prior_cfg = load_connectivity_config(compose_dir)
        prior_raw = path.read_bytes() if path.is_file() else None
        prior_env_raw = env_path.read_bytes() if env_path.is_file() else None

        if prior_raw is not None:
            bak_path.write_bytes(prior_raw)
        if prior_env_raw is not None:
            env_bak_path.write_bytes(prior_env_raw)

        try:
            validated = validate_connectivity_config(new_cfg)
            _atomic_write_json(path, validated.to_dict())
            write_connectivity_env_file(compose_dir, validated)
            plan = resolve_connectivity_compose_plan(validated)
            apply_result = apply_fn(validated) if apply_fn is not None else None
            bak_path.unlink(missing_ok=True)
            env_bak_path.unlink(missing_ok=True)
            return {
                "ok": True,
                "rolledBack": False,
                "liveApplied": apply_fn is not None,
                "scope": "live_and_config" if apply_fn is not None else "config_only",
                "configPath": str(path),
                "envPath": str(env_path),
                "config": validated.to_dict(),
                "composePlan": plan,
                "applyResult": apply_result,
            }
        except Exception as exc:
            # 1. Roll back config and env files atomically
            if prior_raw is not None:
                tmp = path.with_name(f"{path.name}.rollback.{os.getpid()}")
                tmp.write_bytes(prior_raw)
                os.replace(tmp, path)
            elif path.is_file():
                path.unlink(missing_ok=True)
            if prior_env_raw is not None:
                tmp_env = env_path.with_name(f"{env_path.name}.rollback.{os.getpid()}")
                tmp_env.write_bytes(prior_env_raw)
                os.replace(tmp_env, env_path)
            elif env_path.is_file():
                env_path.unlink(missing_ok=True)
            bak_path.unlink(missing_ok=True)
            env_bak_path.unlink(missing_ok=True)

            # 2. Roll back live Docker Compose container topology if a rollback callback is provided
            rollback_err: str | None = None
            if rollback_fn is not None:
                target_prior = prior_cfg or ConnectivityConfig()
                try:
                    rollback_fn(target_prior)
                except Exception as rb_exc:
                    rollback_err = str(rb_exc)

            if rollback_err:
                raise ConnectivityConfigError(
                    f"connectivity apply failed ({exc}) AND live topology rollback failed ({rollback_err})"
                ) from exc
            raise ConnectivityConfigError(
                f"connectivity configuration failed and was rolled back (live={rollback_fn is not None}): {exc}"
            ) from exc


def unpublish_connectivity(
    compose_dir: Path,
    *,
    apply_fn: Any | None = None,
    rollback_fn: Any | None = None,
) -> dict[str, Any]:
    """Revert external exposure to `local_only`. Explicitly distinguishes config-only vs live unpublish."""
    existing = load_connectivity_config(compose_dir) or ConnectivityConfig()
    reverted = ConnectivityConfig(
        ingressMode="local_only",
        externalExposureEnabled=False,
        bindHost="127.0.0.1",
        publicOrigin=None,
        trustedProxyCidrs=["127.0.0.1/32", "::1/128", f"{existing.edgeWebIp}/32"],
        edgeTrustedProxyCidr="127.0.0.1/32",
        l7EdgeEnabled=existing.l7EdgeEnabled,
        deviceGatewayEnabled=existing.deviceGatewayEnabled,
        webSubnet=existing.webSubnet,
        ingressProxySubnet=existing.ingressProxySubnet,
        edgeWebIp=existing.edgeWebIp,
        edgeIngressIp=existing.edgeIngressIp,
        cloudflaredIp=existing.cloudflaredIp,
    )
    res = save_connectivity_config_with_rollback(
        compose_dir,
        reverted,
        apply_fn=apply_fn,
        rollback_fn=rollback_fn,
    )
    res["previousIngressMode"] = existing.ingressMode
    return res


def interactive_connectivity_prompt(existing: ConnectivityConfig | None = None) -> ConnectivityConfig:
    choices = {
        "1": "local_only",
        "2": "cloudflare_tunnel",
        "3": "tailscale",
        "4": "reverse_proxy",
        "5": "custom",
    }
    print("Select server exposure mode (external exposure is OFF by default):")
    print("  1. Local / Private Only (default, bind 127.0.0.1)")
    print("  2. Cloudflare Tunnel (recommended remote exposure)")
    print("  3. Tailscale / VPN")
    print("  4. Existing Reverse Proxy (Caddy / Nginx / Traefik)")
    print("  5. Custom Ingress (frp / Pangolin / other)")
    sel = input("Choice [1]: ").strip() or "1"
    mode = choices.get(sel, "local_only")
    origin = existing.publicOrigin if existing else None
    if mode != "local_only":
        default_prompt = f" [{origin}]" if origin else ""
        entered = input(f"Public server URL (e.g. https://ai.example.com){default_prompt}: ").strip()
        if entered:
            origin = entered
    return ConnectivityConfig(
        ingressMode=mode,
        externalExposureEnabled=(mode != "local_only"),
        bindHost="127.0.0.1",
        publicOrigin=origin,
    )


def run_connectivity_diagnostics(
    public_origin: str | None,
    *,
    local_port: int = 8080,
    timeout_s: float = 5.0,
) -> dict[str, Any]:
    target = normalize_public_origin(public_origin) if public_origin else f"http://127.0.0.1:{local_port}"
    assert target is not None
    parsed = urlsplit(target)
    host = parsed.hostname or "127.0.0.1"
    scheme = parsed.scheme
    port = parsed.port or (443 if scheme == "https" else 80)

    report: dict[str, Any] = {
        "targetOrigin": target,
        "dns": {"ok": False},
        "tls": {"ok": scheme == "http", "skipped": scheme == "http"},
        "http": {"ok": False},
        "sse": {"ok": False},
        "wss": {"ok": False},
    }

    # 1. DNS check
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addrs = sorted({info[4][0] for info in infos})
        report["dns"] = {"ok": bool(addrs), "addresses": addrs[:8]}
    except OSError as exc:
        report["dns"] = {"ok": False, "error": str(exc)}
        report["overallOk"] = False
        return report

    # 2. TLS check
    if scheme == "https":
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=timeout_s) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    cipher_info = ssock.cipher()
                    report["tls"] = {
                        "ok": True,
                        "cipher": cipher_info[0] if cipher_info is not None else None,
                        "version": ssock.version(),
                        "notAfter": cert.get("notAfter") if cert else None,
                    }
        except (OSError, ssl.SSLError) as exc:
            report["tls"] = {"ok": False, "error": str(exc)}

    # 3. HTTP Discovery + Healthz
    discovery_url = f"{target}/.well-known/aiagent-md"
    try:
        req = urllib.request.Request(discovery_url, method="GET")  # noqa: S310
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310
            body = json.loads(resp.read(65536).decode("utf-8"))
            report["http"] = {
                "ok": resp.status == 200 and "protocolVersion" in body,
                "status": resp.status,
                "protocolVersion": body.get("protocolVersion"),
                "canonicalOrigin": body.get("canonicalOrigin"),
                "sseCapabilities": body.get("sseCapabilities"),
                "deviceGatewayCapabilities": body.get("deviceGatewayCapabilities"),
            }
            sse_caps = body.get("sseCapabilities") or {}
            report["sse"] = {
                "ok": bool(sse_caps.get("supported")),
                "heartbeatSeconds": sse_caps.get("heartbeatSeconds"),
                "lastEventIdSupported": sse_caps.get("lastEventIdSupported"),
            }
            dg_caps = body.get("deviceGatewayCapabilities") or {}
            report["wss"] = {
                "ok": True,
                "deviceGatewayEnabled": bool(dg_caps.get("enabled")),
                "wssConnectPath": dg_caps.get("wssConnectPath"),
                "subprotocol": dg_caps.get("subprotocol"),
            }
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        report["http"] = {"ok": False, "error": str(exc)}

    report["overallOk"] = bool(report["dns"].get("ok") and report["tls"].get("ok") and report["http"].get("ok"))
    return report
