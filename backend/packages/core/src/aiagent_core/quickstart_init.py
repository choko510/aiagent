"""Idempotent container-side initializer for `deploy/compose/compose.quickstart.yaml`.

Populates named Docker volumes with least-privilege secrets, `egress.json`, and
Ed25519 attestation keys so users only need a `.env` file with an LLM API key
and `docker compose -f compose.quickstart.yaml up -d`.
"""

from __future__ import annotations

import json
import os
import secrets as py_secrets
import sys
from pathlib import Path
from urllib.parse import urlparse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DB_ROLES: tuple[str, ...] = (
    "api",
    "runtime",
    "checkpointer",
    "model_gateway",
    "tool_gateway",
    "relay",
    "sentinel",
    "ops",
)

STANDALONE_HEX_KEYS: tuple[str, ...] = (
    "memory_tombstone_hmac_key",
    "sentinel_permit_key",
    "sandbox_rpc_key",
    "sandbox_grant_key",
    "receiver_token",
    "preview_capability_key",
    "preview_attestation_key",
    "attestation_hmac_key",
)

CELL_SECRET_NAMES: tuple[str, ...] = (
    "sandbox_rpc_key",
    "sandbox_grant_key",
    "preview_capability_key",
)

PROVIDER_KEY_ENV_MAP: tuple[tuple[str, str], ...] = (
    ("ANTHROPIC_API_KEY", "anthropic_api_key"),
    ("OPENAI_API_KEY", "openai_api_key"),
    ("GEMINI_API_KEY", "gemini_api_key"),
    ("OPENAI_COMPAT_API_KEY", "openai_compat_api_key"),
)


def _rand_hex() -> str:
    return py_secrets.token_hex(32)


def _write_if_missing(directory: Path, name: str, value: str) -> tuple[str, bool]:
    path = directory / name
    if path.is_file():
        return path.read_text(encoding="utf-8"), False
    path.write_text(value, encoding="utf-8")
    return value, True


def _ensure_ed25519_keypair(signing_dir: Path, secrets_dir: Path) -> bool:
    priv_path = signing_dir / "attestation_signing_key"
    pub_path = secrets_dir / "attestation_verify_key"
    if priv_path.is_file() and pub_path.is_file():
        return False
    if priv_path.is_file():
        priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    else:
        priv = Ed25519PrivateKey.generate()
        priv_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        priv_path.write_bytes(priv_pem)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_path.write_bytes(pub_pem)
    return True


def _default_egress_config(env: dict[str, str]) -> dict[str, object]:
    destinations: dict[str, dict[str, object]] = {
        "anthropic": {
            "scheme": "https",
            "host": "api.anthropic.com",
            "port": 443,
            "methods": ["POST"],
            "identities": ["model_gateway"],
            "needs_permit": False,
        },
        "openai": {
            "scheme": "https",
            "host": "api.openai.com",
            "port": 443,
            "methods": ["POST"],
            "identities": ["model_gateway"],
            "needs_permit": False,
        },
        "gemini": {
            "scheme": "https",
            "host": "generativelanguage.googleapis.com",
            "port": 443,
            "methods": ["POST"],
            "identities": ["model_gateway"],
            "needs_permit": False,
        },
    }
    compat_url = (env.get("AIAGENT_OPENAI_COMPAT_BASE_URL") or env.get("OPENAI_COMPAT_BASE_URL") or "").strip()
    if compat_url:
        parsed = urlparse(compat_url)
        if parsed.scheme in {"http", "https"} and parsed.hostname:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            destinations["openai-compat"] = {
                "scheme": parsed.scheme,
                "host": parsed.hostname,
                "port": port,
                "methods": ["POST", "GET"],
                "identities": ["model_gateway"],
                "needs_permit": False,
            }
    return {"destinations": destinations}


def _apply_permissions(
    *,
    secrets_dir: Path,
    pg_secret_dir: Path,
    cell_secrets_dir: Path,
    signing_dir: Path,
    config_dir: Path,
    service_gid: int,
) -> None:
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if not is_root:
        return
    os.chown(secrets_dir, 0, service_gid)
    os.chmod(secrets_dir, 0o750)  # noqa: S103 - traversable by service_gid 10001 only
    for item in secrets_dir.iterdir():
        if item.is_file():
            os.chown(item, 0, service_gid)
            os.chmod(item, 0o440)

    os.chown(pg_secret_dir, 0, 0)
    os.chmod(pg_secret_dir, 0o755)  # noqa: S103 - traversable by postgres uid 999
    pg_pw = pg_secret_dir / "pg_superuser_password"
    if pg_pw.is_file():
        os.chown(pg_pw, 0, 0)
        os.chmod(pg_pw, 0o444)

    os.chown(cell_secrets_dir, 0, 0)
    os.chmod(cell_secrets_dir, 0o700)
    for item in cell_secrets_dir.iterdir():
        if item.is_file():
            os.chown(item, 0, 0)
            os.chmod(item, 0o400)

    os.chown(signing_dir, 0, 0)
    os.chmod(signing_dir, 0o700)
    for item in signing_dir.iterdir():
        if item.is_file():
            os.chown(item, 0, 0)
            os.chmod(item, 0o600)

    os.chown(config_dir, 0, service_gid)
    os.chmod(config_dir, 0o750)  # noqa: S103 - traversable by service_gid 10001 only
    egress_file = config_dir / "egress.json"
    if egress_file.is_file():
        os.chown(egress_file, 0, service_gid)
        os.chmod(egress_file, 0o444)


def run_quickstart_init(
    *,
    secrets_dir: Path,
    pg_secret_dir: Path,
    cell_secrets_dir: Path,
    signing_dir: Path,
    config_dir: Path,
    env: dict[str, str] | None = None,
    service_gid: int = 10001,
) -> dict[str, int]:
    """Idempotently populate quickstart volumes and return creation/preservation counts."""
    effective_env = dict(os.environ if env is None else env)
    for directory in (
        secrets_dir,
        pg_secret_dir,
        cell_secrets_dir,
        signing_dir,
        config_dir,
        config_dir / "attestation",
    ):
        directory.mkdir(parents=True, exist_ok=True)

    created = 0
    preserved = 0

    def ensure(directory: Path, name: str, value: str) -> str:
        nonlocal created, preserved
        val, was_created = _write_if_missing(directory, name, value)
        if was_created:
            created += 1
        else:
            preserved += 1
        return val

    # 1. PostgreSQL superuser & migrate DSN
    pg_password = ensure(pg_secret_dir, "pg_superuser_password", _rand_hex())
    ensure(secrets_dir, "migrate_dsn", f"postgresql://postgres:{pg_password}@postgres:5432/aiagent")

    # 2. Per-role PostgreSQL login DSNs & login_passwords
    login_pw_path = secrets_dir / "login_passwords"
    existing_lines: list[str] = []
    if login_pw_path.is_file():
        existing_lines = login_pw_path.read_text(encoding="utf-8").splitlines()
        preserved += 1
    else:
        created += 1
    existing_keys = {line.split("=", 1)[0] for line in existing_lines if "=" in line}
    updated_lines = list(existing_lines)

    for role in DB_ROLES:
        role_pw = _rand_hex()
        dsn_val = ensure(
            secrets_dir,
            f"{role}_dsn",
            f"postgresql://aiagent_login_{role}:{role_pw}@postgres:5432/aiagent",
        )
        env_key = f"AIAGENT_LOGIN_{role.upper()}_PASSWORD"
        if env_key not in existing_keys:
            parsed = urlparse(dsn_val)
            actual_pw = parsed.password or role_pw
            updated_lines.append(f"{env_key}={actual_pw}")
            existing_keys.add(env_key)
    login_pw_path.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")

    # 3. Coupled RPC keys & egress tokens
    rm_key = ensure(secrets_dir, "runtime_model_rpc_key", _rand_hex())
    am_key = ensure(secrets_dir, "api_model_rpc_key", _rand_hex())
    ensure(secrets_dir, "model_gateway_rpc_keys", f"runtime={rm_key},api={am_key}")

    rt_key = ensure(secrets_dir, "runtime_tool_rpc_key", _rand_hex())
    at_key = ensure(secrets_dir, "api_tool_rpc_key", _rand_hex())
    ensure(secrets_dir, "tool_gateway_rpc_keys", f"runtime={rt_key},ops={_rand_hex()},api={at_key}")

    ts_key = ensure(secrets_dir, "tool_sentinel_client_key", _rand_hex())
    as_key = ensure(secrets_dir, "api_sentinel_rpc_key", _rand_hex())
    ensure(secrets_dir, "sentinel_rpc_keys", f"tool_gateway={ts_key},api={as_key}")

    egress_tok = ensure(secrets_dir, "egress_model_token", _rand_hex())
    ensure(secrets_dir, "egress_static_tokens", f"model_gateway={egress_tok}")

    # 4. Keyrings & standalone keys
    for file_name, key_id in (
        ("context_artifact_keys", "context-1"),
        ("browser_storage_keys", "browser-1"),
        ("notification_secret_keys", "notify-1"),
    ):
        ensure(
            secrets_dir,
            file_name,
            json.dumps({"active": key_id, "keys": {key_id: _rand_hex()}}, separators=(",", ":")),
        )

    standalone_values: dict[str, str] = {}
    for key_name in STANDALONE_HEX_KEYS:
        standalone_values[key_name] = ensure(secrets_dir, key_name, _rand_hex())

    ensure(secrets_dir, "github_binding_tokens", "{}")

    # 5. Mirror ONLY sandbox-scoped keys into the dedicated cell volume
    for cell_key in CELL_SECRET_NAMES:
        (cell_secrets_dir / cell_key).write_text(standalone_values[cell_key], encoding="utf-8")

    # 6. Sync provider API keys from .env (always reflects current .env when provided)
    configured_providers: list[str] = []
    for env_name, file_name in PROVIDER_KEY_ENV_MAP:
        raw_val = effective_env.get(env_name, "").strip()
        target = secrets_dir / file_name
        if raw_val:
            target.write_text(raw_val, encoding="utf-8")
            configured_providers.append(env_name)
        elif not target.is_file():
            target.write_text("", encoding="utf-8")

    # 7. Ed25519 attestation keypair (private key kept outside runtime secrets volume)
    if _ensure_ed25519_keypair(signing_dir, secrets_dir):
        created += 2
    else:
        preserved += 2

    # 8. Default egress.json
    egress_path = config_dir / "egress.json"
    if not egress_path.is_file():
        egress_path.write_text(
            json.dumps(_default_egress_config(effective_env), indent=2) + "\n",
            encoding="utf-8",
        )
        created += 1
    else:
        preserved += 1

    _apply_permissions(
        secrets_dir=secrets_dir,
        pg_secret_dir=pg_secret_dir,
        cell_secrets_dir=cell_secrets_dir,
        signing_dir=signing_dir,
        config_dir=config_dir,
        service_gid=service_gid,
    )

    if not configured_providers:
        print(
            "[quickstart-init] WARNING: No LLM provider API key found in .env "
            "(set ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY, or OPENAI_COMPAT_API_KEY).",
            file=sys.stderr,
        )
    else:
        print(f"[quickstart-init] configured providers: {', '.join(configured_providers)}")
    print(f"[quickstart-init] ready (created={created}, preserved={preserved})")
    return {"created": created, "preserved": preserved}


def main() -> int:
    run_quickstart_init(
        secrets_dir=Path(os.environ.get("AIAGENT_QUICKSTART_SECRETS_DIR", "/run/secrets")),
        pg_secret_dir=Path(os.environ.get("AIAGENT_QUICKSTART_PG_SECRET_DIR", "/run/pg-secret")),
        cell_secrets_dir=Path(os.environ.get("AIAGENT_QUICKSTART_CELL_SECRETS_DIR", "/run/cell-secrets")),
        signing_dir=Path(os.environ.get("AIAGENT_QUICKSTART_SIGNING_DIR", "/run/aiagent-init")),
        config_dir=Path(os.environ.get("AIAGENT_QUICKSTART_CONFIG_DIR", "/run/aiagent")),
        service_gid=int(os.environ.get("AIAGENT_SERVICE_GID", "10001")),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
