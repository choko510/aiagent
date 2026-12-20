"""Tests for container-side quickstart_init and compose.quickstart.yaml."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from aiagent_core import config
from aiagent_core.quickstart_init import CELL_SECRET_NAMES, run_quickstart_init

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_quickstart_init_idempotent_and_isolated(tmp_path: Path) -> None:
    secrets_dir = tmp_path / "secrets"
    pg_dir = tmp_path / "pg_secret"
    cell_dir = tmp_path / "cell_secrets"
    signing_dir = tmp_path / "signing"
    config_dir = tmp_path / "config"

    first = run_quickstart_init(
        secrets_dir=secrets_dir,
        pg_secret_dir=pg_dir,
        cell_secrets_dir=cell_dir,
        signing_dir=signing_dir,
        config_dir=config_dir,
        env={
            "ANTHROPIC_API_KEY": "sk-ant-test-1",
            "OPENAI_COMPAT_BASE_URL": "https://llm.internal.example:8443/v1",
        },
    )
    assert first["created"] > 0
    assert first["preserved"] == 0

    pg_pw_before = (pg_dir / "pg_superuser_password").read_text(encoding="utf-8")
    api_dsn_before = (secrets_dir / "api_dsn").read_text(encoding="utf-8")
    assert (secrets_dir / "anthropic_api_key").read_text(encoding="utf-8") == "sk-ant-test-1"
    assert (secrets_dir / "openai_api_key").read_text(encoding="utf-8") == ""

    # Cell volume contains ONLY sandbox-scoped keys (never DB DSNs or LLM API keys).
    assert sorted(p.name for p in cell_dir.iterdir()) == sorted(CELL_SECRET_NAMES)
    assert not (secrets_dir / "attestation_signing_key").exists()
    assert (signing_dir / "attestation_signing_key").is_file()
    assert (secrets_dir / "attestation_verify_key").is_file()

    egress = json.loads((config_dir / "egress.json").read_text(encoding="utf-8"))
    assert "anthropic" in egress["destinations"]
    assert egress["destinations"]["openai-compat"]["host"] == "llm.internal.example"
    assert egress["destinations"]["openai-compat"]["port"] == 8443

    # Second run preserves existing secrets byte-for-byte while syncing updated .env keys.
    second = run_quickstart_init(
        secrets_dir=secrets_dir,
        pg_secret_dir=pg_dir,
        cell_secrets_dir=cell_dir,
        signing_dir=signing_dir,
        config_dir=config_dir,
        env={"ANTHROPIC_API_KEY": "sk-ant-test-2", "OPENAI_API_KEY": "sk-openai-test"},
    )
    assert second["created"] == 0
    assert second["preserved"] > 0
    assert (pg_dir / "pg_superuser_password").read_text(encoding="utf-8") == pg_pw_before
    assert (secrets_dir / "api_dsn").read_text(encoding="utf-8") == api_dsn_before
    assert (secrets_dir / "anthropic_api_key").read_text(encoding="utf-8") == "sk-ant-test-2"
    assert (secrets_dir / "openai_api_key").read_text(encoding="utf-8") == "sk-openai-test"


def test_compose_quickstart_yaml_valid_and_self_contained() -> None:
    compose_path = REPO_ROOT / "deploy" / "compose" / "compose.quickstart.yaml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = data["services"]
    assert "init" in services
    assert services["init"]["command"] == ["python", "-m", "aiagent_core.quickstart_init"]
    assert "secrets" not in data  # No host bind-mounted secrets required
    assert set(services.keys()) == {"init", "postgres", "sentinel", "app", "cell"}
    for svc_name in ("sentinel", "app", "cell"):
        assert "ghcr.io/choko510/aiagent" in services[svc_name]["image"]
    assert services["app"]["command"] == ["python", "-m", "aiagent_core.app_supervisor"]
    # Cell mounts only quickstart_cell_secrets (not quickstart_secrets)
    cell_vols = services["cell"]["volumes"]
    assert any("quickstart_cell_secrets:/run/secrets:ro" in v for v in cell_vols)
    assert not any("quickstart_secrets:" in v for v in cell_vols)
    # Default profile must not require host-side isolation attestation in zero-config quickstart
    for svc_name in ("sentinel", "app", "cell"):
        assert services[svc_name]["environment"]["AIAGENT_PROFILE"] == "${AIAGENT_PROFILE:-development}"


def test_secret_empty_file_optional_vs_required(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    empty_file = tmp_path / "anthropic_api_key"
    empty_file.write_text("", encoding="utf-8")
    monkeypatch.setenv("AIAGENT_ANTHROPIC_API_KEY_FILE", str(empty_file))
    monkeypatch.delenv("AIAGENT_ANTHROPIC_API_KEY", raising=False)

    assert config.secret("AIAGENT_ANTHROPIC_API_KEY", required=False) is None
    with pytest.raises(config.ConfigError, match="is empty"):
        config.secret("AIAGENT_ANTHROPIC_API_KEY", required=True)
