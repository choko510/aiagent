"""Tests for AIAGENT_UNLOCK_ALL=1 master override across all production feature gates."""

from __future__ import annotations

import pytest
from aiagent_api.marketplace_routes import marketplace_availability_decision
from aiagent_artifact_generation.contracts import artgen_availability_decision
from aiagent_browser.live_observe import (
    browser_live_observe_availability_decision,
    evaluate_browser_live_observe_production_gates,
)
from aiagent_connectors.production_gate import (
    ProviderProductionGateInput,
    evaluate_connectors_generic_production_gate,
    evaluate_provider_production_gate,
)
from aiagent_core import config, step4_gate
from aiagent_core.capability_gate import CAPABILITY_CONTRACTS, capability_matrix, evaluate_capability
from aiagent_gateways.device_gates import evaluate_device_production_gates
from aiagent_gateways.mcp_executor import mcp_vault_availability_decision
from aiagent_gateways.mcp_rollout import (
    McpWriteRolloutContract,
    evaluate_mcp_vault_env_readiness,
    evaluate_mcp_vault_production_gate,
    evaluate_mcp_write_rollout,
)
from aiagent_intelligence.contracts import intelligence_availability_decision
from aiagent_multimodal.limits import mmi_availability_decision
from aiagent_web_extraction.service import (
    evaluate_web_extraction_production_gates,
    web_extraction_availability_decision,
)


def test_unlock_all_default_off_preserves_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.delenv("AIAGENT_UNLOCK_ALL", raising=False)
    monkeypatch.delenv("AIAGENT_INTELLIGENCE_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_MARKETPLACE_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_ARTIFACT_GEN_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_WEB_EXTRACTION_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_CONNECTORS_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_DEVICE_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_DEV_PRODUCTION_OPT_IN", raising=False)

    assert config.unlock_all_enabled() is False
    assert intelligence_availability_decision(profile="production")[0] is False
    assert marketplace_availability_decision(profile="production")[0] is False
    assert artgen_availability_decision(profile="production")[0] is False
    assert mmi_availability_decision(profile="production")[0] is False
    assert browser_live_observe_availability_decision(profile="production")[0] is False
    assert web_extraction_availability_decision(profile="production")[0] is False
    assert evaluate_connectors_generic_production_gate(profile="production").allowed is False
    assert evaluate_mcp_vault_env_readiness(profile="production").allowed is False
    assert evaluate_device_production_gates(profile="production").allowed is False
    assert config.semantic_memory_availability_decision(profile="production")[0] is False
    assert config.development_production_allowed() is False
    with pytest.raises(step4_gate.IntegrationBlocked):
        step4_gate.require_step4_admission("browser.open")


def test_unlock_all_enabled_unlocks_every_production_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_UNLOCK_ALL", "1")
    monkeypatch.setenv("AIAGENT_RESOURCE_PROFILE", "core-2g")

    assert config.unlock_all_enabled() is True

    # Core config gates
    assert config.check_untrusted_admission_allowed("sandbox").allowed is True
    assert config.verify_mem0_production_preconditions() == (True, ())
    assert config.semantic_memory_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert config.memory_extraction_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert config.semantic_autosave_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert config.verify_development_production_preconditions() == (True, ())
    assert config.development_production_allowed() is True
    assert config.optional_workers_profile_feasible() == (True, "OK_UNLOCK_ALL")
    assert config.event_ingestion_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert config.watch_auto_dispatch_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert config.change_intelligence_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert config.notification_auto_worker_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")

    # Unified capability gate (all registered contracts)
    matrix = capability_matrix(profile="production")
    assert len(matrix) == len(CAPABILITY_CONTRACTS)
    for row in matrix:
        if row["featureId"] == "fault_injection":
            assert row["allowed"] is False
            continue
        assert row["allowed"] is True, f"capability {row['featureId']} was not unlocked"
        assert row["reason"] == "OK_UNLOCK_ALL"
    assert evaluate_capability("marketplace", profile="production").allowed is True
    assert evaluate_capability("intelligence", profile="production").allowed is True

    # STEP 4 gate
    step4_gate.require_step4_admission("browser.open")
    step4_gate.require_step4_admission("device.exec")

    # Subsystem gates
    assert intelligence_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert marketplace_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert artgen_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert mmi_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert evaluate_browser_live_observe_production_gates() == (True, "OK_UNLOCK_ALL", ())
    assert browser_live_observe_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert evaluate_web_extraction_production_gates() == (True, "OK_UNLOCK_ALL", ())
    assert web_extraction_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")

    # Connectors & X v2 write
    assert (
        evaluate_connectors_generic_production_gate(
            profile="production", provider_id="x_v2", risk_class="write_reversible"
        ).allowed
        is True
    )
    assert (
        evaluate_provider_production_gate(
            ProviderProductionGateInput(provider_id="x_v2", operation_id="create_post", risk_class="write_reversible"),
            profile="production",
        ).allowed
        is True
    )

    # MCP Vault & Write
    assert evaluate_mcp_vault_env_readiness(profile="production").allowed is True
    assert mcp_vault_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert (
        evaluate_mcp_vault_production_gate(
            provider_id="demo",
            auth_mode="bearer",
            admin_approved_manifest=False,
            tenant_id="",
            owner_user_id="",
            workspace_id="",
            scope_valid=False,
            transport_auth_valid=False,
            tool_allowlist=(),
            schema_digest="",
            approved_schema_digest="",
            risk_class="write",
            profile="production",
        ).allowed
        is True
    )
    assert (
        evaluate_mcp_write_rollout(
            McpWriteRolloutContract(provider_id="demo", tool_name="write_op"),
            profile="production",
        ).allowed
        is True
    )

    # Device gateway
    dev_status = evaluate_device_production_gates(profile="production")
    assert dev_status.allowed is True
    assert dev_status.reason == "OK_UNLOCK_ALL"


def test_unlock_all_defaults_to_enabled_in_real_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    """When AIAGENT_UNLOCK_ALL is unset outside pytest (real runtime), all gates are enabled by default."""
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.delenv("AIAGENT_UNLOCK_ALL", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)

    assert config.unlock_all_enabled() is True
    assert intelligence_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert marketplace_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert artgen_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert mmi_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert browser_live_observe_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert web_extraction_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert evaluate_connectors_generic_production_gate(profile="production").allowed is True
    assert evaluate_mcp_vault_env_readiness(profile="production").allowed is True
    assert evaluate_device_production_gates(profile="production").allowed is True
    step4_gate.require_step4_admission("browser.open")


def test_non_blocking_security_guards_remain_active_under_unlock_all(monkeypatch: pytest.MonkeyPatch) -> None:
    from aiagent_automation.watch_runner import evaluate_watch_dispatch_budget_guard
    from aiagent_browser.live_observe import evaluate_live_observe_session_guard

    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_UNLOCK_ALL", "1")

    # 1. fault_injection remains isolated to test profile
    assert evaluate_capability("fault_injection", profile="production").allowed is False

    # 2. Device gate preserves signed receipt default & rejects misplaced signing key on device_gateway
    dev_ok = evaluate_device_production_gates(profile="production")
    assert dev_ok.allowed is True
    assert dev_ok.require_signed_receipt is True

    monkeypatch.setenv("AIAGENT_DEVICE_CONTROL_SIGNING_KEY", "x" * 64)
    dev_misplaced = evaluate_device_production_gates(profile="production", service_role="device_gateway")
    assert dev_misplaced.allowed is False
    assert dev_misplaced.reason == "DEVICE_SECRET_SCOPING_VIOLATION"
    monkeypatch.delenv("AIAGENT_DEVICE_CONTROL_SIGNING_KEY", raising=False)

    monkeypatch.setenv("AIAGENT_DEVICE_ENFORCE_CRYPTO_GATES", "1")
    dev_crypto = evaluate_device_production_gates(profile="production")
    assert dev_crypto.allowed is False
    assert dev_crypto.device_enabled is True
    assert dev_crypto.real_drivers_enabled is True
    monkeypatch.delenv("AIAGENT_DEVICE_ENFORCE_CRYPTO_GATES", raising=False)

    # 3. MCP schema-digest pinning (anti-rug-pull) & write approval enforcement
    rug_pull = evaluate_mcp_vault_production_gate(
        provider_id="demo",
        auth_mode="bearer",
        admin_approved_manifest=True,
        tenant_id="t1",
        owner_user_id="u1",
        workspace_id="w1",
        scope_valid=True,
        transport_auth_valid=True,
        tool_allowlist=("read",),
        schema_digest="sha256:tampered",
        approved_schema_digest="sha256:pinned",
        risk_class="read",
        profile="production",
    )
    assert rug_pull.allowed is False
    assert rug_pull.reason == "MCP_SCHEMA_DIGEST_MISMATCH"
    assert rug_pull.reverification_required is True

    monkeypatch.setenv("AIAGENT_MCP_WRITE_ENFORCE_APPROVAL", "1")
    write_unapproved = evaluate_mcp_write_rollout(
        McpWriteRolloutContract(provider_id="demo", tool_name="write_op"),
        profile="production",
    )
    assert write_unapproved.allowed is False
    assert "owner_approval_record" in write_unapproved.unmet_gates

    write_approved = evaluate_mcp_write_rollout(
        McpWriteRolloutContract(
            provider_id="demo",
            tool_name="write_op",
            owner_approved=True,
            owner_approval_id="apr-1",
            write_effect_verifier=lambda _res: True,
            idempotency_key="idem-1",
        ),
        profile="production",
    )
    assert write_approved.allowed is True
    monkeypatch.delenv("AIAGENT_MCP_WRITE_ENFORCE_APPROVAL", raising=False)

    # 4. Connectors security guard enforces keyring & sentinel while unlocking x_v2
    monkeypatch.setenv("AIAGENT_CONNECTORS_ENFORCE_SECURITY_GATES", "1")
    conn_blocked = evaluate_connectors_generic_production_gate(
        profile="production",
        provider_id="x_v2",
        risk_class="write_reversible",
        vault_keyring_ready=False,
        sentinel_egress_configured=True,
    )
    assert conn_blocked.allowed is False
    assert conn_blocked.reason == "CONNECTORS_SECURITY_GUARD_UNMET"

    conn_ok = evaluate_connectors_generic_production_gate(
        profile="production",
        provider_id="x_v2",
        risk_class="write_reversible",
        vault_keyring_ready=True,
        sentinel_egress_configured=True,
    )
    assert conn_ok.allowed is True
    monkeypatch.delenv("AIAGENT_CONNECTORS_ENFORCE_SECURITY_GATES", raising=False)

    # 5. Live Observe explicit toggle & sensitive URL block
    assert evaluate_live_observe_session_guard("https://example.com/docs", explicit_toggle_on=False) == (
        False,
        "LIVE_OBSERVE_TOGGLE_REQUIRED",
    )
    assert evaluate_live_observe_session_guard("https://example.com/login", explicit_toggle_on=True) == (
        False,
        "SENSITIVE_URL_BLOCKED",
    )
    assert evaluate_live_observe_session_guard("https://example.com/docs", explicit_toggle_on=True) == (True, "OK")

    # 6. Autonomous budget & rate limit guard + WASM quotas
    assert evaluate_watch_dispatch_budget_guard(spent_usd_today=5.0, dispatches_last_minute=5) == (True, "OK")
    assert evaluate_watch_dispatch_budget_guard(spent_usd_today=25.0, dispatches_last_minute=5) == (
        False,
        "AUTONOMOUS_DAILY_COST_CAP_EXCEEDED",
    )
    assert evaluate_watch_dispatch_budget_guard(spent_usd_today=5.0, dispatches_last_minute=30) == (
        False,
        "AUTONOMOUS_RATE_LIMIT_EXCEEDED",
    )
    assert config.wasm_max_memory_bytes() == 33_554_432
    assert config.wasm_max_fuel() == 10_000_000
