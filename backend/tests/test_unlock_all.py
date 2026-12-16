"""Tests for AIAGENT_UNLOCK_ALL and non-blocking runtime security guardrails."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from aiagent_api.marketplace_routes import marketplace_availability_decision
from aiagent_artifact_generation.contracts import artgen_availability_decision
from aiagent_automation.watch_runner import WatchRunner, evaluate_watch_dispatch_budget_guard
from aiagent_browser.live_observe import (
    LiveObservationManager,
    PrivacyGate,
    browser_live_observe_availability_decision,
    evaluate_browser_live_observe_production_gates,
    evaluate_live_observe_session_guard,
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
from aiagent_gateways.memory_indexer import _trace_contains_untrusted_origin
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


def test_unlock_all_enabled_unlocks_features_while_preserving_security_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_UNLOCK_ALL", "1")
    monkeypatch.setenv("AIAGENT_RESOURCE_PROFILE", "core-2g")

    assert config.unlock_all_enabled() is True

    # Core config gates unlocked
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

    # Unified capability gate: all user capabilities unlocked, fault_injection remains isolated
    matrix = capability_matrix(profile="production")
    assert len(matrix) == len(CAPABILITY_CONTRACTS)
    for row in matrix:
        if row["featureId"] == "fault_injection":
            assert row["allowed"] is False
            continue
        assert row["allowed"] is True, f"capability {row['featureId']} was not unlocked"
        assert row["reason"] == "OK_UNLOCK_ALL"

    # M-2: runtime_probe failures propagate through evaluate_capability even under unlock_all
    probed = evaluate_capability(
        "marketplace",
        profile="production",
        runtime_probe=lambda _p, _e: (False, "LIVE_PROBE_FAILED", ("probe_gate",)),
    )
    assert probed.allowed is False
    assert probed.reason == "LIVE_PROBE_FAILED"

    # STEP 4 gate & subsystem gates
    step4_gate.require_step4_admission("browser.open")
    step4_gate.require_step4_admission("device.exec")
    assert intelligence_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert marketplace_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert artgen_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert mmi_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert evaluate_browser_live_observe_production_gates() == (True, "OK_UNLOCK_ALL", ())
    assert browser_live_observe_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert evaluate_web_extraction_production_gates() == (True, "OK_UNLOCK_ALL", ())
    assert web_extraction_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")

    # C-2 & H-2: Connectors enforce keyring & sentinel by default, and keep X v2 write isolated unless explicitly unlocked
    assert (
        evaluate_connectors_generic_production_gate(
            profile="production",
            provider_id="x_v2",
            risk_class="write_reversible",
            vault_keyring_ready=True,
            sentinel_egress_configured=True,
        ).allowed
        is False
    )
    monkeypatch.setenv("AIAGENT_X_V2_WRITE_EXPLICIT_UNLOCK", "1")
    assert (
        evaluate_connectors_generic_production_gate(
            profile="production",
            provider_id="x_v2",
            risk_class="write_reversible",
            vault_keyring_ready=True,
            sentinel_egress_configured=True,
        ).allowed
        is True
    )
    assert (
        evaluate_provider_production_gate(
            ProviderProductionGateInput(
                provider_id="x_v2",
                operation_id="create_post",
                risk_class="write_reversible",
                credential_type="none",
                scope_authorized=True,
                vault_keyring_ready=True,
                sentinel_egress_configured=True,
            ),
            profile="production",
        ).allowed
        is True
    )
    monkeypatch.delenv("AIAGENT_X_V2_WRITE_EXPLICIT_UNLOCK", raising=False)

    # C-3: MCP Vault read gate enforces read-only, scope, transport_auth, and non-empty matching schema digest
    assert evaluate_mcp_vault_env_readiness(profile="production").allowed is True
    assert mcp_vault_availability_decision(profile="production") == (True, "OK_UNLOCK_ALL")
    assert (
        evaluate_mcp_vault_production_gate(
            provider_id="demo",
            auth_mode="bearer",
            admin_approved_manifest=True,
            tenant_id="t1",
            owner_user_id="u1",
            workspace_id="w1",
            scope_valid=True,
            transport_auth_valid=True,
            tool_allowlist=("read_op",),
            schema_digest="sha256:abc",
            approved_schema_digest="sha256:abc",
            risk_class="read",
            profile="production",
        ).allowed
        is True
    )
    # Empty approved_schema_digest or write risk_class MUST be rejected
    assert (
        evaluate_mcp_vault_production_gate(
            provider_id="demo",
            auth_mode="bearer",
            admin_approved_manifest=True,
            tenant_id="t1",
            owner_user_id="u1",
            workspace_id="w1",
            scope_valid=True,
            transport_auth_valid=True,
            tool_allowlist=("read_op",),
            schema_digest="sha256:abc",
            approved_schema_digest="",
            risk_class="read",
            profile="production",
        ).allowed
        is False
    )
    assert (
        evaluate_mcp_vault_production_gate(
            provider_id="demo",
            auth_mode="bearer",
            admin_approved_manifest=True,
            tenant_id="t1",
            owner_user_id="u1",
            workspace_id="w1",
            scope_valid=True,
            transport_auth_valid=True,
            tool_allowlist=("write_op",),
            schema_digest="sha256:abc",
            approved_schema_digest="sha256:abc",
            risk_class="write",
            profile="production",
        ).allowed
        is False
    )

    # C-2 & H-2: MCP Write enforces approval + verifier + idempotency + approval_scope + run_fence by default
    unapproved_write = evaluate_mcp_write_rollout(
        McpWriteRolloutContract(provider_id="demo", tool_name="write_op"),
        profile="production",
    )
    assert unapproved_write.allowed is False
    assert "owner_approval_record" in unapproved_write.unmet_gates
    assert "approval_scope" in unapproved_write.unmet_gates
    assert "run_fence_lease_epoch_goal_revision" in unapproved_write.unmet_gates

    approved_write = evaluate_mcp_write_rollout(
        McpWriteRolloutContract(
            provider_id="demo",
            tool_name="write_op",
            owner_approved=True,
            owner_approval_id="apr-1",
            write_effect_verifier=lambda _res: True,
            idempotency_key="idem-1",
            approval_scope="workspace:w1",
            run_fence_valid=True,
            lease_epoch=1,
            goal_revision=1,
        ),
        profile="production",
    )
    assert approved_write.allowed is True

    # C-2: Device gateway enforces crypto gates by default; explicit opt-out still preserves signed receipt
    dev_crypto_default = evaluate_device_production_gates(profile="production")
    assert dev_crypto_default.allowed is False
    assert dev_crypto_default.device_enabled is True
    assert dev_crypto_default.real_drivers_enabled is True

    monkeypatch.setenv("AIAGENT_DEVICE_ENFORCE_CRYPTO_GATES", "0")
    dev_relaxed = evaluate_device_production_gates(profile="production")
    assert dev_relaxed.allowed is True
    assert dev_relaxed.require_signed_receipt is True
    monkeypatch.delenv("AIAGENT_DEVICE_ENFORCE_CRYPTO_GATES", raising=False)


def test_unlock_all_defaults_to_enabled_in_real_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    """When AIAGENT_UNLOCK_ALL is unset outside pytest (real runtime), features are enabled by default."""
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
    assert evaluate_mcp_vault_env_readiness(profile="production").allowed is True
    step4_gate.require_step4_admission("browser.open")


def test_wired_runtime_guardrails_live_observe_watch_and_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    """M-1: Integration tests verifying wired execution paths for Live Observe, WatchRunner, and Mem0."""
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_UNLOCK_ALL", "1")
    monkeypatch.setenv("AIAGENT_BROWSER_LIVE_OBSERVE_REQUIRE_EXPLICIT_TOGGLE", "1")

    # 1. LiveObservationManager.capture_once enforces explicit_user_toggle & sensitive URL block
    class _FakeWorker:
        def __init__(self, url: str) -> None:
            self.url = url

        async def inspect_privacy(self, session_id: str, tab_id: str) -> SimpleNamespace:
            return SimpleNamespace(
                session_id=session_id,
                tab_id=tab_id,
                page_generation=1,
                url=self.url,
                safe_origin="https://example.com",
                password_field_present=False,
                sensitive_input_focused=False,
                auth_or_payment_detected=False,
            )

        async def capture_frame(
            self, session_id: str, tab_id: str, *, quality: int = 60, max_width: int = 1280
        ) -> bytes:
            return b"\xff\xd8\xff\xe0fakejpeg"

        async def list_tabs(self, session_id: str) -> list[dict[str, object]]:
            return []

        async def select_tab(self, session_id: str, tab_id: str) -> dict[str, object]:
            return {"tab_id": tab_id, "url": self.url, "title": "Docs"}

    worker = _FakeWorker("https://example.com/docs")
    mgr = LiveObservationManager(
        worker=worker,  # type: ignore[arg-type]
        privacy_gate=PrivacyGate(allowed_origins=frozenset({"https://example.com"})),
    )
    mgr.attach_session("sess-1", explicit_user_toggle=False)
    mgr.subscribe("sess-1", "sub-1")

    ev_blocked = asyncio.run(mgr.capture_once("sess-1"))
    assert ev_blocked is not None
    assert ev_blocked.state == "PRIVACY_BLOCKED"
    assert ev_blocked.reason == "LIVE_OBSERVE_TOGGLE_REQUIRED"

    assert mgr.set_explicit_user_toggle("sess-1", True) is True
    worker.url = "https://example.com/login"
    ev_sensitive = asyncio.run(mgr.capture_once("sess-1"))
    assert ev_sensitive is not None
    assert ev_sensitive.state == "PRIVACY_BLOCKED"
    assert ev_sensitive.reason == "SENSITIVE_URL_BLOCKED"

    assert evaluate_live_observe_session_guard("https://example.com/docs", explicit_toggle_on=True) == (True, "OK")

    # 2. WatchRunner._check_and_record_dispatch_budget enforces rate limit & daily cost cap in runner instance
    monkeypatch.setenv("AIAGENT_AUTONOMOUS_RATE_LIMIT_PER_MIN", "2")
    monkeypatch.setenv("AIAGENT_AUTONOMOUS_DAILY_COST_CAP_USD", "10.0")
    runner = WatchRunner(db=object())  # type: ignore[arg-type]
    now = datetime(2026, 12, 16, 12, 0, 0, tzinfo=UTC)
    assert runner._check_and_record_dispatch_budget(now, estimated_cost_usd=3.0) == (True, "OK")
    assert runner._check_and_record_dispatch_budget(now, estimated_cost_usd=3.0) == (True, "OK")
    assert runner._check_and_record_dispatch_budget(now, estimated_cost_usd=1.0) == (
        False,
        "AUTONOMOUS_RATE_LIMIT_EXCEEDED",
    )
    assert evaluate_watch_dispatch_budget_guard(spent_usd_today=10.5, dispatches_last_minute=0) == (
        False,
        "AUTONOMOUS_DAILY_COST_CAP_EXCEEDED",
    )

    # 3. Mem0 untrusted-origin detection matches real checkpoint_json tool_calls schema
    real_checkpoint_trace = [
        {"kind": "step", "content": "fetched page", "tool_calls": [{"name": "web_extract.fetch", "args": {}}]},
        {"kind": "verified_result", "content": "summary"},
    ]
    assert _trace_contains_untrusted_origin(real_checkpoint_trace) is True
    trusted_trace = [
        {"kind": "step", "content": "user preference", "tool_calls": [{"name": "local_notes.read", "args": {}}]},
    ]
    assert _trace_contains_untrusted_origin(trusted_trace) is False

    # 4. Device secret scoping violation always rejected even if crypto gates opted out
    monkeypatch.setenv("AIAGENT_DEVICE_ENFORCE_CRYPTO_GATES", "0")
    monkeypatch.setenv("AIAGENT_DEVICE_CONTROL_SIGNING_KEY", "x" * 64)
    dev_misplaced = evaluate_device_production_gates(profile="production", service_role="device_gateway")
    assert dev_misplaced.allowed is False
    assert dev_misplaced.reason == "DEVICE_SECRET_SCOPING_VIOLATION"
