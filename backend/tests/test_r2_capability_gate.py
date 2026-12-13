"""CAMP-K R2 & R16-06 tests: Unified Production Capability Gate, Live Runtime Wiring & /capabilities Auth.

Covers SPEC-GAP-0108, SPEC-GAP-0109, SPEC-GAP-0115, and R16-06 runtime wiring.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest
from aiagent_core.capability_gate import (
    CAPABILITY_CONTRACTS,
    CapabilityDeniedError,
    assert_capability_enabled,
    capability_matrix,
    evaluate_capability,
    require_capability,
    resolve_effective_profile,
)
from aiagent_core.config import ConfigError
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient


@dataclass(frozen=True)
class _FakeScope:
    tenant_id: str = "t-test"
    user_id: str = "u-test"
    workspace_id: str = "w-test"


def _allow_auth() -> _FakeScope:
    return _FakeScope()


def test_resolve_effective_profile_defaults_to_production_fail_closed() -> None:
    assert resolve_effective_profile(env={}) == "production"
    assert resolve_effective_profile(env={"AIAGENT_PROFILE": "production"}) == "production"
    assert resolve_effective_profile(env={"AIAGENT_PROFILE": "development"}) == "development"
    assert resolve_effective_profile(env={"AIAGENT_PROFILE": "test"}) == "test"
    with pytest.raises(ConfigError):
        resolve_effective_profile(env={"AIAGENT_PROFILE": "staging"})


def test_production_capability_gate_never_blanket_unlocks_disabled_features() -> None:
    pending_or_safety = [
        fid
        for fid, c in CAPABILITY_CONTRACTS.items()
        if c.category in ("intentional_safety_gate", "unimplemented_or_pending_campaign")
    ]
    # CAMP-G promoted artifact_generation, CAMP-D promoted browser_live_observe & web_extraction,
    # and CAMP-F promoted connectors & mcp to gated_by_contract (all still fail-closed in production
    # without attested isolated workers / per-provider allowlists / owner approvals),
    # leaving 8 pending/intentional_safety_gate capabilities.
    assert len(pending_or_safety) == 8
    for graduated in (
        "artifact_generation",
        "browser_live_observe",
        "web_extraction",
        "connectors_generic",
        "mcp_vault",
    ):
        assert CAPABILITY_CONTRACTS[graduated].category == "gated_by_contract"
        assert evaluate_capability(graduated, profile="production", env={}).allowed is False
    for fid in pending_or_safety:
        d = evaluate_capability(fid, profile="production", env={})
        assert d.allowed is False, f"{fid} must remain fail-closed in production"
        assert d.reason == CAPABILITY_CONTRACTS[fid].disabled_reason

        # Even if an external runtime_probe erroneously returns allowed=True, production MUST stay fail-closed.
        d_probe = evaluate_capability(
            fid,
            profile="production",
            env={},
            runtime_probe=lambda _p, _e: (True, "OK", ()),
        )
        assert d_probe.allowed is False, f"{fid} must ignore permissive probes in production"
        assert d_probe.reason == CAPABILITY_CONTRACTS[fid].disabled_reason


def test_no_static_production_ready_category_exists() -> None:
    for fid, contract in CAPABILITY_CONTRACTS.items():
        assert str(contract.category) != "production_ready", f"{fid} must not use static production_ready"


def test_live_runtime_gated_subsystems_evaluate_live_prerequisites() -> None:
    # 1. X Connector 2.0 (PR #172): requires Vault key + Sentinel egress proxy in production
    d_x_closed = evaluate_capability("x_connector_v2", profile="production", env={})
    assert d_x_closed.allowed is False
    assert d_x_closed.reason == "X_CONNECTOR_V2_UNAVAILABLE"
    assert set(d_x_closed.unmet_gates) == {"x_vault_key_configured", "sentinel_egress_proxy_configured"}

    d_x_partial = evaluate_capability(
        "x_connector_v2",
        profile="production",
        env={"AIAGENT_CONNECTOR_KEY": "a" * 64},
    )
    assert d_x_partial.allowed is False
    assert d_x_partial.unmet_gates == ("sentinel_egress_proxy_configured",)

    d_x_open = evaluate_capability(
        "x_connector_v2",
        profile="production",
        env={
            "AIAGENT_CONNECTOR_KEY": "a" * 64,
            "AIAGENT_EGRESS_PROXY": "http://egress:3128",
        },
    )
    assert d_x_open.allowed is True
    assert d_x_open.reason == "ok"
    assert d_x_open.unmet_gates == ()

    # Explicit kill switch disables even when prerequisites are present
    d_x_killed = evaluate_capability(
        "x_connector_v2",
        profile="production",
        env={
            "AIAGENT_X_CONNECTOR_ENABLED": "0",
            "AIAGENT_CONNECTOR_KEY": "a" * 64,
            "AIAGENT_EGRESS_PROXY": "http://egress:3128",
        },
    )
    assert d_x_killed.allowed is False
    assert d_x_killed.reason == "X_CONNECTOR_V2_DISABLED"

    # 2. Kanaria ASR Worker (PR #175): requires enabled + worker mode + endpoint + 32-byte hex RPC key
    d_asr_closed = evaluate_capability("kanaria_asr_worker", profile="production", env={})
    assert d_asr_closed.allowed is False
    assert d_asr_closed.reason == "KANARIA_ASR_UNAVAILABLE"
    assert set(d_asr_closed.unmet_gates) == {
        "asr_enabled",
        "asr_worker_mode",
        "asr_worker_endpoint_configured",
        "asr_worker_rpc_key_valid",
    }

    d_asr_bad_key = evaluate_capability(
        "kanaria_asr_worker",
        profile="production",
        env={
            "AIAGENT_ASR_ENABLED": "1",
            "AIAGENT_ASR_EXECUTION_MODE": "worker",
            "AIAGENT_ASR_WORKER_ENDPOINT": "http://asr-worker:8090",
            "AIAGENT_API_ASR_RPC_KEY": "not-valid-hex",
        },
    )
    assert d_asr_bad_key.allowed is False
    assert d_asr_bad_key.unmet_gates == ("asr_worker_rpc_key_valid",)

    d_asr_open = evaluate_capability(
        "kanaria_asr_worker",
        profile="production",
        env={
            "AIAGENT_ASR_ENABLED": "1",
            "AIAGENT_ASR_EXECUTION_MODE": "worker",
            "AIAGENT_ASR_WORKER_ENDPOINT": "http://asr-worker:8090",
            "AIAGENT_API_ASR_RPC_KEY": "ab" * 32,
        },
    )
    assert d_asr_open.allowed is True
    assert d_asr_open.reason == "ok"

    # 3. Universal Connectivity (PR #177): valid local-only default or https public origin; rejects wildcard/plaintext
    d_conn_local = evaluate_capability("universal_connectivity", profile="production", env={})
    assert d_conn_local.allowed is True
    assert d_conn_local.reason == "ok"

    d_conn_wildcard = evaluate_capability(
        "universal_connectivity",
        profile="production",
        env={"AIAGENT_TRUSTED_PROXY_CIDRS": "*"},
    )
    assert d_conn_wildcard.allowed is False
    assert d_conn_wildcard.reason == "CONNECTIVITY_CONFIG_INVALID"

    d_conn_plaintext = evaluate_capability(
        "universal_connectivity",
        profile="production",
        env={"AIAGENT_PUBLIC_ORIGIN": "http://agent.example.com"},
    )
    assert d_conn_plaintext.allowed is False
    assert d_conn_plaintext.reason == "CONNECTIVITY_TLS_REQUIRED"

    d_conn_https = evaluate_capability(
        "universal_connectivity",
        profile="production",
        env={"AIAGENT_PUBLIC_ORIGIN": "https://agent.example.com"},
    )
    assert d_conn_https.allowed is True
    assert d_conn_https.reason == "ok"


def test_gated_by_contract_evaluates_live_delegated_gates_and_explicit_overrides() -> None:
    # memory_semantic: closed in clean production env
    d_closed = evaluate_capability("memory_semantic", profile="production", env={})
    assert d_closed.allowed is False
    assert d_closed.reason == "MEMORY_SEMANTIC_PRODUCTION_DISABLED"
    assert "production_mem0_activation_context" in d_closed.unmet_gates

    # memory_semantic: explicit opt-in without preconditions reports unmet preconditions
    d_precond = evaluate_capability(
        "memory_semantic",
        profile="production",
        env={
            "AIAGENT_MEMORY_SEMANTIC_ENABLED": "1",
            "AIAGENT_MEMORY_PRODUCTION_OPT_IN": "1",
        },
    )
    assert d_precond.allowed is False
    assert d_precond.reason == "MEMORY_SEMANTIC_PRODUCTION_PRECONDITIONS_UNMET"
    assert len(d_precond.unmet_gates) > 0

    # memory_semantic: explicit gates_satisfied override works
    d_open = evaluate_capability(
        "memory_semantic",
        profile="production",
        env={},
        gates_satisfied={"production_mem0_activation_context": True},
    )
    assert d_open.allowed is True
    assert d_open.reason == "ok"

    # device_control: delegates to evaluate_device_production_gates()
    d_dev_closed = evaluate_capability("device_control", profile="production", env={})
    assert d_dev_closed.allowed is False
    assert d_dev_closed.reason == "DEVICE_PRODUCTION_DISABLED"

    d_dev_unmet = evaluate_capability(
        "device_control",
        profile="production",
        env={"AIAGENT_DEVICE_ENABLED": "1"},
    )
    assert d_dev_unmet.allowed is False
    assert d_dev_unmet.reason == "DEVICE_PRODUCTION_GATES_UNMET"
    assert len(d_dev_unmet.unmet_gates) > 0

    # multimodal_general: closed in clean production, opens as OK_ASR_WORKER_ONLY when ASR worker RPC is live
    d_mmi_closed = evaluate_capability("multimodal_general", profile="production", env={})
    assert d_mmi_closed.allowed is False
    assert d_mmi_closed.reason == "MMI_PRODUCTION_DISABLED"

    d_mmi_asr = evaluate_capability(
        "multimodal_general",
        profile="production",
        env={
            "AIAGENT_ASR_ENABLED": "1",
            "AIAGENT_ASR_EXECUTION_MODE": "worker",
            "AIAGENT_ASR_WORKER_ENDPOINT": "http://asr-worker:8090",
            "AIAGENT_API_ASR_RPC_KEY": "cd" * 32,
        },
    )
    assert d_mmi_asr.allowed is True
    assert d_mmi_asr.reason == "OK_ASR_WORKER_ONLY"


def test_require_and_assert_capability_helpers() -> None:
    with pytest.raises(CapabilityDeniedError) as exc_info:
        require_capability("artifact_generation", profile="production", env={})
    assert exc_info.value.feature_id == "artifact_generation"
    assert exc_info.value.reason == "ARTGEN_PRODUCTION_DISABLED"
    assert exc_info.value.http_status == 503

    with pytest.raises(CapabilityDeniedError):
        assert_capability_enabled("nonexistent_feature", profile="production", env={})

    decision = assert_capability_enabled(
        "x_connector_v2",
        profile="production",
        env={
            "AIAGENT_CONNECTOR_KEY": "f" * 64,
            "AIAGENT_EGRESS_PROXY": "http://egress:3128",
        },
    )
    assert decision.allowed is True
    assert decision.feature_id == "x_connector_v2"


def test_spec_audit_01_canonical_campaign_ownership() -> None:
    expected_campaigns = {
        "fake_embedding": "CAMP-K",
        "fault_injection": "CAMP-K",
        "memory_autosave": "CAMP-B",
        "device_control": "CAMP-J",
        "memory_semantic": "CAMP-B",
        "multimodal_general": "CAMP-G",
        "x_connector_v2": "CAMP-H",
        "kanaria_asr_worker": "CAMP-G",
        "universal_connectivity": "CAMP-J",
        "artifact_generation": "CAMP-G",
        "browser_live_observe": "CAMP-D",
        "change_intelligence": "CAMP-H",
        "connectors_generic": "CAMP-F",
        "event_ingestion": "CAMP-H",
        "intelligence": "CAMP-C",
        "marketplace": "CAMP-I",
        "mcp_vault": "CAMP-F",
        "watch_auto_dispatch": "CAMP-H",
        "web_extraction": "CAMP-D",
    }
    assert set(CAPABILITY_CONTRACTS.keys()) == set(expected_campaigns.keys())
    for fid, expected_camp in expected_campaigns.items():
        assert CAPABILITY_CONTRACTS[fid].owner_campaign == expected_camp, (
            f"{fid}: expected {expected_camp}, got {CAPABILITY_CONTRACTS[fid].owner_campaign}"
        )


def test_unknown_capability_fails_closed() -> None:
    d = evaluate_capability("nonexistent_feature", profile="production", env={})
    assert d.allowed is False
    assert d.reason == "UNKNOWN_CAPABILITY_FAIL_CLOSED"


def test_capability_matrix_returns_all_contracts() -> None:
    mat = capability_matrix(profile="production", env={})
    assert len(mat) == len(CAPABILITY_CONTRACTS) == 19
    assert all("featureId" in row and "allowed" in row and "reason" in row for row in mat)
    by_id = {row["featureId"]: row for row in mat}
    assert by_id["x_connector_v2"]["allowed"] is False
    assert by_id["kanaria_asr_worker"]["allowed"] is False
    assert by_id["universal_connectivity"]["allowed"] is True


def test_fail_closed_profile_defaults_when_env_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIAGENT_PROFILE", raising=False)
    for flag in (
        "AIAGENT_CHANGE_INTELLIGENCE_ENABLED",
        "AIAGENT_ARTGEN_ENABLED",
        "AIAGENT_ARTIFACT_GEN_ENABLED",
        "AIAGENT_BROWSER_LIVE_OBSERVE_ENABLED",
        "AIAGENT_INTELLIGENCE_ENABLED",
        "AIAGENT_WEB_EXTRACTION_ENABLED",
    ):
        monkeypatch.setenv(flag, "1")

    from aiagent_api.change_routes import change_intelligence_availability_decision
    from aiagent_artifact_generation.contracts import artgen_availability_decision
    from aiagent_browser.live_observe import browser_live_observe_availability_decision
    from aiagent_core.ops import resolve_profile
    from aiagent_gateways.device_gates import evaluate_device_production_gates
    from aiagent_intelligence.contracts import intelligence_availability_decision
    from aiagent_multimodal.limits import mmi_availability_decision
    from aiagent_web_extraction.service import web_extraction_availability_decision

    assert resolve_profile() == "production"
    assert change_intelligence_availability_decision() == (False, "CHANGE_INTELLIGENCE_PRODUCTION_DISABLED")
    assert artgen_availability_decision()[0] is False
    assert browser_live_observe_availability_decision()[0] is False
    assert intelligence_availability_decision()[0] is False
    assert web_extraction_availability_decision()[0] is False
    allowed_mmi, reason_mmi = mmi_availability_decision()
    assert allowed_mmi is False or reason_mmi == "OK_ASR_WORKER_ONLY"
    dev_gates = evaluate_device_production_gates()
    assert dev_gates.profile == "production"


def test_capabilities_endpoints_require_auth() -> None:
    from aiagent_api.artifact_gen_routes import build_artifact_gen_router
    from aiagent_api.extraction_routes import build_extraction_router
    from aiagent_api.multimodal_api import build_router as build_mmi_router

    def _reject_auth() -> None:
        raise HTTPException(status_code=401, detail={"error": "UNAUTHORIZED"})

    app = FastAPI()
    app.include_router(build_artifact_gen_router(lambda: None, _reject_auth, profile="production"))
    app.include_router(build_extraction_router(_reject_auth, profile="production"))
    app.include_router(build_mmi_router(lambda: None, _reject_auth, profile="production"))

    client = TestClient(app)
    for path in (
        "/v1/artifacts/generated/capabilities",
        "/v1/web-extraction/capabilities",
        "/v1/multimodal/capabilities",
    ):
        resp = client.get(path)
        assert resp.status_code == 401, f"{path} must require authentication, got {resp.status_code}"


def test_artifact_gen_routes_wired_to_capability_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    from aiagent_api.artifact_gen_routes import build_artifact_gen_router

    # Production remains fail-closed even with AIAGENT_ARTIFACT_GEN_ENABLED=1
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "1")
    app_prod = FastAPI()
    app_prod.include_router(build_artifact_gen_router(lambda: None, _allow_auth, profile="production"))
    client_prod = TestClient(app_prod)

    caps_prod = client_prod.get("/v1/artifacts/generated/capabilities")
    assert caps_prod.status_code == 200
    body_prod = caps_prod.json()
    assert body_prod["enabled"] is False
    assert body_prod["reason"] == "ARTGEN_PRODUCTION_DISABLED"
    assert body_prod["capabilityGate"]["featureId"] == "artifact_generation"
    assert body_prod["capabilityGate"]["allowed"] is False
    assert body_prod["capabilityGate"]["ownerCampaign"] == "CAMP-G"

    denied_prod = client_prod.get("/v1/artifacts/generated")
    assert denied_prod.status_code == 503
    assert denied_prod.json()["detail"]["error"] == "ARTGEN_PRODUCTION_DISABLED"

    # Test profile respects live env flag (disabled when 0)
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "0")
    app_test = FastAPI()
    app_test.include_router(build_artifact_gen_router(lambda: None, _allow_auth, profile="test"))
    client_test = TestClient(app_test)

    caps_off = client_test.get("/v1/artifacts/generated/capabilities")
    assert caps_off.status_code == 200
    assert caps_off.json()["enabled"] is False
    assert caps_off.json()["reason"] == "ARTGEN_DISABLED"
    assert caps_off.json()["capabilityGate"]["allowed"] is False

    denied_off = client_test.get("/v1/artifacts/generated")
    assert denied_off.status_code == 503
    assert denied_off.json()["detail"]["error"] == "ARTGEN_DISABLED"


def test_extraction_routes_wired_to_capability_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    from aiagent_api.extraction_routes import build_extraction_router

    monkeypatch.setenv("AIAGENT_WEB_EXTRACTION_ENABLED", "1")
    app_prod = FastAPI()
    app_prod.include_router(build_extraction_router(_allow_auth, profile="production"))
    client_prod = TestClient(app_prod)

    caps_prod = client_prod.get("/v1/web-extraction/capabilities")
    assert caps_prod.status_code == 200
    body_prod = caps_prod.json()
    assert body_prod["enabled"] is False
    assert body_prod["reason"] == "WEB_EXTRACTION_PRODUCTION_DISABLED"
    assert body_prod["capabilityGate"]["featureId"] == "web_extraction"
    assert body_prod["capabilityGate"]["allowed"] is False
    assert body_prod["capabilityGate"]["ownerCampaign"] == "CAMP-D"

    denied_prod = client_prod.get("/v1/web-extraction/artifacts")
    assert denied_prod.status_code == 503
    assert denied_prod.json()["detail"]["error"] == "WEB_EXTRACTION_PRODUCTION_DISABLED"

    # Test profile: enabled when flag=1, denied when flag=0
    app_test = FastAPI()
    app_test.include_router(build_extraction_router(_allow_auth, profile="test"))
    client_test = TestClient(app_test)

    caps_on = client_test.get("/v1/web-extraction/capabilities")
    assert caps_on.status_code == 200
    assert caps_on.json()["enabled"] is True
    assert caps_on.json()["reason"] == "OK"
    assert caps_on.json()["capabilityGate"]["allowed"] is True

    monkeypatch.setenv("AIAGENT_WEB_EXTRACTION_ENABLED", "0")
    denied_off = client_test.get("/v1/web-extraction/artifacts")
    assert denied_off.status_code == 503
    assert denied_off.json()["detail"]["error"] == "WEB_EXTRACTION_DISABLED"


def test_multimodal_routes_and_production_gate_wired_to_capability_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from aiagent_api.multimodal_api import build_router as build_mmi_router
    from aiagent_api.multimodal_api import production_gate

    for var in (
        "AIAGENT_ASR_ENABLED",
        "AIAGENT_ASR_EXECUTION_MODE",
        "AIAGENT_ASR_WORKER_ENDPOINT",
        "AIAGENT_API_ASR_RPC_KEY",
        "AIAGENT_API_ASR_RPC_KEY_FILE",
        "AIAGENT_MULTIMODAL_TOOL_ENABLED",
    ):
        monkeypatch.delenv(var, raising=False)

    app_prod = FastAPI()
    app_prod.middleware("http")(production_gate)
    app_prod.include_router(build_mmi_router(lambda: None, _allow_auth, profile="production"))
    client_prod = TestClient(app_prod)

    # Without ASR worker RPC configured, both /capabilities and operational routes fail closed.
    caps_closed = client_prod.get("/v1/multimodal/capabilities")
    assert caps_closed.status_code == 200
    body_closed: dict[str, Any] = caps_closed.json()
    assert body_closed["parserIsolation"] == "unavailable"
    assert body_closed["capabilityGate"]["featureId"] == "multimodal_general"
    assert body_closed["capabilityGate"]["allowed"] is False
    assert body_closed["capabilityGate"]["reason"] == "MMI_PRODUCTION_DISABLED"
    assert body_closed["capabilityGate"]["ownerCampaign"] == "CAMP-G"

    blocked = client_prod.post("/v1/multimodal/uploads", json={})
    assert blocked.status_code == 503
    assert blocked.json()["detail"]["error"] == "MMI_PRODUCTION_DISABLED"

    # Once live ASR worker RPC prerequisites are configured, capability_gate dynamically reports OK_ASR_WORKER_ONLY.
    monkeypatch.setenv("AIAGENT_ASR_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_ASR_EXECUTION_MODE", "worker")
    monkeypatch.setenv("AIAGENT_ASR_WORKER_ENDPOINT", "http://asr-worker:8090")
    monkeypatch.setenv("AIAGENT_API_ASR_RPC_KEY", "ef" * 32)

    caps_asr = client_prod.get("/v1/multimodal/capabilities")
    assert caps_asr.status_code == 200
    body_asr = caps_asr.json()
    assert body_asr["parserIsolation"] == "asr_worker_rpc"
    assert body_asr["capabilityGate"]["allowed"] is True
    assert body_asr["capabilityGate"]["reason"] == "OK_ASR_WORKER_ONLY"

    # Middleware now lets the request reach the handler (which validates payload and returns 422, not 503).
    passed_gate = client_prod.post("/v1/multimodal/uploads", json={})
    assert passed_gate.status_code == 422


def test_r16_c002_capability_gate_requires_binding_env_vars_in_production(tmp_path: Any) -> None:
    """R16-C-002: Missing worker/deployment/digest binding env vars fail closed in capability_gate."""
    import json

    from aiagent_core.capability_gate import issue_worker_isolation_attestation

    key = b"r2-capability-gate-test-hmac-key-32bytes!"
    key_file = tmp_path / "verify.key"
    key_file.write_bytes(key)

    att = issue_worker_isolation_attestation(
        signing_key=key,
        worker_identity="artgen-worker-r2",
        deployment_identity="deploy-r2",
        container_id="ctr-r2",
        runtime_config_digest="c" * 64,
        worker_endpoint="subprocess://aiagent_artifact_generation.worker",
    )
    base_env = {
        "AIAGENT_ARTIFACT_GEN_ENABLED": "1",
        "AIAGENT_ARTIFACT_GEN_ISOLATED_WORKER": "1",
        "AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION": json.dumps(att),
        "AIAGENT_ATTESTATION_VERIFY_KEY_FILE": str(key_file),
    }
    # Without bindings -> fail closed
    assert evaluate_capability("artifact_generation", profile="production", env=base_env).allowed is False

    # With all 3 bindings -> allowed
    full_env = {
        **base_env,
        "AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY": "artgen-worker-r2",
        "AIAGENT_DEPLOYMENT_IDENTITY": "deploy-r2",
        "AIAGENT_ARTIFACT_GEN_RUNTIME_CONFIG_DIGEST": "c" * 64,
    }
    assert evaluate_capability("artifact_generation", profile="production", env=full_env).allowed is True


def test_camp_d_required_gates_match_runtime_evaluators_verbatim() -> None:
    from aiagent_browser.live_observe import evaluate_browser_live_observe_production_gates
    from aiagent_web_extraction.service import evaluate_web_extraction_production_gates

    # browser_live_observe: contract required_gates must match all 5 runtime gate names verbatim
    blo_contract = CAPABILITY_CONTRACTS["browser_live_observe"]
    blo_allowed, blo_reason, blo_unmet = evaluate_browser_live_observe_production_gates(
        env={"AIAGENT_BROWSER_SANDBOX_ENFORCED": "0"}
    )
    assert blo_allowed is False
    assert blo_reason == "BROWSER_LIVE_OBSERVE_DISABLED"
    assert (
        blo_contract.required_gates
        == blo_unmet
        == (
            "live_observe_enabled",
            "browser_sandbox_enforced",
            "egress_proxy_configured",
            "tool_gateway_rpc_key_valid",
            "allowed_origins_configured",
        )
    )
    blo_override = evaluate_capability(
        "browser_live_observe",
        profile="production",
        env={},
        gates_satisfied={g: True for g in blo_unmet},
    )
    assert blo_override.allowed is True
    assert blo_override.unmet_gates == ()

    # web_extraction: contract required_gates must match all 4 runtime gate names verbatim
    wex_contract = CAPABILITY_CONTRACTS["web_extraction"]
    wex_allowed, wex_reason, wex_unmet = evaluate_web_extraction_production_gates(
        env={"AIAGENT_WEB_EXTRACTION_IN_PROCESS": "1"}
    )
    assert wex_allowed is False
    assert wex_reason == "WEB_EXTRACTION_DISABLED"
    assert (
        wex_contract.required_gates
        == wex_unmet
        == (
            "web_extraction_enabled",
            "artifact_encryption_key_ring",
            "isolated_subprocess_worker",
            "sentinel_egress_proxy",
        )
    )
    wex_override = evaluate_capability(
        "web_extraction",
        profile="production",
        env={},
        gates_satisfied={g: True for g in wex_unmet},
    )
    assert wex_override.allowed is True
    assert wex_override.unmet_gates == ()
