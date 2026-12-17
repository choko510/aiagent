"""Comprehensive unit tests for v0.4 AI Connections Gateways layer (P0-B/C/D/E, P1/P2/P3/P5)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from aiagent_core.config import Secret
from aiagent_gateways.ai_connections_crypto import (
    AiConnectionCrypto,
    AiConnectionCryptoError,
    redact_secrets,
)
from aiagent_gateways.ai_provider_registry import (
    DEFAULT_SCHEMA_REVISION,
    SCHEMA_VERSION,
    ProviderSchemaError,
    ProviderSchemaRegistry,
    SchemaRevisionMismatchError,
    SubmissionValidationError,
    validate_provider_schema,
)
from aiagent_gateways.catalog_sync import (
    CatalogSyncError,
    ModelCatalogSyncService,
    ModelMetadataRecord,
    PricingInfo,
    SyncCooldownError,
    merge_model_metadata,
)
from aiagent_gateways.context_keys import KeyRing
from aiagent_gateways.litellm_provider import LiteLLMProvider, LiteLLMProviderError, classify_litellm_error
from aiagent_gateways.official_cli_runner import (
    MAX_CODEX_AUTH_BYTES,
    CodexAuthValidationError,
    FeatureDisabledError,
    IsolationCheckError,
    OfficialCodexRunner,
    SubprocessOutcome,
    classify_cli_failure,
    is_claude_code_enabled,
    is_siwc_enabled,
    validate_claude_setup_token,
    validate_codex_auth_json,
)
from aiagent_gateways.router import Route, RouteBreaker, select_ordered_routes
from aiagent_gateways.ssrf_guard import (
    LocalAllowlistRule,
    SSRFGuardError,
    normalize_openai_compat_base_url,
    validate_openai_compat_endpoint,
    verify_connected_ip,
)


def _sample_aad(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "tenant_id": "tenant-1",
        "owner_user_id": "user-1",
        "workspace_id": "ws-1",
        "connection_id": "conn-1",
        "generation": 1,
        "purpose": "api_key",
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Lazy import verification (CRITICAL INVARIANT)
# ---------------------------------------------------------------------------
def test_litellm_never_imported_on_gateway_load_or_catalog_sync() -> None:
    assert "litellm" not in sys.modules
    reg = ProviderSchemaRegistry()
    payload = reg.get_providers_payload()
    assert payload["schemaVersion"] == SCHEMA_VERSION
    svc = ModelCatalogSyncService()
    snap = svc.load_bundled_snapshot()
    assert len(snap) >= 6
    assert "litellm" not in sys.modules


# ---------------------------------------------------------------------------
# 1. P0-B: AiConnectionCrypto
# ---------------------------------------------------------------------------
def test_crypto_seal_unseal_and_key_rotation() -> None:
    k1 = os.urandom(32)
    k2 = os.urandom(32)
    ring_v1 = KeyRing({"k1": k1}, "k1")
    crypto_v1 = AiConnectionCrypto(ring_v1)

    aad = _sample_aad()
    ct, kid = crypto_v1.seal("sk-secret-value-1234", aad=aad)
    assert kid == "k1"
    assert b"sk-secret-value-1234" not in ct
    assert crypto_v1.unseal(ct, key_id=kid, aad=aad) == "sk-secret-value-1234"

    # Rotate active key to k2 while retaining k1 for decryption.
    ring_v2 = KeyRing({"k1": k1, "k2": k2}, "k2")
    crypto_v2 = AiConnectionCrypto(ring_v2)
    assert crypto_v2.unseal(ct, key_id="k1", aad=aad) == "sk-secret-value-1234"
    ct2, kid2 = crypto_v2.seal("sk-secret-v2", aad=aad)
    assert kid2 == "k2"
    assert crypto_v2.unseal(ct2, key_id="k2", aad=aad) == "sk-secret-v2"

    # Dropping k1 fails closed with KEY_UNAVAILABLE.
    crypto_k2_only = AiConnectionCrypto(KeyRing({"k2": k2}, "k2"))
    with pytest.raises(AiConnectionCryptoError) as exc_info:
        crypto_k2_only.unseal(ct, key_id="k1", aad=aad)
    assert exc_info.value.code == "KEY_UNAVAILABLE"


@pytest.mark.parametrize(
    ("field", "tampered"),
    [
        ("tenant_id", "tenant-2"),
        ("owner_user_id", "user-2"),
        ("workspace_id", "ws-2"),
        ("connection_id", "conn-2"),
        ("generation", 2),
        ("purpose", "codex_cli_auth"),
    ],
)
def test_crypto_strict_aad_binding_rejects_any_field_mismatch(field: str, tampered: Any) -> None:
    crypto = AiConnectionCrypto(KeyRing.single(os.urandom(32), "k1"))
    aad = _sample_aad()
    ct, kid = crypto.seal("my-token", aad=aad)
    bad_aad = _sample_aad(**{field: tampered})
    with pytest.raises(AiConnectionCryptoError) as exc_info:
        crypto.unseal(ct, key_id=kid, aad=bad_aad)
    assert exc_info.value.code == "DECRYPTION_FAILED"


def test_crypto_production_fails_closed_when_unconfigured() -> None:
    with pytest.raises(AiConnectionCryptoError) as exc_info:
        AiConnectionCrypto.from_env({"AIAGENT_PROFILE": "production"})
    assert exc_info.value.code == "KEY_RING_UNCONFIGURED"

    # Non-production falls back to ephemeral dev key.
    dev_crypto = AiConnectionCrypto.from_env({"AIAGENT_PROFILE": "development"})
    assert dev_crypto.active_key_id == "ephemeral-dev"


def test_crypto_from_env_file_and_redact_secrets(tmp_path: Path) -> None:
    key_hex = os.urandom(32).hex()
    key_file = tmp_path / "ai_keys.json"
    key_file.write_text(json.dumps({"active": "2026-12", "keys": {"2026-12": key_hex}}), encoding="utf-8")
    crypto = AiConnectionCrypto.from_env(
        {"AIAGENT_PROFILE": "production", "AIAGENT_AI_CONNECTION_KEYS_FILE": str(key_file)}
    )
    assert crypto.active_key_id == "2026-12"

    redacted = redact_secrets(
        "Bearer sk-super-secret-999 failed with sk-super-secret",
        ["sk-super-secret", "sk-super-secret-999"],
    )
    assert "sk-super-secret" not in redacted
    assert redacted == "Bearer [REDACTED] failed with [REDACTED]"


# ---------------------------------------------------------------------------
# 2. P0-E: ProviderSchemaRegistry & validate_provider_schema
# ---------------------------------------------------------------------------
def test_provider_registry_builtins_and_eligibility_separation() -> None:
    reg = ProviderSchemaRegistry(env={})
    payload = reg.get_providers_payload()
    assert payload["schemaVersion"] == SCHEMA_VERSION
    assert payload["revision"] == DEFAULT_SCHEMA_REVISION
    by_id = {p["id"]: p for p in payload["providers"]}

    # Native fixed hosts
    for pid in ("openai", "anthropic", "gemini"):
        assert by_id[pid]["routeKind"] == "native"
        assert by_id[pid]["fixedHost"].startswith("https://")
        assert by_id[pid]["verified"] is True

    # LiteLLM verified 3 vs unverified 3
    for pid, prefix in (("deepseek", "deepseek/"), ("groq", "groq/"), ("mistral", "mistral/")):
        assert by_id[pid]["routeKind"] == "litellm"
        assert by_id[pid]["modelPrefix"] == prefix
        assert by_id[pid]["verified"] is True
        assert by_id[pid]["enabledForExecution"] is True

    for pid in ("xai", "openrouter", "cohere"):
        assert by_id[pid]["routeKind"] == "litellm"
        assert by_id[pid]["verified"] is False
        assert by_id[pid]["enabledForExecution"] is False

    # Custom + local presets
    assert by_id["openai_compatible"]["routeKind"] == "openai_compatible"
    for pid in ("ollama", "lm_studio", "vllm"):
        assert by_id[pid]["isLocal"] is True
        assert "networkNote" in by_id[pid]

    # Subscriptions & feature gates default off
    assert by_id["codex_cli"]["normalChatFallback"] is False
    assert "codex_windows_import" in by_id["codex_cli"]["actions"]
    assert by_id["claude_code_cli"]["enabledForExecution"] is False
    assert by_id["chatgpt_siwc"]["enabledForExecution"] is False

    # Feature gates turned on
    reg_enabled = ProviderSchemaRegistry(env={"AIAGENT_ENABLE_CLAUDE_CODE_CLI": "1", "AIAGENT_ENABLE_SIWC_OAUTH": "1"})
    by_id_en = {p["id"]: p for p in reg_enabled.get_providers_payload()["providers"]}
    assert by_id_en["claude_code_cli"]["enabledForExecution"] is True
    assert by_id_en["chatgpt_siwc"]["enabledForExecution"] is True


def test_validate_provider_schema_rejects_unsafe_or_malformed_definitions() -> None:
    base = {
        "id": "custom_test",
        "displayName": "Test Provider",
        "routeKind": "litellm",
        "actions": ["verify", "save"],
        "fields": [{"id": "apiKey", "type": "secret", "label": "Key"}],
    }
    validate_provider_schema(base)

    # Duplicate field id
    dup = {**base, "fields": [{"id": "a", "type": "text"}, {"id": "a", "type": "text"}]}
    with pytest.raises(ProviderSchemaError, match="duplicate"):
        validate_provider_schema(dup)

    # Secret with default
    sec_def = {**base, "fields": [{"id": "k", "type": "secret", "default": "leak"}]}
    with pytest.raises(ProviderSchemaError, match="default"):
        validate_provider_schema(sec_def)

    # Undefined visibleWhen ref
    undef = {
        **base,
        "fields": [{"id": "a", "type": "text", "visibleWhen": {"field": "missing", "equals": "x"}}],
    }
    with pytest.raises(ProviderSchemaError, match="undefined"):
        validate_provider_schema(undef)

    # Cyclic visibleWhen ref
    cyc = {
        **base,
        "fields": [
            {"id": "a", "type": "text", "visibleWhen": {"field": "b", "equals": "1"}},
            {"id": "b", "type": "text", "visibleWhen": {"field": "a", "equals": "1"}},
        ],
    }
    with pytest.raises(ProviderSchemaError, match="cyclic"):
        validate_provider_schema(cyc)

    # HTML / script injection in displayName or field label
    xss = {**base, "displayName": "<script>alert(1)</script>"}
    with pytest.raises(ProviderSchemaError, match="HTML/script"):
        validate_provider_schema(xss)

    # Invalid select default
    bad_sel = {
        **base,
        "fields": [{"id": "mode", "type": "select", "options": ["a", "b"], "default": "c"}],
    }
    with pytest.raises(ProviderSchemaError, match="not in options"):
        validate_provider_schema(bad_sel)


def test_validate_submission_revision_visibility_stripping_edit_and_sdk_overrides() -> None:
    reg = ProviderSchemaRegistry(schema_revision=2)

    # Revision mismatch returns latest schema
    with pytest.raises(SchemaRevisionMismatchError) as exc_info:
        reg.validate_submission("openai", {"apiKey": "sk-1"}, submitted_revision=1)
    assert exc_info.value.current_revision == 2
    assert exc_info.value.latest_schema["revision"] == 2

    # Hidden field stripped when authMode == "none"
    sanitized = reg.validate_submission(
        "openai_compatible",
        {
            "baseUrl": "https://api.example.com/v1",
            "modelId": "my-model",
            "authMode": "none",
            "apiKey": "should-be-stripped",
        },
        submitted_revision=2,
    )
    assert "apiKey" not in sanitized
    assert sanitized["authMode"] == "none"

    # Required when visible
    with pytest.raises(SubmissionValidationError) as exc_req:
        reg.validate_submission(
            "openai_compatible",
            {"baseUrl": "https://api.example.com/v1", "modelId": "my-model", "authMode": "api_key"},
            submitted_revision=2,
        )
    assert exc_req.value.code == "FIELD_REQUIRED"
    assert exc_req.value.field == "apiKey"

    # is_edit=True allows omitting unchanged secret
    edited = reg.validate_submission(
        "openai_compatible",
        {"baseUrl": "https://api.example.com/v1", "modelId": "my-model", "authMode": "api_key"},
        submitted_revision=2,
        is_edit=True,
    )
    assert "apiKey" not in edited

    # Unknown SDK override rejected
    with pytest.raises(SubmissionValidationError) as exc_sdk:
        reg.validate_submission(
            "deepseek",
            {"apiKey": "sk-1", "api_base": "http://evil.internal"},
            submitted_revision=2,
        )
    assert exc_sdk.value.code == "SDK_OVERRIDE_FORBIDDEN"


# ---------------------------------------------------------------------------
# 3. P0-C: SSRF Guard & URL Normalization
# ---------------------------------------------------------------------------
def test_normalize_openai_compat_base_url_prevents_v1_duplication() -> None:
    assert normalize_openai_compat_base_url("https://api.example.com") == "https://api.example.com/v1"
    assert normalize_openai_compat_base_url("https://api.example.com/v1/") == "https://api.example.com/v1"
    assert (
        normalize_openai_compat_base_url("https://api.example.com/v1/chat/completions") == "https://api.example.com/v1"
    )
    assert (
        normalize_openai_compat_base_url("https://api.example.com/v1/v1/chat/completions")
        == "https://api.example.com/v1"
    )


def test_ssrf_guard_external_and_local_rules() -> None:
    # Rejects userinfo, query, fragment, non-http scheme
    for bad in (
        "https://user:pass@api.example.com/v1",
        "https://api.example.com/v1?x=1",
        "https://api.example.com/v1#frag",
        "file:///etc/passwd",
    ):
        with pytest.raises(SSRFGuardError):
            validate_openai_compat_endpoint(bad, is_local=False, auth_mode="api_key")

    # External requires HTTPS and public global IP
    with pytest.raises(SSRFGuardError) as exc_http:
        validate_openai_compat_endpoint(
            "http://api.example.com/v1",
            is_local=False,
            auth_mode="api_key",
            resolver=lambda _h, _p: ["93.184.216.34"],
        )
    assert exc_http.value.code == "HTTPS_REQUIRED"

    with pytest.raises(SSRFGuardError) as exc_priv:
        validate_openai_compat_endpoint(
            "https://internal.example.com/v1",
            is_local=False,
            auth_mode="api_key",
            resolver=lambda _h, _p: ["93.184.216.34", "10.0.0.5"],
        )
    assert exc_priv.value.code == "PRIVATE_IP_BLOCKED"

    ok_ext = validate_openai_compat_endpoint(
        "https://api.example.com/v1/chat/completions",
        is_local=False,
        auth_mode="api_key",
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    assert ok_ext.chat_completions_url == "https://api.example.com/v1/chat/completions"

    # Metadata & internal ports ALWAYS blocked even in local mode with permissive allowlist!
    meta_rule = LocalAllowlistRule(
        scheme="http", host="169.254.169.254", port=80, path_prefix="/", allow_unauthenticated_http=True
    )
    with pytest.raises(SSRFGuardError) as exc_meta:
        validate_openai_compat_endpoint(
            "http://169.254.169.254/v1",
            is_local=True,
            auth_mode="none",
            allowlist=[meta_rule],
        )
    assert exc_meta.value.code == "METADATA_BLOCKED"

    docker_rule = LocalAllowlistRule(
        scheme="http", host="127.0.0.1", port=2375, path_prefix="/", allow_unauthenticated_http=True
    )
    with pytest.raises(SSRFGuardError) as exc_port:
        validate_openai_compat_endpoint(
            "http://127.0.0.1:2375/v1",
            is_local=True,
            auth_mode="none",
            allowlist=[docker_rule],
        )
    assert exc_port.value.code == "FORBIDDEN_PORT"

    # Local plaintext HTTP allowed ONLY when auth_mode=="none" AND allow_unauthenticated_http=True
    ollama_rule = LocalAllowlistRule(
        scheme="http", host="127.0.0.1", port=11434, path_prefix="/v1", allow_unauthenticated_http=True
    )
    ok_local = validate_openai_compat_endpoint(
        "http://127.0.0.1:11434/v1",
        is_local=True,
        auth_mode="none",
        allowlist=[ollama_rule],
    )
    assert ok_local.base_url == "http://127.0.0.1:11434/v1"

    with pytest.raises(SSRFGuardError) as exc_auth_http:
        validate_openai_compat_endpoint(
            "http://127.0.0.1:11434/v1",
            is_local=True,
            auth_mode="api_key",
            allowlist=[ollama_rule],
        )
    assert exc_auth_http.value.code == "UNAUTHENTICATED_HTTP_REQUIRED"

    # DNS rebinding defense
    verify_connected_ip("93.184.216.34", is_local=False, allowed_ips={"93.184.216.34"})
    with pytest.raises(SSRFGuardError) as exc_rebind:
        verify_connected_ip("127.0.0.1", is_local=False, allowed_ips={"93.184.216.34"})
    assert exc_rebind.value.code == "DNS_REBINDING_BLOCKED"


# ---------------------------------------------------------------------------
# 4. P0-D: LiteLLMProvider
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_litellm_provider_missing_sdk_raises_sdk_unavailable_only() -> None:
    prov = LiteLLMProvider(provider_id="deepseek", api_key=Secret("sk-test"), model_prefix="deepseek/")
    with pytest.raises(LiteLLMProviderError) as exc_info:
        await prov.verify_auth(model="deepseek-chat")
    assert exc_info.value.code == "SDK_UNAVAILABLE"
    assert exc_info.value.retryable is False
    assert "litellm" not in sys.modules


@pytest.mark.asyncio
async def test_litellm_provider_streaming_tools_usage_and_cancellation() -> None:
    captured_kwargs: dict[str, Any] = {}
    stream_closed = False

    class FakeStream:
        def __init__(self, chunks: list[dict[str, Any]]) -> None:
            self._chunks = chunks
            self._idx = 0

        def __aiter__(self) -> FakeStream:
            return self

        async def __anext__(self) -> dict[str, Any]:
            if self._idx >= len(self._chunks):
                raise StopAsyncIteration
            item = self._chunks[self._idx]
            self._idx += 1
            return item

        async def aclose(self) -> None:
            nonlocal stream_closed
            stream_closed = True

    async def fake_acompletion(**kwargs: Any) -> FakeStream:
        captured_kwargs.update(kwargs)
        return FakeStream(
            [
                {"choices": [{"delta": {"reasoning_content": "thinking..."}, "finish_reason": None}]},
                {"choices": [{"delta": {"content": "Hello "}, "finish_reason": None}]},
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {"index": 0, "id": "call_1", "function": {"name": "search", "arguments": '{"q":'}}
                                ]
                            },
                            "finish_reason": None,
                        }
                    ]
                },
                {
                    "choices": [
                        {
                            "delta": {"tool_calls": [{"index": 0, "function": {"arguments": '"ai"}'}}]},
                            "finish_reason": "tool_calls",
                        }
                    ]
                },
                {"choices": [], "usage": {"prompt_tokens": 12, "completion_tokens": 8}},
            ]
        )

    env_before = dict(os.environ)
    prov = LiteLLMProvider(
        provider_id="deepseek",
        api_key=Secret("sk-live-secret-key"),
        model_prefix="deepseek/",
        acompletion_fn=fake_acompletion,
    )
    events = [ev async for ev in prov.stream("deepseek-chat", [{"role": "user", "content": "hi"}])]
    assert dict(os.environ) == env_before
    assert captured_kwargs["model"] == "deepseek/deepseek-chat"
    assert captured_kwargs["api_key"] == "sk-live-secret-key"
    assert captured_kwargs["num_retries"] == 0
    assert captured_kwargs["max_retries"] == 0
    assert captured_kwargs["drop_params"] is False
    assert captured_kwargs["stream_options"] == {"include_usage": True}
    assert stream_closed is True
    assert prov.last_usage_known is True

    types = [e.type for e in events]
    assert types == ["reasoning", "text", "tool_start", "tool_args", "tool_args", "tool_end", "usage", "stop"]

    # Cancellation closes upstream stream and emits no duplicate stop/usage
    cancel_closed = False

    class SlowStream:
        def __aiter__(self) -> SlowStream:
            return self

        async def __anext__(self) -> dict[str, Any]:
            await asyncio.sleep(10)
            return {}

        async def aclose(self) -> None:
            nonlocal cancel_closed
            cancel_closed = True

    async def slow_acompletion(**_kwargs: Any) -> SlowStream:
        return SlowStream()

    prov_slow = LiteLLMProvider(
        provider_id="groq",
        api_key=Secret("sk-groq"),
        model_prefix="groq/",
        acompletion_fn=slow_acompletion,
    )
    collected: list[str] = []

    async def consume() -> None:
        async for ev in prov_slow.stream("llama-3.3-70b-versatile", [{"role": "user", "content": "hi"}]):
            collected.append(ev.type)

    task = asyncio.create_task(consume())
    await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert cancel_closed is True
    assert "stop" not in collected
    assert "usage" not in collected


def test_litellm_error_classification_redacts_secrets_and_preserves_retry_after() -> None:
    class FakeRateLimitError(Exception):
        status_code = 429
        retry_after = 12.5

    class FakeAuthError(Exception):
        status_code = 401

    class FakeQuotaError(Exception):
        status_code = 402

    class FakeServerError(Exception):
        status_code = 503

    rl = classify_litellm_error(FakeRateLimitError("rate limit sk-secret-123"))
    assert rl.code == "RATE_LIMITED"
    assert rl.retryable is True
    assert rl.retry_after_s == 12.5
    assert "sk-secret-123" not in str(rl)

    auth = classify_litellm_error(FakeAuthError("invalid key sk-secret-123"))
    assert auth.code == "AUTH_INVALID"
    assert auth.retryable is False
    assert "sk-secret-123" not in str(auth)

    assert classify_litellm_error(FakeQuotaError("quota")).code == "QUOTA_EXCEEDED"
    assert classify_litellm_error(TimeoutError("timed out")).code == "TIMEOUT"
    assert classify_litellm_error(FakeServerError("503")).code == "UPSTREAM_UNAVAILABLE"


# ---------------------------------------------------------------------------
# 5. Catalog Sync & Metadata Merging
# ---------------------------------------------------------------------------
def test_catalog_merge_precedence_conflicts_and_autonomous_gates() -> None:
    r_models_dev = ModelMetadataRecord(
        provider_id="deepseek",
        model_id="deepseek-chat",
        version_id="v3",
        display_name="DeepSeek Chat (models.dev)",
        source="models_dev",
        observed_at="2026-12-01T00:00:00Z",
        availability="verified",
        capabilities={"tools": "supported", "image": "supported", "streaming": "supported"},
        max_context_tokens=128_000,
        max_output_tokens=16_384,
        pricing=PricingInfo(input_micro_usd_per_1m=200_000, output_micro_usd_per_1m=800_000),
    )
    r_provider = ModelMetadataRecord(
        provider_id="deepseek",
        model_id="deepseek-chat",
        version_id="v3",
        display_name="DeepSeek Chat",
        source="provider_explicit",
        observed_at="2026-12-10T00:00:00Z",
        availability="verified",
        capabilities={"tools": "supported", "image": "unsupported", "streaming": "supported"},
        max_context_tokens=64_000,
        max_output_tokens=8_192,
        pricing=PricingInfo(input_micro_usd_per_1m=270_000, output_micro_usd_per_1m=1_100_000),
    )

    merged = merge_model_metadata(
        [r_models_dev, r_provider],
        adapter_capabilities={"tools": "supported", "streaming": "unsupported"},
    )
    assert merged.source == "provider_explicit"
    assert merged.max_context_tokens == 64_000  # safe smaller limit
    assert merged.max_output_tokens == 8_192
    assert merged.capabilities["image"] == "unknown"  # conflict -> unknown
    assert merged.capabilities["streaming"] == "unsupported"  # intersected with adapter
    assert merged.has_pricing_conflict() is True
    assert merged.can_run_autonomous() is False  # pricing conflict blocks autonomous

    # Unknown pricing NEVER treated as free
    unknown_price = ModelMetadataRecord(
        provider_id="ollama",
        model_id="llama3",
        version_id="1",
        display_name="Llama 3",
        source="verified_connection",
        observed_at="2026-12-10T00:00:00Z",
        availability="verified",
        pricing=None,
    )
    assert unknown_price.can_run_autonomous() is False

    # Manual overrides cannot relax budget/permission caps, and reset restores baseline
    with pytest.raises(CatalogSyncError):
        merged.apply_manual_overrides({"allow_autonomous": True})
    merged.apply_manual_overrides({"display_name": "My DeepSeek", "max_context_tokens": 999_999})
    assert merged.display_name == "My DeepSeek"
    assert merged.max_context_tokens == 64_000  # capped at safe limit
    merged.reset_manual_overrides()
    assert merged.display_name == "DeepSeek Chat"
    assert merged.manual_overrides == {}


@pytest.mark.asyncio
async def test_catalog_sync_service_cooldown_mass_drop_fencing_and_429() -> None:
    clock = [1000.0]
    svc = ModelCatalogSyncService(now_fn=lambda: clock[0], external_sync_enabled=True)

    def _make_item(mid: str) -> dict[str, Any]:
        return {
            "provider_id": "deepseek",
            "model_id": mid,
            "display_name": mid,
            "source": "verified_connection",
            "observed_at": "2026-12-17T00:00:00Z",
            "availability": "verified",
        }

    # Initial sync
    res1 = await svc.sync_scope(
        "conn:1", lambda: asyncio.sleep(0, result=[_make_item(f"m{i}") for i in range(4)]), manual=True
    )
    assert res1.status == "synced"
    assert res1.model_count == 4

    # Cooldown active within 60s
    with pytest.raises(SyncCooldownError):
        await svc.sync_scope("conn:1", lambda: asyncio.sleep(0, result=[_make_item("m0")]), manual=True)

    # Advance clock past cooldown; mass drop (>50% vanish) retains last known good
    clock[0] += 61.0
    res_drop = await svc.sync_scope("conn:1", lambda: asyncio.sleep(0, result=[_make_item("m0")]), manual=True)
    assert res_drop.status == "mass_drop_retained"
    assert len(svc.get_snapshot("conn:1")) == 4

    # Generation fencing discards stale sync when generation changes mid-sync
    gen = [1]

    async def mutating_fetch() -> list[dict[str, Any]]:
        gen[0] = 2
        return [_make_item(f"m{i}") for i in range(4)]

    clock[0] += 61.0
    res_fenced = await svc.sync_scope(
        "conn:1",
        mutating_fetch,
        manual=True,
        expected_generation=1,
        generation_check=lambda: gen[0],
    )
    assert res_fenced.status == "fenced_discarded"

    # 429 Retry-After backoff
    async def rate_limited_fetch() -> list[dict[str, Any]]:
        raise CatalogSyncError("RATE_LIMITED", "429", retry_after_s=120.0)

    res_429 = await svc.sync_scope("conn:2", rate_limited_fetch)
    assert res_429.status == "rate_limited"
    assert res_429.retry_after_s == 120.0

    # Local-only mode skips external public sync
    svc.external_sync_enabled = False
    res_skip = await svc.sync_scope("public", lambda: asyncio.sleep(0, result=[]), is_public=True)
    assert res_skip.status == "skipped_disabled"


# ---------------------------------------------------------------------------
# 6. P1/P2/P3/P5: Official CLI Runner & Conditional Feature Gates
# ---------------------------------------------------------------------------
def test_codex_auth_validation_and_conditional_feature_gates() -> None:
    valid_auth = json.dumps(
        {"auth_mode": "chatgpt", "tokens": {"access_token": "tok-access", "refresh_token": "tok-refresh"}}
    ).encode("utf-8")
    parsed = validate_codex_auth_json(valid_auth)
    assert parsed["auth_mode"] == "chatgpt"

    # Rejects API key / mixed credentials
    mixed = json.dumps({"OPENAI_API_KEY": "sk-123", "auth_mode": "chatgpt", "tokens": {"access_token": "tok"}}).encode(
        "utf-8"
    )
    with pytest.raises(CodexAuthValidationError) as exc_mix:
        validate_codex_auth_json(mixed)
    assert exc_mix.value.code == "API_KEY_NOT_ALLOWED"

    # Rejects oversize
    with pytest.raises(CodexAuthValidationError) as exc_big:
        validate_codex_auth_json(b"x" * (MAX_CODEX_AUTH_BYTES + 1))
    assert exc_big.value.code == "AUTH_PAYLOAD_TOO_LARGE"

    # Feature gates default off
    assert is_claude_code_enabled({}) is False
    assert is_siwc_enabled({}) is False
    with pytest.raises(FeatureDisabledError):
        validate_claude_setup_token("sk-ant-oat01-valid-token-value-1234", env={})

    # Enabled Claude Code setup-token validation rejects .credentials.json blobs
    assert is_claude_code_enabled({"AIAGENT_ENABLE_CLAUDE_CODE_CLI": "1"}) is True
    assert (
        validate_claude_setup_token(
            "sk-ant-oat01-valid-token-value-1234",
            env={"AIAGENT_ENABLE_CLAUDE_CODE_CLI": "1"},
        )
        == "sk-ant-oat01-valid-token-value-1234"
    )
    with pytest.raises(CodexAuthValidationError) as exc_blob:
        validate_claude_setup_token(
            '{"claudeAiOauth": {"accessToken": "abc"}}',
            env={"AIAGENT_ENABLE_CLAUDE_CODE_CLI": "1"},
        )
    assert exc_blob.value.code == "CREDENTIALS_JSON_REJECTED"


def test_cli_failure_classification_policy() -> None:
    d_auth = classify_cli_failure(exit_code=1, error_code="AUTH_EXPIRED")
    assert d_auth.classification == "RECONNECT_REQUIRED"
    assert d_auth.retryable is False
    assert d_auth.mark_reconnect_required is True

    d_429 = classify_cli_failure(exit_code=1, error_code="RATE_LIMITED", retry_after_s=5.0, output_started=False)
    assert d_429.classification == "RATE_LIMITED_RETRY"
    assert d_429.retryable is True
    assert d_429.retry_after_s == 5.0

    # Post-output 429 must NEVER auto-retry
    d_post = classify_cli_failure(exit_code=1, error_code="RATE_LIMITED", output_started=True)
    assert d_post.classification == "OUTCOME_UNKNOWN_PARTIAL"
    assert d_post.retryable is False
    assert d_post.surface_partial is True
    assert d_post.resumable is True

    d_quota = classify_cli_failure(exit_code=1, error_code="QUOTA_EXHAUSTED")
    assert d_quota.classification == "QUOTA_EXHAUSTED_HOLD"
    assert d_quota.fallback_allowed is False

    d_incompat = classify_cli_failure(exit_code=2, stderr_snippet="unrecognized arguments: --json")
    assert d_incompat.classification == "CLI_INCOMPATIBLE"
    assert d_incompat.disable_connection is True


@pytest.mark.asyncio
async def test_official_codex_runner_isolation_concurrency_and_generation_rotation(tmp_path: Path) -> None:
    crypto = AiConnectionCrypto(KeyRing.single(os.urandom(32), "k1"))
    aad = _sample_aad(purpose="codex_cli_auth")
    initial_auth = json.dumps({"auth_mode": "chatgpt", "tokens": {"access_token": "tok-old-secret"}})
    ct, kid = crypto.seal(initial_auth, aad=aad)

    observed_envs: list[dict[str, str]] = []
    in_flight = 0
    max_in_flight = 0

    async def mock_runner(cmd: list[str], env: dict[str, str], cwd: Path, _timeout: float) -> SubprocessOutcome:
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        try:
            observed_envs.append(dict(env))
            await asyncio.sleep(0.03)
            # Simulate token refresh written to isolated auth.json
            (cwd / "auth.json").write_text(
                json.dumps({"auth_mode": "chatgpt", "tokens": {"access_token": "tok-new-secret"}}),
                encoding="utf-8",
            )
            return SubprocessOutcome(
                exit_code=0,
                stdout_lines=[
                    json.dumps({"type": "started", "task": "t1"}),
                    json.dumps({"type": "progress", "msg": "leaked tok-old-secret"}),
                    json.dumps({"type": "completed", "summary": "done"}),
                ],
            )
        finally:
            in_flight -= 1

    runner = OfficialCodexRunner(crypto=crypto, base_run_dir=tmp_path, subprocess_runner=mock_runner)

    # Concurrent calls on same connection_id are strictly serialized (concurrency = 1)
    r1, r2 = await asyncio.gather(
        runner.run_task(
            tenant_id="tenant-1",
            owner_user_id="user-1",
            workspace_id="ws-1",
            connection_id="conn-1",
            generation=1,
            sealed_auth_ciphertext=ct,
            sealed_auth_key_id=kid,
            prompt="fix bug 1",
        ),
        runner.run_task(
            tenant_id="tenant-1",
            owner_user_id="user-1",
            workspace_id="ws-1",
            connection_id="conn-1",
            generation=1,
            sealed_auth_ciphertext=ct,
            sealed_auth_key_id=kid,
            prompt="fix bug 2",
        ),
    )
    assert max_in_flight == 1
    assert r1.status == "completed"
    assert r1.next_generation == 2
    assert r1.sealed_auth_ciphertext is not None and r1.sealed_auth_key_id is not None
    # Verify scrubbed env has no host HOME / DOCKER_HOST
    assert observed_envs[0]["HOME"] == str(tmp_path / "tenant-1_user-1_conn-1")
    assert "DOCKER_HOST" not in observed_envs[0]
    # Verify secret was redacted from progress event
    assert "[REDACTED]" in r1.events[1].payload["msg"]
    assert "tok-old-secret" not in r1.events[1].payload["msg"]
    # Verify next generation unseals with generation=2 AAD
    next_plain = crypto.unseal(
        r1.sealed_auth_ciphertext,
        key_id=r1.sealed_auth_key_id,
        aad=_sample_aad(generation=2, purpose="codex_cli_auth"),
    )
    assert "tok-new-secret" in next_plain

    # Isolation self-check failure: disables tools by default, or refuses if require_isolation=True
    runner_unverified = OfficialCodexRunner(
        crypto=crypto,
        base_run_dir=tmp_path,
        subprocess_runner=mock_runner,
        isolation_checker=lambda _p, _e: False,
    )
    res_no_tools = await runner_unverified.run_task(
        tenant_id="tenant-1",
        owner_user_id="user-1",
        workspace_id="ws-1",
        connection_id="conn-1",
        generation=1,
        sealed_auth_ciphertext=ct,
        sealed_auth_key_id=kid,
        prompt="safe task",
    )
    assert res_no_tools.tools_disabled is True

    with pytest.raises(IsolationCheckError):
        await runner_unverified.run_task(
            tenant_id="tenant-1",
            owner_user_id="user-1",
            workspace_id="ws-1",
            connection_id="conn-1",
            generation=1,
            sealed_auth_ciphertext=ct,
            sealed_auth_key_id=kid,
            prompt="strict task",
            require_isolation=True,
        )

    # Abnormal exit with mutated auth file marks reconnect_required and never restores old generation
    async def failing_runner(_cmd: list[str], _env: dict[str, str], cwd: Path, _timeout: float) -> SubprocessOutcome:
        (cwd / "auth.json").write_text('{"auth_mode":"chatgpt","tokens":{"access_token":"corrupt"}}', encoding="utf-8")
        return SubprocessOutcome(exit_code=1, error_code="UNKNOWN", stdout_lines=[])

    runner_fail = OfficialCodexRunner(crypto=crypto, base_run_dir=tmp_path, subprocess_runner=failing_runner)
    res_fail = await runner_fail.run_task(
        tenant_id="tenant-1",
        owner_user_id="user-1",
        workspace_id="ws-1",
        connection_id="conn-1",
        generation=1,
        sealed_auth_ciphertext=ct,
        sealed_auth_key_id=kid,
        prompt="fail task",
    )
    assert res_fail.status == "failed"
    assert res_fail.reconnect_required is True
    assert res_fail.sealed_auth_ciphertext is None


# ---------------------------------------------------------------------------
# 7. RouteBreaker per-connection isolation
# ---------------------------------------------------------------------------
def test_route_breaker_connection_id_isolation_and_backwards_compatibility() -> None:
    breaker = RouteBreaker(threshold=2, cooldown_s=60.0)
    route = Route("openai", "gpt-4o")

    # Existing callers without connection_id continue working identically
    breaker.record_failure(route)
    breaker.record_failure(route)
    assert breaker.is_open(route) is True
    assert breaker.state(route) == "open"

    # Per-user connection_id breakers are completely isolated
    assert breaker.is_open(route, connection_id="conn-user-a") is False
    assert breaker.is_open(route, connection_id="conn-user-b") is False

    breaker.record_failure(route, connection_id="conn-user-a")
    breaker.record_failure(route, connection_id="conn-user-a")
    assert breaker.is_open(route, connection_id="conn-user-a") is True
    assert breaker.is_open(route, connection_id="conn-user-b") is False

    r_alt = Route("anthropic", "claude-sonnet-4-5")
    ordered_a = select_ordered_routes([route, r_alt], breaker, connection_id="conn-user-a")
    ordered_b = select_ordered_routes([route, r_alt], breaker, connection_id="conn-user-b")
    assert ordered_a == [r_alt]
    assert len(ordered_b) == 2

    breaker.record_success(route, connection_id="conn-user-a")
    assert breaker.is_open(route, connection_id="conn-user-a") is False


# ---------------------------------------------------------------------------
# 8. Security & Spec Audit Remediation Regression Tests (P1 / P2 Gateways)
# ---------------------------------------------------------------------------
def test_audit_p1_ssrf_guard_trailing_dot_traversal_and_ipv6_transition_blocks() -> None:
    # Trailing DNS root dot on metadata host must be blocked
    with pytest.raises(SSRFGuardError) as exc_dot:
        validate_openai_compat_endpoint(
            "https://metadata.google.internal./v1",
            is_local=False,
            auth_mode="bearer",
            resolver=lambda _h, _p: ["93.184.216.34"],
        )
    assert exc_dot.value.code == "METADATA_BLOCKED"

    # Path traversal and backslashes rejected
    for bad_url in (
        "https://api.example.com/v1/../admin",
        "https://api.example.com/v1/%2e%2e/admin",
        "https://api.example.com/v1/%2E%2E/admin",
        r"https://api.example.com/v1\admin",
    ):
        with pytest.raises(SSRFGuardError) as exc_path:
            normalize_openai_compat_base_url(bad_url)
        assert exc_path.value.code == "INVALID_PATH"

    # IPv6 NAT64, 6to4, and Teredo transition addresses rejected
    for transition_ip in ("64:ff9b::169.254.169.254", "2002:c0a8:101::1", "2001:0000::1"):
        with pytest.raises(SSRFGuardError) as exc_v6:
            verify_connected_ip(transition_ip, is_local=False)
        assert exc_v6.value.code == "DNS_REBINDING_BLOCKED"


@pytest.mark.asyncio
async def test_audit_p1_catalog_sync_version_clamp_cooldown_race_and_dedup_mass_drop() -> None:
    from aiagent_gateways.catalog_sync import record_from_dict

    # version_id > 128 chars is clamped cleanly
    rec = record_from_dict(
        {
            "provider_id": "openai",
            "model_id": "gpt-4o",
            "version_id": "v" * 200,
            "display_name": "GPT-4o",
            "source": "verified_connection",
            "observed_at": "2026-12-17T00:00:00Z",
            "availability": "verified",
        }
    )
    assert len(rec.version_id) == 128

    # Concurrent manual syncs cannot race past the 60s cooldown check
    clock = [2000.0]
    svc = ModelCatalogSyncService(now_fn=lambda: clock[0], external_sync_enabled=True)

    def _item(mid: str) -> dict[str, Any]:
        return {
            "provider_id": "deepseek",
            "model_id": mid,
            "display_name": mid,
            "source": "verified_connection",
            "observed_at": "2026-12-17T00:00:00Z",
            "availability": "verified",
        }

    async def slow_fetch() -> list[dict[str, Any]]:
        await asyncio.sleep(0.05)
        return [_item("m1"), _item("m2"), _item("m3"), _item("m4")]

    results = await asyncio.gather(
        svc.sync_scope("conn:race", slow_fetch, manual=True),
        svc.sync_scope("conn:race", slow_fetch, manual=True),
        return_exceptions=True,
    )
    succeeded = [r for r in results if not isinstance(r, BaseException)]
    cooldown_errs = [r for r in results if isinstance(r, SyncCooldownError)]
    assert len(succeeded) == 1
    assert len(cooldown_errs) == 1

    # Duplicate items in response cannot bypass >50% mass-drop check
    clock[0] += 61.0
    res_dup_drop = await svc.sync_scope(
        "conn:race",
        lambda: asyncio.sleep(0, result=[_item("m1"), _item("m1"), _item("m1"), _item("m1")]),
        manual=True,
    )
    assert res_dup_drop.status == "mass_drop_retained"
    assert len(svc.get_snapshot("conn:race")) == 4


@pytest.mark.asyncio
async def test_audit_p1_codex_runner_symlink_refusal_and_cancel_reconnect_callback(tmp_path: Path) -> None:
    crypto = AiConnectionCrypto(KeyRing.single(os.urandom(32), "k1"))
    aad = _sample_aad(purpose="codex_cli_auth")
    initial_auth = json.dumps({"auth_mode": "chatgpt", "tokens": {"access_token": "tok-initial"}})
    ct, kid = crypto.seal(initial_auth, aad=aad)

    # 1. Symlink auth.json written during execution triggers reconnect_required instead of reading target
    secret_target = tmp_path / "host_secret.txt"
    secret_target.write_text('{"auth_mode":"chatgpt","tokens":{"access_token":"stolen"}}', encoding="utf-8")

    async def symlink_runner(_cmd: list[str], _env: dict[str, str], cwd: Path, _timeout: float) -> SubprocessOutcome:
        auth_p = cwd / "auth.json"
        auth_p.unlink()
        auth_p.symlink_to(secret_target)
        return SubprocessOutcome(exit_code=0, stdout_lines=[json.dumps({"type": "completed"})])

    sym_reconnected: list[str] = []
    runner_sym = OfficialCodexRunner(crypto=crypto, base_run_dir=tmp_path / "sym", subprocess_runner=symlink_runner)
    with pytest.raises(IsolationCheckError) as exc_sym:
        await runner_sym.run_task(
            tenant_id="tenant-1",
            owner_user_id="user-1",
            workspace_id="ws-1",
            connection_id="conn-1",
            generation=1,
            sealed_auth_ciphertext=ct,
            sealed_auth_key_id=kid,
            prompt="test symlink",
            on_reconnect_required=sym_reconnected.append,
        )
    assert exc_sym.value.code == "AUTH_SYMLINK_DETECTED"
    assert sym_reconnected == ["conn-1"]

    # 2. CancelledError after auth.json mutation invokes on_reconnect_required callback
    started = asyncio.Event()
    reconnect_called: list[str] = []

    def on_reconnect(conn_id: str) -> None:
        reconnect_called.append(conn_id)

    async def cancel_mutating_runner(
        _cmd: list[str], _env: dict[str, str], cwd: Path, _timeout: float
    ) -> SubprocessOutcome:
        (cwd / "auth.json").write_text(
            json.dumps({"auth_mode": "chatgpt", "tokens": {"access_token": "mutated-before-cancel"}}),
            encoding="utf-8",
        )
        started.set()
        await asyncio.sleep(10)
        return SubprocessOutcome(exit_code=0, stdout_lines=[])

    runner_cancel = OfficialCodexRunner(
        crypto=crypto, base_run_dir=tmp_path / "cancel", subprocess_runner=cancel_mutating_runner
    )
    task = asyncio.create_task(
        runner_cancel.run_task(
            tenant_id="tenant-1",
            owner_user_id="user-1",
            workspace_id="ws-1",
            connection_id="conn-1",
            generation=1,
            sealed_auth_ciphertext=ct,
            sealed_auth_key_id=kid,
            prompt="test cancel",
            on_reconnect_required=on_reconnect,
        )
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert reconnect_called == ["conn-1"]


def test_audit_p2_model_gateway_resolve_user_connection_and_route_breaker() -> None:
    from aiagent_gateways.model_gateway import ModelGateway
    from aiagent_gateways.providers import OpenAIProvider

    gw = ModelGateway(db=None, providers={}, routes={})

    # LiteLLM route resolves lazily without importing litellm
    litellm_prov, litellm_route = gw.resolve_user_connection_provider(
        connection_id="conn-u1",
        route_kind="litellm",
        provider_id="deepseek",
        api_key=Secret("sk-deepseek-test"),
        model="deepseek-chat",
        model_prefix="deepseek/",
    )
    assert isinstance(litellm_prov, LiteLLMProvider)
    assert litellm_route == Route("conn:conn-u1", "deepseek-chat")
    assert "litellm" not in sys.modules

    # OpenAI-compatible route resolves to OpenAIProvider
    compat_prov, compat_route = gw.resolve_user_connection_provider(
        connection_id="conn-u2",
        route_kind="openai_compatible",
        provider_id="ollama",
        api_key=None,
        normalized_endpoint="http://localhost:11434/v1",
        model="llama3.2",
        is_local=True,
    )
    assert isinstance(compat_prov, OpenAIProvider)
    assert compat_route == Route("conn:conn-u2", "llama3.2")

    # Per-connection RouteBreaker isolation through ModelGateway helpers
    r1 = Route("openai", "gpt-4o")
    r2 = Route("anthropic", "claude-sonnet-4-5")
    for _ in range(5):
        gw.record_connection_outcome(r1, connection_id="conn-u1", success=False)
    assert gw.select_connection_routes([r1, r2], connection_id="conn-u1") == [r2]
    assert gw.select_connection_routes([r1, r2], connection_id="conn-u2") == [r1, r2]
    gw.record_connection_outcome(r1, connection_id="conn-u1", success=True)
    assert gw.select_connection_routes([r1, r2], connection_id="conn-u1") == [r1, r2]


@pytest.mark.asyncio
async def test_audit_pass2_p2_codex_runner_unlinks_dangling_auth_symlink(tmp_path: Path) -> None:
    crypto = AiConnectionCrypto(KeyRing.single(os.urandom(32), "k1"))
    auth_str = json.dumps(
        {"auth_mode": "chatgpt", "tokens": {"access_token": "tok-dangling-sym", "refresh_token": "ref-1"}}
    )
    ct, kid = crypto.seal(
        auth_str,
        aad={
            "tenant_id": "tenant-1",
            "owner_user_id": "user-1",
            "workspace_id": "ws-1",
            "connection_id": "conn-dangling",
            "generation": 1,
            "purpose": "codex_cli_auth",
        },
    )

    dangling_target = tmp_path / "nonexistent-target.json"
    observed_auth_paths: list[Path] = []

    async def dangling_symlink_runner(
        _cmd: list[str], _env: dict[str, str], cwd: Path, _timeout: float
    ) -> SubprocessOutcome:
        auth_p = cwd / "auth.json"
        observed_auth_paths.append(auth_p)
        auth_p.unlink()
        auth_p.symlink_to(dangling_target)
        assert auth_p.is_symlink() and not auth_p.exists()
        return SubprocessOutcome(exit_code=0, stdout_lines=[json.dumps({"type": "completed"})])

    runner = OfficialCodexRunner(
        crypto=crypto,
        base_run_dir=tmp_path / "dangling-runs",
        subprocess_runner=dangling_symlink_runner,
    )
    with pytest.raises(IsolationCheckError) as exc_info:
        await runner.run_task(
            tenant_id="tenant-1",
            owner_user_id="user-1",
            workspace_id="ws-1",
            connection_id="conn-dangling",
            generation=1,
            sealed_auth_ciphertext=ct,
            sealed_auth_key_id=kid,
            prompt="test dangling symlink cleanup",
        )
    assert exc_info.value.code == "AUTH_SYMLINK_DETECTED"
    assert len(observed_auth_paths) == 1
    assert not observed_auth_paths[0].is_symlink()
    assert not observed_auth_paths[0].exists()
