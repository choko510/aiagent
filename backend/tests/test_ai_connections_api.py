"""Integration tests for v0.4 AI Connection Management API (P0-A, P0-C, P0-D, P0-E, P1/P2/P3, P4)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from aiagent_api.ai_connection_routes import (
    InMemoryAiConnectionStore,
    StoredAiConnection,
    build_ai_connection_router,
)
from aiagent_api.app import create_app
from aiagent_api.model_routes import build_model_router
from aiagent_core.commands import Scope
from aiagent_domain import uuid7
from aiagent_gateways.ai_connections_crypto import AiConnectionCrypto
from aiagent_gateways.ai_provider_registry import ProviderSchemaRegistry
from aiagent_gateways.catalog_sync import ModelCatalogSyncService, ModelMetadataRecord
from aiagent_gateways.context_keys import KeyRing
from aiagent_gateways.official_cli_runner import OfficialCodexRunner, SubprocessOutcome
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.testclient import TestClient

TENANT_A = str(uuid7())
USER_A = str(uuid7())
WORKSPACE_A = str(uuid7())
WORKSPACE_A2 = str(uuid7())

USER_B = str(uuid7())
WORKSPACE_B = str(uuid7())

VALID_CODEX_AUTH = json.dumps(
    {
        "auth_mode": "chatgpt",
        "tokens": {
            "access_token": "oauth-access-secret-xyz",
            "refresh_token": "oauth-refresh-secret-xyz",
        },
    }
)


def _make_crypto() -> AiConnectionCrypto:
    return AiConnectionCrypto(KeyRing.single(b"\x11" * 32, key_id="test-k1"))


def _build_test_app(
    *,
    store: InMemoryAiConnectionStore | None = None,
    registry: ProviderSchemaRegistry | None = None,
    crypto: AiConnectionCrypto | None = None,
    sync_service: ModelCatalogSyncService | None = None,
    cli_runner: OfficialCodexRunner | None = None,
    verify_fn: Callable[..., Any] | None = None,
    model_fetcher: Callable[[StoredAiConnection], Awaitable[list[dict[str, Any]] | list[ModelMetadataRecord]]]
    | None = None,
    dns_resolver: Callable[[str, int], list[str]] | None = None,
    clock_fn: Callable[[], float] | None = None,
    reauth_checker: Callable[[Request, Scope], bool] | None = None,
) -> tuple[FastAPI, InMemoryAiConnectionStore, AiConnectionCrypto]:
    mem_store = store if store is not None else InMemoryAiConnectionStore()
    active_crypto = crypto if crypto is not None else _make_crypto()

    tokens = {
        "Bearer tok-a": Scope(TENANT_A, USER_A, WORKSPACE_A),
        "Bearer tok-a-ws2": Scope(TENANT_A, USER_A, WORKSPACE_A2),
        "Bearer tok-b": Scope(TENANT_A, USER_B, WORKSPACE_B),
    }

    async def scope_dep(
        request: Request,
        authorization: str | None = Header(default=None),
        x_test_reauth_at: str | None = Header(default=None),
    ) -> Scope:
        if authorization not in tokens:
            raise HTTPException(401, "unauthenticated")
        if x_test_reauth_at is not None:
            request.state.reauthenticated_at = float(x_test_reauth_at)
        return tokens[authorization]

    def _no_db() -> Any:
        raise RuntimeError("no live postgres in unit test")

    app = FastAPI()
    app.include_router(
        build_ai_connection_router(
            _no_db,
            scope_dep,
            store=mem_store,
            registry=registry,
            crypto=active_crypto,
            sync_service=sync_service,
            cli_runner=cli_runner,
            verify_fn=verify_fn,
            model_fetcher=model_fetcher,
            dns_resolver=dns_resolver,
            clock_fn=clock_fn,
            reauth_checker=reauth_checker,
        )
    )
    app.include_router(
        build_model_router(
            _no_db,
            scope_dep,
            ai_connection_store=mem_store,
        )
    )
    return app, mem_store, active_crypto


# ===========================================================================
# P0-A + P4: Zero-key clean startup, full API key lifecycle, isolation, no litellm
# ===========================================================================


def test_p0a_and_p4_clean_startup_zero_provider_keys_and_no_litellm(monkeypatch: pytest.MonkeyPatch) -> None:
    for env_key in (
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "DEEPSEEK_API_KEY",
        "GROQ_API_KEY",
        "MISTRAL_API_KEY",
    ):
        monkeypatch.delenv(env_key, raising=False)

    app = create_app(
        db=None,
        ai_connection_store=InMemoryAiConnectionStore(),
        ai_connection_crypto=_make_crypto(),
    )
    assert app is not None
    # Verify routes are mounted on the real app
    paths = set(app.openapi()["paths"].keys())
    assert "/v1/ai-providers" in paths
    assert "/v1/ai-connections" in paths
    assert "/v1/ai-local-allowlist" in paths
    assert "/v1/cli-connections" in paths
    assert "/v1/cli-connections/imports" in paths
    # P4: litellm must never be imported during API startup
    assert "litellm" not in sys.modules


def test_p0a_full_lifecycle_isolation_secret_redaction_and_device_only() -> None:
    secret_v1 = "sk-live-secret-alpha-99999"
    secret_v2 = "sk-live-secret-beta-88888"
    bad_secret = "sk-invalid-key-00000"

    def mock_verify(conn: StoredAiConnection, secret: str | None, *, paid_test: bool = False) -> dict[str, Any]:
        del conn, paid_test
        if secret in (secret_v1, secret_v2):
            return {"status": "connected"}
        return {"status": "invalid_key", "errorCode": f"rejected:{secret}"}

    app, store, crypto = _build_test_app(verify_fn=mock_verify)
    client = TestClient(app)
    hdr_a = {"Authorization": "Bearer tok-a"}
    hdr_b = {"Authorization": "Bearer tok-b"}

    # 1. device_only rejected by server store
    r_dev = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "openai",
            "storageTarget": "device_only",
            "fields": {"apiKey": secret_v1},
        },
    )
    assert r_dev.status_code == 400
    assert r_dev.json()["detail"]["error"] == "DEVICE_ONLY_NOT_ALLOWED_ON_SERVER"

    # 2. Register connection (autonomous & metered fallback MUST default to False even if passed True)
    r_create = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "openai",
            "allowAutonomous": True,
            "allowMeteredFallback": True,
            "fields": {
                "displayName": "My OpenAI",
                "apiKey": secret_v1,
                "defaultModel": "gpt-4o",
            },
        },
    )
    assert r_create.status_code == 201
    created = r_create.json()
    conn_id = created["id"]
    assert created["hasSecret"] is True
    assert created["secretGeneration"] == 1
    assert created["status"] == "unverified"
    assert created["allowAutonomous"] is False
    assert created["allowMeteredFallback"] is False
    assert secret_v1 not in r_create.text
    assert "encrypted_secret" not in r_create.text
    assert "secret_key_id" not in r_create.text

    # 3. List connections: User A sees it, User B sees nothing
    assert len(client.get("/v1/ai-connections", headers=hdr_a).json()["connections"]) == 1
    assert client.get("/v1/ai-connections", headers=hdr_b).json()["connections"] == []

    # 4. Cross-user isolation on verify, rotate, patch, delete
    assert client.post(f"/v1/ai-connections/{conn_id}/verify", headers=hdr_b).status_code == 404
    assert (
        client.put(
            f"/v1/ai-connections/{conn_id}/secret",
            headers=hdr_b,
            json={"expectedGeneration": 1, "secret": secret_v2},
        ).status_code
        == 404
    )
    assert (
        client.patch(f"/v1/ai-connections/{conn_id}", headers=hdr_b, json={"displayName": "Hacked"}).status_code == 404
    )
    assert client.delete(f"/v1/ai-connections/{conn_id}", headers=hdr_b).status_code == 404

    # 5. Paid test requires explicit confirmPaidTest: true
    r_paid_denied = client.post(
        f"/v1/ai-connections/{conn_id}/verify",
        headers=hdr_a,
        json={"paidTest": True},
    )
    assert r_paid_denied.status_code == 400
    assert r_paid_denied.json()["detail"]["error"] == "PAID_TEST_APPROVAL_REQUIRED"

    # 6. Verify succeeds -> connected
    r_verify = client.post(f"/v1/ai-connections/{conn_id}/verify", headers=hdr_a, json={})
    assert r_verify.status_code == 200
    assert r_verify.json()["status"] == "connected"
    assert secret_v1 not in r_verify.text

    # 7. Generation mismatch on rotate -> 409
    r_gen_err = client.put(
        f"/v1/ai-connections/{conn_id}/secret",
        headers=hdr_a,
        json={"expectedGeneration": 99, "secret": secret_v2},
    )
    assert r_gen_err.status_code == 409
    assert r_gen_err.json()["detail"]["error"] == "GENERATION_MISMATCH"

    # 8. Failed verification during rotate keeps old secret & generation intact!
    r_fail_rot = client.put(
        f"/v1/ai-connections/{conn_id}/secret",
        headers=hdr_a,
        json={"expectedGeneration": 1, "secret": bad_secret, "verify": True},
    )
    assert r_fail_rot.status_code == 400
    assert r_fail_rot.json()["detail"]["error"] == "SECRET_VERIFICATION_FAILED"
    assert bad_secret not in r_fail_rot.text
    assert secret_v1 not in r_fail_rot.text
    stored_after_fail = store.get_connection(TENANT_A, USER_A, WORKSPACE_A, conn_id)
    assert stored_after_fail is not None
    assert stored_after_fail.secret_generation == 1
    assert stored_after_fail.encrypted_secret is not None
    assert stored_after_fail.secret_key_id is not None
    assert (
        crypto.unseal(
            stored_after_fail.encrypted_secret,
            key_id=stored_after_fail.secret_key_id,
            aad={
                "tenant_id": TENANT_A,
                "owner_user_id": USER_A,
                "workspace_id": WORKSPACE_A,
                "connection_id": conn_id,
                "generation": 1,
                "purpose": "ai_connection",
            },
        )
        == secret_v1
    )

    # 9. Valid rotation succeeds -> generation 2
    r_rot = client.put(
        f"/v1/ai-connections/{conn_id}/secret",
        headers=hdr_a,
        json={"expectedGeneration": 1, "secret": secret_v2, "verify": True},
    )
    assert r_rot.status_code == 200
    assert r_rot.json()["secretGeneration"] == 2
    assert r_rot.json()["status"] == "connected"
    assert secret_v2 not in r_rot.text

    # 10. Pending job is rejected when connection is deleted
    job = store.register_pending_job(
        job_id="job-1",
        connection_id=conn_id,
        tenant_id=TENANT_A,
        owner_user_id=USER_A,
    )
    r_del = client.delete(f"/v1/ai-connections/{conn_id}", headers=hdr_a)
    assert r_del.status_code == 200
    del_body = r_del.json()
    assert del_body["deleted"] is True
    assert del_body["cancelledJobs"] == 1
    assert "提供元側でのAPIキー失効" in del_body["upstreamRevocationNote"]
    assert job.status == "rejected"
    assert job.error_code == "CONNECTION_REVOKED"
    assert client.get("/v1/ai-connections", headers=hdr_a).json()["connections"] == []
    assert "litellm" not in sys.modules


# ===========================================================================
# P0-E: Dynamic provider schema, mock provider, revision mismatch, hidden fields, endpoint change
# ===========================================================================


def test_p0e_dynamic_schema_revision_mismatch_hidden_fields_and_endpoint_change() -> None:
    mock_provider = {
        "id": "acme_ai",
        "displayName": "Acme AI (Dynamic)",
        "category": "litellm",
        "routeKind": "litellm",
        "verified": True,
        "enabledForExecution": True,
        "isLocal": False,
        "actions": ["verify", "save"],
        "fields": [
            {"id": "displayName", "type": "text", "label": "Name", "required": False},
            {
                "id": "authMode",
                "type": "select",
                "label": "Auth",
                "required": True,
                "default": "api_key",
                "options": [
                    {"value": "api_key", "label": "API Key"},
                    {"value": "none", "label": "None"},
                ],
            },
            {
                "id": "apiKey",
                "type": "secret",
                "label": "API Key",
                "required": False,
                "requiredWhenVisible": True,
                "visibleWhen": {"field": "authMode", "equals": "api_key"},
            },
        ],
    }
    registry = ProviderSchemaRegistry(schema_revision=3, extra_providers=[mock_provider])

    def fake_dns(host: str, port: int) -> list[str]:
        del host, port
        return ["93.184.216.34"]

    app, _, _ = _build_test_app(registry=registry, dns_resolver=fake_dns)
    client = TestClient(app)
    hdr_a = {"Authorization": "Bearer tok-a"}

    # 1. GET /v1/ai-providers returns schemaVersion, revision=3, and dynamically added acme_ai
    r_prov = client.get("/v1/ai-providers", headers=hdr_a)
    assert r_prov.status_code == 200
    data = r_prov.json()
    assert data["schemaVersion"] == 1
    assert data["revision"] == 3
    ids = {p["id"] for p in data["providers"]}
    assert "acme_ai" in ids
    etag = r_prov.headers["etag"]

    # 2. ?revision=3 and If-None-Match return 304
    assert client.get("/v1/ai-providers?revision=3", headers=hdr_a).status_code == 304
    assert client.get("/v1/ai-providers", headers={**hdr_a, "If-None-Match": etag}).status_code == 304

    # 3. Stale schemaRevision -> 409 SCHEMA_REVISION_MISMATCH with latestSchema
    r_stale = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "acme_ai",
            "schemaRevision": 1,
            "fields": {"authMode": "api_key", "apiKey": "sk-acme-1"},
        },
    )
    assert r_stale.status_code == 409
    stale_body = r_stale.json()
    assert stale_body["error"] == "SCHEMA_REVISION_MISMATCH"
    assert stale_body["latestSchema"]["revision"] == 3
    assert "sk-acme-1" not in r_stale.text

    # 4. Hidden fields are stripped (authMode='none' strips apiKey)
    r_hidden = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "acme_ai",
            "schemaRevision": 3,
            "fields": {"displayName": "NoAuth Acme", "authMode": "none", "apiKey": "sk-should-be-stripped"},
        },
    )
    assert r_hidden.status_code == 201
    assert r_hidden.json()["hasSecret"] is False
    assert "sk-should-be-stripped" not in r_hidden.text

    # 5. Endpoint change on secret-bearing openai_compatible connection requires reenterSecret + confirmEndpointChange
    r_compat = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "openai_compatible",
            "schemaRevision": 3,
            "fields": {
                "displayName": "Custom Gateway",
                "baseUrl": "https://api.example.com/v1",
                "modelId": "custom-1",
                "authMode": "api_key",
                "apiKey": "sk-compat-1",
            },
        },
    )
    assert r_compat.status_code == 201
    compat_id = r_compat.json()["id"]

    # Without reenterSecret / confirmEndpointChange -> 400 ENDPOINT_CHANGE_REQUIRES_SECRET_REENTRY
    r_patch_fail = client.patch(
        f"/v1/ai-connections/{compat_id}",
        headers=hdr_a,
        json={"baseUrl": "https://api2.example.com/v1"},
    )
    assert r_patch_fail.status_code == 400
    assert r_patch_fail.json()["detail"]["error"] == "ENDPOINT_CHANGE_REQUIRES_SECRET_REENTRY"

    # With reenterSecret + confirmEndpointChange=True -> succeeds and bumps generation
    r_patch_ok = client.patch(
        f"/v1/ai-connections/{compat_id}",
        headers=hdr_a,
        json={
            "baseUrl": "https://api2.example.com/v1",
            "reenterSecret": "sk-compat-2",
            "confirmEndpointChange": True,
        },
    )
    assert r_patch_ok.status_code == 200
    assert r_patch_ok.json()["normalizedEndpoint"] == "https://api2.example.com/v1"
    assert r_patch_ok.json()["secretGeneration"] == 2
    assert "sk-compat-2" not in r_patch_ok.text


# ===========================================================================
# P0-C: Local allowlist CRUD, SSRF blocking, external vs local openai_compatible
# ===========================================================================


def test_p0c_local_allowlist_and_ssrf_guard() -> None:
    def fake_dns(host: str, port: int) -> list[str]:
        del port
        if host == "private.internal":
            return ["10.0.0.5"]
        if host == "public.example.com":
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    app, _, _ = _build_test_app(dns_resolver=fake_dns)
    client = TestClient(app)
    hdr_a = {"Authorization": "Bearer tok-a"}

    # 1. Metadata IPs & internal management ports blocked even on allowlist creation
    r_meta = client.post(
        "/v1/ai-local-allowlist",
        headers=hdr_a,
        json={"scheme": "http", "host": "169.254.169.254", "port": 80, "allowUnauthenticatedHttp": True},
    )
    assert r_meta.status_code == 400
    assert r_meta.json()["detail"]["error"] == "METADATA_BLOCKED"

    r_port = client.post(
        "/v1/ai-local-allowlist",
        headers=hdr_a,
        json={"scheme": "http", "host": "127.0.0.1", "port": 5432, "allowUnauthenticatedHttp": True},
    )
    assert r_port.status_code == 400
    assert r_port.json()["detail"]["error"] == "FORBIDDEN_PORT"

    # 2. External custom endpoint rejects HTTP and private IP
    r_http = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "openai_compatible",
            "fields": {
                "baseUrl": "http://public.example.com/v1",
                "modelId": "m1",
                "authMode": "none",
            },
        },
    )
    assert r_http.status_code == 400
    assert r_http.json()["detail"]["error"] == "HTTPS_REQUIRED"

    r_priv = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "openai_compatible",
            "fields": {
                "baseUrl": "https://private.internal/v1",
                "modelId": "m1",
                "authMode": "none",
            },
        },
    )
    assert r_priv.status_code == 400
    assert r_priv.json()["detail"]["error"] == "PRIVATE_IP_BLOCKED"

    # 3. Local Ollama rejected before allowlist rule exists
    r_local_denied = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "ollama",
            "fields": {
                "baseUrl": "http://127.0.0.1:11434/v1",
                "modelId": "llama3.2",
                "authMode": "none",
            },
        },
    )
    assert r_local_denied.status_code == 400
    assert r_local_denied.json()["detail"]["error"] == "LOCAL_ALLOWLIST_DENIED"

    # 4. Add allowlist rule -> local Ollama succeeds -> delete allowlist rule
    r_rule = client.post(
        "/v1/ai-local-allowlist",
        headers=hdr_a,
        json={
            "scheme": "http",
            "host": "127.0.0.1",
            "port": 11434,
            "pathPrefix": "/v1",
            "allowUnauthenticatedHttp": True,
        },
    )
    assert r_rule.status_code == 201
    rule_id = r_rule.json()["id"]
    assert len(client.get("/v1/ai-local-allowlist", headers=hdr_a).json()["rules"]) == 1

    r_local_ok = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "ollama",
            "fields": {
                "baseUrl": "http://127.0.0.1:11434/v1",
                "modelId": "llama3.2",
                "authMode": "none",
            },
        },
    )
    assert r_local_ok.status_code == 201
    assert r_local_ok.json()["normalizedEndpoint"] == "http://127.0.0.1:11434/v1"

    assert client.delete(f"/v1/ai-local-allowlist/{rule_id}", headers=hdr_a).status_code == 200
    assert client.get("/v1/ai-local-allowlist", headers=hdr_a).json()["rules"] == []


# ===========================================================================
# P0-D: Model sync, 60s cooldown, manual overrides & reset, unknown pricing blocks autonomous
# ===========================================================================


def test_p0d_model_sync_cooldown_overrides_and_unknown_pricing_blocks_autonomous() -> None:
    now_box = [1_700_000_000.0]

    def fake_clock() -> float:
        return now_box[0]

    async def custom_fetcher(conn: StoredAiConnection) -> list[dict[str, Any]]:
        return [
            {
                "provider_id": conn.provider_id,
                "model_id": "unknown-price-model",
                "version_id": "v1",
                "display_name": "Unknown Price Model",
                "source": "verified_connection",
                "observed_at": "2026-12-17T00:00:00Z",
                "availability": "verified",
                "capabilities": {"tools": "supported", "streaming": "supported"},
                "max_context_tokens": 32000,
                "max_output_tokens": 4096,
                "pricing": None,
            }
        ]

    sync_svc = ModelCatalogSyncService(now_fn=fake_clock)
    app, _, _ = _build_test_app(
        sync_service=sync_svc,
        model_fetcher=custom_fetcher,
        clock_fn=fake_clock,
    )
    client = TestClient(app)
    hdr_a = {"Authorization": "Bearer tok-a"}

    r_create = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "deepseek",
            "fields": {"apiKey": "sk-ds-1", "defaultModel": "unknown-price-model"},
        },
    )
    assert r_create.status_code == 201
    conn_id = r_create.json()["id"]

    # 1. First manual sync succeeds
    r_sync1 = client.post(f"/v1/ai-connections/{conn_id}/models/sync", headers=hdr_a)
    assert r_sync1.status_code == 200
    assert r_sync1.json()["modelCount"] == 1

    # 2. Immediate second manual sync -> 429 SYNC_COOLDOWN
    r_sync2 = client.post(f"/v1/ai-connections/{conn_id}/models/sync", headers=hdr_a)
    assert r_sync2.status_code == 429
    assert r_sync2.json()["detail"]["error"] == "SYNC_COOLDOWN"

    # 3. Advance clock by 61s -> sync succeeds again
    now_box[0] += 61.0
    r_sync3 = client.post(f"/v1/ai-connections/{conn_id}/models/sync", headers=hdr_a)
    assert r_sync3.status_code == 200

    # 4. List synced models with filters
    r_models = client.get(f"/v1/ai-connections/{conn_id}/models?capability=tools", headers=hdr_a)
    assert r_models.status_code == 200
    models = r_models.json()["models"]
    assert len(models) == 1
    assert models[0]["modelId"] == "unknown-price-model"
    assert models[0]["hasManualOverride"] is False
    assert models[0]["canRunAutonomous"] is False

    # 5. Unknown pricing blocks allowAutonomous=True
    r_auto = client.patch(
        f"/v1/ai-connections/{conn_id}",
        headers=hdr_a,
        json={"allowAutonomous": True},
    )
    assert r_auto.status_code == 400
    assert r_auto.json()["detail"]["error"] == "UNKNOWN_PRICING_BLOCKS_AUTONOMOUS"

    # 6. Manual override rejects protected budget/permission keys
    r_forb = client.put(
        f"/v1/ai-connections/{conn_id}/models/unknown-price-model/override",
        headers=hdr_a,
        json={"allowAutonomous": True},
    )
    assert r_forb.status_code == 400
    assert r_forb.json()["detail"]["error"] == "OVERRIDE_FORBIDDEN"

    # 7. Valid manual override applies displayName, allowedPurposes, and maxOutputTokens cap (clamped to base)
    r_ov = client.put(
        f"/v1/ai-connections/{conn_id}/models/unknown-price-model/override",
        headers=hdr_a,
        json={
            "displayName": "Custom Label",
            "allowedPurposes": ["chat", "coding"],
            "maxOutputTokens": 2048,
        },
    )
    assert r_ov.status_code == 200
    ov_body = r_ov.json()
    assert ov_body["displayName"] == "Custom Label"
    assert ov_body["maxOutputTokens"] == 2048
    assert ov_body["hasManualOverride"] is True
    assert ov_body["manualOverrides"]["allowedPurposes"] == ["chat", "coding"]

    # 8. Reset override ("自動値に戻す") restores auto metadata
    r_reset = client.delete(
        f"/v1/ai-connections/{conn_id}/models/unknown-price-model/override",
        headers=hdr_a,
    )
    assert r_reset.status_code == 200
    reset_body = r_reset.json()
    assert reset_body["displayName"] == "Unknown Price Model"
    assert reset_body["maxOutputTokens"] == 4096
    assert reset_body["hasManualOverride"] is False


# ===========================================================================
# P1/P2/P3: Official CLI 120s one-time tickets, validation, task delegation, revoke
# ===========================================================================


def test_p1_p2_p3_cli_import_ticket_lifecycle_and_validation() -> None:
    now_box = [1_700_000_000.0]

    def fake_clock() -> float:
        return now_box[0]

    app, store, _ = _build_test_app(clock_fn=fake_clock)
    client = TestClient(app)
    hdr_a = {"Authorization": "Bearer tok-a"}
    hdr_b = {"Authorization": "Bearer tok-b"}

    # 1. Requires server-side reauthentication (client JSON boolean alone is never trusted)
    r_no_reauth = client.post(
        "/v1/cli-connections/imports",
        headers=hdr_a,
        json={
            "reauthenticated": True,
            "cliKind": "codex_cli",
            "deviceId": "win-dev-1",
            "serverId": "srv-1",
            "serverLabel": "Home Server",
            "purpose": "initial_import",
        },
    )
    assert r_no_reauth.status_code == 403
    assert r_no_reauth.json()["detail"]["error"] == "REAUTHENTICATION_REQUIRED"

    # 2. Issue ticket (TTL = 120s) -> test expiry after 121s (410 TICKET_EXPIRED)
    r_t1 = client.post(
        "/v1/cli-connections/imports",
        headers={**hdr_a, "X-Test-Reauth-At": str(now_box[0])},
        json={
            "cliKind": "codex_cli",
            "deviceId": "win-dev-1",
            "serverId": "srv-1",
            "serverLabel": "Home Server",
            "purpose": "initial_import",
        },
    )
    assert r_t1.status_code == 201
    t1_id = r_t1.json()["ticketId"]
    assert r_t1.json()["ttlSeconds"] == 120

    now_box[0] += 121.0
    r_exp = client.put(
        f"/v1/cli-connections/imports/{t1_id}",
        headers=hdr_a,
        json={"deviceId": "win-dev-1", "serverId": "srv-1", "authJson": VALID_CODEX_AUTH},
    )
    assert r_exp.status_code == 410
    assert r_exp.json()["detail"]["error"] == "TICKET_EXPIRED"

    # 3. Issue fresh ticket -> test wrong user (403), wrong device/server (403), wrong generation (409), bad auth.json (400)
    r_t2 = client.post(
        "/v1/cli-connections/imports",
        headers={**hdr_a, "X-Test-Reauth-At": str(now_box[0])},
        json={
            "cliKind": "codex_cli",
            "deviceId": "win-dev-1",
            "serverId": "srv-1",
            "serverLabel": "Home Server",
            "purpose": "initial_import",
            "targetGeneration": 1,
        },
    )
    assert r_t2.status_code == 201
    t2_id = r_t2.json()["ticketId"]

    # Different user rejected (403)
    assert (
        client.put(
            f"/v1/cli-connections/imports/{t2_id}",
            headers=hdr_b,
            json={"deviceId": "win-dev-1", "serverId": "srv-1", "authJson": VALID_CODEX_AUTH},
        ).status_code
        == 403
    )
    # Different device/server rejected (403)
    assert (
        client.put(
            f"/v1/cli-connections/imports/{t2_id}",
            headers=hdr_a,
            json={"deviceId": "other-dev", "serverId": "srv-1", "authJson": VALID_CODEX_AUTH},
        ).status_code
        == 403
    )
    assert (
        client.put(
            f"/v1/cli-connections/imports/{t2_id}",
            headers=hdr_a,
            json={"deviceId": "win-dev-1", "serverId": "other-srv", "authJson": VALID_CODEX_AUTH},
        ).status_code
        == 403
    )
    # Wrong generation rejected (409)
    assert (
        client.put(
            f"/v1/cli-connections/imports/{t2_id}",
            headers=hdr_a,
            json={
                "deviceId": "win-dev-1",
                "serverId": "srv-1",
                "targetGeneration": 2,
                "authJson": VALID_CODEX_AUTH,
            },
        ).status_code
        == 409
    )
    # Mixed/API-key auth.json rejected (400 INVALID_AUTH_FORMAT)
    mixed_auth = json.dumps({"OPENAI_API_KEY": "sk-mixed", "tokens": {"access_token": "tok"}})
    r_bad_auth = client.put(
        f"/v1/cli-connections/imports/{t2_id}",
        headers=hdr_a,
        json={"deviceId": "win-dev-1", "serverId": "srv-1", "authJson": mixed_auth},
    )
    assert r_bad_auth.status_code == 400
    assert r_bad_auth.json()["detail"]["error"] == "INVALID_AUTH_FORMAT"
    assert "sk-mixed" not in r_bad_auth.text

    # 4. Valid import succeeds atomically -> reuse rejected with 409 TICKET_ALREADY_USED
    r_ok = client.put(
        f"/v1/cli-connections/imports/{t2_id}",
        headers=hdr_a,
        json={"deviceId": "win-dev-1", "serverId": "srv-1", "authJson": VALID_CODEX_AUTH},
    )
    assert r_ok.status_code == 200
    cli_conn = r_ok.json()
    cli_conn_id = cli_conn["id"]
    assert cli_conn["status"] == "connected"
    assert cli_conn["secretGeneration"] == 1
    assert cli_conn["normalChatFallback"] is False
    assert "oauth-access-secret-xyz" not in r_ok.text

    r_reuse = client.put(
        f"/v1/cli-connections/imports/{t2_id}",
        headers=hdr_a,
        json={"deviceId": "win-dev-1", "serverId": "srv-1", "authJson": VALID_CODEX_AUTH},
    )
    assert r_reuse.status_code == 409
    assert r_reuse.json()["detail"]["error"] == "TICKET_ALREADY_USED"

    # 5. Reconnect with invalid auth.json keeps old generation (1) completely intact
    r_t3 = client.post(
        "/v1/cli-connections/imports",
        headers={**hdr_a, "X-Test-Reauth-At": str(now_box[0])},
        json={
            "cliKind": "codex_cli",
            "deviceId": "win-dev-1",
            "serverId": "srv-1",
            "serverLabel": "Home Server",
            "purpose": "reconnect",
            "targetConnectionId": cli_conn_id,
            "targetGeneration": 1,
        },
    )
    assert r_t3.status_code == 201
    t3_id = r_t3.json()["ticketId"]
    r_bad_reconn = client.put(
        f"/v1/cli-connections/imports/{t3_id}",
        headers=hdr_a,
        json={"deviceId": "win-dev-1", "serverId": "srv-1", "authJson": mixed_auth},
    )
    assert r_bad_reconn.status_code == 400
    existing_cli = store.get_cli_connection(TENANT_A, USER_A, WORKSPACE_A, cli_conn_id)
    assert existing_cli is not None
    assert existing_cli.secret_generation == 1
    assert existing_cli.status == "connected"

    # 6. GET /v1/models includes codex_cli marked executionTarget="codex_cli" and normalChatFallback=False
    r_models = client.get("/v1/models", headers=hdr_a)
    assert r_models.status_code == 200
    cli_entries = [m for m in r_models.json()["models"] if m.get("executionTarget") == "codex_cli"]
    assert len(cli_entries) == 1
    assert cli_entries[0]["normalChatFallback"] is False
    assert cli_entries[0]["dedicatedTaskDelegation"] is True

    # 7. GET /v1/cli-connections enforces owner isolation
    assert len(client.get("/v1/cli-connections", headers=hdr_a).json()["connections"]) == 1
    assert client.get("/v1/cli-connections", headers=hdr_b).json()["connections"] == []


@pytest.mark.asyncio
async def test_p1_p2_p3_cli_task_delegation_and_revoke_stops_inflight_and_queued(tmp_path: Path) -> None:
    crypto = _make_crypto()
    started_event = asyncio.Event()
    release_event = asyncio.Event()
    mode_box = ["fast"]

    async def mock_subprocess(
        cmd: list[str],
        env: dict[str, str],
        cwd: Path,
        timeout_s: float,
    ) -> SubprocessOutcome:
        del cmd, env, cwd, timeout_s
        if mode_box[0] == "hang":
            started_event.set()
            await release_event.wait()
        return SubprocessOutcome(
            exit_code=0,
            stdout_lines=[
                json.dumps({"type": "started", "step": 1}),
                json.dumps({"type": "completed", "output": "done with oauth-access-secret-xyz"}),
            ],
        )

    runner = OfficialCodexRunner(
        crypto=crypto,
        base_run_dir=tmp_path / "codex-runs",
        subprocess_runner=mock_subprocess,
    )
    app, store, _ = _build_test_app(crypto=crypto, cli_runner=runner)
    hdr_a = {"Authorization": "Bearer tok-a"}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
        # Import Codex CLI connection
        import time as _time

        t_resp = await ac.post(
            "/v1/cli-connections/imports",
            headers={**hdr_a, "X-Test-Reauth-At": str(_time.time())},
            json={
                "cliKind": "codex_cli",
                "deviceId": "win-1",
                "serverId": "srv-1",
                "serverLabel": "Main Codex",
                "purpose": "initial_import",
            },
        )
        assert t_resp.status_code == 201
        tid = t_resp.json()["ticketId"]
        imp_resp = await ac.put(
            f"/v1/cli-connections/imports/{tid}",
            headers=hdr_a,
            json={"deviceId": "win-1", "serverId": "srv-1", "authJson": VALID_CODEX_AUTH},
        )
        assert imp_resp.status_code == 200
        cli_id = imp_resp.json()["id"]

        # 1. Delegate a fast task -> completes, redacts secret, bumps generation to 2
        task_resp = await ac.post(
            f"/v1/cli-connections/{cli_id}/tasks",
            headers=hdr_a,
            json={"prompt": "Refactor module", "allowedScope": {"paths": ["src/"]}},
        )
        assert task_resp.status_code == 200
        tb = task_resp.json()
        assert tb["status"] == "completed"
        assert tb["normalChatFallback"] is False
        assert "oauth-access-secret-xyz" not in task_resp.text
        assert "[REDACTED]" in task_resp.text

        # 2. Start a hanging in-flight task + register a queued pending job -> DELETE revokes & terminates both
        mode_box[0] = "hang"
        pending_job = store.register_pending_job(
            job_id="cli-queued-job-1",
            connection_id=cli_id,
            tenant_id=TENANT_A,
            owner_user_id=USER_A,
        )
        inflight_req = asyncio.create_task(
            ac.post(
                f"/v1/cli-connections/{cli_id}/tasks",
                headers=hdr_a,
                json={"prompt": "Long task", "allowedScope": {"paths": ["src/"]}},
            )
        )
        await asyncio.wait_for(started_event.wait(), timeout=2.0)

        del_resp = await ac.delete(f"/v1/cli-connections/{cli_id}", headers=hdr_a)
        assert del_resp.status_code == 200
        db = del_resp.json()
        assert db["deleted"] is True
        assert db["terminatedInFlight"] == 1
        assert db["cancelledJobs"] == 1
        assert pending_job.status == "rejected"
        assert pending_job.error_code == "CONNECTION_REVOKED"

        # In-flight request returns 409 CONNECTION_REVOKED
        inflight_res = await asyncio.wait_for(inflight_req, timeout=2.0)
        assert inflight_res.status_code == 409
        assert inflight_res.json()["detail"]["error"] == "CONNECTION_REVOKED"

        # P4: litellm still never imported
        assert "litellm" not in sys.modules
        assert os.environ.get("OPENAI_API_KEY") is None or "litellm" not in sys.modules


# ===========================================================================
# Security & Spec Audit Remediation Regression Tests (P0 / P1 / P2)
# ===========================================================================


def test_audit_p0_workspace_isolation_same_user_cross_workspace() -> None:
    app, _store, _crypto = _build_test_app(
        dns_resolver=lambda host, _port: ["127.0.0.1"] if host == "localhost" else ["93.184.216.34"],
        clock_fn=lambda: 1_760_000_000.0,
    )
    client = TestClient(app)
    hdr_ws1 = {"Authorization": "Bearer tok-a"}
    hdr_ws2 = {"Authorization": "Bearer tok-a-ws2"}

    # Create connection in WS1
    r_conn = client.post(
        "/v1/ai-connections",
        headers=hdr_ws1,
        json={"providerId": "openai", "fields": {"displayName": "WS1 OpenAI", "apiKey": "sk-ws1-secret"}},
    )
    assert r_conn.status_code == 201
    conn_id = r_conn.json()["id"]

    # Same user in WS2 cannot list, inspect, update, delete, or see models for WS1 connection
    assert client.get("/v1/ai-connections", headers=hdr_ws2).json()["connections"] == []
    assert (
        client.patch(f"/v1/ai-connections/{conn_id}", headers=hdr_ws2, json={"displayName": "hijack"}).status_code
        == 404
    )
    assert client.delete(f"/v1/ai-connections/{conn_id}", headers=hdr_ws2).status_code == 404
    assert client.get(f"/v1/ai-connections/{conn_id}/models", headers=hdr_ws2).status_code == 404
    ws2_models = client.get("/v1/models", headers=hdr_ws2).json()["models"]
    ws1_models = client.get("/v1/models", headers=hdr_ws1).json()["models"]
    assert not any(m.get("connectionId") == conn_id for m in ws2_models)
    assert any(m.get("connectionId") == conn_id for m in ws1_models)

    # Allowlist rule in WS1 is invisible & non-deletable from WS2
    r_rule = client.post(
        "/v1/ai-local-allowlist",
        headers=hdr_ws1,
        json={"scheme": "http", "host": "localhost", "port": 11434, "allowUnauthenticatedHttp": True},
    )
    assert r_rule.status_code == 201
    rule_id = r_rule.json()["id"]
    assert client.get("/v1/ai-local-allowlist", headers=hdr_ws2).json()["rules"] == []
    assert client.delete(f"/v1/ai-local-allowlist/{rule_id}", headers=hdr_ws2).status_code == 404

    # CLI import ticket issued in WS1 cannot be consumed from WS2; CLI connection is workspace-scoped
    r_ticket = client.post(
        "/v1/cli-connections/imports",
        headers={**hdr_ws1, "X-Test-Reauth-At": "1760000000.0"},
        json={
            "cliKind": "codex_cli",
            "deviceId": "dev-1",
            "serverId": "srv-1",
            "serverLabel": "WS1 Codex",
            "purpose": "initial_import",
        },
    )
    assert r_ticket.status_code == 201
    tid = r_ticket.json()["ticketId"]
    assert (
        client.put(
            f"/v1/cli-connections/imports/{tid}",
            headers=hdr_ws2,
            json={"deviceId": "dev-1", "serverId": "srv-1", "authJson": VALID_CODEX_AUTH},
        ).status_code
        == 403
    )
    r_imp = client.put(
        f"/v1/cli-connections/imports/{tid}",
        headers=hdr_ws1,
        json={"deviceId": "dev-1", "serverId": "srv-1", "authJson": VALID_CODEX_AUTH},
    )
    assert r_imp.status_code == 200
    cli_id = r_imp.json()["id"]
    assert client.get("/v1/cli-connections", headers=hdr_ws2).json()["connections"] == []
    assert client.delete(f"/v1/cli-connections/{cli_id}", headers=hdr_ws2).status_code == 404


@pytest.mark.asyncio
async def test_audit_p0_atomic_ticket_double_consume_and_rejected_status() -> None:
    now_val = 1_760_000_000.0
    app, store, _crypto = _build_test_app(clock_fn=lambda: now_val)
    hdr_a = {"Authorization": "Bearer tok-a"}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
        r_t = await ac.post(
            "/v1/cli-connections/imports",
            headers={**hdr_a, "X-Test-Reauth-At": str(now_val)},
            json={
                "cliKind": "codex_cli",
                "deviceId": "dev-race",
                "serverId": "srv-race",
                "serverLabel": "Race Box",
                "purpose": "initial_import",
            },
        )
        assert r_t.status_code == 201
        tid = r_t.json()["ticketId"]

        # Concurrent PUTs must atomically allow exactly one consumption
        res1, res2 = await asyncio.gather(
            ac.put(
                f"/v1/cli-connections/imports/{tid}",
                headers=hdr_a,
                json={"deviceId": "dev-race", "serverId": "srv-race", "authJson": VALID_CODEX_AUTH},
            ),
            ac.put(
                f"/v1/cli-connections/imports/{tid}",
                headers=hdr_a,
                json={"deviceId": "dev-race", "serverId": "srv-race", "authJson": VALID_CODEX_AUTH},
            ),
        )
        statuses = sorted([res1.status_code, res2.status_code])
        assert statuses == [200, 409]
        failed = res1 if res1.status_code == 409 else res2
        assert failed.json()["detail"]["error"] == "TICKET_ALREADY_USED"

        # Rejected ticket must return 409 TICKET_REJECTED
        r_t2 = await ac.post(
            "/v1/cli-connections/imports",
            headers={**hdr_a, "X-Test-Reauth-At": str(now_val)},
            json={
                "cliKind": "codex_cli",
                "deviceId": "dev-rej",
                "serverId": "srv-rej",
                "serverLabel": "Rej Box",
                "purpose": "initial_import",
            },
        )
        assert r_t2.status_code == 201
        tid2 = r_t2.json()["ticketId"]
        t2_obj = store.get_import_ticket_any_owner(tid2)
        assert t2_obj is not None
        t2_obj.status = "rejected"
        r_rej = await ac.put(
            f"/v1/cli-connections/imports/{tid2}",
            headers=hdr_a,
            json={"deviceId": "dev-rej", "serverId": "srv-rej", "authJson": VALID_CODEX_AUTH},
        )
        assert r_rej.status_code == 409
        assert r_rej.json()["detail"]["error"] == "TICKET_REJECTED"


def test_audit_p0_provider_gates_patch_ssrf_plaintext_secret_and_reauth_freshness() -> None:
    now_box = [1_760_000_000.0]
    app, _store, _crypto = _build_test_app(
        dns_resolver=lambda host, _port: ["127.0.0.1"] if host == "localhost" else ["93.184.216.34"],
        clock_fn=lambda: now_box[0],
    )
    client = TestClient(app)
    hdr_a = {"Authorization": "Bearer tok-a"}

    # 1. Official CLI / OAuth / disabled P5 / unverified providers blocked on POST /v1/ai-connections
    r_codex = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={"providerId": "codex_cli", "fields": {}},
    )
    assert r_codex.status_code == 400
    assert r_codex.json()["detail"]["error"] == "USE_CLI_OR_OAUTH_ENDPOINT"

    for disabled_pid in ("claude_code_cli", "chatgpt_siwc", "xai", "openrouter", "cohere"):
        r_dis = client.post(
            "/v1/ai-connections",
            headers=hdr_a,
            json={"providerId": disabled_pid, "fields": {"apiKey": "sk-test"}},
        )
        assert r_dis.status_code == 403, f"expected 403 for {disabled_pid}, got {r_dis.status_code}"
        assert r_dis.json()["detail"]["error"] == "PROVIDER_NOT_ENABLED"

    # 2. Whitespace-only displayName falls back cleanly to provider_id, and repeated DELETE returns 404
    r_ws_name = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={"providerId": "openai", "fields": {"displayName": "   ", "apiKey": "sk-test-123"}},
    )
    assert r_ws_name.status_code == 201
    assert r_ws_name.json()["displayName"] == "OpenAI"
    conn_id = r_ws_name.json()["id"]

    # 3. PATCH cannot mutate baseUrl/normalizedEndpoint on non-openai_compatible connections (native / litellm)
    r_patch_ep = client.patch(
        f"/v1/ai-connections/{conn_id}",
        headers=hdr_a,
        json={"baseUrl": "https://evil.example.com/v1"},
    )
    assert r_patch_ep.status_code == 400
    assert r_patch_ep.json()["detail"]["error"] == "ENDPOINT_IMMUTABLE"

    # Repeated DELETE -> second call returns 404
    assert client.delete(f"/v1/ai-connections/{conn_id}", headers=hdr_a).status_code == 200
    assert client.delete(f"/v1/ai-connections/{conn_id}", headers=hdr_a).status_code == 404

    # 4. Plaintext HTTP / auth_mode=="none" connection cannot attach a secret via PUT /secret
    assert (
        client.post(
            "/v1/ai-local-allowlist",
            headers=hdr_a,
            json={"scheme": "http", "host": "localhost", "port": 11434, "allowUnauthenticatedHttp": True},
        ).status_code
        == 201
    )
    r_ollama = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "ollama",
            "fields": {"baseUrl": "http://localhost:11434/v1", "modelId": "llama3.2", "authMode": "none"},
        },
    )
    assert r_ollama.status_code == 201
    ollama_id = r_ollama.json()["id"]
    r_http_sec = client.put(
        f"/v1/ai-connections/{ollama_id}/secret",
        headers=hdr_a,
        json={"expectedGeneration": 1, "secret": "sk-should-fail"},
    )
    assert r_http_sec.status_code == 400
    assert r_http_sec.json()["detail"]["error"] == "PLAINTEXT_HTTP_SECRET_FORBIDDEN"

    # 5. Server-side reauthentication freshness: expired (>300s) rejected, fresh (<=300s) accepted
    r_stale = client.post(
        "/v1/cli-connections/imports",
        headers={**hdr_a, "X-Test-Reauth-At": str(now_box[0] - 301.0)},
        json={
            "reauthenticated": True,
            "cliKind": "codex_cli",
            "deviceId": "d1",
            "serverId": "s1",
            "serverLabel": "Stale",
            "purpose": "initial_import",
        },
    )
    assert r_stale.status_code == 403
    assert r_stale.json()["detail"]["error"] == "REAUTHENTICATION_REQUIRED"

    r_fresh = client.post(
        "/v1/cli-connections/imports",
        headers={**hdr_a, "X-Test-Reauth-At": str(now_box[0] - 60.0)},
        json={
            "cliKind": "codex_cli",
            "deviceId": "d1",
            "serverId": "s1",
            "serverLabel": "Fresh",
            "purpose": "initial_import",
        },
    )
    assert r_fresh.status_code == 201


def test_audit_p1_external_recipient_allowlist_dot_and_autonomous_revalidation() -> None:
    app, store, _crypto = _build_test_app(
        dns_resolver=lambda host, _port: ["127.0.0.1"] if host == "localhost" else ["93.184.216.34"],
    )
    client = TestClient(app)
    hdr_a = {"Authorization": "Bearer tok-a"}

    # 1. Metadata host with trailing root dot rejected on allowlist
    r_meta = client.post(
        "/v1/ai-local-allowlist",
        headers=hdr_a,
        json={"scheme": "http", "host": "metadata.google.internal.", "port": 80, "allowUnauthenticatedHttp": True},
    )
    assert r_meta.status_code == 400
    assert r_meta.json()["detail"]["error"] == "METADATA_BLOCKED"

    # 2. externalRecipient is True for external openai_compatible and False for local ollama
    assert (
        client.post(
            "/v1/ai-local-allowlist",
            headers=hdr_a,
            json={"scheme": "http", "host": "localhost", "port": 11434, "allowUnauthenticatedHttp": True},
        ).status_code
        == 201
    )
    r_local = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "ollama",
            "fields": {"baseUrl": "http://localhost:11434/v1", "modelId": "llama3.2", "authMode": "none"},
        },
    )
    assert r_local.status_code == 201

    r_ext = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "openai_compatible",
            "fields": {
                "displayName": "External Compat",
                "baseUrl": "https://api.example.com/v1",
                "modelId": "compat-gpt",
                "apiKey": "sk-ext-123",
            },
        },
    )
    assert r_ext.status_code == 201

    models = client.get("/v1/models", headers=hdr_a).json()["models"]
    local_models = [m for m in models if m.get("providerId") == "ollama"]
    ext_models = [m for m in models if m.get("providerId") == "openai_compatible"]
    assert local_models and all(m["externalRecipient"] is False for m in local_models)
    assert ext_models and all(m["externalRecipient"] is True for m in ext_models)

    # 3. Changing defaultModel while allowAutonomous=True resets allowAutonomous when new model is ineligible
    r_oa = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={"providerId": "openai", "fields": {"apiKey": "sk-oa-123"}},
    )
    assert r_oa.status_code == 201
    oa_id = r_oa.json()["id"]
    from aiagent_gateways.catalog_sync import PricingInfo

    priced = ModelMetadataRecord(
        provider_id="openai",
        model_id="gpt-4o-verified",
        version_id="v1",
        display_name="GPT-4o Verified",
        source="verified_connection",
        observed_at="2026-12-17T00:00:00Z",
        availability="verified",
        pricing=PricingInfo(input_micro_usd_per_1m=2_500_000, output_micro_usd_per_1m=10_000_000),
    )
    unpriced = ModelMetadataRecord(
        provider_id="openai",
        model_id="unpriced-custom-model",
        version_id="v1",
        display_name="Unpriced Model",
        source="verified_connection",
        observed_at="2026-12-17T00:00:00Z",
        availability="verified",
        pricing=None,
    )
    store.upsert_connection_models(TENANT_A, USER_A, oa_id, [priced, unpriced], 1)

    r_en = client.patch(
        f"/v1/ai-connections/{oa_id}",
        headers=hdr_a,
        json={"defaultModel": "gpt-4o-verified", "allowAutonomous": True},
    )
    assert r_en.status_code == 200
    assert r_en.json()["allowAutonomous"] is True

    r_switch = client.patch(
        f"/v1/ai-connections/{oa_id}",
        headers=hdr_a,
        json={"defaultModel": "unpriced-custom-model"},
    )
    assert r_switch.status_code == 200
    assert r_switch.json()["defaultModel"] == "unpriced-custom-model"
    assert r_switch.json()["allowAutonomous"] is False


@pytest.mark.asyncio
async def test_audit_p1_cli_task_kind_and_allowed_scope_enforcement(tmp_path: Path) -> None:
    crypto = _make_crypto()
    captured_envs: list[dict[str, str]] = []

    async def mock_subproc(cmd: list[str], env: dict[str, str], cwd: Path, timeout_s: float) -> SubprocessOutcome:
        del cmd, cwd, timeout_s
        captured_envs.append(dict(env))
        return SubprocessOutcome(exit_code=0, stdout_lines=[json.dumps({"type": "completed", "ok": True})])

    runner = OfficialCodexRunner(crypto=crypto, base_run_dir=tmp_path / "runs", subprocess_runner=mock_subproc)
    now_val = 1_760_000_000.0
    app, store, _ = _build_test_app(crypto=crypto, cli_runner=runner, clock_fn=lambda: now_val)
    hdr_a = {"Authorization": "Bearer tok-a"}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
        r_t = await ac.post(
            "/v1/cli-connections/imports",
            headers={**hdr_a, "X-Test-Reauth-At": str(now_val)},
            json={
                "cliKind": "codex_cli",
                "deviceId": "d-scope",
                "serverId": "s-scope",
                "serverLabel": "Scope Box",
                "purpose": "initial_import",
            },
        )
        assert r_t.status_code == 201
        tid = r_t.json()["ticketId"]
        r_imp = await ac.put(
            f"/v1/cli-connections/imports/{tid}",
            headers=hdr_a,
            json={"deviceId": "d-scope", "serverId": "s-scope", "authJson": VALID_CODEX_AUTH},
        )
        assert r_imp.status_code == 200
        cli_id = r_imp.json()["id"]

        # Empty allowedScope rejected
        r_empty = await ac.post(
            f"/v1/cli-connections/{cli_id}/tasks",
            headers=hdr_a,
            json={"prompt": "do work", "allowedScope": {}},
        )
        assert r_empty.status_code == 400
        assert r_empty.json()["detail"]["error"] == "ALLOWED_SCOPE_REQUIRED"

        # Valid allowedScope forwarded to runner env as AIAGENT_CLI_ALLOWED_SCOPE
        r_ok = await ac.post(
            f"/v1/cli-connections/{cli_id}/tasks",
            headers=hdr_a,
            json={"prompt": "do work", "allowedScope": {"paths": ["backend/"]}},
        )
        assert r_ok.status_code == 200
        assert len(captured_envs) == 1
        assert json.loads(captured_envs[0]["AIAGENT_CLI_ALLOWED_SCOPE"]) == {"paths": ["backend/"]}

        # Unsupported/disabled cli_kind rejected before invoking runner
        cli_obj = store.get_cli_connection(TENANT_A, USER_A, WORKSPACE_A, cli_id)
        assert cli_obj is not None
        cli_obj.cli_kind = "claude_code_cli"
        r_bad_kind = await ac.post(
            f"/v1/cli-connections/{cli_id}/tasks",
            headers=hdr_a,
            json={"prompt": "do work", "allowedScope": {"paths": ["backend/"]}},
        )
        assert r_bad_kind.status_code == 403
        assert r_bad_kind.json()["detail"]["error"] == "CLAUDE_CODE_CLI_DISABLED"


# ===========================================================================
# Second-Pass Audit Remediation Regression Tests (P1-1, P2-1, P2-3, P2-4)
# ===========================================================================


def test_audit_pass2_p1_rotate_secret_verify_falls_back_to_default_verifier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import aiagent_api.ai_connection_routes as routes_mod

    app, store, crypto = _build_test_app(
        verify_fn=None,
        dns_resolver=lambda _host, _port: ["93.184.216.34"],
        clock_fn=lambda: 1_760_000_000.0,
    )
    client = TestClient(app)
    hdr_a = {"Authorization": "Bearer tok-a"}

    r_create = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={"providerId": "openai", "fields": {"displayName": "Rotate Default", "apiKey": "sk-old-secret"}},
    )
    assert r_create.status_code == 201
    conn_id = r_create.json()["id"]
    before = store.get_connection(TENANT_A, USER_A, WORKSPACE_A, conn_id)
    assert before is not None
    old_ct = before.encrypted_secret

    calls: list[tuple[str | None, int]] = []
    next_result: list[dict[str, Any]] = [{"status": "invalid_key", "errorCode": "HTTP_401"}]

    async def fake_default_verify(
        conn: Any,
        secret_plain: str | None,
        *,
        paid_test: bool = False,
        registry: Any,
        allowlist_rules: Any,
        dns_resolver: Any,
    ) -> dict[str, Any]:
        del conn, paid_test, registry, allowlist_rules, dns_resolver
        calls.append((secret_plain, len(calls)))
        return next_result[0]

    monkeypatch.setattr(routes_mod, "_default_verify_connection", fake_default_verify)

    # 1. Failing default verification rejects with 400 and keeps old secret & generation intact
    r_fail = client.put(
        f"/v1/ai-connections/{conn_id}/secret",
        headers=hdr_a,
        json={"expectedGeneration": 1, "secret": "sk-bad-new", "verify": True},
    )
    assert r_fail.status_code == 400
    assert r_fail.json()["detail"]["error"] == "SECRET_VERIFICATION_FAILED"
    assert r_fail.json()["detail"]["status"] == "invalid_key"
    assert r_fail.json()["detail"]["currentGeneration"] == 1
    after_fail = store.get_connection(TENANT_A, USER_A, WORKSPACE_A, conn_id)
    assert after_fail is not None
    assert after_fail.secret_generation == 1
    assert after_fail.encrypted_secret == old_ct

    # 2. Passing default verification commits new secret, bumps generation, and sets status=connected
    next_result[0] = {"status": "connected", "errorCode": None}
    r_ok = client.put(
        f"/v1/ai-connections/{conn_id}/secret",
        headers=hdr_a,
        json={"expectedGeneration": 1, "secret": "sk-good-new", "verify": True},
    )
    assert r_ok.status_code == 200
    body_ok = r_ok.json()
    assert body_ok["secretGeneration"] == 2
    assert body_ok["status"] == "connected"
    assert [c[0] for c in calls] == ["sk-bad-new", "sk-good-new"]

    after_ok = store.get_connection(TENANT_A, USER_A, WORKSPACE_A, conn_id)
    assert after_ok is not None and after_ok.encrypted_secret is not None and after_ok.secret_key_id is not None
    unsealed = crypto.unseal(
        after_ok.encrypted_secret,
        key_id=after_ok.secret_key_id,
        aad={
            "tenant_id": TENANT_A,
            "owner_user_id": USER_A,
            "workspace_id": WORKSPACE_A,
            "connection_id": conn_id,
            "generation": 2,
            "purpose": "ai_connection",
        },
    )
    assert unsealed == "sk-good-new"


def test_audit_pass2_p2_patch_endpoint_too_long_rejected() -> None:
    app, store, _ = _build_test_app(
        dns_resolver=lambda _host, _port: ["93.184.216.34"],
        clock_fn=lambda: 1_760_000_000.0,
    )
    client = TestClient(app)
    hdr_a = {"Authorization": "Bearer tok-a"}

    r_create = client.post(
        "/v1/ai-connections",
        headers=hdr_a,
        json={
            "providerId": "openai_compatible",
            "fields": {
                "displayName": "Compat Length",
                "baseUrl": "https://api.example.com/v1",
                "modelId": "gpt-compat",
                "apiKey": "sk-compat-123",
            },
        },
    )
    assert r_create.status_code == 201
    conn_id = r_create.json()["id"]

    long_url = "https://api.example.com/" + ("a" * 1020)
    assert len(long_url) > 1024
    r_patch = client.patch(
        f"/v1/ai-connections/{conn_id}",
        headers=hdr_a,
        json={"baseUrl": long_url, "reenterSecret": "sk-compat-456", "confirmEndpointChange": True},
    )
    assert r_patch.status_code == 400
    assert r_patch.json()["detail"]["error"] == "ENDPOINT_TOO_LONG"

    stored = store.get_connection(TENANT_A, USER_A, WORKSPACE_A, conn_id)
    assert stored is not None
    assert stored.normalized_endpoint == "https://api.example.com/v1"


def test_audit_pass2_p2_postgres_cli_reconnect_cas_prevents_concurrent_overwrite() -> None:
    from contextlib import contextmanager
    from datetime import UTC, datetime

    from aiagent_api.ai_connection_routes import (
        InMemoryAiConnectionStore,
        PostgresAiConnectionStore,
        StoredCliConnection,
        StoredCliImportTicket,
        TicketConsumeError,
    )

    executed: list[tuple[str, tuple[Any, ...]]] = []
    cas_result: list[dict[str, Any] | None] = [None]

    class _FakeResult:
        def __init__(self, row: dict[str, Any] | None) -> None:
            self._row = row

        def fetchone(self) -> dict[str, Any] | None:
            return self._row

    class _FakeCursor:
        def execute(self, sql: str, params: tuple[Any, ...] = ()) -> _FakeResult:
            executed.append((sql, params))
            if "UPDATE agent.ai_cli_import_tickets" in sql:
                return _FakeResult({"id": "ticket-1"})
            if "UPDATE agent.ai_cli_connections" in sql:
                return _FakeResult(cas_result[0])
            return _FakeResult(None)

    class _FakeDB:
        @contextmanager
        def tx(self, *, tenant: str) -> Any:
            del tenant
            yield _FakeCursor()

    now = datetime(2026, 12, 17, 0, 0, tzinfo=UTC)
    conn = StoredCliConnection(
        id="cli-conn-1",
        tenant_id=TENANT_A,
        owner_user_id=USER_A,
        workspace_id=WORKSPACE_A,
        cli_kind="codex_cli",
        server_label="Home",
        status="connected",
        encrypted_secret=b"ct",
        secret_key_id="k1",
        secret_generation=2,
        created_at=now,
        updated_at=now,
    )

    pg_store = PostgresAiConnectionStore(get_db=lambda: _FakeDB())  # type: ignore[arg-type,return-value]

    # 1. CAS UPDATE returning 0 rows raises 409 GENERATION_MISMATCH
    with pytest.raises(TicketConsumeError) as exc_info:
        pg_store.consume_ticket_and_save_cli_connection(
            tenant_id=TENANT_A,
            owner_user_id=USER_A,
            workspace_id=WORKSPACE_A,
            ticket_id="ticket-1",
            now=now,
            conn=conn,
            expected_generation=1,
        )
    assert exc_info.value.status_code == 409
    assert exc_info.value.error_code == "GENERATION_MISMATCH"
    cas_sql, cas_params = executed[-1]
    assert "UPDATE agent.ai_cli_connections" in cas_sql
    assert "AND secret_generation=%s" in cas_sql
    assert "RETURNING id" in cas_sql
    assert cas_params[-1] == 1

    # 2. CAS UPDATE returning matching row succeeds
    cas_result[0] = {"id": conn.id}
    saved = pg_store.consume_ticket_and_save_cli_connection(
        tenant_id=TENANT_A,
        owner_user_id=USER_A,
        workspace_id=WORKSPACE_A,
        ticket_id="ticket-2",
        now=now,
        conn=conn,
        expected_generation=1,
    )
    assert saved.id == conn.id

    # 3. InMemory store also enforces CAS generation match on concurrent reconnect tickets
    mem_store = InMemoryAiConnectionStore()
    mem_store.save_cli_connection(conn)  # already at generation 2
    mem_store.create_import_ticket(
        StoredCliImportTicket(
            id="t-stale",
            tenant_id=TENANT_A,
            owner_user_id=USER_A,
            workspace_id=WORKSPACE_A,
            cli_kind="codex_cli",
            device_id="d1",
            server_id="s1",
            server_label="Home",
            purpose="reconnect",
            target_connection_id=conn.id,
            target_generation=1,
            status="issued",
            expires_at=datetime(2026, 12, 17, 1, 0, tzinfo=UTC),
            created_at=now,
        )
    )
    with pytest.raises(TicketConsumeError) as mem_exc:
        mem_store.consume_ticket_and_save_cli_connection(
            tenant_id=TENANT_A,
            owner_user_id=USER_A,
            workspace_id=WORKSPACE_A,
            ticket_id="t-stale",
            now=now,
            conn=conn,
            expected_generation=1,
        )
    assert mem_exc.value.status_code == 409
    assert mem_exc.value.error_code == "GENERATION_MISMATCH"


@pytest.mark.asyncio
async def test_audit_pass2_p2_default_verify_network_error_maps_to_offline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import UTC, datetime

    import aiagent_api.ai_connection_routes as routes_mod
    from aiagent_api.ai_connection_routes import StoredAiConnection, _default_verify_connection

    now = datetime(2026, 12, 17, 0, 0, tzinfo=UTC)
    conn = StoredAiConnection(
        id="conn-net-1",
        tenant_id=TENANT_A,
        owner_user_id=USER_A,
        workspace_id=WORKSPACE_A,
        provider_id="openai",
        route_kind="native",
        display_name="OpenAI Net",
        normalized_endpoint=None,
        auth_mode="bearer",
        encrypted_secret=b"ct",
        secret_key_id="k1",
        secret_generation=1,
        status="unverified",
        created_at=now,
        updated_at=now,
    )

    class _FailingClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            del args, kwargs

        async def __aenter__(self) -> _FailingClient:
            return self

        async def __aexit__(self, *args: Any) -> None:
            del args

        async def get(self, _url: str, headers: dict[str, str] | None = None) -> Any:
            del headers
            raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(routes_mod.httpx, "AsyncClient", _FailingClient)

    res = await _default_verify_connection(
        conn,
        "sk-test-123",
        registry=routes_mod._DEFAULT_PROVIDER_REGISTRY,
        allowlist_rules=(),
        dns_resolver=lambda _host, _port: ["93.184.216.34"],
    )
    assert res == {"status": "offline", "errorCode": "NETWORK_UNREACHABLE"}
