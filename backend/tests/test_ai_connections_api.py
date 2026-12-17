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
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

TENANT_A = str(uuid7())
USER_A = str(uuid7())
WORKSPACE_A = str(uuid7())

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
) -> tuple[FastAPI, InMemoryAiConnectionStore, AiConnectionCrypto]:
    mem_store = store if store is not None else InMemoryAiConnectionStore()
    active_crypto = crypto if crypto is not None else _make_crypto()

    tokens = {
        "Bearer tok-a": Scope(TENANT_A, USER_A, WORKSPACE_A),
        "Bearer tok-b": Scope(TENANT_A, USER_B, WORKSPACE_B),
    }

    async def scope_dep(authorization: str | None = Header(default=None)) -> Scope:
        if authorization not in tokens:
            raise HTTPException(401, "unauthenticated")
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
    stored_after_fail = store.get_connection(TENANT_A, USER_A, conn_id)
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

    # 1. Requires reauthenticated=True
    r_no_reauth = client.post(
        "/v1/cli-connections/imports",
        headers=hdr_a,
        json={
            "reauthenticated": False,
            "cliKind": "codex_cli",
            "deviceId": "win-dev-1",
            "serverId": "srv-1",
            "serverLabel": "Home Server",
            "purpose": "initial_import",
        },
    )
    assert r_no_reauth.status_code == 403
    assert r_no_reauth.json()["detail"]["error"] == "REAUTH_REQUIRED"

    # 2. Issue ticket (TTL = 120s) -> test expiry after 121s (410 TICKET_EXPIRED)
    r_t1 = client.post(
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
        headers=hdr_a,
        json={
            "reauthenticated": True,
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
        headers=hdr_a,
        json={
            "reauthenticated": True,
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
    existing_cli = store.get_cli_connection(TENANT_A, USER_A, cli_conn_id)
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
        t_resp = await ac.post(
            "/v1/cli-connections/imports",
            headers=hdr_a,
            json={
                "reauthenticated": True,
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
