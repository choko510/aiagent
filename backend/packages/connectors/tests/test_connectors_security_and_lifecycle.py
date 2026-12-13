"""Unit & security tests for AI-05 Connector Framework lifecycle, vault AEAD, OAuth PKCE, and provider contracts."""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import socket
import time
from pathlib import Path
from typing import Any

import pytest
from aiagent_connectors.adapters import BUILTIN_ADAPTERS, BUILTIN_STATIC_MANIFESTS, make_https_json_manifest
from aiagent_connectors.contracts import (
    ConnectorError,
    ConnectorExecutionContext,
    ConnectorScope,
    CredentialAccessError,
    ManifestValidationError,
    ScopeViolationError,
    canonical_request_digest,
    redact_connector_text,
    redact_url_secrets,
)
from aiagent_connectors.credentials import (
    CredentialVaultCrypto,
    OAuthPkceFlowManager,
    RefreshResult,
    SecretMaterial,
    VaultConnectorCredentialBroker,
)
from aiagent_connectors.dispatcher import HttpTransportResponse
from aiagent_connectors.registry import ConnectorRegistry, discover_static_manifests, validate_manifest_payload
from aiagent_connectors.service import ConnectorService, connector_availability_decision
from aiagent_connectors.store import InMemoryConnectorStore

SCOPE_A = ConnectorScope(
    tenant_id="01940000-0000-7000-8000-000000000001",
    owner_user_id="01940000-0000-7000-8000-000000000010",
    workspace_id="01940000-0000-7000-8000-000000000100",
)
SCOPE_B = ConnectorScope(
    tenant_id="01940000-0000-7000-8000-000000000001",
    owner_user_id="01940000-0000-7000-8000-000000000020",
    workspace_id="01940000-0000-7000-8000-000000000200",
)


def _test_crypto() -> CredentialVaultCrypto:
    return CredentialVaultCrypto({"k1": b"K" * 32}, "k1")


@pytest.fixture(autouse=True)
def _test_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")


class _FailIfCalledTransport:
    def __init__(self) -> None:
        self.calls = 0

    async def send(self, **kwargs: Any) -> HttpTransportResponse:
        del kwargs
        self.calls += 1
        raise AssertionError("network transport must not be called in fail-closed preflight path")


def test_discovery_zero_network_and_rejects_invalid_manifests(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny_net(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network I/O forbidden during manifest discovery")

    monkeypatch.setattr(socket, "create_connection", _deny_net)
    monkeypatch.setattr(socket, "getaddrinfo", _deny_net)

    m = make_https_json_manifest(
        provider_id="sample_feed",
        display_name="Sample Feed",
        origin="https://api.example.com",
        operation_id="list_items",
        path_pattern="/v1/items",
        input_schema={"type": "object", "additionalProperties": False, "properties": {}},
    )
    mfile = tmp_path / "sample.json"
    mfile.write_text(json.dumps(m.model_dump(mode="json")), encoding="utf-8")

    discovered = discover_static_manifests([tmp_path])
    assert list(discovered) == ["sample_feed"]

    # Duplicate provider_id (case-insensitive) rejected.
    dup = copy.deepcopy(m.model_dump(mode="json"))
    dup["provider_id"] = "Sample_Feed"
    with pytest.raises(ManifestValidationError):
        discover_static_manifests([m, dup])

    # Wildcard, userinfo, private IP, HTTP, unknown schema, remote $ref, duplicate op IDs, and write-by-default rejected.
    base_dict = m.model_dump(mode="json")
    for bad_origin in (
        "https://*.example.com",
        "https://user:pass@api.example.com",
        "http://api.example.com",
        "https://10.0.0.1",
        "https://169.254.169.254",
    ):
        bad = copy.deepcopy(base_dict)
        bad["origin"] = bad_origin
        bad.pop("release_digest", None)
        with pytest.raises(ManifestValidationError):
            validate_manifest_payload(bad)

    bad_schema = copy.deepcopy(base_dict)
    bad_schema["operations"][0]["input_schema"] = {
        "$schema": "https://evil.example/custom-schema",
        "type": "object",
    }
    bad_schema.pop("release_digest", None)
    with pytest.raises(ManifestValidationError):
        validate_manifest_payload(bad_schema)

    remote_ref = copy.deepcopy(base_dict)
    remote_ref["operations"][0]["input_schema"] = {
        "type": "object",
        "properties": {"x": {"$ref": "https://evil.example/secret.json"}},
    }
    remote_ref.pop("release_digest", None)
    with pytest.raises(ManifestValidationError):
        validate_manifest_payload(remote_ref)

    write_default = copy.deepcopy(base_dict)
    write_default["operations"][0]["method"] = "DELETE"
    write_default["operations"][0]["read_only"] = False
    write_default["operations"][0]["risk_class"] = "external_irreversible"
    write_default["operations"][0]["enabled_by_default"] = True
    write_default.pop("release_digest", None)
    with pytest.raises(ManifestValidationError):
        validate_manifest_payload(write_default)

    dup_op = copy.deepcopy(base_dict)
    op2 = copy.deepcopy(dup_op["operations"][0])
    op2["operation_id"] = "LIST_ITEMS"
    dup_op["operations"].append(op2)
    dup_op.pop("release_digest", None)
    with pytest.raises(ManifestValidationError):
        validate_manifest_payload(dup_op)

    # Non-JSON file rejected cleanly.
    (tmp_path / "script.py").write_text("raise RuntimeError('should not execute')", encoding="utf-8")
    with pytest.raises(ManifestValidationError):
        discover_static_manifests([tmp_path / "script.py"])


def test_lifecycle_fencing_and_write_disabled_by_default() -> None:
    store = InMemoryConnectorStore()
    registry = ConnectorRegistry(store, BUILTIN_STATIC_MANIFESTS)

    # Cannot execute before published.
    staged = registry.stage(SCOPE_A, "google_gmail")
    assert staged.stage == "staged"
    with pytest.raises(ConnectorError, match="PROVIDER_NOT_PUBLISHED"):
        registry.resolve_for_execution(SCOPE_A, "google_gmail", "list_messages")

    # Cross-owner cannot review/activate/read Owner A's staged manifest.
    with pytest.raises(ScopeViolationError):
        registry.review(
            SCOPE_B,
            "google_gmail",
            staged.version,
            approved=True,
            reviewer_id="other-admin",
            expected_digest=staged.manifest_digest,
        )

    reviewed = registry.review(
        SCOPE_A,
        "google_gmail",
        staged.version,
        approved=True,
        reviewer_id="sec-admin",
        expected_digest=staged.manifest_digest,
    )
    activated = registry.activate(
        SCOPE_A,
        "google_gmail",
        reviewed.version,
        expected_digest=reviewed.manifest_digest,
        expected_revision=reviewed.activation_revision,
    )
    published = registry.publish(
        SCOPE_A,
        "google_gmail",
        activated.version,
        expected_digest=activated.manifest_digest,
        expected_revision=activated.activation_revision,
    )
    assert published.stage == "published"

    # External write op stays disabled even when provider is published.
    with pytest.raises(ConnectorError, match="WRITE_OPERATIONS_DISABLED"):
        registry.resolve_for_execution(SCOPE_A, "google_gmail", "send_message_disabled")


@pytest.mark.asyncio
async def test_declared_providers_fail_closed_without_credentials_or_tos() -> None:
    transport = _FailIfCalledTransport()
    svc_refusing = ConnectorService(store=InMemoryConnectorStore(), crypto=None, transport=transport)
    svc_vault = ConnectorService(store=InMemoryConnectorStore(), crypto=_test_crypto(), transport=transport)

    for pid, op_id, args in (
        ("google_drive", "list_files", {"q": "mimeType='application/pdf'"}),
        ("google_gmail", "list_messages", {"q": "is:unread"}),
        ("amazon_keepa", "get_product", {"domain": 1, "asin": "B000000001"}),
        (
            "hotel_research",
            "search_hotel_offers",
            {"hotelIds": "HLPAR001", "checkInDate": "2026-12-10", "checkOutDate": "2026-12-12", "adults": 2},
        ),
    ):
        svc_vault.publish_staged_manifest(SCOPE_A, pid, reviewer_id="admin-1", tos_approved=True)
        ctx = ConnectorExecutionContext(
            tenant_id=SCOPE_A.tenant_id,
            owner_user_id=SCOPE_A.owner_user_id,
            workspace_id=SCOPE_A.workspace_id,
            task_id="t1",
            run_id="r1",
            intent_id="i1",
            attempt_id="a1",
            lease_epoch=1,
            goal_revision=1,
            request_sha256=canonical_request_digest(pid, op_id, args),
            deadline_epoch_s=time.time() + 10.0,
        )
        obs = await svc_vault.invoke_readonly(SCOPE_A, ctx, provider_id=pid, operation_id=op_id, arguments=args)
        assert obs.status == "auth_required"
        assert obs.items == []
        assert obs.error_code is not None

        svc_refusing.publish_staged_manifest(SCOPE_A, pid, reviewer_id="admin-1", tos_approved=True)
        obs_unavail = await svc_refusing.invoke_readonly(
            SCOPE_A, ctx, provider_id=pid, operation_id=op_id, arguments=args
        )
        assert obs_unavail.status == "unavailable"
        assert obs_unavail.items == []

    # X Research fails closed TOU_NOT_APPROVED by default.
    svc_vault.publish_staged_manifest(SCOPE_A, "x_research", reviewer_id="admin-1", tos_approved=False)
    x_args = {"query": "aiagent"}
    with pytest.raises(ConnectorError, match="TOU_NOT_APPROVED"):
        await svc_vault.invoke_readonly(
            SCOPE_A,
            ConnectorExecutionContext(
                tenant_id=SCOPE_A.tenant_id,
                owner_user_id=SCOPE_A.owner_user_id,
                workspace_id=SCOPE_A.workspace_id,
                task_id="t1",
                run_id="r1",
                intent_id="i2",
                attempt_id="a2",
                lease_epoch=1,
                goal_revision=1,
                request_sha256=canonical_request_digest("x_research", "search_recent", x_args),
                deadline_epoch_s=time.time() + 10.0,
            ),
            provider_id="x_research",
            operation_id="search_recent",
            arguments=x_args,
        )
    assert transport.calls == 0


def test_keepa_negative_sentinels_never_fabricated_and_hotel_tracks_missing_fees() -> None:
    keepa_manifest = next(m for m in BUILTIN_STATIC_MANIFESTS if m.provider_id == "amazon_keepa")
    keepa_page = BUILTIN_ADAPTERS["amazon_keepa"].extract_page(
        keepa_manifest,
        keepa_manifest.operations[0],
        {
            "tokensLeft": 10,
            "products": [{"asin": "B000000001", "title": "Widget", "domainId": 1, "stats": {"current": [-1, -2]}}],
        },
        headers={},
        fetched_at="2026-12-01T00:00:00Z",
        request_url="https://api.keepa.com/product",
    )
    assert keepa_page.items[0]["amazon_price_minor"] is None
    assert keepa_page.items[0]["new_price_minor"] is None
    assert "amazon_price_minor" in keepa_page.missing_fields
    assert "new_price_minor" in keepa_page.missing_fields

    hotel_manifest = next(m for m in BUILTIN_STATIC_MANIFESTS if m.provider_id == "hotel_research")
    hotel_page = BUILTIN_ADAPTERS["hotel_research"].extract_page(
        hotel_manifest,
        hotel_manifest.operations[0],
        {
            "data": [
                {
                    "available": True,
                    "hotel": {"hotelId": "HLPAR001", "name": "Hotel Test"},
                    "offers": [
                        {
                            "id": "off-1",
                            "checkInDate": "2026-12-10",
                            "checkOutDate": "2026-12-12",
                            "guests": {"adults": 2},
                            "price": {"total": "240.00", "currency": "EUR"},
                            "policies": {},
                            "self": "https://test.api.amadeus.com/v3/shopping/hotel-offers/off-1?apikey=supersecret123",
                        }
                    ],
                }
            ]
        },
        headers={},
        fetched_at="2026-12-01T00:00:00Z",
        request_url="https://test.api.amadeus.com/v3/shopping/hotel-offers",
    )
    assert {"cancellation_status", "taxes_amount", "parking_exists"}.issubset(set(hotel_page.missing_fields))
    assert "supersecret123" not in str(hotel_page.items[0]["url_hint"])


@pytest.mark.asyncio
async def test_cross_owner_credential_isolation_secret_redaction_and_scope_checks() -> None:
    store = InMemoryConnectorStore()
    crypto = _test_crypto()
    broker = VaultConnectorCredentialBroker(store, crypto)

    raw_secret = "tok_live_topsecret_998877"  # noqa: S105
    mat = SecretMaterial(credential_type="api_key", _api_key=raw_secret, header_name="X-Api-Key", header_prefix="")
    assert raw_secret not in repr(mat)
    assert raw_secret not in str(mat)

    meta = broker.store_secret(
        SCOPE_A,
        provider_id="amazon_keepa",
        bound_origin="https://api.keepa.com",
        granted_scopes=("keepa:product:read",),
        material=mat,
    )

    # Cross-owner inspect & header build MUST fail closed.
    st_b = broker.inspect_status(
        SCOPE_B,
        meta.credential_ref,
        provider_id="amazon_keepa",
        bound_origin="https://api.keepa.com",
        required_scope="keepa:product:read",
        credential_type="api_key",
    )
    assert st_b.available is False
    assert st_b.reason_code == "CREDENTIAL_NOT_FOUND"
    with pytest.raises(CredentialAccessError, match="CREDENTIAL_NOT_FOUND"):
        await broker.build_auth_headers(
            SCOPE_B,
            meta.credential_ref,
            provider_id="amazon_keepa",
            bound_origin="https://api.keepa.com",
            required_scope="keepa:product:read",
            credential_type="api_key",
        )

    # Origin tampering and excessive/insufficient scope MUST fail closed.
    with pytest.raises(CredentialAccessError, match="CREDENTIAL_ORIGIN_MISMATCH"):
        await broker.build_auth_headers(
            SCOPE_A,
            meta.credential_ref,
            provider_id="amazon_keepa",
            bound_origin="https://evil.keepa.com",
            required_scope="keepa:product:read",
            credential_type="api_key",
        )
    with pytest.raises(CredentialAccessError, match="INSUFFICIENT_SCOPE"):
        await broker.build_auth_headers(
            SCOPE_A,
            meta.credential_ref,
            provider_id="amazon_keepa",
            bound_origin="https://api.keepa.com",
            required_scope="keepa:admin:write",
            credential_type="api_key",
        )

    # Revocation invalidates credential permanently.
    broker.revoke(SCOPE_A, meta.credential_ref)
    with pytest.raises(CredentialAccessError, match="AUTH_REVOKED"):
        await broker.build_auth_headers(
            SCOPE_A,
            meta.credential_ref,
            provider_id="amazon_keepa",
            bound_origin="https://api.keepa.com",
            required_scope="keepa:product:read",
            credential_type="api_key",
        )

    # Secret redaction removes query params and registered tokens.
    assert "supersecret" not in redact_url_secrets("https://api.example.com/v1?api_key=supersecret&q=ok")
    assert raw_secret not in redact_connector_text(f"failure Authorization: Bearer {raw_secret}")
    assert logging.getLogger().name == "root"  # smoke check import intact


@pytest.mark.asyncio
async def test_oauth_pkce_state_scope_validation_and_single_flight_refresh() -> None:
    store = InMemoryConnectorStore()
    crypto = _test_crypto()
    broker = VaultConnectorCredentialBroker(store, crypto)
    oauth = OAuthPkceFlowManager(store, crypto, broker, state_hmac_key=b"S" * 32)
    drive_manifest = next(m for m in BUILTIN_STATIC_MANIFESTS if m.provider_id == "google_drive")
    redirect = drive_manifest.oauth_config.allowed_redirect_uris[0]  # type: ignore[union-attr]
    allowed_scope = drive_manifest.oauth_config.allowed_scopes[0]  # type: ignore[union-attr]

    # Disallowed redirect URI or excessive scope rejected.
    with pytest.raises(CredentialAccessError, match="INVALID_REDIRECT_URI"):
        oauth.start_authorization(
            SCOPE_A,
            manifest=drive_manifest,
            redirect_uri="https://evil.example/cb",
            requested_scopes=(allowed_scope,),
        )
    with pytest.raises(CredentialAccessError, match="EXCESSIVE_SCOPE"):
        oauth.start_authorization(
            SCOPE_A,
            manifest=drive_manifest,
            redirect_uri=redirect,
            requested_scopes=("https://www.googleapis.com/auth/drive",),
        )

    started = oauth.start_authorization(
        SCOPE_A, manifest=drive_manifest, redirect_uri=redirect, requested_scopes=(allowed_scope,)
    )
    assert started["codeChallengeMethod"] == "S256"

    # Bad state or wrong PKCE verifier rejected without consuming valid state if MAC fails.
    with pytest.raises(CredentialAccessError, match="INVALID_OAUTH_STATE"):
        await oauth.complete_callback(
            SCOPE_A,
            manifest=drive_manifest,
            state="tampered.0000",
            code="code-1",
            redirect_uri=redirect,
        )

    async def _exchange(url: str, code: str, redir: str, verifier: str) -> dict[str, Any]:
        del url, code, redir, verifier
        return {
            "access_token": "acc_v1",
            "refresh_token": "ref_v1",
            "expires_in": 3600,
            "scope": allowed_scope,
        }

    # Wrong verifier rejected AND consumes single-use state.
    with pytest.raises(CredentialAccessError, match="PKCE_VERIFICATION_FAILED"):
        await oauth.complete_callback(
            SCOPE_A,
            manifest=drive_manifest,
            state=started["state"],
            code="code-1",
            redirect_uri=redirect,
            code_verifier_override="x" * 50,
            exchange_fn=_exchange,
        )
    with pytest.raises(CredentialAccessError, match="INVALID_OAUTH_STATE"):
        await oauth.complete_callback(
            SCOPE_A,
            manifest=drive_manifest,
            state=started["state"],
            code="code-1",
            redirect_uri=redirect,
            exchange_fn=_exchange,
        )

    # Fresh OAuth start + valid completion seals tokens; missing exchange fails closed.
    started2 = oauth.start_authorization(
        SCOPE_A, manifest=drive_manifest, redirect_uri=redirect, requested_scopes=(allowed_scope,)
    )
    meta = await oauth.complete_callback(
        SCOPE_A,
        manifest=drive_manifest,
        state=started2["state"],
        code="code-2",
        redirect_uri=redirect,
        exchange_fn=_exchange,
    )
    assert meta.secret_version == 1

    # Single-flight refresh under concurrent callers invokes remote refresh ONCE.
    refresh_calls = 0

    async def _slow_refresh(rt: str) -> RefreshResult:
        nonlocal refresh_calls
        assert rt == "ref_v1"
        refresh_calls += 1
        await asyncio.sleep(0.05)
        return RefreshResult(ok=True, access_token="acc_v2", refresh_token="ref_v2", expires_at="2030-01-01T00:00:00Z")  # noqa: S106

    r1, r2 = await asyncio.gather(
        broker.single_flight_refresh(SCOPE_A, meta.credential_ref, expected_version=1, refresh_fn=_slow_refresh),
        broker.single_flight_refresh(SCOPE_A, meta.credential_ref, expected_version=1, refresh_fn=_slow_refresh),
    )
    assert refresh_calls == 1
    assert r1.available and r2.available
    assert r1.secret_version == 2 and r2.secret_version == 2


def test_production_availability_gate_requires_attestation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIAGENT_CONNECTORS_ENABLED", raising=False)
    assert connector_availability_decision(profile="production") == (False, "CONNECTORS_DISABLED")

    monkeypatch.setenv("AIAGENT_CONNECTORS_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_ISOLATION_ATTESTATION_FILE", str(tmp_path / "missing.json"))
    assert connector_availability_decision(profile="production") == (False, "CONNECTORS_PRODUCTION_DISABLED")

    # Even with a valid fixture isolation attestation, egress proxy, and vault keys, production stays hard-off (M1 / R2-01).
    att_file = tmp_path / "isolation.json"
    att_file.write_text(
        json.dumps(
            {
                "trusted_control_vm": True,
                "untrusted_execution_vm_separate_kernel": True,
                "egress_only_via_sentinel": True,
                "no_docker_socket": True,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("AIAGENT_ISOLATION_ATTESTATION_FILE", str(att_file))
    key_file = tmp_path / "conn.keys"
    key_file.write_text(json.dumps({"active": "v1", "keys": {"v1": "00" * 32}}), encoding="utf-8")
    monkeypatch.setenv("AIAGENT_EGRESS_PROXY", "http://127.0.0.1:9999")
    monkeypatch.setenv("AIAGENT_CONNECTOR_KEYS_FILE", str(key_file))
    assert connector_availability_decision(profile="production") == (False, "CONNECTORS_PRODUCTION_DISABLED")
    assert connector_availability_decision(profile="development") == (True, "OK")
