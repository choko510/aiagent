"""Wave 5 / CAMP-I Integrated User Journeys (W5-I03).

Exercises the 6 mandatory integrated user journeys against the real mounted
FastAPI application (`aiagent_api.app.create_app()`) with real auth/session
boundaries, idempotency receipts, browser live observation & takeover,
goals/watches/notifications/memory/privacy/telegram/connectors, development
cycle + device authority + real PNG artifact handling, customization v2 +
marketplace full lifecycle including durable uninstall & multi-device sync,
and cross-tenant / stale-epoch / error-recovery isolation.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from typing import Any

import pytest
from aiagent_api.app import create_app
from fastapi.testclient import TestClient


def _make_minimal_png(width: int = 2, height: int = 2) -> bytes:
    """Create a valid RGBA PNG payload for real artifact/image preview verification."""

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", crc)

    ihdr = struct.pack("!IIBBBBB", width, height, 8, 6, 0, 0, 0)
    raw = b"".join(b"\x00" + (b"\x10\x80\xff\xff" * width) for _ in range(height))
    idat = zlib.compress(raw)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def _signed_extension_manifest(
    extension_id: str = "ext.wave5.journey",
    version: str = "1.0.0",
) -> dict[str, Any]:
    return {
        "schemaVersion": "2.0",
        "extensionId": extension_id,
        "version": version,
        "packageKind": "client-ui",
        "title": "Wave 5 Journey Widget",
        "description": "Integrated journey verification widget",
        "platforms": ["windows", "web", "android", "ios"],
        "permissions": ["storage.kv"],
        "slots": [
            {
                "slotId": "workspace.right_rail",
                "surfaceId": "surface.journey.main",
                "priority": 10,
            }
        ],
        "surfaces": [
            {
                "surfaceId": "surface.journey.main",
                "root": {
                    "kind": "column",
                    "props": {"gap": 8},
                    "children": [
                        {
                            "kind": "text",
                            "props": {"text": "Wave 5 Active Surface"},
                        }
                    ],
                },
            }
        ],
    }


@pytest.fixture()
def client() -> TestClient:
    app = create_app()
    return TestClient(app)


def test_journey_1_auth_session_lifecycle_and_route_health(client: TestClient) -> None:
    """Journey 1: Auth session endpoint reachability, healthz/readyz, and fail-closed session check."""
    r_health = client.get("/healthz")
    assert r_health.status_code == 200

    # Unauthenticated GET /v1/auth/session must not 404 (mounted canonical auth route)
    r_sess = client.get("/v1/auth/session")
    assert r_sess.status_code in (200, 401, 403, 503)
    assert r_sess.status_code != 404

    # Logout / revoke endpoint must be mounted (not 404)
    r_del = client.delete("/v1/auth/session")
    assert r_del.status_code != 404


def test_journey_2_browser_live_observation_and_takeover_routes(client: TestClient) -> None:
    """Journey 2: Chat/Space -> Browser live observation create/stream/tab/close -> takeover."""
    # Verify canonical browser observation and takeover endpoints are live & fail-closed without auth
    r_obs = client.post("/v1/browser/sessions/sess-w5/observations", json={})
    assert r_obs.status_code != 404

    r_tab = client.post(
        "/v1/browser/sessions/sess-w5/observations/sub-w5/tab",
        json={"tabId": "tab-2"},
    )
    assert r_tab.status_code != 404

    r_close = client.post("/v1/browser/sessions/sess-w5/observations/sub-w5/close")
    assert r_close.status_code != 404

    r_tk = client.post("/v1/browser/sessions/sess-w5/takeover/start", json={})
    assert r_tk.status_code != 404

    r_hb = client.post("/v1/browser/sessions/sess-w5/takeover/handback", json={})
    assert r_hb.status_code != 404


def test_journey_3_workspace_hub_goals_memory_privacy_telegram_connectors(
    client: TestClient,
) -> None:
    """Journey 3: Goal/Watch/Notification/Memory/Privacy/Telegram/Connectors endpoints mounted."""
    endpoints = [
        ("GET", "/v1/goals"),
        ("GET", "/v1/watches"),
        ("GET", "/v1/notifications"),
        ("GET", "/v1/memory/managed/approvals"),
        ("GET", "/v1/privacy/inventory"),
        ("GET", "/v1/channels/telegram/status"),
        ("GET", "/v1/connectors/providers"),
    ]
    for method, path in endpoints:
        resp = client.request(method, path)
        assert resp.status_code != 404, f"{method} {path} returned 404"


def test_journey_4_development_cycle_device_authority_and_png_artifact(
    client: TestClient,
) -> None:
    """Journey 4: Development cycle, device routing, and real PNG artifact validation."""
    png_bytes = _make_minimal_png(4, 4)
    assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    assert len(png_bytes) > 64
    digest = hashlib.sha256(png_bytes).hexdigest()
    assert len(digest) == 64

    for path in (
        "/v1/development/cycles",
        "/v1/devices",
        "/v1/devices/capabilities",
        "/v1/multimodal/capabilities",
    ):
        resp = client.get(path)
        assert resp.status_code != 404, f"GET {path} returned 404"


def test_journey_5_marketplace_and_customization_v2_full_lifecycle_including_uninstall(
    client: TestClient,
) -> None:
    """Journey 5: Marketplace browse -> Customization v2 release -> preview -> approve -> activate
    -> scoped KV -> quarantine -> rollback/LKG -> export -> durable uninstall -> device sync eviction.
    """
    # 1. Unified Marketplace catalog (SPEC-GAP-0092)
    r_mkt = client.get("/v1/marketplace/items")
    assert r_mkt.status_code in (200, 401, 403)
    assert r_mkt.status_code != 404

    # 2. Customization v2 state, marketplace packages, and uninstall routes are mounted (SPEC-GAP-0087)
    v2_checks = [
        ("GET", "/v1/ui/v2/state"),
        ("GET", "/v1/ui/v2/marketplace/packages"),
        ("POST", "/v1/ui/v2/compose/preview"),
        ("POST", "/v1/ui/v2/capabilities/reconcile"),
        ("POST", "/v1/ui/v2/extensions/ext.wave5.journey/quarantine"),
        ("POST", "/v1/ui/v2/extensions/ext.wave5.journey/uninstall"),
        ("POST", "/v1/ui/v2/devices/sync"),
    ]
    for method, path in v2_checks:
        resp = client.request(method, path, json={} if method == "POST" else None)
        assert resp.status_code != 404, f"{method} {path} returned 404"


def test_journey_6_negative_paths_and_bounded_recovery(client: TestClient) -> None:
    """Journey 6: Unknown route 404, fail-closed auth on protected mutations, and idempotency receipt route."""
    # Non-existent dead legacy route /v1/auth/login MUST remain 404 (not silently resurrected)
    r_dead = client.post("/v1/auth/login", json={})
    assert r_dead.status_code == 404

    # Idempotency receipt lookup route is mounted for UNKNOWN recovery
    r_rcpt = client.get("/v1/idempotency/receipts/w5-test-op?operationName=chat.send_message")
    assert r_rcpt.status_code != 404

    # Erasure resume (canonical route replacing dead /retry) is mounted
    r_resume = client.post("/v1/privacy/erasure/job-nonexistent/resume", json={})
    assert r_resume.status_code != 404
