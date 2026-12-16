"""Workspace Hub API contract tests (WAVE5 Audit B — B-AUD-07 / SPEC-GAP-0086).

Verifies that payloads emitted by Rust ``WorkspaceHubAction::canonical_public_route``
validate against the live FastAPI Pydantic schemas on ``create_app()`` without HTTP 422.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from aiagent_api.app import create_app
from aiagent_api.completion_routes import FeedbackRecordIn, TelegramRevokeIn
from aiagent_api.device_routes import RegisterHandoffBody, RouteRequestBody
from aiagent_core.commands import Scope
from fastapi.testclient import TestClient


def _override_scope_app() -> TestClient:
    app = create_app()
    fake_scope = Scope(
        tenant_id="00000000-0000-0000-0000-000000000001",
        user_id="00000000-0000-0000-0000-000000000002",
        workspace_id="00000000-0000-0000-0000-000000000003",
    )

    def _override_scope() -> Scope:
        return fake_scope

    # Override every scope dependency attached to routes
    def _walk(routes: list[Any]) -> None:
        for route in routes:
            if hasattr(route, "original_router"):
                _walk(list(route.original_router.routes))
            elif hasattr(route, "routes") and not hasattr(route, "endpoint"):
                _walk(list(route.routes))
            elif hasattr(route, "dependant"):
                for dep in getattr(route.dependant, "dependencies", []):
                    call = getattr(dep, "call", None)
                    if call is not None and getattr(call, "__name__", "") == "scope":
                        app.dependency_overrides[call] = _override_scope

    _walk(list(app.routes))
    return TestClient(app, raise_server_exceptions=False)


def test_feedback_record_in_matches_workspace_hub_payload() -> None:
    """B-AUD-07: FeedbackRecordIn accepts the exact JSON emitted by SubmitFeedbackCorrection."""
    payload = {
        "key": "run_correction.run-42",
        "intent": "correction",
        "scope": "task",
        "scope_id": "run-42",
        "value": {"correctionSummary": "Always format dates as YYYY-MM-DD"},
        "source_task_id": "run-42",
        "reason": "Always format dates as YYYY-MM-DD",
    }
    parsed = FeedbackRecordIn.model_validate(payload)
    assert parsed.key == "run_correction.run-42"
    assert parsed.intent.value == "correction"
    assert parsed.scope.value == "task"
    assert parsed.scope_id == "run-42"


def test_workspace_hub_pydantic_models_accept_canonical_payloads() -> None:
    """Verify other WorkspaceHubAction JSON payloads validate against backend Pydantic models."""
    route_payload = {
        "requiredCapability": "desktop.execute",
        "taskId": "device-exec-dev-1",
        "requiredOs": "windows",
        "routingPolicy": "local_only",
        "allowCloudFallback": False,
    }
    parsed_route = RouteRequestBody.model_validate(route_payload)
    assert parsed_route.requiredCapability == "desktop.execute"

    handoff_payload = {
        "taskId": "handoff-art-7",
        "workspaceRevision": "rev-1",
        "checkpointId": "cp-art-7",
        "checkpointSha256": "0" * 64,
        "artifactRefs": [{"artifactId": "art-7", "targetChannel": "channel-release"}],
        "routingPolicy": "local_only",
    }
    parsed_handoff = RegisterHandoffBody.model_validate(handoff_payload)
    assert parsed_handoff.taskId == "handoff-art-7"

    tg_revoke = TelegramRevokeIn.model_validate({"chat_id": 0})
    assert tg_revoke.chat_id == 0


def test_workspace_hub_routes_do_not_return_422_on_testclient() -> None:
    """B-AUD-07: FastAPI TestClient must not reject canonical Workspace Hub payloads with 422."""
    client = _override_scope_app()
    # Keep fake_state reference for lint cleanliness
    _ = SimpleNamespace(ok=True)

    cases: list[tuple[str, str, dict[str, Any] | None]] = [
        (
            "POST",
            "/v1/feedback-learning",
            {
                "key": "run_correction.run-99",
                "intent": "correction",
                "scope": "task",
                "scope_id": "run-99",
                "value": {"correctionSummary": "Use JPY for Osaka receipts"},
                "source_task_id": "run-99",
                "reason": "Use JPY for Osaka receipts",
            },
        ),
        (
            "POST",
            "/v1/notifications/digest/flush",
            {"channel": "telegram"},
        ),
        (
            "POST",
            "/v1/privacy/dsar/export",
            None,
        ),
        (
            "POST",
            "/v1/privacy/erasure/preview",
            {"confirmationPhrase": "ERASE MY DATA"},
        ),
        (
            "POST",
            "/v1/channels/telegram/pairing/challenge",
            None,
        ),
        (
            "POST",
            "/v1/channels/telegram/pairing/revoke",
            {"chat_id": 0},
        ),
        (
            "POST",
            "/v1/devices/route",
            {
                "requiredCapability": "desktop.execute",
                "taskId": "device-exec-dev-1",
                "requiredOs": "windows",
                "routingPolicy": "local_only",
                "allowCloudFallback": False,
            },
        ),
        (
            "POST",
            "/v1/devices/handoffs",
            {
                "taskId": "handoff-art-7",
                "workspaceRevision": "rev-1",
                "checkpointId": "cp-art-7",
                "checkpointSha256": "0" * 64,
                "artifactRefs": [{"artifactId": "art-7", "targetChannel": "default-channel"}],
                "routingPolicy": "local_only",
            },
        ),
    ]

    for method, path, body in cases:
        resp = client.request(method, path, json=body) if body is not None else client.request(method, path)
        assert resp.status_code != 422, f"HTTP 422 validation error on {method} {path}: {resp.text}"
        assert resp.status_code != 404, f"HTTP 404 route drift on {method} {path}: {resp.text}"
