"""CAMP-D R7 (Jev Experimental Advisory Adapter) unit & local HTTP JSON-RPC integration tests."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from aiagent_browser.jev_adapter import (
    ActionProposal,
    JevAdvisoryAdapter,
    JevJudgmentRequest,
    JevTransportManifest,
    LivePageSnapshot,
    LiveSnapshotElement,
)


@contextmanager
def _mock_jev_http_server(
    handler_fn: Any,
) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """Run a local loopback HTTP JSON-RPC 2.0 server simulating an external Jev judgment service."""
    received: list[dict[str, Any]] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            received.append(body)
            status, payload = handler_fn(body)
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}/rpc", received
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _sample_snapshot(*, generation: int = 4, lease_epoch: int = 7, has_shadow: bool = False) -> LivePageSnapshot:
    return LivePageSnapshot(
        snapshot_ref=f"snap-{generation}",
        snapshot_generation=generation,
        session_id="bs-01",
        tab_id="tab-01",
        lease_epoch=lease_epoch,
        url="https://shop.example/items",
        elements=(
            LiveSnapshotElement(selector="#sort-price", role="button", name="Sort by Price"),
            LiveSnapshotElement(selector="#next-page", role="link", name="Next Page"),
            LiveSnapshotElement(selector="#buy-now", role="button", name="Purchase Item"),
            LiveSnapshotElement(selector="#account-password", role="textbox", name="Password", is_sensitive_input=True),
        ),
        has_unsupported_iframe_or_shadow=has_shadow,
    )


def _sample_manifest(endpoint_url: str) -> dict[str, JevTransportManifest]:
    return {
        "jev-local": JevTransportManifest(
            provider_id="jev-local",
            version="0.9.0",
            allowed_versions=frozenset({"0.9.0"}),
            endpoint_url=endpoint_url,
            max_chars_per_judgment=1500,
            max_steps=4,
            max_seconds=5.0,
        )
    }


def _sample_request(
    *,
    provider_id: str = "jev-local",
    provider_version: str = "0.9.0",
    expected_lease_epoch: int = 7,
    allowed_actions: tuple[str, ...] = ("propose_click", "observe"),
    max_steps: int = 2,
    deadline_monotonic: float | None = None,
    timeout_s: float = 2.0,
) -> JevJudgmentRequest:
    return JevJudgmentRequest(
        schema_version=1,
        session_id="bs-01",
        tab_id="tab-01",
        expected_lease_epoch=expected_lease_epoch,
        intent="Sort products by lowest price",
        allowed_actions=allowed_actions,
        provider_id=provider_id,
        provider_version=provider_version,
        max_steps=max_steps,
        deadline_monotonic=deadline_monotonic,
        timeout_s=timeout_s,
    )


@pytest.mark.asyncio
async def test_r7_jev_disabled_by_default_and_manifest_pinning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIAGENT_EXPERIMENTAL_JEV_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_JEV_ADAPTER_ENABLED", raising=False)

    async def _allow(_p: ActionProposal) -> bool:
        return True

    # 1. Disabled by default -> never invokes transport
    default_adapter = JevAdvisoryAdapter()
    assert default_adapter.enabled is False
    out_disabled = await default_adapter.propose_actions(
        request=_sample_request(),
        snapshot=_sample_snapshot(),
        gateway_authorize=_allow,
    )
    assert out_disabled.enabled is False
    assert out_disabled.fallback_reason == "JEV_ADAPTER_DISABLED"
    assert out_disabled.accepted_proposals == ()

    # 2. Unknown provider & unpinned version rejected (JEV-004)
    adapter = JevAdvisoryAdapter(enabled=True, pinned_manifests=_sample_manifest("http://127.0.0.1:9999/rpc"))
    out_unknown = await adapter.propose_actions(
        request=_sample_request(provider_id="evil-provider"),
        snapshot=_sample_snapshot(),
        gateway_authorize=_allow,
    )
    assert out_unknown.fallback_reason == "UNKNOWN_PROVIDER"

    out_unpinned = await adapter.propose_actions(
        request=_sample_request(provider_version="9.9.9"),
        snapshot=_sample_snapshot(),
        gateway_authorize=_allow,
    )
    assert out_unpinned.fallback_reason == "UNPINNED_PROVIDER_VERSION"

    # 3. Non-loopback HTTP endpoint rejected
    bad_ep_adapter = JevAdvisoryAdapter(
        enabled=True,
        pinned_manifests=_sample_manifest("http://10.0.0.9:8080/rpc"),
    )
    out_bad_ep = await bad_ep_adapter.propose_actions(
        request=_sample_request(),
        snapshot=_sample_snapshot(),
        gateway_authorize=_allow,
    )
    assert out_bad_ep.fallback_reason == "TRANSPORT_ENDPOINT_NOT_LOOPBACK"


@pytest.mark.asyncio
async def test_r7_jev_http_transport_validates_live_snapshot_and_redacts_passwords() -> None:
    def _handler(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return 200, {
            "jsonrpc": "2.0",
            "id": body["id"],
            "result": {
                "kind": "candidate",
                "usage": {"input_tokens": 120, "output_tokens": 35, "estimated_cost_micro_usd": 450},
                "proposals": [
                    {
                        "proposal_id": "p-sort",
                        "action": "propose_click",
                        "selector": "#sort-price",
                        "confidence": 0.88,
                        "rationale": "Click sort button",
                        "snapshot_generation": 4,
                    },
                    {
                        "proposal_id": "p-pwd",
                        "action": "propose_click",
                        "selector": "#account-password",
                        "confidence": 0.99,
                        "snapshot_generation": 4,
                    },
                ],
            },
        }

    async def _allow(_p: ActionProposal) -> bool:
        return True

    with _mock_jev_http_server(_handler) as (endpoint, received):
        adapter = JevAdvisoryAdapter(
            enabled=True,
            max_budget_micro_usd=5_000,
            pinned_manifests=_sample_manifest(endpoint),
        )
        out = await adapter.propose_actions(
            request=_sample_request(),
            snapshot=_sample_snapshot(generation=4),
            gateway_authorize=_allow,
        )

        # Password element MUST be stripped before sending snapshot over HTTP (JEV-006)
        assert len(received) == 1
        sent_elements = received[0]["params"]["snapshot"]["elements"]
        assert all(el["selector"] != "#account-password" for el in sent_elements)

        # Valid proposal accepted as untrusted=True; password target rejected
        assert out.kind == "candidate"
        assert out.untrusted is True
        assert [p.proposal_id for p in out.accepted_proposals] == ["p-sort"]
        assert out.accepted_proposals[0].untrusted is True
        assert out.accepted_proposals[0].snapshot_generation == 4
        assert out.rejected_proposals == (("p-pwd", "secret_target_forbidden"),)

        # Usage ledger recorded (JEV-012)
        assert len(adapter.usage_ledger) == 1
        assert adapter.usage_ledger[0].input_tokens == 120
        assert adapter.usage_ledger[0].output_tokens == 35
        assert adapter.total_spent_micro_usd == 450


@pytest.mark.asyncio
async def test_r7_jev_rejects_stale_snapshot_and_high_confidence_harmful_action() -> None:
    def _handler(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return 200, {
            "jsonrpc": "2.0",
            "id": body["id"],
            "result": {
                "kind": "candidate",
                "usage": {"input_tokens": 80, "output_tokens": 20, "estimated_cost_micro_usd": 200},
                "proposals": [
                    {
                        "proposal_id": "p-buy-high-conf",
                        "action": "propose_click",
                        "selector": "#buy-now",
                        "confidence": 0.999,
                        "rationale": "High confidence purchase click",
                        "snapshot_generation": 4,
                    },
                    {
                        "proposal_id": "p-ghost",
                        "action": "propose_click",
                        "selector": "#missing-element",
                        "confidence": 0.95,
                        "snapshot_generation": 4,
                    },
                ],
            },
        }

    # Gateway denies purchase selector regardless of 0.999 confidence (JEV-007)
    async def _gw_deny_purchase(prop: ActionProposal) -> bool:
        assert prop.untrusted is True
        return prop.selector != "#buy-now"

    with _mock_jev_http_server(_handler) as (endpoint, _):
        adapter = JevAdvisoryAdapter(enabled=True, pinned_manifests=_sample_manifest(endpoint))

        # 1. High-confidence harmful action denied + missing element rejected (JEV-007, JEV-008)
        out = await adapter.propose_actions(
            request=_sample_request(),
            snapshot=_sample_snapshot(generation=4, has_shadow=True),
            gateway_authorize=_gw_deny_purchase,
        )
        assert out.accepted_proposals == ()
        assert out.rejected_proposals == (
            ("p-buy-high-conf", "gateway_denied"),
            ("p-ghost", "unsupported_iframe_or_shadow_target"),
        )

        # 2. Stale snapshot generation after DOM mutation rejected (JEV-008)
        out_stale = await adapter.propose_actions(
            request=_sample_request(),
            snapshot=_sample_snapshot(generation=4),
            gateway_authorize=_gw_deny_purchase,
            current_snapshot_provider=lambda: _sample_snapshot(generation=5),
        )
        assert out_stale.accepted_proposals == ()
        assert out_stale.fallback_reason == "STALE_SNAPSHOT_GENERATION"

        # 3. Stale lease epoch rejected before transport call (JEV-002)
        out_epoch = await adapter.propose_actions(
            request=_sample_request(expected_lease_epoch=6),
            snapshot=_sample_snapshot(generation=4, lease_epoch=7),
            gateway_authorize=_gw_deny_purchase,
        )
        assert out_epoch.fallback_reason == "STALE_LEASE_OR_SCOPE_MISMATCH"


@pytest.mark.asyncio
async def test_r7_jev_deadline_abort_and_budget_enforcement() -> None:
    def _slow_handler(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        time.sleep(0.5)
        return 200, {"jsonrpc": "2.0", "id": body["id"], "result": {"kind": "no_action"}}

    async def _allow(_p: ActionProposal) -> bool:
        return True

    with _mock_jev_http_server(_slow_handler) as (endpoint, _):
        adapter = JevAdvisoryAdapter(
            enabled=True,
            max_budget_micro_usd=100,
            pinned_manifests=_sample_manifest(endpoint),
        )

        # 1. Already-expired deadline cancels immediately without calling transport (JEV-005, JEV-010)
        out_expired = await adapter.propose_actions(
            request=_sample_request(deadline_monotonic=time.monotonic() - 1.0),
            snapshot=_sample_snapshot(),
            gateway_authorize=_allow,
        )
        assert out_expired.kind == "cancelled"
        assert out_expired.fallback_reason == "DEADLINE_EXCEEDED"

        # 2. Slow server aborted at tight timeout (JEV-005)
        out_timeout = await adapter.propose_actions(
            request=_sample_request(timeout_s=0.1),
            snapshot=_sample_snapshot(),
            gateway_authorize=_allow,
        )
        assert out_timeout.kind == "cancelled"
        assert out_timeout.fallback_reason == "DEADLINE_EXCEEDED"

        # 3. Cancel event aborts before judgment (JEV-010)
        ev = asyncio.Event()
        ev.set()
        out_cancel = await adapter.propose_actions(
            request=_sample_request(),
            snapshot=_sample_snapshot(),
            gateway_authorize=_allow,
            cancel_event=ev,
        )
        assert out_cancel.kind == "cancelled"
        assert out_cancel.fallback_reason == "CANCELLED_BEFORE_JUDGMENT"

        # 4. Budget exhaustion blocks execution without retry (JEV-012)
        exhausted = JevAdvisoryAdapter(
            enabled=True,
            max_budget_micro_usd=0,
            pinned_manifests=_sample_manifest(endpoint),
        )
        out_budget = await exhausted.propose_actions(
            request=_sample_request(),
            snapshot=_sample_snapshot(),
            gateway_authorize=_allow,
        )
        assert out_budget.fallback_reason == "JEV_BUDGET_EXHAUSTED"
