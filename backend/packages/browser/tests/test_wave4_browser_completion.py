"""Wave 4 Gate tests: Jev Adapter, Scrapling Adapter, Search Router, and Observe/Takeover separation (BE-23..29)."""

from __future__ import annotations

import pytest
from aiagent_browser.jev_adapter import ActionProposal, JevAdvisoryAdapter
from aiagent_browser.takeover_controller import BrowserSessionControl, ObservationMode, TakeoverError
from aiagent_web_extraction.search_and_adapters import (
    FetchStrategy,
    ScraplingAdapter,
    SearchProviderSpec,
    SearchResultItem,
    SearchRouter,
)


@pytest.mark.asyncio
async def test_be23_jev_adapter_feature_flagged_budgeted_and_gateway_enforced() -> None:
    props = [
        ActionProposal("p1", "click_filter", "#sort", 0.9),
        ActionProposal("p2", "purchase", "#buy", 0.8),
    ]
    disabled = JevAdvisoryAdapter(enabled=False)
    d0 = await disabled.filter_proposals(
        proposals=props, estimated_cost_micro_usd=100, gateway_authorize=lambda p: _ok()
    )
    assert d0.enabled is False and d0.accepted_proposals == ()

    async def _gw(p: ActionProposal) -> bool:
        return p.action != "purchase"

    enabled = JevAdvisoryAdapter(enabled=True, max_proposals=2, max_budget_micro_usd=1000)
    d1 = await enabled.filter_proposals(proposals=props, estimated_cost_micro_usd=200, gateway_authorize=_gw)
    assert [p.proposal_id for p in d1.accepted_proposals] == ["p1"]
    assert d1.rejected_proposals == (("p2", "gateway_denied"),)


async def _ok() -> bool:
    return True


@pytest.mark.asyncio
async def test_be24_25_26_search_router_failover_and_scrapling_probes() -> None:
    router = SearchRouter(
        [
            SearchProviderSpec("primary", supports_freshness=True, max_retries=1, priority=1),
            SearchProviderSpec("fallback", supports_freshness=True, max_retries=0, priority=2),
        ]
    )

    async def _call(provider_id: str, query: str) -> list[SearchResultItem]:
        if provider_id == "primary":
            raise TimeoutError("429 rate limited")
        return [SearchResultItem("Result", "https://example.com", "snippet", provider_id, 1)]

    used, items, errs = await router.search(query="test", call_provider=_call, require_freshness=True)
    assert used == "fallback" and len(items) == 1 and len(errs) == 2
    assert router.select_fetch_strategy(url="https://example.com/data.json") == FetchStrategy.HTTP_FETCH
    assert router.select_fetch_strategy(url="https://app.example", requires_js=True) == FetchStrategy.BROWSER_FETCH

    cmp = ScraplingAdapter.compare_with_baseline(
        baseline_fields=10, adapter_fields=10, baseline_ms=50.0, adapter_ms=45.0
    )
    assert cmp.recommend_adoption is False


def test_be28_29_observe_takeover_separation_masking_and_revoke() -> None:
    ctrl = BrowserSessionControl(
        session_id="bs-1",
        tenant_id="t1",
        owner_id="u1",
        allowed_origins=frozenset({"https://app.local"}),
    )
    # Wrong origin or viewer rejected
    with pytest.raises(TakeoverError, match="origin"):
        ctrl.start_observe(tenant_id="t1", viewer_id="u1", origin="https://evil.example")
    with pytest.raises(TakeoverError, match="unauthorized"):
        ctrl.start_observe(tenant_id="t1", viewer_id="u2", origin="https://app.local")

    # Observe does NOT pause agent
    ctrl.start_observe(tenant_id="t1", viewer_id="u1", origin="https://app.local")
    assert ctrl.mode == ObservationMode.OBSERVE and ctrl.agent_paused is False
    ctrl.assert_agent_may_act()

    # Takeover immediately pauses agent and blocks agent actions
    ctrl.start_takeover(tenant_id="t1", viewer_id="u1", origin="https://app.local")
    assert ctrl.mode == ObservationMode.TAKEOVER and ctrl.agent_paused is True
    with pytest.raises(TakeoverError, match="human takeover"):
        ctrl.assert_agent_may_act()

    # Sensitive screens masked
    assert ctrl.should_mask_frame("https://bank.example/login") is True
    assert ctrl.should_mask_frame("https://docs.example/page", has_password_input=True) is True
    assert ctrl.should_mask_frame("https://docs.example/page", has_password_input=False) is False

    # Revoke permanently blocks session
    ctrl.revoke_and_disconnect("user_revoked")
    with pytest.raises(TakeoverError, match="revoked"):
        ctrl.assert_agent_may_act()
