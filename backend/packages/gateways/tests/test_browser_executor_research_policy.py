"""Verify BrowserSessionExecutor._orchestrator_js_render enables heavy resource blocking non-destructively."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest
from aiagent_browser.contracts import BrowserNetworkPolicy
from aiagent_gateways.browser_executor import BrowserSessionExecutor


@dataclass
class _FakePageContent:
    text: str = "hello research"
    html: str | None = "<html><body>hello research</body></html>"
    text_truncated: bool = False


class _SpyWorker:
    def __init__(self) -> None:
        self.started_policies: list[BrowserNetworkPolicy] = []
        self.closed_sessions: list[str] = []

    async def start(self, _session_id: str, *, allow_js: bool = False, network_policy: BrowserNetworkPolicy) -> None:
        assert allow_js is True
        self.started_policies.append(network_policy)

    async def navigate_live(self, _session_id: str, _url: str, **_kwargs: Any) -> str:
        return "OK"

    async def page_content(self, _session_id: str, **_kwargs: Any) -> _FakePageContent:
        return _FakePageContent()

    async def close(self, session_id: str) -> None:
        self.closed_sessions.append(session_id)


class _NoopRedactor:
    def redact(self, text: str) -> str:
        return text


@pytest.mark.asyncio
async def test_orchestrator_js_render_enables_block_heavy_resources_non_destructively() -> None:
    executor = object.__new__(BrowserSessionExecutor)
    spy = _SpyWorker()
    executor._worker = spy  # type: ignore[assignment]
    executor._redactor = _NoopRedactor()  # type: ignore[assignment]

    async def _run_direct(coro: Any) -> Any:
        return await coro

    executor._on_persistent_loop = _run_direct  # type: ignore[method-assign]

    orig_policy = BrowserNetworkPolicy(
        allowed_hosts=frozenset({"example.com"}),
        allow_https=True,
        allow_subresources=True,
        js_policy="session",
        block_heavy_resources=False,
    )
    text, html, truncated = await executor._orchestrator_js_render("https://example.com/article", orig_policy)
    assert text == "hello research"
    assert html is not None
    assert truncated is False
    assert len(spy.started_policies) == 1
    assert spy.started_policies[0].block_heavy_resources is True
    assert orig_policy.block_heavy_resources is False
    assert len(spy.closed_sessions) == 1
