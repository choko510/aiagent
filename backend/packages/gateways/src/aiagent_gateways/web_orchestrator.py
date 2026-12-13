"""Deterministic 5-tier Web Orchestration Ladder (R5: SPEC-GAP-0040).

Tier ladder (lightest-first; escalate ONLY when needed):
  1. SEARCH_API          — Discovery / query-only lookup
  2. HTTP_FETCH          — SSRF-vetted HTTP GET via Sentinel/web_fetch
  3. STATIC_EXTRACTION   — Static HTML text extraction (no browser launch)
  4. JS_RENDERING        — Controlled read-only Chromium JS render (policy-gated)
  5. INTERACTIVE_BROWSER — Stateful Playwright session for interactive actions

Boundary note:
  - CAMP-A owns Runtime tool selection & `domain/tools.py` Registry contract.
  - CAMP-D owns this Web Executor orchestration implementation and Browser Action Engine.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from aiagent_browser.contracts import (
    BrowserError,
    BrowserNetworkPolicy,
    EscalationDecision,
    WebTier,
)

from .web_fetch import extract_readable_text

_SPA_ROOT_RE = re.compile(
    r"""<(?:div|main|section)\b[^>]*\b(?:id|class)=["'](?:root|app|__next|__nuxt|svelte|mount|spa-root)["'][^>]*>|"""
    r"""<app-root\b""",
    re.IGNORECASE,
)
_SCRIPT_TAG_RE = re.compile(r"<script\b", re.IGNORECASE)
_NOSCRIPT_JS_RE = re.compile(
    r"<noscript\b[^>]*>.*?(?:enable\s+javascript|javascript\s+(?:is\s+)?required|"
    r"requires?\s+javascript|turn\s+on\s+javascript|need\s+javascript).*?</noscript>",
    re.IGNORECASE | re.DOTALL,
)
_HYDRATION_PLACEHOLDER_RE = re.compile(
    r"^(?:loading(?:\.{0,3})?|please\s+wait(?:\.{0,3})?|initializing(?:\.{0,3})?|booting(?:\.{0,3})?)$",
    re.IGNORECASE,
)

SearchCallback = Callable[[str], Awaitable[list[dict[str, Any]]]]
HttpFetchCallback = Callable[[str], Awaitable[tuple[int, bytes, str, bool]]]
JsRenderCallback = Callable[[str, BrowserNetworkPolicy], Awaitable[tuple[str, str | None, bool]]]


def detect_js_required_signals(
    html: str,
    extracted_text: str,
    *,
    min_text_chars: int = 80,
) -> tuple[str, ...]:
    """Deterministically detect SPA/hydration-only shells that require JS rendering."""
    signals: list[str] = []
    text_clean = " ".join(extracted_text.split())
    has_script = bool(_SCRIPT_TAG_RE.search(html))

    if _NOSCRIPT_JS_RE.search(html):
        signals.append("noscript_js_required")
    if has_script and _SPA_ROOT_RE.search(html) and len(text_clean) < min_text_chars:
        signals.append("spa_root_shell")
    if has_script and len(text_clean) < 40:
        signals.append("empty_body_with_scripts")
    if has_script and text_clean and _HYDRATION_PLACEHOLDER_RE.match(text_clean):
        signals.append("hydration_placeholder")
    return tuple(signals)


@dataclass(frozen=True, slots=True)
class OrchestrationResult:
    """Result of executing the R5 Search / HTTP / Static / JS / Interactive escalation ladder."""

    decision: EscalationDecision
    url: str | None
    text: str
    html: str | None = None
    search_results: tuple[dict[str, Any], ...] = ()
    status_code: int | None = None
    truncated: bool = False


class WebOrchestrator:
    """Deterministic escalation controller starting at lightweight tiers before Chromium."""

    def __init__(
        self,
        *,
        network_policy: BrowserNetworkPolicy | None = None,
        search_fn: SearchCallback | None = None,
        http_fetch_fn: HttpFetchCallback | None = None,
        js_render_fn: JsRenderCallback | None = None,
        min_static_text_chars: int = 80,
    ) -> None:
        self._network_policy = network_policy if network_policy is not None else BrowserNetworkPolicy()
        self._search_fn = search_fn
        self._http_fetch_fn = http_fetch_fn
        self._js_render_fn = js_render_fn
        self._min_static_text_chars = max(16, int(min_static_text_chars))

    @property
    def network_policy(self) -> BrowserNetworkPolicy:
        return self._network_policy

    def decide_initial_tier(
        self,
        *,
        query: str | None = None,
        url: str | None = None,
        interactive_action: str | None = None,
        require_js: bool = False,
        network_policy: BrowserNetworkPolicy | None = None,
    ) -> EscalationDecision:
        """Select the lightest valid starting tier without launching Chromium unnecessarily."""
        policy = network_policy if network_policy is not None else self._network_policy
        if interactive_action:
            return EscalationDecision(
                selected_tier=WebTier.INTERACTIVE_BROWSER,
                attempted_tiers=(WebTier.INTERACTIVE_BROWSER,),
                escalated=True,
                reason=f"interactive_action_requested:{interactive_action}",
                allow_js=bool(url and policy.is_js_allowed_for_url(url)),
            )
        if query and not url:
            return EscalationDecision(
                selected_tier=WebTier.SEARCH_API,
                attempted_tiers=(WebTier.SEARCH_API,),
                escalated=False,
                reason="query_discovery_without_url",
                allow_js=False,
            )
        if not url:
            raise BrowserError("INVALID_ORCHESTRATION_REQUEST")
        if require_js:
            if not policy.is_js_allowed_for_url(url):
                raise BrowserError("JS_POLICY_DENIED")
            return EscalationDecision(
                selected_tier=WebTier.JS_RENDERING,
                attempted_tiers=(WebTier.JS_RENDERING,),
                escalated=True,
                reason="explicit_js_render_requested",
                allow_js=True,
            )
        return EscalationDecision(
            selected_tier=WebTier.HTTP_FETCH,
            attempted_tiers=(WebTier.HTTP_FETCH,),
            escalated=False,
            reason="lightweight_http_first",
            allow_js=False,
        )

    def evaluate_static_response(
        self,
        url: str,
        html: str,
        *,
        extracted_text: str | None = None,
        network_policy: BrowserNetworkPolicy | None = None,
    ) -> EscalationDecision:
        """Inspect static HTML extraction and decide whether to stay static or escalate to JS rendering."""
        policy = network_policy if network_policy is not None else self._network_policy
        text = (
            extracted_text
            if extracted_text is not None
            else extract_readable_text(html.encode("utf-8", "replace"), "text/html")
        )
        signals = detect_js_required_signals(html, text, min_text_chars=self._min_static_text_chars)
        if not signals:
            return EscalationDecision(
                selected_tier=WebTier.STATIC_EXTRACTION,
                attempted_tiers=(WebTier.HTTP_FETCH, WebTier.STATIC_EXTRACTION),
                escalated=False,
                reason="static_extraction_sufficient",
                js_required_signals=(),
                allow_js=False,
            )
        if policy.is_js_allowed_for_url(url):
            return EscalationDecision(
                selected_tier=WebTier.JS_RENDERING,
                attempted_tiers=(WebTier.HTTP_FETCH, WebTier.STATIC_EXTRACTION, WebTier.JS_RENDERING),
                escalated=True,
                reason="spa_or_hydration_shell_detected",
                js_required_signals=signals,
                allow_js=True,
            )
        return EscalationDecision(
            selected_tier=WebTier.STATIC_EXTRACTION,
            attempted_tiers=(WebTier.HTTP_FETCH, WebTier.STATIC_EXTRACTION),
            escalated=False,
            reason="js_required_but_denied_by_policy",
            js_required_signals=signals,
            allow_js=False,
        )

    async def orchestrate(
        self,
        *,
        query: str | None = None,
        url: str | None = None,
        interactive_action: str | None = None,
        require_js: bool = False,
        network_policy: BrowserNetworkPolicy | None = None,
    ) -> OrchestrationResult:
        """Run the escalation ladder from the lightest applicable tier."""
        policy = network_policy if network_policy is not None else self._network_policy
        initial = self.decide_initial_tier(
            query=query,
            url=url,
            interactive_action=interactive_action,
            require_js=require_js,
            network_policy=policy,
        )

        if initial.selected_tier is WebTier.INTERACTIVE_BROWSER:
            return OrchestrationResult(decision=initial, url=url, text="")

        if initial.selected_tier is WebTier.SEARCH_API:
            assert query is not None
            results = tuple(await self._search_fn(query)) if self._search_fn is not None else ()
            return OrchestrationResult(decision=initial, url=None, text="", search_results=results)

        assert url is not None
        if initial.selected_tier is WebTier.JS_RENDERING:
            if self._js_render_fn is None:
                raise BrowserError("JS_RENDERER_UNAVAILABLE")
            rendered_text, rendered_html, truncated = await self._js_render_fn(url, policy)
            return OrchestrationResult(
                decision=initial,
                url=url,
                text=rendered_text,
                html=rendered_html,
                status_code=200,
                truncated=truncated,
            )

        # Tier 2: HTTP_FETCH -> Tier 3: STATIC_EXTRACTION
        if self._http_fetch_fn is None:
            raise BrowserError("HTTP_FETCH_UNAVAILABLE")
        status_code, raw_bytes, content_type, truncated = await self._http_fetch_fn(url)
        extracted_text = extract_readable_text(raw_bytes, content_type)
        ct = content_type.split(";", 1)[0].strip().lower()
        if ct not in ("text/html", "application/xhtml+xml"):
            decision = EscalationDecision(
                selected_tier=WebTier.STATIC_EXTRACTION,
                attempted_tiers=(WebTier.HTTP_FETCH, WebTier.STATIC_EXTRACTION),
                escalated=False,
                reason="non_html_static_content",
                allow_js=False,
            )
            return OrchestrationResult(
                decision=decision,
                url=url,
                text=extracted_text,
                html=None,
                status_code=status_code,
                truncated=truncated,
            )

        raw_html = raw_bytes.decode("utf-8", "replace")
        decision = self.evaluate_static_response(
            url,
            raw_html,
            extracted_text=extracted_text,
            network_policy=policy,
        )
        if decision.selected_tier is WebTier.JS_RENDERING and self._js_render_fn is not None:
            rendered_text, rendered_html, js_truncated = await self._js_render_fn(url, policy)
            return OrchestrationResult(
                decision=decision,
                url=url,
                text=rendered_text,
                html=rendered_html,
                status_code=status_code,
                truncated=js_truncated,
            )
        return OrchestrationResult(
            decision=decision,
            url=url,
            text=extracted_text,
            html=raw_html,
            status_code=status_code,
            truncated=truncated,
        )
