"""CAMP-D R6 (Scrapling Evaluation / AdaptiveDomMatcher) & R7 (Lightpanda Experimental CDP) tests."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import stat
import struct
from pathlib import Path
from typing import Any

import pytest
from aiagent_web_extraction.search_and_adapters import (
    AdaptiveDomMatcher,
    AdaptiveElementMatcher,
    JsCompatibilityClass,
    LightpandaExperimentalAdapter,
    LightpandaPinConfig,
    ScraplingAdapter,
    run_dom_extraction_benchmark,
)

# =============================================================================
# R6: AdaptiveDomMatcher & Real Multi-Page DOM Benchmark Tests
# =============================================================================


def test_r6_adaptive_dom_matcher_survives_class_and_nesting_mutations() -> None:
    html_v1 = """
    <html><body>
      <main>
        <div class="card_aa11b">
          <h1 class="title_99x1a" itemprop="name" data-testid="item-title">Noise Cancelling Earbuds</h1>
          <span class="price_33c9f" itemprop="price" data-testid="item-price">¥18,900</span>
          <button class="btn_buy_77a" role="button" aria-label="Buy now">Buy Now</button>
        </div>
      </main>
    </body></html>
    """
    html_v2 = """
    <html><body>
      <section class="new-shell">
        <article class="redesigned-card">
          <div class="header-wrap">
            <h2 class="heading_zz88q" itemprop="name" data-testid="item-title">Noise Cancelling Earbuds</h2>
          </div>
          <div class="price-wrap">
            <strong class="amount_kk44p" itemprop="price" data-testid="item-price">¥19,400</strong>
          </div>
          <div class="actions-wrap">
            <button class="cta_primary_00m" role="button" aria-label="Buy now">Buy Now</button>
          </div>
        </article>
      </section>
    </body></html>
    """

    matcher = AdaptiveElementMatcher()
    assert AdaptiveElementMatcher is AdaptiveDomMatcher

    fp_title = matcher.capture_fingerprint(html_v1, key="title", css_selector="h1.title_99x1a")
    fp_price = matcher.capture_fingerprint(html_v1, key="price", css_selector="span.price_33c9f")
    fp_cta = matcher.capture_fingerprint(html_v1, key="cta", css_selector="button.btn_buy_77a")
    assert fp_title is not None and fp_price is not None and fp_cta is not None

    # Exact match on v1
    r_v1 = matcher.match(html_v1, fp_title)
    assert r_v1.matched is True
    assert r_v1.method == "exact_selector"
    assert r_v1.score == 1.0
    assert r_v1.text == "Noise Cancelling Earbuds"

    # Adaptive match on mutated v2
    r_title = matcher.match(html_v2, fp_title)
    assert r_title.matched is True
    assert r_title.method == "adaptive_fingerprint"
    assert r_title.text == "Noise Cancelling Earbuds"
    assert r_title.score >= 0.7

    r_price = matcher.match(html_v2, fp_price)
    assert r_price.matched is True
    assert r_price.method == "adaptive_fingerprint"
    assert r_price.text == "¥19,400"

    r_cta = matcher.match(html_v2, fp_cta)
    assert r_cta.matched is True
    assert r_cta.method == "adaptive_fingerprint"
    assert r_cta.text == "Buy Now"


def test_r6_adaptive_dom_matcher_rejects_removed_element_no_false_positive() -> None:
    html_v1 = """
    <html><body>
      <div class="summary">
        <span class="coupon-tag" data-testid="coupon-code">SAVE20</span>
      </div>
    </body></html>
    """
    html_v2 = """
    <html><body>
      <div class="summary">
        <p class="footer-note">Standard shipping applies.</p>
      </div>
    </body></html>
    """
    matcher = AdaptiveDomMatcher()
    fp = matcher.capture_fingerprint(html_v1, key="coupon", css_selector="span.coupon-tag")
    assert fp is not None

    res = matcher.match(html_v2, fp)
    assert res.matched is False
    assert res.method == "no_match"
    assert res.text is None


def test_r6_real_dom_extraction_benchmark_metrics_and_deprecation() -> None:
    metrics = ScraplingAdapter.evaluate_on_dom_fixtures(iterations=50)
    print("BENCHMARK_METRICS:", json.dumps(metrics.__dict__, ensure_ascii=False))
    assert metrics.cases_evaluated == 3
    assert metrics.total_fields == 10
    assert metrics.static_v1_matched == 11
    assert metrics.static_v2_matched == 0  # All static CSS selectors break on v2 mutations
    assert metrics.adaptive_v2_matched == 10  # 100% adaptive recovery on v2 mutations
    assert metrics.false_positives_on_absent == 0
    assert metrics.static_avg_ms_per_suite > 0.0
    assert metrics.adaptive_avg_ms_per_suite > 0.0
    assert metrics.adaptive_peak_kib > 0.0
    assert metrics.recommend_scrapling_adoption is False

    # Direct function entry point matches
    metrics2 = run_dom_extraction_benchmark(iterations=5)
    assert metrics2.adaptive_v2_matched == metrics2.total_fields

    # Legacy arithmetic stub emits DeprecationWarning
    with pytest.warns(DeprecationWarning, match="deprecated"):
        legacy = ScraplingAdapter.compare_with_baseline(
            baseline_fields=10, adapter_fields=10, baseline_ms=50.0, adapter_ms=45.0
        )
    assert legacy.recommend_adoption is False


# =============================================================================
# R7: Local Mock CDP HTTP + RFC 6455 WebSocket Server for Lightpanda Tests
# =============================================================================

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class _MockLightpandaCdpServer:
    """In-process loopback HTTP (/json/version) + RFC 6455 WebSocket CDP server."""

    def __init__(
        self,
        *,
        html: str = "<html><head><title>Lightpanda Page</title></head><body><h1>Hello</h1></body></html>",
        title: str = "Lightpanda Page",
        js_error: str | None = None,
        eval_exception: bool = False,
        disconnect_on_navigate: bool = False,
        delay_s: float = 0.0,
        iframe_count: int = 0,
        has_shadow_dom: bool = False,
    ) -> None:
        self.html = html
        self.title = title
        self.js_error = js_error
        self.eval_exception = eval_exception
        self.disconnect_on_navigate = disconnect_on_navigate
        self.delay_s = delay_s
        self.iframe_count = iframe_count
        self.has_shadow_dom = has_shadow_dom
        self.calls: list[str] = []
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0

    @property
    def http_endpoint(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    async def __aenter__(self) -> _MockLightpandaCdpServer:
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self

    async def __aexit__(self, *args: object) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    @staticmethod
    def _encode_ws_text(text: str) -> bytes:
        data = text.encode("utf-8")
        hdr = bytearray([0x81])
        length = len(data)
        if length < 126:
            hdr.append(length)
        elif length < 65536:
            hdr.append(126)
            hdr.extend(struct.pack("!H", length))
        else:
            hdr.append(127)
            hdr.extend(struct.pack("!Q", length))
        return bytes(hdr) + data

    async def _read_ws_frame(self, reader: asyncio.StreamReader) -> str | None:
        try:
            head = await reader.readexactly(2)
        except asyncio.IncompleteReadError:
            return None
        opcode = head[0] & 0x0F
        masked = bool(head[1] & 0x80)
        length = head[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await reader.readexactly(8))[0]
        mask_key = await reader.readexactly(4) if masked else b""
        data = await reader.readexactly(length) if length else b""
        if masked:
            data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
        if opcode == 0x8:
            return None
        return data.decode("utf-8", errors="replace")

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_hdr = await reader.readuntil(b"\r\n\r\n")
            text = raw_hdr.decode("iso-8859-1", errors="replace")
            lines = text.split("\r\n")
            req_line = lines[0]
            path = req_line.split(" ")[1] if len(req_line.split(" ")) >= 2 else "/"
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if path == "/json/version":
                body = json.dumps(
                    {
                        "Browser": "Lightpanda/1.0.7",
                        "Protocol-Version": "1.3",
                        "webSocketDebuggerUrl": f"ws://127.0.0.1:{self.port}/devtools/browser/test",
                    }
                ).encode("utf-8")
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
                writer.write(resp)
                await writer.drain()
                return

            if headers.get("upgrade", "").lower() == "websocket":
                ws_key = headers["sec-websocket-key"]
                accept = base64.b64encode(
                    hashlib.sha1((ws_key + _WS_GUID).encode("ascii"), usedforsecurity=False).digest()
                ).decode("ascii")
                writer.write(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                )
                await writer.drain()

                while True:
                    msg_text = await self._read_ws_frame(reader)
                    if msg_text is None:
                        break
                    req = json.loads(msg_text)
                    call_id = req["id"]
                    method = req["method"]
                    self.calls.append(method)
                    if self.delay_s > 0:
                        await asyncio.sleep(self.delay_s)

                    if method == "Page.navigate":
                        if self.disconnect_on_navigate:
                            break
                        reply: dict[str, Any] = {"id": call_id, "result": {"frameId": "main-frame"}}
                    elif method == "DOM.getDocument":
                        reply = {"id": call_id, "result": {"root": {"nodeId": 1, "nodeName": "#document"}}}
                    elif method == "Runtime.evaluate":
                        if self.eval_exception:
                            reply = {
                                "id": call_id,
                                "result": {"exceptionDetails": {"text": "ReferenceError: Proxy unsupported"}},
                            }
                        else:
                            val = json.dumps(
                                {
                                    "html": self.html,
                                    "title": self.title,
                                    "hasShadowDom": self.has_shadow_dom,
                                    "iframeCount": self.iframe_count,
                                    "jsError": self.js_error,
                                }
                            )
                            reply = {"id": call_id, "result": {"result": {"type": "string", "value": val}}}
                    else:
                        reply = {"id": call_id, "error": {"code": -32601, "message": "Method not found"}}

                    writer.write(self._encode_ws_text(json.dumps(reply)))
                    await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


def _make_fake_lightpanda_binary(tmp_path: Path, version_text: str = "Lightpanda 1.0.7") -> tuple[str, str]:
    script = tmp_path / "lightpanda"
    script.write_text(f"#!/bin/sh\necho '{version_text}'\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    return str(script), digest


def test_r7_lightpanda_binary_pinning_and_default_disabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIAGENT_EXPERIMENTAL_LIGHTPANDA_ENABLED", raising=False)
    monkeypatch.delenv("AIAGENT_LIGHTPANDA_ENABLED", raising=False)

    bin_path, digest = _make_fake_lightpanda_binary(tmp_path, "Lightpanda 1.0.7")
    pin = LightpandaPinConfig(binary_path=bin_path, expected_version_prefix="1.0.7", expected_sha256=digest)

    # Disabled by default even when valid pinned binary is present (LP-001)
    default_adapter = LightpandaExperimentalAdapter(pin_config=pin)
    assert default_adapter.enabled is False
    assert default_adapter.probe().status == "DISABLED_BY_DEFAULT"

    # Enabled with matching SHA-256 and version -> READY
    ok_adapter = LightpandaExperimentalAdapter(enabled=True, pin_config=pin)
    ver = ok_adapter.verify_binary()
    assert ver.ok is True
    assert ver.version == "Lightpanda 1.0.7"
    assert ver.sha256 == digest
    assert ok_adapter.probe().status == "READY"

    # Tampered SHA-256 -> UNPINNED_BINARY
    bad_sha = LightpandaExperimentalAdapter(
        enabled=True,
        pin_config=LightpandaPinConfig(binary_path=bin_path, expected_sha256="0" * 64),
    )
    assert bad_sha.verify_binary().error_code == "SHA256_MISMATCH"
    assert bad_sha.probe().status == "UNPINNED_BINARY"

    # Version mismatch -> UNPINNED_BINARY
    bad_ver = LightpandaExperimentalAdapter(
        enabled=True,
        pin_config=LightpandaPinConfig(binary_path=bin_path, expected_version_prefix="2.0.0"),
    )
    assert bad_ver.verify_binary().error_code == "VERSION_MISMATCH"
    assert bad_ver.probe().status == "UNPINNED_BINARY"


@pytest.mark.asyncio
async def test_r7_lightpanda_cdp_probe_navigate_and_dom_fetch(tmp_path: Path) -> None:
    bin_path, digest = _make_fake_lightpanda_binary(tmp_path, "Lightpanda 1.0.7")
    adapter = LightpandaExperimentalAdapter(
        enabled=True,
        pin_config=LightpandaPinConfig(
            binary_path=bin_path,
            expected_version_prefix="1.0.7",
            expected_sha256=digest,
            max_session_timeout_s=5.0,
        ),
    )

    async with _MockLightpandaCdpServer() as server:
        probe = await adapter.probe_cdp_endpoint(server.http_endpoint)
        assert probe.ok is True
        assert probe.browser_version == "Lightpanda/1.0.7"
        assert "screenshot_png" in probe.supported_capabilities
        assert "screenshot_jpeg" in probe.unsupported_capabilities
        assert probe.ws_path_redacted is True

        outcome = await adapter.fetch_dom_with_fallback(
            url="https://example.com/product",
            cdp_http_endpoint=server.http_endpoint,
            expected_lease_epoch=3,
            current_lease_epoch=3,
        )
        assert outcome.engine == "lightpanda"
        assert outcome.outcome == "ok"
        assert outcome.title == "Lightpanda Page"
        assert "<h1>Hello</h1>" in (outcome.html or "")
        assert outcome.engine_sha256 == digest
        assert outcome.fallback_triggered is False
        assert outcome.cdp_ws_redacted is True
        assert outcome.js_compatibility == JsCompatibilityClass.COMPATIBLE
        assert server.calls == ["Page.navigate", "DOM.getDocument", "Runtime.evaluate"]


@pytest.mark.asyncio
async def test_r7_lightpanda_chromium_fallback_and_security_guards(tmp_path: Path) -> None:
    bin_path, digest = _make_fake_lightpanda_binary(tmp_path, "Lightpanda 1.0.7")
    pin = LightpandaPinConfig(
        binary_path=bin_path,
        expected_version_prefix="1.0.7",
        expected_sha256=digest,
        max_session_timeout_s=0.3,
    )
    adapter = LightpandaExperimentalAdapter(enabled=True, pin_config=pin)

    fallback_reasons: list[str] = []

    async def _chromium_fb(url: str, reason: str) -> tuple[str, str | None]:
        fallback_reasons.append(reason)
        return f"<html><body>chromium:{url}</body></html>", "Chromium Fallback"

    # 1. JS exception -> Chromium fallback
    async with _MockLightpandaCdpServer(eval_exception=True) as server:
        res_js = await adapter.fetch_dom_with_fallback(
            url="https://example.com/spa",
            cdp_http_endpoint=server.http_endpoint,
            chromium_fallback=_chromium_fb,
        )
        assert res_js.engine == "chromium"
        assert res_js.outcome == "ok"
        assert res_js.fallback_triggered is True
        assert res_js.fallback_reason == "UNSUPPORTED_JS_EXCEPTION"
        assert res_js.js_compatibility == JsCompatibilityClass.UNSUPPORTED_JS_API

    # 2. CDP disconnect mid-navigation -> Chromium fallback
    async with _MockLightpandaCdpServer(disconnect_on_navigate=True) as server:
        res_dc = await adapter.fetch_dom_with_fallback(
            url="https://example.com/flaky",
            cdp_http_endpoint=server.http_endpoint,
            chromium_fallback=_chromium_fb,
        )
        assert res_dc.engine == "chromium"
        assert res_dc.fallback_triggered is True
        assert res_dc.js_compatibility == JsCompatibilityClass.TIMEOUT_OR_DISCONNECT

    # 3. Unsupported JPEG screenshot capability -> Chromium fallback (LP-004)
    res_jpeg = await adapter.fetch_dom_with_fallback(
        url="https://example.com/shot",
        required_capabilities=("navigate", "screenshot_jpeg"),
        chromium_fallback=_chromium_fb,
    )
    assert res_jpeg.engine == "chromium"
    assert res_jpeg.fallback_triggered is True
    assert "screenshot_jpeg" in (res_jpeg.fallback_reason or "")

    # 4. Authenticated session never transfers cookies to Lightpanda -> Chromium fallback (LP-008)
    res_auth = await adapter.fetch_dom_with_fallback(
        url="https://example.com/account",
        allow_authenticated=True,
        chromium_fallback=_chromium_fb,
    )
    assert res_auth.engine == "chromium"
    assert res_auth.fallback_reason == "AUTHENTICATED_SESSION_REQUIRES_CHROMIUM"

    # 5. Private IP target denied (no fallback bypass, LP-007)
    res_ssrf = await adapter.fetch_dom_with_fallback(
        url="http://169.254.169.254/latest/meta-data",
        chromium_fallback=_chromium_fb,
    )
    assert res_ssrf.outcome == "denied"
    assert res_ssrf.error_code == "PRIVATE_IP_EGRESS_DENIED"
    assert res_ssrf.fallback_triggered is False

    # 6. Non-loopback CDP endpoint rejected (LP-002)
    bad_probe = await adapter.probe_cdp_endpoint("http://10.0.0.5:9222")
    assert bad_probe.ok is False
    assert bad_probe.error_code == "NON_LOOPBACK_CDP_FORBIDDEN"

    # 7. Stale lease epoch rejected (LP-006)
    res_stale = await adapter.fetch_dom_with_fallback(
        url="https://example.com/page",
        expected_lease_epoch=1,
        current_lease_epoch=2,
        chromium_fallback=_chromium_fb,
    )
    assert res_stale.outcome == "denied"
    assert res_stale.error_code == "STALE_LEASE_EPOCH"

    # 8. Side-effecting action never auto-falls back (LP-009)
    res_mut = await adapter.fetch_dom_with_fallback(
        url="https://example.com/submit",
        has_side_effects=True,
        chromium_fallback=_chromium_fb,
    )
    assert res_mut.outcome == "uncertain"
    assert res_mut.fallback_triggered is False
    assert res_mut.error_code == "READ_ONLY_ONLY_NO_AUTO_FALLBACK"
