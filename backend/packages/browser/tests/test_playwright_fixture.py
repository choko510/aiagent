"""Camoufox browser worker unit tests and optional real-browser fixture tests."""

from __future__ import annotations

import asyncio
import os
import stat
import sys
import types
from pathlib import Path
from typing import Any

import pytest
from aiagent_browser import BrowserError, BrowserTarget, FormInput, PlaywrightBrowserWorker
from aiagent_browser.worker import _resolve_camoufox_executable


def _require_browser_env() -> bool:
    return os.environ.get("AIAGENT_REQUIRE_BROWSER") == "1" or os.environ.get("AIAGENT_REQUIRE_CHROMIUM") == "1"


def _make_exec(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def test_resolve_camoufox_executable_prefers_executable_and_natural_newest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    non_exec = tmp_path / "camoucat" / "999.0" / "camoucat-bin"
    non_exec.parent.mkdir(parents=True)
    non_exec.write_text("not executable", encoding="utf-8")
    non_exec.chmod(0o644)

    older = _make_exec(tmp_path / "camoucat" / "99.0-beta.1" / "camoucat-bin")
    newer = _make_exec(tmp_path / "camoucat" / "159.0-beta.48" / "camoucat-bin")

    assert _resolve_camoufox_executable(str(older)) == str(older)
    assert _resolve_camoufox_executable(str(non_exec)) is None
    assert _resolve_camoufox_executable(str(tmp_path / "missing-bin")) is None

    monkeypatch.setenv("CAMOUCAT_INSTALL_ROOT", str(tmp_path))
    monkeypatch.delenv("AIAGENT_CAMOUFOX_EXECUTABLE", raising=False)
    monkeypatch.delenv("CAMOUCAT_EXECUTABLE_PATH", raising=False)
    monkeypatch.delenv("CAMOUFOX_EXECUTABLE_PATH", raising=False)
    # Natural version sort selects 159.0 over 99.0 and skips non-executable 999.0
    assert _resolve_camoufox_executable(None) == str(newer)


@pytest.mark.asyncio
async def test_worker_fails_closed_when_explicit_camoufox_binary_missing(tmp_path: Path) -> None:
    worker = PlaywrightBrowserWorker(executable_path=str(tmp_path / "nonexistent-camoucat-bin"))
    try:
        with pytest.raises(BrowserError, match="BROWSER_START_BLOCKED"):
            await worker.start("session-missing")
    finally:
        await worker.shutdown()


@pytest.mark.asyncio
async def test_worker_passes_hardened_camoufox_launch_kwargs_and_cleans_up_on_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_bin = _make_exec(tmp_path / "camoucat-bin")
    monkeypatch.setenv("MOZ_DISABLE_CONTENT_SANDBOX", "1")
    captured: dict[str, Any] = {}
    stopped = {"pw": False, "browser": False}

    class _FakeBrowser:
        def is_connected(self) -> bool:
            return True

        async def close(self) -> None:
            stopped["browser"] = True

    class _FakePlaywright:
        async def stop(self) -> None:
            stopped["pw"] = True

    class _FakePwCtx:
        async def start(self) -> _FakePlaywright:
            return _FakePlaywright()

    async def _fake_async_new_browser(pw: Any, **kwargs: Any) -> _FakeBrowser:
        captured["pw"] = pw
        captured["kwargs"] = kwargs
        return _FakeBrowser()

    import camoucat.async_api as camoucat_async  # type: ignore[import-untyped]
    import playwright.async_api as pw_async

    monkeypatch.setattr(pw_async, "async_playwright", _FakePwCtx)
    monkeypatch.setattr(camoucat_async, "AsyncNewBrowser", _fake_async_new_browser)

    worker = PlaywrightBrowserWorker(executable_path=str(fake_bin), proxy="http://127.0.0.1:8080")
    try:
        browser = await worker._browser_or_start()
        assert browser.is_connected() is True
        kw = captured["kwargs"]
        assert kw["headless"] is True
        assert kw["executable_path"] == str(fake_bin)
        assert kw["telemetry"] is False
        assert kw["geoip"] is False
        assert kw["window"] == (1280, 720)
        assert kw["block_webrtc"] is True
        assert kw["firefox_user_prefs"]["browser.cache.disk.enable"] is False
        assert kw["firefox_user_prefs"]["browser.sessionhistory.max_total_viewers"] == 0
        assert kw["proxy"] == {"server": "http://127.0.0.1:8080"}
        assert "MOZ_DISABLE_CONTENT_SANDBOX" not in kw["env"]
    finally:
        await worker.shutdown()
    assert stopped["browser"] is True and stopped["pw"] is True

    # Launch failure cleans up Playwright handle and raises BROWSER_START_BLOCKED
    stopped_err = {"pw": False}

    class _FailPw:
        async def stop(self) -> None:
            stopped_err["pw"] = True

    class _FailPwCtx:
        async def start(self) -> _FailPw:
            return _FailPw()

    async def _boom(pw: Any, **kwargs: Any) -> Any:
        raise RuntimeError("launch boom")

    monkeypatch.setattr(pw_async, "async_playwright", _FailPwCtx)
    monkeypatch.setattr(camoucat_async, "AsyncNewBrowser", _boom)

    worker2 = PlaywrightBrowserWorker(executable_path=str(fake_bin))
    with pytest.raises(BrowserError, match="BROWSER_START_BLOCKED"):
        await worker2._browser_or_start()
    assert stopped_err["pw"] is True


@pytest.mark.asyncio
async def test_camoufox_contexts_and_forbidden_subresources():
    worker = PlaywrightBrowserWorker()
    try:
        try:
            await worker.start("session-A")
        except Exception as exc:
            if getattr(exc, "code", None) == "BROWSER_START_BLOCKED" and not _require_browser_env():
                pytest.skip("NOT_RUN: Camoufox binary/prerequisites unavailable")
            raise
        await worker.start("session-B")
        await worker.render("session-A", "<h1>A</h1><input type='password' value='SECRET-A'>")
        await worker.render("session-B", "<h1>B</h1><img src='http://169.254.169.254/latest/meta-data/'>")
        assert await worker.observe("session-A") == "A"
        assert await worker.observe("session-B") == "B"
        await worker.close("session-A")
        assert await worker.observe("session-B") == "B"
    finally:
        await worker.shutdown()


@pytest.mark.asyncio
async def test_camoufox_strict_click_submit_and_ambiguity_guards():
    worker = PlaywrightBrowserWorker()
    try:
        try:
            await worker.start("session-action")
        except Exception as exc:
            if getattr(exc, "code", None) == "BROWSER_START_BLOCKED" and not _require_browser_env():
                pytest.skip("NOT_RUN: Camoufox binary/prerequisites unavailable")
            raise
        await worker.render(
            "session-action",
            "<details><summary data-testid='toggle'>Show Info</summary><p>Revealed Text</p></details>"
            "<label for='note'>Order Note</label><input id='note' type='text' value=''>"
            "<button data-testid='dup'>Same</button><button data-testid='dup'>Same</button>"
            "<button data-testid='hidden' style='display:none'>Hidden</button>"
            "<form action='#submitted' method='get'><button data-testid='send' type='submit'>Confirm</button></form>",
        )
        with pytest.raises(BrowserError, match="TARGET_NOT_FOUND"):
            await worker.click("session-action", BrowserTarget("test_id", "missing"))
        with pytest.raises(BrowserError, match="TARGET_AMBIGUOUS"):
            await worker.click("session-action", BrowserTarget("test_id", "dup"))
        with pytest.raises(BrowserError, match="TARGET_NOT_INTERACTABLE"):
            await worker.click("session-action", BrowserTarget("test_id", "hidden"))

        status = await worker.click("session-action", BrowserTarget("test_id", "toggle"))
        assert status == "OK"
        assert "Revealed Text" in await worker.observe("session-action")

        sub_status = await worker.submit(
            "session-action",
            BrowserTarget("test_id", "send"),
            inputs=(FormInput(BrowserTarget("label", "Order Note"), "qty=2"),),
        )
        assert sub_status == "OK"

        await worker.render(
            "session-action",
            "<form data-auth-wall='true'><input type='password'><button data-testid='go'>Login</button></form>",
        )
        assert await worker.click("session-action", BrowserTarget("test_id", "go")) == "NEEDS_LOGIN"
    finally:
        await worker.shutdown()


@pytest.mark.asyncio
async def test_parallel_sessions_do_not_serialize_on_slow_navigation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Two sessions must enter page.goto concurrently without blocking each other on a global lock."""
    from aiagent_browser.contracts import BrowserNetworkPolicy

    fake_bin = tmp_path / "camoucat-bin"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_bin.chmod(0o755)

    entered: set[str] = set()
    both_entered = asyncio.Event()

    class _FakeResp:
        status = 200

        def __init__(self) -> None:
            self.headers: dict[str, str] = {}

    class _FakeLocator:
        async def count(self) -> int:
            return 0

    class _FakePage:
        def __init__(self) -> None:
            self.url = "about:blank"

        def is_closed(self) -> bool:
            return False

        def locator(self, _sel: str) -> _FakeLocator:
            return _FakeLocator()

        async def goto(self, url: str, **_kwargs: Any) -> _FakeResp:
            self.url = url
            entered.add(url)
            if len(entered) >= 2:
                both_entered.set()
            # Would deadlock if worker serialized sessions under a single global lock.
            await asyncio.wait_for(both_entered.wait(), timeout=2.0)
            return _FakeResp()

    class _FakeContext:
        async def route(self, _pattern: str, _handler: Any) -> None:
            return None

        async def unroute(self, _pattern: str) -> None:
            return None

        async def new_page(self) -> _FakePage:
            return _FakePage()

        async def close(self) -> None:
            return None

    class _FakeBrowser:
        def __init__(self) -> None:
            self.connected = True

        def is_connected(self) -> bool:
            return self.connected

        async def new_context(self, **_kwargs: Any) -> _FakeContext:
            return _FakeContext()

        async def close(self) -> None:
            self.connected = False

    class _FakePlaywright:
        async def stop(self) -> None:
            return None

    class _FakePlaywrightStarter:
        async def start(self) -> _FakePlaywright:
            return _FakePlaywright()

    async def fake_async_new_browser(_pw: Any, **_kwargs: Any) -> _FakeBrowser:
        return _FakeBrowser()

    monkeypatch.setattr("playwright.async_api.async_playwright", _FakePlaywrightStarter)
    fake_camoucat = types.ModuleType("camoucat")
    fake_async_api = types.ModuleType("camoucat.async_api")
    fake_async_api.AsyncNewBrowser = fake_async_new_browser  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "camoucat", fake_camoucat)
    monkeypatch.setitem(sys.modules, "camoucat.async_api", fake_async_api)

    policy = BrowserNetworkPolicy(allowed_hosts=frozenset({"example.com"}), allow_https=True)
    worker = PlaywrightBrowserWorker(executable_path=str(fake_bin), idle_grace_s=0.0)
    try:
        await asyncio.gather(
            worker.start("s1", network_policy=policy),
            worker.start("s2", network_policy=policy),
        )
        r1, r2 = await asyncio.gather(
            worker.navigate_live("s1", "https://example.com/a"),
            worker.navigate_live("s2", "https://example.com/b"),
        )
        assert r1 == "OK"
        assert r2 == "OK"
        assert both_entered.is_set()
    finally:
        await worker.shutdown()


@pytest.mark.asyncio
async def test_warm_idle_grace_and_periodic_recycle(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Browser stays warm during idle_grace_s, shuts down after grace, and recycles after N sessions."""
    fake_bin = tmp_path / "camoucat-bin"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_bin.chmod(0o755)

    launches = 0
    closes = 0

    class _FakePage:
        def is_closed(self) -> bool:
            return False

    class _FakeContext:
        async def route(self, _pattern: str, _handler: Any) -> None:
            return None

        async def unroute(self, _pattern: str) -> None:
            return None

        async def new_page(self) -> _FakePage:
            return _FakePage()

        async def close(self) -> None:
            return None

    class _FakeBrowser:
        def __init__(self) -> None:
            self.connected = True

        def is_connected(self) -> bool:
            return self.connected

        async def new_context(self, **_kwargs: Any) -> _FakeContext:
            return _FakeContext()

        async def close(self) -> None:
            nonlocal closes
            if self.connected:
                self.connected = False
                closes += 1

    class _FakePlaywright:
        async def stop(self) -> None:
            return None

    class _FakePlaywrightStarter:
        async def start(self) -> _FakePlaywright:
            return _FakePlaywright()

    async def fake_async_new_browser(_pw: Any, **_kwargs: Any) -> _FakeBrowser:
        nonlocal launches
        launches += 1
        return _FakeBrowser()

    monkeypatch.setattr("playwright.async_api.async_playwright", _FakePlaywrightStarter)
    fake_camoucat = types.ModuleType("camoucat")
    fake_async_api = types.ModuleType("camoucat.async_api")
    fake_async_api.AsyncNewBrowser = fake_async_new_browser  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "camoucat", fake_camoucat)
    monkeypatch.setitem(sys.modules, "camoucat.async_api", fake_async_api)

    worker = PlaywrightBrowserWorker(
        executable_path=str(fake_bin),
        idle_grace_s=60.0,
        recycle_after_sessions=2,
    )
    try:
        # 1) Session 1 closes -> browser stays warm during grace window.
        await worker.start("s1")
        await worker.close("s1")
        assert launches == 1
        assert closes == 0
        assert worker.lifecycle_status()["browserProcessRunning"] is True

        # 2) Session 2 reuses the warm browser, and closing it hits recycle_after_sessions=2 -> recycles immediately.
        await worker.start("s2")
        assert launches == 1
        await worker.close("s2")
        assert closes == 1
        assert worker.lifecycle_status()["browserProcessRunning"] is False

        # 3) Fresh launch stays warm until idle_grace_s elapses in reap_idle_sessions.
        await worker.start("s3")
        await worker.close("s3")
        assert launches == 2
        assert closes == 1
        assert worker._idle_since is not None
        idle_t0 = worker._idle_since
        await worker.reap_idle_sessions(now=idle_t0 + 30.0)
        assert closes == 1
        await worker.reap_idle_sessions(now=idle_t0 + 61.0)
        assert closes == 2
    finally:
        await worker.shutdown()


@pytest.mark.asyncio
async def test_heavy_resource_blocking_aborts_image_media_font() -> None:
    """block_heavy_resources=True aborts image/media/font while allowing script/xhr subresources."""
    from aiagent_browser.contracts import BrowserNetworkPolicy

    registered_handler: list[Any] = []

    class _FakeContext:
        async def unroute(self, _pattern: str) -> None:
            return None

        async def route(self, _pattern: str, handler: Any) -> None:
            registered_handler.append(handler)

    class _FakeReq:
        def __init__(self, url: str, resource_type: str) -> None:
            self.url = url
            self.resource_type = resource_type

    class _FakeRoute:
        def __init__(self, url: str, resource_type: str) -> None:
            self.request = _FakeReq(url, resource_type)
            self.aborted: str | None = None
            self.continued = False

        async def abort(self, reason: str) -> None:
            self.aborted = reason

        async def continue_(self) -> None:
            self.continued = True

    worker = PlaywrightBrowserWorker()
    policy = BrowserNetworkPolicy(
        allowed_hosts=frozenset({"example.com"}),
        allow_https=True,
        allow_subresources=True,
        js_policy="session",
        block_heavy_resources=True,
    )
    blocked: list[tuple[str, str]] = []
    await worker._install_egress_filter(_FakeContext(), policy, blocked)  # type: ignore[arg-type]
    handler = registered_handler[0]

    for rtype in ("image", "media", "font"):
        r = _FakeRoute(f"https://example.com/asset.{rtype}", rtype)
        await handler(r)
        assert r.aborted == "blockedbyclient"
        assert r.continued is False

    for rtype in ("script", "xhr", "stylesheet"):
        r = _FakeRoute(f"https://example.com/app.{rtype}", rtype)
        await handler(r)
        assert r.aborted is None
        assert r.continued is True


@pytest.mark.asyncio
async def test_start_cancellation_and_concurrent_close_leave_no_zombie_or_leak(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Cancelling or closing during in-flight start() must not leak _starting_sessions/_lifecycle or create zombies."""
    fake_bin = _make_exec(tmp_path / "camoucat-bin")
    entered_new_ctx = asyncio.Event()
    release_new_ctx = asyncio.Event()
    closed_contexts = 0

    class _FakePage:
        def is_closed(self) -> bool:
            return False

    class _FakeContext:
        async def route(self, _pattern: str, _handler: Any) -> None:
            return None

        async def unroute(self, _pattern: str) -> None:
            return None

        async def new_page(self) -> _FakePage:
            return _FakePage()

        async def close(self) -> None:
            nonlocal closed_contexts
            closed_contexts += 1

    class _FakeBrowser:
        def __init__(self) -> None:
            self.connected = True

        def is_connected(self) -> bool:
            return self.connected

        async def new_context(self, **_kwargs: Any) -> _FakeContext:
            entered_new_ctx.set()
            await release_new_ctx.wait()
            return _FakeContext()

        async def close(self) -> None:
            self.connected = False

    class _FakePlaywright:
        async def stop(self) -> None:
            return None

    class _FakePlaywrightStarter:
        async def start(self) -> _FakePlaywright:
            return _FakePlaywright()

    async def fake_async_new_browser(_pw: Any, **_kwargs: Any) -> _FakeBrowser:
        return _FakeBrowser()

    monkeypatch.setattr("playwright.async_api.async_playwright", _FakePlaywrightStarter)
    fake_camoucat = types.ModuleType("camoucat")
    fake_async_api = types.ModuleType("camoucat.async_api")
    fake_async_api.AsyncNewBrowser = fake_async_new_browser  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "camoucat", fake_camoucat)
    monkeypatch.setitem(sys.modules, "camoucat.async_api", fake_async_api)

    worker = PlaywrightBrowserWorker(executable_path=str(fake_bin), idle_grace_s=0.0)
    try:
        # 1) Same session_id concurrent start -> DUPLICATE_SESSION; then cancel -> clean rollback.
        t1 = asyncio.create_task(worker.start("dup-s"))
        await entered_new_ctx.wait()
        with pytest.raises(BrowserError, match="DUPLICATE_SESSION"):
            await worker.start("dup-s")
        t1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t1
        assert "dup-s" not in worker._starting_sessions
        assert "dup-s" not in worker._pages
        assert worker.lifecycle_status()["activeChromiumSessions"] == 0

        # 2) Concurrent close() while start() is in new_context() -> start() aborts cleanly, no zombie session.
        entered_new_ctx.clear()
        release_new_ctx.clear()
        t2 = asyncio.create_task(worker.start("race-s"))
        await entered_new_ctx.wait()
        await worker.close("race-s")
        release_new_ctx.set()
        with pytest.raises(BrowserError, match="BROWSER_CRASHED"):
            await t2
        assert "race-s" not in worker._pages
        assert "race-s" not in worker._starting_sessions
        assert worker.lifecycle_status()["activeChromiumSessions"] == 0
        assert closed_contexts >= 1
    finally:
        await worker.shutdown()


@pytest.mark.asyncio
async def test_heavy_resource_blocking_preserves_egress_audit_and_ssrf_precedence() -> None:
    """SSRF URLs are still audited as private_ip_blocked, optimization blocks do not pollute egress audit log."""
    from aiagent_browser.contracts import BrowserNetworkPolicy

    registered_handler: list[Any] = []

    class _FakeContext:
        async def unroute(self, _pattern: str) -> None:
            return None

        async def route(self, _pattern: str, handler: Any) -> None:
            registered_handler.append(handler)

    class _FakeReq:
        def __init__(self, url: str, resource_type: str) -> None:
            self.url = url
            self.resource_type = resource_type

    class _FakeRoute:
        def __init__(self, url: str, resource_type: str) -> None:
            self.request = _FakeReq(url, resource_type)
            self.aborted: str | None = None
            self.continued = False

        async def abort(self, reason: str) -> None:
            self.aborted = reason

        async def continue_(self) -> None:
            self.continued = True

    worker = PlaywrightBrowserWorker()

    # 1) Case-insensitive blocked_resource_types + SSRF precedence + clean egress audit log.
    policy = BrowserNetworkPolicy(
        allowed_hosts=frozenset({"example.com"}),
        allow_https=True,
        allow_http=True,
        allow_subresources=True,
        js_policy="session",
        block_heavy_resources=False,
        blocked_resource_types=frozenset({"Image", " FONT "}),
    )
    assert policy.blocked_resource_types == frozenset({"image", "font"})

    blocked: list[tuple[str, str]] = []
    heavy_counts: dict[str, int] = {}
    block_seq = [0]
    doc_seq = [0]
    await worker._install_egress_filter(
        _FakeContext(),  # type: ignore[arg-type]
        policy,
        blocked,
        heavy_counts=heavy_counts,
        block_seq=block_seq,
        doc_seq=doc_seq,
    )
    handler = registered_handler[-1]

    # Allowed host image/font are aborted as optimization without polluting security audit log.
    r_img = _FakeRoute("https://example.com/a.png", "image")
    await handler(r_img)
    assert r_img.aborted == "blockedbyclient"
    assert blocked == []
    assert block_seq[0] == 0
    assert heavy_counts == {"image": 1}

    # SSRF attempt disguised as an image MUST still be recorded as private_ip_blocked.
    r_ssrf = _FakeRoute("http://169.254.169.254/latest/meta-data", "image")
    await handler(r_ssrf)
    assert r_ssrf.aborted == "blockedbyclient"
    assert blocked == [("private_ip_blocked", "image")]
    assert block_seq[0] == 1

    # Default policy (block_heavy_resources=False, empty blocked_resource_types) allows image/media/font.
    open_policy = BrowserNetworkPolicy(
        allowed_hosts=frozenset({"example.com"}),
        allow_https=True,
        allow_subresources=True,
        js_policy="session",
    )
    await worker._install_egress_filter(_FakeContext(), open_policy, [])  # type: ignore[arg-type]
    open_handler = registered_handler[-1]
    for rtype in ("image", "media", "font"):
        r = _FakeRoute(f"https://example.com/ok.{rtype}", rtype)
        await open_handler(r)
        assert r.continued is True
        assert r.aborted is None


def test_split_storage_state_for_firefox_separates_host_only_and_single_label_cookies() -> None:
    from aiagent_browser.worker import _split_storage_state_for_firefox

    state = {
        "cookies": [
            {"name": "h_only", "value": "hv", "domain": "example.test", "path": "/", "secure": True, "httpOnly": False},
            {"name": "d_sub", "value": "dv", "domain": ".example.test", "path": "/", "secure": True, "httpOnly": False},
            {"name": "portal_sid", "value": "42", "domain": "portal", "path": "/", "secure": False, "httpOnly": True},
            {"name": "expired", "value": "old", "domain": "example.test", "path": "/", "expires": 1.0},
        ],
        "origins": [],
    }
    cleaned, host_only = _split_storage_state_for_firefox(state)
    assert [c["name"] for c in cleaned["cookies"]] == ["d_sub"]
    assert [c["name"] for c in host_only] == ["h_only", "portal_sid"]
    assert host_only[0]["url"] == "https://example.test/"
    assert "domain" not in host_only[0]
    assert host_only[1]["url"] == "http://portal/"
    assert host_only[1]["httpOnly"] is True


def test_add_cookies_with_fallback_preserves_single_label_host_cookies() -> None:
    import asyncio

    from aiagent_browser.worker import (
        _add_cookies_with_fallback,
        _matching_fallback_cookies,
        _split_storage_state_for_firefox,
    )

    class _FirefoxLikeContext:
        def __init__(self) -> None:
            self.added: list[dict] = []

        async def add_cookies(self, cookies: list[dict]) -> None:
            for c in cookies:
                url = str(c.get("url") or "")
                if "://portal/" in url:
                    raise RuntimeError("Protocol error (Browser.setCookies): NS_ERROR_ILLEGAL_VALUE")
            self.added.extend(cookies)

    state = {
        "cookies": [
            {
                "name": "ok_cookie",
                "value": "1",
                "domain": "example.test",
                "path": "/",
                "secure": True,
                "httpOnly": False,
            },
            {
                "name": "sid",
                "value": "compose-cookie-42",
                "domain": "portal",
                "path": "/",
                "secure": False,
                "httpOnly": True,
            },
        ],
        "origins": [],
    }
    _, host_only = _split_storage_state_for_firefox(state)
    ctx = _FirefoxLikeContext()
    fallback: list[dict] = []
    asyncio.run(_add_cookies_with_fallback(ctx, host_only, fallback))

    assert [c["name"] for c in ctx.added] == ["ok_cookie"]
    assert len(fallback) == 1
    assert fallback[0]["name"] == "sid"
    assert fallback[0]["domain"] == "portal"
    matched = _matching_fallback_cookies(fallback, "http://portal:8099/portal/dashboard")
    assert [(c["name"], c["value"]) for c in matched] == [("sid", "compose-cookie-42")]
    assert _matching_fallback_cookies(fallback, "http://other:8099/portal/dashboard") == []
