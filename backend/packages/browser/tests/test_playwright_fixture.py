"""Camoufox browser worker unit tests and optional real-browser fixture tests."""

from __future__ import annotations

import os
import stat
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
