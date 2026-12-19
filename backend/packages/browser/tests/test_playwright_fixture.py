"""Optional real Headless Camoufox; if binary is unavailable the test is NOT_RUN, not PASS."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from aiagent_browser import BrowserError, BrowserTarget, FormInput, PlaywrightBrowserWorker
from aiagent_browser.worker import _resolve_camoufox_executable


def _require_browser_env() -> bool:
    return os.environ.get("AIAGENT_REQUIRE_BROWSER") == "1" or os.environ.get("AIAGENT_REQUIRE_CHROMIUM") == "1"


def test_resolve_camoufox_executable_finds_binary_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_bin = tmp_path / "camoucat" / "158.0.1" / "camoucat-bin"
    fake_bin.parent.mkdir(parents=True)
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")

    assert _resolve_camoufox_executable(str(fake_bin)) == str(fake_bin)
    assert _resolve_camoufox_executable(str(tmp_path / "missing-bin")) is None

    monkeypatch.setenv("CAMOUCAT_INSTALL_ROOT", str(tmp_path))
    monkeypatch.delenv("AIAGENT_CAMOUFOX_EXECUTABLE", raising=False)
    monkeypatch.delenv("CAMOUCAT_EXECUTABLE_PATH", raising=False)
    monkeypatch.delenv("CAMOUFOX_EXECUTABLE_PATH", raising=False)
    assert _resolve_camoufox_executable(None) == str(fake_bin)


@pytest.mark.asyncio
async def test_worker_fails_closed_when_explicit_camoufox_binary_missing(tmp_path: Path) -> None:
    worker = PlaywrightBrowserWorker(executable_path=str(tmp_path / "nonexistent-camoucat-bin"))
    try:
        with pytest.raises(BrowserError, match="BROWSER_START_BLOCKED"):
            await worker.start("session-missing")
    finally:
        await worker.shutdown()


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
