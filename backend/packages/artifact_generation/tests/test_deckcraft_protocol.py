"""Tests for gateway-mediated upstream v0.16.0 DeckCraft MCP protocol adapter (CAMP-G R6)."""

from __future__ import annotations

import hashlib
import io
import stat
import sys
import threading
from pathlib import Path
from typing import Any

import pptx
import pytest
from aiagent_artifact_generation.contracts import ArtifactGenError, PptxPlanV1
from aiagent_artifact_generation.deckcraft_protocol import (
    DECKCRAFT_ALLOWED_TOOLS,
    DECKCRAFT_BLOCKED_TOOLS,
    inspect_deckcraft_backend,
    render_deck_via_deckcraft,
    validate_tool_call,
    verify_deckcraft_binary,
)
from aiagent_artifact_generation.renderers import (
    DeckCraftSlotRenderer,
    deck_backend_status,
    render_plan,
)
from aiagent_domain import uuid7
from PIL import Image


def _make_png_bytes(color: tuple[int, int, int] = (30, 90, 180)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (32, 24), color=color).save(buf, format="PNG")
    return buf.getvalue()


def _write_mock_deckcraft_cli(
    tmp_path: Path,
    *,
    name: str = "mock-deckcraft-cli",
    protocol_version: str = "2025-06-18",
    sleep_seconds: float = 0.0,
    env_dump_path: Path | None = None,
) -> tuple[Path, str]:
    """Create an executable stdio JSON-RPC 2.0 mock DeckCraft v0.16.0 CLI and return (path, sha256)."""
    png_hex = _make_png_bytes((20, 120, 60)).hex()
    # Minimal valid PPTX bytes produced once by python-pptx for the mock to write on export.
    prs = pptx.Presentation()
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    tb = slide.shapes.add_textbox(pptx.util.Inches(1), pptx.util.Inches(1), pptx.util.Inches(8), pptx.util.Inches(1))
    tb.text_frame.text = "DeckCraft Mock Slide"
    pptx_buf = io.BytesIO()
    prs.save(pptx_buf)
    pptx_hex = pptx_buf.getvalue().hex()

    script = f"""#!{sys.executable}
import json
import os
import sys
import time
from pathlib import Path

PNG_BYTES = bytes.fromhex({png_hex!r})
PPTX_BYTES = bytes.fromhex({pptx_hex!r})
PDF_BYTES = b"%PDF-1.4\\n1 0 obj<<>>endobj\\ntrailer<<>>\\n%%EOF\\n"
ENV_DUMP = {str(env_dump_path) if env_dump_path is not None else None!r}

if ENV_DUMP:
    Path(ENV_DUMP).write_text(
        json.dumps({{"argv": sys.argv[1:], "env": dict(os.environ)}}),
        encoding="utf-8",
    )

slides = []
title = ""

for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {{}}

    if {sleep_seconds!r} > 0:
        time.sleep({sleep_seconds!r})

    if req_id is None:
        # JSON-RPC notification (e.g. notifications/initialized)
        continue

    if method == "initialize":
        result = {{
            "protocolVersion": {protocol_version!r},
            "capabilities": {{"tools": {{}}}},
            "serverInfo": {{"name": "deckcraft-cli", "version": "0.16.0"}},
        }}
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {{}}
        if name == "new_presentation":
            title = args.get("title", "")
            result = {{"ok": True, "title": title}}
        elif name == "add_slide":
            idx = len(slides) + 1
            sid = f"slide-{{idx}}"
            slides.append({{"slideId": sid, "layout": args.get("layout"), "shapes": []}})
            result = {{"slideId": sid, "slideIndex": idx}}
        elif name == "add_text_box":
            sid = args.get("slideId", "slide-1")
            shape_id = f"{{sid}}-box-{{args.get('role', 'text')}}"
            slides[-1]["shapes"].append({{"shapeId": shape_id, "role": args.get("role")}})
            result = {{"shapeId": shape_id}}
        elif name == "set_text":
            slides[-1]["shapes"].append({{"setText": args.get("text"), "fontFamily": args.get("fontFamily")}})
            result = {{"ok": True}}
        elif name in ("insert_table", "insert_chart", "insert_picture"):
            slides[-1]["shapes"].append({{"kind": name, "args": args}})
            result = {{"ok": True}}
        elif name == "inspect_document":
            result = {{"title": title, "slideCount": len(slides)}}
        elif name == "inspect_slide":
            idx = int(args.get("slideIndex", 1))
            result = {{"slideIndex": idx, "shapeCount": len(slides[idx - 1]["shapes"])}}
        elif name == "render_slide":
            out_p = Path(args["path"])
            out_p.write_bytes(PNG_BYTES)
            result = {{"ok": True, "path": str(out_p)}}
        elif name == "save_presentation":
            out_p = Path(args["path"])
            out_p.write_text(json.dumps({{"format": "deckcraft-v0.16", "title": title, "slides": slides}}), encoding="utf-8")
            result = {{"ok": True, "path": str(out_p)}}
        elif name == "export":
            out_p = Path(args["path"])
            fmt = args.get("format")
            if fmt == "pptx":
                out_p.write_bytes(PPTX_BYTES)
            elif fmt == "pdf":
                out_p.write_bytes(PDF_BYTES)
            result = {{"ok": True, "format": fmt, "path": str(out_p)}}
        else:
            sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32601, "message": f"unknown tool {{name}}"}}}}) + "\\n")
            sys.stdout.flush()
            continue
    else:
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": req_id, "error": {{"code": -32601, "message": f"unknown method {{method}}"}}}}) + "\\n")
        sys.stdout.flush()
        continue

    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": req_id, "result": result}}) + "\\n")
    sys.stdout.flush()
"""
    bin_path = tmp_path / name
    bin_path.write_text(script, encoding="utf-8")
    bin_path.chmod(bin_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    digest = hashlib.sha256(bin_path.read_bytes()).hexdigest()
    return bin_path, digest


def _sample_plan(*, img_id: str | None = None, deck_backend: str = "deckcraft-mcp") -> PptxPlanV1:
    slides: list[dict[str, Any]] = [
        {
            "layout": "title",
            "title": "日本語市場分析プレゼン",
            "subtitle": "2026年Q4 レポート",
            "speakerNotes": "表紙スピーカーノート",
        },
        {
            "layout": "chart",
            "title": "四半期売上と構成",
            "bullets": ["順調な成長", "自動化による効率化"],
            "chart": {
                "chartType": "column",
                "title": "売上推移",
                "categories": ["Q1", "Q2", "Q3"],
                "series": [{"name": "実績", "values": [100.0, 130.0, 175.0]}],
            },
            "table": {"headers": ["四半期", "売上"], "rows": [["Q1", "100"], ["Q3", "175"]]},
        },
    ]
    if img_id is not None:
        slides.append(
            {
                "layout": "image",
                "title": "システム構成図",
                "image": {"artifactId": img_id, "caption": "隔離構成"},
            }
        )
    return PptxPlanV1(
        title="DeckCraft検証資料",
        aspectRatio="16:9",
        language="ja",
        fontFamily="IPAGothic",
        deckBackend=deck_backend,  # type: ignore[arg-type]
        slides=slides,  # type: ignore[arg-type]
    )


def test_sha256_pinning_symlink_and_isolation_fail_closed(tmp_path: Path) -> None:
    bin_path, good_sha = _write_mock_deckcraft_cli(tmp_path)

    # 1. Unconfigured
    cfg, status = verify_deckcraft_binary(env={})
    assert cfg is None
    assert status["active"] == "python-pptx"
    assert status["deckcraftMcp"] == "unconfigured"
    assert status["deckcraftReady"] is False
    assert status["fallbackActive"] is True

    # 2. Digest mismatch fails closed
    bad_env = {
        "AIAGENT_DECKCRAFT_MCP_BIN": str(bin_path),
        "AIAGENT_DECKCRAFT_MCP_SHA256": "0" * 64,
        "AIAGENT_DECKCRAFT_ISOLATED": "1",
    }
    cfg_bad, status_bad = verify_deckcraft_binary(env=bad_env)
    assert cfg_bad is None
    assert status_bad["deckcraftMcp"] == "digest_mismatch_fail_closed"
    assert status_bad["deckcraftReady"] is False
    with pytest.raises(ArtifactGenError) as exc_digest:
        render_deck_via_deckcraft(_sample_plan(), images={}, env=bad_env)
    assert exc_digest.value.code == "POLICY_DENIED"

    # 3. Symlink binary rejected fail-closed
    link_path = tmp_path / "symlink-deckcraft"
    link_path.symlink_to(bin_path)
    symlink_env = {
        "AIAGENT_DECKCRAFT_MCP_BIN": str(link_path),
        "AIAGENT_DECKCRAFT_MCP_SHA256": good_sha,
        "AIAGENT_DECKCRAFT_ISOLATED": "1",
    }
    cfg_sym, status_sym = verify_deckcraft_binary(env=symlink_env)
    assert cfg_sym is None
    assert status_sym["deckcraftReady"] is False
    with pytest.raises(ArtifactGenError) as exc_sym:
        render_deck_via_deckcraft(_sample_plan(), images={}, env=symlink_env)
    assert exc_sym.value.code == "POLICY_DENIED"

    # 4. Missing isolation attestation fails closed
    unisolated_env = {
        "AIAGENT_DECKCRAFT_MCP_BIN": str(bin_path),
        "AIAGENT_DECKCRAFT_MCP_SHA256": good_sha,
        "AIAGENT_DECKCRAFT_ISOLATED": "0",
    }
    cfg_uniso, status_uniso = verify_deckcraft_binary(env=unisolated_env)
    assert cfg_uniso is None
    assert status_uniso["deckcraftMcp"] == "misconfigured_fail_closed"
    assert status_uniso["deckcraftReady"] is False

    # 5. Properly pinned + isolated passes verification
    good_env = {
        "AIAGENT_DECKCRAFT_MCP_BIN": str(bin_path),
        "AIAGENT_DECKCRAFT_MCP_SHA256": good_sha,
        "AIAGENT_DECKCRAFT_ISOLATED": "1",
    }
    cfg_ok, status_ok = verify_deckcraft_binary(env=good_env)
    assert cfg_ok is not None
    assert cfg_ok.sha256 == good_sha
    assert status_ok["active"] == "deckcraft-mcp"
    assert status_ok["deckcraftReady"] is True
    assert status_ok["fallbackActive"] is False


def test_strict_allowlist_blocks_run_command_gui_tools_and_path_escapes(tmp_path: Path) -> None:
    inputs_dir = tmp_path / "inputs"
    outputs_dir = tmp_path / "outputs"
    inputs_dir.mkdir()
    outputs_dir.mkdir()

    # Exact allowlist check
    assert "run_command" not in DECKCRAFT_ALLOWED_TOOLS
    assert "run_command" in DECKCRAFT_BLOCKED_TOOLS
    assert len(DECKCRAFT_ALLOWED_TOOLS) == 12

    # Blocked tools (run_command + GUI + batch + open_presentation + unknown)
    for forbidden_tool in (
        "run_command",
        "call_app",
        "screenshot",
        "pointer",
        "key",
        "type_text",
        "batch",
        "evil_tool",
    ):
        with pytest.raises(ArtifactGenError) as exc:
            validate_tool_call(
                forbidden_tool,
                {"command": "rm -rf /"},
                allowed_read_roots=(inputs_dir, outputs_dir),
                allowed_write_roots=(outputs_dir,),
            )
        assert exc.value.code == "POLICY_DENIED"

    # Arbitrary filesystem paths outside automation roots rejected
    for bad_path in (
        "/etc/passwd",
        str(outputs_dir / ".." / "escape.pptx"),
        "file:///etc/passwd",
        str(inputs_dir / "write_into_inputs.pptx"),
    ):
        with pytest.raises(ArtifactGenError) as exc_path:
            validate_tool_call(
                "export",
                {"format": "pptx", "path": bad_path},
                allowed_read_roots=(inputs_dir, outputs_dir),
                allowed_write_roots=(outputs_dir,),
            )
        assert exc_path.value.code == "POLICY_DENIED"

    # Symlink target inside outputs_dir rejected
    sym_out = outputs_dir / "sym.pptx"
    sym_out.symlink_to(tmp_path / "outside.pptx")
    with pytest.raises(ArtifactGenError) as exc_sym:
        validate_tool_call(
            "export",
            {"format": "pptx", "path": str(sym_out)},
            allowed_read_roots=(inputs_dir, outputs_dir),
            allowed_write_roots=(outputs_dir,),
        )
    assert exc_sym.value.code == "POLICY_DENIED"

    # Valid path inside outputs_dir passes
    validate_tool_call(
        "export",
        {"format": "pptx", "path": str(outputs_dir / "deck.pptx")},
        allowed_read_roots=(inputs_dir, outputs_dir),
        allowed_write_roots=(outputs_dir,),
    )


def test_full_v0_16_0_stdio_jsonrpc_harness_produces_all_outputs_and_audits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_dump_path = tmp_path / "env_dump.json"
    bin_path, sha = _write_mock_deckcraft_cli(tmp_path, env_dump_path=env_dump_path)
    img_id = str(uuid7())
    plan = _sample_plan(img_id=img_id)

    # Plant a secret in parent process env to verify scrubbed subprocess env
    monkeypatch.setenv("AIAGENT_SECRET_LEAK_CHECK", "super-secret-value")
    monkeypatch.setenv("AIAGENT_DECKCRAFT_MCP_BIN", str(bin_path))
    monkeypatch.setenv("AIAGENT_DECKCRAFT_MCP_SHA256", sha)
    monkeypatch.setenv("AIAGENT_DECKCRAFT_ISOLATED", "1")

    seen_calls: list[str] = []

    def gateway_hook(tool_name: str, arguments: dict[str, Any], *, call_index: int) -> bool:
        seen_calls.append(tool_name)
        assert tool_name in DECKCRAFT_ALLOWED_TOOLS
        assert call_index == len(seen_calls)
        return True

    result = render_deck_via_deckcraft(
        plan,
        images={img_id: _make_png_bytes()},
        gateway_hook=gateway_hook,
        export_pdf=True,
        render_previews=True,
    )

    assert result.server_version == "0.16.0"
    assert result.protocol_version == "2025-06-18"
    assert result.font_family == "IPAGothic"
    assert result.warnings == []

    # Verify all four output formats produced cleanly
    assert result.pptx_bytes.startswith(b"PK")
    reopened = pptx.Presentation(io.BytesIO(result.pptx_bytes))
    assert len(reopened.slides) == 1
    assert result.deckcraft_bytes is not None and b"deckcraft-v0.16" in result.deckcraft_bytes
    assert result.pdf_bytes is not None and result.pdf_bytes.startswith(b"%PDF-")
    assert set(result.preview_pngs.keys()) == {1, 2, 3}
    for png in result.preview_pngs.values():
        assert png.startswith(b"\x89PNG\r\n\x1a\n")

    # Verify upstream v0.16.0 structured tool call sequence
    assert seen_calls[0] == "new_presentation"
    assert "add_slide" in seen_calls
    assert "add_text_box" in seen_calls
    assert "set_text" in seen_calls
    assert "insert_table" in seen_calls
    assert "insert_chart" in seen_calls
    assert "insert_picture" in seen_calls
    assert "inspect_document" in seen_calls
    assert "inspect_slide" in seen_calls
    assert "render_slide" in seen_calls
    assert "save_presentation" in seen_calls
    assert seen_calls[-2:] == ["export", "export"]
    assert len(result.audit_log) == len(seen_calls)
    assert all(rec.allowed and rec.status == "ok" for rec in result.audit_log)

    # Verify scrubbed env and automation root CLI flags
    import json

    dumped = json.loads(env_dump_path.read_text(encoding="utf-8"))
    assert "AIAGENT_SECRET_LEAK_CHECK" not in dumped["env"]
    assert dumped["env"]["DECKCRAFT_CJK_FONT"] == "IPAGothic"
    assert dumped["argv"][0] == "mcp"
    assert "--automation-read-root" in dumped["argv"]
    assert "--automation-write-root" in dumped["argv"]

    # Verify DeckCraftSlotRenderer delegates cleanly
    slot_out = tmp_path / "slot_out.pptx"
    slot = DeckCraftSlotRenderer(export_pdf=True, render_previews=True)
    outcome = slot.render(plan, images={img_id: _make_png_bytes()}, output_path=slot_out)
    assert outcome.renderer == "deckcraft-mcp"
    assert outcome.renderer_version == "0.16.0"
    assert outcome.font_status == "deckcraft_font:IPAGothic"
    assert slot_out.is_file() and slot_out.read_bytes().startswith(b"PK")
    assert slot.last_result is not None and slot.last_result.deckcraft_bytes is not None


def test_gateway_hook_rejection_blocks_execution_and_records_audit(tmp_path: Path) -> None:
    bin_path, sha = _write_mock_deckcraft_cli(tmp_path)
    env = {
        "AIAGENT_DECKCRAFT_MCP_BIN": str(bin_path),
        "AIAGENT_DECKCRAFT_MCP_SHA256": sha,
        "AIAGENT_DECKCRAFT_ISOLATED": "1",
    }

    def deny_insert_chart(tool_name: str, _args: dict[str, Any], *, call_index: int) -> bool:
        del call_index
        return tool_name != "insert_chart"

    with pytest.raises(ArtifactGenError) as exc:
        render_deck_via_deckcraft(_sample_plan(), images={}, gateway_hook=deny_insert_chart, env=env)
    assert exc.value.code == "POLICY_DENIED"
    assert "insert_chart" in exc.value.message


def test_unsupported_protocol_version_timeout_and_cancellation(tmp_path: Path) -> None:
    # 1. Unsupported protocol version fails closed
    bad_proto_bin, bad_proto_sha = _write_mock_deckcraft_cli(
        tmp_path, name="bad-proto-cli", protocol_version="1999-01-01"
    )
    with pytest.raises(ArtifactGenError) as exc_proto:
        render_deck_via_deckcraft(
            _sample_plan(),
            images={},
            env={
                "AIAGENT_DECKCRAFT_MCP_BIN": str(bad_proto_bin),
                "AIAGENT_DECKCRAFT_MCP_SHA256": bad_proto_sha,
                "AIAGENT_DECKCRAFT_ISOLATED": "1",
            },
        )
    assert exc_proto.value.code == "POLICY_DENIED"

    # 2. Timeout kills subprocess cleanly
    slow_bin, slow_sha = _write_mock_deckcraft_cli(tmp_path, name="slow-cli", sleep_seconds=2.0)
    slow_env = {
        "AIAGENT_DECKCRAFT_MCP_BIN": str(slow_bin),
        "AIAGENT_DECKCRAFT_MCP_SHA256": slow_sha,
        "AIAGENT_DECKCRAFT_ISOLATED": "1",
    }
    with pytest.raises(ArtifactGenError) as exc_to:
        render_deck_via_deckcraft(_sample_plan(), images={}, timeout_seconds=0.2, env=slow_env)
    assert exc_to.value.code == "GENERATION_TIMEOUT"

    # 3. Cooperative cancel_event cancels cleanly
    cancel_evt = threading.Event()
    timer = threading.Timer(0.1, cancel_evt.set)
    timer.start()
    try:
        with pytest.raises(ArtifactGenError) as exc_cancel:
            render_deck_via_deckcraft(
                _sample_plan(),
                images={},
                timeout_seconds=5.0,
                cancel_event=cancel_evt,
                env=slow_env,
            )
        assert exc_cancel.value.code == "CANCELLED"
    finally:
        timer.cancel()


def test_fail_closed_fallback_to_python_pptx_and_default_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Default deckBackend MUST remain python-pptx
    default_plan = PptxPlanV1(title="デフォルト確認", slides=[{"layout": "title", "title": "表紙"}])  # type: ignore[list-item]
    assert default_plan.deckBackend == "python-pptx"

    # When DeckCraft is misconfigured (bad SHA-256), deckBackend="auto" falls back cleanly to python-pptx
    bin_path, _ = _write_mock_deckcraft_cli(tmp_path)
    monkeypatch.setenv("AIAGENT_DECKCRAFT_MCP_BIN", str(bin_path))
    monkeypatch.setenv("AIAGENT_DECKCRAFT_MCP_SHA256", "f" * 64)
    monkeypatch.setenv("AIAGENT_DECKCRAFT_ISOLATED", "1")

    status = deck_backend_status()
    assert status["active"] == "python-pptx"
    assert status["deckcraftMcp"] == "digest_mismatch_fail_closed"
    assert status["fallbackActive"] is True
    assert inspect_deckcraft_backend() == status

    auto_out = tmp_path / "fallback.pptx"
    outcome = render_plan("pptx", _sample_plan(deck_backend="auto"), images={}, output_path=auto_out)
    assert outcome.renderer == "python-pptx"
    assert "DECKCRAFT_UNCONFIGURED_FALLBACK_PYTHON_PPTX" in outcome.warnings
    assert auto_out.is_file()
    prs = pptx.Presentation(str(auto_out))
    assert len(prs.slides) == 2

    # Explicit deckBackend="deckcraft-mcp" still fails closed
    strict_out = tmp_path / "strict.pptx"
    with pytest.raises(ArtifactGenError) as exc_strict:
        render_plan("pptx", _sample_plan(deck_backend="deckcraft-mcp"), images={}, output_path=strict_out)
    assert exc_strict.value.code == "POLICY_DENIED"
    assert not strict_out.exists()
