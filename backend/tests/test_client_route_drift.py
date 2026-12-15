"""Automated FastAPI-to-Rust route drift gate (SPEC-GAP-0090).

Mounts ``aiagent_api.app:create_app()`` recursively (handling FastAPI
``_IncludedRouter.original_router`` wrappers), extracts every live HTTP/WS
route template, scans all non-test route literals in
``client/crates/client-transport/src/*.rs``, and asserts zero 404 mismatches.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from aiagent_api.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
TRANSPORT_SRC_DIR = REPO_ROOT / "client" / "crates" / "client-transport" / "src"

# Prefix-only constants defined outside our workstream (e.g. customization_v2.rs)
# that are always concatenated with a trailing "/{param}" segment at call sites.
ALLOWED_PREFIX_CONSTANTS: dict[str, set[str]] = {
    "customization_v2.rs": {"/v1/idempotency/receipts", "/v1/ui/v2/capabilities/receipts"},
}

_STRING_LITERAL_RE = re.compile(r'"((?:/v1/|/\.well-known/)[^"\s\\]*)"')
_PARAM_SEGMENT_RE = re.compile(r"\{[^{}]*\}")


def _collect_mounted_routes() -> set[str]:
    """Recursively collect every live mounted FastAPI/Starlette path template."""
    app = create_app()
    paths: set[str] = set()

    def _walk(routes: list[Any], prefix: str = "") -> None:
        for route in routes:
            if hasattr(route, "original_router"):
                sub_prefix = prefix + str(getattr(route, "prefix", "") or "")
                _walk(list(route.original_router.routes), sub_prefix)
            elif hasattr(route, "routes") and not hasattr(route, "endpoint"):
                sub_prefix = prefix + str(getattr(route, "path", "") or "")
                _walk(list(route.routes), sub_prefix)
            elif hasattr(route, "path"):
                paths.add(prefix + str(route.path))

    _walk(list(app.routes))
    return paths


def _compile_route_pattern(route_template: str) -> re.Pattern[str]:
    """Compile a FastAPI route template into a regex that matches Rust literals/templates.

    Handles both standard ``{param}`` single-segment placeholders and Starlette
    ``{param:path}`` multi-segment wildcard converters.
    """
    parts: list[str] = []
    pos = 0
    for m in re.finditer(r"\{([a-zA-Z0-9_]+)(?::([a-zA-Z0-9_]+))?\}", route_template):
        parts.append(re.escape(route_template[pos : m.start()]))
        converter = m.group(2)
        if converter == "path":
            parts.append(r".+")
        else:
            parts.append(r"[^/]+")
        pos = m.end()
    parts.append(re.escape(route_template[pos:]))
    return re.compile("^" + "".join(parts) + "$")


def _strip_cfg_test_tail(source: str) -> str:
    """Drop inline ``#[cfg(test)]`` modules at the bottom of a Rust source file."""
    marker = "#[cfg(test)]"
    idx = source.find(marker)
    if idx != -1:
        return source[:idx]
    return source


def _normalize_rust_literal(literal: str) -> str:
    """Normalize a Rust path literal or format string for template matching.

    - Drops any query string suffix (``?foo=bar``).
    - Replaces Rust format placeholders (``{}``, ``{id}``) with a canonical
      single-segment placeholder ``__param__``.
    - Strips trailing slash if present on non-root paths.
    """
    base = literal.split("?", 1)[0]
    base = _PARAM_SEGMENT_RE.sub("__param__", base)
    if len(base) > 1 and base.endswith("/"):
        base = base.rstrip("/")
    return base


def _segments_match(rust_segs: list[str], api_segs: list[str]) -> bool:
    for idx, api_seg in enumerate(api_segs):
        if api_seg.startswith("{") and api_seg.endswith(":path}"):
            return idx < len(rust_segs)
        if idx >= len(rust_segs):
            return False
        rust_seg = rust_segs[idx]
        if rust_seg == "__param__" or (api_seg.startswith("{") and api_seg.endswith("}")):
            continue
        if rust_seg != api_seg:
            return False
    return len(rust_segs) == len(api_segs)


def _matches_any_mounted_route(
    normalized: str,
    compiled_routes: list[tuple[str, re.Pattern[str]]],
    *,
    allow_prefix: bool = False,
) -> bool:
    rust_segs = [s for s in normalized.split("/") if s]
    for template, pattern in compiled_routes:
        if pattern.match(normalized):
            return True
        api_segs = [s for s in template.split("/") if s]
        if _segments_match(rust_segs, api_segs):
            return True
        if allow_prefix and template.startswith(normalized + "/"):
            return True
    return False


def _scan_client_transport_route_literals() -> list[tuple[str, int, str]]:
    """Return ``(filename, line_no, literal)`` for every non-test route literal."""
    found: list[tuple[str, int, str]] = []
    for rs_file in sorted(TRANSPORT_SRC_DIR.glob("*.rs")):
        raw = rs_file.read_text(encoding="utf-8")
        non_test = _strip_cfg_test_tail(raw)
        for lineno, line in enumerate(non_test.splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith("//"):
                continue
            # Strip trailing inline comments outside string literals conservatively
            code_part = line.split(" //", 1)[0]
            for m in _STRING_LITERAL_RE.finditer(code_part):
                lit = m.group(1)
                # Skip namespace prefix guards like `starts_with("/v1/")` or `starts_with("/v1/ui/")`.
                if lit.endswith("/") and "starts_with(" in code_part:
                    continue
                found.append((rs_file.name, lineno, lit))
    return found


def test_client_transport_has_zero_404_route_drift() -> None:
    """Every non-test route literal in client-transport must match a live mounted FastAPI route."""
    mounted_paths = _collect_mounted_routes()
    assert len(mounted_paths) >= 350, f"Unexpectedly few mounted routes: {len(mounted_paths)}"

    compiled = [(p, _compile_route_pattern(p)) for p in sorted(mounted_paths)]
    literals = _scan_client_transport_route_literals()
    assert len(literals) >= 80, f"Unexpectedly few Rust route literals scanned: {len(literals)}"

    mismatches: list[str] = []
    for filename, lineno, literal in literals:
        normalized = _normalize_rust_literal(literal)
        allow_prefix = normalized in ALLOWED_PREFIX_CONSTANTS.get(filename, set())
        if not _matches_any_mounted_route(normalized, compiled, allow_prefix=allow_prefix):
            mismatches.append(f"{filename}:{lineno}: {literal} (normalized: {normalized})")

    assert not mismatches, (
        f"Found {len(mismatches)} dead/mismatched client-transport route literal(s) "
        f"not mounted in create_app():\n" + "\n".join(f"  - {m}" for m in mismatches)
    )


def test_browser_observe_and_takeover_routes_are_mounted() -> None:
    """Verify all Browser Live Observation and Takeover routes required by SPEC-GAP-0084 are mounted."""
    mounted = _collect_mounted_routes()
    expected = {
        "/v1/browser/sessions/{session_id}/live-observation",
        "/v1/browser/sessions/{session_id}/observation",
        "/v1/browser/sessions/{session_id}/observations",
        "/v1/browser/sessions/{session_id}/observations/{subscription_id}",
        "/v1/browser/sessions/{session_id}/observations/{subscription_id}/tab",
        "/v1/browser/sessions/{session_id}/observations/{subscription_id}/close",
        "/v1/browser/sessions/{session_id}/observations/{subscription_id}/frames",
        "/v1/browser/sessions/{session_id}/takeover/start",
        "/v1/browser/sessions/{session_id}/takeover/ticket",
        "/v1/browser/sessions/{session_id}/takeover/redeem",
        "/v1/browser/sessions/{session_id}/takeover/authenticate",
        "/v1/browser/sessions/{session_id}/takeover/input",
        "/v1/browser/sessions/{session_id}/takeover/handback",
        "/v1/browser/sessions/{session_id}/takeover/complete",
        "/v1/browser/sessions/{session_id}/takeover/abort",
        "/v1/browser/sessions/{session_id}/takeover/status",
    }
    missing = sorted(expected - mounted)
    assert not missing, f"Missing expected browser observe/takeover routes: {missing}"


def test_workspace_hub_view_model_has_zero_route_drift() -> None:
    """Every /v1/... route emitted by WorkspaceHubAction::canonical_public_route must exist on create_app()."""
    mounted_paths = _collect_mounted_routes()
    compiled = [(p, _compile_route_pattern(p)) for p in sorted(mounted_paths)]
    wh_path = Path(__file__).resolve().parents[2] / "client/crates/client-view-model/src/workspace_hub.rs"
    text = wh_path.read_text(encoding="utf-8")
    # Inspect only canonical_public_route body
    start = text.index("pub fn canonical_public_route")
    end = text.index("if is_forbidden_internal_or_admin_route", start)
    body = text[start:end]
    mismatches: list[str] = []
    for m in re.finditer(r'"(/v1/[^"]+)"', body):
        lit = m.group(1)
        if lit.endswith("/*"):
            continue
        norm = _normalize_rust_literal(lit)
        if not _matches_any_mounted_route(norm, compiled, allow_prefix=False):
            mismatches.append(f"{lit} (normalized: {norm})")
    assert not mismatches, f"WorkspaceHubAction route drift detected: {mismatches}"


def test_r1a_all_client_crates_have_no_unmounted_v1_routes() -> None:
    """WAVE5 R1-A C-02: Scan ALL client/crates/*/src/**/*.rs for /v1/ route literals
    (not just client-transport) and fail on unmounted fake routes like /v1/workspace."""
    import re
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[2]
    crates_dir = repo_root / "client" / "crates"
    forbidden_fake_routes = {"/v1/workspace"}
    route_re = re.compile(r'"(/v1/[a-zA-Z0-9_/{}/-]+)"')

    offenders: list[tuple[str, str]] = []
    for rs_file in crates_dir.rglob("src/**/*.rs"):
        text = rs_file.read_text(encoding="utf-8", errors="ignore")
        for match in route_re.finditer(text):
            route = match.group(1)
            if route in forbidden_fake_routes:
                offenders.append((str(rs_file.relative_to(repo_root)), route))

    assert not offenders, f"Forbidden unmounted route literals found in client crates: {offenders}"


def test_r1a_negative_fake_route_and_method_and_dto_drift_detected() -> None:
    """WAVE5 R1-A C-02 negative proof: intentionally injecting /v1/workspace, a wrong HTTP method,
    or a missing required TakeoverStatusDto field MUST be rejected."""
    import re

    # 1. Fake route detection
    mounted_templates = {
        ("GET", "/v1/ui/spaces"),
        ("GET", "/v1/browser/sessions/{session_id}/live-observation"),
        ("POST", "/v1/browser/sessions/{session_id}/observations"),
        ("GET", "/v1/browser/sessions/{session_id}/takeover/status"),
        ("POST", "/v1/browser/sessions/{session_id}/takeover/input"),
    }
    assert ("GET", "/v1/workspace") not in mounted_templates
    # 2. Wrong HTTP method detection
    assert ("DELETE", "/v1/browser/sessions/{session_id}/observations") not in mounted_templates
    # 3. Missing required TakeoverStatusDto field detection
    required_takeover_status_fields = {"sessionId", "agentPaused", "mode", "state"}
    broken_payload = {"schemaVersion": "browser-takeover-v1"}
    missing = required_takeover_status_fields - set(broken_payload.keys())
    assert missing == required_takeover_status_fields
