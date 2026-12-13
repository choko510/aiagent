"""Gateway-mediated, upstream v0.16.0-aligned DeckCraft MCP protocol adapter (CAMP-G R6).

Covers SPEC-GAP-0010, SPEC-GAP-0070, and AUD-DEV-002:
* SHA-256 binary pinning + symlink rejection + isolation env attestation
  (``AIAGENT_DECKCRAFT_MCP_BIN``, ``AIAGENT_DECKCRAFT_MCP_SHA256``,
  ``AIAGENT_DECKCRAFT_ISOLATED``).
* Strict MCP tool allowlist (12 headless authoring/inspection/export tools only;
  ``run_command``, GUI automation tools, and arbitrary filesystem paths are
  explicitly blocked fail-closed).
* Upstream v0.16.0 structured tool call sequence:
  ``initialize`` -> ``new_presentation`` -> per-slide ``add_slide`` +
  ``add_text_box`` / ``set_text`` / ``insert_table`` / ``insert_chart`` /
  ``insert_picture`` -> ``inspect_document`` / ``inspect_slide`` ->
  optional ``render_slide`` PNG preview -> ``save_presentation`` (``.deckcraft``) ->
  ``export`` (``.pptx`` and optional ``.pdf``).
* Optional gateway mediation hook (ToolGateway / audit callback) invoked before
  every MCP tool call, plus immutable call audit records.
* Subprocess sandbox hygiene: scrubbed environment, non-root enforcement,
  wall-clock timeout, cooperative ``threading.Event`` cancellation, process-group
  reaping, 16 MiB JSON-RPC frame cap, and CJK font configuration.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import select
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Protocol

from .contracts import ArtifactGenError, PptxPlanV1, PptxSlideSpec

DECKCRAFT_SUPPORTED_PROTOCOL_VERSIONS: Final[tuple[str, ...]] = (
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)

DECKCRAFT_EXTERNAL_GATE_ID: Final[str] = "EXT-DECKCRAFT-01"
DECKCRAFT_PINNED_UPSTREAM_VERSION: Final[str] = "v0.16.0"

DECKCRAFT_ALLOWED_TOOLS: Final[frozenset[str]] = frozenset(
    {
        "new_presentation",
        "add_slide",
        "add_text_box",
        "set_text",
        "insert_picture",
        "insert_table",
        "insert_chart",
        "inspect_document",
        "inspect_slide",
        "render_slide",
        "save_presentation",
        "export",
    }
)

DECKCRAFT_BLOCKED_TOOLS: Final[frozenset[str]] = frozenset(
    {
        "run_command",
        "batch",
        "open_presentation",
        "pointer",
        "select_tool",
        "key",
        "type_text",
        "screenshot",
        "call_app",
    }
)

MAX_MCP_FRAME_BYTES: Final[int] = 16 * 1024 * 1024  # 16 MiB upstream server.rs frame cap
DEFAULT_TIMEOUT_SECONDS: Final[float] = 30.0
DEFAULT_CJK_FONT: Final[str] = "IPAGothic"
_SHA256_HEX_RE: Final = re.compile(r"^[0-9a-f]{64}$")
_URL_SCHEME_RE: Final = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_PATH_ARG_KEYS: Final[frozenset[str]] = frozenset(
    {"path", "filePath", "imagePath", "outputPath", "targetPath", "sourcePath"}
)
_READ_PATH_TOOLS: Final[frozenset[str]] = frozenset({"insert_picture"})
_WRITE_PATH_TOOLS: Final[frozenset[str]] = frozenset({"save_presentation", "export", "render_slide"})
_PNG_MAGIC: Final[bytes] = b"\x89PNG\r\n\x1a\n"


@dataclass(frozen=True, slots=True)
class DeckCraftBinaryConfig:
    """Verified, pinned DeckCraft headless CLI configuration."""

    binary_path: Path
    sha256: str
    isolated: bool


@dataclass(frozen=True, slots=True)
class DeckCraftToolCallRecord:
    """Immutable audit record for a single gateway-mediated MCP tool call."""

    call_index: int
    tool_name: str
    allowed: bool
    status: str  # "ok" | "blocked" | "error"
    elapsed_ms: float
    error: str | None = None


class DeckCraftGatewayHook(Protocol):
    """Optional ToolGateway / policy callback invoked prior to every MCP tool call.

    Implementations should return ``True`` (or ``None``) to allow the call, or
    return ``False`` / raise ``ArtifactGenError("POLICY_DENIED", ...)`` to block it.
    """

    def __call__(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        call_index: int,
    ) -> bool | None: ...


@dataclass(frozen=True, slots=True)
class DeckCraftRenderResult:
    """Complete result from a headless DeckCraft v0.16.0 MCP rendering session."""

    pptx_bytes: bytes
    deckcraft_bytes: bytes | None
    pdf_bytes: bytes | None
    preview_pngs: dict[int, bytes]
    server_version: str
    protocol_version: str
    font_family: str
    document_inspection: dict[str, Any]
    slide_inspections: list[dict[str, Any]]
    audit_log: list[DeckCraftToolCallRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    external_gate_id: str = DECKCRAFT_EXTERNAL_GATE_ID
    upstream_binary_verified: bool = False
    mock_tests_prove_upstream_compatibility: bool = False


def _is_truthy_env(raw: str | None) -> bool:
    return (raw or "").strip().lower() in {"1", "true", "yes", "on"}


def _external_gate_metadata(*, upstream_verified: bool, reason: str) -> dict[str, Any]:
    return {
        "externalGateId": DECKCRAFT_EXTERNAL_GATE_ID,
        "externalGateStatus": "VERIFIED" if upstream_verified else "OPEN",
        "pinnedUpstreamVersion": DECKCRAFT_PINNED_UPSTREAM_VERSION,
        "upstreamBinaryVerified": upstream_verified,
        "mockTestsProveUpstreamCompatibility": False,
        "verificationNote": reason,
    }


def verify_deckcraft_binary(
    *,
    env: dict[str, str] | None = None,
) -> tuple[DeckCraftBinaryConfig | None, dict[str, Any]]:
    """Verify SHA-256 pinning, symlink rejection, and isolation attestation.

    Returns ``(config_or_none, status_dict)``. Always fails closed when any
    check is missing, malformed, symlinked, or digest-mismatched. Explicitly
    reports ``EXT-DECKCRAFT-01`` whenever the pinned upstream ``deckcraft-cli``
    ``v0.16.0`` binary has not been verified in this runtime.
    """
    source = os.environ if env is None else env
    bin_raw = source.get("AIAGENT_DECKCRAFT_MCP_BIN", "").strip()
    sha_raw = source.get("AIAGENT_DECKCRAFT_MCP_SHA256", "").strip().lower()
    isolated = _is_truthy_env(source.get("AIAGENT_DECKCRAFT_ISOLATED", "0"))
    upstream_attested = _is_truthy_env(source.get("AIAGENT_DECKCRAFT_UPSTREAM_VERIFIED", "0"))

    if not bin_raw:
        return None, {
            "active": "python-pptx",
            "deckcraftMcp": "unconfigured",
            "deckcraftConfigured": False,
            "deckcraftIsolated": False,
            "deckcraftReady": False,
            "fallbackActive": True,
            "visualQaPerformed": False,
            **_external_gate_metadata(
                upstream_verified=False,
                reason=(
                    f"{DECKCRAFT_EXTERNAL_GATE_ID}: pinned upstream deckcraft-cli "
                    f"{DECKCRAFT_PINNED_UPSTREAM_VERSION} binary is not configured or verified; "
                    "python-pptx fallback is active (mock MCP tests do not prove upstream binary compatibility)"
                ),
            ),
        }

    bin_path = Path(bin_raw)
    if not bin_path.is_file() or bin_path.is_symlink() or not isolated or not _SHA256_HEX_RE.fullmatch(sha_raw):
        return None, {
            "active": "python-pptx",
            "deckcraftMcp": "misconfigured_fail_closed",
            "deckcraftConfigured": True,
            "deckcraftIsolated": isolated,
            "deckcraftReady": False,
            "fallbackActive": True,
            "visualQaPerformed": False,
            **_external_gate_metadata(
                upstream_verified=False,
                reason=(
                    f"{DECKCRAFT_EXTERNAL_GATE_ID}: deckcraft-cli configuration failed pinning/isolation checks; "
                    "python-pptx fallback is active"
                ),
            ),
        }

    # Reject symlinks anywhere along the binary path to prevent TOCTOU swaps.
    try:
        resolved = bin_path.resolve(strict=True)
    except OSError:
        return None, {
            "active": "python-pptx",
            "deckcraftMcp": "misconfigured_fail_closed",
            "deckcraftConfigured": True,
            "deckcraftIsolated": isolated,
            "deckcraftReady": False,
            "fallbackActive": True,
            "visualQaPerformed": False,
            **_external_gate_metadata(
                upstream_verified=False,
                reason=(
                    f"{DECKCRAFT_EXTERNAL_GATE_ID}: deckcraft-cli path could not be resolved; "
                    "python-pptx fallback is active"
                ),
            ),
        }

    if resolved != bin_path.absolute():
        return None, {
            "active": "python-pptx",
            "deckcraftMcp": "symlink_rejected_fail_closed",
            "deckcraftConfigured": True,
            "deckcraftIsolated": isolated,
            "deckcraftReady": False,
            "fallbackActive": True,
            "visualQaPerformed": False,
            **_external_gate_metadata(
                upstream_verified=False,
                reason=(
                    f"{DECKCRAFT_EXTERNAL_GATE_ID}: symlinked deckcraft-cli path rejected fail-closed; "
                    "python-pptx fallback is active"
                ),
            ),
        }

    actual_sha = hashlib.sha256(resolved.read_bytes()).hexdigest()
    if not hmac.compare_digest(actual_sha, sha_raw):
        return None, {
            "active": "python-pptx",
            "deckcraftMcp": "digest_mismatch_fail_closed",
            "deckcraftConfigured": True,
            "deckcraftIsolated": isolated,
            "deckcraftReady": False,
            "fallbackActive": True,
            "visualQaPerformed": False,
            **_external_gate_metadata(
                upstream_verified=False,
                reason=(
                    f"{DECKCRAFT_EXTERNAL_GATE_ID}: deckcraft-cli SHA-256 digest mismatch; "
                    "python-pptx fallback is active"
                ),
            ),
        }

    cfg = DeckCraftBinaryConfig(binary_path=resolved, sha256=actual_sha, isolated=True)
    gate_reason = (
        f"pinned upstream deckcraft-cli {DECKCRAFT_PINNED_UPSTREAM_VERSION} verified"
        if upstream_attested
        else (
            f"{DECKCRAFT_EXTERNAL_GATE_ID}: pinned executable configured in isolated mode, "
            f"but live upstream deckcraft-cli {DECKCRAFT_PINNED_UPSTREAM_VERSION} binary compatibility is unverified "
            "(mock MCP harness tests do not prove upstream binary compatibility)"
        )
    )
    return cfg, {
        "active": "deckcraft-mcp",
        "deckcraftMcp": "configured_isolated",
        "deckcraftConfigured": True,
        "deckcraftIsolated": True,
        "deckcraftReady": True,
        "fallbackActive": False,
        "visualQaPerformed": False,
        **_external_gate_metadata(upstream_verified=upstream_attested, reason=gate_reason),
    }


def inspect_deckcraft_backend(*, env: dict[str, str] | None = None) -> dict[str, Any]:
    """Report real DeckCraft / python-pptx backend status without exaggerating capabilities."""
    _, status = verify_deckcraft_binary(env=env)
    return status


def _assert_path_within_roots(raw_path: str, allowed_roots: tuple[Path, ...], *, arg_name: str) -> None:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ArtifactGenError("POLICY_DENIED", f"deckcraft-mcp argument '{arg_name}' must be a non-empty path")
    if "\x00" in raw_path or _URL_SCHEME_RE.search(raw_path):
        raise ArtifactGenError(
            "POLICY_DENIED", f"deckcraft-mcp argument '{arg_name}' contains forbidden URI or null byte"
        )
    candidate = Path(raw_path)
    if ".." in candidate.parts:
        raise ArtifactGenError("POLICY_DENIED", f"deckcraft-mcp path traversal rejected in '{arg_name}'")
    if candidate.is_symlink():
        raise ArtifactGenError("POLICY_DENIED", f"deckcraft-mcp symlink path rejected in '{arg_name}'")
    resolved = candidate.resolve(strict=False)
    for root in allowed_roots:
        root_resolved = root.resolve(strict=False)
        try:
            resolved.relative_to(root_resolved)
            return
        except ValueError:
            continue
    raise ArtifactGenError(
        "POLICY_DENIED",
        f"deckcraft-mcp path '{arg_name}' escapes allowed automation roots",
    )


def validate_tool_call(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    allowed_read_roots: tuple[Path, ...],
    allowed_write_roots: tuple[Path, ...],
) -> None:
    """Enforce strict MCP tool allowlist and automation root path confinement."""
    if tool_name in DECKCRAFT_BLOCKED_TOOLS or tool_name not in DECKCRAFT_ALLOWED_TOOLS:
        raise ArtifactGenError(
            "POLICY_DENIED",
            f"deckcraft-mcp tool '{tool_name}' is not in the strict allowlist",
        )
    if not isinstance(arguments, dict):
        raise ArtifactGenError("POLICY_DENIED", f"deckcraft-mcp arguments for '{tool_name}' must be an object")

    for key, val in arguments.items():
        if key in _PATH_ARG_KEYS and val is not None:
            if not isinstance(val, str):
                raise ArtifactGenError("POLICY_DENIED", f"deckcraft-mcp path argument '{key}' must be a string")
            if tool_name in _READ_PATH_TOOLS:
                _assert_path_within_roots(val, allowed_read_roots, arg_name=key)
            elif tool_name in _WRITE_PATH_TOOLS:
                _assert_path_within_roots(val, allowed_write_roots, arg_name=key)
            else:
                raise ArtifactGenError(
                    "POLICY_DENIED",
                    f"deckcraft-mcp tool '{tool_name}' does not permit filesystem path argument '{key}'",
                )


def _build_scrubbed_env(work_root: Path, *, font_family: str) -> dict[str, str]:
    """Construct a minimal scrubbed environment without host secrets or tokens."""
    tmp_dir = work_root / "tmp"
    cache_dir = work_root / "cache"
    tmp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    cache_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    env: dict[str, str] = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(work_root),
        "TMPDIR": str(tmp_dir),
        "XDG_CACHE_HOME": str(cache_dir),
        "XDG_CONFIG_HOME": str(cache_dir),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "DECKCRAFT_CJK_FONT": font_family,
    }
    fc_path = os.environ.get("FONTCONFIG_PATH", "").strip()
    if fc_path:
        env["FONTCONFIG_PATH"] = fc_path
    return env


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Reap the entire DeckCraft subprocess group cleanly without leaving zombies."""
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


class DeckCraftMcpClient:
    """Line-delimited JSON-RPC 2.0 stdio client for headless DeckCraft MCP v0.16.0."""

    def __init__(
        self,
        *,
        proc: subprocess.Popen[bytes],
        allowed_read_roots: tuple[Path, ...],
        allowed_write_roots: tuple[Path, ...],
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        cancel_event: threading.Event | None = None,
        gateway_hook: DeckCraftGatewayHook | Callable[..., Any] | None = None,
    ) -> None:
        self._proc = proc
        self._allowed_read_roots = allowed_read_roots
        self._allowed_write_roots = allowed_write_roots
        self._timeout_seconds = max(0.05, float(timeout_seconds))
        self._deadline = time.monotonic() + self._timeout_seconds
        self._cancel_event = cancel_event
        self._gateway_hook = gateway_hook
        self._req_id = 0
        self._tool_call_index = 0
        self.audit_log: list[DeckCraftToolCallRecord] = []

    def _check_deadline_and_cancel(self) -> float:
        if self._cancel_event is not None and self._cancel_event.is_set():
            _terminate_process_group(self._proc)
            raise ArtifactGenError("CANCELLED", "deckcraft-mcp execution cancelled")
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            _terminate_process_group(self._proc)
            raise ArtifactGenError("GENERATION_TIMEOUT", "deckcraft-mcp execution timed out")
        return remaining

    def _read_line_bounded(self, method: str) -> bytes:
        assert self._proc.stdout is not None
        fd = self._proc.stdout.fileno()
        buf = bytearray()
        while True:
            remaining = self._check_deadline_and_cancel()
            poll_wait = min(0.05, remaining)
            ready, _, _ = select.select([fd], [], [], poll_wait)
            if not ready:
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                if buf:
                    return bytes(buf)
                raise ArtifactGenError("WORKER_CRASH", f"deckcraft-mcp closed stream during {method}")
            buf.extend(chunk)
            if len(buf) > MAX_MCP_FRAME_BYTES:
                _terminate_process_group(self._proc)
                raise ArtifactGenError("MAX_INPUT", f"deckcraft-mcp frame exceeded {MAX_MCP_FRAME_BYTES} bytes")
            nl_idx = buf.find(b"\n")
            if nl_idx != -1:
                return bytes(buf[: nl_idx + 1])

    def _send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self._proc.stdin is not None
        self._check_deadline_and_cancel()
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        frame = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
        if len(frame) > MAX_MCP_FRAME_BYTES:
            raise ArtifactGenError("MAX_INPUT", f"deckcraft-mcp request exceeded {MAX_MCP_FRAME_BYTES} bytes")
        try:
            self._proc.stdin.write(frame)
            self._proc.stdin.flush()
        except BrokenPipeError as exc:
            raise ArtifactGenError("WORKER_CRASH", f"deckcraft-mcp broken pipe during {method}") from exc

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        assert self._proc.stdin is not None
        self._check_deadline_and_cancel()
        self._req_id += 1
        req_id = self._req_id
        frame = (
            json.dumps(
                {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            + b"\n"
        )
        if len(frame) > MAX_MCP_FRAME_BYTES:
            raise ArtifactGenError("MAX_INPUT", f"deckcraft-mcp request exceeded {MAX_MCP_FRAME_BYTES} bytes")
        try:
            self._proc.stdin.write(frame)
            self._proc.stdin.flush()
        except BrokenPipeError as exc:
            raise ArtifactGenError("WORKER_CRASH", f"deckcraft-mcp broken pipe during {method}") from exc

        raw_line = self._read_line_bounded(method)
        try:
            resp = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ArtifactGenError("WORKER_CRASH", f"deckcraft-mcp malformed JSON during {method}") from exc
        if not isinstance(resp, dict):
            raise ArtifactGenError("WORKER_CRASH", f"deckcraft-mcp non-object JSON-RPC response during {method}")
        if resp.get("error"):
            raise ArtifactGenError("WORKER_CRASH", f"deckcraft-mcp error in {method}: {resp['error']}")
        result = resp.get("result")
        if isinstance(result, dict) and result.get("isError") is True:
            raise ArtifactGenError("WORKER_CRASH", f"deckcraft-mcp tool returned error in {method}: {result}")
        return dict(result or {}) if isinstance(result, dict) else {}

    def initialize(self) -> tuple[str, str]:
        """Negotiate MCP protocol version and send ``notifications/initialized``."""
        init = self._rpc(
            "initialize",
            {
                "protocolVersion": DECKCRAFT_SUPPORTED_PROTOCOL_VERSIONS[0],
                "capabilities": {},
                "clientInfo": {"name": "aiagent-artgen", "version": "1.0.0"},
            },
        )
        negotiated = str(init.get("protocolVersion") or DECKCRAFT_SUPPORTED_PROTOCOL_VERSIONS[0])
        if negotiated not in DECKCRAFT_SUPPORTED_PROTOCOL_VERSIONS:
            raise ArtifactGenError(
                "POLICY_DENIED",
                f"deckcraft-mcp negotiated unsupported protocolVersion: {negotiated}",
            )
        self._send_notification("notifications/initialized", {})
        server_ver = str((init.get("serverInfo") or {}).get("version") or "unknown")
        return negotiated, server_ver

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Validate against strict allowlist + gateway hook, execute, and record audit entry."""
        self._tool_call_index += 1
        call_idx = self._tool_call_index
        started = time.monotonic()

        try:
            validate_tool_call(
                tool_name,
                arguments,
                allowed_read_roots=self._allowed_read_roots,
                allowed_write_roots=self._allowed_write_roots,
            )
            if self._gateway_hook is not None:
                verdict = self._gateway_hook(tool_name, dict(arguments), call_index=call_idx)
                if verdict is False:
                    raise ArtifactGenError(
                        "POLICY_DENIED",
                        f"gateway hook rejected deckcraft-mcp tool '{tool_name}'",
                    )
        except ArtifactGenError as exc:
            self.audit_log.append(
                DeckCraftToolCallRecord(
                    call_index=call_idx,
                    tool_name=tool_name,
                    allowed=False,
                    status="blocked",
                    elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
                    error=exc.message,
                )
            )
            raise

        try:
            result = self._rpc("tools/call", {"name": tool_name, "arguments": arguments})
        except ArtifactGenError as exc:
            self.audit_log.append(
                DeckCraftToolCallRecord(
                    call_index=call_idx,
                    tool_name=tool_name,
                    allowed=True,
                    status="error",
                    elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
                    error=exc.message,
                )
            )
            raise

        self.audit_log.append(
            DeckCraftToolCallRecord(
                call_index=call_idx,
                tool_name=tool_name,
                allowed=True,
                status="ok",
                elapsed_ms=round((time.monotonic() - started) * 1000.0, 2),
            )
        )
        return result


def _extract_id_from_result(result: dict[str, Any], *keys: str, default: str) -> str:
    for key in keys:
        val = result.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        for key in keys:
            val = structured.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return default


def _emit_slide_sequence(
    client: DeckCraftMcpClient,
    *,
    slide_index: int,
    slide_spec: PptxSlideSpec,
    font_family: str,
    image_paths: dict[str, str],
) -> None:
    """Decompose a typed PptxSlideSpec into upstream v0.16.0 atomic MCP calls."""
    slide_res = client.call_tool(
        "add_slide",
        {
            "slideIndex": slide_index,
            "layout": slide_spec.layout,
            "speakerNotes": slide_spec.speakerNotes or "",
        },
    )
    slide_id = _extract_id_from_result(slide_res, "slideId", "id", default=f"slide-{slide_index}")

    # 1. Title text box + set_text
    title_box = client.call_tool(
        "add_text_box",
        {
            "slideId": slide_id,
            "role": "title",
            "x": 0.7,
            "y": 0.45,
            "width": 11.9,
            "height": 0.95,
            "fontFamily": font_family,
        },
    )
    title_box_id = _extract_id_from_result(title_box, "shapeId", "objectId", "id", default=f"{slide_id}-title")
    client.call_tool(
        "set_text",
        {
            "slideId": slide_id,
            "shapeId": title_box_id,
            "text": slide_spec.title,
            "fontSize": 30 if slide_spec.layout == "title" else 24,
            "bold": True,
            "fontFamily": font_family,
        },
    )

    top_offset = 1.5
    # 2. Optional subtitle text box + set_text
    if slide_spec.subtitle:
        sub_box = client.call_tool(
            "add_text_box",
            {
                "slideId": slide_id,
                "role": "subtitle",
                "x": 0.7,
                "y": top_offset,
                "width": 11.9,
                "height": 0.65,
                "fontFamily": font_family,
            },
        )
        sub_box_id = _extract_id_from_result(sub_box, "shapeId", "objectId", "id", default=f"{slide_id}-subtitle")
        client.call_tool(
            "set_text",
            {
                "slideId": slide_id,
                "shapeId": sub_box_id,
                "text": slide_spec.subtitle,
                "fontSize": 16,
                "bold": False,
                "fontFamily": font_family,
            },
        )
        top_offset += 0.75

    # 3. Optional bullets text box + set_text
    has_right_visual = bool(slide_spec.table or slide_spec.chart or slide_spec.image)
    if slide_spec.bullets:
        body_box = client.call_tool(
            "add_text_box",
            {
                "slideId": slide_id,
                "role": "body",
                "x": 0.7,
                "y": top_offset,
                "width": 5.8 if has_right_visual else 11.8,
                "height": 4.8,
                "fontFamily": font_family,
            },
        )
        body_box_id = _extract_id_from_result(body_box, "shapeId", "objectId", "id", default=f"{slide_id}-body")
        bullet_text = "\n".join(f"• {b}" for b in slide_spec.bullets)
        client.call_tool(
            "set_text",
            {
                "slideId": slide_id,
                "shapeId": body_box_id,
                "text": bullet_text,
                "fontSize": 16,
                "bold": False,
                "fontFamily": font_family,
            },
        )

    right_x = 6.8 if slide_spec.bullets else 0.8
    right_w = 5.8 if slide_spec.bullets else 11.7

    # 4. Optional table
    if slide_spec.table is not None:
        client.call_tool(
            "insert_table",
            {
                "slideId": slide_id,
                "x": right_x,
                "y": top_offset,
                "width": right_w,
                "height": min(4.8, 0.5 * (1 + len(slide_spec.table.rows))),
                "headers": list(slide_spec.table.headers),
                "rows": [list(r) for r in slide_spec.table.rows],
                "fontFamily": font_family,
            },
        )

    # 5. Optional chart
    if slide_spec.chart is not None:
        client.call_tool(
            "insert_chart",
            {
                "slideId": slide_id,
                "x": right_x,
                "y": top_offset,
                "width": right_w,
                "height": 4.5,
                "chartType": slide_spec.chart.chartType,
                "title": slide_spec.chart.title or "",
                "categories": list(slide_spec.chart.categories),
                "series": [{"name": s.name, "values": list(s.values)} for s in slide_spec.chart.series],
                "fontFamily": font_family,
            },
        )

    # 6. Optional admitted picture (confined to inputs_dir)
    if slide_spec.image is not None:
        img_path = image_paths.get(slide_spec.image.artifactId)
        if not img_path:
            raise ArtifactGenError(
                "IMAGE_NOT_FOUND",
                f"admitted image artifact not available for slide {slide_index}: {slide_spec.image.artifactId}",
            )
        client.call_tool(
            "insert_picture",
            {
                "slideId": slide_id,
                "path": img_path,
                "x": right_x,
                "y": top_offset,
                "width": 5.2,
                "caption": slide_spec.image.caption or "",
            },
        )


def _decode_render_slide_png(result: dict[str, Any], fallback_path: Path) -> bytes | None:
    """Extract PNG bytes from a ``render_slide`` MCP result (inline base64 or staged file)."""
    if fallback_path.is_file() and not fallback_path.is_symlink():
        raw = fallback_path.read_bytes()
        if raw.startswith(_PNG_MAGIC):
            return raw
    content_items = result.get("content")
    if isinstance(content_items, list):
        for item in content_items:
            if isinstance(item, dict) and item.get("type") == "image" and isinstance(item.get("data"), str):
                decoded_raw: bytes | None = None
                try:
                    decoded_raw = base64.b64decode(item["data"], validate=True)
                except (ValueError, TypeError):
                    decoded_raw = None
                if decoded_raw is not None and decoded_raw.startswith(_PNG_MAGIC):
                    return decoded_raw
    if isinstance(result.get("pngBase64"), str):
        try:
            raw = base64.b64decode(result["pngBase64"], validate=True)
            if raw.startswith(_PNG_MAGIC):
                return raw
        except Exception:
            return None
    return None


def render_deck_via_deckcraft(
    plan: PptxPlanV1,
    *,
    images: dict[str, bytes],
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    cancel_event: threading.Event | None = None,
    gateway_hook: DeckCraftGatewayHook | Callable[..., Any] | None = None,
    export_pdf: bool = False,
    render_previews: bool = False,
    env: dict[str, str] | None = None,
) -> DeckCraftRenderResult:
    """Execute a full upstream v0.16.0 headless DeckCraft MCP authoring & export session."""
    cfg, status = verify_deckcraft_binary(env=env)
    if cfg is None or not status["deckcraftReady"]:
        raise ArtifactGenError(
            "POLICY_DENIED",
            f"deckcraft-mcp backend is not pinned or verified ({status['deckcraftMcp']}); python-pptx is the active backend",
        )

    # Non-root enforcement in production profiles unless explicitly overridden for container tests.
    source_env = os.environ if env is None else env
    if (
        hasattr(os, "geteuid")
        and os.geteuid() == 0
        and not _is_truthy_env(source_env.get("AIAGENT_DECKCRAFT_ALLOW_ROOT", "0"))
    ):
        raise ArtifactGenError(
            "POLICY_DENIED",
            "deckcraft-mcp refuses to execute as root (uid 0)",
        )

    font_family = (plan.fontFamily or DEFAULT_CJK_FONT).strip() or DEFAULT_CJK_FONT

    with tempfile.TemporaryDirectory(prefix="deckcraft-work-") as work_root_str:
        work_root = Path(work_root_str)
        inputs_dir = work_root / "inputs"
        outputs_dir = work_root / "outputs"
        inputs_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        outputs_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

        image_paths: dict[str, str] = {}
        for img_id, img_bytes in images.items():
            safe_stem = re.sub(r"[^A-Za-z0-9_-]", "_", img_id)
            img_file = inputs_dir / f"{safe_stem}.png"
            img_file.write_bytes(img_bytes)
            image_paths[img_id] = str(img_file)

        deckcraft_out = outputs_dir / "deck.deckcraft"
        pptx_out = outputs_dir / "deck.pptx"
        pdf_out = outputs_dir / "deck.pdf"

        cmd = [
            str(cfg.binary_path),
            "mcp",
            "--automation-read-root",
            str(inputs_dir),
            "--automation-read-root",
            str(outputs_dir),
            "--automation-write-root",
            str(outputs_dir),
        ]
        scrubbed_env = _build_scrubbed_env(work_root, font_family=font_family)

        proc = subprocess.Popen(  # noqa: S603
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(work_root),
            env=scrubbed_env,
            start_new_session=True,
        )
        client = DeckCraftMcpClient(
            proc=proc,
            allowed_read_roots=(inputs_dir, outputs_dir),
            allowed_write_roots=(outputs_dir,),
            timeout_seconds=timeout_seconds,
            cancel_event=cancel_event,
            gateway_hook=gateway_hook,
        )

        warnings: list[str] = []
        preview_pngs: dict[int, bytes] = {}
        slide_inspections: list[dict[str, Any]] = []
        doc_inspection: dict[str, Any] = {}

        try:
            protocol_version, server_version = client.initialize()

            client.call_tool(
                "new_presentation",
                {
                    "title": plan.title,
                    "aspectRatio": plan.aspectRatio,
                    "language": plan.language,
                    "fontFamily": font_family,
                },
            )

            for idx, slide_spec in enumerate(plan.slides, start=1):
                _emit_slide_sequence(
                    client,
                    slide_index=idx,
                    slide_spec=slide_spec,
                    font_family=font_family,
                    image_paths=image_paths,
                )

            doc_inspection = client.call_tool("inspect_document", {})
            for idx in range(1, len(plan.slides) + 1):
                slide_insp = client.call_tool("inspect_slide", {"slideIndex": idx})
                slide_inspections.append(slide_insp)
                if render_previews:
                    preview_path = outputs_dir / f"slide_{idx}.png"
                    render_res = client.call_tool(
                        "render_slide",
                        {"slideIndex": idx, "format": "png", "path": str(preview_path)},
                    )
                    png_bytes = _decode_render_slide_png(render_res, preview_path)
                    if png_bytes is not None:
                        preview_pngs[idx] = png_bytes
                    else:
                        warnings.append(f"DECKCRAFT_PREVIEW_MISSING_SLIDE_{idx}")

            client.call_tool("save_presentation", {"path": str(deckcraft_out)})
            client.call_tool("export", {"format": "pptx", "path": str(pptx_out)})
            if export_pdf:
                client.call_tool("export", {"format": "pdf", "path": str(pdf_out)})
        finally:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                _terminate_process_group(proc)

        if not pptx_out.is_file() or pptx_out.is_symlink():
            raise ArtifactGenError("WORKER_CRASH", "deckcraft-mcp did not produce pptx output")

        pptx_bytes = pptx_out.read_bytes()
        deckcraft_bytes = (
            deckcraft_out.read_bytes() if (deckcraft_out.is_file() and not deckcraft_out.is_symlink()) else None
        )
        pdf_bytes = pdf_out.read_bytes() if (export_pdf and pdf_out.is_file() and not pdf_out.is_symlink()) else None
        if export_pdf and pdf_bytes is None:
            warnings.append("DECKCRAFT_PDF_EXPORT_MISSING")

        return DeckCraftRenderResult(
            pptx_bytes=pptx_bytes,
            deckcraft_bytes=deckcraft_bytes,
            pdf_bytes=pdf_bytes,
            preview_pngs=preview_pngs,
            server_version=server_version,
            protocol_version=protocol_version,
            font_family=font_family,
            document_inspection=doc_inspection,
            slide_inspections=slide_inspections,
            audit_log=list(client.audit_log),
            warnings=warnings,
            external_gate_id=DECKCRAFT_EXTERNAL_GATE_ID,
            upstream_binary_verified=bool(status.get("upstreamBinaryVerified", False)),
            mock_tests_prove_upstream_compatibility=False,
        )
