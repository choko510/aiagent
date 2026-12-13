# CAMP-G R6 — DeckCraft Productization (`SPEC-GAP-0010`, `SPEC-GAP-0070`, `AUD-DEV-002`)

## 1. Scope & Implementation Summary

R6 productizes the headless DeckCraft MCP integration in `aiagent-artifact-generation` while keeping `PythonPptxDeckRenderer` (`python-pptx`) as the mandatory default fallback backend.

| Artifact | Path | Purpose |
|---|---|---|
| Protocol Adapter | `backend/packages/artifact_generation/src/aiagent_artifact_generation/deckcraft_protocol.py` | Gateway-mediated, upstream `v0.16.0`-aligned stdio JSON-RPC 2.0 client, binary verification, allowlist enforcement, sandbox hygiene, and audit trail |
| Renderer Integration | `backend/packages/artifact_generation/src/aiagent_artifact_generation/renderers.py` | Delegates `deck_backend_status()` and `DeckCraftSlotRenderer.render()` to `deckcraft_protocol.py`; preserves `python-pptx` default and fail-closed `auto` fallback |
| Protocol & Harness Tests | `backend/packages/artifact_generation/tests/test_deckcraft_protocol.py` | Unit + end-to-end stdio JSON-RPC harness tests covering pinning, allowlist, full v0.16.0 tool sequence, multi-format outputs, timeout/cancel, and fallback |

## 2. Security & Isolation Controls

1. **SHA-256 Pinning, Symlink Rejection & Isolation Attestation**:
   * Controlled by `AIAGENT_DECKCRAFT_MCP_BIN`, `AIAGENT_DECKCRAFT_MCP_SHA256` (64 lowercase hex chars), and `AIAGENT_DECKCRAFT_ISOLATED` (`1`/`true`/`yes`/`on`).
   * Rejects missing binaries, symlinks (TOCTOU mitigation), missing isolation attestation, and SHA-256 digest mismatches via constant-time `hmac.compare_digest` — failing closed with `ArtifactGenError("POLICY_DENIED", ...)`.
2. **Strict MCP Tool Allowlist (12 Tools Only)**:
   * **Allowed**: `new_presentation`, `add_slide`, `add_text_box`, `set_text`, `insert_picture`, `insert_table`, `insert_chart`, `inspect_document`, `inspect_slide`, `render_slide`, `save_presentation`, `export`.
   * **Explicitly Blocked**: `run_command`, `batch`, `open_presentation`, `pointer`, `select_tool`, `key`, `type_text`, `screenshot`, `call_app`, and any unknown tool.
   * **Path Confinement**: Every filesystem path argument is validated before dispatch (rejecting `..`, symlinks, null bytes, URI schemes, and any path outside task-scoped `inputs/` for reads or `outputs/` for writes), complementing DeckCraft's `--automation-read-root` and `--automation-write-root` flags.
3. **Gateway Mediation Hook & Audit Trail**:
   * `DeckCraftGatewayHook` is invoked before every `tools/call`; returning `False` or raising `ArtifactGenError("POLICY_DENIED", ...)` aborts execution fail-closed.
   * Every tool call (allowed, blocked, or errored) is recorded as an immutable `DeckCraftToolCallRecord` with `call_index`, `tool_name`, `allowed`, `status`, `elapsed_ms`, and `error`.
4. **Subprocess Sandbox Hygiene & CJK Font Configuration**:
   * Spawns in a dedicated process group (`start_new_session=True`) with a scrubbed environment (`PATH`, `HOME`, `TMPDIR`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, `LANG`, `LC_ALL`, `DECKCRAFT_CJK_FONT`, optional `FONTCONFIG_PATH`), stripping all host credentials and `AIAGENT_*` secrets.
   * Refuses root (`uid == 0`) execution unless explicitly overridden (`AIAGENT_DECKCRAFT_ALLOW_ROOT=1` for container tests).
   * Enforces the upstream 16 MiB JSON-RPC frame cap (`MAX_MCP_FRAME_BYTES`), wall-clock timeout (`GENERATION_TIMEOUT`), and cooperative `threading.Event` cancellation (`CANCELLED`), reaping the entire process group via `SIGTERM` -> `SIGKILL`.
   * Passes CJK font configuration (`plan.fontFamily` or `IPAGothic` matching `fonts-ipafont-gothic` from R1) into both the scrubbed env and authoring calls.

## 3. Upstream `v0.16.0` Structured Tool Call Sequence

1. `initialize` (negotiates `protocolVersion` strictly within `("2025-06-18", "2025-03-26", "2024-11-05")`) + `notifications/initialized`.
2. `new_presentation` (`title`, `aspectRatio`, `language`, `fontFamily`).
3. Per slide in `PptxPlanV1.slides`:
   * `add_slide` (`slideIndex`, `layout`, `speakerNotes`)
   * `add_text_box` + `set_text` for title, optional subtitle, and optional bullets
   * Optional `insert_table`, `insert_chart`, and `insert_picture` (confined to `inputs/`)
4. Structural verification: `inspect_document` + per-slide `inspect_slide`.
5. Optional PNG preview rendering: per-slide `render_slide` -> validated PNG bytes (`\x89PNG\r\n\x1a\n`).
6. Persistence & export: `save_presentation` (`.deckcraft`) + `export` (`.pptx`, plus optional `.pdf`).

## 4. Default Backend Policy

* `PptxPlanV1.deckBackend` remains `"python-pptx"` by default (`PythonPptxDeckRenderer`).
* When `deckBackend="auto"` is requested and DeckCraft is unconfigured or fails binary/isolation verification, `render_plan()` falls back cleanly to `PythonPptxDeckRenderer` with warning `DECKCRAFT_UNCONFIGURED_FALLBACK_PYTHON_PPTX`.
* When `deckBackend="deckcraft-mcp"` is explicitly requested without a verified isolated binary, execution fails closed with `POLICY_DENIED`.

## 5. Upstream Binary Release Check & External Gate (`EXT-DECKCRAFT-01`)

Inspected upstream GitHub release `storytold/deckcraft` `v0.16.0` (published `2026-11-06`, commit `a3e2254d3de32ed1718f156f070b54a34b949b54`) via the GitHub Releases API:

* **Observed Linux assets**:
  * `deckcraft-0.16.0-linux-x86_64.tar.gz` (104.7 MB, `sha256:eed572b2f62395d0f5cfe246a728189651e95e4ecdf4c3e0ad87b77a3831e086`)
  * `deckcraft-0.16.0-linux-aarch64.tar.gz` (102.0 MB, `sha256:8258fca0d7e5647d22cce79a1be6cacb9c21426fb06812b90a893752feda1647`)
  * Also `.deb`, `.rpm`, `.AppImage`, `.flatpak`, `.pkg.tar.zst`, and `SHA256SUMS.txt` + `.asc` signatures.
  * Note: Upstream publishes a separate CLI-only archive for macOS (`deckcraft-cli-0.16.0-macos-universal.zip`), whereas Linux ships the ~105 MB full bundle tarballs/packages rather than a minimal headless-only CLI binary.
* **External Gate `EXT-DECKCRAFT-01` (BYO Pinned Binary — OPEN)**:
  * Because bundling a ~105 MB external desktop/CLI distribution into default backend images is undesirable and live Linux headless execution (shared library deps, CJK font rendering quality vs upstream issue `#786`, and PDF text-layer behavior vs `#1923`) has not been executed inside this sandbox, DeckCraft remains an **operator-provisioned BYO pinned binary** behind `EXT-DECKCRAFT-01`.
  * **Exit criteria for `EXT-DECKCRAFT-01`**: Operator extracts/pins the approved `deckcraft-cli` binary into the isolated worker image, records its SHA-256 in `AIAGENT_DECKCRAFT_MCP_SHA256`, sets `AIAGENT_DECKCRAFT_ISOLATED=1`, and passes live CJK PPTX/PDF/PNG smoke verification.
