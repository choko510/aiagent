"""Official CLI runner (Codex CLI & conditional Claude Code / SIWC feature gates) (Spec Sections 4, 5, 6.5)."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import tempfile
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .ai_connections_crypto import AiConnectionCrypto, redact_secrets

MAX_CODEX_AUTH_BYTES = 256 * 1024  # 256 KiB
ALLOWED_CLI_EVENT_TYPES: frozenset[str] = frozenset(
    {"started", "progress", "approval_required", "completed", "failed", "cancelled"}
)
MAX_RETRY_AFTER_CAP_S = 60.0


class CodexAuthValidationError(ValueError):
    """Raised when a Codex auth.json payload fails strict ChatGPT login validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class FeatureDisabledError(RuntimeError):
    """Raised when a conditionally gated subscription route is invoked while disabled."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class IsolationCheckError(RuntimeError):
    """Raised when the isolated CLI run directory cannot verify credential isolation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def is_claude_code_enabled(env: Mapping[str, str] | None = None) -> bool:
    environ = env if env is not None else os.environ
    return (environ.get("AIAGENT_ENABLE_CLAUDE_CODE_CLI") or "").strip() == "1"


def is_siwc_enabled(env: Mapping[str, str] | None = None) -> bool:
    environ = env if env is not None else os.environ
    return (environ.get("AIAGENT_ENABLE_SIWC_OAUTH") or "").strip() == "1"


def validate_codex_auth_json(raw_bytes: bytes) -> dict[str, Any]:
    """Strictly validate a Codex CLI ChatGPT-login auth.json payload (<= 256 KiB, no API keys)."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise CodexAuthValidationError("AUTH_INVALID_TYPE", "auth payload must be bytes")
    if len(raw_bytes) == 0:
        raise CodexAuthValidationError("AUTH_EMPTY", "auth payload is empty")
    if len(raw_bytes) > MAX_CODEX_AUTH_BYTES:
        raise CodexAuthValidationError(
            "AUTH_PAYLOAD_TOO_LARGE",
            f"auth payload exceeds maximum size of {MAX_CODEX_AUTH_BYTES} bytes",
        )
    try:
        text = bytes(raw_bytes).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CodexAuthValidationError("AUTH_INVALID_ENCODING", "auth payload must be valid UTF-8") from exc
    try:
        parsed = json.loads(text)
    except ValueError as exc:
        raise CodexAuthValidationError("AUTH_INVALID_JSON", "auth payload must be valid JSON") from exc
    if not isinstance(parsed, dict):
        raise CodexAuthValidationError("AUTH_INVALID_JSON", "auth payload must be a JSON object")

    # Reject any API-key or mixed credential format.
    for forbidden_key in ("OPENAI_API_KEY", "openai_api_key", "api_key", "apiKey"):
        if forbidden_key in parsed and parsed[forbidden_key] not in (None, ""):
            raise CodexAuthValidationError(
                "API_KEY_NOT_ALLOWED",
                "Codex CLI import accepts only ChatGPT OAuth login files, not API keys or mixed credentials",
            )
        if forbidden_key == "OPENAI_API_KEY" and forbidden_key in parsed:
            raise CodexAuthValidationError(
                "API_KEY_NOT_ALLOWED",
                "OPENAI_API_KEY field is forbidden in Codex ChatGPT login auth.json",
            )

    auth_mode = parsed.get("auth_mode")
    if auth_mode is not None and auth_mode != "chatgpt":
        raise CodexAuthValidationError(
            "UNSUPPORTED_AUTH_MODE",
            f"unsupported Codex auth_mode {auth_mode!r}; expected 'chatgpt'",
        )

    tokens = parsed.get("tokens")
    if not isinstance(tokens, dict):
        raise CodexAuthValidationError(
            "MISSING_OAUTH_TOKENS",
            "Codex ChatGPT auth.json must contain an OAuth 'tokens' object",
        )

    has_oauth_token = any(
        isinstance(tokens.get(k), str) and bool(str(tokens.get(k)).strip())
        for k in ("access_token", "refresh_token", "id_token")
    )
    if not has_oauth_token:
        raise CodexAuthValidationError(
            "MISSING_OAUTH_TOKENS",
            "Codex OAuth 'tokens' must include at least one of access_token, refresh_token, or id_token",
        )

    return parsed


def validate_claude_setup_token(token: str, *, env: Mapping[str, str] | None = None) -> str:
    """Validate a long-term `claude setup-token` value (gated behind AIAGENT_ENABLE_CLAUDE_CODE_CLI=1)."""
    if not is_claude_code_enabled(env):
        raise FeatureDisabledError(
            "CLAUDE_CODE_CLI_DISABLED",
            "Claude Code CLI is disabled (set AIAGENT_ENABLE_CLAUDE_CODE_CLI=1 to enable)",
        )
    if not isinstance(token, str) or not token.strip():
        raise CodexAuthValidationError("INVALID_SETUP_TOKEN", "Claude setup-token must be a non-empty string")
    cleaned = token.strip()
    if cleaned.startswith("{") or cleaned.endswith("}") or "claudeAiOauth" in cleaned or "accessToken" in cleaned:
        raise CodexAuthValidationError(
            "CREDENTIALS_JSON_REJECTED",
            "raw .credentials.json blobs are not accepted; provide the output of `claude setup-token`",
        )
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise CodexAuthValidationError(
            "INVALID_SETUP_TOKEN",
            "Claude setup-token must not contain whitespace or control characters",
        )
    if len(cleaned) < 16 or len(cleaned) > 4096:
        raise CodexAuthValidationError("INVALID_SETUP_TOKEN", "Claude setup-token length is out of range")
    return cleaned


@dataclass(frozen=True, slots=True)
class CliEvent:
    type: str
    payload: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class CliFailureDecision:
    classification: str  # RECONNECT_REQUIRED | CLI_INCOMPATIBLE | QUOTA_EXHAUSTED_HOLD | RATE_LIMITED_RETRY | OUTCOME_UNKNOWN_PARTIAL
    retryable: bool
    retry_after_s: float | None = None
    mark_reconnect_required: bool = False
    disable_connection: bool = False
    fallback_allowed: bool = False
    surface_partial: bool = False
    resumable: bool = False


def classify_cli_failure(
    *,
    exit_code: int,
    error_code: str | None = None,
    stderr_snippet: str = "",
    output_started: bool = False,
    tool_executed: bool = False,
    retry_after_s: float | None = None,
    attempt: int = 0,
    max_retries: int = 2,
) -> CliFailureDecision:
    """Classify an official CLI failure according to Spec Section 6.5 retry/fallback/isolation rules."""
    code_up = (error_code or "").strip().upper()
    err_low = stderr_snippet.lower()

    if code_up in ("AUTH_EXPIRED", "UNAUTHORIZED", "INVALID_GRANT", "LOGIN_REQUIRED") or any(
        tok in err_low for tok in ("auth expired", "invalid_grant", "401", "login required", "re-authenticate")
    ):
        return CliFailureDecision(
            classification="RECONNECT_REQUIRED",
            retryable=False,
            mark_reconnect_required=True,
            fallback_allowed=False,
        )

    if code_up in ("CLI_INCOMPATIBLE", "UNSUPPORTED_FLAG", "SCHEMA_INCOMPATIBLE") or any(
        tok in err_low for tok in ("unrecognized arguments", "unknown flag", "incompatible cli", "unsupported schema")
    ):
        return CliFailureDecision(
            classification="CLI_INCOMPATIBLE",
            retryable=False,
            disable_connection=True,
            fallback_allowed=False,
        )

    if code_up in ("QUOTA_EXHAUSTED", "USAGE_LIMIT", "BILLING_LIMIT") or any(
        tok in err_low for tok in ("quota exhausted", "usage limit reached", "subscription limit")
    ):
        return CliFailureDecision(
            classification="QUOTA_EXHAUSTED_HOLD",
            retryable=False,
            fallback_allowed=False,
        )

    # Once output started or a tool executed, NEVER auto-retry; surface partial + resume flag.
    if output_started or tool_executed:
        return CliFailureDecision(
            classification="OUTCOME_UNKNOWN_PARTIAL",
            retryable=False,
            fallback_allowed=False,
            surface_partial=True,
            resumable=True,
        )

    if code_up in ("RATE_LIMITED", "429") or "429" in err_low or "rate limit" in err_low:
        if attempt < max_retries:
            eff_retry = min(
                max(0.1, retry_after_s if retry_after_s is not None else 1.0),
                MAX_RETRY_AFTER_CAP_S,
            )
            return CliFailureDecision(
                classification="RATE_LIMITED_RETRY",
                retryable=True,
                retry_after_s=eff_retry,
                fallback_allowed=False,
            )
        return CliFailureDecision(
            classification="QUOTA_EXHAUSTED_HOLD",
            retryable=False,
            fallback_allowed=False,
        )

    del exit_code
    return CliFailureDecision(
        classification="OUTCOME_UNKNOWN_PARTIAL",
        retryable=False,
        fallback_allowed=False,
        surface_partial=False,
        resumable=True,
    )


@dataclass(slots=True)
class SubprocessOutcome:
    exit_code: int
    stdout_lines: list[str] = field(default_factory=list)
    stderr_snippet: str = ""
    error_code: str | None = None
    retry_after_s: float | None = None


@dataclass(slots=True)
class CodexRunResult:
    status: str  # completed | failed | cancelled
    events: list[CliEvent]
    exit_code: int
    next_generation: int | None = None
    sealed_auth_ciphertext: bytes | None = None
    sealed_auth_key_id: str | None = None
    reconnect_required: bool = False
    tools_disabled: bool = False
    failure: CliFailureDecision | None = None


SubprocessRunnerFn = Callable[[list[str], dict[str, str], Path, float], Awaitable[SubprocessOutcome]]


def _parse_jsonl_events(lines: list[str], *, secrets: list[str]) -> list[CliEvent]:
    events: list[CliEvent] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        ev_type = obj.get("type")
        if not isinstance(ev_type, str) or ev_type not in ALLOWED_CLI_EVENT_TYPES:
            continue
        # Sanitize payload strings so no secret leaks into structured events.
        safe_payload: dict[str, Any] = {}
        for k, v in obj.items():
            if k == "type":
                continue
            if isinstance(v, str):
                safe_payload[k] = redact_secrets(v, secrets)
            else:
                safe_payload[k] = v
        events.append(CliEvent(type=ev_type, payload=safe_payload))
    return events


def _normalize_allowed_scope(allowed_scope: Any) -> str:
    if isinstance(allowed_scope, str):
        cleaned = allowed_scope.strip()
        if not cleaned:
            raise ValueError("ALLOWED_SCOPE_REQUIRED")
        return cleaned
    if isinstance(allowed_scope, (list, tuple)):
        items = [str(x).strip() for x in allowed_scope if isinstance(x, str) and x.strip()]
        if not items:
            raise ValueError("ALLOWED_SCOPE_REQUIRED")
        return json.dumps(items, separators=(",", ":"))
    if isinstance(allowed_scope, Mapping):
        if not allowed_scope:
            raise ValueError("ALLOWED_SCOPE_REQUIRED")
        return json.dumps(dict(allowed_scope), sort_keys=True, separators=(",", ":"))
    raise ValueError("ALLOWED_SCOPE_REQUIRED")


def _read_auth_file_no_symlink(auth_file: Path) -> bytes | None:
    if not auth_file.exists() or auth_file.is_symlink():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(auth_file), flags)
    except OSError:
        return None
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_CODEX_AUTH_BYTES + 1:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _build_scrubbed_env(
    isolated_dir: Path,
    *,
    tools_disabled: bool,
    allowed_scope: str | None = None,
) -> dict[str, str]:
    safe_path = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    env: dict[str, str] = {
        "PATH": safe_path,
        "HOME": str(isolated_dir),
        "CODEX_HOME": str(isolated_dir),
        "XDG_CONFIG_HOME": str(isolated_dir / "config"),
        "XDG_CACHE_HOME": str(isolated_dir / "cache"),
        "TMPDIR": str(isolated_dir / "tmp"),
        "LANG": "C.UTF-8",
        "AIAGENT_CLI_TOOLS_DISABLED": "1" if tools_disabled else "0",
    }
    if allowed_scope is not None:
        env["AIAGENT_CLI_ALLOWED_SCOPE"] = allowed_scope
    return env


def _default_isolation_check(auth_file: Path, tool_env: Mapping[str, str]) -> bool:
    """Verify auth file permissions (0600) and that tool environment cannot access auth_file path."""
    try:
        dir_mode = auth_file.parent.stat().st_mode & 0o777
        file_mode = auth_file.stat().st_mode & 0o777
    except OSError:
        return False
    if dir_mode != 0o700 or file_mode != 0o600:
        return False
    # Tool env must not expose host HOME, Docker socket, or direct auth file path.
    if "DOCKER_HOST" in tool_env or "OPENAI_API_KEY" in tool_env:
        return False
    auth_str = str(auth_file)
    return all(auth_str not in str(v) for v in tool_env.values())


async def _default_subprocess_runner(
    cmd: list[str],
    env: dict[str, str],
    cwd: Path,
    timeout_s: float,
) -> SubprocessOutcome:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
        cwd=str(cwd),
        start_new_session=True,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
    except (TimeoutError, asyncio.CancelledError):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            proc.kill()
        await proc.wait()
        raise
    return SubprocessOutcome(
        exit_code=proc.returncode if proc.returncode is not None else -1,
        stdout_lines=stdout_b.decode("utf-8", errors="replace").splitlines(),
        stderr_snippet=stderr_b.decode("utf-8", errors="replace")[:512],
    )


class OfficialCodexRunner:
    """Isolated, per-connection serialized runner for official Codex CLI delegated tasks."""

    def __init__(
        self,
        *,
        crypto: AiConnectionCrypto,
        base_run_dir: Path | None = None,
        subprocess_runner: SubprocessRunnerFn | None = None,
        isolation_checker: Callable[[Path, Mapping[str, str]], bool] | None = None,
        codex_binary: str = "codex",
    ) -> None:
        self._crypto = crypto
        self._base_run_dir = base_run_dir
        self._subprocess_runner = subprocess_runner or _default_subprocess_runner
        self._isolation_checker = isolation_checker or _default_isolation_check
        self._codex_binary = codex_binary
        self._locks: dict[str, asyncio.Lock] = {}

    def _lock_for(self, connection_id: str) -> asyncio.Lock:
        lock = self._locks.get(connection_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[connection_id] = lock
        return lock

    async def run_task(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str | None,
        connection_id: str,
        generation: int,
        sealed_auth_ciphertext: bytes,
        sealed_auth_key_id: str,
        prompt: str,
        timeout_s: float = 300.0,
        require_isolation: bool = False,
        extra_args: list[str] | None = None,
        allowed_scope: Any = None,
        on_reconnect_required: Callable[[str], None] | None = None,
    ) -> CodexRunResult:
        """Run a delegated Codex CLI task with concurrency=1 per connection and isolated auth.json."""
        aad = {
            "tenant_id": tenant_id,
            "owner_user_id": owner_user_id,
            "workspace_id": workspace_id,
            "connection_id": connection_id,
            "generation": generation,
            "purpose": "codex_cli_auth",
        }
        lock = self._lock_for(connection_id)
        async with lock:
            auth_plaintext = self._crypto.unseal(
                sealed_auth_ciphertext,
                key_id=sealed_auth_key_id,
                aad=aad,
            )
            parsed_auth = validate_codex_auth_json(auth_plaintext.encode("utf-8"))
            secret_values = [str(v) for v in (parsed_auth.get("tokens") or {}).values() if isinstance(v, str) and v]

            root = self._base_run_dir or Path(tempfile.mkdtemp(prefix="aiagent-codex-"))
            run_dir = root / f"{tenant_id}_{owner_user_id}_{connection_id}"
            run_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(run_dir, 0o700)
            for sub in ("config", "cache", "tmp"):
                sub_p = run_dir / sub
                sub_p.mkdir(exist_ok=True)
                os.chmod(sub_p, 0o700)

            normalized_scope = _normalize_allowed_scope(allowed_scope) if allowed_scope is not None else None
            auth_file = run_dir / "auth.json"
            original_bytes = auth_plaintext.encode("utf-8")
            if auth_file.is_symlink():
                raise IsolationCheckError("AUTH_SYMLINK_DETECTED", "refusing to overwrite symlinked auth.json")
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(auth_file), open_flags, 0o600)
            try:
                os.write(fd, original_bytes)
            finally:
                os.close(fd)
            os.chmod(auth_file, 0o600)

            try:
                tool_env = _build_scrubbed_env(run_dir, tools_disabled=False, allowed_scope=normalized_scope)
                isolated = self._isolation_checker(auth_file, tool_env)
                tools_disabled = False
                if not isolated:
                    if require_isolation:
                        raise IsolationCheckError(
                            "ISOLATION_UNVERIFIED",
                            "refusing Codex CLI execution because auth file isolation could not be verified",
                        )
                    tools_disabled = True
                    tool_env = _build_scrubbed_env(run_dir, tools_disabled=True, allowed_scope=normalized_scope)

                cmd = [self._codex_binary, "exec", "--json"]
                if tools_disabled:
                    cmd.append("--disable-tools")
                if extra_args:
                    cmd.extend(extra_args)
                cmd.append(prompt)

                try:
                    outcome = await self._subprocess_runner(cmd, tool_env, run_dir, timeout_s)
                except asyncio.CancelledError:
                    # On cancel, never restore old generation; notify caller if auth file was mutated/replaced.
                    current_bytes = _read_auth_file_no_symlink(auth_file)
                    mutated = current_bytes is None or current_bytes != original_bytes
                    if mutated and on_reconnect_required is not None:
                        on_reconnect_required(connection_id)
                    raise
                except TimeoutError:
                    current_bytes = _read_auth_file_no_symlink(auth_file)
                    mutated = current_bytes is None or current_bytes != original_bytes
                    if mutated and on_reconnect_required is not None:
                        on_reconnect_required(connection_id)
                    return CodexRunResult(
                        status="cancelled",
                        events=[CliEvent(type="cancelled", payload={"reason": "timeout"})],
                        exit_code=-1,
                        reconnect_required=mutated,
                        tools_disabled=tools_disabled,
                        failure=CliFailureDecision(
                            classification="OUTCOME_UNKNOWN_PARTIAL",
                            retryable=False,
                            fallback_allowed=False,
                            resumable=True,
                        ),
                    )

                events = _parse_jsonl_events(outcome.stdout_lines, secrets=secret_values)
                output_started = any(e.type in ("progress", "completed") for e in events)
                tool_executed = any(
                    e.type == "approval_required" or bool(e.payload.get("tool_executed")) for e in events
                )

                if outcome.exit_code == 0:
                    # Clean exit: refuse symlinked auth.json and seal updated auth.json into next generation.
                    if auth_file.is_symlink():
                        if on_reconnect_required is not None:
                            on_reconnect_required(connection_id)
                        raise IsolationCheckError(
                            "AUTH_SYMLINK_DETECTED",
                            "refusing to read symlinked auth.json after CLI execution",
                        )
                    next_gen = generation + 1
                    read_bytes = _read_auth_file_no_symlink(auth_file)
                    updated_bytes = read_bytes if read_bytes is not None else original_bytes
                    validate_codex_auth_json(updated_bytes)
                    next_aad = {**aad, "generation": next_gen}
                    ct, kid = self._crypto.seal(updated_bytes.decode("utf-8"), aad=next_aad)
                    return CodexRunResult(
                        status="completed",
                        events=events,
                        exit_code=0,
                        next_generation=next_gen,
                        sealed_auth_ciphertext=ct,
                        sealed_auth_key_id=kid,
                        reconnect_required=False,
                        tools_disabled=tools_disabled,
                    )

                # Abnormal exit: NEVER restore old generation; mark reconnect_required if auth state is unknown/mutated.
                current_bytes = _read_auth_file_no_symlink(auth_file)
                mutated_or_missing = (current_bytes is None) or (current_bytes != original_bytes)
                decision = classify_cli_failure(
                    exit_code=outcome.exit_code,
                    error_code=outcome.error_code,
                    stderr_snippet=redact_secrets(outcome.stderr_snippet, secret_values),
                    output_started=output_started,
                    tool_executed=tool_executed,
                    retry_after_s=outcome.retry_after_s,
                )
                return CodexRunResult(
                    status="failed",
                    events=events,
                    exit_code=outcome.exit_code,
                    reconnect_required=decision.mark_reconnect_required or mutated_or_missing,
                    tools_disabled=tools_disabled,
                    failure=decision,
                )
            finally:
                if auth_file.exists() or auth_file.is_symlink():
                    try:
                        auth_file.unlink()
                    except OSError:
                        pass
                if self._base_run_dir is None:
                    shutil.rmtree(root, ignore_errors=True)
