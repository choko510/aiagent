"""Tool executors behind the Tool Gateway. An executor receives already-admitted, schema-valid arguments and a stable
effect key (= idempotency key towards the remote side). It must classify failures honestly:
  ExecutorFailed  - the effect certainly did not happen (safe to report FAILED)
  ExecutorUnknown - the request may have reached the remote side (ledger UNKNOWN; never auto-retried)
"""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import weakref
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from hashlib import sha256
from typing import Any, Protocol, cast
from urllib.parse import urlsplit

import httpx
from aiagent_core.config import Secret


class ExecutorFailed(Exception):
    pass


class ExecutorUnknown(Exception):
    pass


def is_authenticated_proxy_denial(status_code: int, headers: Mapping[str, str], permit: str | None) -> bool:
    """Verify HMAC proof on 403 x-aiagent-egress: denied so spoofed upstream 403s never look like pre-send denials."""
    if status_code != 403 or not permit:
        return False
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    if lowered.get("x-aiagent-egress") != "denied":
        return False
    proof = lowered.get("x-aiagent-egress-proof", "")
    code_part, sep, mac_part = proof.partition(":")
    if not sep or not code_part or not mac_part:
        return False
    key = sha256(permit.encode("utf-8")).digest()
    expected = hmac.new(key, f"DENIED:{code_part}".encode(), sha256).hexdigest()
    return hmac.compare_digest(mac_part, expected)


def valid_receipt(value: Any) -> bool:
    """Reject empty, truncated or malformed evidence before confirming an irreversible effect."""
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 120
        and value == value.strip()
        and all(ord(ch) >= 32 and ord(ch) != 127 for ch in value)
    )


@dataclass(frozen=True, slots=True)
class Destination:
    scheme: str
    host: str
    port: int
    method: str
    target_path: str | None = None
    body_sha256: str | None = None
    x_runtime_binding: str | None = None


class Executor(Protocol):
    def destination(self) -> Destination | None: ...
    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]: ...
    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None: ...


class MockSearchExecutor:
    """Read-only, deterministic, no network. Strictly restricted to test profile or allow_mock=True."""

    def __init__(self, *, allow_mock: bool = False) -> None:
        self._allow_mock = allow_mock

    def destination(self) -> Destination | None:
        return None

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        from aiagent_core import config

        from .search_router import CapabilityUnavailableError

        if not self._allow_mock and config.profile() != "test":
            raise CapabilityUnavailableError(
                "mock_search_disallowed_outside_test: MockSearchExecutor is restricted to AIAGENT_PROFILE=test",
                code="mock_search_disallowed_outside_test",
            )
        return {"result": f"widget price is 42 (query={args['query'][:100]})"}

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        return None


class HttpMessageExecutor:
    """Sends a message to a receiver over HTTP/HTTPS *through the Trusted Egress proxy* (single forward-proxy
    requests with a Sentinel permit, never CONNECT tunnels). The receiver credential is injected here only when
    the destination equals its bound recipient host."""

    def __init__(
        self,
        url: str,
        *,
        proxy: str | None,
        credential: Secret | None = None,
        credential_recipient: str | None = None,
        timeout_s: float = 10.0,
    ) -> None:
        self.url, self.proxy, self.timeout_s = url, proxy, timeout_s
        self.credential, self.credential_recipient = credential, credential_recipient
        p = urlsplit(url)
        self._dest = Destination(
            p.scheme, (p.hostname or "").lower(), p.port or (443 if p.scheme == "https" else 80), "POST"
        )

    def destination(self) -> Destination | None:
        return self._dest

    @asynccontextmanager
    async def _client(self, permit: str | None) -> AsyncIterator[httpx.AsyncClient]:
        from .providers import _stateless_cookie_jar

        del permit
        loop = asyncio.get_running_loop()
        pool_map: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] | None = getattr(
            self, "_pooled_clients", None
        )
        if pool_map is None:
            pool_map = weakref.WeakKeyDictionary()
            self._pooled_clients = pool_map
        cli = pool_map.get(loop)
        if cli is None or cli.is_closed:
            stale_clients = [c for lp, c in list(pool_map.items()) if lp is not loop]
            for lp in [lp for lp in list(pool_map.keys()) if lp is not loop]:
                pool_map.pop(lp, None)
            for stale_cli in stale_clients:
                if not stale_cli.is_closed:
                    try:
                        await stale_cli.aclose()
                    except Exception:
                        pass
            cli = httpx.AsyncClient(
                proxy=None,
                timeout=self.timeout_s,
                trust_env=False,
                follow_redirects=False,
                cookies=_stateless_cookie_jar(),
                limits=httpx.Limits(max_connections=16, max_keepalive_connections=8, keepalive_expiry=60.0),
            )
            pool_map[loop] = cli
        yield cli

    async def aclose(self) -> None:
        pool_map: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] | None = getattr(
            self, "_pooled_clients", None
        )
        if not pool_map:
            return
        clients = list(pool_map.values())
        pool_map.clear()
        for cli in clients:
            if not cli.is_closed:
                await cli.aclose()

    def _headers(self, effect_key: str) -> dict[str, str]:
        h = {"Idempotency-Key": effect_key}
        if self.credential is not None and self.credential_recipient == self._dest.host:
            h["Authorization"] = "Bearer " + self.credential.reveal()
        return h

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        from aiagent_core import config

        from .web_fetch import _send_via_forward_proxy, parse_safe_http_url

        if self.proxy is None and config.profile() == "production":
            raise ExecutorFailed("egress_proxy_required")

        payload = json.dumps(
            {"to": args["to"], "body": args["body"]}, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        headers = {**self._headers(effect_key), "Content-Type": "application/json"}

        if self.proxy is not None:
            parsed = parse_safe_http_url(self.url)
            status_code, _, raw_body, _ = await _send_via_forward_proxy(
                self.proxy,
                method="POST",
                parsed=parsed,
                permit=permit or "",
                extra_headers=headers,
                request_body=payload,
                max_bytes=65_536,
                timeout_s=self.timeout_s,
            )
        else:
            try:
                async with self._client(permit) as client:
                    r = await client.post(self.url, content=payload, headers=headers)
                status_code = r.status_code
                raw_body = r.content[:65_536]
            except httpx.ConnectError as e:
                raise ExecutorFailed("connect") from e  # nothing was sent: connection never established
            except httpx.HTTPError as e:
                raise ExecutorUnknown(type(e).__name__) from e  # request may have been delivered

        # Any response >= 400 after sending an irreversible POST without a verified pre-send Sentinel
        # denial leaves external side-effect state uncertain -> UNKNOWN (never FAILED / auto-retried).
        if status_code >= 400:
            raise ExecutorUnknown(f"http_{status_code}")
        try:
            body_obj = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            raise ExecutorUnknown("invalid_receipt") from e
        receipt = body_obj.get("receipt") if isinstance(body_obj, dict) else None
        if not isinstance(receipt, str) or not receipt:
            raise ExecutorUnknown("no_receipt")
        return {"receipt": receipt[:120]}

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        """Reconciliation: ask the receiver whether an effect with this idempotency key exists."""
        from .web_fetch import _send_via_forward_proxy, parse_safe_http_url

        base = self.url.rsplit("/", 1)[0]
        query_url = f"{base}/receipts/{effect_key}"
        if self.proxy is not None:
            parsed = parse_safe_http_url(query_url)
            status_code, _, raw_body, _ = await _send_via_forward_proxy(
                self.proxy,
                method="GET",
                parsed=parsed,
                permit=permit or "",
                extra_headers=self._headers(effect_key),
                request_body=None,
                max_bytes=65_536,
                timeout_s=self.timeout_s,
            )
            body_text = raw_body.decode("utf-8", "replace")
        else:
            async with self._client(permit) as client:
                r = await client.get(query_url, headers=self._headers(effect_key))
            status_code = r.status_code
            body_text = r.text
        # 404 is not proof of non-delivery: the receiver may have restarted,
        # forgotten its in-memory idempotency store, or expired its receipts.
        # No durable, strongly consistent negative-proof protocol is configured.
        if status_code != 200:
            return None
        try:
            data = json.loads(body_text)
        except ValueError:
            return None
        if not isinstance(data, dict) or not valid_receipt(data.get("receipt")):
            return None
        return {"sent": True, "receipt": data["receipt"]}


class SandboxCellExecutor:
    """`sandbox_exec` -> Execution Supervisor in the Untrusted Execution VM. The gateway signs a single-use grant
    bound to the admitted argv/cwd/run/lease/intent; the supervisor (no DB, no secrets, no network) verifies it. A lost
    connection after the request was delivered is UNKNOWN (the command may have run)."""

    def __init__(
        self,
        endpoint: str,
        rpc_key: bytes,
        grant_key: bytes,
        *,
        wall_ms: int = 60_000,
        memory_bytes: int = 512 * 1024 * 1024,
    ) -> None:
        self.endpoint, self.rpc_key, self.grant_key = endpoint, rpc_key, grant_key
        self.wall_ms, self.memory_bytes = wall_ms, memory_bytes
        self.context: dict[str, Any] = {}

    def destination(self) -> Destination | None:
        return None  # no Internet egress: the cell is offline; only this scoped RPC exists

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        import time
        import uuid

        from aiagent_core import config
        from aiagent_core.rpc import RpcClient
        from aiagent_domain.rpcwire import RpcAuthError, RpcError
        from aiagent_sandbox.grant import Grant, sign

        try:
            config.require_untrusted_admission("sandbox_executor")
        except config.UntrustedAdmissionError as exc:
            raise ExecutorFailed(f"ATTESTATION_REQUIRED: {exc}") from exc

        ctx = self.context.get(effect_key)
        if ctx is None:
            raise ExecutorFailed("no admission context")
        attempt_id = ctx.get("attempt_id")
        if (
            not isinstance(attempt_id, str)
            or not attempt_id
            or len(attempt_id) > 128
            or attempt_id.strip() != attempt_id
        ):
            raise ExecutorFailed("missing or invalid tool attempt")
        g = Grant(
            uuid.uuid4().hex,
            ctx["tenant_id"],
            ctx["task_id"],
            ctx["run_id"],
            ctx["intent_id"],
            ctx["lease_epoch"],
            tuple(args["argv"]),
            args["cwdRelative"],
            self.wall_ms,
            self.memory_bytes,
            int(time.time()) + 120,
            attempt_id=attempt_id,
            attempt_binding_version=1,
        )
        client = RpcClient(self.endpoint, "tool_gateway", self.rpc_key, timeout_s=self.wall_ms / 1000 + 30)
        try:
            res = await client.call(
                "exec.run", {"grant": sign(self.grant_key, g), "argv": args["argv"], "cwdRelative": args["cwdRelative"]}
            )
        except (RpcError, RpcAuthError) as e:
            # An RPC failure alone does not establish whether the Cell executed.
            raise ExecutorUnknown("sandbox RPC outcome unavailable") from e
        except ConnectionRefusedError as e:
            raise ExecutorFailed("cell unavailable") from e
        except (OSError, EOFError, TimeoutError) as e:
            raise ExecutorUnknown(type(e).__name__) from e
        if res.get("status") == "REFUSED":
            raise ExecutorFailed(str(res.get("reason")))
        if (
            res.get("status") != "EXITED"
            or res.get("attemptId") != attempt_id
            or type(res.get("exitCode")) is not int
            or type(res.get("timedOut")) is not bool
            or type(res.get("truncated")) is not bool
            or not isinstance(res.get("stdout"), str)
            or not isinstance(res.get("stderr"), str)
        ):
            # The command may have run, but its result cannot be trusted.
            raise ExecutorUnknown("invalid sandbox result")
        stdout, stderr = res["stdout"], res["stderr"]
        truncated = res["truncated"] or len(stdout) > 8000 or len(stderr) > 4000
        if res["timedOut"]:
            outcome = "TIMED_OUT"
        elif truncated:
            outcome = "OUTPUT_LIMIT"
        elif res["exitCode"] != 0:
            outcome = "NONZERO_EXIT"
        else:
            outcome = "EXITED_ZERO"
        # DONE/CONFIRMED means the Tool intent settled, not that this command succeeded.
        return {
            "toolAttemptId": g.attempt_id,
            "exitCode": res["exitCode"],
            "timedOut": res["timedOut"],
            "truncated": truncated,
            "outcome": outcome,
            "resourceLimit": "UNKNOWN",
            "stdout": stdout[:8000],
            "stderr": stderr[:4000],
        }

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        return None


# ---------------------------------------------------------------------------
# W2-05: Canonical Product Executors (CAMP-D Browser, CAMP-G Artifact/Evidence,
# CAMP-A Sandbox Pipeline) & W2-04 Web Extraction -> CanonicalEvidence Hook
# ---------------------------------------------------------------------------

CAMP_D_BROWSER_ACTION_MAP: dict[str, str] = {
    "browser.navigate": "browser_navigate",
    "browser_navigate": "browser_navigate",
    "browser.click": "browser_click",
    "browser_click": "browser_click",
    "browser.submit": "browser_submit",
    "browser_submit": "browser_submit",
    "browser.fill": "browser_fill",
    "browser_type": "browser_fill",
    "browser.select": "browser_select",
    "browser.press": "browser_press",
    "browser.scroll": "browser_scroll",
    "browser.wait": "browser_wait",
    "browser.screenshot": "browser_screenshot",
    "browser.dom_inspect": "browser_dom_inspect",
    "browser.page_content": "browser_page_content",
    "browser_snapshot": "browser_page_content",
    "browser.tab_manage": "browser_tab_manage",
    "browser.download": "browser_download",
    "browser_download": "browser_download",
    "browser.learned_action.record": "browser_record_learned_action",
    "browser.learned_action.replay": "browser_replay_learned_action",
    "browser_takeover_request": "browser_takeover_request",
    "browser_takeover_resume": "browser_takeover_resume",
}


class CampDBrowserToolExecutor:
    """Canonical CAMP-D browser action, takeover, and learned-action executor (W2-05).

    Routes both dotted (`browser.*`) and underscore (`browser_*`) tool keys to the
    underlying `BrowserSessionExecutor` and `TakeoverHandoffManager`, enforcing Human
    Takeover lease authority so Agent browser actions are blocked while a human
    takeover lease is active.
    """

    def __init__(
        self,
        db: Any = None,
        *,
        browser_executor: Any = None,
        takeover_controller: Any = None,
    ) -> None:
        self.db = db
        self._browser = browser_executor
        self._takeover = takeover_controller
        self.context: dict[str, dict[str, Any]] = {}

    def _resolve_takeover_controller(self) -> Any:
        if self._takeover is not None:
            return self._takeover
        live_obs = getattr(self._browser, "live_observer", None) if self._browser is not None else None
        if live_obs is not None and getattr(live_obs, "_takeover", None) is not None:
            return live_obs._takeover
        from aiagent_browser.takeover_controller import TakeoverHandoffManager

        self._takeover = TakeoverHandoffManager(db=self.db)
        return self._takeover

    @staticmethod
    def _normalize_tool_and_args(tool_name: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        mapped = CAMP_D_BROWSER_ACTION_MAP.get(tool_name)
        if mapped is None:
            raise ExecutorFailed(f"unsupported CAMP-D browser tool: {tool_name}")
        norm = dict(args)
        if "sessionId" not in norm and isinstance(norm.get("session_id"), str):
            norm["sessionId"] = norm["session_id"]
        norm.pop("session_id", None)
        if tool_name == "browser_type" and "value" not in norm:
            norm["value"] = str(norm.get("text") or "")
        return mapped, norm

    def _resolve_session_id(self, ctx: dict[str, Any], norm_args: dict[str, Any]) -> str | None:
        sid = norm_args.get("sessionId")
        if isinstance(sid, str) and sid.strip():
            return sid.strip()
        if self._browser is not None:
            task_sessions = getattr(self._browser, "_task_sessions", None)
            if isinstance(task_sessions, dict):
                scope_key = (
                    str(ctx.get("tenant_id") or ""),
                    str(ctx.get("owner_user_id") or ""),
                    str(ctx.get("task_id") or ""),
                )
                existing = task_sessions.get(scope_key)
                if existing is not None:
                    return str(existing[0])
        return None

    def _assert_agent_not_in_takeover(self, session_id: str | None, tenant_id: str | None) -> None:
        if not session_id:
            return
        from aiagent_browser.takeover_controller import TakeoverError

        controller = self._resolve_takeover_controller()
        try:
            controller.assert_agent_allowed(session_id, tenant_id=tenant_id)
        except TakeoverError as exc:
            raise ExecutorFailed(
                f"{exc.code}: human takeover lease is active; agent browser actions are blocked until handback"
            ) from exc
        # Also verify durable PG takeover lease state directly when DB is wired
        if self.db is not None and tenant_id:
            try:
                with self.db.tx(tenant=tenant_id) as c:
                    lease = c.execute(
                        "SELECT control_state FROM agent.browser_takeover_leases "
                        "WHERE tenant_id=%s AND session_id=%s AND revoked_at IS NULL AND expires_at > now() "
                        "ORDER BY granted_at DESC, generation DESC LIMIT 1",
                        (tenant_id, session_id),
                    ).fetchone()
                    if lease is not None:
                        control_state = str(lease.get("control_state") or "").upper()
                        if control_state not in ("AGENT", "REVOKED", "CLOSED"):
                            raise ExecutorFailed(
                                "AGENT_PAUSED_FOR_TAKEOVER: human takeover lease is active; "
                                "agent browser actions are blocked until handback"
                            )
            except ExecutorFailed:
                raise
            except Exception as exc:
                raise ExecutorFailed(
                    f"TAKEOVER_AUTHORITY_UNAVAILABLE: failed to verify durable browser takeover lease state "
                    f"({type(exc).__name__})"
                ) from exc

    def destination(self) -> Destination | None:
        if self._browser is not None:
            return cast(Destination | None, self._browser.destination())
        return None

    def destination_for_tool(
        self,
        tool: str,
        args: dict[str, Any],
        *,
        bound_form: dict[str, Any] | None = None,
        claim: Any = None,
        intent: Any = None,
    ) -> Destination | None:
        if tool in ("browser_takeover_request", "browser_takeover_resume"):
            return None
        if self._browser is None:
            return None
        mapped, norm = self._normalize_tool_and_args(tool, args)
        dest_fn = getattr(self._browser, "destination_for_tool", None)
        if callable(dest_fn):
            return cast(Destination | None, dest_fn(mapped, norm, bound_form=bound_form))
        return cast(Destination | None, self._browser.destination())

    def bind_request(self, tool: str, args: dict[str, Any], *, claim: Any) -> dict[str, Any] | None:
        if tool in ("browser_takeover_request", "browser_takeover_resume") or self._browser is None:
            return None
        mapped, norm = self._normalize_tool_and_args(tool, args)
        bind_fn = getattr(self._browser, "bind_request", None)
        if callable(bind_fn):
            return cast(dict[str, Any] | None, bind_fn(mapped, norm, claim=claim))
        return None

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        ctx = self.context.pop(effect_key, None)
        if ctx is None or "tool" not in ctx:
            raise ExecutorFailed("no admission context")
        raw_tool = str(ctx["tool"])
        mapped, norm_args = self._normalize_tool_and_args(raw_tool, args)
        tenant_id = str(ctx.get("tenant_id") or "") or None
        sid = self._resolve_session_id(ctx, norm_args)

        if mapped == "browser_takeover_request":
            reason = str(norm_args.get("reason") or norm_args.get("challengeKind") or "HUMAN_TAKEOVER_REQUESTED")
            if self.db is not None and tenant_id and sid:
                try:
                    with self.db.tx(tenant=tenant_id) as c:
                        c.execute(
                            "UPDATE agent.browser_sessions "
                            "SET state='NEEDS_LOGIN', takeover_reason=%s, updated_at=now() "
                            "WHERE tenant_id=%s AND id=%s AND closed_at IS NULL",
                            (reason[:256], tenant_id, sid),
                        )
                except Exception:
                    pass
            return {
                "status": "WAITING_INPUT",
                "sessionId": sid or "",
                "reason": reason,
                "challengeKind": str(norm_args.get("challengeKind") or "other"),
                "takeoverRequested": True,
            }

        if mapped == "browser_takeover_resume":
            controller = self._resolve_takeover_controller()
            if sid and controller.is_agent_paused(sid, tenant_id=tenant_id):
                raise ExecutorFailed(
                    "TAKEOVER_STILL_ACTIVE: human takeover lease is still active; complete handback before resuming"
                )
            if self._browser is not None and sid:
                sync_fn = getattr(self._browser, "_sync_takeover_resume_if_needed", None)
                auth_fn = getattr(self._browser, "_authority_from_ctx", None)
                if callable(sync_fn) and callable(auth_fn):
                    try:
                        authority = auth_fn(ctx)
                        await self._browser._on_persistent_loop(sync_fn(sid, authority))
                    except Exception:
                        pass
            return {
                "status": "RESUMED",
                "sessionId": sid or "",
                "agentAllowed": True,
            }

        # Enforce Human Takeover lease authority for ALL Agent browser actions
        self._assert_agent_not_in_takeover(sid, tenant_id)

        if self._browser is None:
            raise ExecutorFailed("BROWSER_EXECUTOR_UNAVAILABLE")

        if sid and "sessionId" not in norm_args and mapped != "browser_navigate":
            norm_args["sessionId"] = sid

        forwarded_ctx = dict(ctx)
        forwarded_ctx["tool"] = mapped
        self._browser.context[effect_key] = forwarded_ctx
        try:
            return cast(dict[str, Any], await self._browser.execute(effect_key, norm_args, permit))
        finally:
            self._browser.context.pop(effect_key, None)

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        if self._browser is not None:
            return cast(dict[str, Any] | None, await self._browser.query(effect_key, permit))
        return None


class CampGArtifactRevisionExecutor:
    """Executes CAMP-G `artifact_revision` (and `generate_artifact` fallback) via ArtifactGenerationService (W2-05)."""

    def __init__(self, db: Any, *, artifact_gen_executor: Any = None) -> None:
        self.db = db
        self._artgen = artifact_gen_executor
        self.context: dict[str, dict[str, Any]] = {}

    def destination(self) -> Destination | None:
        return None

    def _get_artgen(self) -> Any:
        if self._artgen is None:
            if self.db is None:
                raise ExecutorFailed("ARTGEN_DB_UNAVAILABLE")
            from .artifact_gen_executor import ArtifactGenToolExecutor

            self._artgen = ArtifactGenToolExecutor(self.db)
        return self._artgen

    def _revise_sync(self, effect_key: str, ctx: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        from aiagent_artifact_generation.contracts import (
            ArtifactGenError,
            RevisionRequestV1,
            artgen_availability_decision,
        )
        from aiagent_artifact_generation.store import Principal
        from aiagent_core import config, control
        from aiagent_core.control import Claim

        allowed, reason = artgen_availability_decision(profile=config.profile())
        if not allowed:
            raise ExecutorFailed(reason)
        if self.db is None:
            raise ExecutorFailed("ARTGEN_DB_UNAVAILABLE")

        claim = Claim(
            tenant_id=str(ctx["tenant_id"]),
            owner_user_id=str(ctx["owner_user_id"]),
            task_id=str(ctx["task_id"]),
            run_id=str(ctx["run_id"]),
            lease_epoch=int(ctx["lease_epoch"]),
            goal_revision=int(ctx["goal_revision"]),
            worker_ref=str(ctx["worker_ref"]),
            restore_incarnation=int(ctx["restore_incarnation"]),
        )
        with self.db.tx(tenant=claim.tenant_id) as c:
            try:
                control.check_current(c, claim)
            except control.ControlError as exc:
                raise ExecutorFailed(exc.code) from exc
            task = c.execute(
                "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                (claim.tenant_id, claim.task_id, claim.owner_user_id),
            ).fetchone()
            if task is None:
                raise ExecutorFailed("SCOPE_REVOKED")
            workspace_id = str(task["workspace_id"])
            if not control.scope_active(c, claim.tenant_id, claim.owner_user_id, workspace_id):
                raise ExecutorFailed("SCOPE_REVOKED")

        principal = Principal(claim.tenant_id, claim.owner_user_id, workspace_id)

        def _commit_tx_fence(c: Any) -> None:
            try:
                control.check_current(c, claim, for_update=True)
            except control.ControlError as exc:
                raise ArtifactGenError(exc.code, "run fence no longer current", http_status=409) from exc
            if not control.scope_active(c, claim.tenant_id, claim.owner_user_id, workspace_id):
                raise ArtifactGenError("SCOPE_REVOKED", "owner scope revoked", http_status=409)

        raw_instruction = str(args.get("instructions") or "").strip()
        rev_req = RevisionRequestV1(
            instruction=raw_instruction[:1000] if raw_instruction else None,
            fileName=args.get("fileName"),
            plan=args.get("plan") if isinstance(args.get("plan"), dict) else None,
            title=args.get("title"),
            idempotencyKey=str(args.get("idempotencyKey") or f"rev:{effect_key}"),
        )
        parent_id = str(args["parentArtifactId"])
        try:
            svc = self._get_artgen()._get_service()
            result = svc.revise(principal, parent_id, rev_req, commit_tx_fence=_commit_tx_fence)
        except ArtifactGenError as exc:
            if exc.code == "COMMIT_OUTCOME_UNKNOWN":
                raise ExecutorUnknown(exc.code) from exc
            raise ExecutorFailed(f"{exc.code}: {exc.message}"[:120]) from exc
        except Exception as exc:
            raise ExecutorFailed(f"ARTIFACT_REVISION_INVALID: {exc}"[:120]) from exc

        return {
            "receipt": f"artgen:{result['artifact']['artifactId']}",
            "parentArtifactId": parent_id,
            "parentSha256": result.get("parentSha256"),
            "revisionStatus": result.get("revisionStatus"),
            "artifact": result["artifact"],
            "manifest": result["manifest"],
            "inspection": result["inspection"],
        }

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        import asyncio

        ctx = self.context.pop(effect_key, None)
        if ctx is None:
            raise ExecutorFailed("no admission context")
        if str(ctx.get("tool") or "") == "generate_artifact":
            artgen = self._get_artgen()
            artgen.context[effect_key] = ctx
            try:
                return cast(dict[str, Any], await artgen.execute(effect_key, args, permit))
            finally:
                artgen.context.pop(effect_key, None)
        return await asyncio.to_thread(self._revise_sync, effect_key, ctx, args)

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        if self._artgen is not None:
            return cast(dict[str, Any] | None, await self._artgen.query(effect_key, permit))
        return None


class CampGCanonicalEvidenceExecutor:
    """Executes `canonical_evidence_query` via CanonicalEvidenceStore.export_for_verifier() with EvidenceAuthorityScope (W2-05)."""

    def __init__(self, db: Any = None, *, store: Any = None) -> None:
        self.db = db
        self._store = store
        self.context: dict[str, dict[str, Any]] = {}

    def destination(self) -> Destination | None:
        return None

    def _query_sync(self, ctx: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        from aiagent_core import control
        from aiagent_core.control import Claim
        from aiagent_core.evidence import CanonicalEvidenceStore, EvidenceAuthorityError, EvidenceAuthorityScope

        tenant_id = str(ctx["tenant_id"])
        owner_user_id = str(ctx["owner_user_id"])
        task_id = str(ctx.get("task_id") or "") or None
        run_id = str(ctx.get("run_id") or "") or None
        workspace_id = str(ctx.get("workspace_id") or "") or None

        if self.db is not None and task_id:
            with self.db.tx(tenant=tenant_id) as c:
                if {"run_id", "lease_epoch", "goal_revision", "worker_ref", "restore_incarnation"}.issubset(ctx):
                    claim = Claim(
                        tenant_id=tenant_id,
                        owner_user_id=owner_user_id,
                        task_id=task_id,
                        run_id=str(ctx["run_id"]),
                        lease_epoch=int(ctx["lease_epoch"]),
                        goal_revision=int(ctx["goal_revision"]),
                        worker_ref=str(ctx["worker_ref"]),
                        restore_incarnation=int(ctx["restore_incarnation"]),
                    )
                    try:
                        control.check_current(c, claim)
                    except control.ControlError as exc:
                        raise ExecutorFailed(exc.code) from exc
                row = c.execute(
                    "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                    (tenant_id, task_id, owner_user_id),
                ).fetchone()
                if row is None:
                    raise ExecutorFailed("SCOPE_REVOKED")
                workspace_id = str(row["workspace_id"])
                if not control.scope_active(c, tenant_id, owner_user_id, workspace_id):
                    raise ExecutorFailed("SCOPE_REVOKED")

        artifact_id = str(args["artifactId"]) if isinstance(args.get("artifactId"), str) else None
        claim_key = str(args["claimKey"]) if isinstance(args.get("claimKey"), str) else None
        authority = EvidenceAuthorityScope(
            tenant_id=tenant_id,
            owner_id=owner_user_id,
            workspace_id=workspace_id,
            source_artifact_id=artifact_id,
            task_id=task_id,
            run_id=run_id,
            caller_role="camp_a_result_verifier",
        )
        store = self._store if self._store is not None else CanonicalEvidenceStore(db=self.db)
        try:
            export = store.export_for_verifier(
                tenant_id,
                source_artifact_id=artifact_id,
                claim_key=claim_key,
                owner_id=owner_user_id,
                workspace_id=workspace_id,
                task_id=task_id,
                run_id=run_id,
                authority=authority,
            )
        except EvidenceAuthorityError as exc:
            raise ExecutorFailed(f"EVIDENCE_AUTHORITY_DENIED: {exc}"[:120]) from exc

        ev_ids = args.get("evidenceIds")
        if isinstance(ev_ids, list) and ev_ids:
            wanted = {str(x) for x in ev_ids if str(x)}
            filtered = [rec for rec in export.get("evidence", []) if str(rec.get("evidenceId") or "") in wanted]
            export["evidence"] = filtered
            export["counts"] = {
                "total": len(filtered),
                "verified": sum(1 for r in filtered if r.get("verificationStatus") == "verified"),
                "unverified": sum(1 for r in filtered if r.get("verificationStatus") == "unverified"),
                "lowConfidence": sum(1 for r in filtered if r.get("verificationStatus") == "low_confidence"),
                "contradictions": len(export.get("contradictions", [])),
            }
        if args.get("goalRevision") is not None:
            export["goalRevision"] = int(args["goalRevision"])
        return export

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        import asyncio

        del permit
        ctx = self.context.pop(effect_key, None)
        if ctx is None:
            raise ExecutorFailed("no admission context")
        return await asyncio.to_thread(self._query_sync, ctx, args)

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        del effect_key, permit
        return None


class ChatHistoryExecutor:
    """Executes read-only `chat_history_search` and `chat_read` tools strictly scoped to tenant/owner/workspace."""

    def __init__(self, db: Any = None) -> None:
        self.db = db
        self.context: dict[str, dict[str, Any]] = {}

    def destination(self) -> Destination | None:
        return None

    def _run_sync(self, ctx: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        from aiagent_core import control
        from aiagent_core.chat_context import rank_indirect_recall_chunks
        from aiagent_core.control import Claim
        from aiagent_core.logging import redact as redact_secrets

        if self.db is None:
            raise ExecutorFailed("CHAT_HISTORY_DB_UNAVAILABLE")

        tenant_id = str(ctx["tenant_id"])
        owner_user_id = str(ctx["owner_user_id"])
        task_id = str(ctx.get("task_id") or "") or None
        workspace_id = str(ctx.get("workspace_id") or "") or None

        with self.db.tx(tenant=tenant_id) as c:
            if task_id and {"run_id", "lease_epoch", "goal_revision", "worker_ref", "restore_incarnation"}.issubset(
                ctx
            ):
                claim = Claim(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    task_id=task_id,
                    run_id=str(ctx["run_id"]),
                    lease_epoch=int(ctx["lease_epoch"]),
                    goal_revision=int(ctx["goal_revision"]),
                    worker_ref=str(ctx["worker_ref"]),
                    restore_incarnation=int(ctx["restore_incarnation"]),
                )
                try:
                    control.check_current(c, claim)
                except control.ControlError as exc:
                    raise ExecutorFailed(exc.code) from exc

            if task_id:
                trow = c.execute(
                    "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                    (tenant_id, task_id, owner_user_id),
                ).fetchone()
                if trow is None:
                    raise ExecutorFailed("SCOPE_REVOKED")
                workspace_id = str(trow["workspace_id"])

            if not workspace_id or not control.scope_active(c, tenant_id, owner_user_id, workspace_id):
                raise ExecutorFailed("SCOPE_REVOKED")

            c.execute("SELECT set_config('aiagent.owner_user_id', %s, true)", (owner_user_id,))

            # Enforce originating chat/space cross_chat_recall_scope ('off' | 'space' | 'workspace')
            from aiagent_core.chat_context import normalize_recall_scope

            enforced_space_id: str | None = None
            if not task_id:
                raise ExecutorFailed("CROSS_CHAT_RECALL_DISABLED")
            origin_row = c.execute(
                "SELECT m.space_id::text AS space_id, sp.cross_chat_recall_scope"
                " FROM agent.ui_messages m"
                " JOIN agent.ui_spaces sp ON sp.id = m.space_id AND sp.tenant_id = m.tenant_id"
                " WHERE m.tenant_id = %s AND m.owner_user_id = %s AND m.task_id = %s"
                " ORDER BY m.created_at DESC LIMIT 1",
                (tenant_id, owner_user_id, task_id),
            ).fetchone()
            if origin_row is None:
                raise ExecutorFailed("CROSS_CHAT_RECALL_DISABLED")
            scope = normalize_recall_scope(origin_row.get("cross_chat_recall_scope"), default="workspace")
            if scope == "off":
                raise ExecutorFailed("CROSS_CHAT_RECALL_DISABLED")
            if scope == "space":
                enforced_space_id = str(origin_row["space_id"])

            tool_name = str(ctx.get("tool") or "").strip()
            is_search = (
                tool_name == "chat_history_search"
                if tool_name in ("chat_history_search", "chat_read")
                else ("query" in args and isinstance(args.get("query"), str))
            )
            if is_search:
                return self._search_chats(
                    c,
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    workspace_id=workspace_id,
                    enforced_space_id=enforced_space_id,
                    args=args,
                    rank_fn=rank_indirect_recall_chunks,
                )
            return self._read_chat(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                enforced_space_id=enforced_space_id,
                args=args,
                redact_fn=redact_secrets,
            )

    @staticmethod
    def _parse_opt_uuid(raw: Any, err_code: str) -> str | None:
        if raw is None:
            return None
        if not isinstance(raw, str) or not raw.strip():
            raise ExecutorFailed(err_code)
        import uuid as _uuid

        try:
            return str(_uuid.UUID(raw.strip()))
        except ValueError as exc:
            raise ExecutorFailed(err_code) from exc

    @classmethod
    def _search_chats(
        cls,
        c: Any,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        enforced_space_id: str | None = None,
        args: dict[str, Any],
        rank_fn: Any,
    ) -> dict[str, Any]:
        query = str(args.get("query") or "").strip()
        if not query:
            raise ExecutorFailed("INVALID_QUERY")
        limit = max(1, min(20, int(args.get("limit") or 8)))
        space_id = cls._parse_opt_uuid(args.get("spaceId"), "INVALID_QUERY")
        channel_id = cls._parse_opt_uuid(args.get("channelId"), "INVALID_QUERY")
        exclude_channel_id = cls._parse_opt_uuid(args.get("excludeChannelId"), "INVALID_QUERY")
        if enforced_space_id is not None:
            if space_id is not None and space_id != enforced_space_id:
                raise ExecutorFailed("CROSS_CHAT_SCOPE_RESTRICTED")
            space_id = enforced_space_id

        filters = [
            "m.tenant_id = %s",
            "m.owner_user_id = %s",
            "m.workspace_id = %s",
            "sp.deleted_at IS NULL",
            "ch.deleted_at IS NULL",
        ]
        params: list[Any] = [tenant_id, owner_user_id, workspace_id]
        if space_id:
            filters.append("m.space_id = %s")
            params.append(space_id)
        if channel_id:
            filters.append("m.channel_id = %s")
            params.append(channel_id)
        if exclude_channel_id:
            filters.append("m.channel_id <> %s")
            params.append(exclude_channel_id)
        where_sql = " AND ".join(filters)

        rows = c.execute(
            "SELECT m.channel_id, m.space_id, sp.name AS space_title, ch.name AS channel_title,"
            " m.source_message_id, m.role, m.chunk_text, m.content_digest, m.embedding_json, m.created_at"
            " FROM agent.ui_chat_memory_chunks m"
            " JOIN agent.ui_spaces sp ON sp.id = m.space_id AND sp.tenant_id = m.tenant_id"
            " JOIN agent.ui_channels ch ON ch.id = m.channel_id AND ch.tenant_id = m.tenant_id"
            f" WHERE {where_sql}"
            " ORDER BY m.created_at DESC LIMIT 400",
            tuple(params),
        ).fetchall()

        if not rows:
            # Fallback to raw finalized ui_messages so pre-existing chats remain searchable
            rows = c.execute(
                "SELECT m.channel_id, m.space_id, sp.name AS space_title, ch.name AS channel_title,"
                " m.id AS source_message_id, m.role, m.content AS chunk_text, m.created_at"
                " FROM agent.ui_messages m"
                " JOIN agent.ui_spaces sp ON sp.id = m.space_id AND sp.tenant_id = m.tenant_id"
                " JOIN agent.ui_channels ch ON ch.id = m.channel_id AND ch.tenant_id = m.tenant_id"
                f" WHERE {where_sql} AND m.role IN ('user', 'assistant') AND m.delivery_status = 'final'"
                " ORDER BY m.created_at DESC LIMIT 400",
                tuple(params),
            ).fetchall()

        ranked = rank_fn(
            query,
            rows,
            top_k=limit,
            min_score=0.05,
            max_tokens=8_000,
        )
        return {
            "query": query,
            "count": len(ranked),
            "items": [
                {
                    "channelId": item.channel_id,
                    "spaceId": item.space_id,
                    "spaceTitle": item.space_title,
                    "channelTitle": item.channel_title,
                    "messageId": item.source_message_id,
                    "role": item.role,
                    "excerpt": item.chunk_text,
                    "score": item.score,
                    "createdAt": item.created_at,
                }
                for item in ranked
            ],
        }

    @classmethod
    def _read_chat(
        cls,
        c: Any,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        enforced_space_id: str | None = None,
        args: dict[str, Any],
        redact_fn: Any,
    ) -> dict[str, Any]:
        channel_id = cls._parse_opt_uuid(args.get("channelId"), "INVALID_CHANNEL_ID")
        if not channel_id:
            raise ExecutorFailed("INVALID_CHANNEL_ID")
        thread_id = cls._parse_opt_uuid(args.get("threadId"), "INVALID_CHANNEL_ID")
        around_id = cls._parse_opt_uuid(args.get("aroundMessageId"), "INVALID_CHANNEL_ID")
        limit = max(1, min(100, int(args.get("limit") or 40)))

        ch = c.execute(
            "SELECT ch.id, ch.space_id, ch.name AS channel_title, sp.name AS space_title"
            " FROM agent.ui_channels ch"
            " JOIN agent.ui_spaces sp ON sp.id = ch.space_id AND sp.tenant_id = ch.tenant_id"
            " WHERE ch.id = %s AND ch.tenant_id = %s AND ch.owner_user_id = %s AND ch.workspace_id = %s"
            " AND ch.deleted_at IS NULL AND sp.deleted_at IS NULL",
            (channel_id, tenant_id, owner_user_id, workspace_id),
        ).fetchone()
        if ch is None:
            raise ExecutorFailed("CHAT_NOT_FOUND")
        if enforced_space_id is not None and str(ch["space_id"]) != enforced_space_id:
            raise ExecutorFailed("CROSS_CHAT_SCOPE_RESTRICTED")

        thread_cond = "AND thread_id = %s" if thread_id else "AND thread_id IS NULL"
        base_params: list[Any] = [tenant_id, owner_user_id, workspace_id, channel_id]
        if thread_id:
            base_params.append(thread_id)

        if around_id:
            pivot = c.execute(
                "SELECT created_at FROM agent.ui_messages"
                " WHERE id = %s AND tenant_id = %s AND owner_user_id = %s AND workspace_id = %s AND channel_id = %s",
                (around_id, tenant_id, owner_user_id, workspace_id, channel_id),
            ).fetchone()
            if pivot is not None:
                half = max(1, limit // 2)
                before = list(
                    reversed(
                        c.execute(
                            "SELECT id, role, content, created_at FROM agent.ui_messages"
                            f" WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND channel_id=%s {thread_cond}"
                            " AND role IN ('user','assistant') AND delivery_status='final' AND created_at <= %s"
                            " ORDER BY created_at DESC, id DESC LIMIT %s",
                            (*base_params, pivot["created_at"], half),
                        ).fetchall()
                    )
                )
                after = c.execute(
                    "SELECT id, role, content, created_at FROM agent.ui_messages"
                    f" WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND channel_id=%s {thread_cond}"
                    " AND role IN ('user','assistant') AND delivery_status='final' AND created_at > %s"
                    " ORDER BY created_at ASC, id ASC LIMIT %s",
                    (*base_params, pivot["created_at"], max(1, limit - len(before))),
                ).fetchall()
                msg_rows = [*before, *after]
            else:
                msg_rows = []
        else:
            msg_rows = list(
                reversed(
                    c.execute(
                        "SELECT id, role, content, created_at FROM agent.ui_messages"
                        f" WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND channel_id=%s {thread_cond}"
                        " AND role IN ('user','assistant') AND delivery_status='final'"
                        " ORDER BY created_at DESC, id DESC LIMIT %s",
                        (*base_params, limit),
                    ).fetchall()
                )
            )

        items = []
        for r in msg_rows:
            created = r.get("created_at")
            items.append(
                {
                    "id": str(r["id"]),
                    "role": str(r["role"]),
                    "content": redact_fn(str(r.get("content") or "")),
                    "createdAt": created.isoformat() if hasattr(created, "isoformat") else str(created or ""),
                }
            )
        return {
            "channelId": str(ch["id"]),
            "spaceId": str(ch["space_id"]),
            "spaceTitle": str(ch.get("space_title") or ""),
            "channelTitle": str(ch.get("channel_title") or ""),
            "threadId": thread_id,
            "count": len(items),
            "items": items,
        }

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        import asyncio

        del permit
        ctx = self.context.pop(effect_key, None)
        if ctx is None:
            raise ExecutorFailed("no admission context")
        return await asyncio.to_thread(self._run_sync, ctx, args)

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        del effect_key, permit
        return None


class CampASandboxPipelineExecutor:
    """Executes `run_sandbox_pipeline` through ToolGateway with durable checkpoints (W2-05)."""

    def __init__(self, db: Any = None, *, tool_gateway: Any = None) -> None:
        self.db = db
        self._tool_gateway = tool_gateway
        self.context: dict[str, dict[str, Any]] = {}

    def destination(self) -> Destination | None:
        return None

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        del permit
        ctx = self.context.pop(effect_key, None)
        if ctx is None:
            raise ExecutorFailed("no admission context")
        if self.db is None:
            raise ExecutorFailed("PIPELINE_DB_UNAVAILABLE")
        gw = ctx.get("tool_gateway") or self._tool_gateway
        if gw is None:
            raise ExecutorFailed("PIPELINE_GATEWAY_UNAVAILABLE")

        from aiagent_core.control import Claim
        from aiagent_domain import sha256_hex
        from aiagent_runtime.pipelines import (
            PipelineControlAbort,
            PipelineDefinitionMismatchError,
            PipelineError,
            PipelineFenceError,
            PipelineStep,
            execute_tool_gateway_pipeline,
        )

        claim = Claim(
            tenant_id=str(ctx["tenant_id"]),
            owner_user_id=str(ctx["owner_user_id"]),
            task_id=str(ctx["task_id"]),
            run_id=str(ctx["run_id"]),
            lease_epoch=int(ctx["lease_epoch"]),
            goal_revision=int(ctx["goal_revision"]),
            worker_ref=str(ctx["worker_ref"]),
            restore_incarnation=int(ctx["restore_incarnation"]),
        )
        pipeline_id = str(args["pipeline_id"])
        parent_tc_id = str(ctx.get("tool_call_id") or effect_key)
        parsed_steps: list[PipelineStep] = []
        for raw in args.get("steps") or ():
            if not isinstance(raw, dict):
                raise ExecutorFailed("PIPELINE_INVALID_STEP")
            parsed_steps.append(
                PipelineStep(
                    step_id=str(raw["step_id"]),
                    tool_name=str(raw["tool_name"]),
                    args=dict(raw["args"]),
                    depends_on=tuple(str(d) for d in (raw.get("depends_on") or ()) if str(d).strip()),
                    max_retries=int(raw.get("max_retries", 0)),
                    idempotency_key=str(raw["idempotency_key"]) if raw.get("idempotency_key") else None,
                    timeout_s=float(raw["timeout_s"]) if raw.get("timeout_s") is not None else None,
                )
            )

        async def _gw_submit(step_tool: str, step_args: dict[str, Any], idem_key: str) -> dict[str, Any]:
            tag = sha256_hex(f"{pipeline_id}:{idem_key}")[:24]
            return cast(dict[str, Any], await gw.submit(claim, f"{parent_tc_id}__pipe__{tag}", step_tool, step_args))

        try:
            res = await execute_tool_gateway_pipeline(
                db=self.db,
                tenant_id=claim.tenant_id,
                task_id=claim.task_id,
                run_id=claim.run_id,
                pipeline_id=pipeline_id,
                steps=parsed_steps,
                tool_gateway_submit=_gw_submit,
                expected_lease_epoch=claim.lease_epoch,
                expected_goal_revision=claim.goal_revision,
                expected_restore_incarnation=claim.restore_incarnation,
                require_registered_tools=True,
            )
        except PipelineControlAbort as exc:
            raise ExecutorFailed(exc.code) from exc
        except PipelineFenceError as exc:
            raise ExecutorFailed("FENCED") from exc
        except PipelineDefinitionMismatchError as exc:
            raise ExecutorFailed(f"PIPELINE_DEFINITION_MISMATCH: {exc}"[:120]) from exc
        except PipelineError as exc:
            raise ExecutorFailed(str(exc)[:120]) from exc

        if res.unknown_effect:
            raise ExecutorUnknown(f"pipeline_unknown:{res.failed_step_id or pipeline_id}")
        if res.cancelled:
            raise ExecutorFailed("CANCELLED")
        return {
            "pipeline_id": res.pipeline_id,
            "succeeded": res.succeeded,
            "outputs": res.outputs,
            "artifact_refs": res.artifact_refs,
            "effect_receipts": res.effect_receipts,
            "failed_step_id": res.failed_step_id,
            "error": res.error,
        }

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        del effect_key, permit
        return None


def persist_web_extraction_to_canonical_evidence(
    db: Any,
    ctx: Mapping[str, Any],
    args: Mapping[str, Any],
    payload: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """W2-04 persistence hook: project `web_extract_artifact` output into CAMP-G CanonicalEvidenceStore.

    Untrusted web content is ALWAYS persisted with `verification_status="unverified"` and explicit
    untrusted-web provenance; it is NEVER unconditionally promoted to `verified`.
    """
    if db is None:
        return [], []
    tenant_id = str(ctx.get("tenant_id") or "").strip()
    owner_id = str(ctx.get("owner_user_id") or "").strip()
    task_id = str(ctx.get("task_id") or "").strip() or None
    run_id = str(ctx.get("run_id") or "").strip() or None
    workspace_id = str(ctx.get("workspace_id") or "").strip()
    if not tenant_id or not owner_id:
        return [], []
    if not workspace_id and task_id:
        with db.tx(tenant=tenant_id) as c:
            row = c.execute(
                "SELECT workspace_id FROM agent.tasks WHERE tenant_id=%s AND id=%s AND owner_user_id=%s",
                (tenant_id, task_id, owner_id),
            ).fetchone()
            if row is not None:
                workspace_id = str(row["workspace_id"])
    if not workspace_id:
        workspace_id = f"ws:{tenant_id}"

    import uuid as _uuid
    from datetime import UTC, datetime

    from aiagent_core.evidence import (
        CanonicalEvidenceStore,
        CanonicalEvidenceV1,
        CanonicalObservationV1,
        EvidenceAuthorityScope,
    )

    store = CanonicalEvidenceStore(db=db)
    source_artifact_id = str(payload.get("artifactId") or args.get("artifactId") or "").strip()
    if not source_artifact_id:
        return [], []

    raw_wex_art = payload.get("extractionArtifact")
    wex_art: Mapping[str, Any] = raw_wex_art if isinstance(raw_wex_art, Mapping) else {}
    raw_digest = (
        str(
            payload.get("sourceDigest")
            or wex_art.get("sourceDigest")
            or (payload.get("evidenceProjection") or {}).get("sourceDigest")
            or ""
        )
        .strip()
        .lower()
    )
    if len(raw_digest) != 64 or any(ch not in "0123456789abcdef" for ch in raw_digest):
        raw_digest = sha256(
            json.dumps(payload, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    source_url = str(
        payload.get("sourceUrl") or wex_art.get("sourceUrl") or (wex_art.get("provenance") or {}).get("sourceUrl") or ""
    )
    evidence_reference = str(payload.get("evidenceReference") or "")
    goal_revision = ctx.get("goal_revision")
    parser_version = str(wex_art.get("extractionMethod") or "web_extraction:1.0")

    base_provenance: dict[str, Any] = {
        "trust_level": "untrusted_web",
        "unverified_web_content": True,
        "prompt_injection_guarded": True,
        "source_url": source_url,
        "evidence_reference": evidence_reference,
        "goal_revision": int(goal_revision) if goal_revision is not None else None,
    }

    raw_evidence = payload.get("evidence")
    items: list[Mapping[str, Any]] = (
        [item for item in raw_evidence if isinstance(item, Mapping)]
        if isinstance(raw_evidence, list) and raw_evidence
        else [
            {
                "claimKey": f"web_artifact:{source_artifact_id}",
                "claimSummary": str(payload.get("title") or payload.get("summary") or source_url or source_artifact_id)[
                    :500
                ],
                "locator": {"sourceUrl": source_url, "artifactId": source_artifact_id},
                "value": {"title": payload.get("title"), "sourceUrl": source_url},
                "confidence": 0.5,
            }
        ]
    )

    now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    authority = EvidenceAuthorityScope(
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        source_artifact_id=source_artifact_id,
        task_id=task_id,
        run_id=run_id,
        caller_role="web_extraction",
    )
    obs_ids: list[str] = []
    ev_ids: list[str] = []
    project_fn = getattr(store, "project_observation_and_evidence", None)
    for idx, item in enumerate(items[:50]):
        locator_json = dict(item.get("locator") or item.get("locator_json") or {"sourceUrl": source_url, "index": idx})
        claim_key = str(
            item.get("claimKey")
            or item.get("claim_key")
            or item.get("fieldKey")
            or f"web_claim:{source_artifact_id}:{idx}"
        )[:200]
        claim_summary = str(
            item.get("claimSummary")
            or item.get("claim_summary")
            or item.get("snippet")
            or item.get("rawValue")
            or claim_key
        )[:500]
        normalized_val = item.get("normalizedValue") or item.get("normalized_value") or item.get("value")
        norm_dict = dict(normalized_val) if isinstance(normalized_val, Mapping) else {"value": normalized_val}
        confidence = float(item.get("confidence", 0.5)) if isinstance(item.get("confidence"), (int, float)) else 0.5
        provenance_json = {**base_provenance}
        if isinstance(item.get("provenance"), Mapping):
            for pk, pv in item["provenance"].items():
                if pk not in ("trust_level", "unverified_web_content", "prompt_injection_guarded"):
                    provenance_json[pk] = pv

        if callable(project_fn):
            obs_id = f"obs_{_uuid.uuid4().hex}"
            ev_id = f"evd_{_uuid.uuid4().hex}"
            obs = CanonicalObservationV1(
                observation_id=obs_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                source_artifact_id=source_artifact_id,
                source_artifact_kind="web_extraction",
                content_hash=raw_digest,
                parser_version=parser_version,
                observation_type="claim_candidate",
                payload_json={"claimKey": claim_key, "claimSummary": claim_summary, "normalizedValue": norm_dict},
                locator_json=locator_json,
                confidence=confidence,
                quality_flags_json=("untrusted_web", "unverified_web_content", "prompt_injection_guarded"),
                provenance_json=provenance_json,
                observed_at=now_iso,
                created_at=now_iso,
                task_id=task_id,
                run_id=run_id,
            )
            ev = CanonicalEvidenceV1(
                evidence_id=ev_id,
                tenant_id=tenant_id,
                owner_id=owner_id,
                workspace_id=workspace_id,
                observation_id=obs_id,
                source_artifact_id=source_artifact_id,
                claim_key=claim_key,
                claim_summary=claim_summary,
                normalized_value_json=norm_dict,
                verification_status="unverified",
                confidence=confidence,
                provenance_json=provenance_json,
                observed_at=now_iso,
                created_at=now_iso,
                task_id=task_id,
                run_id=run_id,
            )
            saved_obs, saved_evs = project_fn(obs, (ev,), authority=authority)
            obs_ids.append(str(saved_obs.observation_id))
            for sev in saved_evs:
                ev_ids.append(str(sev.evidence_id))
        else:
            saved_obs, saved_ev = store.ingest_external_observation(
                tenant_id,
                owner_id,
                workspace_id,
                source_artifact_id=source_artifact_id,
                source_artifact_kind="web_extraction",
                content_hash=raw_digest,
                parser_version=parser_version,
                observation_type="claim_candidate",
                payload={"claimKey": claim_key, "claimSummary": claim_summary, "normalizedValue": norm_dict},
                locator=locator_json,
                confidence=confidence,
                quality_flags=("untrusted_web", "unverified_web_content", "prompt_injection_guarded"),
                provenance=provenance_json,
                claim_key=claim_key,
                claim_summary=claim_summary,
                normalized_value=norm_dict,
                verification_status="unverified",
                task_id=task_id,
                run_id=run_id,
            )
            if saved_obs is not None:
                obs_ids.append(str(saved_obs.observation_id))
            if saved_ev is not None:
                ev_ids.append(str(saved_ev.evidence_id))
    return obs_ids, ev_ids


class PersistingWebExtractionExecutor:
    """Wraps WebExtractionToolExecutor with the W2-04 CanonicalEvidenceStore persistence hook."""

    def __init__(self, inner: Any, *, db: Any = None) -> None:
        self._inner = inner
        self.db = db if db is not None else getattr(inner, "db", None)
        self.context: dict[str, dict[str, Any]] = inner.context

    @property
    def service(self) -> Any:
        return self._inner.service

    @property
    def artifact_sink(self) -> Any:
        return self._inner.artifact_sink

    def record_fetch_response(self, ctx: dict[str, Any], response: Any) -> str | None:
        return cast(str | None, self._inner.record_fetch_response(ctx, response))

    def record_browser_snapshot(
        self,
        ctx: dict[str, Any],
        snapshot: Any,
        *,
        base_url: str | None = None,
        html_bytes: bytes | None = None,
    ) -> str | None:
        return cast(
            str | None, self._inner.record_browser_snapshot(ctx, snapshot, base_url=base_url, html_bytes=html_bytes)
        )

    def destination(self) -> Destination | None:
        return cast(Destination | None, self._inner.destination())

    async def execute(self, effect_key: str, args: dict[str, Any], permit: str | None) -> dict[str, Any]:
        import asyncio

        ctx_snapshot = dict(self.context.get(effect_key) or {})
        payload = await self._inner.execute(effect_key, args, permit)
        if self.db is not None and isinstance(payload, dict) and ctx_snapshot:
            obs_ids, ev_ids = await asyncio.to_thread(
                persist_web_extraction_to_canonical_evidence,
                self.db,
                ctx_snapshot,
                args,
                payload,
            )
            if obs_ids:
                payload["canonicalObservationIds"] = obs_ids
            if ev_ids:
                payload["canonicalEvidenceIds"] = ev_ids
        return cast(dict[str, Any], payload)

    async def query(self, effect_key: str, permit: str | None = None) -> dict[str, Any] | None:
        return cast(dict[str, Any] | None, await self._inner.query(effect_key, permit))


def build_multimodal_executor_from_env(db: Any) -> Executor | None:
    """Build the unified trusted MultimodalToolExecutor wired with SubprocessJailParserExecutor (R16-05)."""
    from aiagent_core import config
    from aiagent_multimodal.limits import mmi_availability_decision

    mmi_profile = config.profile()
    mmi_ok, mmi_reason = mmi_availability_decision(profile=mmi_profile, require_worker_rpc_secret=False)
    if db is None or not mmi_ok:
        return None
    from aiagent_multimodal.jail_executor import SubprocessJailParserExecutor
    from aiagent_multimodal.pipeline import AsrWorkerOnlyParserExecutor

    from .multimodal_executor import MultimodalToolExecutor

    if mmi_profile == "production" and mmi_reason == "OK_ASR_WORKER_ONLY":
        parser_exec: Any = AsrWorkerOnlyParserExecutor()
    else:
        strict_linux = os.environ.get("AIAGENT_MMI_STRICT_LINUX_JAIL", "0") == "1"
        parser_exec = SubprocessJailParserExecutor(strict_linux=strict_linux)
    return MultimodalToolExecutor(db, parser_executor=parser_exec)


def from_env(db: Any = None, *, sentinel: Any = None) -> dict[str, Executor]:
    from aiagent_core import config
    from aiagent_core.config import secret

    from .browser_executor import browser_from_env
    from .mcp_executor import mcp_from_env
    from .search_router import search_executor_from_env
    from .web_fetch import HttpFetchExecutor

    proxy_url = os.environ.get("AIAGENT_EGRESS_PROXY")
    allow_priv: frozenset[str] = frozenset()
    if config.profile() != "production" and os.environ.get("AIAGENT_WEB_FETCH_ALLOW_PRIVATE"):
        allow_priv = frozenset(x.strip() for x in os.environ["AIAGENT_WEB_FETCH_ALLOW_PRIVATE"].split(",") if x.strip())

    search_exec: Executor = search_executor_from_env(proxy=proxy_url, allow_private_addrs=allow_priv, db=db)

    out: dict[str, Executor] = {
        "mock_search": search_exec,
        "http_fetch": HttpFetchExecutor(proxy=proxy_url, allow_private_addrs=allow_priv),
    }
    bf = browser_from_env(db, search_executor=search_exec)
    if bf is not None:
        out["browser_fixture"] = bf
    url = os.environ.get("AIAGENT_MESSAGE_RECEIVER_URL")
    if url:
        out["http_message"] = HttpMessageExecutor(
            url,
            proxy=proxy_url,
            credential=secret("AIAGENT_MESSAGE_RECEIVER_TOKEN", required=False),
            credential_recipient=os.environ.get("AIAGENT_MESSAGE_RECEIVER_CREDENTIAL_HOST"),
        )
    cell = os.environ.get("AIAGENT_SANDBOX_ENDPOINT")
    if cell:
        rpc = secret("AIAGENT_SANDBOX_RPC_KEY")
        grant = secret("AIAGENT_SANDBOX_GRANT_KEY")
        assert rpc is not None and grant is not None
        out["sandbox_cell"] = SandboxCellExecutor(cell, bytes.fromhex(rpc.reveal()), bytes.fromhex(grant.reveal()))
    if db is not None:
        from .dev_github_executor import DevGitHubPrExecutor

        out["dev_github_pr"] = DevGitHubPrExecutor(db, proxy=proxy_url)
    mcp = mcp_from_env(db, sentinel)
    if mcp is not None:
        out["mcp"] = mcp
    if db is not None and (
        config.unlock_all_enabled()
        or os.environ.get("AIAGENT_SKILLS_ENABLED", "0").strip().lower() in {"1", "true", "yes", "on"}
    ):
        from pathlib import Path

        from aiagent_domain.tools import SKILLS_DIR
        from aiagent_skills.quarantine import QuarantineStore

        from .skill_executor import SkillToolExecutor

        root = Path(
            os.environ.get("AIAGENT_SKILL_QUARANTINE_DIR", str(Path.home() / ".aiagent" / "skill-quarantine"))
        ).expanduser()
        out["skill"] = SkillToolExecutor(db, QuarantineStore(root, forbidden_roots=(SKILLS_DIR,)))
    mmi_exec = build_multimodal_executor_from_env(db)
    if mmi_exec is not None:
        out["multimodal"] = mmi_exec
    from .device_dispatch import DeviceAuthoritySigner, RpcDeviceDispatcher
    from .device_executor import (
        CanonicalCloudFallbackHandler,
        DeviceExecutor,
        device_real_drivers_enabled,
        resolve_control_signing_key,
        resolve_rpc_key_for_caller,
    )

    dev_profile = config.profile()
    dev_ok, _ = device_real_drivers_enabled(profile=dev_profile)
    dev_endpoint = os.environ.get("AIAGENT_DEVICE_GATEWAY_ENDPOINT", "").strip()
    if db is not None and dev_ok and dev_endpoint:
        dev_rpc_key = resolve_rpc_key_for_caller("tool_gateway", required=True)
        assert dev_rpc_key is not None
        resolved_signing = resolve_control_signing_key(required=(dev_profile == "production"))
        signer = (
            DeviceAuthoritySigner(resolved_signing.to_ed25519_private_key())
            if resolved_signing is not None
            else DeviceAuthoritySigner()
        )
        out["device"] = DeviceExecutor(
            db,
            dispatcher=RpcDeviceDispatcher(dev_endpoint, dev_rpc_key, caller="tool_gateway"),
            signer=signer,
            cloud_fallback_handler=CanonicalCloudFallbackHandler(out),
        )

    from aiagent_web_extraction.service import web_extraction_availability_decision

    webext_ok, _ = web_extraction_availability_decision(profile=config.profile())
    web_exec: Any = None
    if webext_ok:
        from .browser_executor import BrowserSessionExecutor
        from .extraction_executor import WebExtractionToolExecutor

        inner_web_exec = WebExtractionToolExecutor(db)
        web_exec = PersistingWebExtractionExecutor(inner_web_exec, db=db) if db is not None else inner_web_exec
        out["web_extraction"] = web_exec
        http_fetch = out.get("http_fetch")
        if isinstance(http_fetch, HttpFetchExecutor):
            http_fetch.artifact_sink = web_exec.record_fetch_response
        browser_exec = out.get("browser_fixture")
        if isinstance(browser_exec, BrowserSessionExecutor):
            browser_exec.artifact_sink = web_exec.record_browser_snapshot

    from aiagent_artifact_generation.contracts import artgen_availability_decision

    artgen_ok, _ = artgen_availability_decision(profile=config.profile())
    if db is not None and artgen_ok:
        from .artifact_gen_executor import ArtifactGenToolExecutor

        out["artifact_gen"] = ArtifactGenToolExecutor(db)

    from aiagent_connectors.credentials import CredentialVaultCrypto
    from aiagent_connectors.service import connector_availability_decision
    from aiagent_connectors.x_v2.composition import XConnectorRuntimeBundle, build_x_connector_bundle
    from aiagent_connectors.x_v2.contracts import XProviderError
    from aiagent_intelligence import intelligence_availability_decision

    conn_ok, _ = connector_availability_decision(profile=config.profile())
    intel_ok, _ = intelligence_availability_decision(profile=config.profile())

    x_bundle: XConnectorRuntimeBundle | None = None
    crypto: CredentialVaultCrypto | None = None
    if db is not None and (conn_ok or intel_ok):
        from aiagent_connectors.dispatcher import ForwardProxyConnectorTransport

        crypto = CredentialVaultCrypto.from_env(allow_ephemeral_test_key=(config.profile() == "test"))
        from .sentinel_port import SentinelConnectorPermitIssuer

        _x_permit_issuer: Any = SentinelConnectorPermitIssuer(sentinel) if sentinel is not None else None
        _x_conn_transport = ForwardProxyConnectorTransport(proxy_url=proxy_url) if proxy_url else None
        try:
            x_bundle = build_x_connector_bundle(
                profile=config.profile(),
                db=db,
                crypto=crypto,
                egress_proxy_url=proxy_url,
                permit_issuer=_x_permit_issuer,
                connector_transport=_x_conn_transport,
            )
        except XProviderError:
            x_bundle = None

    if db is not None and conn_ok:
        from .connector_executor import ConnectorToolExecutor

        out["connector"] = ConnectorToolExecutor(
            db,
            proxy_url=proxy_url,
            crypto=crypto,
            sentinel=sentinel,
            x_bundle=x_bundle,
        )

    if intel_ok and db is not None:
        from .intelligence_executor import IntelligenceToolExecutor

        out["intelligence"] = IntelligenceToolExecutor(
            db,
            web_artifact_store=web_exec.service.store if web_exec is not None else None,
            x_router=x_bundle.router if x_bundle is not None else None,
        )
    out["camp_d_browser"] = CampDBrowserToolExecutor(db, browser_executor=bf)
    if db is not None and artgen_ok:
        out["camp_g_artifact"] = CampGArtifactRevisionExecutor(db, artifact_gen_executor=out.get("artifact_gen"))
    else:
        out["camp_g_artifact"] = CampGArtifactRevisionExecutor(db)
    out["camp_g_evidence"] = CampGCanonicalEvidenceExecutor(db)
    out["camp_a_pipeline"] = CampASandboxPipelineExecutor(db)
    return out
