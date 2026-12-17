"""Sentinel final authorization (09 sentinel-authority). Issues short-lived egress permits bound to ONE tool intent and
ONE destination (scheme/host/port/method), after re-checking the ledger, approval, run fence/goal/cancel and restore
incarnation. The Trusted Egress proxy verifies the permit again at send time (approval revoked in between -> denied).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from aiagent_core import config, control
from aiagent_core.control import Claim
from aiagent_core.db import Database
from aiagent_domain import canonical_json, uuid7
from aiagent_domain.rpcwire import RpcError
from aiagent_domain.tools import TOOLS

from .netpolicy import EgressDenied, normalize_host

PERMIT_TTL_S = 60
_PG_PERMIT_HOST = re.compile(r"^[a-z0-9.-]{1,253}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_PR_READ_ALLOWED_RE = re.compile(
    r"^(?:"
    r"pulls(?:/[1-9][0-9]*)?"
    r"|commits/[0-9a-fA-F]{7,64}/(?:check-runs|status)"
    r"|branches/[A-Za-z0-9._/-]+"
    r"|rules/branches/[A-Za-z0-9._/-]+"
    r"|git/ref/[A-Za-z0-9._/-]+"
    r")$"
)
_EMPTY_BODY_SHA256 = hashlib.sha256(b"").hexdigest()
_MCP_CONTROL_PURPOSES: dict[str, tuple[str, frozenset[str]]] = {
    "mcp_initialize": ("POST", frozenset({"initialize"})),
    "mcp_list": ("POST", frozenset({"tools/list"})),
    "mcp_ping": ("POST", frozenset({"ping"})),
    "mcp_stream": ("GET", frozenset()),
    "mcp_close": ("DELETE", frozenset()),
}
_CONNECTOR_PROVIDER_RE = re.compile(r"^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$")
_CONNECTOR_PATH_PARAM_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_CONNECTOR_CONTROL_OPS: dict[str, frozenset[str]] = {
    "oauth_exchange": frozenset({"POST"}),
    "oauth_refresh": frozenset({"POST"}),
    "connection_test": frozenset({"GET", "POST"}),
    "x_connector_runtime": frozenset({"GET", "POST"}),
    "gmail_channel_read": frozenset({"GET"}),
    "telegram_channel_api": frozenset({"GET", "POST"}),
}
_GMAIL_CHANNEL_ALLOWED_HOSTS: frozenset[str] = frozenset({"gmail.googleapis.com"})
_GMAIL_CHANNEL_READ_PATH_RE = re.compile(r"^/gmail/v1/users/me/(?:profile|history|messages(?:/[A-Za-z0-9_.-]+)?)$")
_TELEGRAM_CHANNEL_ALLOWED_HOSTS: frozenset[str] = frozenset({"api.telegram.org"})
_TELEGRAM_BOT_API_PATH_RE = re.compile(
    r"^/bot[0-9A-Za-z:_-]+/(?:getUpdates|sendMessage|setWebhook|deleteWebhook|getWebhookInfo|answerCallbackQuery|getMe)$"
)
_X_CONNECTOR_RUNTIME_HOSTS: frozenset[str] = frozenset(
    {
        "api.x.com",
        "x.com",
        "api.twitter.com",
        "abs.twimg.com",
        "pbs.twimg.com",
        "upload.twitter.com",
        "upload.x.com",
    }
)

_X_CONNECTOR_PROVIDERS: frozenset[str] = frozenset({"twifork", "twscrape", "official_x_api"})
_X_OFFICIAL_API_HOSTS: frozenset[str] = frozenset({"api.x.com", "upload.x.com"})
_X_SESSION_VERIFY_PATHS: frozenset[str] = frozenset(
    {
        "/1.1/account/verify_credentials.json",
        "/i/api/1.1/account/verify_credentials.json",
        "/1.1/account/settings.json",
        "/i/api/1.1/account/settings.json",
        "/i/api/graphql/Viewer",
        "/2/users/me",
    }
)
_X_SESSION_VERIFY_GQL_RE = re.compile(r"^/i/api/graphql/[A-Za-z0-9_-]+/(?:Viewer|UserByScreenName|UserByRestId)$")
_X_WRITE_PATH_RE = re.compile(
    r"(?:/(?:CreateTweet|DeleteTweet|FavoriteTweet|UnfavoriteTweet|CreateRetweet|DeleteRetweet"
    r"|CreateBookmark|DeleteBookmark|CreateFriendship|DestroyFriendship|FollowUser|UnfollowUser)$"
    r"|/friendships/(?:create|destroy)|/dm/(?:new|create)|/favorites/(?:create|destroy)"
    r"|/statuses/(?:update|destroy|retweet))",
    re.IGNORECASE,
)


def _is_x_session_verify_path(base_path: str) -> bool:
    return base_path in _X_SESSION_VERIFY_PATHS or bool(_X_SESSION_VERIFY_GQL_RE.fullmatch(base_path))


_X_RUN_TERMINAL_STATES: frozenset[str] = frozenset(
    {"CANCELLED", "CANCELLING", "PAUSED", "FAILED", "SUCCEEDED", "PARTIAL", "EXPIRED", "BUDGET_EXHAUSTED"}
)


def _decode_x_runtime_binding(binding_b64: str | None) -> dict[str, Any] | None:
    if not binding_b64 or not isinstance(binding_b64, str) or len(binding_b64) > 1024:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_-]+", binding_b64):
        return None
    try:
        pad = "=" * (-len(binding_b64) % 4)
        raw = base64.urlsafe_b64decode(binding_b64 + pad).decode("utf-8")
        obj = json.loads(raw)
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    pk = obj.get("pk")
    if pk not in ("user_run", "monitor_subscription", "user_session_verify"):
        return None
    cv = obj.get("cv")
    if not isinstance(cv, int) or isinstance(cv, bool) or cv < 1:
        return None
    pr = obj.get("pr")
    if pr is not None and (not isinstance(pr, int) or isinstance(pr, bool) or pr < 1):
        return None
    w = obj.get("w", False)
    if not isinstance(w, bool):
        return None
    cref = obj.get("cref")
    if cref is not None and (not isinstance(cref, str) or not cref or len(cref) > 160):
        return None
    purp = obj.get("purp")
    if purp is not None and (not isinstance(purp, str) or not purp or len(purp) > 64):
        return None
    sgen = obj.get("sgen")
    if sgen is not None and (not isinstance(sgen, int) or isinstance(sgen, bool) or sgen < 1):
        return None
    ct = obj.get("ct")
    if ct is not None and (not isinstance(ct, str) or not ct or len(ct) > 160):
        return None
    cg = obj.get("cg")
    if cg is not None and (not isinstance(cg, int) or isinstance(cg, bool) or cg < 1):
        return None
    return obj


def _connector_path_matches(pattern: str, req_path: str) -> bool:
    base_pattern = pattern.split("?", 1)[0]
    parts: list[str] = ["^"]
    pos = 0
    for m in _CONNECTOR_PATH_PARAM_RE.finditer(base_pattern):
        parts.append(re.escape(base_pattern[pos : m.start()]))
        parts.append(r"[^/]+")
        pos = m.end()
    parts.append(re.escape(base_pattern[pos:]))
    parts.append("$")
    return re.fullmatch("".join(parts), req_path) is not None


def _matches_origin_url(raw_url: str, scheme: str, host: str, port: int, target_path: str | None = None) -> bool:
    u = urlsplit(raw_url)
    u_scheme = u.scheme.lower()
    if not u_scheme or not u.hostname:
        return False
    try:
        u_host = normalize_host(u.hostname)
    except EgressDenied:
        return False
    u_port = u.port or (443 if u_scheme == "https" else 80)
    if (u_scheme, u_host, u_port) != (scheme, host, port):
        return False
    if target_path is not None:
        u_path = u.path or "/"
        req_path = target_path.split("?", 1)[0]
        if u_path != req_path:
            return False
        if u.query and target_path != f"{u_path}?{u.query}":
            return False
    return True


_SENSITIVE_TARGET_PATH_QUERY_KEYS = frozenset(
    {
        "key",
        "apikey",
        "api_key",
        "applicationid",
        "application_id",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "password",
        "auth",
        "sig",
        "signature",
        "code",
        "session",
    }
)


def _redact_target_path_query(target_path: str | None) -> str | None:
    """Redact sensitive query parameter values before persisting or matching egress_permits.target_path (R16-05)."""
    if not target_path or "?" not in target_path:
        return target_path
    base, raw_query = target_path.split("?", 1)
    parts: list[str] = []
    changed = False
    for segment in raw_query.split("&"):
        if "=" in segment:
            k, v = segment.split("=", 1)
            if k.strip().lower() in _SENSITIVE_TARGET_PATH_QUERY_KEYS and v:
                parts.append(f"{k}=***")
                changed = True
                continue
        parts.append(segment)
    return f"{base}?{'&'.join(parts)}" if changed else target_path


def _validate_target_path(target_path: str, *, max_len: int = 2048, max_path_len: int | None = None) -> None:
    if (
        not isinstance(target_path, str)
        or not target_path.startswith("/")
        or len(target_path) > max_len
        or "\\" in target_path
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in target_path)
    ):
        raise RpcError("BAD_REQUEST")
    path_only = target_path.split("?", 1)[0]
    if max_path_len is not None and len(path_only) > max_path_len:
        raise RpcError("BAD_REQUEST")
    lowered = path_only.lower()
    if "%2e" in lowered or "%2f" in lowered or "%5c" in lowered or "%00" in lowered:
        raise RpcError("BAD_REQUEST")
    if any(seg in (".", "..") for seg in path_only.split("/")):
        raise RpcError("BAD_REQUEST")


def _validate_dev_github_pr_read_path(repo: str, target_path: str | None) -> str:
    if not target_path:
        raise RpcError("BAD_REQUEST")
    _validate_target_path(target_path)
    if not _REPO_RE.fullmatch(repo) or any(part in (".", "..") for part in repo.split("/")):
        raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
    prefix = f"/repos/{repo}/"
    path_only = target_path.split("?", 1)[0]
    if not path_only.startswith(prefix):
        raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
    suffix = path_only[len(prefix) :]
    if not suffix or "" in suffix.split("/") or _PR_READ_ALLOWED_RE.fullmatch(suffix) is None:
        raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
    return target_path


def _derive_dev_github_pr_binding(safe_args: Any, *, intent_id: str, request_sha256: str) -> tuple[str, str]:
    """Independently derive canonical GitHub PR path and POST body SHA-256 (with intent correlation marker) (R2-10/R3-07)."""
    if not isinstance(safe_args, dict):
        raise RpcError("APPROVAL_INVALID")
    repo = str(safe_args.get("repository") or "")
    branch = str(safe_args.get("branch") or "")
    base_branch = str(safe_args.get("baseBranch") or "")
    title = safe_args.get("title")
    body = safe_args.get("body")
    draft = safe_args.get("draft")
    if (
        not _REPO_RE.fullmatch(repo)
        or any(part in (".", "..") for part in repo.split("/"))
        or not branch
        or not base_branch
        or not isinstance(title, str)
        or not title
        or not isinstance(body, str)
        or type(draft) is not bool
        or not intent_id
        or _SHA256_HEX_RE.fullmatch(request_sha256) is None
    ):
        raise RpcError("APPROVAL_INVALID")
    expected_path = f"/repos/{repo}/pulls"
    marker = f"<!-- aiagent-pr-intent:{intent_id}:{request_sha256[:16]} -->"
    base_body = body[:1900]
    rendered_body = f"{base_body}\n\n{marker}" if base_body else marker
    payload = canonical_json(
        {
            "title": title[:200],
            "body": rendered_body,
            "head": branch,
            "base": base_branch,
            "draft": draft,
        }
    ).encode("utf-8")
    return expected_path, hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True, slots=True)
class DestinationPolicy:
    name: str
    scheme: str
    host: str
    port: int
    methods: frozenset[str]
    allow_private: frozenset[str] = frozenset()
    identities: frozenset[str] = frozenset({"tool_gateway"})  # who may use it
    needs_permit: bool = True  # False only for standing destinations such as model providers


@dataclass(slots=True)
class EgressConfig:
    destinations: dict[str, DestinationPolicy] = field(default_factory=dict)
    static_tokens: dict[str, str] = field(default_factory=dict)  # identity -> token (non-permit identities)

    @classmethod
    def from_json(cls, text: str, *, production: bool) -> EgressConfig:
        raw = json.loads(text)
        out = cls()
        for name, d in raw.get("destinations", {}).items():
            allow_private = frozenset(d.get("allow_private", []))
            if allow_private and production:
                raise ValueError(f"destination {name}: allow_private is forbidden in production")
            if not bool(d.get("needs_permit", True)) and frozenset(d.get("identities", [])) != frozenset(
                {"model_gateway"}
            ):
                raise ValueError(f"destination {name}: static egress is reserved for model_gateway")
            raw_host = str(d["host"]).strip()
            if raw_host == "*":
                if (
                    name != "web-fetch"
                    or not bool(d.get("needs_permit", True))
                    or not set(d["methods"]) <= {"GET", "HEAD"}
                ):
                    raise ValueError(f"destination {name}: wildcard host is restricted to read-only permit web-fetch")
                norm_host = "*"
            else:
                norm_host = normalize_host(raw_host)
            out.destinations[name] = DestinationPolicy(
                name,
                d["scheme"],
                norm_host,
                int(d["port"]),
                frozenset(d["methods"]),
                allow_private,
                frozenset(d.get("identities", ["tool_gateway"])),
                bool(d.get("needs_permit", True)),
            )
        out.static_tokens = dict(raw.get("static_tokens", {}))
        return out

    def match(self, scheme: str, host: str, port: int) -> DestinationPolicy | None:
        for d in self.destinations.values():
            if (d.scheme, d.host, d.port) == (scheme, host, port):
                return d
        for d in self.destinations.values():
            if d.host == "*" and d.scheme in (scheme, "http*") and d.port in (0, port):
                return d
        return None


def _mac(key: bytes, *parts: Any) -> str:
    return hmac.new(key, "|".join(str(p) for p in parts).encode(), hashlib.sha256).hexdigest()


def _require_sentinel_admission() -> None:
    try:
        config.require_untrusted_admission("sentinel")
    except config.UntrustedAdmissionError as exc:
        raise RpcError("ATTESTATION_REQUIRED", str(exc)) from exc


class Sentinel:
    def __init__(self, db: Database, config: EgressConfig, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("sentinel key must be >= 32 bytes")
        self.db, self.config, self.key = db, config, key

    def authorize(
        self,
        claim: Claim,
        intent_id: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        *,
        target_path: str | None = None,
        body_sha256: str | None = None,
    ) -> str:
        _require_sentinel_admission()
        try:
            host = normalize_host(host)
        except EgressDenied as e:
            raise RpcError(e.code) from None
        if not _PG_PERMIT_HOST.fullmatch(host):
            raise RpcError("DESTINATION_NOT_ALLOWED")
        dest = self.config.match(scheme, host, port)
        if dest is None or not dest.needs_permit or method not in dest.methods or "tool_gateway" not in dest.identities:
            raise RpcError("DESTINATION_NOT_ALLOWED")
        if target_path is not None:
            _validate_target_path(target_path)
        if body_sha256 is not None and _SHA256_HEX_RE.fullmatch(body_sha256) is None:
            raise RpcError("BAD_REQUEST")
        with self.db.tx() as c:
            try:
                control.check_current(c, claim)
            except control.ControlError as e:
                raise RpcError(e.code) from None
            it = c.execute(
                "SELECT i.tool_key, i.status_code, i.goal_revision, i.request_sha256, i.safe_arguments_json,"
                " t.owner_user_id, a.decision_code, a.goal_revision AS apr_goal,"
                " a.owner_user_id AS apr_owner, a.request_sha256 AS apr_sha,"
                " (a.expires_at > now()) AS apr_alive"
                " FROM agent.tool_intents i"
                " JOIN agent.tasks t ON t.tenant_id=i.tenant_id AND t.id=i.task_id"
                " LEFT JOIN agent.approval_records a ON a.tenant_id=i.tenant_id AND a.tool_intent_id=i.id"
                " WHERE i.tenant_id=%s AND i.id=%s AND i.run_id=%s",
                (claim.tenant_id, intent_id, claim.run_id),
            ).fetchone()
            if it is None:
                raise RpcError("INTENT_NOT_FOUND")
            spec = TOOLS.get(it["tool_key"])
            deadline_epoch: int | None = None
            if spec is not None:
                if dest.name not in spec.egress:
                    raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
                approval_required = spec.approval_required
            elif str(it["tool_key"]).startswith("mcp_"):
                if method != "POST" or dest.host == "*":
                    raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
                mcp_row = c.execute(
                    "SELECT p.alias, p.approval_required, p.endpoint_scheme, p.endpoint_host, p.endpoint_port,"
                    " ra.state AS run_state, ra.lease_epoch AS ra_lease, ra.goal_revision AS ra_goal,"
                    " ra.restore_incarnation AS ra_restore, s.restore_incarnation AS cur_restore,"
                    " pin.revoked AS pin_revoked, (pin.expires_at > now()) AS pin_fresh,"
                    " ps.revoked AS ps_revoked, ps.config_epoch AS ps_cfg, pin.config_epoch AS pin_cfg,"
                    " ps.invalidation_epoch AS ps_inv, pin.invalidation_epoch AS pin_inv,"
                    " ps.surface_digest AS ps_surf, pin.surface_digest AS pin_surf,"
                    " ps.endpoint_fingerprint AS ps_ep, pin.endpoint_fingerprint AS pin_ep,"
                    " EXTRACT(EPOCH FROM p.deadline_at)::bigint AS deadline_epoch,"
                    " (p.deadline_at IS NULL OR p.deadline_at > now()) AS deadline_fresh"
                    " FROM agent.mcp_pending_intents p"
                    " JOIN agent.mcp_run_authority ra ON ra.tenant_id=p.tenant_id AND ra.run_id=p.run_id"
                    " JOIN agent.mcp_run_pins pin ON pin.tenant_id=p.tenant_id AND pin.run_id=p.run_id"
                    "   AND pin.provider_id=p.provider_id"
                    " JOIN agent.mcp_provider_state ps ON ps.tenant_id=p.tenant_id AND ps.owner_user_id=p.owner_user_id"
                    "   AND ps.provider_id=p.provider_id"
                    " JOIN agent.schema_control s ON s.singleton"
                    " WHERE p.tenant_id=%s AND p.tool_intent_id=%s AND p.run_id=%s",
                    (claim.tenant_id, intent_id, claim.run_id),
                ).fetchone()
                if (
                    mcp_row is None
                    or mcp_row["alias"] != it["tool_key"]
                    or (mcp_row["endpoint_scheme"], mcp_row["endpoint_host"], int(mcp_row["endpoint_port"]))
                    != (scheme, host, port)
                ):
                    raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
                if (
                    mcp_row["run_state"] != "ACTIVE"
                    or int(mcp_row["ra_lease"]) != claim.lease_epoch
                    or int(mcp_row["ra_goal"]) != claim.goal_revision
                    or int(mcp_row["ra_restore"]) != int(mcp_row["cur_restore"])
                    or bool(mcp_row["pin_revoked"])
                    or not bool(mcp_row["pin_fresh"])
                    or bool(mcp_row["ps_revoked"])
                    or int(mcp_row["ps_cfg"]) != int(mcp_row["pin_cfg"])
                    or int(mcp_row["ps_inv"]) != int(mcp_row["pin_inv"])
                    or mcp_row["ps_surf"] != mcp_row["pin_surf"]
                    or mcp_row["ps_ep"] != mcp_row["pin_ep"]
                ):
                    raise RpcError("MCP_AUTHORITY_DENIED")
                if not bool(mcp_row["deadline_fresh"]):
                    raise RpcError("DEADLINE_EXCEEDED")
                approval_required = bool(mcp_row["approval_required"])
                if mcp_row["deadline_epoch"] is not None:
                    deadline_epoch = int(mcp_row["deadline_epoch"])
            else:
                raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
            bound_path = target_path
            bound_body_sha = body_sha256
            if it["tool_key"] == "dev_github_pr":
                if method == "GET":
                    safe_args = it["safe_arguments_json"] if isinstance(it["safe_arguments_json"], dict) else {}
                    repo = str(safe_args.get("repository") or "")
                    bound_path = _validate_dev_github_pr_read_path(repo, target_path)
                else:
                    derived_path, derived_body_sha = _derive_dev_github_pr_binding(
                        it["safe_arguments_json"],
                        intent_id=str(intent_id),
                        request_sha256=str(it["request_sha256"]),
                    )
                    if target_path is not None and target_path != derived_path:
                        raise RpcError("APPROVAL_INVALID")
                    if body_sha256 is not None and body_sha256 != derived_body_sha:
                        raise RpcError("APPROVAL_INVALID")
                    bound_path, bound_body_sha = derived_path, derived_body_sha
            allowed_states = ("SENDING", "UNKNOWN") if method == "GET" else ("SENDING",)
            if it["status_code"] not in allowed_states:
                raise RpcError("INTENT_NOT_ADMITTED")
            if (
                approval_required
                and method != "GET"
                and (
                    it["decision_code"] != "APPROVED"
                    or not it["apr_alive"]
                    or it["apr_goal"] != claim.goal_revision
                    or str(it["apr_owner"]) != str(it["owner_user_id"])
                    or str(it["apr_sha"]) != str(it["request_sha256"])
                )
            ):
                raise RpcError("APPROVAL_INVALID")
            pid = uuid7()
            now_s = int(time.time())
            expires = now_s + PERMIT_TTL_S
            if deadline_epoch is not None:
                expires = min(expires, deadline_epoch)
                if expires <= now_s:
                    raise RpcError("DEADLINE_EXCEEDED")
            c.execute(
                "INSERT INTO agent.egress_permits(tenant_id, id, tool_intent_id, run_id, run_lease_epoch, scheme, host,"
                " port, method, target_path, body_sha256, max_uses, expires_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,1, to_timestamp(%s))",
                (
                    claim.tenant_id,
                    pid,
                    intent_id,
                    claim.run_id,
                    claim.lease_epoch,
                    scheme,
                    host,
                    port,
                    method,
                    _redact_target_path_query(bound_path),
                    bound_body_sha,
                    expires,
                ),
            )
        return f"{claim.tenant_id}.{pid}.{expires}.{_mac(self.key, claim.tenant_id, pid, scheme, host, port, method, expires)}"

    def authorize_reconcile(
        self,
        tenant_id: str,
        intent_id: str,
        scheme: str,
        host: str,
        port: int,
        *,
        target_path: str | None = None,
    ) -> str:
        """Read-only receipt query for an UNKNOWN effect (operator reconciliation). GET only, never a send."""
        try:
            host = normalize_host(host)
        except EgressDenied as e:
            raise RpcError(e.code) from None
        if not _PG_PERMIT_HOST.fullmatch(host):
            raise RpcError("DESTINATION_NOT_ALLOWED")
        dest = self.config.match(scheme, host, port)
        if dest is None or "GET" not in dest.methods:
            raise RpcError("DESTINATION_NOT_ALLOWED")
        if target_path is not None:
            _validate_target_path(target_path)
        with self.db.tx() as c:
            it = c.execute(
                "SELECT i.tool_key, i.status_code, i.run_id, i.safe_arguments_json, t.owner_user_id, t.workspace_id"
                " FROM agent.tool_intents i JOIN agent.tasks t ON t.tenant_id=i.tenant_id AND t.id=i.task_id"
                " WHERE i.tenant_id=%s AND i.id=%s",
                (tenant_id, intent_id),
            ).fetchone()
            allowed_statuses = (
                ("UNKNOWN", "SENDING", "CONFIRMED")
                if it and it["tool_key"] == "dev_github_pr"
                else ("UNKNOWN", "SENDING")
            )
            if it is None or it["status_code"] not in allowed_statuses:
                raise RpcError("INTENT_NOT_RECONCILABLE")
            if not control.scope_active(c, tenant_id, str(it["owner_user_id"]), str(it["workspace_id"])):
                raise RpcError("SCOPE_REVOKED")
            spec = TOOLS.get(it["tool_key"])
            if spec is None or dest.name not in spec.egress:
                raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
            bound_path = target_path
            if it["tool_key"] == "dev_github_pr":
                safe_args = it["safe_arguments_json"] if isinstance(it["safe_arguments_json"], dict) else {}
                repo = str(safe_args.get("repository") or "")
                bound_path = _validate_dev_github_pr_read_path(repo, target_path)
            pid = uuid7()
            expires = int(time.time()) + PERMIT_TTL_S
            c.execute(
                "INSERT INTO agent.egress_permits(tenant_id, id, tool_intent_id, run_id, run_lease_epoch, scheme, host,"
                " port, method, target_path, max_uses, expires_at) SELECT %s,%s,%s,%s, greatest(1, r.lease_epoch),"
                " %s,%s,%s,'GET',%s,1, to_timestamp(%s) FROM agent.runs r WHERE r.tenant_id=%s AND r.id=%s",
                (
                    tenant_id,
                    pid,
                    intent_id,
                    it["run_id"],
                    scheme,
                    host,
                    port,
                    _redact_target_path_query(bound_path),
                    expires,
                    tenant_id,
                    it["run_id"],
                ),
            )
        return f"{tenant_id}.{pid}.{expires}.{_mac(self.key, tenant_id, pid, scheme, host, port, 'GET', expires)}"

    def authorize_dev_pr_read(
        self,
        tenant_id: str,
        owner_user_id: str,
        intent_id: str,
        scheme: str,
        host: str,
        port: int,
        *,
        target_path: str | None = None,
    ) -> str:
        """Read-only GET permit for PR Guardian / ref inspection scoped to owner + approved repository (R2-04)."""
        try:
            host = normalize_host(host)
        except EgressDenied as e:
            raise RpcError(e.code) from None
        if not _PG_PERMIT_HOST.fullmatch(host):
            raise RpcError("DESTINATION_NOT_ALLOWED")
        dest = self.config.match(scheme, host, port)
        if dest is None or "GET" not in dest.methods:
            raise RpcError("DESTINATION_NOT_ALLOWED")
        if not target_path:
            raise RpcError("BAD_REQUEST")
        _validate_target_path(target_path)
        with self.db.tx() as c:
            it = c.execute(
                "SELECT i.tool_key, i.status_code, i.run_id, i.safe_arguments_json, t.owner_user_id, t.workspace_id"
                " FROM agent.tool_intents i JOIN agent.tasks t ON t.tenant_id=i.tenant_id AND t.id=i.task_id"
                " WHERE i.tenant_id=%s AND i.id=%s",
                (tenant_id, intent_id),
            ).fetchone()
            if (
                it is None
                or it["tool_key"] != "dev_github_pr"
                or str(it["owner_user_id"]) != owner_user_id
                or it["status_code"] not in ("SENDING", "UNKNOWN", "CONFIRMED")
            ):
                raise RpcError("INTENT_NOT_RECONCILABLE")
            safe_args = it["safe_arguments_json"] if isinstance(it["safe_arguments_json"], dict) else {}
            repo = str(safe_args.get("repository") or "")
            bound_path = _validate_dev_github_pr_read_path(repo, target_path)
            if not control.scope_active(c, tenant_id, owner_user_id, str(it["workspace_id"])):
                raise RpcError("SCOPE_REVOKED")
            spec = TOOLS.get("dev_github_pr")
            if spec is None or dest.name not in spec.egress:
                raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
            pid = uuid7()
            expires = int(time.time()) + PERMIT_TTL_S
            c.execute(
                "INSERT INTO agent.egress_permits(tenant_id, id, tool_intent_id, run_id, run_lease_epoch, scheme, host,"
                " port, method, target_path, max_uses, expires_at) SELECT %s,%s,%s,%s, greatest(1, r.lease_epoch),"
                " %s,%s,%s,'GET',%s,1, to_timestamp(%s) FROM agent.runs r WHERE r.tenant_id=%s AND r.id=%s",
                (
                    tenant_id,
                    pid,
                    intent_id,
                    it["run_id"],
                    scheme,
                    host,
                    port,
                    _redact_target_path_query(bound_path),
                    expires,
                    tenant_id,
                    it["run_id"],
                ),
            )
        return f"{tenant_id}.{pid}.{expires}.{_mac(self.key, tenant_id, pid, scheme, host, port, 'GET', expires)}"

    def authorize_human_takeover(
        self,
        tenant_id: str,
        user_id: str,
        workspace_id: str,
        session_id: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        target_path: str = "/",
        body_sha256: str = _EMPTY_BODY_SHA256,
    ) -> str:
        """Issue single-use Human Takeover permit bound to a PAUSED/HUMAN browser session, destination, path, and body."""
        _require_sentinel_admission()
        try:
            host = normalize_host(host)
        except EgressDenied as e:
            raise RpcError(e.code) from None
        if not _PG_PERMIT_HOST.fullmatch(host) or method not in ("GET", "POST"):
            raise RpcError("DESTINATION_NOT_ALLOWED")
        if (
            not isinstance(target_path, str)
            or not target_path.startswith("/")
            or "\r" in target_path
            or "\n" in target_path
            or len(target_path) > 2048
        ):
            raise RpcError("BAD_REQUEST")
        if not isinstance(body_sha256, str) or not _SHA256_HEX_RE.fullmatch(body_sha256):
            raise RpcError("BAD_REQUEST")
        dest = self.config.match(scheme, host, port)
        if dest is None or not dest.needs_permit or method not in dest.methods:
            raise RpcError("DESTINATION_NOT_ALLOWED")
        with self.db.tx() as c:
            row = c.execute(
                "SELECT s.id FROM agent.browser_sessions s"
                " JOIN agent.tasks t ON t.tenant_id=s.tenant_id AND t.id=s.task_id"
                " JOIN agent.runs r ON r.tenant_id=s.tenant_id AND r.id=s.run_id"
                " JOIN agent.schema_control sc ON sc.singleton"
                " JOIN agent.tenants tn ON tn.id=s.tenant_id"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=%s"
                " JOIN agent.users u ON u.id=m.user_id"
                " JOIN agent.workspaces w ON w.tenant_id=tn.id AND w.id=%s AND w.owner_user_id=%s"
                " WHERE s.tenant_id=%s AND s.id=%s AND s.owner_user_id=%s AND s.closed_at IS NULL"
                " AND s.mode='HUMAN' AND s.state IN ('PAUSED','NEEDS_LOGIN')"
                " AND s.restore_incarnation=sc.restore_incarnation AND r.restore_incarnation=sc.restore_incarnation"
                " AND t.owner_user_id=%s AND t.workspace_id=%s AND t.active_run_id=s.run_id"
                " AND NOT r.cancel_requested AND r.status_code NOT IN ('CANCELLED','CANCELLING','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')"
                " AND tn.disabled_at IS NULL AND m.disabled_at IS NULL AND u.disabled_at IS NULL AND w.disabled_at IS NULL",
                (user_id, workspace_id, user_id, tenant_id, session_id, user_id, user_id, workspace_id),
            ).fetchone()
            if row is None:
                raise RpcError("TAKEOVER_NOT_AUTHORIZED")
        nonce = secrets.token_hex(12)
        expires = int(time.time()) + PERMIT_TTL_S
        mac = _mac(
            self.key,
            "human_takeover",
            tenant_id,
            session_id,
            nonce,
            scheme,
            host,
            port,
            method,
            target_path,
            body_sha256,
            expires,
        )
        return f"ht.{tenant_id}.{session_id}.{nonce}.{expires}.{mac}"

    def verify_human_takeover(
        self,
        token: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        target_path: str = "/",
        body_sha256: str = _EMPTY_BODY_SHA256,
    ) -> tuple[str, None]:
        """Verify MAC, destination/path/body binding, and atomically consume nonce in PostgreSQL."""
        parts = token.split(".")
        if len(parts) != 6 or parts[0] != "ht":
            raise EgressDenied("PERMIT_MALFORMED")
        _, tenant, sid, nonce, expires_s, mac = parts
        if not re.fullmatch(r"[0-9a-f]{24}", nonce):
            raise EgressDenied("PERMIT_MALFORMED")
        try:
            expires = int(expires_s)
        except ValueError:
            raise EgressDenied("PERMIT_MALFORMED") from None
        good = _mac(
            self.key,
            "human_takeover",
            tenant,
            sid,
            nonce,
            scheme,
            host,
            port,
            method,
            target_path,
            body_sha256,
            expires,
        )
        if not hmac.compare_digest(mac, good):
            raise EgressDenied("PERMIT_BINDING")
        if time.time() >= expires:
            raise EgressDenied("PERMIT_EXPIRED")
        # Persist single-use nonce consumption atomically in PostgreSQL so restarts, replicas, and expiry boundaries
        # reject replay; retain expired nonces for a 60s grace window so clock jitter cannot delete and allow reuse.
        with self.db.tx() as c:
            c.execute("DELETE FROM agent.human_takeover_nonces WHERE expires_at < now() - interval '60 seconds'")
            clk = c.execute("SELECT to_timestamp(%s) > clock_timestamp() AS valid", (expires,)).fetchone()
            if clk is None or not clk["valid"]:
                raise EgressDenied("PERMIT_EXPIRED")
            burned = c.execute(
                "INSERT INTO agent.human_takeover_nonces(nonce, tenant_id, session_id, expires_at)"
                " VALUES (%s,%s,%s,to_timestamp(%s)) ON CONFLICT (nonce) DO NOTHING RETURNING nonce",
                (nonce, tenant, sid, expires),
            ).fetchone()
            if burned is None:
                raise EgressDenied("PERMIT_INVALID_AT_SEND")
        with self.db.tx() as c:
            row = c.execute(
                "SELECT 1 FROM agent.browser_sessions s"
                " JOIN agent.tasks t ON t.tenant_id=s.tenant_id AND t.id=s.task_id"
                " JOIN agent.runs r ON r.tenant_id=s.tenant_id AND r.id=s.run_id"
                " JOIN agent.schema_control sc ON sc.singleton"
                " JOIN agent.tenants tn ON tn.id=t.tenant_id"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=t.owner_user_id"
                " JOIN agent.users u ON u.id=m.user_id"
                " JOIN agent.workspaces w ON w.tenant_id=tn.id AND w.id=t.workspace_id AND w.owner_user_id=t.owner_user_id"
                " WHERE s.tenant_id=%s AND s.id=%s AND s.closed_at IS NULL"
                " AND s.mode='HUMAN' AND s.state IN ('PAUSED','NEEDS_LOGIN')"
                " AND s.restore_incarnation=sc.restore_incarnation AND r.restore_incarnation=sc.restore_incarnation"
                " AND t.active_run_id=s.run_id AND NOT r.cancel_requested"
                " AND r.status_code NOT IN ('CANCELLED','CANCELLING','FAILED','SUCCEEDED','PARTIAL','EXPIRED','BUDGET_EXHAUSTED')"
                " AND tn.disabled_at IS NULL AND m.disabled_at IS NULL AND u.disabled_at IS NULL AND w.disabled_at IS NULL",
                (tenant, sid),
            ).fetchone()
        if row is None:
            raise EgressDenied("PERMIT_INVALID_AT_SEND")
        return tenant, None

    def authorize_notification(
        self,
        tenant_id: str,
        user_id: str,
        workspace_id: str,
        intent_id: str,
        binding_id: str,
        scheme: str,
        host: str,
        port: int,
        method: str = "POST",
        target_path: str = "/",
        body_sha256: str = _EMPTY_BODY_SHA256,
        attempt_id: str = "",
        attempt_no: int = 0,
        lease_epoch: int = 0,
        lease_owner_ref: str = "",
        send_token: str = "",
    ) -> str:
        """Issue ONE single-use permit bound to a claimed SENDING attempt, active lease, path/body digest, and consent."""
        _require_sentinel_admission()
        try:
            host = normalize_host(host)
        except EgressDenied as e:
            raise RpcError(e.code) from None
        if not _PG_PERMIT_HOST.fullmatch(host) or method != "POST":
            raise RpcError("DESTINATION_NOT_ALLOWED")
        if (
            not isinstance(target_path, str)
            or not target_path.startswith("/")
            or "\r" in target_path
            or "\n" in target_path
            or len(target_path) > 2048
        ):
            raise RpcError("BAD_REQUEST")
        if not isinstance(body_sha256, str) or not _SHA256_HEX_RE.fullmatch(body_sha256):
            raise RpcError("BAD_REQUEST")
        if not attempt_id or attempt_no < 1 or lease_epoch < 1 or not lease_owner_ref or not send_token:
            raise RpcError("NOTIFICATION_NOT_AUTHORIZED")
        dest = self.config.match(scheme, host, port)
        if dest is None or not dest.needs_permit or method not in dest.methods:
            raise RpcError("DESTINATION_NOT_ALLOWED")
        path_sha256 = hashlib.sha256(target_path.encode("utf-8")).hexdigest()
        nonce = secrets.token_hex(12)
        expires = int(time.time()) + PERMIT_TTL_S
        with self.db.tx() as c:
            row = c.execute(
                "UPDATE agent.notification_attempts a"
                " SET permit_issued_at=now(), permit_nonce=%s"
                " FROM agent.notification_intents i"
                " JOIN agent.notification_bindings b ON b.tenant_id=i.tenant_id AND b.id=i.binding_id"
                " JOIN agent.schema_control sc ON sc.singleton"
                " JOIN agent.tenants tn ON tn.id=i.tenant_id"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=%s"
                " JOIN agent.users u ON u.id=m.user_id"
                " JOIN agent.workspaces w ON w.tenant_id=tn.id AND w.id=%s AND w.owner_user_id=%s"
                " WHERE a.tenant_id=%s AND a.id=%s AND a.intent_id=%s AND a.binding_id=%s"
                " AND a.attempt_no=%s AND a.send_token=%s AND a.claimed_lease_epoch=%s"
                " AND a.disposition='NOT_STARTED'"
                " AND a.permit_issued_at IS NULL AND a.permit_nonce IS NULL"
                " AND a.request_path_sha256=%s AND a.request_body_sha256=%s"
                " AND i.tenant_id=a.tenant_id AND i.id=a.intent_id AND i.binding_id=a.binding_id"
                " AND i.owner_user_id=%s AND i.workspace_id=%s"
                " AND i.status='SENDING' AND i.attempt_count=a.attempt_no"
                " AND i.lease_epoch=a.claimed_lease_epoch AND i.lease_owner_ref=%s"
                " AND i.lease_until IS NOT NULL AND i.lease_until > now()"
                " AND i.restore_incarnation=sc.restore_incarnation"
                " AND i.binding_version=b.binding_version AND i.consent_version=b.consent_version"
                " AND b.owner_user_id=%s AND b.workspace_id=%s AND b.consent_granted=true"
                " AND b.opted_out_at IS NULL AND b.revoked_at IS NULL"
                " AND b.destination_scheme=%s AND b.destination_host=%s AND b.destination_port=%s"
                " AND tn.disabled_at IS NULL AND m.disabled_at IS NULL AND u.disabled_at IS NULL AND w.disabled_at IS NULL"
                " RETURNING a.id",
                (
                    nonce,
                    user_id,
                    workspace_id,
                    user_id,
                    tenant_id,
                    attempt_id,
                    intent_id,
                    binding_id,
                    attempt_no,
                    send_token,
                    lease_epoch,
                    path_sha256,
                    body_sha256,
                    user_id,
                    workspace_id,
                    lease_owner_ref,
                    user_id,
                    workspace_id,
                    scheme,
                    host,
                    port,
                ),
            ).fetchone()
            if row is None:
                raise RpcError("NOTIFICATION_NOT_AUTHORIZED")
        mac = _mac(
            self.key,
            "notification_delivery",
            tenant_id,
            intent_id,
            attempt_no,
            lease_epoch,
            nonce,
            scheme,
            host,
            port,
            method,
            target_path,
            body_sha256,
            expires,
        )
        return f"nt.{tenant_id}.{intent_id}.{attempt_no}.{lease_epoch}.{nonce}.{expires}.{mac}"

    def verify_notification(
        self,
        token: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        target_path: str = "/",
        body_sha256: str = _EMPTY_BODY_SHA256,
    ) -> tuple[str, None]:
        """Verify MAC, attempt/lease/path/body binding, consume single-use nonce, and revalidate SENDING + consent."""
        parts = token.split(".")
        if len(parts) != 8 or parts[0] != "nt":
            raise EgressDenied("PERMIT_MALFORMED")
        _, tenant, intent_id, attempt_no_s, lease_epoch_s, nonce, expires_s, mac = parts
        if not re.fullmatch(r"[0-9a-f]{24}", nonce):
            raise EgressDenied("PERMIT_MALFORMED")
        try:
            attempt_no = int(attempt_no_s)
            lease_epoch = int(lease_epoch_s)
            expires = int(expires_s)
        except ValueError:
            raise EgressDenied("PERMIT_MALFORMED") from None
        if attempt_no < 1 or lease_epoch < 1:
            raise EgressDenied("PERMIT_MALFORMED")
        good = _mac(
            self.key,
            "notification_delivery",
            tenant,
            intent_id,
            attempt_no,
            lease_epoch,
            nonce,
            scheme,
            host,
            port,
            method,
            target_path,
            body_sha256,
            expires,
        )
        if not hmac.compare_digest(mac, good):
            raise EgressDenied("PERMIT_BINDING")
        if time.time() >= expires:
            raise EgressDenied("PERMIT_EXPIRED")
        path_sha256 = hashlib.sha256(target_path.encode("utf-8")).hexdigest()
        with self.db.tx() as c:
            c.execute("DELETE FROM agent.notification_delivery_nonces WHERE expires_at < now() - interval '60 seconds'")
            clk = c.execute("SELECT to_timestamp(%s) > clock_timestamp() AS valid", (expires,)).fetchone()
            if clk is None or not clk["valid"]:
                raise EgressDenied("PERMIT_EXPIRED")
            burned = c.execute(
                "INSERT INTO agent.notification_delivery_nonces(nonce, tenant_id, intent_id, expires_at)"
                " VALUES (%s,%s,%s,to_timestamp(%s)) ON CONFLICT (nonce) DO NOTHING RETURNING nonce",
                (nonce, tenant, intent_id, expires),
            ).fetchone()
            if burned is None:
                raise EgressDenied("PERMIT_INVALID_AT_SEND")
        with self.db.tx() as c:
            row = c.execute(
                "SELECT 1 FROM agent.notification_intents i"
                " JOIN agent.notification_attempts a"
                "   ON a.tenant_id=i.tenant_id AND a.intent_id=i.id AND a.attempt_no=i.attempt_count"
                " JOIN agent.notification_bindings b ON b.tenant_id=i.tenant_id AND b.id=i.binding_id"
                " JOIN agent.schema_control sc ON sc.singleton"
                " JOIN agent.tenants tn ON tn.id=i.tenant_id"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=i.owner_user_id"
                " JOIN agent.users u ON u.id=m.user_id"
                " JOIN agent.workspaces w ON w.tenant_id=tn.id AND w.id=i.workspace_id AND w.owner_user_id=i.owner_user_id"
                " WHERE i.tenant_id=%s AND i.id=%s"
                " AND i.status='SENDING' AND i.attempt_count=%s AND i.lease_epoch=%s"
                " AND i.lease_until IS NOT NULL AND i.lease_until > now()"
                " AND a.claimed_lease_epoch=i.lease_epoch AND a.disposition='NOT_STARTED'"
                " AND a.permit_nonce=%s AND a.request_path_sha256=%s AND a.request_body_sha256=%s"
                " AND i.restore_incarnation=sc.restore_incarnation"
                " AND i.binding_version=b.binding_version AND i.consent_version=b.consent_version"
                " AND b.consent_granted=true AND b.opted_out_at IS NULL AND b.revoked_at IS NULL"
                " AND b.destination_scheme=%s AND b.destination_host=%s AND b.destination_port=%s"
                " AND tn.disabled_at IS NULL AND m.disabled_at IS NULL AND u.disabled_at IS NULL AND w.disabled_at IS NULL",
                (
                    tenant,
                    intent_id,
                    attempt_no,
                    lease_epoch,
                    nonce,
                    path_sha256,
                    body_sha256,
                    scheme,
                    host,
                    port,
                ),
            ).fetchone()
        if row is None:
            raise EgressDenied("PERMIT_INVALID_AT_SEND")
        return tenant, None

    def verify_and_consume(
        self,
        token: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        *,
        target_path: str | None = None,
        body_sha256: str | None = None,
    ) -> tuple[str, str]:
        """Called by the egress proxy at send time. Returns (tenant_id, permit_id) or raises EgressDenied."""
        try:
            tenant, pid, expires_s, mac = token.split(".")
            expires = int(expires_s)
        except ValueError:
            raise EgressDenied("PERMIT_MALFORMED") from None
        good = _mac(self.key, tenant, pid, scheme, host, port, method, expires)
        if not hmac.compare_digest(mac, good):
            raise EgressDenied("PERMIT_BINDING")  # forged, or used for another host/port/method
        if expires < time.time():
            raise EgressDenied("PERMIT_EXPIRED")
        with self.db.tx() as c:
            row = c.execute(
                "UPDATE agent.egress_permits p SET uses = uses + 1 FROM agent.tool_intents i, agent.runs r,"
                " agent.tasks t, agent.schema_control s WHERE p.tenant_id=%s AND p.id=%s"
                " AND p.revoked_at IS NULL AND p.uses < p.max_uses"
                " AND p.expires_at > now() AND i.tenant_id=p.tenant_id AND i.id=p.tool_intent_id"
                " AND r.tenant_id=p.tenant_id AND r.id=p.run_id AND r.restore_incarnation = s.restore_incarnation"
                " AND t.tenant_id=r.tenant_id AND t.id=r.task_id AND i.task_id=t.id"
                " AND EXISTS (SELECT 1 FROM agent.tenants tn"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=t.owner_user_id"
                " JOIN agent.users u ON u.id=m.user_id"
                " JOIN agent.workspaces w ON w.tenant_id=tn.id AND w.id=t.workspace_id"
                " AND w.owner_user_id=t.owner_user_id WHERE tn.id=t.tenant_id AND tn.disabled_at IS NULL"
                " AND m.disabled_at IS NULL AND u.disabled_at IS NULL AND w.disabled_at IS NULL)"
                " AND p.method = %s AND p.host = %s AND p.port = %s AND p.scheme = %s"
                " AND (p.target_path IS NULL OR p.target_path = %s)"
                " AND (p.body_sha256 IS NULL OR p.body_sha256 = %s)"
                " AND NOT r.pause_requested AND r.status_code <> 'PAUSED'"
                " AND ((p.method = 'GET' AND (i.status_code = 'UNKNOWN'"
                "   OR (i.tool_key = 'dev_github_pr' AND i.status_code = 'CONFIRMED')))"
                "   OR (NOT r.cancel_requested"
                "   AND r.status_code NOT IN ('CANCELLED','CANCELLING')"
                "   AND t.goal_revision=i.goal_revision AND r.lease_epoch = p.run_lease_epoch))"
                " AND (i.status_code = 'SENDING' OR (p.method = 'GET' AND i.status_code = 'UNKNOWN')"
                "   OR (p.method = 'GET' AND i.tool_key = 'dev_github_pr' AND i.status_code = 'CONFIRMED'))"
                " AND (p.method = 'GET' OR i.risk_class <> 'external_irreversible'"
                "   OR EXISTS (SELECT 1 FROM agent.approval_records a WHERE a.tenant_id=i.tenant_id"
                "     AND a.tool_intent_id=i.id AND a.decision_code = 'APPROVED' AND a.expires_at > now()"
                "     AND a.owner_user_id = t.owner_user_id AND a.goal_revision = t.goal_revision"
                "     AND a.request_sha256 = i.request_sha256))"
                " AND NOT EXISTS (SELECT 1 FROM agent.approval_records a WHERE a.tenant_id=i.tenant_id"
                "   AND a.tool_intent_id=i.id AND (a.decision_code <> 'APPROVED' OR a.expires_at <= now())"
                "   AND p.method <> 'GET')"
                " RETURNING p.id, i.tool_key, i.id AS intent_id, p.run_lease_epoch, t.goal_revision",
                (tenant, pid, method, host, port, scheme, _redact_target_path_query(target_path), body_sha256),
            ).fetchone()
            if row is not None and str(row["tool_key"]).startswith("mcp_"):
                mcp_ok = c.execute(
                    "SELECT 1 FROM agent.mcp_pending_intents mp"
                    " JOIN agent.mcp_run_authority ra ON ra.tenant_id=mp.tenant_id AND ra.run_id=mp.run_id"
                    " JOIN agent.mcp_run_pins pin ON pin.tenant_id=mp.tenant_id AND pin.run_id=mp.run_id"
                    "   AND pin.provider_id=mp.provider_id"
                    " JOIN agent.mcp_provider_state ps ON ps.tenant_id=mp.tenant_id"
                    "   AND ps.owner_user_id=mp.owner_user_id AND ps.provider_id=mp.provider_id"
                    " JOIN agent.schema_control s ON s.singleton"
                    " WHERE mp.tenant_id=%s AND mp.tool_intent_id=%s AND mp.alias=%s"
                    " AND mp.endpoint_scheme=%s AND mp.endpoint_host=%s AND mp.endpoint_port=%s"
                    " AND ra.state='ACTIVE' AND ra.restore_incarnation=s.restore_incarnation"
                    " AND ra.lease_epoch=%s AND ra.goal_revision=%s"
                    " AND NOT pin.revoked AND pin.expires_at > now() AND NOT ps.revoked"
                    " AND ps.config_epoch=pin.config_epoch AND ps.invalidation_epoch=pin.invalidation_epoch"
                    " AND ps.surface_digest=pin.surface_digest AND ps.endpoint_fingerprint=pin.endpoint_fingerprint"
                    " AND (mp.deadline_at IS NULL OR mp.deadline_at > now())",
                    (
                        tenant,
                        str(row["intent_id"]),
                        str(row["tool_key"]),
                        scheme,
                        host,
                        port,
                        int(row["run_lease_epoch"]),
                        int(row["goal_revision"]),
                    ),
                ).fetchone()
                if mcp_ok is None:
                    raise EgressDenied("MCP_AUTHORITY_INVALID_AT_SEND")
        if row is None:
            raise EgressDenied("PERMIT_INVALID_AT_SEND")
        return tenant, str(row["id"])

    def authorize_mcp_control(
        self,
        tenant_id: str,
        owner_user_id: str,
        provider_id: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        purpose: str,
    ) -> str:
        """Issue a single-use short-lived permit exclusively for non-effect MCP session control."""
        _require_sentinel_admission()
        if purpose == "mcp_notification":
            expected_method = "POST"
        else:
            spec = _MCP_CONTROL_PURPOSES.get(purpose)
            if spec is None:
                raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
            expected_method = spec[0]
        if method != expected_method or not provider_id:
            raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
        try:
            host = normalize_host(host)
        except EgressDenied as e:
            raise RpcError(e.code) from None
        if not _PG_PERMIT_HOST.fullmatch(host):
            raise RpcError("DESTINATION_NOT_ALLOWED")
        dest = self.config.match(scheme, host, port)
        if dest is None or not dest.needs_permit or method not in dest.methods or "tool_gateway" not in dest.identities:
            raise RpcError("DESTINATION_NOT_ALLOWED")
        if dest.host == "*":
            raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
        with self.db.tx() as c:
            active = c.execute(
                "SELECT 1 FROM agent.tenants tn"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=%s"
                " JOIN agent.users u ON u.id=m.user_id"
                " WHERE tn.id=%s AND tn.disabled_at IS NULL AND m.disabled_at IS NULL AND u.disabled_at IS NULL",
                (owner_user_id, tenant_id),
            ).fetchone()
            if active is None:
                raise RpcError("SCOPE_REVOKED")
            revoked = c.execute(
                "SELECT 1 FROM agent.mcp_provider_state"
                " WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s AND revoked",
                (tenant_id, owner_user_id, provider_id),
            ).fetchone()
            if revoked is not None:
                raise RpcError("MCP_AUTHORITY_DENIED")
        nonce = secrets.token_hex(12)
        expires = int(time.time()) + PERMIT_TTL_S
        prov_b64 = base64.urlsafe_b64encode(provider_id.encode("utf-8")).decode("ascii").rstrip("=")
        mac = _mac(
            self.key,
            "mcp_control",
            tenant_id,
            owner_user_id,
            provider_id,
            purpose,
            scheme,
            host,
            port,
            method,
            expires,
            nonce,
        )
        return f"mc.{tenant_id}.{owner_user_id}.{prov_b64}.{purpose}.{expires}.{nonce}.{mac}"

    def verify_mcp_control(
        self,
        token: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        jsonrpc_method: str | None = None,
    ) -> tuple[str, None]:
        """Verify MAC, control-only JSON-RPC method, active tenant/provider, and burn single-use nonce."""
        parts = token.split(".")
        if len(parts) != 8 or parts[0] != "mc":
            raise EgressDenied("PERMIT_MALFORMED")
        _, tenant_id, owner_user_id, prov_b64, purpose, expires_s, nonce, mac = parts
        if not re.fullmatch(r"[0-9a-f]{24}", nonce):
            raise EgressDenied("PERMIT_MALFORMED")
        try:
            expires = int(expires_s)
            pad = "=" * (-len(prov_b64) % 4)
            provider_id = base64.urlsafe_b64decode(prov_b64 + pad).decode("utf-8")
        except Exception:
            raise EgressDenied("PERMIT_MALFORMED") from None
        if not provider_id:
            raise EgressDenied("PERMIT_MALFORMED")
        if purpose == "mcp_notification":
            expected_method = "POST"
            rpc_ok = (
                method == "POST"
                and isinstance(jsonrpc_method, str)
                and jsonrpc_method.startswith("notifications/")
                and jsonrpc_method != "tools/call"
            )
        else:
            spec = _MCP_CONTROL_PURPOSES.get(purpose)
            if spec is None:
                raise EgressDenied("PERMIT_BINDING")
            expected_method, allowed_rpc = spec
            rpc_ok = (method != "POST") or (
                isinstance(jsonrpc_method, str) and jsonrpc_method in allowed_rpc and jsonrpc_method != "tools/call"
            )
        if method != expected_method or not rpc_ok:
            raise EgressDenied("PERMIT_BINDING")
        good = _mac(
            self.key,
            "mcp_control",
            tenant_id,
            owner_user_id,
            provider_id,
            purpose,
            scheme,
            host,
            port,
            method,
            expires,
            nonce,
        )
        if not hmac.compare_digest(mac, good):
            raise EgressDenied("PERMIT_BINDING")
        if time.time() >= expires:
            raise EgressDenied("PERMIT_EXPIRED")
        with self.db.tx() as c:
            c.execute("DELETE FROM agent.mcp_control_nonces WHERE expires_at < now() - interval '60 seconds'")
            clk = c.execute("SELECT to_timestamp(%s) > clock_timestamp() AS valid", (expires,)).fetchone()
            if clk is None or not clk["valid"]:
                raise EgressDenied("PERMIT_EXPIRED")
            active = c.execute(
                "SELECT 1 FROM agent.tenants tn"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=%s"
                " JOIN agent.users u ON u.id=m.user_id"
                " WHERE tn.id=%s AND tn.disabled_at IS NULL AND m.disabled_at IS NULL AND u.disabled_at IS NULL",
                (owner_user_id, tenant_id),
            ).fetchone()
            if active is None:
                raise EgressDenied("PERMIT_INVALID_AT_SEND")
            revoked = c.execute(
                "SELECT 1 FROM agent.mcp_provider_state"
                " WHERE tenant_id=%s AND owner_user_id=%s AND provider_id=%s AND revoked",
                (tenant_id, owner_user_id, provider_id),
            ).fetchone()
            if revoked is not None:
                raise EgressDenied("MCP_AUTHORITY_INVALID_AT_SEND")
            burned = c.execute(
                "INSERT INTO agent.mcp_control_nonces(nonce, tenant_id, provider_id, purpose, expires_at)"
                " VALUES (%s,%s,%s,%s,to_timestamp(%s)) ON CONFLICT (nonce) DO NOTHING RETURNING nonce",
                (nonce, tenant_id, provider_id, purpose, expires),
            ).fetchone()
            if burned is None:
                raise EgressDenied("PERMIT_INVALID_AT_SEND")
        return tenant_id, None

    @staticmethod
    def _verify_connector_control_db(
        c: Any,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        operation: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        target_path: str,
        body_sha256: str = _EMPTY_BODY_SHA256,
        x_runtime_binding: str | None = None,
        scope_err: Exception,
        auth_err: Exception,
    ) -> None:
        if operation == "gmail_channel_read":
            if scheme != "https" or port != 443 or provider_id != "google_gmail":
                raise auth_err
            if host not in _GMAIL_CHANNEL_ALLOWED_HOSTS:
                raise auth_err
            base_path = target_path.split("?", 1)[0]
            if not _GMAIL_CHANNEL_READ_PATH_RE.fullmatch(base_path):
                raise auth_err
            if owner_user_id in ("", "system") or workspace_id in ("", "default"):
                raise scope_err
            active = c.execute(
                "SELECT 1 FROM agent.tenants tn"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=%s"
                " JOIN agent.users u ON u.id=m.user_id"
                " JOIN agent.workspaces w ON w.tenant_id=tn.id AND w.id=%s AND w.owner_user_id=%s"
                " WHERE tn.id=%s AND tn.disabled_at IS NULL AND m.disabled_at IS NULL"
                " AND u.disabled_at IS NULL AND w.disabled_at IS NULL",
                (owner_user_id, workspace_id, owner_user_id, tenant_id),
            ).fetchone()
            if active is None:
                raise scope_err
            return

        if operation == "telegram_channel_api":
            if scheme != "https" or port != 443 or provider_id != "telegram_bot":
                raise auth_err
            if host not in _TELEGRAM_CHANNEL_ALLOWED_HOSTS:
                raise auth_err
            base_path = target_path.split("?", 1)[0]
            if not _TELEGRAM_BOT_API_PATH_RE.fullmatch(base_path):
                raise auth_err
            if owner_user_id in ("", "system") or workspace_id in ("", "default"):
                raise scope_err
            active = c.execute(
                "SELECT 1 FROM agent.tenants tn"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=%s"
                " JOIN agent.users u ON u.id=m.user_id"
                " JOIN agent.workspaces w ON w.tenant_id=tn.id AND w.id=%s AND w.owner_user_id=%s"
                " WHERE tn.id=%s AND tn.disabled_at IS NULL AND m.disabled_at IS NULL"
                " AND u.disabled_at IS NULL AND w.disabled_at IS NULL",
                (owner_user_id, workspace_id, owner_user_id, tenant_id),
            ).fetchone()
            if active is None:
                raise scope_err
            return

        if operation == "x_connector_runtime":
            if scheme != "https" or port != 443 or provider_id not in _X_CONNECTOR_PROVIDERS:
                raise auth_err
            allowed_hosts = _X_OFFICIAL_API_HOSTS if provider_id == "official_x_api" else _X_CONNECTOR_RUNTIME_HOSTS
            if host not in allowed_hosts:
                raise auth_err
            # R17-01: Never allow system/default fallback bypass; require real active principal.
            if owner_user_id in ("", "system") or workspace_id in ("", "default"):
                raise scope_err
            active = c.execute(
                "SELECT 1 FROM agent.tenants tn"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=%s"
                " JOIN agent.users u ON u.id=m.user_id"
                " JOIN agent.workspaces w ON w.tenant_id=tn.id AND w.id=%s AND w.owner_user_id=%s"
                " WHERE tn.id=%s AND tn.disabled_at IS NULL AND m.disabled_at IS NULL"
                " AND u.disabled_at IS NULL AND w.disabled_at IS NULL",
                (owner_user_id, workspace_id, owner_user_id, tenant_id),
            ).fetchone()
            if active is None:
                raise scope_err

            binding = _decode_x_runtime_binding(x_runtime_binding)
            if binding is None:
                raise auth_err

            pk = str(binding["pk"])
            cv = int(binding["cv"])
            pr = binding.get("pr")
            cref = binding.get("cref")
            req_purpose = binding.get("purp")
            is_write = bool(binding.get("w", False))
            base_path = target_path.split("?", 1)[0]
            # R18-05: Never trust caller is_write=False alone for POST or write mutation paths.
            effective_is_write = is_write or method != "GET" or bool(_X_WRITE_PATH_RE.search(base_path))
            if not isinstance(cref, str) or not cref:
                raise auth_err

            # 1. Verify durable active connection + exact credential_ref + version + type + bound origin + scopes.
            if provider_id == "official_x_api":
                cred_row = c.execute(
                    "SELECT cr.secret_version, cr.granted_scopes AS cred_scopes, cc.granted_scopes AS conn_scopes"
                    " FROM agent.connector_connections cc"
                    " JOIN agent.connector_credential_refs cr"
                    "   ON cr.tenant_id = cc.tenant_id AND cr.credential_ref = cc.credential_ref"
                    "  AND cr.owner_user_id = cc.owner_user_id AND cr.workspace_id = cc.workspace_id"
                    " WHERE cc.tenant_id=%s AND cc.owner_user_id=%s AND cc.workspace_id=%s"
                    "   AND cc.provider_id='official_x_api'"
                    "   AND cc.credential_ref=%s AND cr.credential_ref=%s"
                    "   AND cc.status='active' AND cc.enabled=TRUE AND cc.revoked_at IS NULL"
                    "   AND cc.credential_type='oauth2' AND cc.bound_origin='https://api.x.com'"
                    "   AND cr.provider_id='official_x_api' AND cr.credential_type='oauth2'"
                    "   AND cr.bound_origin='https://api.x.com' AND cr.state='ACTIVE' AND cr.revoked_at IS NULL"
                    "   AND (cr.expires_at IS NULL OR cr.expires_at > clock_timestamp())"
                    "   AND cr.secret_version=%s LIMIT 1",
                    (tenant_id, owner_user_id, workspace_id, cref, cref, cv),
                ).fetchone()
            elif pk == "user_session_verify":
                # R18-03: Allow verifying an isolated pending_verify credential (not yet bound to connector_connections)
                # OR an active connection's existing verified credential; handoff binding check in step 3 binds cref.
                cred_row = c.execute(
                    "SELECT cr.secret_version, cr.granted_scopes AS cred_scopes,"
                    "       cr.granted_scopes AS conn_scopes"
                    " FROM agent.connector_credential_refs cr"
                    " WHERE cr.tenant_id=%s AND cr.owner_user_id=%s AND cr.workspace_id=%s"
                    "   AND cr.credential_ref=%s"
                    "   AND cr.provider_id IN (%s, 'x_unofficial_shared')"
                    "   AND cr.credential_type='session_ref'"
                    "   AND cr.bound_origin='https://x.com' AND cr.state='ACTIVE' AND cr.revoked_at IS NULL"
                    "   AND (cr.expires_at IS NULL OR cr.expires_at > clock_timestamp())"
                    "   AND cr.secret_version=%s LIMIT 1",
                    (tenant_id, owner_user_id, workspace_id, cref, provider_id, cv),
                ).fetchone()
                if cred_row is not None and "pending_verify" not in set(cred_row.get("cred_scopes") or ()):
                    # Existing verified credential: still require active connector_connections row.
                    conn_ok = c.execute(
                        "SELECT granted_scopes AS conn_scopes FROM agent.connector_connections"
                        " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                        "   AND provider_id=%s AND credential_ref=%s"
                        "   AND status='active' AND enabled=TRUE AND revoked_at IS NULL"
                        "   AND credential_type='session_ref' AND bound_origin='https://x.com' LIMIT 1",
                        (tenant_id, owner_user_id, workspace_id, provider_id, cref),
                    ).fetchone()
                    if conn_ok is None and provider_id == "twscrape":
                        conn_ok = c.execute(
                            "SELECT cc.granted_scopes AS conn_scopes FROM agent.connector_connections cc"
                            " WHERE cc.tenant_id=%s AND cc.owner_user_id=%s AND cc.workspace_id=%s"
                            "   AND cc.provider_id='twifork' AND cc.credential_ref=%s"
                            "   AND cc.status='active' AND cc.enabled=TRUE AND cc.revoked_at IS NULL"
                            "   AND cc.credential_type='session_ref' AND cc.bound_origin='https://x.com'"
                            "   AND NOT EXISTS ("
                            "     SELECT 1 FROM agent.connector_connections cc_self"
                            "     WHERE cc_self.tenant_id=%s AND cc_self.owner_user_id=%s"
                            "       AND cc_self.workspace_id=%s AND cc_self.provider_id='twscrape'"
                            "   ) LIMIT 1",
                            (tenant_id, owner_user_id, workspace_id, cref, tenant_id, owner_user_id, workspace_id),
                        ).fetchone()
                    cred_row = None if conn_ok is None else {**cred_row, "conn_scopes": conn_ok.get("conn_scopes")}
            elif provider_id == "twscrape":
                cred_row = c.execute(
                    "SELECT cr.secret_version, cr.granted_scopes AS cred_scopes, cc.granted_scopes AS conn_scopes"
                    " FROM agent.connector_connections cc"
                    " JOIN agent.connector_credential_refs cr"
                    "   ON cr.tenant_id = cc.tenant_id AND cr.credential_ref = cc.credential_ref"
                    "  AND cr.owner_user_id = cc.owner_user_id AND cr.workspace_id = cc.workspace_id"
                    " WHERE cc.tenant_id=%s AND cc.owner_user_id=%s AND cc.workspace_id=%s"
                    "   AND cc.credential_ref=%s AND cr.credential_ref=%s"
                    "   AND cc.status='active' AND cc.enabled=TRUE AND cc.revoked_at IS NULL"
                    "   AND cc.credential_type='session_ref' AND cc.bound_origin='https://x.com'"
                    "   AND cr.credential_type='session_ref'"
                    "   AND cr.bound_origin='https://x.com' AND cr.state='ACTIVE' AND cr.revoked_at IS NULL"
                    "   AND (cr.expires_at IS NULL OR cr.expires_at > clock_timestamp())"
                    "   AND cr.secret_version=%s"
                    "   AND ("
                    "     (cc.provider_id = 'twscrape' AND cr.provider_id IN ('twscrape', 'x_unofficial_shared'))"
                    "     OR ("
                    "       cc.provider_id = 'twifork'"
                    "       AND cr.provider_id IN ('twifork', 'x_unofficial_shared')"
                    "       AND NOT EXISTS ("
                    "         SELECT 1 FROM agent.connector_connections cc_self"
                    "         WHERE cc_self.tenant_id=%s AND cc_self.owner_user_id=%s"
                    "           AND cc_self.workspace_id=%s AND cc_self.provider_id='twscrape'"
                    "       )"
                    "     )"
                    "   )"
                    " LIMIT 1",
                    (tenant_id, owner_user_id, workspace_id, cref, cref, cv, tenant_id, owner_user_id, workspace_id),
                ).fetchone()
            else:
                cred_row = c.execute(
                    "SELECT cr.secret_version, cr.granted_scopes AS cred_scopes, cc.granted_scopes AS conn_scopes"
                    " FROM agent.connector_connections cc"
                    " JOIN agent.connector_credential_refs cr"
                    "   ON cr.tenant_id = cc.tenant_id AND cr.credential_ref = cc.credential_ref"
                    "  AND cr.owner_user_id = cc.owner_user_id AND cr.workspace_id = cc.workspace_id"
                    " WHERE cc.tenant_id=%s AND cc.owner_user_id=%s AND cc.workspace_id=%s"
                    "   AND cc.provider_id='twifork'"
                    "   AND cc.credential_ref=%s AND cr.credential_ref=%s"
                    "   AND cc.status='active' AND cc.enabled=TRUE AND cc.revoked_at IS NULL"
                    "   AND cc.credential_type='session_ref' AND cc.bound_origin='https://x.com'"
                    "   AND cr.provider_id IN ('twifork', 'x_unofficial_shared')"
                    "   AND cr.credential_type='session_ref'"
                    "   AND cr.bound_origin='https://x.com' AND cr.state='ACTIVE' AND cr.revoked_at IS NULL"
                    "   AND (cr.expires_at IS NULL OR cr.expires_at > clock_timestamp())"
                    "   AND cr.secret_version=%s LIMIT 1",
                    (tenant_id, owner_user_id, workspace_id, cref, cref, cv),
                ).fetchone()
            if cred_row is None:
                raise auth_err

            # Enforce credential & connection granted_scopes (R18-03 unverified isolation + R18-05 read/write scope).
            cred_scopes = set(cred_row.get("cred_scopes") or ())
            conn_scopes = set(cred_row.get("conn_scopes") or ())
            if pk == "user_session_verify":
                if effective_is_write:
                    raise auth_err
                verify_allowed = {"pending_verify", "read", "read_write", "tweet.read", "users.read"}
                if not (cred_scopes & verify_allowed) or not (conn_scopes & verify_allowed):
                    raise auth_err
            else:
                if "pending_verify" in cred_scopes or "pending_verify" in conn_scopes:
                    raise auth_err
                if effective_is_write:
                    if provider_id == "twscrape":
                        raise auth_err
                    req_w = (
                        {"write", "read_write", "tweet.write"}
                        if provider_id == "official_x_api"
                        else {"write", "read_write"}
                    )
                    if not (cred_scopes & req_w) or not (conn_scopes & req_w):
                        raise auth_err
                else:
                    req_r = (
                        {"read", "read_write", "tweet.read", "users.read"}
                        if provider_id == "official_x_api"
                        else {"read", "read_write"}
                    )
                    if not (cred_scopes & req_r) or not (conn_scopes & req_r):
                        raise auth_err

            # 2. For unofficial providers, verify active permission manifest, policy_revision, purpose & write flag.
            if provider_id in ("twifork", "twscrape"):
                if pr is None:
                    raise auth_err
                perm_row = c.execute(
                    "SELECT stage, tos_approved, (compliance_expires_at > clock_timestamp()) AS compliance_fresh,"
                    "       activation_revision, manifest_json"
                    " FROM agent.connector_manifests"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND provider_id=%s"
                    " ORDER BY activation_revision DESC, created_at DESC LIMIT 1",
                    (tenant_id, owner_user_id, workspace_id, f"x_perm_{provider_id}"),
                ).fetchone()
                if (
                    perm_row is None
                    or str(perm_row["stage"]) != "published"
                    or not bool(perm_row["tos_approved"])
                    or not bool(perm_row["compliance_fresh"])
                    or int(perm_row["activation_revision"]) != int(pr)
                ):
                    raise auth_err
                mj = perm_row.get("manifest_json")
                prec = mj.get("x_permission_record") if isinstance(mj, dict) else None
                if not isinstance(prec, dict) or not bool(prec.get("read_allowed", True)):
                    raise auth_err
                # R19-04: Enforce per-record allowed_hosts on both permit issuance and consumption (fail-closed).
                raw_perm_hosts = prec.get("allowed_hosts")
                if not isinstance(raw_perm_hosts, (list, tuple)) or not raw_perm_hosts:
                    raise auth_err
                perm_allowed_hosts: set[str] = set()
                for raw_h in raw_perm_hosts:
                    if not isinstance(raw_h, str):
                        raise auth_err
                    norm_h = raw_h.strip().lower()
                    if not norm_h or not _PG_PERMIT_HOST.fullmatch(norm_h):
                        raise auth_err
                    try:
                        ipaddress.ip_address(norm_h)
                    except ValueError:
                        pass
                    else:
                        raise auth_err
                    perm_allowed_hosts.add(norm_h)
                if host not in perm_allowed_hosts:
                    raise auth_err
                allowed_purpose = prec.get("purpose")
                if (
                    isinstance(allowed_purpose, str)
                    and allowed_purpose
                    and allowed_purpose != "*"
                    and (not isinstance(req_purpose, str) or req_purpose != allowed_purpose)
                ):
                    raise auth_err
                if effective_is_write and not bool(prec.get("write_allowed")):
                    raise auth_err

            # 3. Verify principal authority (distinguishing user_run vs monitor_subscription vs session_verify).
            verified_goal_revision: int | None = None
            if pk == "user_run":
                run_id = binding.get("ref")
                task_id = binding.get("tid")
                ep = binding.get("ep")
                gr = binding.get("gr")
                if (
                    not isinstance(run_id, str)
                    or not run_id
                    or not isinstance(task_id, str)
                    or not task_id
                    or not isinstance(ep, int)
                    or isinstance(ep, bool)
                ):
                    raise auth_err
                rrow = c.execute(
                    "SELECT t.owner_user_id, t.workspace_id, t.goal_revision, t.active_run_id,"
                    "       r.lease_epoch, r.lease_owner_ref,"
                    "       (r.lease_expires_at > clock_timestamp()) AS lease_alive,"
                    "       r.restore_incarnation, r.cancel_requested, r.pause_requested, r.status_code,"
                    "       sc.restore_incarnation AS current_incarnation"
                    " FROM agent.tasks t"
                    " JOIN agent.runs r ON r.tenant_id = t.tenant_id AND r.id = %s"
                    " JOIN agent.schema_control sc ON sc.singleton"
                    " WHERE t.tenant_id = %s AND t.id = %s AND r.task_id = t.id",
                    (run_id, tenant_id, task_id),
                ).fetchone()
                if (
                    rrow is None
                    or str(rrow["owner_user_id"]) != owner_user_id
                    or str(rrow["workspace_id"]) != workspace_id
                    or str(rrow["active_run_id"]) != run_id
                    or int(rrow["lease_epoch"]) != ep
                    or not rrow["lease_owner_ref"]
                    or not bool(rrow["lease_alive"])
                    or int(rrow["restore_incarnation"]) != int(rrow["current_incarnation"])
                    or bool(rrow["cancel_requested"])
                    or bool(rrow["pause_requested"])
                    or str(rrow["status_code"]) in _X_RUN_TERMINAL_STATES
                    or (gr is not None and int(rrow["goal_revision"]) != int(gr))
                ):
                    raise auth_err
                verified_goal_revision = int(rrow["goal_revision"])
            elif pk == "monitor_subscription":
                sub_id = binding.get("ref")
                sgen = binding.get("sgen")
                if (
                    effective_is_write
                    or not isinstance(sub_id, str)
                    or not sub_id
                    or not isinstance(sgen, int)
                    or isinstance(sgen, bool)
                    or sgen < 1
                ):
                    raise auth_err
                srow = c.execute(
                    "SELECT generation, filter_rules_json, purpose FROM agent.event_subscriptions"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s"
                    "   AND provider='x' AND status='enabled' AND eligibility_state='ok' AND revoked_at IS NULL",
                    (tenant_id, sub_id, owner_user_id, workspace_id),
                ).fetchone()
                if srow is None or int(srow["generation"]) != sgen:
                    raise auth_err
                rules = srow.get("filter_rules_json")
                if isinstance(rules, str):
                    try:
                        rules = json.loads(rules)
                    except ValueError:
                        raise auth_err from None
                if isinstance(rules, dict) and ("x_monitor_v2" in rules or "target_provider" in rules):
                    sub_meta = rules.get("x_monitor_v2")
                    target_prov = (
                        sub_meta.get("provider_id") if isinstance(sub_meta, dict) else rules.get("target_provider")
                    )
                    if (
                        not isinstance(target_prov, str)
                        or target_prov not in _X_CONNECTOR_PROVIDERS
                        or target_prov != provider_id
                    ):
                        raise auth_err
                sub_purpose = srow.get("purpose")
                if (
                    isinstance(sub_purpose, str)
                    and sub_purpose
                    and sub_purpose != "*"
                    and (not isinstance(req_purpose, str) or req_purpose != sub_purpose)
                ):
                    raise auth_err
            elif pk == "user_session_verify":
                # Strictly bound to an active, unexpired verifying browser handoff AND fixed session-verify GET paths only.
                handoff_id = binding.get("ref")
                if (
                    effective_is_write
                    or method != "GET"
                    or not _is_x_session_verify_path(base_path)
                    or not isinstance(handoff_id, str)
                    or not handoff_id
                ):
                    raise auth_err
                handoff_key = f"x-handoff-{hashlib.sha256(handoff_id.encode('utf-8')).hexdigest()[:24]}"
                hrow = c.execute(
                    "SELECT granted_scopes, clock_timestamp() AS now_ts FROM agent.connector_connections"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                    "   AND provider_id=%s AND status='active' AND enabled=TRUE AND revoked_at IS NULL",
                    (tenant_id, owner_user_id, workspace_id, handoff_key),
                ).fetchone()
                if hrow is None:
                    raise auth_err
                scopes = hrow.get("granted_scopes") if isinstance(hrow, dict) else None
                now_ts = hrow.get("now_ts") if isinstance(hrow, dict) else None
                if not isinstance(scopes, (list, tuple)) or not isinstance(now_ts, datetime):
                    raise auth_err
                kv: dict[str, str] = {}
                for item in scopes:
                    if isinstance(item, str) and "=" in item:
                        k, v = item.split("=", 1)
                        kv[k] = v
                if kv.get("handoff_id") != handoff_id:
                    raise auth_err
                if kv.get("provider_id") != provider_id:
                    raise auth_err
                if kv.get("phase") != "verifying":
                    raise auth_err
                if "pending_verify" in cred_scopes and kv.get("credential_ref") != cref:
                    raise auth_err
                stored_ct = kv.get("claim_token")
                req_ct = binding.get("ct")
                if (
                    not stored_ct
                    or not isinstance(req_ct, str)
                    or not req_ct
                    or not hmac.compare_digest(req_ct, stored_ct)
                ):
                    raise auth_err
                stored_cg_raw = kv.get("claim_generation", "")
                req_cg = binding.get("cg")
                if (
                    not stored_cg_raw.isdigit()
                    or not isinstance(req_cg, int)
                    or isinstance(req_cg, bool)
                    or int(stored_cg_raw) < 1
                    or int(stored_cg_raw) != req_cg
                ):
                    raise auth_err
                exp_raw = kv.get("expires_at")
                if not exp_raw:
                    raise auth_err
                try:
                    exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=UTC)
                    exp_dt = exp_dt.astimezone(UTC)
                except ValueError:
                    raise auth_err from None
                now_utc = now_ts.astimezone(UTC) if now_ts.tzinfo is not None else now_ts.replace(tzinfo=UTC)
                if exp_dt <= now_utc:
                    raise auth_err
                claim_exp_raw = kv.get("claim_expires_at")
                if not claim_exp_raw:
                    raise auth_err
                try:
                    claim_exp_dt = datetime.fromisoformat(claim_exp_raw.replace("Z", "+00:00"))
                    if claim_exp_dt.tzinfo is None:
                        claim_exp_dt = claim_exp_dt.replace(tzinfo=UTC)
                    claim_exp_dt = claim_exp_dt.astimezone(UTC)
                except ValueError:
                    raise auth_err from None
                if claim_exp_dt <= now_utc:
                    raise auth_err
            else:
                raise auth_err

            # 4. For write operations, require POST + non-empty body digest + active APPROVED approval_record bound to task/run.
            if effective_is_write:
                aid = binding.get("aid")
                w_run_id = binding.get("ref")
                w_task_id = binding.get("tid")
                if (
                    method != "POST"
                    or body_sha256 == _EMPTY_BODY_SHA256
                    or not isinstance(aid, str)
                    or not aid
                    or not isinstance(w_run_id, str)
                    or not w_run_id
                    or not isinstance(w_task_id, str)
                    or not w_task_id
                ):
                    raise auth_err
                if verified_goal_revision is None:
                    raise auth_err
                arow = c.execute(
                    "SELECT request_sha256 FROM agent.approval_records"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s"
                    "   AND task_id=%s AND run_id=%s AND goal_revision=%s"
                    "   AND decision_code='APPROVED'"
                    "   AND (expires_at IS NULL OR expires_at > clock_timestamp())",
                    (tenant_id, aid, owner_user_id, w_task_id, w_run_id, verified_goal_revision),
                ).fetchone()
                if arow is None:
                    raise auth_err
                p_sha = binding.get("p_sha")
                if not isinstance(p_sha, str) or not _SHA256_HEX_RE.fullmatch(p_sha):
                    raise auth_err
                if not hmac.compare_digest(body_sha256, p_sha):
                    raise auth_err
                req_sha = arow.get("request_sha256")
                if not isinstance(req_sha, str) or not req_sha or not hmac.compare_digest(req_sha, body_sha256):
                    raise auth_err
            return
        active = c.execute(
            "SELECT 1 FROM agent.tenants tn"
            " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=%s"
            " JOIN agent.users u ON u.id=m.user_id"
            " JOIN agent.workspaces w ON w.tenant_id=tn.id AND w.id=%s AND w.owner_user_id=%s"
            " WHERE tn.id=%s AND tn.disabled_at IS NULL AND m.disabled_at IS NULL"
            " AND u.disabled_at IS NULL AND w.disabled_at IS NULL",
            (owner_user_id, workspace_id, owner_user_id, tenant_id),
        ).fetchone()
        if active is None:
            raise scope_err
        mrow = c.execute(
            "SELECT stage, tos_approved, (compliance_expires_at > now()) AS compliance_fresh, manifest_json"
            " FROM agent.connector_manifests"
            " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND provider_id=%s"
            " ORDER BY CASE stage"
            "   WHEN 'published' THEN 4 WHEN 'activated' THEN 3 WHEN 'reviewed' THEN 2"
            "   WHEN 'staged' THEN 1 WHEN 'disabled' THEN 0 WHEN 'revoked' THEN -1 ELSE -2"
            " END DESC, activation_revision DESC, created_at DESC LIMIT 1",
            (tenant_id, owner_user_id, workspace_id, provider_id),
        ).fetchone()
        if mrow is None:
            raise auth_err
        stage = str(mrow["stage"])
        manifest_json = mrow["manifest_json"] if isinstance(mrow["manifest_json"], dict) else {}
        if operation == "oauth_exchange":
            if stage in ("revoked", "quarantined", "disabled"):
                raise auth_err
            oauth_cfg = manifest_json.get("oauth_config")
            token_url = str(oauth_cfg.get("token_url") or "") if isinstance(oauth_cfg, dict) else ""
            if not token_url or not _matches_origin_url(token_url, scheme, host, port, target_path):
                raise auth_err
            ost = c.execute(
                "SELECT 1 FROM agent.connector_oauth_states"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND provider_id=%s"
                " AND expires_at > now() AND (consumed_at IS NULL OR consumed_at >= now() - interval '120 seconds')"
                " LIMIT 1",
                (tenant_id, owner_user_id, workspace_id, provider_id),
            ).fetchone()
            if ost is None:
                raise auth_err
            return
        if stage != "published" or not bool(mrow["tos_approved"]) or not bool(mrow["compliance_fresh"]):
            raise auth_err
        crow = c.execute(
            "SELECT status, enabled, credential_type, credential_ref FROM agent.connector_connections"
            " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s AND provider_id=%s",
            (tenant_id, owner_user_id, workspace_id, provider_id),
        ).fetchone()
        if operation == "oauth_refresh":
            oauth_cfg = manifest_json.get("oauth_config")
            token_url = str(oauth_cfg.get("token_url") or "") if isinstance(oauth_cfg, dict) else ""
            if not token_url or not _matches_origin_url(token_url, scheme, host, port, target_path):
                raise auth_err
            if (
                crow is None
                or not bool(crow["enabled"])
                or crow["status"] == "revoked"
                or crow["credential_type"] != "oauth2"
                or not crow["credential_ref"]
            ):
                raise auth_err
            return
        # connection_test
        origin = str(manifest_json.get("origin") or "")
        if not origin or not _matches_origin_url(origin, scheme, host, port):
            raise auth_err
        req_path = target_path.split("?", 1)[0]
        raw_ops = manifest_json.get("operations")
        ops = raw_ops if isinstance(raw_ops, list) else []
        matched_op: dict[str, Any] | None = None
        for op in ops:
            if not isinstance(op, dict):
                continue
            if (
                op.get("read_only") is True
                and op.get("risk_class") == "read"
                and op.get("enabled_by_default") is True
                and op.get("method") == method
                and _connector_path_matches(str(op.get("path_pattern") or ""), req_path)
            ):
                matched_op = op
                break
        if matched_op is None:
            raise auth_err
        if crow is not None and (not bool(crow["enabled"]) or crow["status"] == "revoked"):
            raise auth_err
        if matched_op.get("credential_type", "none") != "none" and (crow is None or not crow["credential_ref"]):
            raise auth_err

    def authorize_connector_control(
        self,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        provider_id: str,
        operation: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        target_path: str = "/",
        body_sha256: str = _EMPTY_BODY_SHA256,
        x_runtime_binding: str | None = None,
    ) -> str:
        """Issue a single-use short-lived permit exclusively for Connector control/OAuth/test traffic."""
        _require_sentinel_admission()
        allowed_methods = _CONNECTOR_CONTROL_OPS.get(operation)
        if allowed_methods is None or not _CONNECTOR_PROVIDER_RE.fullmatch(provider_id):
            raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
        if method not in allowed_methods:
            raise RpcError("DESTINATION_NOT_BOUND_TO_TOOL")
        try:
            host = normalize_host(host)
        except EgressDenied as e:
            raise RpcError(e.code) from None
        if not _PG_PERMIT_HOST.fullmatch(host):
            raise RpcError("DESTINATION_NOT_ALLOWED")
        if operation == "x_connector_runtime":
            _validate_target_path(target_path, max_len=8192, max_path_len=512)
        else:
            _validate_target_path(target_path)
        if not isinstance(body_sha256, str) or _SHA256_HEX_RE.fullmatch(body_sha256) is None:
            raise RpcError("BAD_REQUEST")
        dest = self.config.match(scheme, host, port)
        if dest is None or not dest.needs_permit or method not in dest.methods or dest.host == "*":
            raise RpcError("DESTINATION_NOT_ALLOWED")
        with self.db.tx() as c:
            self._verify_connector_control_db(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                provider_id=provider_id,
                operation=operation,
                scheme=scheme,
                host=host,
                port=port,
                method=method,
                target_path=target_path,
                body_sha256=body_sha256,
                x_runtime_binding=x_runtime_binding,
                scope_err=RpcError("SCOPE_REVOKED"),
                auth_err=RpcError("CONNECTOR_NOT_AUTHORIZED"),
            )
        nonce = secrets.token_hex(12)
        expires = int(time.time()) + PERMIT_TTL_S
        prov_b64 = base64.urlsafe_b64encode(provider_id.encode("utf-8")).decode("ascii").rstrip("=")
        if operation == "x_connector_runtime":
            assert x_runtime_binding is not None
            mac = _mac(
                self.key,
                "connector_control",
                tenant_id,
                owner_user_id,
                workspace_id,
                provider_id,
                operation,
                scheme,
                host,
                port,
                method,
                target_path,
                body_sha256,
                expires,
                nonce,
                x_runtime_binding,
            )
            return f"cc.{tenant_id}.{owner_user_id}.{workspace_id}.{prov_b64}.{operation}.{expires}.{nonce}.{x_runtime_binding}.{mac}"
        mac = _mac(
            self.key,
            "connector_control",
            tenant_id,
            owner_user_id,
            workspace_id,
            provider_id,
            operation,
            scheme,
            host,
            port,
            method,
            target_path,
            body_sha256,
            expires,
            nonce,
        )
        return f"cc.{tenant_id}.{owner_user_id}.{workspace_id}.{prov_b64}.{operation}.{expires}.{nonce}.{mac}"

    def verify_connector_control(
        self,
        token: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        target_path: str = "/",
        body_sha256: str = _EMPTY_BODY_SHA256,
    ) -> tuple[str, None]:
        """Verify MAC, destination/path/body/operation binding, DB manifest/connection state, and burn single-use nonce."""
        parts = token.split(".")
        if parts[0] != "cc":
            raise EgressDenied("PERMIT_MALFORMED")
        x_runtime_binding: str | None = None
        if len(parts) == 9:
            _, tenant_id, owner_user_id, workspace_id, prov_b64, operation, expires_s, nonce, mac = parts
            if operation == "x_connector_runtime":
                raise EgressDenied("PERMIT_MALFORMED")
        elif len(parts) == 10:
            _, tenant_id, owner_user_id, workspace_id, prov_b64, operation, expires_s, nonce, x_runtime_binding, mac = (
                parts
            )
            if operation != "x_connector_runtime":
                raise EgressDenied("PERMIT_MALFORMED")
        else:
            raise EgressDenied("PERMIT_MALFORMED")
        if not re.fullmatch(r"[0-9a-f]{24}", nonce):
            raise EgressDenied("PERMIT_MALFORMED")
        try:
            expires = int(expires_s)
            pad = "=" * (-len(prov_b64) % 4)
            provider_id = base64.urlsafe_b64decode(prov_b64 + pad).decode("utf-8")
        except Exception:
            raise EgressDenied("PERMIT_MALFORMED") from None
        if not _CONNECTOR_PROVIDER_RE.fullmatch(provider_id):
            raise EgressDenied("PERMIT_MALFORMED")
        allowed_methods = _CONNECTOR_CONTROL_OPS.get(operation)
        if allowed_methods is None or method not in allowed_methods:
            raise EgressDenied("PERMIT_BINDING")
        mac_args: tuple[Any, ...] = (
            self.key,
            "connector_control",
            tenant_id,
            owner_user_id,
            workspace_id,
            provider_id,
            operation,
            scheme,
            host,
            port,
            method,
            target_path,
            body_sha256,
            expires,
            nonce,
        )
        if x_runtime_binding is not None:
            mac_args = (*mac_args, x_runtime_binding)
        good = _mac(*mac_args)
        if not hmac.compare_digest(mac, good):
            raise EgressDenied("PERMIT_BINDING")
        if time.time() >= expires:
            raise EgressDenied("PERMIT_EXPIRED")
        with self.db.tx() as c:
            c.execute("DELETE FROM agent.connector_control_nonces WHERE expires_at < now() - interval '60 seconds'")
            clk = c.execute("SELECT to_timestamp(%s) > clock_timestamp() AS valid", (expires,)).fetchone()
            if clk is None or not clk["valid"]:
                raise EgressDenied("PERMIT_EXPIRED")
            self._verify_connector_control_db(
                c,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                workspace_id=workspace_id,
                provider_id=provider_id,
                operation=operation,
                scheme=scheme,
                host=host,
                port=port,
                method=method,
                target_path=target_path,
                body_sha256=body_sha256,
                x_runtime_binding=x_runtime_binding,
                scope_err=EgressDenied("PERMIT_INVALID_AT_SEND"),
                auth_err=EgressDenied("PERMIT_INVALID_AT_SEND"),
            )
            burned = c.execute(
                "INSERT INTO agent.connector_control_nonces(nonce, tenant_id, owner_user_id, workspace_id,"
                " provider_id, operation, expires_at) VALUES (%s,%s,%s,%s,%s,%s,to_timestamp(%s))"
                " ON CONFLICT (nonce) DO NOTHING RETURNING nonce",
                (nonce, tenant_id, owner_user_id, workspace_id, provider_id, operation, expires),
            ).fetchone()
            if burned is None:
                raise EgressDenied("PERMIT_INVALID_AT_SEND")
        return tenant_id, None

    def authorize_marketplace_read(
        self,
        tenant_id: str,
        user_id: str,
        workspace_id: str,
        scheme: str,
        host: str,
        port: int,
        target_path: str = "/",
    ) -> str:
        """Issue ONE single-use GET-only permit for Marketplace catalog or Skill artifact fetch."""
        _require_sentinel_admission()
        try:
            host = normalize_host(host)
        except EgressDenied as e:
            raise RpcError(e.code) from None
        if not _PG_PERMIT_HOST.fullmatch(host) or scheme not in ("https", "http"):
            raise RpcError("DESTINATION_NOT_ALLOWED")
        _validate_target_path(target_path)
        dest = self.config.match(scheme, host, port)
        if dest is None or not dest.needs_permit or "GET" not in dest.methods:
            raise RpcError("DESTINATION_NOT_ALLOWED")
        with self.db.tx() as c:
            active = c.execute(
                "SELECT 1 FROM agent.tenants tn"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=%s"
                " JOIN agent.users u ON u.id=m.user_id"
                " JOIN agent.workspaces w ON w.tenant_id=tn.id AND w.id=%s AND w.owner_user_id=%s"
                " WHERE tn.id=%s AND tn.disabled_at IS NULL AND m.disabled_at IS NULL"
                " AND u.disabled_at IS NULL AND w.disabled_at IS NULL",
                (user_id, workspace_id, user_id, tenant_id),
            ).fetchone()
            if active is None:
                raise RpcError("SCOPE_REVOKED")
        nonce = secrets.token_hex(12)
        expires = int(time.time()) + PERMIT_TTL_S
        mac = _mac(
            self.key,
            "marketplace_read",
            tenant_id,
            user_id,
            workspace_id,
            nonce,
            scheme,
            host,
            port,
            "GET",
            target_path,
            expires,
        )
        return f"mk.{tenant_id}.{user_id}.{workspace_id}.{nonce}.{expires}.{mac}"

    def verify_marketplace_read(
        self,
        token: str,
        scheme: str,
        host: str,
        port: int,
        method: str,
        target_path: str = "/",
    ) -> tuple[str, None]:
        """Verify MAC, GET-only method, path/origin/workspace binding, active scope, and single-use nonce."""
        if method != "GET":
            raise EgressDenied("METHOD_NOT_ALLOWED")
        parts = token.split(".")
        if len(parts) != 7 or parts[0] != "mk":
            raise EgressDenied("PERMIT_MALFORMED")
        _, tenant_id, user_id, workspace_id, nonce, expires_s, mac = parts
        if not re.fullmatch(r"[0-9a-f]{24}", nonce) or not workspace_id:
            raise EgressDenied("PERMIT_MALFORMED")
        try:
            expires = int(expires_s)
        except ValueError:
            raise EgressDenied("PERMIT_MALFORMED") from None
        good = _mac(
            self.key,
            "marketplace_read",
            tenant_id,
            user_id,
            workspace_id,
            nonce,
            scheme,
            host,
            port,
            "GET",
            target_path,
            expires,
        )
        if not hmac.compare_digest(mac, good):
            raise EgressDenied("PERMIT_BINDING")
        if time.time() >= expires:
            raise EgressDenied("PERMIT_EXPIRED")
        with self.db.tx() as c:
            c.execute("DELETE FROM agent.marketplace_egress_nonces WHERE expires_at < now() - interval '60 seconds'")
            clk = c.execute("SELECT to_timestamp(%s) > clock_timestamp() AS valid", (expires,)).fetchone()
            if clk is None or not clk["valid"]:
                raise EgressDenied("PERMIT_EXPIRED")
            active = c.execute(
                "SELECT 1 FROM agent.tenants tn"
                " JOIN agent.tenant_memberships m ON m.tenant_id=tn.id AND m.user_id=%s"
                " JOIN agent.users u ON u.id=m.user_id"
                " JOIN agent.workspaces w ON w.tenant_id=tn.id AND w.id=%s AND w.owner_user_id=%s"
                " WHERE tn.id=%s AND tn.disabled_at IS NULL AND m.disabled_at IS NULL"
                " AND u.disabled_at IS NULL AND w.disabled_at IS NULL",
                (user_id, workspace_id, user_id, tenant_id),
            ).fetchone()
            if active is None:
                raise EgressDenied("PERMIT_INVALID_AT_SEND")
            burned = c.execute(
                "INSERT INTO agent.marketplace_egress_nonces(nonce, tenant_id, user_id, workspace_id, expires_at)"
                " VALUES (%s,%s,%s,%s,to_timestamp(%s)) ON CONFLICT (nonce) DO NOTHING RETURNING nonce",
                (nonce, tenant_id, user_id, workspace_id, expires),
            ).fetchone()
            if burned is None:
                raise EgressDenied("PERMIT_INVALID_AT_SEND")
        return tenant_id, None

    def receipt(
        self,
        tenant: str | None,
        pid: str | None,
        decision: str,
        reason: str,
        host: str | None,
        port: int | None,
        ip: str | None,
    ) -> None:
        with self.db.conn() as c:
            c.execute(
                "INSERT INTO agent.egress_receipts(tenant_id, permit_id, decision, reason_code, host, port,"
                " resolved_ip) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                (tenant, pid, decision, reason, host, port, ip),
            )


def load_config() -> EgressConfig:
    """Destinations from AIAGENT_EGRESS_CONFIG_FILE (non-secret); standing-destination proxy tokens from the secret
    AIAGENT_EGRESS_STATIC_TOKENS (`identity=token,...`), never from the config file."""
    from aiagent_core.config import profile, secret

    path = os.environ.get("AIAGENT_EGRESS_CONFIG_FILE")
    if path:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    else:
        text = os.environ.get("AIAGENT_EGRESS_CONFIG", "{}")
    cfg = EgressConfig.from_json(text, production=profile() == "production")
    if cfg.static_tokens and profile() == "production":
        raise ValueError("static proxy tokens must come from AIAGENT_EGRESS_STATIC_TOKENS_FILE, not the config file")
    tokens = secret("AIAGENT_EGRESS_STATIC_TOKENS", required=False)
    if tokens is not None:
        for part in tokens.reveal().replace("\n", ",").split(","):
            ident, _, tok = part.strip().partition("=")
            if ident and tok:
                if len(tok) < 32:
                    raise ValueError("static proxy tokens must be >= 32 characters")
                cfg.static_tokens[ident] = tok
    return cfg
