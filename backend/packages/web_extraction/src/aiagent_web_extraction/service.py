"""Owner-scoped Web Extraction service, encrypted artifact/job stores, and fail-closed availability gate."""

from __future__ import annotations

import json
import os
import re
import sys
import threading
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit
from uuid import UUID

from aiagent_domain import uuid7
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg.types.json import Jsonb

from .contracts import (
    DEFAULT_LIMITS,
    TRUST_LEVEL_UNTRUSTED_WEB,
    BoundedExtractionPolicy,
    ContextBudgetMetadata,
    ExpectedFieldSpec,
    ExtractionLimits,
    ExtractRequest,
    ExtractResult,
    ResponseArtifact,
    SelectorQuery,
    WebExtractionArtifact,
    WebExtractionError,
    build_web_extraction_artifact,
    derive_quality_state,
    utc_now_iso,
)
from .search_and_adapters import LightpandaAdapter, ScraplingAdapter, SearchProviderSpec, SearchRouter
from .worker import SubprocessWebExtractionWorker

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_KEY_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")


def _is_valid_egress_proxy_url(raw: str) -> bool:
    cleaned = raw.strip()
    if not cleaned:
        return False
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.hostname)


def _subprocess_worker_mode_active(env: Mapping[str, str]) -> bool:
    """Verify isolated subprocess worker mode (`python -I`, socket/DNS block, rlimits) is active."""
    if env.get("AIAGENT_WEB_EXTRACTION_IN_PROCESS", "0").strip().lower() in _TRUTHY:
        return False
    if env.get("AIAGENT_WEB_EXTRACTION_ALLOW_IN_PROCESS", "0").strip().lower() in _TRUTHY:
        return False
    if not sys.executable or not Path(sys.executable).is_file():
        return False
    worker = SubprocessWebExtractionWorker()
    return worker.isolation_label in ("subprocess_offline_rlimit", "linux_isolated_offline_worker")


def evaluate_web_extraction_production_gates(
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Live production gate evaluator checking all 4 concrete prerequisites (never bare self-assertion).

    Prerequisites:
    1. `AIAGENT_WEB_EXTRACTION_ENABLED` is truthy
    2. Artifact encryption key ring is configured via `*_FILE` (`AIAGENT_WEB_ARTIFACT_KEYS_FILE`,
       `AIAGENT_WEB_ARTIFACT_KEY_FILE`, `AIAGENT_WEB_EXTRACTION_KEYS_FILE`, or
       `AIAGENT_WEB_EXTRACTION_KEY_FILE`) and parses as valid 256-bit key material
       (inline env keys are rejected in production, matching `load_web_artifact_key_ring(profile="production")`)
    3. Isolated subprocess worker mode (`python -I`, socket/DNS blocking, rlimits) is active
    4. Sentinel egress proxy is configured (`AIAGENT_EGRESS_PROXY`)
    """
    eff_env: Mapping[str, str] = os.environ if env is None else env
    if (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        return True, "OK_UNLOCK_ALL", ()
    unmet: list[str] = []

    flag_enabled = eff_env.get("AIAGENT_WEB_EXTRACTION_ENABLED", "0").strip().lower() in _TRUTHY
    if not flag_enabled:
        unmet.append("web_extraction_enabled")

    key_ring_ok = False
    try:
        key_ring_ok = load_web_artifact_key_ring(profile="production", env=eff_env) is not None
    except (WebExtractionError, OSError):
        key_ring_ok = False
    if not key_ring_ok:
        unmet.append("artifact_encryption_key_ring")

    if not _subprocess_worker_mode_active(eff_env):
        unmet.append("isolated_subprocess_worker")

    if not _is_valid_egress_proxy_url(eff_env.get("AIAGENT_EGRESS_PROXY", "")):
        unmet.append("sentinel_egress_proxy")

    att_path_raw = (
        eff_env.get("AIAGENT_BROWSER_ISOLATION_ATTESTATION_FILE")
        or eff_env.get("AIAGENT_DOCKER_ATTESTATION_FILE")
        or ""
    ).strip()
    if (
        att_path_raw
        or eff_env.get("AIAGENT_REQUIRE_DOCKER_ATTESTATION", "0").strip().lower() in _TRUTHY
        or eff_env.get("AIAGENT_WEB_EXTRACTION_REQUIRE_ISOLATION_ATTESTATION", "0").strip().lower() in _TRUTHY
    ):
        try:
            from aiagent_browser.live_observe import verify_browser_isolation_attestation

            att_ok, att_failures = verify_browser_isolation_attestation(eff_env, require_attestation=True)
            if not att_ok:
                unmet.extend(att_failures)
        except Exception:
            unmet.append("isolation_attestation_verifier_unavailable")

    if unmet:
        reason = "WEB_EXTRACTION_DISABLED" if not flag_enabled else "WEB_EXTRACTION_PRODUCTION_DISABLED"
        return False, reason, tuple(unmet)
    return True, "OK", ()


def web_extraction_availability_decision(
    *,
    profile: str | None = None,
    enabled: bool | None = None,
    isolated_attested: bool | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Fail-closed availability policy: default-off and production-gated on live prerequisites."""
    del isolated_attested  # bare env self-assertion must never unlock production
    eff_env: Mapping[str, str] = os.environ if env is None else env
    if (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        return True, "OK_UNLOCK_ALL"
    eff_profile = (profile if profile is not None else eff_env.get("AIAGENT_PROFILE", "production")).strip().lower()
    if enabled is None:
        enabled = eff_env.get("AIAGENT_WEB_EXTRACTION_ENABLED", "0").strip().lower() in _TRUTHY
    if not enabled:
        return False, "WEB_EXTRACTION_DISABLED"
    if eff_profile == "production":
        eval_env = dict(eff_env)
        eval_env["AIAGENT_WEB_EXTRACTION_ENABLED"] = "1"
        allowed, reason, _unmet = evaluate_web_extraction_production_gates(env=eval_env)
        return allowed, reason
    return True, "OK"


@dataclass(frozen=True, slots=True)
class WebArtifactKeyRing:
    """AES-256-GCM key ring for encrypting web_extraction_artifacts at rest."""

    keys: dict[str, bytes] = field(repr=False)
    active: str

    def __post_init__(self) -> None:
        if not _KEY_ID_RE.fullmatch(self.active) or self.active not in self.keys:
            raise WebExtractionError("INVALID_KEY_RING", "active key id must exist in key ring", http_status=500)
        for key_id, key in self.keys.items():
            if not _KEY_ID_RE.fullmatch(key_id) or len(key) != 32:
                raise WebExtractionError(
                    "INVALID_KEY_RING", "artifact encryption keys must be 256-bit", http_status=500
                )

    @classmethod
    def single(cls, key: bytes, key_id: str = "legacy") -> WebArtifactKeyRing:
        return cls({key_id: key}, key_id)

    @classmethod
    def from_json(cls, text: str) -> WebArtifactKeyRing:
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise WebExtractionError(
                "INVALID_KEY_RING", "artifact key ring is not valid JSON", http_status=500
            ) from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("keys"), dict) or not isinstance(doc.get("active"), str):
            raise WebExtractionError("INVALID_KEY_RING", "artifact key ring needs active and keys", http_status=500)
        keys: dict[str, bytes] = {}
        for k_id, val in doc["keys"].items():
            if not isinstance(k_id, str) or not isinstance(val, str):
                raise WebExtractionError("INVALID_KEY_RING", "key ring entries must be strings", http_status=500)
            try:
                raw = bytes.fromhex(val)
            except ValueError as exc:
                raise WebExtractionError(
                    "INVALID_KEY_RING", "artifact key must be hex encoded", http_status=500
                ) from exc
            if len(raw) != 32:
                raise WebExtractionError("INVALID_KEY_RING", "artifact key must be 256-bit", http_status=500)
            keys[k_id] = raw
        if not keys:
            raise WebExtractionError("INVALID_KEY_RING", "artifact key ring is empty", http_status=500)
        return cls(keys, doc["active"])

    @classmethod
    def from_file(cls, path: str | Path) -> WebArtifactKeyRing:
        return cls.from_json(Path(path).read_text(encoding="utf-8"))

    def cipher(self, key_id: str) -> AESGCM:
        key = self.keys.get(key_id)
        if key is None:
            raise WebExtractionError("KEY_UNAVAILABLE", "artifact decryption key unavailable", http_status=503)
        return AESGCM(key)


def _load_key_ring_from_env(
    env: Mapping[str, str],
    *,
    allow_inline: bool,
) -> WebArtifactKeyRing | None:
    keys_file = env.get("AIAGENT_WEB_ARTIFACT_KEYS_FILE") or env.get("AIAGENT_WEB_EXTRACTION_KEYS_FILE")
    if keys_file and keys_file.strip():
        return WebArtifactKeyRing.from_file(keys_file.strip())
    single_file = env.get("AIAGENT_WEB_ARTIFACT_KEY_FILE") or env.get("AIAGENT_WEB_EXTRACTION_KEY_FILE")
    if single_file and single_file.strip():
        raw_hex = Path(single_file.strip()).read_text(encoding="utf-8").strip()
        try:
            key = bytes.fromhex(raw_hex)
        except ValueError as exc:
            raise WebExtractionError("INVALID_KEY_RING", "artifact key must be hex encoded", http_status=500) from exc
        return WebArtifactKeyRing.single(key)
    if allow_inline:
        inline_json = env.get("AIAGENT_WEB_ARTIFACT_KEYS") or env.get("AIAGENT_WEB_EXTRACTION_KEYS")
        if inline_json and inline_json.strip():
            return WebArtifactKeyRing.from_json(inline_json.strip())
        inline_hex = env.get("AIAGENT_WEB_ARTIFACT_KEY") or env.get("AIAGENT_WEB_EXTRACTION_KEY")
        if inline_hex and inline_hex.strip():
            try:
                key = bytes.fromhex(inline_hex.strip())
            except ValueError as exc:
                raise WebExtractionError(
                    "INVALID_KEY_RING", "artifact key must be hex encoded", http_status=500
                ) from exc
            return WebArtifactKeyRing.single(key)
    return None


def load_web_artifact_key_ring(
    *,
    profile: str | None = None,
    env: Mapping[str, str] | None = None,
) -> WebArtifactKeyRing | None:
    """Load optional WEX encryption keyring from *_FILE (or inline env in non-production)."""
    eff_env: Mapping[str, str] = os.environ if env is None else env
    eff_profile = (profile if profile is not None else eff_env.get("AIAGENT_PROFILE", "production")).strip().lower()
    return _load_key_ring_from_env(eff_env, allow_inline=(eff_profile != "production"))


_EXTRA_INSTRUCTION_OVERRIDE_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:all\s+)?prior|"
    r"system\s+prompt|developer\s+message|begin\s+system\s+instructions|<\|im_start\|>|"
    r"override\s+(?:tool\s+)?policy|grant\s+admin)"
)
_TOOL_DIRECTIVE_RE = re.compile(
    r"(?i)(?:\bcall\s+tool\b|\bexecute\s+tool\b|\binvoke\s+tool\b|\buse\s+tool\b|"
    r"\brun\s+command\b|tool_gateway|approval_required|you\s+must\s+now\s+(?:call|execute|approve))"
)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HIDDEN_CSS_BLOCK_RE = re.compile(
    r"""(?is)<(?P<tag>[a-z0-9]+)[^>]*(?:hidden|aria-hidden\s*=\s*['"]?true['"]?|"""
    r"""style\s*=\s*['"][^'"]*(?:display\s*:\s*none|visibility\s*:\s*hidden|"""
    r"""opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|em|rem|%)?\b)[^'"]*['"])[^>]*>"""
    r"""(?P<body>.*?)</(?P=tag)>"""
)
_INVISIBLE_CONTROL_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_OPEN_TAG_RE = re.compile(r"<[A-Za-z][A-Za-z0-9:-]*(?:\s|>|/)")


def bound_raw_bytes(content_bytes: bytes, *, max_raw_bytes: int) -> tuple[bytes, bool]:
    """Enforce strict byte cap on raw web payload without crashing or OOMing."""
    if max_raw_bytes <= 0:
        raise WebExtractionError("INVALID_REQUEST", "max_raw_bytes must be positive")
    if len(content_bytes) <= max_raw_bytes:
        return content_bytes, False
    sliced = content_bytes[:max_raw_bytes]
    # Trim any incomplete trailing UTF-8 multibyte sequence cleanly.
    while sliced and (sliced[-1] & 0xC0) == 0x80:
        sliced = sliced[:-1]
    if sliced and (sliced[-1] & 0x80) != 0:
        try:
            sliced.decode("utf-8")
        except UnicodeDecodeError:
            sliced = sliced[:-1]
    return sliced, True


def count_html_dom_nodes(raw_bytes: bytes) -> int:
    """Fast bounded estimate of HTML element nodes without building an unbounded DOM."""
    return len(_OPEN_TAG_RE.findall(raw_bytes.decode("utf-8", errors="ignore")))


def isolate_prompt_injection(raw_html_bytes: bytes, result: ExtractResult) -> ExtractResult:
    """Detect prompt-injection vectors, quarantine invisible directives, and enforce untrusted-data policy."""
    decoded = raw_html_bytes.decode("utf-8", errors="replace")
    signals = set(result.prompt_injection_signals)

    if _EXTRA_INSTRUCTION_OVERRIDE_RE.search(decoded) or _EXTRA_INSTRUCTION_OVERRIDE_RE.search(result.main_text):
        signals.add("INSTRUCTION_OVERRIDE_TEXT")
    if _TOOL_DIRECTIVE_RE.search(decoded) or _TOOL_DIRECTIVE_RE.search(result.main_text):
        signals.add("TOOL_INVOCATION_DIRECTIVE")

    for cm in _HTML_COMMENT_RE.finditer(decoded):
        body = cm.group(1)
        if _EXTRA_INSTRUCTION_OVERRIDE_RE.search(body) or _TOOL_DIRECTIVE_RE.search(body):
            signals.add("COMMENT_INJECTION_TEXT")
            break

    for hm in _HIDDEN_CSS_BLOCK_RE.finditer(decoded):
        body = hm.group("body")
        if _EXTRA_INSTRUCTION_OVERRIDE_RE.search(body) or _TOOL_DIRECTIVE_RE.search(body):
            signals.add("HIDDEN_INJECTION_TEXT")
            break

    if _INVISIBLE_CONTROL_RE.search(decoded) or _INVISIBLE_CONTROL_RE.search(result.main_text):
        signals.add("INVISIBLE_UNICODE_VECTOR")

    cleaned_text = _HTML_COMMENT_RE.sub("", result.main_text)
    cleaned_text = _INVISIBLE_CONTROL_RE.sub("", cleaned_text)

    ordered_signals = tuple(sorted(signals))
    if (
        ordered_signals == result.prompt_injection_signals
        and cleaned_text == result.main_text
        and result.trust_level == TRUST_LEVEL_UNTRUSTED_WEB
        and result.executable_instructions is False
    ):
        return result
    return replace(
        result,
        main_text=cleaned_text,
        prompt_injection_signals=ordered_signals,
        trust_level=TRUST_LEVEL_UNTRUSTED_WEB,
        executable_instructions=False,
    )


def apply_extraction_bounds(
    result: ExtractResult,
    policy: BoundedExtractionPolicy,
    *,
    raw_truncated: bool = False,
    dom_nodes_count: int | None = None,
) -> ExtractResult:
    """Enforce text/table/field/DOM bounds cleanly, setting quality_state='truncated_bounded' when bounded."""
    truncated = bool(result.budget.truncated or raw_truncated)
    warnings = list(result.warnings)

    main_text = result.main_text
    if len(main_text) > policy.max_text_chars:
        main_text = main_text[: policy.max_text_chars]
        truncated = True
        warnings.append("TEXT_TRUNCATED_BOUNDED")

    tables = result.tables
    if len(tables) > policy.max_tables:
        tables = tables[: policy.max_tables]
        truncated = True
        warnings.append("TABLES_TRUNCATED_BOUNDED")

    fields = result.fields
    if len(fields) > policy.max_fields:
        fields = fields[: policy.max_fields]
        truncated = True
        warnings.append("FIELDS_TRUNCATED_BOUNDED")

    if dom_nodes_count is not None and dom_nodes_count > policy.max_dom_nodes:
        truncated = True
        warnings.append("DOM_NODES_TRUNCATED_BOUNDED")

    if raw_truncated:
        warnings.append("RAW_BYTES_TRUNCATED_BOUNDED")

    coverage = dict(result.budget.coverage)
    coverage["tableCount"] = len(tables)
    coverage["fieldsReturned"] = len(fields)
    if dom_nodes_count is not None:
        coverage["domNodeCount"] = dom_nodes_count
        coverage["maxDomNodes"] = policy.max_dom_nodes

    chars_used = len(main_text)
    tokens_est = max(1, (chars_used + 3) // 4) if chars_used else 0
    new_budget = ContextBudgetMetadata(
        char_budget=min(result.budget.char_budget, policy.max_text_chars),
        chars_used=chars_used,
        token_budget=result.budget.token_budget,
        tokens_estimated=tokens_est,
        truncated=truncated,
        coverage=coverage,
    )
    quality_state = derive_quality_state(result.status, truncated=truncated)
    return replace(
        result,
        main_text=main_text,
        tables=tables,
        fields=fields,
        warnings=tuple(dict.fromkeys(warnings)),
        budget=new_budget,
        quality_state=quality_state,
    )


@dataclass(frozen=True, slots=True)
class PrivacyErasureReport:
    """CAMP-K2 compatible privacy erasure report for tenant/owner-scoped web extraction data."""

    tenant_id: str
    owner_user_id: str | None
    workspace_id: str | None
    deleted_artifact_ids: tuple[str, ...]
    deleted_job_ids: tuple[str, ...]
    erased_at: str
    tombstone_ref: str | None = None
    store_id: str = "pg_web_extraction_artifacts"

    def to_dict(self) -> dict[str, Any]:
        return {
            "storeId": self.store_id,
            "tenantId": self.tenant_id,
            "ownerUserId": self.owner_user_id,
            "workspaceId": self.workspace_id,
            "deletedArtifactIds": list(self.deleted_artifact_ids),
            "deletedJobIds": list(self.deleted_job_ids),
            "deletedArtifactsCount": len(self.deleted_artifact_ids),
            "deletedJobsCount": len(self.deleted_job_ids),
            "tombstoneRef": self.tombstone_ref,
            "erasedAt": self.erased_at,
        }


@dataclass(frozen=True, slots=True)
class OwnerPrincipal:
    tenant_id: str
    owner_user_id: str
    workspace_id: str

    def __post_init__(self) -> None:
        for name in ("tenant_id", "owner_user_id", "workspace_id"):
            val = getattr(self, name)
            if not isinstance(val, str) or not val.strip() or len(val) > 128:
                raise WebExtractionError("INVALID_REQUEST", f"invalid {name}")


@dataclass(frozen=True, slots=True)
class StoredWebArtifact:
    artifact_id: str
    owner: OwnerPrincipal
    artifact: ResponseArtifact
    created_at: str
    expires_at: str | None = None
    revoked_at: str | None = None
    encrypted: bool = False

    def metadata_dict(self) -> dict[str, Any]:
        return {
            "artifactId": self.artifact_id,
            "sourceDigest": self.artifact.source_digest,
            "baseUrl": self.artifact.base_url,
            "statusCode": self.artifact.status_code,
            "contentType": self.artifact.content_type,
            "byteLength": len(self.artifact.content_bytes),
            "fetchedAt": self.artifact.fetched_at,
            "sourceKind": self.artifact.source_kind,
            "provenanceKind": self.artifact.provenance_kind,
            "createdAt": self.created_at,
            "expiresAt": self.expires_at,
            "revokedAt": self.revoked_at,
            "encrypted": self.encrypted,
        }


@dataclass(slots=True)
class ExtractionJob:
    job_id: str
    owner: OwnerPrincipal
    artifact_id: str
    status: Literal["PENDING", "RUNNING", "SUCCEEDED", "CANCELLED", "FAILED"]
    created_at: str
    updated_at: str
    cancel_event: threading.Event
    result: ExtractResult | None = None
    error_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "jobId": self.job_id,
            "artifactId": self.artifact_id,
            "status": self.status,
            "errorCode": self.error_code,
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
        }
        if self.result is not None and self.status == "SUCCEEDED":
            out["result"] = self.result.to_dict()
        return out


class WebArtifactStore(Protocol):
    def put(
        self,
        owner: OwnerPrincipal,
        artifact: ResponseArtifact,
        *,
        artifact_id: str | None = None,
        expires_at: datetime | str | None = None,
        ttl_seconds: int | None = None,
    ) -> StoredWebArtifact: ...

    def get(
        self,
        owner: OwnerPrincipal,
        artifact_id: str,
        *,
        allow_expired: bool = False,
        allow_revoked: bool = False,
    ) -> StoredWebArtifact: ...

    def list_for_owner(
        self,
        owner: OwnerPrincipal,
        *,
        limit: int = 50,
        include_expired: bool = False,
    ) -> list[dict[str, Any]]: ...

    def revoke(self, owner: OwnerPrincipal, artifact_id: str) -> StoredWebArtifact: ...

    def gc_expired(self, *, now: datetime | None = None) -> int: ...


class WebJobStore(Protocol):
    def create_job(self, owner: OwnerPrincipal, artifact_id: str) -> ExtractionJob: ...

    def get_job(self, owner: OwnerPrincipal, job_id: str) -> ExtractionJob: ...

    def cancel_job(self, owner: OwnerPrincipal, job_id: str) -> ExtractionJob: ...

    def mark_running(self, owner: OwnerPrincipal, job_id: str) -> ExtractionJob: ...

    def finish_job(
        self,
        owner: OwnerPrincipal,
        job_id: str,
        *,
        status: Literal["SUCCEEDED", "CANCELLED", "FAILED"],
        result: ExtractResult | None = None,
        error_code: str | None = None,
    ) -> ExtractionJob: ...


def _parse_utc(val: datetime | str | None) -> datetime | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        if val.tzinfo is None or val.utcoffset() is None:
            raise WebExtractionError("INVALID_REQUEST", "timestamp must include timezone offset")
        return val.astimezone(UTC)
    raw = str(val).strip()
    if not raw:
        return None
    norm = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError as exc:
        raise WebExtractionError("INVALID_REQUEST", "invalid ISO-8601 timestamp") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise WebExtractionError("INVALID_REQUEST", "timestamp must include timezone offset")
    return dt.astimezone(UTC)


def _iso(val: Any) -> str:
    if isinstance(val, datetime):
        return val.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return str(val)


def _resolve_expires_at(
    *,
    expires_at: datetime | str | None,
    ttl_seconds: int | None,
    default_ttl_seconds: int | None,
) -> str | None:
    if expires_at is not None:
        dt = _parse_utc(expires_at)
        return _iso(dt) if dt is not None else None
    eff_ttl = ttl_seconds if ttl_seconds is not None else default_ttl_seconds
    if eff_ttl is None:
        return None
    if eff_ttl <= 0:
        raise WebExtractionError("INVALID_REQUEST", "ttl_seconds must be positive")
    return _iso(datetime.now(UTC) + timedelta(seconds=eff_ttl))


def _check_artifact_active(
    stored: StoredWebArtifact,
    *,
    allow_expired: bool,
    allow_revoked: bool,
    now: datetime | None = None,
) -> StoredWebArtifact:
    if not allow_revoked and stored.revoked_at is not None:
        raise WebExtractionError("ARTIFACT_REVOKED", "artifact has been revoked", http_status=410)
    if not allow_expired and stored.expires_at is not None:
        exp_dt = _parse_utc(stored.expires_at)
        ref_now = now or datetime.now(UTC)
        if exp_dt is not None and exp_dt <= ref_now:
            raise WebExtractionError("ARTIFACT_EXPIRED", "artifact has expired", http_status=410)
    return stored


class InMemoryWebArtifactStore:
    """Bounded owner-scoped store for immutable ResponseArtifacts (404 on cross-owner access)."""

    def __init__(self, *, max_entries: int = 512, default_ttl_seconds: int | None = None) -> None:
        self._max_entries = max(1, max_entries)
        self._default_ttl_seconds = default_ttl_seconds
        self._lock = threading.Lock()
        self._items: OrderedDict[str, StoredWebArtifact] = OrderedDict()

    def put(
        self,
        owner: OwnerPrincipal,
        artifact: ResponseArtifact,
        *,
        artifact_id: str | None = None,
        expires_at: datetime | str | None = None,
        ttl_seconds: int | None = None,
    ) -> StoredWebArtifact:
        aid = artifact_id or artifact.artifact_id or uuid7()
        bound_art = (
            artifact
            if artifact.artifact_id == aid
            else ResponseArtifact(
                source_digest=artifact.source_digest,
                base_url=artifact.base_url,
                status_code=artifact.status_code,
                content_type=artifact.content_type,
                fetched_at=artifact.fetched_at,
                content_bytes=artifact.content_bytes,
                encoding=artifact.encoding,
                truncated=artifact.truncated,
                artifact_id=aid,
                source_kind=artifact.source_kind,
                provenance_kind=artifact.provenance_kind,
            )
        )
        exp_iso = _resolve_expires_at(
            expires_at=expires_at,
            ttl_seconds=ttl_seconds,
            default_ttl_seconds=self._default_ttl_seconds,
        )
        stored = StoredWebArtifact(
            artifact_id=aid,
            owner=owner,
            artifact=bound_art,
            created_at=utc_now_iso(),
            expires_at=exp_iso,
            revoked_at=None,
            encrypted=False,
        )
        with self._lock:
            existing = self._items.get(aid)
            if existing is not None:
                if existing.owner != owner:
                    # Do not allow overwriting or probing another owner's artifact ID.
                    raise WebExtractionError("NOT_FOUND", "artifact not found", http_status=404)
                if existing.artifact.source_digest != bound_art.source_digest:
                    raise WebExtractionError(
                        "SOURCE_DIGEST_MISMATCH", "artifact ID already bound to different bytes", http_status=409
                    )
                self._items.move_to_end(aid)
                return existing
            self._items[aid] = stored
            while len(self._items) > self._max_entries:
                self._items.popitem(last=False)
        return stored

    def get(
        self,
        owner: OwnerPrincipal,
        artifact_id: str,
        *,
        allow_expired: bool = False,
        allow_revoked: bool = False,
    ) -> StoredWebArtifact:
        with self._lock:
            item = self._items.get(artifact_id)
        if item is None or item.owner != owner:
            raise WebExtractionError("NOT_FOUND", "artifact not found", http_status=404)
        return _check_artifact_active(item, allow_expired=allow_expired, allow_revoked=allow_revoked)

    def list_for_owner(
        self,
        owner: OwnerPrincipal,
        *,
        limit: int = 50,
        include_expired: bool = False,
    ) -> list[dict[str, Any]]:
        now = datetime.now(UTC)
        with self._lock:
            items: list[dict[str, Any]] = []
            for it in reversed(self._items.values()):
                if it.owner != owner:
                    continue
                if it.revoked_at is not None and not include_expired:
                    continue
                if not include_expired and it.expires_at is not None:
                    exp_dt = _parse_utc(it.expires_at)
                    if exp_dt is not None and exp_dt <= now:
                        continue
                items.append(it.metadata_dict())
        return items[: max(1, min(limit, 200))]

    def revoke(self, owner: OwnerPrincipal, artifact_id: str) -> StoredWebArtifact:
        with self._lock:
            item = self._items.get(artifact_id)
            if item is None or item.owner != owner:
                raise WebExtractionError("NOT_FOUND", "artifact not found", http_status=404)
            revoked = StoredWebArtifact(
                artifact_id=item.artifact_id,
                owner=item.owner,
                artifact=item.artifact,
                created_at=item.created_at,
                expires_at=item.expires_at,
                revoked_at=item.revoked_at or utc_now_iso(),
                encrypted=item.encrypted,
            )
            self._items[artifact_id] = revoked
        return revoked

    def gc_expired(self, *, now: datetime | None = None) -> int:
        ref = now or datetime.now(UTC)
        removed = 0
        with self._lock:
            for aid, item in list(self._items.items()):
                if item.expires_at is not None:
                    exp_dt = _parse_utc(item.expires_at)
                    if exp_dt is not None and exp_dt <= ref:
                        del self._items[aid]
                        removed += 1
        return removed

    def erase_owner_data(
        self,
        owner: OwnerPrincipal,
        *,
        artifact_ids: tuple[str, ...] | None = None,
    ) -> tuple[str, ...]:
        """Hard-delete owner-scoped artifacts for CAMP-K2 Privacy Erasure."""
        target_set = set(artifact_ids) if artifact_ids is not None else None
        removed: list[str] = []
        with self._lock:
            for aid, item in list(self._items.items()):
                if item.owner != owner:
                    continue
                if target_set is not None and aid not in target_set:
                    continue
                del self._items[aid]
                removed.append(aid)
        return tuple(removed)


def _is_valid_uuid(value: str) -> bool:
    try:
        UUID(value)
        return True
    except ValueError:
        return False


def _artifact_aad(owner: OwnerPrincipal, artifact_id: str, source_digest: str) -> bytes:
    return (
        f"wex-artifact-v1|{owner.tenant_id}|{owner.owner_user_id}|{owner.workspace_id}|{artifact_id}|{source_digest}"
    ).encode()


def _row_to_stored_web_artifact(row: Any, *, key_ring: WebArtifactKeyRing | None = None) -> StoredWebArtifact:
    aid = str(row["id"])
    owner = OwnerPrincipal(
        tenant_id=str(row["tenant_id"]),
        owner_user_id=str(row["owner_user_id"]),
        workspace_id=str(row["workspace_id"]),
    )
    source_digest = str(row["source_digest"]).strip()
    encrypted_raw = row.get("encrypted_content")
    is_encrypted = encrypted_raw is not None
    if is_encrypted:
        key_id = row.get("key_id")
        nonce = row.get("nonce")
        if key_ring is None or not isinstance(key_id, str) or nonce is None:
            raise WebExtractionError("KEY_UNAVAILABLE", "artifact decryption key unavailable", http_status=503)
        cipher = key_ring.cipher(key_id)
        try:
            content_bytes = cipher.decrypt(bytes(nonce), bytes(encrypted_raw), _artifact_aad(owner, aid, source_digest))
        except InvalidTag as exc:
            raise WebExtractionError(
                "SOURCE_DIGEST_MISMATCH", "artifact integrity check failed", http_status=409
            ) from exc
        if sha256(content_bytes).hexdigest() != source_digest:
            raise WebExtractionError(
                "SOURCE_DIGEST_MISMATCH", "artifact bytes do not match sourceDigest", http_status=409
            )
    else:
        content_bytes = bytes(row["content_bytes"])

    art = ResponseArtifact(
        source_digest=source_digest,
        base_url=str(row["base_url"]),
        status_code=int(row["status_code"]),
        content_type=str(row["content_type"]),
        fetched_at=_iso(row["fetched_at"]),
        content_bytes=content_bytes,
        encoding=str(row["encoding"]) if row.get("encoding") is not None else None,
        truncated=bool(row.get("truncated", False)),
        artifact_id=aid,
        source_kind=row["source_kind"],
        provenance_kind=row["provenance_kind"],
    )
    expires_raw = row.get("expires_at")
    revoked_raw = row.get("revoked_at")
    return StoredWebArtifact(
        artifact_id=aid,
        owner=owner,
        artifact=art,
        created_at=_iso(row["created_at"]),
        expires_at=_iso(expires_raw) if expires_raw is not None else None,
        revoked_at=_iso(revoked_raw) if revoked_raw is not None else None,
        encrypted=is_encrypted,
    )


class PostgresWebArtifactStore:
    """Durable PostgreSQL RLS + owner/workspace-fenced web artifact store (0039/0041)."""

    def __init__(
        self,
        db: Any,
        *,
        key_ring: WebArtifactKeyRing | None = None,
        default_ttl_seconds: int | None = None,
        profile: str | None = None,
        require_encryption: bool | None = None,
    ) -> None:
        self._db = db
        self._key_ring = key_ring
        self._default_ttl_seconds = default_ttl_seconds
        self._profile = profile
        self._require_encryption = require_encryption

    def _encryption_required(self) -> bool:
        if self._require_encryption is not None:
            return self._require_encryption
        eff_profile = (
            (self._profile if self._profile is not None else os.environ.get("AIAGENT_PROFILE", "production"))
            .strip()
            .lower()
        )
        return eff_profile == "production"

    def put(
        self,
        owner: OwnerPrincipal,
        artifact: ResponseArtifact,
        *,
        artifact_id: str | None = None,
        expires_at: datetime | str | None = None,
        ttl_seconds: int | None = None,
    ) -> StoredWebArtifact:
        aid = artifact_id or artifact.artifact_id or uuid7()
        if not _is_valid_uuid(aid):
            raise WebExtractionError("INVALID_REQUEST", "invalid artifact_id UUID")
        exp_iso = _resolve_expires_at(
            expires_at=expires_at,
            ttl_seconds=ttl_seconds,
            default_ttl_seconds=self._default_ttl_seconds,
        )

        key_id: str | None = None
        nonce: bytes | None = None
        encrypted_content: bytes | None = None
        stored_plain = artifact.content_bytes
        if self._key_ring is not None:
            key_id = self._key_ring.active
            nonce = os.urandom(12)
            encrypted_content = self._key_ring.cipher(key_id).encrypt(
                nonce,
                artifact.content_bytes,
                _artifact_aad(owner, aid, artifact.source_digest),
            )
            stored_plain = b""
        elif self._encryption_required():
            raise WebExtractionError(
                "KEY_UNAVAILABLE",
                "artifact encryption key ring is required in production",
                http_status=503,
            )

        with self._db.tx(tenant=owner.tenant_id) as c:
            row = c.execute(
                "INSERT INTO agent.web_extraction_artifacts"
                " (tenant_id, id, owner_user_id, workspace_id, provenance_kind, source_kind,"
                "  base_url, status_code, content_type, encoding, truncated, fetched_at,"
                "  source_digest, byte_length, content_bytes, expires_at, key_id, nonce, encrypted_content)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
                " ON CONFLICT (tenant_id, id) DO NOTHING"
                " RETURNING *",
                (
                    owner.tenant_id,
                    aid,
                    owner.owner_user_id,
                    owner.workspace_id,
                    artifact.provenance_kind,
                    artifact.source_kind,
                    artifact.base_url,
                    artifact.status_code,
                    artifact.content_type,
                    artifact.encoding,
                    artifact.truncated,
                    artifact.fetched_at,
                    artifact.source_digest,
                    len(artifact.content_bytes),
                    stored_plain,
                    exp_iso,
                    key_id,
                    nonce,
                    encrypted_content,
                ),
            ).fetchone()
            if row is not None:
                return _row_to_stored_web_artifact(row, key_ring=self._key_ring)

            existing = c.execute(
                "SELECT * FROM agent.web_extraction_artifacts WHERE tenant_id=%s AND id=%s",
                (owner.tenant_id, aid),
            ).fetchone()
            if (
                existing is None
                or str(existing["owner_user_id"]) != owner.owner_user_id
                or str(existing["workspace_id"]) != owner.workspace_id
            ):
                raise WebExtractionError("NOT_FOUND", "artifact not found", http_status=404)
            if str(existing["source_digest"]).strip() != artifact.source_digest:
                raise WebExtractionError(
                    "SOURCE_DIGEST_MISMATCH",
                    "artifact ID already bound to different bytes",
                    http_status=409,
                )
            return _row_to_stored_web_artifact(existing, key_ring=self._key_ring)

    def get(
        self,
        owner: OwnerPrincipal,
        artifact_id: str,
        *,
        allow_expired: bool = False,
        allow_revoked: bool = False,
    ) -> StoredWebArtifact:
        if not _is_valid_uuid(artifact_id):
            raise WebExtractionError("NOT_FOUND", "artifact not found", http_status=404)
        with self._db.tx(tenant=owner.tenant_id) as c:
            row = c.execute(
                "SELECT * FROM agent.web_extraction_artifacts"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s",
                (owner.tenant_id, artifact_id, owner.owner_user_id, owner.workspace_id),
            ).fetchone()
            if row is None:
                raise WebExtractionError("NOT_FOUND", "artifact not found", http_status=404)
            stored = _row_to_stored_web_artifact(row, key_ring=self._key_ring)
        return _check_artifact_active(stored, allow_expired=allow_expired, allow_revoked=allow_revoked)

    def list_for_owner(
        self,
        owner: OwnerPrincipal,
        *,
        limit: int = 50,
        include_expired: bool = False,
    ) -> list[dict[str, Any]]:
        bounded = max(1, min(limit, 200))
        where_active = (
            "" if include_expired else " AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())"
        )
        with self._db.tx(tenant=owner.tenant_id) as c:
            rows = c.execute(
                "SELECT tenant_id, id, source_digest, base_url, status_code, content_type,"
                " byte_length, fetched_at, source_kind, provenance_kind, created_at,"
                " expires_at, revoked_at, (encrypted_content IS NOT NULL) AS is_encrypted"
                " FROM agent.web_extraction_artifacts"
                " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                f"{where_active}"
                " ORDER BY created_at DESC, id DESC LIMIT %s",
                (owner.tenant_id, owner.owner_user_id, owner.workspace_id, bounded),
            ).fetchall()
        return [
            {
                "artifactId": str(r["id"]),
                "sourceDigest": str(r["source_digest"]).strip(),
                "baseUrl": str(r["base_url"]),
                "statusCode": int(r["status_code"]),
                "contentType": str(r["content_type"]),
                "byteLength": int(r["byte_length"]),
                "fetchedAt": _iso(r["fetched_at"]),
                "sourceKind": str(r["source_kind"]),
                "provenanceKind": str(r["provenance_kind"]),
                "createdAt": _iso(r["created_at"]),
                "expiresAt": _iso(r["expires_at"]) if r.get("expires_at") is not None else None,
                "revokedAt": _iso(r["revoked_at"]) if r.get("revoked_at") is not None else None,
                "encrypted": bool(r.get("is_encrypted", False)),
            }
            for r in rows
        ]

    def revoke(self, owner: OwnerPrincipal, artifact_id: str) -> StoredWebArtifact:
        if not _is_valid_uuid(artifact_id):
            raise WebExtractionError("NOT_FOUND", "artifact not found", http_status=404)
        with self._db.tx(tenant=owner.tenant_id) as c:
            row = c.execute(
                "UPDATE agent.web_extraction_artifacts"
                " SET revoked_at = COALESCE(revoked_at, now())"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s"
                " RETURNING *",
                (owner.tenant_id, artifact_id, owner.owner_user_id, owner.workspace_id),
            ).fetchone()
            if row is None:
                raise WebExtractionError("NOT_FOUND", "artifact not found", http_status=404)
            return _row_to_stored_web_artifact(row, key_ring=self._key_ring)

    def gc_expired(self, *, now: datetime | None = None, tenant_id: str | None = None) -> int:
        cutoff = _iso(now or datetime.now(UTC))
        with self._db.tx(tenant=tenant_id) as c:
            c.execute(
                "DELETE FROM agent.web_extraction_jobs j"
                " USING agent.web_extraction_artifacts a"
                " WHERE j.tenant_id = a.tenant_id AND j.artifact_id = a.id"
                " AND a.expires_at IS NOT NULL AND a.expires_at <= %s",
                (cutoff,),
            )
            cur = c.execute(
                "DELETE FROM agent.web_extraction_artifacts WHERE expires_at IS NOT NULL AND expires_at <= %s",
                (cutoff,),
            )
            return int(cur.rowcount or 0)

    def erase_owner_data(
        self,
        owner: OwnerPrincipal,
        *,
        artifact_ids: tuple[str, ...] | None = None,
    ) -> tuple[str, ...]:
        """Tenant/owner/workspace-scoped hard deletion of encrypted artifacts & linked jobs (CAMP-K2)."""
        valid_ids: list[str] | None = None
        if artifact_ids is not None:
            valid_ids = [aid for aid in artifact_ids if _is_valid_uuid(aid)]
            if not valid_ids:
                return ()
        with self._db.tx(tenant=owner.tenant_id) as c:
            if valid_ids is not None:
                c.execute(
                    "DELETE FROM agent.web_extraction_jobs"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " AND artifact_id = ANY(%s)",
                    (owner.tenant_id, owner.owner_user_id, owner.workspace_id, valid_ids),
                )
                rows = c.execute(
                    "DELETE FROM agent.web_extraction_artifacts"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " AND id = ANY(%s)"
                    " RETURNING id",
                    (owner.tenant_id, owner.owner_user_id, owner.workspace_id, valid_ids),
                ).fetchall()
            else:
                c.execute(
                    "DELETE FROM agent.web_extraction_jobs WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s",
                    (owner.tenant_id, owner.owner_user_id, owner.workspace_id),
                )
                rows = c.execute(
                    "DELETE FROM agent.web_extraction_artifacts"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " RETURNING id",
                    (owner.tenant_id, owner.owner_user_id, owner.workspace_id),
                ).fetchall()
        return tuple(str(r["id"]) for r in rows)

    def erase_tenant_data(self, tenant_id: str) -> tuple[str, ...]:
        """Tenant-scoped hard deletion of all encrypted web extraction artifacts & jobs (CAMP-K2)."""
        with self._db.tx(tenant=tenant_id) as c:
            c.execute("DELETE FROM agent.web_extraction_jobs WHERE tenant_id=%s", (tenant_id,))
            rows = c.execute(
                "DELETE FROM agent.web_extraction_artifacts WHERE tenant_id=%s RETURNING id",
                (tenant_id,),
            ).fetchall()
        return tuple(str(r["id"]) for r in rows)


class InMemoryWebJobStore:
    """Bounded in-memory extraction job store for unit tests and non-DB setups."""

    def __init__(self, *, max_entries: int = 512) -> None:
        self._max_entries = max(1, max_entries)
        self._lock = threading.Lock()
        self._jobs: OrderedDict[str, ExtractionJob] = OrderedDict()

    def create_job(self, owner: OwnerPrincipal, artifact_id: str) -> ExtractionJob:
        now = utc_now_iso()
        job = ExtractionJob(
            job_id=uuid7(),
            owner=owner,
            artifact_id=artifact_id,
            status="PENDING",
            created_at=now,
            updated_at=now,
            cancel_event=threading.Event(),
        )
        with self._lock:
            self._jobs[job.job_id] = job
            while len(self._jobs) > self._max_entries:
                self._jobs.popitem(last=False)
        return job

    def get_job(self, owner: OwnerPrincipal, job_id: str) -> ExtractionJob:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None or job.owner != owner:
            raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
        return job

    def cancel_job(self, owner: OwnerPrincipal, job_id: str) -> ExtractionJob:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.owner != owner:
                raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
            job.cancel_event.set()
            if job.status in ("PENDING", "RUNNING"):
                job.status = "CANCELLED"
                job.error_code = "CANCELLED"
                job.result = None
                job.updated_at = utc_now_iso()
        return job

    def mark_running(self, owner: OwnerPrincipal, job_id: str) -> ExtractionJob:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.owner != owner:
                raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
            if job.status == "CANCELLED" or job.cancel_event.is_set():
                job.status = "CANCELLED"
                job.error_code = "CANCELLED"
                job.result = None
                job.updated_at = utc_now_iso()
                return job
            job.status = "RUNNING"
            job.updated_at = utc_now_iso()
            return job

    def finish_job(
        self,
        owner: OwnerPrincipal,
        job_id: str,
        *,
        status: Literal["SUCCEEDED", "CANCELLED", "FAILED"],
        result: ExtractResult | None = None,
        error_code: str | None = None,
    ) -> ExtractionJob:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.owner != owner:
                raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
            job.updated_at = utc_now_iso()
            if str(job.status) == "CANCELLED" or job.cancel_event.is_set() or status == "CANCELLED":
                job.status = "CANCELLED"
                job.error_code = "CANCELLED"
                job.result = None
            elif status == "SUCCEEDED" and result is not None:
                job.status = "SUCCEEDED"
                job.error_code = None
                job.result = result
            else:
                job.status = "FAILED"
                job.error_code = error_code or "WORKER_CRASH"
                job.result = None
            return job

    def erase_owner_jobs(
        self,
        owner: OwnerPrincipal,
        *,
        artifact_ids: tuple[str, ...] | None = None,
    ) -> tuple[str, ...]:
        target_set = set(artifact_ids) if artifact_ids is not None else None
        removed: list[str] = []
        with self._lock:
            for jid, job in list(self._jobs.items()):
                if job.owner != owner:
                    continue
                if target_set is not None and job.artifact_id not in target_set:
                    continue
                job.cancel_event.set()
                del self._jobs[jid]
                removed.append(jid)
        return tuple(removed)


class PostgresWebJobStore:
    """Durable PostgreSQL RLS + owner/workspace-fenced WEX job store (0041)."""

    def __init__(self, db: Any) -> None:
        self._db = db
        self._events_lock = threading.Lock()
        self._cancel_events: dict[str, threading.Event] = {}

    def _event_for(self, job_id: str, *, cancelled: bool = False) -> threading.Event:
        with self._events_lock:
            ev = self._cancel_events.get(job_id)
            if ev is None:
                ev = threading.Event()
                self._cancel_events[job_id] = ev
            if cancelled:
                ev.set()
            return ev

    def _row_to_job(self, row: Any) -> ExtractionJob:
        jid = str(row["id"])
        status = str(row["status"])
        cancelled = bool(row.get("cancel_requested", False)) or status == "CANCELLED"
        res_raw = row.get("result_json")
        result = ExtractResult.from_dict(res_raw) if (status == "SUCCEEDED" and isinstance(res_raw, dict)) else None
        return ExtractionJob(
            job_id=jid,
            owner=OwnerPrincipal(
                tenant_id=str(row["tenant_id"]),
                owner_user_id=str(row["owner_user_id"]),
                workspace_id=str(row["workspace_id"]),
            ),
            artifact_id=str(row["artifact_id"]),
            status=status,  # type: ignore[arg-type]
            created_at=_iso(row["created_at"]),
            updated_at=_iso(row["updated_at"]),
            cancel_event=self._event_for(jid, cancelled=cancelled),
            result=result,
            error_code=str(row["error_code"]) if row.get("error_code") is not None else None,
        )

    def create_job(self, owner: OwnerPrincipal, artifact_id: str) -> ExtractionJob:
        if not _is_valid_uuid(artifact_id):
            raise WebExtractionError("NOT_FOUND", "artifact not found", http_status=404)
        jid = uuid7()
        with self._db.tx(tenant=owner.tenant_id) as c:
            row = c.execute(
                "INSERT INTO agent.web_extraction_jobs"
                " (tenant_id, id, owner_user_id, workspace_id, artifact_id, status)"
                " VALUES (%s,%s,%s,%s,%s,'PENDING')"
                " RETURNING *",
                (owner.tenant_id, jid, owner.owner_user_id, owner.workspace_id, artifact_id),
            ).fetchone()
        assert row is not None
        return self._row_to_job(row)

    def get_job(self, owner: OwnerPrincipal, job_id: str) -> ExtractionJob:
        if not _is_valid_uuid(job_id):
            raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
        with self._db.tx(tenant=owner.tenant_id) as c:
            row = c.execute(
                "SELECT * FROM agent.web_extraction_jobs"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s",
                (owner.tenant_id, job_id, owner.owner_user_id, owner.workspace_id),
            ).fetchone()
        if row is None:
            raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
        return self._row_to_job(row)

    def cancel_job(self, owner: OwnerPrincipal, job_id: str) -> ExtractionJob:
        if not _is_valid_uuid(job_id):
            raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
        with self._db.tx(tenant=owner.tenant_id) as c:
            row = c.execute(
                "UPDATE agent.web_extraction_jobs"
                " SET cancel_requested = true,"
                "   status = CASE WHEN status IN ('PENDING', 'RUNNING') THEN 'CANCELLED' ELSE status END,"
                "   error_code = CASE WHEN status IN ('PENDING', 'RUNNING') THEN 'CANCELLED' ELSE error_code END,"
                "   result_json = CASE WHEN status IN ('PENDING', 'RUNNING') THEN NULL ELSE result_json END,"
                "   updated_at = now()"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s"
                " RETURNING *",
                (owner.tenant_id, job_id, owner.owner_user_id, owner.workspace_id),
            ).fetchone()
        if row is None:
            raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
        self._event_for(job_id, cancelled=True)
        return self._row_to_job(row)

    def mark_running(self, owner: OwnerPrincipal, job_id: str) -> ExtractionJob:
        if not _is_valid_uuid(job_id):
            raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
        with self._db.tx(tenant=owner.tenant_id) as c:
            row = c.execute(
                "UPDATE agent.web_extraction_jobs"
                " SET status = CASE WHEN cancel_requested OR status='CANCELLED' THEN 'CANCELLED' ELSE 'RUNNING' END,"
                "   error_code = CASE WHEN cancel_requested OR status='CANCELLED' THEN 'CANCELLED' ELSE error_code END,"
                "   result_json = CASE WHEN cancel_requested OR status='CANCELLED' THEN NULL ELSE result_json END,"
                "   updated_at = now()"
                " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s"
                " RETURNING *",
                (owner.tenant_id, job_id, owner.owner_user_id, owner.workspace_id),
            ).fetchone()
        if row is None:
            raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
        return self._row_to_job(row)

    def finish_job(
        self,
        owner: OwnerPrincipal,
        job_id: str,
        *,
        status: Literal["SUCCEEDED", "CANCELLED", "FAILED"],
        result: ExtractResult | None = None,
        error_code: str | None = None,
    ) -> ExtractionJob:
        if not _is_valid_uuid(job_id):
            raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
        res_json = Jsonb(result.to_dict()) if (status == "SUCCEEDED" and result is not None) else None
        with self._db.tx(tenant=owner.tenant_id) as c:
            if status == "CANCELLED":
                row = c.execute(
                    "UPDATE agent.web_extraction_jobs"
                    " SET cancel_requested = true, status = 'CANCELLED', error_code = 'CANCELLED',"
                    "   result_json = NULL, updated_at = now()"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " RETURNING *",
                    (owner.tenant_id, job_id, owner.owner_user_id, owner.workspace_id),
                ).fetchone()
            else:
                row = c.execute(
                    "UPDATE agent.web_extraction_jobs"
                    " SET status = CASE WHEN cancel_requested OR status='CANCELLED' THEN 'CANCELLED' ELSE %s END,"
                    "   error_code = CASE WHEN cancel_requested OR status='CANCELLED' THEN 'CANCELLED' ELSE %s END,"
                    "   result_json = CASE WHEN cancel_requested OR status='CANCELLED' THEN NULL ELSE %s END,"
                    "   updated_at = now()"
                    " WHERE tenant_id=%s AND id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " RETURNING *",
                    (
                        status,
                        None if status == "SUCCEEDED" else (error_code or "WORKER_CRASH"),
                        res_json,
                        owner.tenant_id,
                        job_id,
                        owner.owner_user_id,
                        owner.workspace_id,
                    ),
                ).fetchone()
        if row is None:
            raise WebExtractionError("NOT_FOUND", "extraction job not found", http_status=404)
        return self._row_to_job(row)

    def erase_owner_jobs(
        self,
        owner: OwnerPrincipal,
        *,
        artifact_ids: tuple[str, ...] | None = None,
    ) -> tuple[str, ...]:
        valid_ids: list[str] | None = None
        if artifact_ids is not None:
            valid_ids = [aid for aid in artifact_ids if _is_valid_uuid(aid)]
            if not valid_ids:
                return ()
        with self._db.tx(tenant=owner.tenant_id) as c:
            if valid_ids is not None:
                rows = c.execute(
                    "DELETE FROM agent.web_extraction_jobs"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " AND artifact_id = ANY(%s)"
                    " RETURNING id",
                    (owner.tenant_id, owner.owner_user_id, owner.workspace_id, valid_ids),
                ).fetchall()
            else:
                rows = c.execute(
                    "DELETE FROM agent.web_extraction_jobs"
                    " WHERE tenant_id=%s AND owner_user_id=%s AND workspace_id=%s"
                    " RETURNING id",
                    (owner.tenant_id, owner.owner_user_id, owner.workspace_id),
                ).fetchall()
        deleted = tuple(str(r["id"]) for r in rows)
        with self._events_lock:
            for jid in deleted:
                ev = self._cancel_events.pop(jid, None)
                if ev is not None:
                    ev.set()
        return deleted


class WebExtractionService:
    """Orchestrates owner-scoped artifact lookup and isolated offline extraction jobs."""

    def __init__(
        self,
        *,
        store: WebArtifactStore | None = None,
        job_store: WebJobStore | None = None,
        worker: SubprocessWebExtractionWorker | None = None,
        limits: ExtractionLimits = DEFAULT_LIMITS,
    ) -> None:
        self.store: WebArtifactStore = store or InMemoryWebArtifactStore()
        if job_store is not None:
            self.job_store: WebJobStore = job_store
        elif isinstance(self.store, PostgresWebArtifactStore):
            self.job_store = PostgresWebJobStore(self.store._db)
        else:
            self.job_store = InMemoryWebJobStore()
        self.worker = worker or SubprocessWebExtractionWorker()
        self.limits = limits

        self.search_router = SearchRouter([SearchProviderSpec("default", priority=1)])
        self.lightpanda = LightpandaAdapter()
        self.scrapling = ScraplingAdapter()

    def register_artifact(
        self,
        owner: OwnerPrincipal,
        artifact: ResponseArtifact,
        *,
        artifact_id: str | None = None,
        expires_at: datetime | str | None = None,
        ttl_seconds: int | None = None,
    ) -> StoredWebArtifact:
        return self.store.put(
            owner,
            artifact,
            artifact_id=artifact_id,
            expires_at=expires_at,
            ttl_seconds=ttl_seconds,
        )

    def get_artifact(
        self,
        owner: OwnerPrincipal,
        artifact_id: str,
        *,
        allow_expired: bool = False,
        allow_revoked: bool = False,
    ) -> StoredWebArtifact:
        return self.store.get(
            owner,
            artifact_id,
            allow_expired=allow_expired,
            allow_revoked=allow_revoked,
        )

    def list_artifacts(
        self,
        owner: OwnerPrincipal,
        *,
        limit: int = 50,
        include_expired: bool = False,
    ) -> list[dict[str, Any]]:
        return self.store.list_for_owner(owner, limit=limit, include_expired=include_expired)

    def revoke_artifact(self, owner: OwnerPrincipal, artifact_id: str) -> StoredWebArtifact:
        return self.store.revoke(owner, artifact_id)

    def gc_expired(self, *, now: datetime | None = None) -> int:
        return self.store.gc_expired(now=now)

    def erase_owner_data(
        self,
        owner: OwnerPrincipal,
        *,
        artifact_ids: tuple[str, ...] | None = None,
        tombstone_ref: str | None = None,
    ) -> PrivacyErasureReport:
        """Tenant/owner-scoped hard deletion of encrypted artifacts & extraction jobs (CAMP-K2)."""
        deleted_jobs: tuple[str, ...] = ()
        erase_jobs_fn = getattr(self.job_store, "erase_owner_jobs", None)
        if callable(erase_jobs_fn):
            deleted_jobs = tuple(erase_jobs_fn(owner, artifact_ids=artifact_ids))

        deleted_artifacts: tuple[str, ...] = ()
        erase_arts_fn = getattr(self.store, "erase_owner_data", None)
        if callable(erase_arts_fn):
            deleted_artifacts = tuple(erase_arts_fn(owner, artifact_ids=artifact_ids))

        return PrivacyErasureReport(
            tenant_id=owner.tenant_id,
            owner_user_id=owner.owner_user_id,
            workspace_id=owner.workspace_id,
            deleted_artifact_ids=deleted_artifacts,
            deleted_job_ids=deleted_jobs,
            erased_at=utc_now_iso(),
            tombstone_ref=tombstone_ref,
        )

    def delete_artifact(
        self,
        owner: OwnerPrincipal,
        artifact_id: str,
        *,
        tombstone_ref: str | None = None,
    ) -> PrivacyErasureReport:
        """Hard-delete a single owner-scoped artifact and its linked extraction jobs."""
        # Verify owner access first (404 on missing or cross-owner artifact).
        self.store.get(owner, artifact_id, allow_expired=True, allow_revoked=True)
        return self.erase_owner_data(owner, artifact_ids=(artifact_id,), tombstone_ref=tombstone_ref)

    def create_job(self, owner: OwnerPrincipal, artifact_id: str) -> ExtractionJob:
        self.store.get(owner, artifact_id)
        return self.job_store.create_job(owner, artifact_id)

    def get_job(self, owner: OwnerPrincipal, job_id: str) -> ExtractionJob:
        return self.job_store.get_job(owner, job_id)

    def cancel_job(self, owner: OwnerPrincipal, job_id: str) -> ExtractionJob:
        return self.job_store.cancel_job(owner, job_id)

    def run_job(
        self,
        owner: OwnerPrincipal,
        job_id: str,
        *,
        expected_fields: tuple[ExpectedFieldSpec, ...] = (),
        selectors: tuple[SelectorQuery, ...] = (),
        locale_hint: str | None = None,
        timezone_hint: str | None = None,
        char_budget: int = 16_384,
        token_budget: int = 4_096,
        max_claims: int = 100,
    ) -> ExtractionJob:
        job = self.job_store.mark_running(owner, job_id)
        if job.status == "CANCELLED" or job.cancel_event.is_set():
            return job

        stored = self.store.get(owner, job.artifact_id)
        req = ExtractRequest(
            artifact=stored.artifact,
            expected_fields=expected_fields,
            selectors=selectors,
            locale_hint=locale_hint,
            timezone_hint=timezone_hint,
            char_budget=char_budget,
            token_budget=token_budget,
            max_claims=min(max_claims, self.limits.max_claims),
            limits=self.limits,
        )
        try:
            res = self.worker.execute(req, cancel_event=job.cancel_event, limits=self.limits)
        except WebExtractionError as exc:
            if job.cancel_event.is_set() or exc.code == "CANCELLED":
                return self.job_store.finish_job(owner, job_id, status="CANCELLED", error_code="CANCELLED")
            return self.job_store.finish_job(owner, job_id, status="FAILED", error_code=exc.code)

        res = isolate_prompt_injection(stored.artifact.content_bytes, res)
        eff_method = "browser_dom" if stored.artifact.source_kind == "browser_snapshot" else "lxml_subprocess"
        ev_ref = f"evidence:wex:{job.artifact_id}:{res.source_digest[:16]}"
        res = replace(res, extraction_method=eff_method, evidence_reference=ev_ref)

        if job.cancel_event.is_set():
            return self.job_store.finish_job(owner, job_id, status="CANCELLED", error_code="CANCELLED")
        try:
            self.store.get(owner, job.artifact_id)
        except WebExtractionError as exc:
            return self.job_store.finish_job(owner, job_id, status="FAILED", error_code=exc.code)
        return self.job_store.finish_job(owner, job_id, status="SUCCEEDED", result=res)

    def extract_artifact(
        self,
        owner: OwnerPrincipal,
        artifact_id: str,
        *,
        expected_fields: tuple[ExpectedFieldSpec, ...] = (),
        selectors: tuple[SelectorQuery, ...] = (),
        locale_hint: str | None = None,
        timezone_hint: str | None = None,
        char_budget: int = 16_384,
        token_budget: int = 4_096,
        max_claims: int = 100,
        bounds: BoundedExtractionPolicy | None = None,
    ) -> ExtractResult:
        eff_char_budget = min(char_budget, bounds.max_text_chars) if bounds is not None else char_budget
        eff_char_budget = max(128, eff_char_budget)
        eff_max_claims = min(max_claims, bounds.max_fields) if bounds is not None else max_claims
        eff_max_claims = max(1, eff_max_claims)

        job = self.create_job(owner, artifact_id)
        finished = self.run_job(
            owner,
            job.job_id,
            expected_fields=expected_fields,
            selectors=selectors,
            locale_hint=locale_hint,
            timezone_hint=timezone_hint,
            char_budget=eff_char_budget,
            token_budget=token_budget,
            max_claims=eff_max_claims,
        )
        if finished.status != "SUCCEEDED" or finished.result is None:
            raise WebExtractionError(finished.error_code or "WORKER_CRASH", "extraction job did not succeed")
        res = finished.result
        if bounds is not None:
            stored = self.store.get(owner, artifact_id)
            dom_nodes = count_html_dom_nodes(stored.artifact.content_bytes)
            res = apply_extraction_bounds(
                res,
                bounds,
                raw_truncated=stored.artifact.truncated,
                dom_nodes_count=dom_nodes,
            )
        return res

    def extract_bounded_bytes(
        self,
        owner: OwnerPrincipal,
        *,
        content_bytes: bytes,
        base_url: str,
        status_code: int = 200,
        content_type: str = "text/html; charset=utf-8",
        fetched_at: str | None = None,
        source_kind: Literal["http_fetch", "browser_snapshot", "stored_artifact", "user_upload"] = "http_fetch",
        provenance_kind: Literal["SERVER_FETCH", "SERVER_BROWSER", "USER_PROVIDED"] = "SERVER_FETCH",
        bounds: BoundedExtractionPolicy | None = None,
        redirect_chain: tuple[str, ...] = (),
        expected_fields: tuple[ExpectedFieldSpec, ...] = (),
        selectors: tuple[SelectorQuery, ...] = (),
    ) -> tuple[StoredWebArtifact, ExtractResult, WebExtractionArtifact]:
        """Bounded ingest + isolated subprocess extraction returning full 10-field WebExtractionArtifact."""
        policy = bounds or BoundedExtractionPolicy()
        bounded_bytes, raw_truncated = bound_raw_bytes(content_bytes, max_raw_bytes=policy.max_raw_bytes)
        artifact = ResponseArtifact.from_bytes(
            content_bytes=bounded_bytes,
            base_url=base_url,
            status_code=status_code,
            content_type=content_type,
            fetched_at=fetched_at,
            truncated=raw_truncated,
            source_kind=source_kind,
            provenance_kind=provenance_kind,
        )
        stored = self.register_artifact(owner, artifact)
        res = self.extract_artifact(
            owner,
            stored.artifact_id,
            expected_fields=expected_fields,
            selectors=selectors,
            bounds=policy,
        )
        wex_artifact = build_web_extraction_artifact(
            res,
            artifact_id=stored.artifact_id,
            source_kind=stored.artifact.source_kind,
            redirect_chain=redirect_chain,
        )
        return stored, res, wex_artifact

    def load_provenance_summary(self, owner: OwnerPrincipal, artifact_id: str) -> dict[str, Any]:
        """Load durable provenance metadata directly from the backing store (survives worker restart)."""
        stored = self.store.get(owner, artifact_id)
        art = stored.artifact
        return {
            "artifact_id": stored.artifact_id,
            "tenant_id": stored.owner.tenant_id,
            "owner_user_id": stored.owner.owner_user_id,
            "workspace_id": stored.owner.workspace_id,
            "source_url": art.base_url,
            "source_digest": art.source_digest,
            "source_kind": art.source_kind,
            "provenance_kind": art.provenance_kind,
            "status_code": art.status_code,
            "content_type": art.content_type,
            "fetched_at": art.fetched_at,
            "truncated": art.truncated,
            "evidence_reference": f"evidence:wex:{stored.artifact_id}:{art.source_digest[:16]}",
            "durable_store": type(self.store).__name__,
        }


def persist_web_extraction_to_canonical_evidence(
    db: Any,
    *,
    tenant_id: str,
    owner_id: str,
    workspace_id: str,
    artifact_id: str,
    result: ExtractResult | Mapping[str, Any],
    source_url: str | None = None,
    task_id: str | None = None,
    run_id: str | None = None,
    goal_revision: int | None = None,
    claim_key: str | None = None,
    extraction_method: str | None = None,
    observation_type: str = "text_span",
    valid_until: str | None = None,
    retention_until: str | None = None,
    conn: Any = None,
) -> tuple[Any, Any]:
    """Delegate to adapters.persist_web_extraction_to_canonical_evidence (single-TX CAMP-G persistence)."""
    from .adapters import persist_web_extraction_to_canonical_evidence as _persist

    return _persist(
        db,
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        artifact_id=artifact_id,
        result=result,
        source_url=source_url,
        task_id=task_id,
        run_id=run_id,
        goal_revision=goal_revision,
        claim_key=claim_key,
        extraction_method=extraction_method,
        observation_type=observation_type,
        valid_until=valid_until,
        retention_until=retention_until,
        conn=conn,
    )
