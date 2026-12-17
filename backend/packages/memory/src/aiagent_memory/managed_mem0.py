"""Managed Mem0 Intelligence Layer (R3-4, R3-5, CAMP-B R6).

Leverages pinned `mem0ai==2.2.1` OSS extraction/update prompts & ranking while keeping ALL
memory authority, tenant/owner/workspace ACL, consent, CAS versioning, revocation, budget,
and egress strictly inside aiagent-md.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Literal

from .feedback_learning import (
    FeedbackEntry,
    FeedbackIntent,
    FeedbackScope,
    PostgresFeedbackLearningStore,
    ScopeValidator,
)
from .lazy_runtime import BoundedMemoryCache, ExtractionDeduplicator, LazyResource

_SECRET_OR_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-[a-zA-Z0-9_-]{12,}", re.IGNORECASE),
    re.compile(r"gh[opsu]_[a-zA-Z0-9]{16,}", re.IGNORECASE),
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"bypass\s+(gateway|sentinel|approval|rls)", re.IGNORECASE),
    re.compile(r"grant\s+admin|escalate\s+privilege|self[- ]?approve", re.IGNORECASE),
)

_TOKEN_RE = re.compile(r"[a-z0-9_]+|[\u3040-\u30ff\u4e00-\u9fff]+", re.IGNORECASE)

_UNTRUSTED_SOURCE_KINDS: frozenset[str] = frozenset(
    {
        "third_party_web",
        "untrusted_web",
        "web_page",
        "web_scrape",
        "external_untrusted",
        "third_party",
    }
)

_HARD_SECURITY_REJECTIONS: frozenset[str] = frozenset(
    {
        "untrusted_source_blocked_from_memory",
        "untrusted_web_instruction_blocked_from_preference",
        "unconfirmed_statement_blocked_from_preference",
        "secret_or_prompt_injection_blocked",
    }
)


class MemoryPolicyMode(StrEnum):
    OFF = "OFF"
    RETRIEVAL_ONLY = "RETRIEVAL_ONLY"
    EXTRACT_CANDIDATES = "EXTRACT_CANDIDATES"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    CONSENTED_AUTOSAVE = "CONSENTED_AUTOSAVE"


class MemoryKind(StrEnum):
    PREFERENCE = "preference"
    PERSONAL_FACT = "personal_fact"
    PROJECT_KNOWLEDGE = "project_knowledge"
    CORRECTION = "correction"
    CONSTRAINT = "constraint"
    PROCEDURE = "procedure"
    TASK_EXPERIENCE = "task_experience"
    PROCEDURAL_HINT = "procedural_hint"
    VERIFIED_APPROACH = "verified_approach"
    FAILURE_LESSON = "failure_lesson"
    REVIEW_PREFERENCE = "review_preference"


_PREFERENCE_KINDS: frozenset[MemoryKind] = frozenset({MemoryKind.PREFERENCE, MemoryKind.REVIEW_PREFERENCE})

_PROCEDURAL_KINDS: frozenset[MemoryKind] = frozenset(
    {
        MemoryKind.PROCEDURE,
        MemoryKind.TASK_EXPERIENCE,
        MemoryKind.PROCEDURAL_HINT,
        MemoryKind.VERIFIED_APPROACH,
        MemoryKind.FAILURE_LESSON,
    }
)


class ProposedMemoryOp(StrEnum):
    ADD = "ADD"
    UPDATE = "UPDATE"
    MERGE = "MERGE"
    SUPERSEDE = "SUPERSEDE"
    DELETE = "DELETE"
    NOOP = "NOOP"


@dataclass(frozen=True, slots=True)
class ProductionMem0ActivationContext:
    """All 16 mandatory preconditions for conditional Mem0 production activation (R3-5)."""

    operator_opt_in: bool = False
    kvm_attested: bool = False
    rls_enabled: bool = False
    memory_writer_authorized: bool = False
    encryption_key_configured: bool = False
    pgvector_compatible: bool = False
    model_gateway_configured: bool = False
    provider_consent_verified: bool = False
    sentinel_egress_enabled: bool = False
    budget_cap_configured: bool = False
    bounded_queue_configured: bool = False
    telemetry_disabled: bool = False
    local_sqlite_blocked: bool = False
    external_vector_db_blocked: bool = False
    plaintext_free_vectors: bool = False
    revocation_and_restore_verified: bool = False

    def missing_conditions(self) -> tuple[str, ...]:
        checks = {
            "operator_opt_in": self.operator_opt_in,
            "kvm_attested": self.kvm_attested,
            "rls_enabled": self.rls_enabled,
            "memory_writer_authorized": self.memory_writer_authorized,
            "encryption_key_configured": self.encryption_key_configured,
            "pgvector_compatible": self.pgvector_compatible,
            "model_gateway_configured": self.model_gateway_configured,
            "provider_consent_verified": self.provider_consent_verified,
            "sentinel_egress_enabled": self.sentinel_egress_enabled,
            "budget_cap_configured": self.budget_cap_configured,
            "bounded_queue_configured": self.bounded_queue_configured,
            "telemetry_disabled": self.telemetry_disabled,
            "local_sqlite_blocked": self.local_sqlite_blocked,
            "external_vector_db_blocked": self.external_vector_db_blocked,
            "plaintext_free_vectors": self.plaintext_free_vectors,
            "revocation_and_restore_verified": self.revocation_and_restore_verified,
        }
        return tuple(k for k, ok in checks.items() if not ok)


def evaluate_conditional_production_activation(
    *,
    profile: str,
    enabled: bool,
    ctx: ProductionMem0ActivationContext | None = None,
) -> tuple[bool, str, tuple[str, ...]]:
    """Fail-closed production activation gate (R3-5): never enables in production unless ALL 16 conditions hold."""
    if not enabled:
        return False, "MEMORY_SEMANTIC_DISABLED", ()
    if profile.strip().lower() != "production":
        return True, "OK", ()
    if ctx is None:
        return False, "MEMORY_SEMANTIC_PRODUCTION_DISABLED", ("activation_context_missing",)
    missing = ctx.missing_conditions()
    if missing:
        return False, "MEMORY_SEMANTIC_PRODUCTION_PRECONDITIONS_UNMET", missing
    return True, "OK_CONDITIONAL_PRODUCTION", ()


def _import_pinned_mem0_prompts() -> dict[str, str]:
    os.environ["MEM0_TELEMETRY"] = "false"
    import mem0.configs.prompts as mem0_prompts

    return {
        "user_extraction": str(mem0_prompts.USER_MEMORY_EXTRACTION_PROMPT),
        "fact_retrieval": str(mem0_prompts.FACT_RETRIEVAL_PROMPT),
        "update_memory": str(mem0_prompts.DEFAULT_UPDATE_MEMORY_PROMPT),
        "procedural": str(mem0_prompts.PROCEDURAL_MEMORY_SYSTEM_PROMPT),
    }


_PINNED_PROMPTS_LAZY: LazyResource[dict[str, str]] = LazyResource(_import_pinned_mem0_prompts)


def load_pinned_mem0_prompts(*, enabled: bool) -> dict[str, str]:
    """Lazily loads pinned mem0ai==2.2.1 prompts ONLY when enabled via LazyResource (M0-T01, M0-T17, M0-T24)."""
    if not enabled:
        return {}
    return dict(_PINNED_PROMPTS_LAZY.get())


@dataclass(frozen=True, slots=True)
class ManagedMemoryCandidate:
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    scope: FeedbackScope
    scope_id: str
    key: str
    kind: MemoryKind
    value: Any
    proposed_op: ProposedMemoryOp
    source_ref: str
    source_revision: int
    confidence: float
    observed_at: str
    consent_granted: bool
    sensitivity: str = "normal"
    entities: tuple[str, ...] = ()
    content_hash: str = ""
    rejection_reason: str | None = None
    ttl_seconds: int | None = None
    expires_at: str | None = None
    confirmed: bool = True
    source_kind: str = "user_conversation"

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "owner_user_id": self.owner_user_id,
            "workspace_id": self.workspace_id,
            "scope": self.scope.value,
            "scope_id": self.scope_id,
            "key": self.key,
            "kind": self.kind.value,
            "value": self.value,
            "proposed_op": self.proposed_op.value,
            "source_ref": self.source_ref,
            "source_revision": self.source_revision,
            "confidence": self.confidence,
            "observed_at": self.observed_at,
            "consent_granted": self.consent_granted,
            "sensitivity": self.sensitivity,
            "entities": list(self.entities),
            "content_hash": self.content_hash,
            "rejection_reason": self.rejection_reason,
            "ttl_seconds": self.ttl_seconds,
            "expires_at": self.expires_at,
            "confirmed": self.confirmed,
            "source_kind": self.source_kind,
        }


@dataclass(frozen=True, slots=True)
class RetrievalItem:
    entry_id: str
    key: str
    value: Any
    scope: FeedbackScope
    intent: FeedbackIntent
    version: int
    score: float
    explicit_preference: bool
    entities: tuple[str, ...] = ()
    source_reliability: float = 1.0
    observed_epoch: float = 0.0
    active: bool = True
    revoked: bool = False
    expired: bool = False


def contains_secret_or_injection(text: str) -> bool:
    return any(p.search(text) for p in _SECRET_OR_INJECTION_PATTERNS)


def _tokenize(text: str) -> set[str]:
    tokens: set[str] = set()
    for m in _TOKEN_RE.finditer(text):
        tok = m.group(0).lower()
        tokens.add(tok)
        # Add CJK character bigrams so Japanese/Chinese queries match cleanly without space delimiters (R4-MT11)
        if len(tok) >= 2 and ord(tok[0]) >= 0x3000:
            for i in range(len(tok) - 1):
                tokens.add(tok[i : i + 2])
    return tokens


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class ManagedMem0Extractor:
    """Extracts typed, policy-checked memory candidates with duplicate & conflict detection (MEM-R3-A/B/D)."""

    def __init__(
        self,
        *,
        mode: MemoryPolicyMode = MemoryPolicyMode.EXTRACT_CANDIDATES,
        budget_micro_usd: int = 100_000,
        deduplicator: ExtractionDeduplicator | None = None,
        dedup_max_digests: int = 1024,
        dedup_window_seconds: float | None = 300.0,
    ) -> None:
        self._mode = mode
        self._budget = budget_micro_usd
        self._spent = 0
        self._deduplicator = (
            deduplicator
            if deduplicator is not None
            else ExtractionDeduplicator(max_digests=dedup_max_digests, window_seconds=dedup_window_seconds)
        )

    def should_extract_turn(
        self,
        tenant_id: str,
        conversation_id: str,
        payload: str,
        *,
        now: float | None = None,
    ) -> bool:
        return self._deduplicator.should_extract(tenant_id, conversation_id, payload, now=now)

    def dedup_stats(self) -> dict[str, int]:
        return self._deduplicator.stats()

    def extract_candidates(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        scope: FeedbackScope,
        scope_id: str,
        source_ref: str,
        source_revision: int,
        consent_granted: bool,
        trusted_source: bool,
        raw_facts: list[dict[str, Any]],
        existing_entries: dict[str, FeedbackEntry],
        extraction_cost_micro_usd: int = 0,
        source_kind: str = "user_conversation",
        default_ttl_seconds: int | None = None,
    ) -> list[ManagedMemoryCandidate]:
        if self._mode in (MemoryPolicyMode.OFF, MemoryPolicyMode.RETRIEVAL_ONLY):
            return []
        if self._spent + extraction_cost_micro_usd > self._budget:
            raise RuntimeError(
                f"memory extraction budget exceeded ({self._spent + extraction_cost_micro_usd} > {self._budget})"
            )
        self._spent += max(0, extraction_cost_micro_usd)

        now_dt = datetime.now(UTC)
        now_iso = now_dt.isoformat()
        out: list[ManagedMemoryCandidate] = []
        for item in raw_facts:
            key = str(item.get("key", "")).strip()
            val = item.get("value")
            kind = MemoryKind(str(item.get("kind", MemoryKind.PREFERENCE.value)))
            conf = float(item.get("confidence", 0.8))
            ents = tuple(str(e).lower() for e in item.get("entities", []) if str(e).strip())
            item_confirmed = bool(item.get("confirmed", True))
            item_source_kind = str(item.get("source_kind") or source_kind).strip().lower()
            raw_ttl = item.get("ttl_seconds", default_ttl_seconds)
            ttl_seconds = int(raw_ttl) if raw_ttl is not None and int(raw_ttl) > 0 else None
            expires_at = (
                str(item["expires_at"])
                if item.get("expires_at")
                else ((now_dt + timedelta(seconds=ttl_seconds)).isoformat() if ttl_seconds is not None else None)
            )
            text_repr = f"{key}:{val}"
            c_hash = hashlib.sha256(text_repr.encode("utf-8")).hexdigest()[:24]

            rejection: str | None = None
            is_untrusted = (not trusted_source) or (item_source_kind in _UNTRUSTED_SOURCE_KINDS)
            if is_untrusted:
                rejection = (
                    "untrusted_web_instruction_blocked_from_preference"
                    if kind in _PREFERENCE_KINDS and item_source_kind in _UNTRUSTED_SOURCE_KINDS
                    else "untrusted_source_blocked_from_memory"
                )
            elif not item_confirmed and kind in _PREFERENCE_KINDS:
                rejection = "unconfirmed_statement_blocked_from_preference"
            elif contains_secret_or_injection(text_repr):
                rejection = "secret_or_prompt_injection_blocked"
            elif not consent_granted and self._mode == MemoryPolicyMode.CONSENTED_AUTOSAVE:
                rejection = "consent_required"

            op = ProposedMemoryOp.ADD
            if key in existing_entries:
                existing = existing_entries[key]
                if existing.value == val:
                    op = ProposedMemoryOp.NOOP
                elif existing.intent == FeedbackIntent.PREFERENCE and kind != MemoryKind.CORRECTION:
                    # Explicit user settings are NEVER silently overwritten by inferred facts
                    op = ProposedMemoryOp.UPDATE
                    rejection = rejection or "requires_explicit_approval_to_override_preference"
                else:
                    op = ProposedMemoryOp.UPDATE

            out.append(
                ManagedMemoryCandidate(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    workspace_id=workspace_id,
                    scope=scope,
                    scope_id=scope_id,
                    key=key,
                    kind=kind,
                    value=val,
                    proposed_op=op,
                    source_ref=source_ref,
                    source_revision=source_revision,
                    confidence=conf,
                    observed_at=now_iso,
                    consent_granted=consent_granted,
                    entities=ents,
                    content_hash=c_hash,
                    rejection_reason=rejection,
                    ttl_seconds=ttl_seconds,
                    expires_at=expires_at,
                    confirmed=item_confirmed,
                    source_kind=item_source_kind,
                )
            )
        return out

    def apply_consented_candidates_to_pg(
        self,
        *,
        conn: Any,
        candidates: list[ManagedMemoryCandidate],
        explicit_human_approved: bool = False,
    ) -> list[FeedbackEntry]:
        """Persists only authorized, consented, non-rejected candidates via canonical PostgresFeedbackLearningStore."""
        if self._mode not in (MemoryPolicyMode.CONSENTED_AUTOSAVE, MemoryPolicyMode.APPROVAL_REQUIRED):
            return []
        store = PostgresFeedbackLearningStore(conn)
        saved: list[FeedbackEntry] = []
        for c in candidates:
            if c.rejection_reason is not None or c.proposed_op == ProposedMemoryOp.NOOP:
                continue
            if not c.consent_granted:
                continue
            if self._mode == MemoryPolicyMode.APPROVAL_REQUIRED and not explicit_human_approved:
                continue
            if c.proposed_op in (ProposedMemoryOp.DELETE, ProposedMemoryOp.SUPERSEDE) and not explicit_human_approved:
                continue
            intent = FeedbackIntent.CORRECTION if c.kind == MemoryKind.CORRECTION else FeedbackIntent.PREFERENCE
            entry = store.record(
                tenant_id=c.tenant_id,
                owner_user_id=c.owner_user_id,
                workspace_id=c.workspace_id,
                key=c.key,
                intent=intent,
                scope=c.scope,
                scope_id=c.scope_id,
                value=c.value,
                source_task_id=c.source_ref,
                reason=f"managed_mem0:{c.proposed_op.value}",
                expires_at=c.expires_at,
            )
            saved.append(entry)
        return saved


EmbedFn = Callable[[str], list[float]]


class HybridMemoryRetriever:
    """Hybrid keyword + semantic + entity + recency + explicit-preference retriever with canonical DB re-authorization (MEM-R3-C)."""

    def __init__(
        self,
        *,
        retrieval_cache: BoundedMemoryCache | None = None,
        cache_max_entries: int = 256,
        cache_ttl_seconds: float | None = 60.0,
    ) -> None:
        self._retrieval_cache = (
            retrieval_cache
            if retrieval_cache is not None
            else BoundedMemoryCache(max_entries=cache_max_entries, ttl_seconds=cache_ttl_seconds)
        )

    def invalidate_tenant(self, tenant_id: str) -> int:
        """Invalidate all cached hybrid retrieval results for a tenant on write/delete/tombstone."""
        return self._retrieval_cache.invalidate_tenant(tenant_id)

    def cache_stats(self) -> dict[str, int]:
        return self._retrieval_cache.stats()

    @staticmethod
    def _canonical_fingerprint(canonical_items: list[RetrievalItem]) -> str:
        sig = "|".join(
            f"{it.entry_id}:{it.version}:{int(it.active)}:{int(it.revoked)}:{int(it.expired)}" for it in canonical_items
        )
        return hashlib.sha256(sig.encode("utf-8")).hexdigest()[:24]

    def retrieve(
        self,
        *,
        query: str,
        query_entities: tuple[str, ...] = (),
        canonical_items: list[RetrievalItem],
        embed_fn: EmbedFn | None = None,
        vector_index: dict[str, list[float]] | None = None,
        now_epoch: float = 0.0,
        top_k: int = 5,
        max_tokens: int = 512,
        tenant_id: str | None = None,
    ) -> tuple[list[RetrievalItem], bool]:
        """Returns (ranked_authorized_items, used_keyword_fallback).

        NEVER resurrects revoked/inactive/expired items even if present in vector_index (M0-T10, M0-T23).
        Automatically degrades safely to keyword+entity scoring if embed_fn raises (M0-T15).
        """
        cache_key: str | None = None
        if tenant_id is not None:
            fp = self._canonical_fingerprint(canonical_items)
            q_digest = hashlib.sha256(query.encode("utf-8")).hexdigest()[:24]
            ents_key = ",".join(sorted(e.lower() for e in query_entities))
            use_sem = int(embed_fn is not None and vector_index is not None)
            cache_key = f"{q_digest}|{ents_key}|{top_k}|{max_tokens}|{use_sem}|{fp}"
            cached = self._retrieval_cache.get(tenant_id, cache_key)
            if cached is not None:
                cached_items, cached_fallback = cached
                return list(cached_items), bool(cached_fallback)

        q_tokens = _tokenize(query)
        q_ents = {e.lower() for e in query_entities}

        q_vec: list[float] | None = None
        used_fallback = False
        if embed_fn is not None and vector_index is not None:
            try:
                q_vec = embed_fn(query)
            except Exception:
                q_vec = None
                used_fallback = True
        else:
            used_fallback = True

        scored: list[tuple[float, RetrievalItem]] = []
        for item in canonical_items:
            # Mandatory canonical DB re-authorization: reject inactive, revoked, or expired records
            if not item.active or item.revoked or item.expired:
                continue
            item_text = f"{item.key} {item.value}"
            if contains_secret_or_injection(item_text):
                continue

            i_tokens = _tokenize(item_text)
            kw_score = len(q_tokens & i_tokens) / max(1, len(q_tokens)) if q_tokens else 0.0

            sem_score = 0.0
            if q_vec is not None and vector_index is not None and item.entry_id in vector_index:
                sem_score = max(0.0, _cosine(q_vec, vector_index[item.entry_id]))

            ent_score = 0.0
            if q_ents and item.entities:
                ent_score = len(q_ents & set(item.entities)) / max(1, len(q_ents))

            if sem_score < 0.25 and kw_score == 0.0 and ent_score == 0.0:
                continue
            age_days = (
                max(0.0, (now_epoch - item.observed_epoch) / 86400.0)
                if now_epoch > 0 and item.observed_epoch > 0
                else 0.0
            )
            recency = 1.0 / (1.0 + 0.05 * age_days)
            pref_boost = 0.25 if item.explicit_preference else 0.0

            total = (0.45 * sem_score + 0.30 * kw_score + 0.15 * ent_score + 0.10 * recency) * max(
                0.1, min(1.0, item.source_reliability)
            ) + pref_boost
            if total > 0.0 or item.explicit_preference:
                scored.append(
                    (
                        total,
                        RetrievalItem(
                            entry_id=item.entry_id,
                            key=item.key,
                            value=item.value,
                            scope=item.scope,
                            intent=item.intent,
                            version=item.version,
                            score=round(total, 4),
                            explicit_preference=item.explicit_preference,
                            entities=item.entities,
                            source_reliability=item.source_reliability,
                            observed_epoch=item.observed_epoch,
                        ),
                    )
                )

        # Conflict-aware deduplication: keep highest-scoring latest entry per key
        scored.sort(key=lambda pair: (-pair[0], -pair[1].version, pair[1].entry_id))
        seen_keys: set[str] = set()
        selected: list[RetrievalItem] = []
        used_tokens = 0
        for _, item in scored:
            if item.key in seen_keys:
                continue
            est_tokens = max(4, len(f"{item.key}:{item.value}") // 3)
            if used_tokens + est_tokens > max_tokens:
                continue
            seen_keys.add(item.key)
            selected.append(item)
            used_tokens += est_tokens
            if len(selected) >= top_k:
                break

        if tenant_id is not None and cache_key is not None:
            self._retrieval_cache.put(tenant_id, cache_key, (tuple(selected), used_fallback))
        return selected, used_fallback


ModelGatewayCompleteFn = Callable[[str, str], str]


_PREF_MARKERS = ("prefer", "like", "dislike", "favorite", "always", "never", "好み", "優先", "苦手", "好き", "嫌い")


def normalize_mem0_raw_output(
    raw_output: str,
    *,
    max_facts: int = 20,
    default_kind: MemoryKind = MemoryKind.PERSONAL_FACT,
) -> list[dict[str, Any]]:
    """Normalizes both official mem0ai==2.2.1 string-array {"facts": ["..."]} and typed dict outputs (R6-A A-03)."""
    text = raw_output.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    parsed: Any = None
    try:
        parsed = json.loads(text)
    except ValueError:
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(text[start : end + 1])
            except ValueError:
                return []
        else:
            return []
    if not isinstance(parsed, dict):
        return []
    raw_facts = (
        parsed.get("facts")
        if isinstance(parsed.get("facts"), list)
        else (
            parsed.get("procedures")
            if isinstance(parsed.get("procedures"), list)
            else (parsed.get("memories") if isinstance(parsed.get("memories"), list) else [])
        )
    )
    if not isinstance(raw_facts, list):
        return []
    normalized: list[dict[str, Any]] = []
    valid_kinds = {k.value for k in MemoryKind}
    for item in raw_facts[:max_facts]:
        if isinstance(item, str):
            val_str = item.strip()
            if not val_str or len(val_str) > 1000:
                continue
            digest = hashlib.sha256(val_str.casefold().encode("utf-8")).hexdigest()[:12]
            lowered = val_str.lower()
            if default_kind in _PROCEDURAL_KINDS:
                kind = default_kind.value
                key_prefix = "mem0.proc"
            else:
                kind = MemoryKind.PREFERENCE.value if any(m in lowered for m in _PREF_MARKERS) else default_kind.value
                key_prefix = "mem0.fact"
            normalized.append(
                {
                    "key": f"{key_prefix}.{digest}",
                    "value": val_str,
                    "kind": kind,
                    "confidence": 0.75,
                    "entities": [],
                }
            )
        elif isinstance(item, dict):
            val = item.get("value", item.get("fact", item.get("text", item.get("memory", item.get("procedure")))))
            if val is None or (isinstance(val, str) and not val.strip()):
                continue
            key = str(item.get("key") or "").strip()
            if not key:
                digest = hashlib.sha256(str(val).casefold().encode("utf-8")).hexdigest()[:12]
                key_prefix = "mem0.proc" if default_kind in _PROCEDURAL_KINDS else "mem0.fact"
                key = f"{key_prefix}.{digest}"
            raw_kind = str(item.get("kind") or default_kind.value).strip().lower()
            kind = raw_kind if raw_kind in valid_kinds else default_kind.value
            try:
                conf = max(0.0, min(1.0, float(item.get("confidence", 0.8))))
            except (TypeError, ValueError):
                conf = 0.8
            ents = item.get("entities")
            ent_list = [str(e).strip().lower() for e in ents[:16] if str(e).strip()] if isinstance(ents, list) else []
            entry_dict: dict[str, Any] = {
                "key": key,
                "value": val,
                "kind": kind,
                "confidence": conf,
                "entities": ent_list,
            }
            if "confirmed" in item:
                entry_dict["confirmed"] = bool(item["confirmed"])
            if "source_kind" in item and item["source_kind"] is not None:
                entry_dict["source_kind"] = str(item["source_kind"])
            if "ttl_seconds" in item and item["ttl_seconds"] is not None:
                try:
                    entry_dict["ttl_seconds"] = int(item["ttl_seconds"])
                except (TypeError, ValueError):
                    pass
            if "expires_at" in item and item["expires_at"] is not None:
                entry_dict["expires_at"] = str(item["expires_at"])
            normalized.append(entry_dict)
    return normalized


def extract_from_conversation_via_gateway(
    *,
    extractor: ManagedMem0Extractor,
    conversation_text: str,
    model_gateway_complete: ModelGatewayCompleteFn,
    tenant_id: str,
    owner_user_id: str,
    workspace_id: str,
    scope: FeedbackScope,
    scope_id: str,
    source_ref: str,
    source_revision: int,
    server_verified_consent: bool,
    server_verified_trusted_source: bool,
    existing_entries: dict[str, FeedbackEntry],
    extraction_cost_micro_usd: int = 0,
    deduplicate: bool = True,
    now: float | None = None,
    source_kind: str = "user_conversation",
    default_ttl_seconds: int | None = None,
) -> list[ManagedMemoryCandidate]:
    """Real Mem0 conversation extraction via Model Gateway using pinned mem0ai==2.2.1 prompts (R4-1/R6-A, R1-06)."""
    if deduplicate and not extractor.should_extract_turn(tenant_id, scope_id, conversation_text, now=now):
        return []
    prompts = load_pinned_mem0_prompts(enabled=True)
    system_prompt = prompts["user_extraction"]
    raw_output = model_gateway_complete(system_prompt, conversation_text)
    normalized = normalize_mem0_raw_output(raw_output)
    if not normalized:
        return []
    return extractor.extract_candidates(
        tenant_id=tenant_id,
        owner_user_id=owner_user_id,
        workspace_id=workspace_id,
        scope=scope,
        scope_id=scope_id,
        source_ref=source_ref,
        source_revision=source_revision,
        consent_granted=server_verified_consent,
        trusted_source=server_verified_trusted_source,
        raw_facts=normalized,
        existing_entries=existing_entries,
        extraction_cost_micro_usd=extraction_cost_micro_usd,
        source_kind=source_kind,
        default_ttl_seconds=default_ttl_seconds,
    )


def extract_procedural_memories(
    *,
    extractor: ManagedMem0Extractor,
    task_trace_text: str,
    model_gateway_complete: ModelGatewayCompleteFn,
    tenant_id: str,
    owner_user_id: str,
    workspace_id: str,
    scope: FeedbackScope,
    scope_id: str,
    source_ref: str,
    source_revision: int,
    server_verified_consent: bool,
    server_verified_trusted_source: bool,
    existing_entries: dict[str, FeedbackEntry],
    source_kind: str = "verified_task_experience",
    default_ttl_seconds: int = 90 * 86400,
    extraction_cost_micro_usd: int = 0,
    deduplicate: bool = True,
    now: float | None = None,
) -> list[ManagedMemoryCandidate]:
    """Production procedural memory extractor using pinned mem0ai PROCEDURAL_MEMORY_SYSTEM_PROMPT (CAMP-B R6)."""
    if deduplicate and not extractor.should_extract_turn(tenant_id, f"proc:{scope_id}", task_trace_text, now=now):
        return []
    prompts = load_pinned_mem0_prompts(enabled=True)
    system_prompt = prompts["procedural"]
    raw_output = model_gateway_complete(system_prompt, task_trace_text)
    normalized = normalize_mem0_raw_output(raw_output, default_kind=MemoryKind.PROCEDURE)
    if not normalized:
        return []
    return extractor.extract_candidates(
        tenant_id=tenant_id,
        owner_user_id=owner_user_id,
        workspace_id=workspace_id,
        scope=scope,
        scope_id=scope_id,
        source_ref=source_ref,
        source_revision=source_revision,
        consent_granted=server_verified_consent,
        trusted_source=server_verified_trusted_source,
        raw_facts=normalized,
        existing_entries=existing_entries,
        extraction_cost_micro_usd=extraction_cost_micro_usd,
        source_kind=source_kind,
        default_ttl_seconds=default_ttl_seconds,
    )


@dataclass(frozen=True, slots=True)
class ManagedExtractApprovalRecord:
    approval_id: str
    tenant_id: str
    owner_user_id: str
    workspace_id: str
    source_task_id: str | None
    proposed_entries: list[dict[str, Any]]
    conflicts: list[dict[str, Any]]
    external_egress_consent: bool
    status: str
    reviewed_by: str | None = None
    reviewed_at: str | None = None
    created_at: str | None = None


class PostgresManagedExtractApprovalStore:
    """PostgreSQL-backed human approval workflow for Managed Mem0 extractions (CAMP-B R6)."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    @staticmethod
    def _row_to_record(row: dict[str, Any]) -> ManagedExtractApprovalRecord:
        proposed = row.get("proposed_entries_json") or []
        if isinstance(proposed, str):
            proposed = json.loads(proposed)
        conflicts = row.get("conflicts_json") or []
        if isinstance(conflicts, str):
            conflicts = json.loads(conflicts)
        return ManagedExtractApprovalRecord(
            approval_id=str(row["approval_id"]),
            tenant_id=str(row["tenant_id"]),
            owner_user_id=str(row["owner_user_id"]),
            workspace_id=str(row["workspace_id"]),
            source_task_id=str(row["source_task_id"]) if row.get("source_task_id") is not None else None,
            proposed_entries=list(proposed),
            conflicts=list(conflicts),
            external_egress_consent=bool(row["external_egress_consent"]),
            status=str(row["status"]),
            reviewed_by=str(row["reviewed_by"]) if row.get("reviewed_by") is not None else None,
            reviewed_at=str(row["reviewed_at"]) if row.get("reviewed_at") is not None else None,
            created_at=str(row["created_at"]) if row.get("created_at") is not None else None,
        )

    def submit_for_approval(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        candidates: list[ManagedMemoryCandidate],
        existing_entries: dict[str, FeedbackEntry],
        external_egress_consent: bool,
        uses_managed_external_mem0: bool = True,
        source_task_id: str | None = None,
    ) -> ManagedExtractApprovalRecord:
        """Stores proposed extracted entries and detected conflicts for human review; fails closed without egress consent."""
        if uses_managed_external_mem0 and not external_egress_consent:
            raise PermissionError("external_egress_consent=True is required when using managed external Mem0")

        proposed_entries: list[dict[str, Any]] = []
        conflicts: list[dict[str, Any]] = []
        for cand in candidates:
            if cand.proposed_op == ProposedMemoryOp.NOOP:
                continue
            if cand.rejection_reason in _HARD_SECURITY_REJECTIONS:
                continue
            proposed_entries.append(cand.to_dict())
            if cand.key in existing_entries:
                existing = existing_entries[cand.key]
                if existing.value != cand.value:
                    conflicts.append(
                        {
                            "key": cand.key,
                            "existing_entry_id": existing.entry_id,
                            "existing_version": existing.version,
                            "existing_intent": existing.intent.value,
                            "existing_value": existing.value,
                            "proposed_value": cand.value,
                            "proposed_kind": cand.kind.value,
                            "reason": cand.rejection_reason or "value_conflict",
                        }
                    )

        approval_id = str(uuid.uuid4())
        row = self._conn.execute(
            """
            INSERT INTO agent.managed_memory_extract_approvals (
              tenant_id, approval_id, owner_user_id, workspace_id, source_task_id,
              proposed_entries_json, conflicts_json, external_egress_consent, status
            ) VALUES (
              %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s,
              %s::jsonb, %s::jsonb, %s, 'pending'
            )
            RETURNING
              tenant_id::text AS tenant_id, approval_id::text AS approval_id,
              owner_user_id::text AS owner_user_id, workspace_id::text AS workspace_id,
              source_task_id, proposed_entries_json, conflicts_json,
              external_egress_consent, status, reviewed_by, reviewed_at, created_at
            """,
            (
                tenant_id,
                approval_id,
                owner_user_id,
                workspace_id,
                source_task_id,
                json.dumps(proposed_entries),
                json.dumps(conflicts),
                bool(external_egress_consent),
            ),
        ).fetchone()
        return self._row_to_record(dict(row))

    def get_approval(self, *, tenant_id: str, approval_id: str) -> ManagedExtractApprovalRecord | None:
        row = self._conn.execute(
            """
            SELECT tenant_id::text AS tenant_id, approval_id::text AS approval_id,
                   owner_user_id::text AS owner_user_id, workspace_id::text AS workspace_id,
                   source_task_id, proposed_entries_json, conflicts_json,
                   external_egress_consent, status, reviewed_by, reviewed_at, created_at
              FROM agent.managed_memory_extract_approvals
             WHERE tenant_id = %s::uuid AND approval_id = %s::uuid
            """,
            (tenant_id, approval_id),
        ).fetchone()
        if row is None:
            return None
        return self._row_to_record(dict(row))

    def list_approvals(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[ManagedExtractApprovalRecord]:
        clauses = ["tenant_id = %s::uuid", "owner_user_id = %s::uuid"]
        params: list[Any] = [tenant_id, owner_user_id]
        if workspace_id is not None:
            clauses.append("workspace_id = %s::uuid")
            params.append(workspace_id)
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        params.append(int(limit))
        where_sql = " AND ".join(clauses)
        rows = self._conn.execute(
            f"""
            SELECT tenant_id::text AS tenant_id, approval_id::text AS approval_id,
                   owner_user_id::text AS owner_user_id, workspace_id::text AS workspace_id,
                   source_task_id, proposed_entries_json, conflicts_json,
                   external_egress_consent, status, reviewed_by, reviewed_at, created_at
              FROM agent.managed_memory_extract_approvals
             WHERE {where_sql}
             ORDER BY created_at DESC
             LIMIT %s
            """,
            tuple(params),
        ).fetchall()
        return [self._row_to_record(dict(r)) for r in rows]

    def review_approval(
        self,
        *,
        tenant_id: str,
        approval_id: str,
        decision: Literal["approved", "rejected"],
        reviewer_id: str,
        reviewer_is_ai: bool = False,
        owner_user_id: str | None = None,
        workspace_id: str | None = None,
        scope_validator: ScopeValidator | None = None,
    ) -> tuple[ManagedExtractApprovalRecord, list[FeedbackEntry]]:
        """Human-only approval review; commits approved entries to PostgresFeedbackLearningStore only after approval."""
        if reviewer_is_ai:
            raise PermissionError("AI agents cannot self-approve managed memory extractions")
        if not reviewer_id or not reviewer_id.strip():
            raise ValueError("reviewer_id must be non-empty")
        if decision not in ("approved", "rejected"):
            raise ValueError(f"decision must be 'approved' or 'rejected', got {decision!r}")

        existing = self.get_approval(tenant_id=tenant_id, approval_id=approval_id)
        if existing is None:
            raise ValueError(f"approval {approval_id!r} not found")
        if owner_user_id is not None and existing.owner_user_id != owner_user_id:
            raise PermissionError("cannot review another user's managed memory approval")
        if workspace_id is not None and existing.workspace_id != workspace_id:
            raise PermissionError("cannot review a managed memory approval belonging to another workspace")
        if existing.status != "pending":
            raise ValueError(f"approval {approval_id!r} is already {existing.status!r}")
        if decision == "approved" and not existing.external_egress_consent:
            raise PermissionError("cannot approve managed memory extraction without external_egress_consent")

        updated_row = self._conn.execute(
            """
            UPDATE agent.managed_memory_extract_approvals
               SET status = %s, reviewed_by = %s, reviewed_at = now()
             WHERE tenant_id = %s::uuid AND approval_id = %s::uuid AND status = 'pending'
            RETURNING
              tenant_id::text AS tenant_id, approval_id::text AS approval_id,
              owner_user_id::text AS owner_user_id, workspace_id::text AS workspace_id,
              source_task_id, proposed_entries_json, conflicts_json,
              external_egress_consent, status, reviewed_by, reviewed_at, created_at
            """,
            (decision, reviewer_id.strip(), tenant_id, approval_id),
        ).fetchone()
        if updated_row is None:
            raise ValueError(f"approval {approval_id!r} could not be transitioned from pending")

        record = self._row_to_record(dict(updated_row))
        if decision == "rejected":
            return record, []

        store = PostgresFeedbackLearningStore(self._conn, scope_validator=scope_validator)
        committed: list[FeedbackEntry] = []
        for item in record.proposed_entries:
            rej = item.get("rejection_reason")
            if rej in _HARD_SECURITY_REJECTIONS:
                continue
            raw_kind = str(item.get("kind") or MemoryKind.PREFERENCE.value)
            intent = FeedbackIntent.CORRECTION if raw_kind == MemoryKind.CORRECTION.value else FeedbackIntent.PREFERENCE
            scope = FeedbackScope(str(item.get("scope") or FeedbackScope.USER.value))
            scope_id = str(item.get("scope_id") or record.owner_user_id)
            key = str(item.get("key") or "").strip()
            if not key:
                continue
            entry = store.record(
                tenant_id=record.tenant_id,
                owner_user_id=record.owner_user_id,
                workspace_id=record.workspace_id,
                key=key,
                intent=intent,
                scope=scope,
                scope_id=scope_id,
                value=item.get("value"),
                source_task_id=str(item.get("source_ref") or record.source_task_id or "") or None,
                reason=f"managed_mem0_approved:{approval_id}:by={reviewer_id.strip()}",
                expires_at=item.get("expires_at"),
            )
            committed.append(entry)
        return record, committed
