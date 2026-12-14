"""Bounded SCIP code-intelligence cache/query service (R3) and advisory ntlint scan helper (R4)."""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from aiagent_domain import sha256_hex

from ..contracts import InvalidEvidence, ScopeDenied, StaleReference, require_digest, require_sha
from ..ntlint_report import NtlintReport, parse_ntlint_jsonl
from ..paths import safe_relative_path
from .git_reader import GitSnapshot
from .indexer_recipe import supported_scip_indexers
from .scip_navigation import IndexManifest, IndexStatus, SourceProvenance, SymbolGraph, load_index


@dataclass(frozen=True, slots=True)
class CachedScipEntry:
    tenant_id: str
    owner_id: str
    workspace_id: str
    repository: str
    language: str
    commit_sha: str
    tree_sha: str
    toolchain_digest: str
    index_sha256: str
    byte_size: int
    status: str
    graph: SymbolGraph


class BoundedScipIndexCache:
    """Bounded LRU cache for verified SCIP graphs with strict tenant/repo scope and stale-index rejection."""

    def __init__(self, *, max_entries: int = 16, max_bytes: int = 32 * 1024 * 1024) -> None:
        if max_entries < 1 or max_bytes < 1024:
            raise ValueError("invalid SCIP cache bounds")
        self._max_entries = max_entries
        self._max_bytes = max_bytes
        self._total_bytes = 0
        self._entries: OrderedDict[tuple[str, str, str, str], CachedScipEntry] = OrderedDict()

    @property
    def entry_count(self) -> int:
        return len(self._entries)

    @property
    def total_bytes(self) -> int:
        return self._total_bytes

    def load_and_cache(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        repository: str,
        language: str,
        snapshot: GitSnapshot,
        scip_bytes: bytes,
        toolchain_digest: str,
        source_files: Sequence[SourceProvenance],
    ) -> CachedScipEntry:
        """Validate, decode, and cache a SCIP index bound to exact snapshot, scope, and toolchain digest."""
        require_digest(toolchain_digest)
        lang = language.strip().lower()
        specs = supported_scip_indexers()
        if lang not in specs:
            raise InvalidEvidence(f"SCIP_LANGUAGE_UNSUPPORTED:{language}")
        ident = snapshot.snapshot.identity
        if ident.tenant_id != tenant_id or ident.owner_id != owner_id or ident.binding_id != workspace_id:
            raise ScopeDenied("SCIP_SNAPSHOT_SCOPE_MISMATCH")
        if len(scip_bytes) > self._max_bytes:
            raise InvalidEvidence("SCIP_INDEX_TOO_LARGE")

        index_sha = hashlib.sha256(scip_bytes).hexdigest()
        manifest = IndexManifest(
            identity=ident,
            tree=snapshot.tree,
            index_digest=index_sha,
            indexer=specs[lang]["indexer_name"],
            indexer_version=specs[lang]["indexer_version"],
            protocol_version=0,
            sources=tuple(source_files),
            toolchain_digest=toolchain_digest,
        )
        loaded = load_index(snapshot, manifest, scip_bytes)
        if loaded.status not in (IndexStatus.VALIDATED, IndexStatus.PARTIAL) or loaded.graph is None:
            raise InvalidEvidence(f"SCIP_INDEX_VALIDATION_FAILED:{loaded.status}")

        key = (tenant_id, owner_id, workspace_id, repository)
        if key in self._entries:
            self._total_bytes -= self._entries[key].byte_size
            del self._entries[key]

        while self._entries and (
            len(self._entries) >= self._max_entries or self._total_bytes + len(scip_bytes) > self._max_bytes
        ):
            _, evicted = self._entries.popitem(last=False)
            self._total_bytes -= evicted.byte_size

        entry = CachedScipEntry(
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            repository=repository,
            language=lang,
            commit_sha=ident.commit,
            tree_sha=snapshot.tree,
            toolchain_digest=toolchain_digest,
            index_sha256=index_sha,
            byte_size=len(scip_bytes),
            status=str(loaded.status.value),
            graph=loaded.graph,
        )
        self._entries[key] = entry
        self._total_bytes += entry.byte_size
        return entry

    def get_verified(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        repository: str,
        expected_commit_sha: str,
        expected_tree_sha: str | None = None,
        expected_toolchain_digest: str | None = None,
    ) -> CachedScipEntry:
        """Retrieve a cached SCIP index; fail closed on missing scope, stale commit/tree, or digest drift."""
        require_sha(expected_commit_sha)
        key = (tenant_id, owner_id, workspace_id, repository)
        entry = self._entries.get(key)
        if entry is None:
            raise ScopeDenied("SCIP_INDEX_NOT_FOUND_FOR_SCOPE")
        if entry.commit_sha != expected_commit_sha:
            raise StaleReference(f"SCIP_INDEX_STALE_COMMIT:{entry.commit_sha}!={expected_commit_sha}")
        if expected_tree_sha is not None and entry.tree_sha != expected_tree_sha:
            raise StaleReference("SCIP_INDEX_STALE_TREE")
        if expected_toolchain_digest is not None and entry.toolchain_digest != expected_toolchain_digest:
            raise InvalidEvidence("SCIP_TOOLCHAIN_DIGEST_MISMATCH")
        self._entries.move_to_end(key)
        return entry

    def query_symbol(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        workspace_id: str,
        repository: str,
        expected_commit_sha: str,
        symbol: str,
        expected_tree_sha: str | None = None,
    ) -> dict[str, Any]:
        """Return exact definition and reference locations for `symbol` from a verified non-stale SCIP graph."""
        entry = self.get_verified(
            tenant_id=tenant_id,
            owner_id=owner_id,
            workspace_id=workspace_id,
            repository=repository,
            expected_commit_sha=expected_commit_sha,
            expected_tree_sha=expected_tree_sha,
        )
        defs = entry.graph.definitions(symbol)
        refs = entry.graph.references(symbol)
        return {
            "repository": repository,
            "language": entry.language,
            "commitSha": entry.commit_sha,
            "indexSha256": entry.index_sha256,
            "status": entry.status,
            "symbol": symbol,
            "definitions": [
                {"path": loc.path, "startLine": loc.positions[0], "endLine": loc.positions[2]} for loc in defs
            ],
            "references": [
                {"path": loc.path, "startLine": loc.positions[0], "endLine": loc.positions[2]} for loc in refs
            ],
        }


# ---------------------------------------------------------------------------
# R4: Isolated Advisory ntlint Scan Helper (Offline-Safe + Bounded Optional LLM)
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class AdvisoryNtlintScanOutcome:
    report: NtlintReport
    offline_mode: bool
    llm_calls_made: int
    llm_cost_micro_usd: int
    evidence_sha256: str


def run_advisory_ntlint_scan(  # noqa: PLR0912
    *,
    source_sha: str,
    test_files: Mapping[str, str],
    offline_only: bool = True,
    llm_consent_granted: bool = False,
    llm_budget_micro_usd: int = 0,
    llm_scanner: Callable[[Mapping[str, str]], tuple[str, int]] | None = None,
) -> AdvisoryNtlintScanOutcome:
    """Run an isolated advisory semantic test quality scan and parse strict ntlint JSONL output.

    Guarantees:
      - Offline/no-network mode by default (`offline_only=True`, `llm_calls_made=0`).
      - Optional LLM scan requires explicit `llm_consent_granted=True` and positive `llm_budget_micro_usd`.
      - Output is strictly advisory (`NtlintReport`); never bypasses mandatory tests or P0/P1 gates.
    """
    require_sha(source_sha)
    if not test_files:
        raise InvalidEvidence("ntlint scan requires at least one test file")
    if len(test_files) > 256:
        raise InvalidEvidence("ntlint scan exceeds max 256 files")

    clean_files: dict[str, str] = {}
    total_bytes = 0
    for raw_path, content in sorted(test_files.items()):
        if not isinstance(raw_path, str) or not isinstance(content, str):
            raise InvalidEvidence("ntlint test_files must map str -> str")
        clean_rel = safe_relative_path(raw_path)
        total_bytes += len(content.encode("utf-8"))
        if total_bytes > 2 * 1024 * 1024:
            raise InvalidEvidence("ntlint scan exceeds max 2 MiB payload")
        clean_files[clean_rel] = content

    allowed_paths = tuple(sorted(clean_files.keys()))
    if not offline_only:
        if not llm_consent_granted:
            raise ScopeDenied("NTLINT_LLM_CONSENT_REQUIRED")
        if llm_budget_micro_usd < 1:
            raise ScopeDenied("NTLINT_LLM_BUDGET_REQUIRED")
        if llm_scanner is None:
            raise InvalidEvidence("NTLINT_LLM_SCANNER_UNAVAILABLE")
        raw_jsonl, cost_micro = llm_scanner(clean_files)
        if isinstance(cost_micro, bool) or not isinstance(cost_micro, int) or cost_micro < 0:
            raise InvalidEvidence("NTLINT_LLM_COST_INVALID")
        if cost_micro > llm_budget_micro_usd:
            raise ScopeDenied("NTLINT_LLM_BUDGET_EXCEEDED")
        report = parse_ntlint_jsonl(
            raw_jsonl,
            exit_code=0,
            source_sha=source_sha,
            expected_sha=source_sha,
            allowed_paths=allowed_paths,
        )
        ev_sha = sha256_hex({"sha": source_sha, "mode": "llm", "jsonl": raw_jsonl})
        return AdvisoryNtlintScanOutcome(
            report=report,
            offline_mode=False,
            llm_calls_made=1,
            llm_cost_micro_usd=cost_micro,
            evidence_sha256=ev_sha,
        )

    # Deterministic offline semantic test-quality scan -> strict noul-testlint 0.1.1 JSONL format
    lines: list[str] = []
    finding_count = 0
    for rel_path, content in sorted(clean_files.items()):
        for idx, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if stripped in ("assert True", "assert 1 == 1", "self.assertTrue(True)"):
                finding_count += 1
                lines.append(
                    json.dumps(
                        {
                            "type": "finding",
                            "ruleId": "trivial-assertion",
                            "docs": "https://ntlint.local/rules/trivial-assertion",
                            "severity": "warning",
                            "messageId": "candidate",
                            "file": rel_path,
                            "line": idx,
                            "endLine": idx,
                            "subject": stripped[:64],
                            "subjectSource": "test",
                            "value": 0.9,
                            "at": 0.5,
                            "margin": 0.1,
                            "confidence": 0.95,
                        }
                    )
                )
            elif "time.sleep(" in stripped:
                finding_count += 1
                lines.append(
                    json.dumps(
                        {
                            "type": "finding",
                            "ruleId": "flaky-sleep",
                            "docs": "https://ntlint.local/rules/flaky-sleep",
                            "severity": "info",
                            "messageId": "candidate",
                            "file": rel_path,
                            "line": idx,
                            "endLine": idx,
                            "subject": stripped[:64],
                            "subjectSource": "test",
                            "value": 0.75,
                            "at": 0.5,
                            "margin": 0.1,
                            "confidence": 0.85,
                        }
                    )
                )
    lines.append(
        json.dumps(
            {
                "type": "summary",
                "verdicts": max(1, len(test_files), finding_count),
                "reported": finding_count,
                "candidates": finding_count,
                "unsure": 0,
                "missing": 0,
                "requests": 0,
                "inputTokens": 0,
                "usd": 0.0,
                "cached": 0,
                "failures": 0,
                "complete": True,
            }
        )
    )
    raw_jsonl = "\n".join(lines) + "\n"
    report = parse_ntlint_jsonl(
        raw_jsonl,
        exit_code=0,
        source_sha=source_sha,
        expected_sha=source_sha,
        allowed_paths=allowed_paths,
    )
    ev_sha = sha256_hex({"sha": source_sha, "mode": "offline", "jsonl": raw_jsonl})
    return AdvisoryNtlintScanOutcome(
        report=report,
        offline_mode=True,
        llm_calls_made=0,
        llm_cost_micro_usd=0,
        evidence_sha256=ev_sha,
    )
