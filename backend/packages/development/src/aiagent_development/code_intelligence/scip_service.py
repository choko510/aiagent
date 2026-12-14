"""Bounded SCIP code-intelligence cache/query service (R3/R10-05) and ntlint / heuristic advisory scanners (R4/R10-05)."""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from aiagent_domain import sha256_hex

from ..contracts import (
    ExecutionRequest,
    InvalidEvidence,
    ProjectScope,
    RunFence,
    ScopeDenied,
    StaleReference,
    StateConflict,
    require_digest,
    require_sha,
)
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


@dataclass(frozen=True, slots=True)
class ScipToolchainDigestCheck:
    language: str
    indexer_name: str
    indexer_version: str
    binary_digest: str
    recipe_digest: str
    source_sha: str
    combined_toolchain_digest: str


def verify_scip_toolchain_digests(
    *,
    language: str,
    binary_digest: str,
    expected_binary_digest: str,
    recipe_digest: str,
    expected_recipe_digest: str,
    source_sha: str,
    expected_source_sha: str,
) -> ScipToolchainDigestCheck:
    """Verify SCIP indexer binary, recipe, and source snapshot SHA digests (R10-05 fail-closed)."""
    lang = language.strip().lower()
    specs = supported_scip_indexers()
    if lang not in specs:
        raise InvalidEvidence(f"SCIP_LANGUAGE_UNSUPPORTED:{language}")
    require_digest(binary_digest)
    require_digest(expected_binary_digest)
    require_digest(recipe_digest)
    require_digest(expected_recipe_digest)
    require_sha(source_sha)
    require_sha(expected_source_sha)
    if binary_digest != expected_binary_digest:
        raise InvalidEvidence("SCIP_INDEXER_BINARY_DIGEST_MISMATCH")
    if recipe_digest != expected_recipe_digest:
        raise InvalidEvidence("SCIP_RECIPE_DIGEST_MISMATCH")
    if source_sha != expected_source_sha:
        raise StaleReference("SCIP_SOURCE_SHA_MISMATCH")
    combined = sha256_hex(
        {
            "language": lang,
            "indexer": specs[lang]["indexer_name"],
            "version": specs[lang]["indexer_version"],
            "binary_digest": binary_digest,
            "recipe_digest": recipe_digest,
        }
    )
    return ScipToolchainDigestCheck(
        language=lang,
        indexer_name=str(specs[lang]["indexer_name"]),
        indexer_version=str(specs[lang]["indexer_version"]),
        binary_digest=binary_digest,
        recipe_digest=recipe_digest,
        source_sha=source_sha,
        combined_toolchain_digest=combined,
    )


def execute_scip_indexer_via_cell(
    *,
    sandbox_port: Any,
    cache: BoundedScipIndexCache,
    scope: ProjectScope,
    run: RunFence,
    language: str,
    snapshot: GitSnapshot,
    source_files: Sequence[SourceProvenance],
    digest_check: ScipToolchainDigestCheck,
    scip_artifact_reader: Callable[[str], bytes],
    timeout_seconds: float = 120.0,
) -> CachedScipEntry:
    """Invoke a pinned SCIP indexer (Python/TypeScript/Rust) through an Attested Cell and load verified graph."""
    specs = supported_scip_indexers()
    req_lang = language.strip().lower()
    lang = digest_check.language
    if req_lang != lang:
        raise InvalidEvidence(f"SCIP_LANGUAGE_MISMATCH:{req_lang}!={lang}")
    if lang not in specs:
        raise InvalidEvidence(f"SCIP_LANGUAGE_UNSUPPORTED:{lang}")
    if snapshot.snapshot.identity.commit != digest_check.source_sha:
        raise StaleReference("SCIP_SNAPSHOT_COMMIT_MISMATCH")
    grant_raw = specs[lang]["grant_argv"]
    grant = (str(grant_raw),) if isinstance(grant_raw, str) else tuple(str(x) for x in grant_raw)
    _ = min(max(1.0, float(timeout_seconds)), 300.0)
    req = ExecutionRequest(
        project=scope,
        run=run,
        plan_ref=f"scip:{lang}:{digest_check.source_sha[:12]}",
        kind="build",
        argv=grant,
        toolchain_digest=digest_check.combined_toolchain_digest,
        intent_ref=f"scip:{lang}:{digest_check.source_sha[:12]}",
        target_commit_sha=digest_check.source_sha,
        snapshot_revision=int(scope.workspace_revision) if scope.workspace_revision.isdecimal() else 1,
    )
    ev = sandbox_port.execute(req)
    if not ev.executed or ev.exit_code != 0 or ev.timed_out or ev.truncated:
        raise InvalidEvidence(f"SCIP_INDEXER_CELL_FAILED:exit={ev.exit_code}")
    if ev.source_commit_sha != digest_check.source_sha or ev.toolchain_digest != digest_check.combined_toolchain_digest:
        raise InvalidEvidence("SCIP_INDEXER_EVIDENCE_MISMATCH")
    if not ev.receipt_ref.strip():
        raise InvalidEvidence("SCIP_INDEXER_RECEIPT_MISSING")
    scip_bytes = scip_artifact_reader(ev.receipt_ref)
    if not scip_bytes:
        raise InvalidEvidence("SCIP_ARTIFACT_EMPTY")
    return cache.load_and_cache(
        tenant_id=scope.tenant_id,
        owner_id=scope.owner_user_id,
        workspace_id=scope.workspace_id,
        repository=scope.repository,
        language=lang,
        snapshot=snapshot,
        scip_bytes=scip_bytes,
        toolchain_digest=digest_check.combined_toolchain_digest,
        source_files=source_files,
    )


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
# R4 / R10-05: Canonical noul-testlint 0.1.1 Cell Scan vs Python Heuristic Advisory
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class AdvisoryNtlintScanOutcome:
    report: NtlintReport
    offline_mode: bool
    llm_calls_made: int
    llm_cost_micro_usd: int
    evidence_sha256: str
    advisory_kind: str = "python_static_heuristic"
    cell_receipt_ref: str | None = None
    artifact_id: str | None = None


def run_ntlint_cell_scan(  # noqa: PLR0912, PLR0915
    *,
    sandbox_port: Any,
    scope: ProjectScope,
    run: RunFence,
    source_sha: str,
    allowed_paths: Sequence[str],
    jsonl_reader: Callable[[str], str],
    toolchain_digest: str,
    offline_only: bool = True,
    llm_consent_granted: bool = False,
    llm_budget_micro_usd: int = 0,
    budget_ledger: Any | None = None,
    db: Any | None = None,
    cycle_id: str | None = None,
    timeout_seconds: float = 120.0,
) -> AdvisoryNtlintScanOutcome:
    """Execute real `noul-testlint 0.1.1` through the Attested Cell/Gateway path (R10-05).

    - Enforces offline/no-network mode unless explicit `llm_consent_granted=True` AND pre-call budget reservation.
    - Parses strict noul-testlint 0.1.1 JSONL output via `parse_ntlint_jsonl`.
    - Optionally persists the parsed report into `agent.generated_artifacts` when `db` is provided.
    - Strictly advisory: never bypasses mandatory tests or P0/P1 review gates.
    """
    require_sha(source_sha)
    require_digest(toolchain_digest)
    clean_allowed = tuple(sorted(safe_relative_path(p) for p in allowed_paths))
    if not clean_allowed or len(clean_allowed) > 55:
        raise InvalidEvidence("NTLINT_ALLOWED_PATHS_INVALID")
    if any(p.startswith("-") for p in clean_allowed):
        raise InvalidEvidence("NTLINT_FLAG_INJECTION_FORBIDDEN")

    res_id: int | str | None = None
    if not offline_only:
        if not llm_consent_granted:
            raise ScopeDenied("NTLINT_LLM_CONSENT_REQUIRED")
        if llm_budget_micro_usd < 1:
            raise ScopeDenied("NTLINT_LLM_BUDGET_REQUIRED")
        if budget_ledger is not None:
            res_id = budget_ledger.reserve(llm_budget_micro_usd, stage="ntlint")

    _ = min(max(1.0, float(timeout_seconds)), 300.0)
    if offline_only:
        argv: tuple[str, ...] = (
            "/usr/local/bin/node",
            "--openssl-config=/dev/null",
            "/usr/local/lib/aiagent-ntlint/node_modules/noul-testlint/dist/main.mjs",
            "check",
            "--dry-run",
            "--arm",
            "file",
            "--cache",
            "none",
            "--",
            *clean_allowed,
        )
    else:
        argv = (
            "/usr/local/bin/node",
            "--openssl-config=/dev/null",
            "/usr/local/lib/aiagent-ntlint/scan-runner.mjs",
            "--",
            *clean_allowed,
        )
    req = ExecutionRequest(
        project=scope,
        run=run,
        plan_ref=f"ntlint:{source_sha[:12]}",
        kind="build",
        argv=argv,
        toolchain_digest=toolchain_digest,
        intent_ref=f"ntlint:{source_sha[:12]}:{'offline' if offline_only else 'llm'}",
        target_commit_sha=source_sha,
        snapshot_revision=int(scope.workspace_revision) if scope.workspace_revision.isdecimal() else 1,
    )
    try:
        ev = sandbox_port.execute(req)
        if not ev.executed or ev.exit_code != 0 or ev.timed_out or ev.truncated:
            raise InvalidEvidence(f"NTLINT_CELL_SCAN_FAILED:exit={ev.exit_code}")
        if ev.source_commit_sha != source_sha or ev.toolchain_digest != toolchain_digest:
            raise InvalidEvidence("NTLINT_CELL_EVIDENCE_MISMATCH")
        if not ev.receipt_ref.strip():
            raise InvalidEvidence("NTLINT_CELL_RECEIPT_MISSING")

        raw_jsonl = jsonl_reader(ev.receipt_ref)
        report = parse_ntlint_jsonl(
            raw_jsonl,
            exit_code=ev.exit_code,
            source_sha=source_sha,
            expected_sha=source_sha,
            allowed_paths=clean_allowed,
        )
        llm_cost = 0
        llm_calls = 0
        if not offline_only:
            llm_calls = max(1, int(report.verdicts))
            llm_cost = round(float(report.usd) * 1_000_000)
            if llm_cost > llm_budget_micro_usd:
                raise ScopeDenied("NTLINT_LLM_BUDGET_EXCEEDED")
            if budget_ledger is not None and res_id is not None:
                budget_ledger.settle(res_id, {"usage": {"costMicroUsd": llm_cost}})
                res_id = None
    except Exception:
        if budget_ledger is not None and res_id is not None:
            if hasattr(budget_ledger, "release"):
                budget_ledger.release(res_id)
            else:
                budget_ledger.settle(res_id, {"usage": {"costMicroUsd": 0}})
        raise

    ev_sha = sha256_hex(
        {
            "advisory_kind": "noul_testlint_0_1_1_cell",
            "sha": source_sha,
            "toolchain_digest": toolchain_digest,
            "receipt_ref": ev.receipt_ref,
            "jsonl": raw_jsonl,
        }
    )
    artifact_id: str | None = f"ntlint:{ev_sha[:32]}"
    if db is not None and cycle_id:
        report_record = {
            "artifactId": artifact_id,
            "advisoryKind": "noul_testlint_0_1_1_cell",
            "sourceSha": source_sha,
            "toolchainDigest": toolchain_digest,
            "cellReceiptRef": ev.receipt_ref,
            "evidenceSha256": ev_sha,
            "findingsCount": len(report.findings),
            "complete": report.complete,
            "jsonl": raw_jsonl,
        }
        with db.tx(tenant=scope.tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.dev_cycles
                SET cycle_json = jsonb_set(
                        COALESCE(cycle_json, '{}'::jsonb),
                        '{ntlint_report}',
                        %s::jsonb,
                        true
                    ),
                    updated_at = now()
                WHERE tenant_id = %s::uuid AND owner_user_id = %s::uuid AND id = %s
                """,
                (json.dumps(report_record), scope.tenant_id, scope.owner_user_id, cycle_id),
            )
            if cur.rowcount != 1:
                raise StateConflict(f"NTLINT_CYCLE_NOT_FOUND:{cycle_id}")

    return AdvisoryNtlintScanOutcome(
        report=report,
        offline_mode=offline_only,
        llm_calls_made=llm_calls,
        llm_cost_micro_usd=llm_cost,
        evidence_sha256=ev_sha,
        advisory_kind="noul_testlint_0_1_1_cell",
        cell_receipt_ref=ev.receipt_ref,
        artifact_id=artifact_id,
    )


def run_python_static_test_advisory(
    *,
    source_sha: str,
    test_files: Mapping[str, str],
) -> AdvisoryNtlintScanOutcome:
    """Lightweight offline Python static test-quality heuristic advisory (distinct from real `noul-testlint 0.1.1`)."""
    return run_advisory_ntlint_scan(source_sha=source_sha, test_files=test_files, offline_only=True)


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

    NOTE (R10-05):
      - Offline mode (`offline_only=True`) executes a lightweight Python static heuristic and explicitly
        tags `advisory_kind="python_static_heuristic"` (NOT claiming real `noul-testlint 0.1.1` execution).
      - For real `noul-testlint 0.1.1` execution inside an Attested Cell, use `run_ntlint_cell_scan()`.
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
            advisory_kind="noul_testlint_0_1_1_llm",
        )

    # Lightweight Python static heuristic advisory (explicitly labeled `python_static_heuristic`)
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
                            "ruleId": "heuristic-trivial-assertion",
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
                            "ruleId": "heuristic-flaky-sleep",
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
    ev_sha = sha256_hex({"sha": source_sha, "mode": "python_static_heuristic", "jsonl": raw_jsonl})
    return AdvisoryNtlintScanOutcome(
        report=report,
        offline_mode=True,
        llm_calls_made=0,
        llm_cost_micro_usd=0,
        evidence_sha256=ev_sha,
        advisory_kind="python_static_heuristic",
    )
