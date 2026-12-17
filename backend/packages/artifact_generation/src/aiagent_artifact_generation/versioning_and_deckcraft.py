"""DeckCraft pinned-binary digest verification, Artifact versioning/incremental editing, and bounded quality repair loop (BE-37, BE-38, BE-39)."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path


class RendererBackend(StrEnum):
    DECKCRAFT_REAL = "deckcraft_real"
    FALLBACK_RENDERER = "fallback_renderer"


class ArtifactIntegrityError(ValueError):
    """Raised on binary digest mismatch, quota breach, or invalid version patch."""


@dataclass(frozen=True, slots=True)
class BinaryVerificationResult:
    backend: RendererBackend
    verified: bool
    actual_sha256: str | None
    reason: str


def verify_deckcraft_binary(*, binary_path: Path | None, expected_sha256: str | None) -> BinaryVerificationResult:
    """Strictly distinguishes verified pinned DeckCraft binary from fallback renderer."""
    if binary_path is None or not binary_path.is_file():
        return BinaryVerificationResult(
            backend=RendererBackend.FALLBACK_RENDERER,
            verified=False,
            actual_sha256=None,
            reason="DeckCraft binary not configured or missing; using fallback renderer",
        )
    if not expected_sha256:
        raise ArtifactIntegrityError("AIAGENT_DECKCRAFT_MCP_SHA256 must be pinned when DeckCraft binary is set")
    actual = hashlib.sha256(binary_path.read_bytes()).hexdigest()
    if actual.lower() != expected_sha256.lower():
        raise ArtifactIntegrityError(f"DeckCraft binary digest mismatch: expected {expected_sha256}, got {actual}")
    return BinaryVerificationResult(
        backend=RendererBackend.DECKCRAFT_REAL,
        verified=True,
        actual_sha256=actual,
        reason="pinned DeckCraft binary verified",
    )


@dataclass(frozen=True, slots=True)
class ArtifactVersion:
    artifact_id: str
    version: int
    tenant_id: str
    format: str
    renderer_backend: RendererBackend
    pages: tuple[str, ...]
    source_evidence_ids: tuple[str, ...]
    content_sha256: str
    parent_version: int | None = None


class ArtifactVersionStore:
    """Maintains immutable artifact versions, incremental page/slide edits, provenance, and quota."""

    def __init__(self, *, max_versions_per_artifact: int = 20) -> None:
        self._max_versions = max_versions_per_artifact
        self._versions: dict[tuple[str, str], list[ArtifactVersion]] = {}

    @staticmethod
    def _digest(pages: tuple[str, ...]) -> str:
        return hashlib.sha256("\n---\n".join(pages).encode("utf-8")).hexdigest()

    def create(
        self,
        *,
        tenant_id: str,
        artifact_id: str,
        fmt: str,
        renderer_backend: RendererBackend,
        pages: list[str],
        source_evidence_ids: list[str],
    ) -> ArtifactVersion:
        if not pages:
            raise ArtifactIntegrityError("artifact must have at least one page/slide")
        ptup = tuple(pages)
        ver = ArtifactVersion(
            artifact_id=artifact_id,
            version=1,
            tenant_id=tenant_id,
            format=fmt,
            renderer_backend=renderer_backend,
            pages=ptup,
            source_evidence_ids=tuple(source_evidence_ids),
            content_sha256=self._digest(ptup),
            parent_version=None,
        )
        self._versions[(tenant_id, artifact_id)] = [ver]
        return ver

    def edit_page(
        self,
        *,
        tenant_id: str,
        artifact_id: str,
        page_index: int,
        new_content: str,
        expected_version: int,
    ) -> ArtifactVersion:
        hist = self._versions.get((tenant_id, artifact_id))
        if not hist:
            raise ArtifactIntegrityError(f"artifact {artifact_id!r} not found")
        latest = hist[-1]
        if latest.version != expected_version:
            raise ArtifactIntegrityError(f"version conflict: expected {expected_version}, got {latest.version}")
        if len(hist) >= self._max_versions:
            raise ArtifactIntegrityError(f"artifact version quota exceeded ({self._max_versions})")
        if page_index < 0 or page_index >= len(latest.pages):
            raise ArtifactIntegrityError(f"page_index {page_index} out of range")
        updated = list(latest.pages)
        updated[page_index] = new_content
        ptup = tuple(updated)
        nxt = ArtifactVersion(
            artifact_id=artifact_id,
            version=latest.version + 1,
            tenant_id=tenant_id,
            format=latest.format,
            renderer_backend=latest.renderer_backend,
            pages=ptup,
            source_evidence_ids=latest.source_evidence_ids,
            content_sha256=self._digest(ptup),
            parent_version=latest.version,
        )
        hist.append(nxt)
        return nxt

    def history(self, *, tenant_id: str, artifact_id: str) -> list[ArtifactVersion]:
        return list(self._versions.get((tenant_id, artifact_id), []))


@dataclass(frozen=True, slots=True)
class QualityCheckReport:
    passed: bool
    issues: tuple[str, ...] = field(default_factory=tuple)
    repair_rounds_used: int = 0


def inspect_and_repair_artifact(
    *,
    pages: list[str],
    max_chars_per_page: int = 2000,
    max_repairs: int = 2,
    repair_fn: Callable[[list[str], list[str]], list[str]] | None = None,
) -> tuple[list[str], QualityCheckReport]:
    """Runs structural quality checks and bounded repair rounds."""
    current = list(pages)
    for round_idx in range(max_repairs + 1):
        issues: list[str] = []
        if not current:
            issues.append("artifact has zero pages")
        for idx, page in enumerate(current):
            if not page.strip():
                issues.append(f"page {idx} is empty")
            if len(page) > max_chars_per_page:
                issues.append(f"page {idx} exceeds max_chars_per_page={max_chars_per_page}")
        if not issues:
            return current, QualityCheckReport(passed=True, issues=(), repair_rounds_used=round_idx)
        if repair_fn is None or round_idx == max_repairs:
            return current, QualityCheckReport(passed=False, issues=tuple(issues), repair_rounds_used=round_idx)
        current = repair_fn(current, issues)
    return current, QualityCheckReport(passed=False, issues=("repair exhausted",), repair_rounds_used=max_repairs)
