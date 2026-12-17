"""Bounded parse -> extract -> independently verify pipeline.

This module is deliberately unaware of HTTP, PostgreSQL and model providers. It
takes an already-admitted immutable artifact, runs the fixed parser registry,
extracts typed candidates, re-reads the source with the verifier, and returns a
contract-validated outcome plus an authorized citation projection.

Isolation note: the parser executor is injected. The in-process executor is a
development/test convenience and must not be enabled in production; production
must supply a worker executor that enforces the no-network/non-root/read-only
confinement (15-01 MMI-014).
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Final, Protocol

from .contracts import MmiOutcomeV1, MmiRequestV1, MmiSourceLocator
from .detection import DeclaredInput, detect
from .errors import MmiError
from .extraction.fields import extract_candidates
from .limits import MmiLimits
from .parser_registry import DEFAULT_REGISTRY, ParserRegistry
from .parsers.audio_video import AUDIO_VIDEO_FORMATS, AudioVideoAsrParser
from .parsers.base import Document, ParseInput
from .verification import VerificationResult, verify_candidates
from .vision_fallback import (
    DECISION_ALLOWED,
    DECISION_CROP_TOO_LARGE,
    DECISION_INVALID_IMAGE,
    DECISION_LOCAL_SUFFICIENT,
    CropSpec,
    ModelGatewayVisionAdapter,
    RedactedCrop,
    VisionConsent,
    VisionFallbackDecision,
    VisionFallbackPolicy,
    is_local_result_sufficient,
    prepare_redacted_crop,
)

_TERMINAL_WARNING: Final = "OUTCOME_PARTIAL"
_IMAGE_FORMATS: Final[frozenset[str]] = frozenset({"png", "jpeg", "webp"})


@dataclass(frozen=True, slots=True)
class ProcessResult:
    outcome: dict[str, Any]
    citations: list[dict[str, Any]]
    document: Document
    verification: VerificationResult
    vision_decision: VisionFallbackDecision | None = None


class ParserExecutor(Protocol):
    """Runs one bounded parse. Implementations must fail closed, never downgrade."""

    def execute(
        self,
        inp: ParseInput,
        deadline_monotonic: float,
        *,
        cancel_event: threading.Event | None = None,
    ) -> Document: ...


class InProcessParserExecutor:
    """Development-only executor. Explicit opt-in; never a production fallback."""

    def __init__(self, registry: ParserRegistry | None = None) -> None:
        self.registry = registry or DEFAULT_REGISTRY

    def execute(
        self,
        inp: ParseInput,
        deadline_monotonic: float,
        *,
        cancel_event: threading.Event | None = None,
    ) -> Document:
        if cancel_event is not None and cancel_event.is_set():
            raise MmiError("CANCELLED", "parse cancelled before start")
        if time.monotonic() > deadline_monotonic:
            raise MmiError("PARSE_TIMEOUT", "parse deadline expired before start")
        return self.registry.parse(inp)


class AsrWorkerOnlyParserExecutor:
    """Production executor that permits ONLY isolated ASR audio/video ingestion via RPC."""

    def __init__(self, parser: AudioVideoAsrParser | None = None) -> None:
        self._parser = parser if parser is not None else AudioVideoAsrParser()

    def execute(
        self,
        inp: ParseInput,
        deadline_monotonic: float,
        *,
        cancel_event: threading.Event | None = None,
    ) -> Document:
        if cancel_event is not None and cancel_event.is_set():
            raise MmiError("CANCELLED", "parse cancelled before start")
        if time.monotonic() > deadline_monotonic:
            raise MmiError("PARSE_TIMEOUT", "parse deadline expired before start")
        if inp.format not in AUDIO_VIDEO_FORMATS:
            raise MmiError(
                "POLICY_DENIED",
                "MMI_PRODUCTION_NON_ASR_DISABLED: only isolated ASR audio/video ingestion is enabled in production",
                http_status=403,
            )
        return self._parser.parse(inp)


@dataclass(slots=True)
class Pipeline:
    limits: MmiLimits
    executor: ParserExecutor
    registry: ParserRegistry = field(default_factory=lambda: DEFAULT_REGISTRY)
    vision_gateway: ModelGatewayVisionAdapter | None = None
    vision_policy: VisionFallbackPolicy = field(default_factory=VisionFallbackPolicy)

    def detect(self, raw: bytes, *, file_name: str, declared_mime: str, format_hint: str | None = None) -> Any:
        if len(raw) > self.limits.max_file_bytes:
            raise MmiError("MAX_INPUT", "input exceeds file byte limit")
        return detect(
            raw,
            DeclaredInput(file_name=file_name, declared_mime=declared_mime, format_hint=format_hint),
            self.limits,
        )

    def process(
        self,
        *,
        source_artifact_id: str,
        source_sha256: str,
        raw: bytes,
        request: MmiRequestV1,
        detection: Any,
        run_ocr: bool = False,
        deadline_monotonic: float | None = None,
        owner_revoked: bool = False,
        cancel_event: threading.Event | None = None,
        tenant_id: str | None = None,
        user_id: str | None = None,
        workspace_id: str | None = None,
        vision_consent: VisionConsent | None = None,
        vision_crops: Sequence[CropSpec | RedactedCrop] | None = None,
        vision_redaction_boxes: Sequence[tuple[float, float, float, float]] = (),
        vision_budget_key: str | None = None,
        vision_attempt_key: str | None = None,
    ) -> ProcessResult:
        if owner_revoked:
            raise MmiError("OWNER_REVOKED", "owner revoked access before parse")
        if cancel_event is not None and cancel_event.is_set():
            raise MmiError("CANCELLED", "parse cancelled before start")
        if hashlib.sha256(raw).hexdigest() != source_sha256:
            raise MmiError("SOURCE_MISMATCH", "artifact bytes do not match the recorded digest")
        deadline = deadline_monotonic if deadline_monotonic is not None else time.monotonic() + 60.0
        options: dict[str, Any] = {"run_ocr": bool(run_ocr)}
        if tenant_id is not None and tenant_id.strip():
            options["tenant_id"] = tenant_id.strip()
        if user_id is not None and user_id.strip():
            options["user_id"] = user_id.strip()
        if workspace_id is not None and workspace_id.strip():
            options["workspace_id"] = workspace_id.strip()
        inp = ParseInput(
            source_artifact_id=source_artifact_id,
            source_sha256=source_sha256,
            format=detection.format,
            data=raw,
            parser_revision="aiagent-multimodal/1.0.0",
            build_digest=self.registry.build_digest,
            policy_revision="mmi/1",
            limits=self.limits,
            options=options,
            encoding=detection.encoding,
            delimiter=detection.delimiter,
            deadline_monotonic=deadline,
        )
        document = self.executor.execute(inp, deadline, cancel_event=cancel_event)
        if cancel_event is not None and cancel_event.is_set():
            raise MmiError("CANCELLED", "parse cancelled during worker execution")
        if (
            document.source_sha256 != source_sha256
            or document.source_artifact_id != source_artifact_id
            or document.format != detection.format
        ):
            raise MmiError("SOURCE_MISMATCH", "parser returned a document for a different source or format")
        if time.monotonic() > deadline:
            raise MmiError("PARSE_TIMEOUT", "parse deadline exceeded before extraction", retryable=True)
        extraction = extract_candidates(
            document,
            request.requested_fields,
            locale=request.preferred_locale,
            limits=self.limits,
            deadline_monotonic=deadline,
        )
        verification = verify_candidates(
            document,
            extraction.candidates,
            raw,
            owner_revoked=owner_revoked,
            locale=request.preferred_locale,
            deadline_monotonic=deadline,
        )
        candidates = verification.candidates
        requested = tuple(request.requested_fields) or ("amount",)
        present = {c.field_key for c in candidates}
        missing = tuple(field for field in requested if _canonical_field(field) not in present)
        unresolved = {
            c.field_key for c in candidates if c.value_state in {"unknown", "estimated"} or c.verification != "anchored"
        }
        warnings = list(extraction.warnings)
        warnings.extend(verification.warnings)
        if document.partial:
            warnings.append("DOCUMENT_PARTIAL")
        warnings.extend(document.warnings)

        vision_decision: VisionFallbackDecision | None = None
        if request.allow_external_vision:
            local_sufficient = is_local_result_sufficient(
                document=document,
                candidates=candidates,
                missing_fields=missing,
                policy=self.vision_policy,
            )
            if self.vision_policy.local_first and local_sufficient:
                vision_decision = VisionFallbackDecision(
                    allowed=False,
                    code=DECISION_LOCAL_SUFFICIENT,
                    reason="local parser/OCR already resolved requested fields cleanly; zero external calls made",
                    invoked=False,
                )
            else:
                adapter = self.vision_gateway or ModelGatewayVisionAdapter(policy=self.vision_policy)
                prepared_crops: list[RedactedCrop] = []
                crop_error: VisionFallbackDecision | None = None
                if vision_crops is not None:
                    for item in vision_crops:
                        if isinstance(item, RedactedCrop):
                            prepared_crops.append(item)
                        else:
                            try:
                                prepared_crops.append(
                                    prepare_redacted_crop(
                                        raw,
                                        crop_id=item.crop_id,
                                        source_artifact_id=source_artifact_id,
                                        source_sha256=source_sha256,
                                        normalized_bbox=item.normalized_bbox,
                                        redacted_regions=item.redacted_regions or vision_redaction_boxes,
                                        max_crop_pixels=self.vision_policy.effective_max_crop_pixels(self.limits),
                                        page1=item.page1,
                                    )
                                )
                            except MmiError as exc:
                                crop_error = VisionFallbackDecision(
                                    allowed=False,
                                    code=DECISION_CROP_TOO_LARGE
                                    if exc.code == "PIXEL_LIMIT"
                                    else DECISION_INVALID_IMAGE,
                                    reason=exc.detail or exc.code,
                                    invoked=False,
                                    gate_failed="image_scope",
                                )
                                break
                elif detection.format in _IMAGE_FORMATS:
                    try:
                        prepared_crops.append(
                            prepare_redacted_crop(
                                raw,
                                crop_id="crop:1",
                                source_artifact_id=source_artifact_id,
                                source_sha256=source_sha256,
                                redacted_regions=vision_redaction_boxes,
                                max_crop_pixels=self.vision_policy.effective_max_crop_pixels(self.limits),
                            )
                        )
                    except MmiError as exc:
                        crop_error = VisionFallbackDecision(
                            allowed=False,
                            code=DECISION_CROP_TOO_LARGE if exc.code == "PIXEL_LIMIT" else DECISION_INVALID_IMAGE,
                            reason=exc.detail or exc.code,
                            invoked=False,
                            gate_failed="image_scope",
                        )

                if crop_error is not None and vision_consent is not None and vision_consent.is_valid:
                    vision_decision = crop_error
                    warnings.append(crop_error.code)
                else:
                    fb_result = adapter.run_fallback(
                        request=request,
                        local_sufficient=local_sufficient,
                        consent=vision_consent,
                        crops=prepared_crops,
                        limits=self.limits,
                        source_artifact_id=source_artifact_id,
                        source_sha256=source_sha256,
                        parser_build_digest=self.registry.build_digest,
                        policy=self.vision_policy,
                        tenant_id=tenant_id,
                        user_id=user_id,
                        workspace_id=workspace_id,
                        budget_key=vision_budget_key,
                        attempt_key=vision_attempt_key,
                    )
                    vision_decision = fb_result.decision
                    if fb_result.decision.code == DECISION_ALLOWED and fb_result.candidates:
                        anchored_keys = {c.field_key for c in candidates if c.verification == "anchored"}
                        added = tuple(c for c in fb_result.candidates if c.field_key not in anchored_keys)
                        if added:
                            candidates = (*candidates, *added)
                            warnings.append("EXTERNAL_VISION_UNVERIFIED")
                            present = {c.field_key for c in candidates}
                            missing = tuple(f for f in requested if _canonical_field(f) not in present)
                            unresolved = {
                                c.field_key
                                for c in candidates
                                if c.value_state in {"unknown", "estimated"} or c.verification != "anchored"
                            }
                    elif fb_result.decision.code not in {DECISION_ALLOWED, DECISION_LOCAL_SUFFICIENT}:
                        warnings.append(fb_result.decision.code)

        if verification.anchored == 0 and candidates:
            warnings.append("NO_ANCHORED_CANDIDATES")
        if missing:
            warnings.append("MISSING_FIELDS")
        if candidates and not missing and not unresolved and not warnings and not document.partial:
            status = "complete"
        elif candidates:
            status = "partial"
        else:
            status = "unknown"
        if status != "complete":
            warnings.append(_TERMINAL_WARNING)
        outcome = MmiOutcomeV1(
            source_artifact_id=source_artifact_id,
            status=status,
            candidates=candidates,
            missing_fields=missing,
            warning_codes=tuple(dict.fromkeys(warnings)),
            derived_artifact_id=None,
            parser_build_digest=self.registry.build_digest,
            processed_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        )
        citations = [_citation(c, detection.format, source_artifact_id, source_sha256) for c in candidates]
        return ProcessResult(outcome.to_dict(), citations, document, verification, vision_decision=vision_decision)


def _canonical_field(name: str) -> str:
    lowered = name.strip().lower().replace(" ", "_").replace("-", "_")
    return {"price": "amount", "total": "amount", "effectiveprice": "effective_price"}.get(lowered, lowered)


def _citation(candidate: Any, fmt: str, artifact_id: str, sha: str) -> dict[str, Any]:
    locator: MmiSourceLocator | None = candidate.locator
    return {
        "fieldKey": candidate.field_key,
        "rawText": candidate.raw_text,
        "valueState": candidate.value_state,
        "verification": candidate.verification,
        "normalized": candidate.normalized,
        "conditions": list(candidate.conditions),
        "missingReason": candidate.missing_reason,
        "extractionMethod": candidate.extraction_method,
        "recognitionConfidenceRaw": candidate.recognition_confidence_raw,
        "locator": locator.to_dict() if locator is not None else None,
        "source": {"artifactId": artifact_id, "sha256": sha, "format": fmt},
    }


def citation_label(citation: Mapping[str, Any]) -> str:
    """Human display label. Values are data; callers must escape them in HTML."""
    loc = citation.get("locator") or {}
    kind = loc.get("kind")
    if kind == "pdf":
        return f"page {loc.get('page1')}"
    if kind == "sheet":
        return f"{loc.get('sheetName')}!{loc.get('cellA1')}"
    if kind == "csv":
        return f"record {loc.get('record1')}, field {loc.get('field1')}"
    if kind == "office":
        if loc.get("format") == "pptx":
            return f"slide {loc.get('slide1')}"
        return f"paragraph {loc.get('paragraph1')}"
    if kind == "image":
        return "image region"
    if kind == "media_time":
        start_ms = max(0, int(loc.get("startMs") or 0))
        end_ms = max(start_ms, int(loc.get("endMs") or start_ms))
        start_s = start_ms // 1000
        end_s = end_ms // 1000
        return f"[{start_s // 60:02d}:{start_s % 60:02d}-{end_s // 60:02d}:{end_s % 60:02d}]"
    return "document"


def citations_from_outcome(outcome: Mapping[str, Any], *, fmt: str, artifact_id: str, sha: str) -> list[dict[str, Any]]:
    from .contracts import MmiCandidate

    return [_citation(MmiCandidate.from_dict(c), fmt, artifact_id, sha) for c in outcome.get("candidates", [])]
