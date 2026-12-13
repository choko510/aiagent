"""CAMP-G Wave G3 verification tests: R10 (External Vision Fallback) & R11 (Audio/Video Canonical Evidence)."""

from __future__ import annotations

import ast
import hashlib
import io
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from aiagent_api.multimodal_api import build_router
from aiagent_core.evidence import CanonicalEvidenceStore
from aiagent_core.resources import ResourceClassPolicy, ResourceExhaustedError, ResourceGovernor
from aiagent_multimodal.asr.contracts import (
    AsrDecodingMode,
    AsrError,
    AsrErrorCode,
    AsrJobState,
    AsrProviderKind,
    CancellationToken,
    TranscriptionProgress,
    TranscriptionResult,
    TranscriptionSegment,
)
from aiagent_multimodal.audio_video_evidence import (
    AudioVideoEvidenceBridge,
    AudioVideoEvidenceContext,
    VideoKeyframe,
)
from aiagent_multimodal.contracts import MmiRequestV1, MmiSource
from aiagent_multimodal.errors import MmiError
from aiagent_multimodal.limits import MmiLimits
from aiagent_multimodal.pipeline import InProcessParserExecutor, Pipeline
from aiagent_multimodal.vision_fallback import (
    DECISION_ALLOWED,
    DECISION_CONSENT_REQUIRED,
    DECISION_LOCAL_SUFFICIENT,
    DECISION_MODEL_BUDGET,
    DECISION_PROVIDER_UNAVAILABLE,
    DECISION_RETENTION_BLOCKED,
    DECISION_SCOPE_EXCEEDED,
    CropSpec,
    ModelGatewayVisionAdapter,
    RedactedCrop,
    VisionConsent,
    VisionConsentVerifier,
    VisionGatewayResponse,
    VisionProposal,
    VisionProviderAttestation,
    prepare_redacted_crop,
    reanchor_vision_candidate,
)
from fastapi import FastAPI
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

_TEST_TENANT_ID = "01980000-0000-7000-8000-000000000001"
_TEST_USER_ID = "01980000-0000-7000-8000-000000000002"
_TEST_WORKSPACE_ID = "01980000-0000-7000-8000-000000000003"
_TEST_CONSENT_VERIFIER = VisionConsentVerifier(secret="camp-g-test-consent-secret")


def _iso_now(offset_seconds: int = 0) -> str:
    return (datetime.now(UTC) + timedelta(seconds=offset_seconds)).isoformat().replace("+00:00", "Z")


def _issue_signed_consent(
    artifact_id: str,
    *,
    provider_id: str = "gateway-openai",
    consented_retention_policies: tuple[str, ...] = (),
) -> VisionConsent:
    return _TEST_CONSENT_VERIFIER.issue_consent(
        user_id=_TEST_USER_ID,
        tenant_id=_TEST_TENANT_ID,
        workspace_id=_TEST_WORKSPACE_ID,
        artifact_id=artifact_id,
        provider_id=provider_id,
        consented_retention_policies=consented_retention_policies,
    )


def _make_request(
    artifact_id: str,
    *,
    requested_fields: tuple[str, ...] = ("amount",),
    allow_local_ocr: bool = False,
    allow_external_vision: bool = False,
) -> MmiRequestV1:
    return MmiRequestV1(
        source_artifact_id=artifact_id,
        source=MmiSource(kind="user_upload", acquired_at=_iso_now()),
        requested_fields=requested_fields,
        preferred_locale="ja-JP",
        allow_local_ocr=allow_local_ocr,
        allow_external_vision=allow_external_vision,
        idempotency_key=f"idem-{uuid.uuid4().hex}",
        deadline_at=_iso_now(300),
    )


def _make_jpeg_with_exif_and_pii(*, width: int = 200, height: int = 120) -> bytes:
    """Create a JPEG containing bright red PII strip on top-left and EXIF Make/Model/GPS tags."""
    img = Image.new("RGB", (width, height), color=(240, 240, 240))
    draw = ImageDraw.Draw(img)
    # Bright red region in top-left quadrant (PII area to be redacted)
    draw.rectangle([0, 0, width // 2, height // 2], fill=(220, 30, 30))
    # Bright blue region in bottom-right quadrant (non-PII area to remain intact)
    draw.rectangle([width // 2, height // 2, width, height], fill=(20, 60, 220))

    exif = Image.Exif()
    exif[0x010F] = "SecretCameraMake"
    exif[0x0110] = "SecretCameraModel"
    exif[0x8825] = {1: "N", 2: (35.0, 41.0, 0.0), 3: "E", 4: (139.0, 46.0, 0.0)}

    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes(), quality=95)
    return buf.getvalue()


def _make_attested_gateway(
    *,
    calls: list[Any],
    estimated_cost_usd: str = "0.05",
    estimated_tokens: int = 512,
    retention_policy: str = "zero_retention",
    available: bool = True,
    via_model_gateway: bool = True,
    supports_vision: bool = True,
    cost_guard: Any = None,
) -> ModelGatewayVisionAdapter:
    def _attest() -> VisionProviderAttestation:
        return VisionProviderAttestation(
            available=available,
            provider="gateway-openai",
            model="gpt-4o-mini-vision",
            via_model_gateway=via_model_gateway,
            supports_vision=supports_vision,
            retention_policy=retention_policy,
            estimated_cost_usd=estimated_cost_usd,
            estimated_tokens=estimated_tokens,
        )

    def _invoke(
        crops: tuple[RedactedCrop, ...],
        requested_fields: tuple[str, ...],
        attestation: VisionProviderAttestation,
    ) -> VisionGatewayResponse:
        calls.append({"crops": crops, "fields": requested_fields, "attestation": attestation})
        return VisionGatewayResponse(
            proposals=(
                VisionProposal(
                    field_key=requested_fields[0] if requested_fields else "amount",
                    raw_text="¥12,800",
                    normalized={"currency": "JPY", "amount": "12800"},
                    confidence=0.92,
                    crop_id=crops[0].crop_id,
                ),
            ),
            actual_cost_usd=estimated_cost_usd,
            actual_tokens=estimated_tokens,
            attempt_id="gw-attempt-001",
        )

    return ModelGatewayVisionAdapter(
        attest_fn=_attest,
        invoke_fn=_invoke,
        cost_guard=cost_guard,
        consent_verifier=_TEST_CONSENT_VERIFIER,
    )


# =============================================================================
# R10: External Vision Fallback (SPEC-GAP-0069)
# =============================================================================


def test_r10_local_first_makes_zero_external_calls_when_local_sufficient() -> None:
    calls: list[Any] = []
    gw = _make_attested_gateway(calls=calls)
    pipeline = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw)

    csv_bytes = "item,price\napple,¥100\n".encode()
    sha = hashlib.sha256(csv_bytes).hexdigest()
    detection = pipeline.detect(csv_bytes, file_name="price.csv", declared_mime="text/csv")
    req = _make_request("art-csv-1", requested_fields=("amount",), allow_external_vision=True)
    consent = _issue_signed_consent("art-csv-1")

    res = pipeline.process(
        source_artifact_id="art-csv-1",
        source_sha256=sha,
        raw=csv_bytes,
        request=req,
        detection=detection,
        vision_consent=consent,
    )
    assert len(calls) == 0
    assert res.vision_decision is not None
    assert res.vision_decision.code == DECISION_LOCAL_SUFFICIENT
    assert res.vision_decision.invoked is False
    assert res.outcome["candidates"][0]["verification"] == "anchored"


def test_r10_gate1_user_consent_required_fails_closed() -> None:
    calls: list[Any] = []
    gw = _make_attested_gateway(calls=calls)
    pipeline = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw)

    img_bytes = _make_jpeg_with_exif_and_pii()
    sha = hashlib.sha256(img_bytes).hexdigest()
    detection = pipeline.detect(img_bytes, file_name="receipt.jpg", declared_mime="image/jpeg")
    req = _make_request("art-img-1", requested_fields=("amount",), allow_external_vision=True)

    # Missing consent entirely
    res_none = pipeline.process(
        source_artifact_id="art-img-1",
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=detection,
        vision_consent=None,
    )
    assert len(calls) == 0
    assert res_none.vision_decision is not None
    assert res_none.vision_decision.code == DECISION_CONSENT_REQUIRED
    assert DECISION_CONSENT_REQUIRED in res_none.outcome["warningCodes"]

    # Granted=True but missing consent token
    res_blank = pipeline.process(
        source_artifact_id="art-img-1",
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=detection,
        vision_consent=VisionConsent(granted=True, consent_token="   "),
    )
    assert len(calls) == 0
    assert res_blank.vision_decision is not None
    assert res_blank.vision_decision.code == DECISION_CONSENT_REQUIRED


def test_r10_gate2_provider_capability_requires_model_gateway_attestation() -> None:
    img_bytes = _make_jpeg_with_exif_and_pii()
    sha = hashlib.sha256(img_bytes).hexdigest()
    req = _make_request("art-img-2", requested_fields=("amount",), allow_external_vision=True)
    consent = _issue_signed_consent("art-img-2")

    # No gateway wired (default safe local-only)
    pipe_default = Pipeline(MmiLimits(), InProcessParserExecutor())
    det = pipe_default.detect(img_bytes, file_name="receipt.jpg", declared_mime="image/jpeg")
    res_default = pipe_default.process(
        source_artifact_id="art-img-2",
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        vision_consent=consent,
    )
    assert res_default.vision_decision is not None
    assert res_default.vision_decision.code == DECISION_PROVIDER_UNAVAILABLE

    # Direct provider bypass (via_model_gateway=False) is rejected
    calls: list[Any] = []
    gw_direct = _make_attested_gateway(calls=calls, via_model_gateway=False)
    pipe_direct = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw_direct)
    res_direct = pipe_direct.process(
        source_artifact_id="art-img-2",
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        vision_consent=consent,
    )
    assert len(calls) == 0
    assert res_direct.vision_decision is not None
    assert res_direct.vision_decision.code == DECISION_PROVIDER_UNAVAILABLE


def test_r10_gate3_pricing_and_cost_guard_budget_enforced() -> None:
    img_bytes = _make_jpeg_with_exif_and_pii()
    sha = hashlib.sha256(img_bytes).hexdigest()
    req = _make_request("art-img-3", requested_fields=("amount",), allow_external_vision=True)
    consent = _issue_signed_consent("art-img-3")

    # Exceeds $0.20 ceiling
    calls_cost: list[Any] = []
    gw_expensive = _make_attested_gateway(calls=calls_cost, estimated_cost_usd="0.21")
    pipe_expensive = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw_expensive)
    det = pipe_expensive.detect(img_bytes, file_name="receipt.jpg", declared_mime="image/jpeg")
    res_expensive = pipe_expensive.process(
        source_artifact_id="art-img-3",
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        tenant_id=_TEST_TENANT_ID,
        user_id=_TEST_USER_ID,
        workspace_id=_TEST_WORKSPACE_ID,
        vision_consent=consent,
    )
    assert len(calls_cost) == 0
    assert res_expensive.vision_decision is not None
    assert res_expensive.vision_decision.code == DECISION_MODEL_BUDGET

    # Exceeds max_vision_tokens ceiling
    calls_tok: list[Any] = []
    gw_tokens = _make_attested_gateway(calls=calls_tok, estimated_cost_usd="0.05", estimated_tokens=5000)
    pipe_tokens = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw_tokens)
    res_tokens = pipe_tokens.process(
        source_artifact_id="art-img-3",
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        tenant_id=_TEST_TENANT_ID,
        user_id=_TEST_USER_ID,
        workspace_id=_TEST_WORKSPACE_ID,
        vision_consent=consent,
    )
    assert len(calls_tok) == 0
    assert res_tokens.vision_decision is not None
    assert res_tokens.vision_decision.code == DECISION_MODEL_BUDGET

    # ModelGateway Cost Guard rejects dynamically
    calls_guard: list[Any] = []

    def _reject_guard(**_kwargs: Any) -> tuple[bool, str]:
        return False, "tenant daily vision budget exhausted"

    gw_guard = _make_attested_gateway(calls=calls_guard, estimated_cost_usd="0.02", cost_guard=_reject_guard)
    pipe_guard = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw_guard)
    res_guard = pipe_guard.process(
        source_artifact_id="art-img-3",
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        tenant_id=_TEST_TENANT_ID,
        user_id=_TEST_USER_ID,
        workspace_id=_TEST_WORKSPACE_ID,
        vision_consent=consent,
    )
    assert len(calls_guard) == 0
    assert res_guard.vision_decision is not None
    assert res_guard.vision_decision.code == DECISION_MODEL_BUDGET


def test_r10_gate4_data_retention_policy_enforced() -> None:
    img_bytes = _make_jpeg_with_exif_and_pii()
    sha = hashlib.sha256(img_bytes).hexdigest()
    req = _make_request("art-img-4", requested_fields=("amount",), allow_external_vision=True)

    calls: list[Any] = []
    gw = _make_attested_gateway(calls=calls, retention_policy="30d_abuse_logging")
    pipe = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw)
    det = pipe.detect(img_bytes, file_name="receipt.jpg", declared_mime="image/jpeg")

    # Blocked without explicit consent to 30d_abuse_logging
    res_blocked = pipe.process(
        source_artifact_id="art-img-4",
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        tenant_id=_TEST_TENANT_ID,
        user_id=_TEST_USER_ID,
        workspace_id=_TEST_WORKSPACE_ID,
        vision_consent=_issue_signed_consent("art-img-4"),
    )
    assert len(calls) == 0
    assert res_blocked.vision_decision is not None
    assert res_blocked.vision_decision.code == DECISION_RETENTION_BLOCKED

    # Allowed when user explicitly consents to that retention policy
    res_allowed = pipe.process(
        source_artifact_id="art-img-4",
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        tenant_id=_TEST_TENANT_ID,
        user_id=_TEST_USER_ID,
        workspace_id=_TEST_WORKSPACE_ID,
        vision_consent=_issue_signed_consent(
            "art-img-4",
            consented_retention_policies=("30d_abuse_logging",),
        ),
    )
    assert len(calls) == 1
    assert res_allowed.vision_decision is not None
    assert res_allowed.vision_decision.code == DECISION_ALLOWED


def test_r10_gate5_exif_strip_pii_redaction_and_scope_limits() -> None:
    img_bytes = _make_jpeg_with_exif_and_pii(width=200, height=120)
    assert b"SecretCameraMake" in img_bytes
    sha = hashlib.sha256(img_bytes).hexdigest()

    crop = prepare_redacted_crop(
        img_bytes,
        crop_id="crop:pii",
        source_artifact_id="art-pii-1",
        source_sha256=sha,
        normalized_bbox=(0.0, 0.0, 1.0, 1.0),
        redacted_regions=((0.0, 0.0, 0.5, 0.5),),
    )
    # Verify EXIF & GPS completely stripped
    assert b"SecretCameraMake" not in crop.image_bytes
    assert b"SecretCameraModel" not in crop.image_bytes
    with Image.open(io.BytesIO(crop.image_bytes)) as reloaded:
        assert len(reloaded.getexif()) == 0
        assert "exif" not in reloaded.info
        # Top-left redacted PII pixel is black (0, 0, 0)
        assert reloaded.getpixel((20, 20)) == (0, 0, 0)
        # Bottom-right unredacted pixel remains blue-ish (not black)
        r, g, b = reloaded.getpixel((150, 90))
        assert b > 150 and r < 80

    # Verify > 4MP crop fails closed
    huge_img = Image.new("RGB", (2500, 2000), color=(255, 255, 255))
    buf = io.BytesIO()
    huge_img.save(buf, format="PNG")
    huge_bytes = buf.getvalue()
    with pytest.raises(MmiError) as exc_info:
        prepare_redacted_crop(
            huge_bytes,
            crop_id="crop:huge",
            source_artifact_id="art-huge",
            source_sha256=hashlib.sha256(huge_bytes).hexdigest(),
        )
    assert exc_info.value.code == "PIXEL_LIMIT"

    # Verify > 3 crops fails closed with VISION_SCOPE_EXCEEDED
    calls: list[Any] = []
    gw = _make_attested_gateway(calls=calls)
    pipe = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw)
    det = pipe.detect(img_bytes, file_name="receipt.jpg", declared_mime="image/jpeg")
    req = _make_request("art-pii-1", requested_fields=("amount",), allow_external_vision=True)
    four_crops = [CropSpec(crop_id=f"c{i}") for i in range(4)]
    res = pipe.process(
        source_artifact_id="art-pii-1",
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        tenant_id=_TEST_TENANT_ID,
        user_id=_TEST_USER_ID,
        workspace_id=_TEST_WORKSPACE_ID,
        vision_consent=_issue_signed_consent("art-pii-1"),
        vision_crops=four_crops,
    )
    assert len(calls) == 0
    assert res.vision_decision is not None
    assert res.vision_decision.code == DECISION_SCOPE_EXCEEDED


def test_r10_gate6_provenance_and_unverified_until_reanchored() -> None:
    calls: list[Any] = []
    gw = _make_attested_gateway(calls=calls, estimated_cost_usd="0.04", estimated_tokens=400)
    pipe = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw)

    img_bytes = _make_jpeg_with_exif_and_pii()
    sha = hashlib.sha256(img_bytes).hexdigest()
    det = pipe.detect(img_bytes, file_name="receipt.jpg", declared_mime="image/jpeg")
    req = _make_request("art-img-6", requested_fields=("amount",), allow_external_vision=True)

    res = pipe.process(
        source_artifact_id="art-img-6",
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        tenant_id=_TEST_TENANT_ID,
        user_id=_TEST_USER_ID,
        workspace_id=_TEST_WORKSPACE_ID,
        vision_consent=_issue_signed_consent("art-img-6"),
        vision_redaction_boxes=((0.0, 0.0, 0.5, 0.5),),
    )
    assert len(calls) == 1
    sent_crop: RedactedCrop = calls[0]["crops"][0]
    assert sent_crop.exif_stripped is True
    assert sent_crop.redacted is True
    assert b"SecretCameraMake" not in sent_crop.image_bytes

    assert res.vision_decision is not None
    assert res.vision_decision.code == DECISION_ALLOWED
    assert res.outcome["status"] == "partial"  # never complete while unverified!
    assert "EXTERNAL_VISION_UNVERIFIED" in res.outcome["warningCodes"]

    cand_dict = res.outcome["candidates"][0]
    assert cand_dict["extractionMethod"] == "vision"
    assert cand_dict["verification"] == "unverified"
    prov = cand_dict["provenance"]
    assert prov["source"] == "external_vision_gateway"
    assert prov["provider"] == "gateway-openai"
    assert prov["model"] == "gpt-4o-mini-vision"
    assert prov["crop_sha256"] == sent_crop.crop_sha256
    assert prov["redacted"] is True

    # Re-anchoring transitions unverified -> anchored
    from aiagent_multimodal.contracts import MmiCandidate

    reanchored = reanchor_vision_candidate(
        MmiCandidate.from_dict(cand_dict),
        anchor_verified=True,
        reason="independently verified against ledger entry #42",
    )
    assert reanchored.verification == "anchored"
    assert reanchored.provenance["reanchored"] is True


def test_r10_capabilities_endpoint_truthfully_reports_external_vision() -> None:
    scope = SimpleNamespace(
        tenant_id="01980000-0000-7000-8000-000000000001",
        user_id="01980000-0000-7000-8000-000000000002",
        workspace_id="01980000-0000-7000-8000-000000000003",
    )

    # Default: no vision gateway -> externalVision is False with policy metadata
    app_default = FastAPI()
    app_default.include_router(build_router(lambda: None, lambda: scope, allow_inprocess=True, profile="test"))
    with TestClient(app_default) as client:
        caps = client.get("/v1/multimodal/capabilities")
        assert caps.status_code == 200
        body = caps.json()
        assert body["externalVision"] is False
        pol = body["externalVisionPolicy"]
        assert pol["enabled"] is False
        assert pol["reason"] == DECISION_PROVIDER_UNAVAILABLE
        assert pol["requiresExplicitConsent"] is True
        assert pol["requiresModelGateway"] is True
        assert pol["directProviderHttpAllowed"] is False
        assert pol["maxCostUsd"] == "0.20"
        assert pol["maxCrops"] == 3
        assert pol["maxCropPixels"] == 4_000_000

    # With attested gateway in test profile -> externalVision is True
    calls: list[Any] = []
    gw = _make_attested_gateway(calls=calls)
    app_ready = FastAPI()
    app_ready.include_router(
        build_router(lambda: None, lambda: scope, allow_inprocess=True, profile="test", vision_gateway=gw)
    )
    with TestClient(app_ready) as client:
        caps = client.get("/v1/multimodal/capabilities")
        assert caps.status_code == 200
        body = caps.json()
        assert body["externalVision"] is True
        pol = body["externalVisionPolicy"]
        assert pol["enabled"] is True
        assert pol["provider"] == "gateway-openai"
        assert pol["model"] == "gpt-4o-mini-vision"

    # Production profile stays False
    app_prod = FastAPI()
    app_prod.include_router(build_router(lambda: None, lambda: scope, profile="production", vision_gateway=gw))
    with TestClient(app_prod) as client:
        caps = client.get("/v1/multimodal/capabilities")
        assert caps.status_code == 200
        assert caps.json()["externalVision"] is False
        assert caps.json()["externalVisionPolicy"]["enabled"] is False


# =============================================================================
# R11: Audio / Video Regression & Canonical Evidence Integration
# =============================================================================


def test_r11_low_memory_profile_no_numpy_or_onnxruntime_imports() -> None:
    module_path = (
        Path(__file__).resolve().parents[1]
        / "packages"
        / "multimodal"
        / "src"
        / "aiagent_multimodal"
        / "audio_video_evidence.py"
    )
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert "numpy" not in imported
    assert "onnxruntime" not in imported


def test_r11_kanaria_transcript_and_video_keyframes_ingested_into_canonical_evidence_store() -> None:
    store = CanonicalEvidenceStore()
    bridge = AudioVideoEvidenceBridge(store)

    tenant = str(uuid.uuid4())
    owner = str(uuid.uuid4())
    workspace = str(uuid.uuid4())
    media_sha = hashlib.sha256(b"fake-video-bytes").hexdigest()
    frame0_sha = hashlib.sha256(b"keyframe-0-png").hexdigest()
    frame1_sha = hashlib.sha256(b"keyframe-1-png").hexdigest()

    ctx = AudioVideoEvidenceContext(
        tenant_id=tenant,
        owner_id=owner,
        workspace_id=workspace,
        source_artifact_id="art-av-001",
        source_sha256=media_sha,
        job_id="asr-job-101",
    )

    transcription = TranscriptionResult(
        text="本日の売上は120万円です。次四半期の計画を確認します。",
        language="ja",
        provider_id="kanaria",
        provider_kind=AsrProviderKind.LOCAL,
        model_id="kanaria-v1-int8",
        duration_seconds=12.5,
        processing_seconds=1.1,
        decoding_mode=AsrDecodingMode.GREEDY,
        segments=(
            TranscriptionSegment(
                text="本日の売上は120万円です。",
                start_seconds=0.0,
                end_seconds=5.2,
                confidence=0.94,
                speaker="speaker_0",
            ),
            TranscriptionSegment(
                text="次四半期の計画を確認します。",
                start_seconds=5.5,
                end_seconds=12.5,
                confidence=0.89,
                speaker="speaker_1",
            ),
        ),
    )
    keyframes = (
        VideoKeyframe(
            timestamp_ms=1000,
            frame_index=0,
            sha256=frame0_sha,
            caption_or_ocr="Slide 1: Q3 Revenue ¥1,200,000",
            confidence=0.88,
            width_px=1280,
            height_px=720,
        ),
        VideoKeyframe(
            timestamp_ms=6000,
            frame_index=1,
            sha256=frame1_sha,
            caption_or_ocr="Slide 2: Q4 Roadmap",
            confidence=0.85,
            width_px=1280,
            height_px=720,
        ),
    )

    progress_events: list[TranscriptionProgress] = []
    batch = bridge.ingest(
        ctx,
        transcription=transcription,
        keyframes=keyframes,
        progress_callback=progress_events.append,
    )

    assert len(batch.transcript_observations) == 2
    assert len(batch.keyframe_observations) == 2
    assert len(batch.all_evidence) == 4
    assert progress_events[-1].state is AsrJobState.COMPLETED

    # Verify CanonicalEvidenceStore contents & explicit observation_type separation
    all_obs = store.list_observations_by_artifact(tenant, "art-av-001", owner_id=owner)
    assert len(all_obs) == 4
    audio_obs = [o for o in all_obs if o.observation_type == "audio_transcript"]
    video_obs = [o for o in all_obs if o.observation_type == "video_keyframe"]
    assert len(audio_obs) == 2
    assert len(video_obs) == 2

    first_audio = audio_obs[0]
    assert first_audio.source_artifact_kind == "audio_video"
    assert first_audio.payload_json["timestamp_ms"] == 0
    assert first_audio.payload_json["end_ms"] == 5200
    assert first_audio.payload_json["segment_id"] == "seg_0001"
    assert first_audio.payload_json["speaker"] == "speaker_0"
    assert first_audio.payload_json["asr_engine"] == "kanaria"
    assert first_audio.payload_json["language"] == "ja"

    first_kf = video_obs[0]
    assert first_kf.source_artifact_kind == "audio_video"
    assert first_kf.payload_json["timestamp_ms"] == 1000
    assert first_kf.payload_json["frame_index"] == 0
    assert first_kf.payload_json["sha256"] == frame0_sha
    assert first_kf.payload_json["caption_or_ocr"] == "Slide 1: Q3 Revenue ¥1,200,000"

    all_ev = store.query_evidence_by_artifact(tenant, "art-av-001", owner_id=owner)
    assert len(all_ev) == 4
    assert all(e.verification_status == "unverified" for e in all_ev)


def test_r11_preserves_cancellation_resource_governor_and_idempotent_worker_recovery() -> None:
    store = CanonicalEvidenceStore()
    base_profile = ResourceGovernor().profile
    tight_limits = dict(base_profile.class_limits)
    tight_limits["parser"] = ResourceClassPolicy(max_concurrency=1, max_per_owner=1, max_queue_depth=4, deadline_s=15.0)
    governor = ResourceGovernor(profile=replace(base_profile, class_limits=tight_limits))
    bridge = AudioVideoEvidenceBridge(store, resource_governor=governor)

    tenant = str(uuid.uuid4())
    owner = str(uuid.uuid4())
    workspace = str(uuid.uuid4())
    media_sha = hashlib.sha256(b"recovery-audio").hexdigest()
    ctx = AudioVideoEvidenceContext(
        tenant_id=tenant,
        owner_id=owner,
        workspace_id=workspace,
        source_artifact_id="art-av-rec",
        source_sha256=media_sha,
        job_id="asr-job-rec",
        recovery_epoch=0,
    )
    transcription = TranscriptionResult(
        text="テスト発話",
        language="ja",
        provider_id="kanaria",
        provider_kind=AsrProviderKind.LOCAL,
        model_id="kanaria-v1-int8",
        duration_seconds=2.0,
        processing_seconds=0.2,
        decoding_mode=AsrDecodingMode.GREEDY,
        segments=(TranscriptionSegment(text="テスト発話", start_seconds=0.0, end_seconds=2.0, confidence=0.91),),
    )

    # 1. Cooperative cancellation fails closed
    token = CancellationToken()
    token.cancel("user requested cancel")
    with pytest.raises(AsrError) as exc_info:
        bridge.ingest(ctx, transcription=transcription, cancellation_token=token)
    assert exc_info.value.code is AsrErrorCode.CANCELLED
    assert store.list_observations_by_artifact(tenant, "art-av-rec") == []

    # 2. ResourceGovernor exhaustion fails closed when pool is saturated
    held = governor.admit("parser", owner_key="other:user", task_id="t0", run_id="r0", lease_epoch=0)
    try:
        with pytest.raises(ResourceExhaustedError):
            bridge.ingest(ctx, transcription=transcription)
    finally:
        governor.release(held, run_id="r0", lease_epoch=0)

    # 3. Worker recovery replay (epoch 0 then epoch 1) is idempotent with zero duplicates
    b0 = bridge.ingest(ctx, transcription=transcription)
    ctx_retry = AudioVideoEvidenceContext(
        tenant_id=tenant,
        owner_id=owner,
        workspace_id=workspace,
        source_artifact_id="art-av-rec",
        source_sha256=media_sha,
        job_id="asr-job-rec",
        recovery_epoch=1,
    )
    b1 = bridge.ingest(ctx_retry, transcription=transcription)
    assert b0.transcript_observations[0].observation_id == b1.transcript_observations[0].observation_id
    assert len(store.list_observations_by_artifact(tenant, "art-av-rec")) == 1
    assert len(store.query_evidence_by_artifact(tenant, "art-av-rec")) == 1
    # Verify governor lease was released cleanly
    post = governor.admit("parser", owner_key="check:user", task_id="t1", run_id="r1", lease_epoch=0)
    governor.release(post, run_id="r1", lease_epoch=0)
