"""CAMP-G R16-02 (External Vision Product Wiring), R16-03 (Canonical Evidence Atomicity & Recovery),
and R16-04 (Evidence Authority, Immutability & Lifecycle) comprehensive verification suite.
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import io
import json
import threading
import uuid
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from aiagent_api.multimodal_api import build_router
from aiagent_core.evidence import (
    PROJECTION_STATES,
    CanonicalEvidenceStore,
    CanonicalEvidenceV1,
    CanonicalObservationV1,
    CanonicalProjectionStateV1,
    EvidenceAuthorityError,
    EvidenceAuthorityScope,
    EvidenceConfigurationError,
    EvidenceImmutabilityError,
)
from aiagent_multimodal.blobstore import QuarantineBlobStore
from aiagent_multimodal.contracts import MmiCandidate, MmiRequestV1, MmiSource
from aiagent_multimodal.errors import MmiError
from aiagent_multimodal.limits import MmiLimits
from aiagent_multimodal.pipeline import InProcessParserExecutor, Pipeline
from aiagent_multimodal.service import (
    MultimodalService,
)
from aiagent_multimodal.store import InMemoryStore, Principal
from aiagent_multimodal.vision_fallback import (
    DECISION_ALLOWED,
    DECISION_LOCAL_SUFFICIENT,
    DECISION_MODEL_BUDGET,
    DECISION_PROVIDER_UNAVAILABLE,
    DECISION_RETENTION_BLOCKED,
    DECISION_SCOPE_EXCEEDED,
    AtomicVisionCostGuard,
    CropSpec,
    ModelGatewayVisionAdapter,
    RedactedCrop,
    VisionConsent,
    VisionConsentRevocationRegistry,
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


def _iso_now(offset_seconds: int = 0) -> str:
    return (datetime.now(UTC) + timedelta(seconds=offset_seconds)).isoformat().replace("+00:00", "Z")


def _principal() -> Principal:
    return Principal(
        tenant_id=str(uuid.uuid4()),
        owner_user_id=str(uuid.uuid4()),
        workspace_id=str(uuid.uuid4()),
    )


def _make_jpeg_with_exif_and_gps(*, width: int = 200, height: int = 120) -> bytes:
    img = Image.new("RGB", (width, height), color=(240, 240, 240))
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, width // 2, height // 2], fill=(220, 30, 30))
    draw.rectangle([width // 2, height // 2, width, height], fill=(20, 60, 220))
    exif = Image.Exif()
    exif[0x010F] = "TopSecretCameraMake"
    exif[0x0110] = "TopSecretCameraModel"
    exif[0x8825] = {1: "N", 2: (35.0, 41.0, 0.0), 3: "E", 4: (139.0, 46.0, 0.0)}
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif.tobytes(), quality=95)
    return buf.getvalue()


def _upload_admit(
    service: MultimodalService,
    principal: Principal,
    *,
    filename: str,
    media_type: str,
    raw: bytes,
) -> dict[str, Any]:
    sha = hashlib.sha256(raw).hexdigest()
    up = service.begin_upload(
        principal,
        original_filename=filename,
        declared_media_type=media_type,
        expected_bytes=len(raw),
        content_sha256=sha,
        idempotency_key=f"idem-{uuid.uuid4().hex}",
    )
    service.put_chunk(principal, up["uploadId"], 0, raw, sha)
    return service.complete_upload(principal, up["uploadId"])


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


# =============================================================================
# R16-02: External Vision Product Wiring
# =============================================================================


def test_r16_02_vision_consent_rejects_arbitrary_forged_expired_revoked_and_mismatched_tokens() -> None:
    registry = VisionConsentRevocationRegistry()
    verifier = VisionConsentVerifier(secret="r16-test-consent-secret", revocation_registry=registry)
    p = _principal()
    artifact_id = "art-consent-1"
    provider_id = "gateway-openai"

    # Arbitrary non-empty strings MUST NEVER be accepted
    for bogus in ("consent-tok-1", "anything", "v1.notbase64.notsig", "   ", "v1.e30.AAAA"):
        c = VisionConsent(granted=True, consent_token=bogus)
        assert c.is_valid is False
        ok, _ = verifier.verify(
            c,
            expected_user_id=p.owner_user_id,
            expected_tenant_id=p.tenant_id,
            expected_workspace_id=p.workspace_id,
            expected_artifact_id=artifact_id,
            expected_provider_id=provider_id,
        )
        assert ok is False

    # Valid signed consent passes
    valid = verifier.issue_consent(
        user_id=p.owner_user_id,
        tenant_id=p.tenant_id,
        workspace_id=p.workspace_id,
        artifact_id=artifact_id,
        provider_id=provider_id,
    )
    assert valid.is_valid is True
    ok, reason = verifier.verify(
        valid,
        expected_user_id=p.owner_user_id,
        expected_tenant_id=p.tenant_id,
        expected_workspace_id=p.workspace_id,
        expected_artifact_id=artifact_id,
        expected_provider_id=provider_id,
    )
    assert ok is True, reason

    # Forged signature (signed with different secret) rejected
    other_verifier = VisionConsentVerifier(secret="attacker-secret", revocation_registry=registry)
    forged = other_verifier.issue_consent(
        user_id=p.owner_user_id,
        tenant_id=p.tenant_id,
        workspace_id=p.workspace_id,
        artifact_id=artifact_id,
        provider_id=provider_id,
    )
    ok_forged, msg_forged = verifier.verify(
        forged,
        expected_user_id=p.owner_user_id,
        expected_tenant_id=p.tenant_id,
        expected_workspace_id=p.workspace_id,
        expected_artifact_id=artifact_id,
        expected_provider_id=provider_id,
    )
    assert ok_forged is False
    assert "signature" in msg_forged

    # Expired token rejected
    expired = verifier.issue_consent(
        user_id=p.owner_user_id,
        tenant_id=p.tenant_id,
        workspace_id=p.workspace_id,
        artifact_id=artifact_id,
        provider_id=provider_id,
        expires_at=_iso_now(-10),
    )
    assert expired.is_valid is False
    ok_exp, msg_exp = verifier.verify(
        expired,
        expected_user_id=p.owner_user_id,
        expected_tenant_id=p.tenant_id,
        expected_workspace_id=p.workspace_id,
        expected_artifact_id=artifact_id,
        expected_provider_id=provider_id,
    )
    assert ok_exp is False
    assert "expired" in msg_exp

    # Mismatched user/tenant/workspace/artifact/provider/scope each rejected
    mismatches = [
        {"expected_user_id": str(uuid.uuid4())},
        {"expected_tenant_id": str(uuid.uuid4())},
        {"expected_workspace_id": str(uuid.uuid4())},
        {"expected_artifact_id": "art-other"},
        {"expected_provider_id": "other-provider"},
        {"expected_scope": "different_scope"},
    ]
    for override in mismatches:
        kwargs = {
            "expected_user_id": p.owner_user_id,
            "expected_tenant_id": p.tenant_id,
            "expected_workspace_id": p.workspace_id,
            "expected_artifact_id": artifact_id,
            "expected_provider_id": provider_id,
            "expected_scope": "external_vision",
            **override,
        }
        ok_m, _ = verifier.verify(valid, **kwargs)
        assert ok_m is False, f"expected mismatch failure for {override}"

    # Revoked token rejected
    verifier.revoke(consent_id=valid.consent_id, reason="user_cancelled")
    ok_rev, msg_rev = verifier.verify(
        valid,
        expected_user_id=p.owner_user_id,
        expected_tenant_id=p.tenant_id,
        expected_workspace_id=p.workspace_id,
        expected_artifact_id=artifact_id,
        expected_provider_id=provider_id,
    )
    assert ok_rev is False
    assert "revoked" in msg_rev


def test_r16_02_provider_authorization_capability_pricing_and_retention_gates() -> None:
    verifier = VisionConsentVerifier(secret="r16-gates-secret", revocation_registry=VisionConsentRevocationRegistry())
    p = _principal()
    img_bytes = _make_jpeg_with_exif_and_gps()
    sha = hashlib.sha256(img_bytes).hexdigest()
    art_id = "art-gates-1"
    req = _make_request(art_id, requested_fields=("amount",), allow_external_vision=True)

    def _run_with(att: VisionProviderAttestation, consent: VisionConsent) -> tuple[Any, int]:
        calls: list[Any] = []
        gw = ModelGatewayVisionAdapter(
            attest_fn=lambda: att,
            invoke_fn=lambda crops, fields, a: (
                calls.append(crops),
                VisionGatewayResponse(
                    proposals=(VisionProposal(field_key="amount", raw_text="¥500", normalized={"amount": "500"}),),
                    actual_cost_usd="0.03",
                    actual_tokens=120,
                ),
            )[1],
            consent_verifier=verifier,
        )
        pipe = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw)
        det = pipe.detect(img_bytes, file_name="r.jpg", declared_mime="image/jpeg")
        res = pipe.process(
            source_artifact_id=art_id,
            source_sha256=sha,
            raw=img_bytes,
            request=req,
            detection=det,
            tenant_id=p.tenant_id,
            user_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            vision_consent=consent,
        )
        return res, len(calls)

    consent_zero = verifier.issue_consent(
        user_id=p.owner_user_id,
        tenant_id=p.tenant_id,
        workspace_id=p.workspace_id,
        artifact_id=art_id,
        provider_id="gw-prov",
    )

    # Unauthorized provider -> blocked
    res_unauth, n = _run_with(
        VisionProviderAttestation(
            available=True,
            authorized=False,
            provider="gw-prov",
            model="v1",
            retention_policy="zero_retention",
            estimated_cost_usd="0.03",
            estimated_tokens=100,
        ),
        consent_zero,
    )
    assert n == 0 and res_unauth.vision_decision.code == DECISION_PROVIDER_UNAVAILABLE

    # Unconsented retention policy -> blocked even if dataclass field is tampered outside signed token!
    tampered_consent = replace(consent_zero, consented_retention_policies=("30d_logging",))
    res_ret, n = _run_with(
        VisionProviderAttestation(
            available=True,
            authorized=True,
            provider="gw-prov",
            model="v1",
            retention_policy="30d_logging",
            estimated_cost_usd="0.03",
            estimated_tokens=100,
        ),
        tampered_consent,
    )
    assert n == 0 and res_ret.vision_decision.code == DECISION_RETENTION_BLOCKED

    # Signed consent explicitly covering 30d_logging -> allowed
    consent_30d = verifier.issue_consent(
        user_id=p.owner_user_id,
        tenant_id=p.tenant_id,
        workspace_id=p.workspace_id,
        artifact_id=art_id,
        provider_id="gw-prov",
        consented_retention_policies=("30d_logging",),
    )
    res_ok, n = _run_with(
        VisionProviderAttestation(
            available=True,
            authorized=True,
            provider="gw-prov",
            model="v1",
            retention_policy="30d_logging",
            estimated_cost_usd="0.03",
            estimated_tokens=100,
        ),
        consent_30d,
    )
    assert n == 1 and res_ok.vision_decision.code == DECISION_ALLOWED


def test_r16_02_exif_gps_stripped_and_pii_redaction_residual_risk_disclosed() -> None:
    img_bytes = _make_jpeg_with_exif_and_gps()
    assert b"TopSecretCameraMake" in img_bytes
    sha = hashlib.sha256(img_bytes).hexdigest()

    # With redaction boxes
    crop_redacted = prepare_redacted_crop(
        img_bytes,
        crop_id="crop:1",
        source_artifact_id="art-exif-1",
        source_sha256=sha,
        redacted_regions=((0.0, 0.0, 0.5, 0.5),),
    )
    assert b"TopSecretCameraMake" not in crop_redacted.image_bytes
    assert b"TopSecretCameraModel" not in crop_redacted.image_bytes
    with Image.open(io.BytesIO(crop_redacted.image_bytes)) as reloaded:
        assert len(reloaded.getexif()) == 0
        assert "exif" not in reloaded.info
        assert reloaded.getpixel((10, 10)) == (0, 0, 0)
    assert crop_redacted.exif_stripped is True
    assert crop_redacted.redacted is True
    assert crop_redacted.redaction_scope == "user_specified_boxes"
    assert crop_redacted.residual_pii_risk_disclosed is True
    assert crop_redacted.pii_fully_removed is False

    # With EMPTY redaction boxes: NEVER mark PII as removed!
    crop_empty = prepare_redacted_crop(
        img_bytes,
        crop_id="crop:empty",
        source_artifact_id="art-exif-1",
        source_sha256=sha,
        redacted_regions=(),
    )
    assert b"TopSecretCameraMake" not in crop_empty.image_bytes
    assert crop_empty.exif_stripped is True
    assert crop_empty.redacted is False
    assert crop_empty.redaction_scope == "none_applied"
    assert crop_empty.residual_pii_risk_disclosed is True
    assert crop_empty.pii_fully_removed is False

    # Invariant: cannot construct RedactedCrop claiming pii_fully_removed=True or redacted=True with no boxes
    with pytest.raises(ValueError, match="pii_fully_removed"):
        RedactedCrop(
            crop_id="bad",
            image_bytes=crop_empty.image_bytes,
            width_px=crop_empty.width_px,
            height_px=crop_empty.height_px,
            crop_sha256=crop_empty.crop_sha256,
            source_artifact_id="art-exif-1",
            source_sha256=sha,
            pii_fully_removed=True,
        )
    with pytest.raises(ValueError, match="redacted_regions is empty"):
        RedactedCrop(
            crop_id="bad2",
            image_bytes=crop_empty.image_bytes,
            width_px=crop_empty.width_px,
            height_px=crop_empty.height_px,
            crop_sha256=crop_empty.crop_sha256,
            source_artifact_id="art-exif-1",
            source_sha256=sha,
            redacted=True,
            redacted_regions=(),
        )


def test_r16_02_atomic_cost_guard_hard_cap_max_crops_and_retry_safety() -> None:
    guard = AtomicVisionCostGuard(max_total_usd=Decimal("0.20"))
    verifier = VisionConsentVerifier(secret="r16-budget-secret", revocation_registry=VisionConsentRevocationRegistry())
    p = _principal()
    art_id = "art-budget-1"
    img_bytes = _make_jpeg_with_exif_and_gps()
    sha = hashlib.sha256(img_bytes).hexdigest()

    calls = 0

    def _invoke(crops: Any, fields: Any, att: Any) -> VisionGatewayResponse:
        nonlocal calls
        calls += 1
        return VisionGatewayResponse(
            proposals=(VisionProposal(field_key="amount", raw_text="¥100", normalized={"amount": "100"}),),
            actual_cost_usd="0.08",
            actual_tokens=200,
        )

    gw = ModelGatewayVisionAdapter(
        attest_fn=lambda: VisionProviderAttestation(
            available=True,
            authorized=True,
            provider="gw-prov",
            model="v1",
            retention_policy="zero_retention",
            estimated_cost_usd="0.08",
            estimated_tokens=200,
        ),
        invoke_fn=_invoke,
        atomic_cost_guard=guard,
        consent_verifier=verifier,
    )
    pipe = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw)
    det = pipe.detect(img_bytes, file_name="b.jpg", declared_mime="image/jpeg")
    req = _make_request(art_id, requested_fields=("amount",), allow_external_vision=True)
    consent = verifier.issue_consent(
        user_id=p.owner_user_id,
        tenant_id=p.tenant_id,
        workspace_id=p.workspace_id,
        artifact_id=art_id,
        provider_id="gw-prov",
    )

    # > 3 crops rejected before spending any budget
    res_4 = pipe.process(
        source_artifact_id=art_id,
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        tenant_id=p.tenant_id,
        user_id=p.owner_user_id,
        workspace_id=p.workspace_id,
        vision_consent=consent,
        vision_crops=[CropSpec(crop_id=f"c{i}") for i in range(4)],
    )
    assert res_4.vision_decision is not None and res_4.vision_decision.code == DECISION_SCOPE_EXCEEDED
    assert calls == 0

    # Attempt 1 ($0.08) -> ok (total $0.08)
    r1 = pipe.process(
        source_artifact_id=art_id,
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        tenant_id=p.tenant_id,
        user_id=p.owner_user_id,
        workspace_id=p.workspace_id,
        vision_consent=consent,
        vision_budget_key="bkey-1",
        vision_attempt_key="att-1",
    )
    assert r1.vision_decision is not None and r1.vision_decision.code == DECISION_ALLOWED

    # Attempt 2 ($0.08) -> ok (total $0.16)
    r2 = pipe.process(
        source_artifact_id=art_id,
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        tenant_id=p.tenant_id,
        user_id=p.owner_user_id,
        workspace_id=p.workspace_id,
        vision_consent=consent,
        vision_budget_key="bkey-1",
        vision_attempt_key="att-2",
    )
    assert r2.vision_decision is not None and r2.vision_decision.code == DECISION_ALLOWED

    # Attempt 3 ($0.08 -> would be $0.24 > $0.20) -> BLOCKED atomically!
    r3 = pipe.process(
        source_artifact_id=art_id,
        source_sha256=sha,
        raw=img_bytes,
        request=req,
        detection=det,
        tenant_id=p.tenant_id,
        user_id=p.owner_user_id,
        workspace_id=p.workspace_id,
        vision_consent=consent,
        vision_budget_key="bkey-1",
        vision_attempt_key="att-3",
    )
    assert r3.vision_decision is not None and r3.vision_decision.code == DECISION_MODEL_BUDGET
    assert calls == 2
    assert guard.total_reserved_or_spent("bkey-1") == Decimal("0.16")


def test_r16_02_e2e_real_http_model_gateway_server_to_canonical_evidence(tmp_path: Path) -> None:
    """Full E2E: Real local ThreadingHTTPServer Model Gateway -> ModelGatewayVisionAdapter ->
    Pipeline -> MultimodalService -> CanonicalEvidenceStore.
    """
    received_payloads: list[dict[str, Any]] = []

    class _GatewayHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            if self.path == "/v1/vision/attest":
                body = json.dumps(
                    {
                        "available": True,
                        "authorized": True,
                        "viaModelGateway": True,
                        "supportsVision": True,
                        "provider": "local-gateway-vision",
                        "model": "vision-v1",
                        "retentionPolicy": "zero_retention",
                        "estimatedCostUsd": "0.04",
                        "estimatedTokens": 350,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            if self.path == "/v1/vision/invoke":
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length)
                payload = json.loads(raw_body.decode("utf-8"))
                received_payloads.append(payload)
                crop_id = payload["crops"][0]["cropId"]
                resp = json.dumps(
                    {
                        "proposals": [
                            {
                                "fieldKey": "amount",
                                "rawText": "¥24,500",
                                "normalized": {"amount": "24500", "currency": "JPY"},
                                "confidence": 0.94,
                                "cropId": crop_id,
                            }
                        ],
                        "actualCostUsd": "0.04",
                        "actualTokens": 340,
                        "attemptId": "http-gw-attempt-99",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return
            self.send_response(404)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _GatewayHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        verifier = VisionConsentVerifier(
            secret="r16-e2e-http-secret", revocation_registry=VisionConsentRevocationRegistry()
        )
        evidence_store = CanonicalEvidenceStore(profile="test")
        service = MultimodalService(
            store=InMemoryStore(),
            blobs=QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=10 * 1024 * 1024),
            executor=InProcessParserExecutor(),
            evidence_store=evidence_store,
            vision_gateway_url=f"http://127.0.0.1:{port}",
            vision_consent_verifier=verifier,
        )
        p = _principal()

        # 1. Local-sufficient CSV makes ZERO external HTTP calls
        csv_bytes = "item,price\napple,¥100\n".encode()
        art_csv = _upload_admit(service, p, filename="price.csv", media_type="text/csv", raw=csv_bytes)
        consent_csv = verifier.issue_consent(
            user_id=p.owner_user_id,
            tenant_id=p.tenant_id,
            workspace_id=p.workspace_id,
            artifact_id=art_csv["artifactId"],
            provider_id="local-gateway-vision",
        )
        csv_job = service.start_parse(
            p,
            art_csv["artifactId"],
            request=_make_request(art_csv["artifactId"], allow_external_vision=True),
            idempotency_key="csv-e2e",
        )
        service.run_job(p, csv_job.id, vision_consent=consent_csv)
        assert len(received_payloads) == 0
        csv_view = service.get_job(p, csv_job.id)
        assert csv_view["outcome"]["visionDecision"]["code"] == DECISION_LOCAL_SUFFICIENT

        # 2. Image requiring external vision calls real HTTP gateway & projects unverified canonical evidence
        jpg_bytes = _make_jpeg_with_exif_and_gps()
        art_img = _upload_admit(service, p, filename="receipt.jpg", media_type="image/jpeg", raw=jpg_bytes)
        consent_img = verifier.issue_consent(
            user_id=p.owner_user_id,
            tenant_id=p.tenant_id,
            workspace_id=p.workspace_id,
            artifact_id=art_img["artifactId"],
            provider_id="local-gateway-vision",
        )
        img_job = service.start_parse(
            p,
            art_img["artifactId"],
            request=_make_request(art_img["artifactId"], allow_external_vision=True),
            idempotency_key="img-e2e",
        )
        service.run_job(
            p,
            img_job.id,
            vision_consent=consent_img,
            vision_redaction_boxes=((0.0, 0.0, 0.5, 0.5),),
        )
        assert len(received_payloads) == 1
        sent_crop_json = received_payloads[0]["crops"][0]
        sent_png = base64.b64decode(sent_crop_json["imageBase64"])
        assert b"TopSecretCameraMake" not in sent_png
        assert sent_crop_json["exifStripped"] is True
        assert sent_crop_json["redacted"] is True
        assert sent_crop_json["redactionScope"] == "user_specified_boxes"
        assert sent_crop_json["residualPiiRiskDisclosed"] is True
        assert sent_crop_json["piiFullyRemoved"] is False

        job_view = service.get_job(p, img_job.id)
        assert job_view["finalized"] is True
        assert job_view["projectionState"] == "completed"
        assert job_view["outcome"]["visionDecision"]["code"] == DECISION_ALLOWED
        cand = job_view["outcome"]["candidates"][0]
        assert cand["extractionMethod"] == "vision"
        assert cand["verification"] == "unverified"
        assert cand["provenance"]["residual_pii_risk_disclosed"] is True
        assert cand["provenance"]["pii_fully_removed"] is False

        # Canonical evidence MUST remain unverified (never auto-promoted!)
        ev_list = evidence_store.query_evidence_by_artifact(
            p.tenant_id,
            art_img["artifactId"],
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
        )
        assert len(ev_list) == 1
        assert ev_list[0].verification_status == "unverified"
        assert ev_list[0].claim_key == "amount"
        assert ev_list[0].provenance_json["gatewayAttemptId"] == "http-gw-attempt-99"

        # Independent re-anchoring transitions unverified -> anchored
        reanchored = reanchor_vision_candidate(
            MmiCandidate.from_dict(cand),
            anchor_verified=True,
            reason="cross-checked against invoice PDF",
            verifier_authority="result_verifier",
        )
        assert reanchored.verification == "anchored"
        assert reanchored.provenance["verifierAuthority"] == "result_verifier"
    finally:
        server.shutdown()
        server.server_close()


def test_r16_02_api_router_wires_vision_gateway_and_propagates_consent(tmp_path: Path, monkeypatch: Any) -> None:
    """Verify multimodal_api.py wires vision_gateway -> MultimodalService and propagates allowExternalVision + consent."""
    import aiagent_api.multimodal_api as mmi_api

    mem_store = InMemoryStore()
    monkeypatch.setattr(mmi_api, "PostgresStore", lambda _db: mem_store)

    verifier = VisionConsentVerifier(secret="r16-api-secret", revocation_registry=VisionConsentRevocationRegistry())
    invocations: list[Any] = []
    gw = ModelGatewayVisionAdapter(
        attest_fn=lambda: VisionProviderAttestation(
            available=True,
            authorized=True,
            provider="api-gw-vision",
            model="vision-v2",
            retention_policy="zero_retention",
            estimated_cost_usd="0.05",
            estimated_tokens=300,
        ),
        invoke_fn=lambda crops, fields, att: (
            invocations.append(crops),
            VisionGatewayResponse(
                proposals=(
                    VisionProposal(
                        field_key="amount",
                        raw_text="¥9,900",
                        normalized={"amount": "9900", "currency": "JPY"},
                        confidence=0.91,
                        crop_id=crops[0].crop_id,
                    ),
                ),
                actual_cost_usd="0.05",
                actual_tokens=290,
                attempt_id="api-att-1",
            ),
        )[1],
        consent_verifier=verifier,
    )
    p = _principal()
    scope = SimpleNamespace(tenant_id=p.tenant_id, user_id=p.owner_user_id, workspace_id=p.workspace_id)
    app = FastAPI()
    app.include_router(
        build_router(
            lambda: None,
            lambda: scope,
            blob_root=tmp_path / "api-blobs",
            executor=InProcessParserExecutor(),
            profile="test",
            vision_gateway=gw,
        )
    )

    jpg = _make_jpeg_with_exif_and_gps()
    digest = hashlib.sha256(jpg).hexdigest()
    with TestClient(app) as client:
        up = client.post(
            "/v1/multimodal/uploads",
            json={
                "fileName": "scan.jpg",
                "declaredMediaType": "image/jpeg",
                "byteLength": len(jpg),
                "sha256": digest,
                "idempotencyKey": "api-up-1",
            },
        )
        assert up.status_code == 201
        upload_id = up.json()["uploadId"]
        assert client.put(f"/v1/multimodal/uploads/{upload_id}/chunks/0", content=jpg).status_code == 200
        art = client.post(f"/v1/multimodal/uploads/{upload_id}/complete").json()
        art_id = art["artifactId"]

        # Unconsented default -> allowExternalVision=False -> zero calls
        j_default = client.post(
            f"/v1/multimodal/artifacts/{art_id}/jobs",
            json={"requestedFields": ["amount"], "idempotencyKey": "api-job-default"},
        )
        assert j_default.status_code == 202
        r_default = client.post(f"/v1/multimodal/jobs/{j_default.json()['jobId']}/run")
        assert r_default.status_code == 200
        assert len(invocations) == 0

        # Consented route -> propagates consent + redaction boxes -> succeeds via ModelGateway!
        signed = verifier.issue_consent(
            user_id=p.owner_user_id,
            tenant_id=p.tenant_id,
            workspace_id=p.workspace_id,
            artifact_id=art_id,
            provider_id="api-gw-vision",
        )
        j_vis = client.post(
            f"/v1/multimodal/artifacts/{art_id}/jobs",
            json={
                "requestedFields": ["amount"],
                "allowExternalVision": True,
                "idempotencyKey": "api-job-vision",
                "visionConsent": {
                    "granted": True,
                    "consentToken": signed.consent_token,
                    "providerId": "api-gw-vision",
                },
                "visionRedactionBoxes": [[0.0, 0.0, 0.5, 0.5]],
            },
        )
        assert j_vis.status_code == 202
        r_vis = client.post(f"/v1/multimodal/jobs/{j_vis.json()['jobId']}/run")
        assert r_vis.status_code == 200
        body = r_vis.json()
        assert len(invocations) == 1
        assert body["outcome"]["visionDecision"]["code"] == DECISION_ALLOWED
        assert body["outcome"]["candidates"][0]["verification"] == "unverified"
        assert body["finalized"] is True
        assert body["projectionState"] == "completed"


# =============================================================================
# R16-03: Canonical Evidence Atomicity & Recovery
# =============================================================================


class _TransactionalMockPG:
    """In-memory transactional PG double verifying true same-TX commit and full rollback."""

    def __init__(self, *, fail_on_evidence_insert: bool = False) -> None:
        self.fail_on_evidence_insert = fail_on_evidence_insert
        self.jobs: dict[str, dict[str, Any]] = {}
        self.observations: dict[tuple[str, str], dict[str, Any]] = {}
        self.evidence: dict[tuple[str, str], dict[str, Any]] = {}
        self.projections: dict[tuple[str, str], dict[str, Any]] = {}
        self.tx_commits = 0
        self.tx_rollbacks = 0

    def tx(self, tenant: str = "") -> Any:
        from contextlib import contextmanager

        @contextmanager
        def _cm() -> Any:
            snap_jobs = {k: dict(v) for k, v in self.jobs.items()}
            snap_obs = {k: dict(v) for k, v in self.observations.items()}
            snap_ev = {k: dict(v) for k, v in self.evidence.items()}
            snap_proj = {k: dict(v) for k, v in self.projections.items()}
            conn = _MockConn(self)
            try:
                yield conn
            except Exception:
                self.jobs = snap_jobs
                self.observations = snap_obs
                self.evidence = snap_ev
                self.projections = snap_proj
                self.tx_rollbacks += 1
                raise
            else:
                self.tx_commits += 1

        return _cm()


class _MockCursor:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self._rows = rows
        self.rowcount = len(rows)

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _MockConn:
    def __init__(self, pg: _TransactionalMockPG) -> None:
        self._pg = pg

    def execute(self, sql: str, params: Sequence[Any] = ()) -> _MockCursor:
        norm = " ".join(sql.split())
        if norm.startswith("UPDATE agent.mmi_parse_jobs"):
            job_id = str(params[9])
            self._pg.jobs[job_id] = {"id": job_id, "status": str(params[0])}
            return _MockCursor([{"id": job_id}])
        if "FROM agent.canonical_evidence_projections" in norm and norm.startswith("SELECT"):
            rec = self._pg.projections.get((str(params[0]), str(params[1])))
            return _MockCursor([rec] if rec else [])
        if norm.startswith("INSERT INTO agent.canonical_evidence_projections"):
            row = {
                "tenant_id": params[0],
                "job_id": params[1],
                "owner_id": params[2],
                "workspace_id": params[3],
                "source_artifact_id": params[4],
                "state": params[5],
                "lease_owner": params[6],
                "lease_epoch": params[7],
                "expected_observation_count": params[8],
                "written_observation_count": params[9],
                "expected_evidence_count": params[10],
                "written_evidence_count": params[11],
                "last_error": params[12],
                "attempt_count": params[13],
                "started_at": params[14],
                "completed_at": params[15],
                "updated_at": params[16],
                "created_at": params[17],
            }
            self._pg.projections[(str(params[0]), str(params[1]))] = row
            return _MockCursor([row])
        if "FROM agent.canonical_observations" in norm and norm.startswith("SELECT"):
            rec = self._pg.observations.get((str(params[0]), str(params[1])))
            return _MockCursor([rec] if rec else [])
        if norm.startswith("INSERT INTO agent.canonical_observations"):
            row = {
                "observation_id": params[0],
                "tenant_id": params[1],
                "owner_id": params[2],
                "workspace_id": params[3],
                "source_artifact_id": params[4],
                "source_artifact_kind": params[5],
                "content_hash": params[6],
                "parser_version": params[7],
                "observation_type": params[8],
                "payload_json": params[9],
                "locator_json": params[10],
                "confidence": params[11],
                "quality_flags_json": params[12],
                "provenance_json": params[13],
                "observed_at": params[14],
                "fetched_at": params[15],
                "published_at": params[16],
                "valid_until": params[17],
                "revision_number": params[18],
                "superseded_by_id": params[19],
                "revoked_at": params[20],
                "revocation_reason": params[21],
                "retention_until": params[22],
                "access_authority": params[23],
                "task_id": params[24],
                "run_id": params[25],
                "created_at": params[26],
            }
            self._pg.observations[(str(params[1]), str(params[0]))] = row
            return _MockCursor([row])
        if "FROM agent.canonical_evidence" in norm and norm.startswith("SELECT"):
            rec = self._pg.evidence.get((str(params[0]), str(params[1])))
            return _MockCursor([rec] if rec else [])
        if norm.startswith("INSERT INTO agent.canonical_evidence"):
            if self._pg.fail_on_evidence_insert:
                raise RuntimeError("simulated PG evidence write failure")
            row = {
                "evidence_id": params[0],
                "tenant_id": params[1],
                "owner_id": params[2],
                "workspace_id": params[3],
                "observation_id": params[4],
                "source_artifact_id": params[5],
                "claim_key": params[6],
                "claim_summary": params[7],
                "normalized_value_json": params[8],
                "verification_status": params[9],
                "confidence": params[10],
                "provenance_json": params[11],
                "observed_at": params[12],
                "valid_until": params[13],
                "revision_number": params[14],
                "superseded_by_id": params[15],
                "revoked_at": params[16],
                "revocation_reason": params[17],
                "retention_until": params[18],
                "access_authority": params[19],
                "task_id": params[20],
                "run_id": params[21],
                "created_at": params[22],
            }
            self._pg.evidence[(str(params[1]), str(params[0]))] = row
            return _MockCursor([row])
        return _MockCursor([])


def test_r16_03_same_tx_pg_atomic_commit_and_rollback_on_projection_failure(tmp_path: Path) -> None:
    """Path A: Shared DB executes finish_job + projection in ONE TX; failure rolls back everything."""
    mock_pg = _TransactionalMockPG(fail_on_evidence_insert=True)
    store = InMemoryStore()
    store.db = mock_pg  # type: ignore[attr-defined]
    ev_store = CanonicalEvidenceStore(db=mock_pg)
    service = MultimodalService(
        store=store,
        blobs=QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=10 * 1024 * 1024),
        executor=InProcessParserExecutor(),
        evidence_store=ev_store,
    )
    p = _principal()
    csv_bytes = "item,price\napple,¥100\n".encode()
    art = _upload_admit(service, p, filename="p.csv", media_type="text/csv", raw=csv_bytes)
    job = service.start_parse(p, art["artifactId"], request=_make_request(art["artifactId"]), idempotency_key="tx-1")

    # Failure during evidence write rolls back ENTIRE PG TX (job NOT succeeded, 0 observations, 0 evidence)
    with pytest.raises(MmiError) as exc_info:
        service.run_job(p, job.id)
    assert exc_info.value.code == "PARSER_CRASH"
    assert mock_pg.tx_rollbacks == 1
    assert mock_pg.jobs == {}
    assert mock_pg.observations == {}
    assert mock_pg.evidence == {}
    assert mock_pg.projections == {}

    # Clear fault -> single TX commits job + observations + evidence + completed projection atomically!
    mock_pg.fail_on_evidence_insert = False
    service.run_job(p, job.id)
    assert mock_pg.tx_commits >= 1
    assert mock_pg.jobs[job.id]["status"] == "succeeded"
    assert len(mock_pg.observations) >= 1
    assert len(mock_pg.evidence) >= 1
    assert mock_pg.projections[(p.tenant_id, job.id)]["state"] == "completed"


def test_r16_03_fault_crash_between_observation_and_evidence_and_resume_recovery(tmp_path: Path) -> None:
    """Path B: Crash between observation write and evidence write leaves projection 'partial', not finalized."""
    ev_store = CanonicalEvidenceStore(profile="test")
    orig_record_ev = ev_store.record_evidence
    should_crash = {"boom": True}

    def _flaky_record_ev(ev: CanonicalEvidenceV1, **kwargs: Any) -> CanonicalEvidenceV1:
        if should_crash["boom"]:
            raise RuntimeError("simulated worker crash before evidence write")
        return orig_record_ev(ev, **kwargs)

    ev_store.record_evidence = _flaky_record_ev  # type: ignore[method-assign]
    store = InMemoryStore()
    service = MultimodalService(
        store=store,
        blobs=QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=10 * 1024 * 1024),
        executor=InProcessParserExecutor(),
        evidence_store=ev_store,
    )
    p = _principal()
    csv_bytes = "item,price\napple,¥100\n".encode()
    art = _upload_admit(service, p, filename="p.csv", media_type="text/csv", raw=csv_bytes)
    job = service.start_parse(p, art["artifactId"], request=_make_request(art["artifactId"]), idempotency_key="crash-1")

    with pytest.raises(MmiError) as exc_info:
        service.run_job(p, job.id)
    assert exc_info.value.code == "INTERNAL"
    assert "canonical evidence projection interrupted" in exc_info.value.detail

    # Job is NOT succeeded, projection state is 'partial', finalized is False
    view = service.get_job(p, job.id)
    assert view["status"] == "failed"
    assert view["finalized"] is False
    assert view["projectionState"] == "partial"
    proj = ev_store.get_projection_state(p.tenant_id, job.id, owner_id=p.owner_user_id, workspace_id=p.workspace_id)
    assert proj is not None
    assert proj.written_observation_count > 0
    assert proj.written_evidence_count == 0

    # Retry succeeds cleanly and completes projection idempotently with zero duplicates
    should_crash["boom"] = False
    service.run_job(p, job.id)
    view_ok = service.get_job(p, job.id)
    assert view_ok["status"] == "succeeded"
    assert view_ok["finalized"] is True
    assert view_ok["projectionState"] == "completed"
    obs_count = len(ev_store.list_observations_by_artifact(p.tenant_id, art["artifactId"]))
    ev_count = len(ev_store.query_evidence_by_artifact(p.tenant_id, art["artifactId"]))
    assert obs_count > 0 and ev_count > 0

    # Duplicate resume is 100% idempotent (zero duplicates)
    resumed = service.resume_projection(p, job.id)
    assert resumed.state == "completed"
    assert len(ev_store.list_observations_by_artifact(p.tenant_id, art["artifactId"])) == obs_count
    assert len(ev_store.query_evidence_by_artifact(p.tenant_id, art["artifactId"])) == ev_count


def test_r16_03_fault_worker_kill_after_finish_job_and_restart_recovery(tmp_path: Path) -> None:
    """Worker killed right after finish_job -> job not finalized until restart recovery completes projection."""
    ev_store = CanonicalEvidenceStore(profile="test")
    store = InMemoryStore()
    blobs = QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=10 * 1024 * 1024)
    service = MultimodalService(
        store=store,
        blobs=blobs,
        executor=InProcessParserExecutor(),
        evidence_store=ev_store,
    )
    p = _principal()
    csv_bytes = "item,price\nbanana,¥250\n".encode()
    art = _upload_admit(service, p, filename="b.csv", media_type="text/csv", raw=csv_bytes)
    job = service.start_parse(p, art["artifactId"], request=_make_request(art["artifactId"]), idempotency_key="kill-1")
    service.run_job(p, job.id)

    # Simulate worker kill right after finish_job before projection finished:
    # reset projection state to 'projecting' and wipe evidence
    ev_store._evidence.clear()
    ev_store.upsert_projection_state(
        CanonicalProjectionStateV1(
            tenant_id=p.tenant_id,
            job_id=job.id,
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            source_artifact_id=art["artifactId"],
            state="projecting",
        )
    )
    view_before = service.get_job(p, job.id)
    assert view_before["status"] == "succeeded"
    assert view_before["finalized"] is False
    assert view_before["projectionState"] == "projecting"

    # Simulate process restart with brand-new MultimodalService instance
    restarted_service = MultimodalService(
        store=store,
        blobs=blobs,
        executor=InProcessParserExecutor(),
        evidence_store=ev_store,
    )
    recovered = restarted_service.recover_incomplete_projections(p)
    assert len(recovered) == 1
    assert recovered[0].state == "completed"

    view_after = restarted_service.get_job(p, job.id)
    assert view_after["finalized"] is True
    assert view_after["projectionState"] == "completed"
    assert len(ev_store.query_evidence_by_artifact(p.tenant_id, art["artifactId"])) >= 1


def test_r16_03_lease_expiry_concurrent_parse_revocation_and_privacy_gc_race(tmp_path: Path) -> None:
    """Test lease expiry, concurrent parse race, artifact revocation, and Privacy/GC race."""
    ev_store = CanonicalEvidenceStore(profile="test")
    store = InMemoryStore()
    blobs = QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=10 * 1024 * 1024)
    service = MultimodalService(
        store=store,
        blobs=blobs,
        executor=InProcessParserExecutor(),
        evidence_store=ev_store,
    )
    p = _principal()
    csv_bytes = "item,price\ncherry,¥300\n".encode()

    # 1. Lease expiry during finish_job -> STALE_LEASE, projection marked failed
    art1 = _upload_admit(service, p, filename="c1.csv", media_type="text/csv", raw=csv_bytes)
    job1 = service.start_parse(
        p, art1["artifactId"], request=_make_request(art1["artifactId"]), idempotency_key="lease-1"
    )
    orig_finish = store.finish_job

    def _stale_finish(*args: Any, **kwargs: Any) -> bool:
        if kwargs.get("outcome") is not None:
            return False
        return orig_finish(*args, **kwargs)

    store.finish_job = _stale_finish  # type: ignore[method-assign]
    with pytest.raises(MmiError) as exc_info:
        service.run_job(p, job1.id)
    assert exc_info.value.code == "STALE_LEASE"
    proj1 = ev_store.get_projection_state(p.tenant_id, job1.id)
    assert proj1 is not None and proj1.state == "failed"
    store.finish_job = orig_finish  # type: ignore[method-assign]

    # 2. Concurrent parse race on the same job -> at most one succeeds, others get STALE_LEASE / RATE_LIMITED
    art2 = _upload_admit(service, p, filename="c2.csv", media_type="text/csv", raw=csv_bytes)
    job2 = service.start_parse(
        p, art2["artifactId"], request=_make_request(art2["artifactId"]), idempotency_key="race-1"
    )
    results: list[str] = []
    barrier = threading.Barrier(3)

    def _worker() -> None:
        barrier.wait()
        try:
            service.run_job(p, job2.id)
            results.append("ok")
        except MmiError as exc:
            results.append(exc.code)

    threads = [threading.Thread(target=_worker) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 1
    assert ev_store.get_projection_state(p.tenant_id, job2.id).state == "completed"  # type: ignore[union-attr]

    # 3. Revocation marks evidence, observations, AND projection state 'revoked'
    service.revoke_artifact(p, art2["artifactId"])
    assert ev_store.query_evidence_by_artifact(p.tenant_id, art2["artifactId"], include_revoked=False) == []
    assert ev_store.get_projection_state(p.tenant_id, job2.id).state == "revoked"  # type: ignore[union-attr]

    # 4. Privacy/GC race: artifact revoked right before resume_projection -> projection becomes 'revoked'
    art3 = _upload_admit(service, p, filename="c3.csv", media_type="text/csv", raw=csv_bytes)
    job3 = service.start_parse(p, art3["artifactId"], request=_make_request(art3["artifactId"]), idempotency_key="gc-1")
    service.run_job(p, job3.id)
    ev_store.upsert_projection_state(
        CanonicalProjectionStateV1(
            tenant_id=p.tenant_id,
            job_id=job3.id,
            owner_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            source_artifact_id=art3["artifactId"],
            state="partial",
        )
    )
    store.revoke_artifact(p, art3["artifactId"])
    resumed_gc = service.resume_projection(p, job3.id)
    assert resumed_gc.state == "revoked"
    assert ev_store.query_evidence_by_artifact(p.tenant_id, art3["artifactId"], include_revoked=False) == []


# =============================================================================
# R16-04: Evidence Authority, Immutability & Lifecycle
# =============================================================================


def test_r16_04_authority_checks_across_all_store_methods() -> None:
    store = CanonicalEvidenceStore(profile="test")
    t1 = str(uuid.uuid4())
    o1, o2 = str(uuid.uuid4()), str(uuid.uuid4())
    w1, w2 = str(uuid.uuid4()), str(uuid.uuid4())
    h = hashlib.sha256(b"payload").hexdigest()

    obs = CanonicalObservationV1(
        observation_id="obs_auth_1",
        tenant_id=t1,
        owner_id=o1,
        workspace_id=w1,
        source_artifact_id="art_auth_1",
        source_artifact_kind="mmi_artifact",
        content_hash=h,
        parser_version="1.0",
        observation_type="text_span",
        payload_json={"text": "secret"},
        task_id="task_1",
        run_id="run_1",
    )
    # Write with mismatched authority rejected
    with pytest.raises(EvidenceAuthorityError):
        store.record_observation(obs, authority=EvidenceAuthorityScope(tenant_id=t1, owner_id=o2))
    with pytest.raises(EvidenceAuthorityError):
        store.record_observation(obs, authority=EvidenceAuthorityScope(tenant_id=t1, workspace_id=w2))
    with pytest.raises(EvidenceAuthorityError):
        store.record_observation(obs, authority=EvidenceAuthorityScope(tenant_id=t1, task_id="task_other"))

    # Authorized write succeeds
    store.record_observation(
        obs,
        authority=EvidenceAuthorityScope(
            tenant_id=t1,
            owner_id=o1,
            workspace_id=w1,
            source_artifact_id="art_auth_1",
            task_id="task_1",
            run_id="run_1",
        ),
    )

    ev = CanonicalEvidenceV1(
        evidence_id="ev_auth_1",
        tenant_id=t1,
        owner_id=o1,
        workspace_id=w1,
        observation_id="obs_auth_1",
        source_artifact_id="art_auth_1",
        claim_key="price",
        claim_summary="100",
        normalized_value_json={"amount": "100"},
        verification_status="unverified",
        task_id="task_1",
        run_id="run_1",
    )
    # Cross-owner evidence referencing o1's observation rejected
    with pytest.raises(EvidenceAuthorityError):
        store.record_evidence(replace(ev, evidence_id="ev_bad_owner", owner_id=o2))
    store.record_evidence(
        ev,
        authority=EvidenceAuthorityScope(
            tenant_id=t1,
            owner_id=o1,
            workspace_id=w1,
            source_artifact_id=ev.source_artifact_id,
            task_id=ev.task_id,
            run_id=ev.run_id,
            caller_role="multimodal_service",
        ),
    )

    # Read / list / query / export enforce owner_id, workspace_id, task_id, run_id
    assert store.get_observation(t1, "obs_auth_1", owner_id=o2) is None
    assert store.get_observation(t1, "obs_auth_1", workspace_id=w2) is None
    assert store.get_observation(t1, "obs_auth_1", task_id="task_2") is None
    assert store.get_observation(t1, "obs_auth_1", run_id="run_2") is None
    assert (
        store.get_observation(t1, "obs_auth_1", owner_id=o1, workspace_id=w1, task_id="task_1", run_id="run_1")
        is not None
    )

    assert store.list_observations_by_artifact(t1, "art_auth_1", workspace_id=w2) == []
    assert store.get_evidence(t1, "ev_auth_1", owner_id=o2) is None
    assert store.query_evidence_by_artifact(t1, "art_auth_1", task_id="task_2") == []
    assert store.query_evidence_by_claim(t1, "price", run_id="run_2") == []
    assert store.export_for_verifier(t1, claim_key="price", owner_id=o2)["counts"]["total"] == 0

    # Unauthorized revoke rejected
    with pytest.raises(EvidenceAuthorityError):
        store.revoke_evidence(t1, evidence_id="ev_auth_1", owner_id=o2)


def test_r16_04_upsert_immutability_non_resurrection_and_verified_promotion_guards() -> None:
    store = CanonicalEvidenceStore(profile="test")
    t1, o1, o2, w1 = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    h1 = hashlib.sha256(b"v1").hexdigest()
    h2 = hashlib.sha256(b"v2").hexdigest()

    obs = CanonicalObservationV1(
        observation_id="obs_imm_1",
        tenant_id=t1,
        owner_id=o1,
        workspace_id=w1,
        source_artifact_id="art_1",
        source_artifact_kind="mmi_artifact",
        content_hash=h1,
        parser_version="1.0",
        observation_type="text_span",
        revision_number=2,
    )
    store.record_observation(
        obs,
        authority=EvidenceAuthorityScope(
            tenant_id=t1,
            owner_id=o1,
            workspace_id=w1,
            source_artifact_id=obs.source_artifact_id,
            task_id=obs.task_id,
            run_id=obs.run_id,
            caller_role="multimodal_service",
        ),
    )

    # Cross-owner overwrite rejected
    with pytest.raises(EvidenceAuthorityError):
        store.record_observation(
            replace(obs, owner_id=o2),
            authority=EvidenceAuthorityScope(
                tenant_id=t1, owner_id=o2, workspace_id=w1, caller_role="multimodal_service"
            ),
        )
    # source_artifact_id mismatch rejected
    with pytest.raises(EvidenceImmutabilityError):
        store.record_observation(
            replace(obs, source_artifact_id="art_other"),
            authority=EvidenceAuthorityScope(
                tenant_id=t1, owner_id=o1, workspace_id=w1, caller_role="multimodal_service"
            ),
        )
    # content_hash mutation rejected
    with pytest.raises(EvidenceImmutabilityError):
        store.record_observation(
            replace(obs, content_hash=h2),
            authority=EvidenceAuthorityScope(
                tenant_id=t1, owner_id=o1, workspace_id=w1, caller_role="multimodal_service"
            ),
        )
    # Older revision overwrite rejected
    with pytest.raises(EvidenceImmutabilityError):
        store.record_observation(
            replace(obs, revision_number=1),
            authority=EvidenceAuthorityScope(
                tenant_id=t1, owner_id=o1, workspace_id=w1, caller_role="multimodal_service"
            ),
        )

    ev = CanonicalEvidenceV1(
        evidence_id="ev_imm_1",
        tenant_id=t1,
        owner_id=o1,
        workspace_id=w1,
        observation_id="obs_imm_1",
        source_artifact_id="art_1",
        claim_key="total",
        verification_status="unverified",
        revision_number=2,
    )
    store.record_evidence(
        ev,
        authority=EvidenceAuthorityScope(
            tenant_id=t1,
            owner_id=o1,
            workspace_id=w1,
            source_artifact_id=ev.source_artifact_id,
            task_id=ev.task_id,
            run_id=ev.run_id,
            caller_role="multimodal_service",
        ),
    )

    # Cross-owner / artifact mismatch / older revision rejected on evidence
    with pytest.raises(EvidenceAuthorityError):
        store.record_evidence(
            replace(ev, owner_id=o2),
            authority=EvidenceAuthorityScope(
                tenant_id=t1, owner_id=o2, workspace_id=w1, caller_role="multimodal_service"
            ),
        )
    with pytest.raises(EvidenceImmutabilityError):
        store.record_evidence(
            replace(ev, revision_number=1),
            authority=EvidenceAuthorityScope(
                tenant_id=t1, owner_id=o1, workspace_id=w1, caller_role="multimodal_service"
            ),
        )

    # Unauthorized promotion unverified -> verified rejected!
    with pytest.raises(EvidenceAuthorityError):
        store.record_evidence(
            replace(ev, verification_status="verified", revision_number=3),
            authority=EvidenceAuthorityScope(
                tenant_id=t1, owner_id=o1, workspace_id=w1, caller_role="multimodal_service"
            ),
        )

    # Promotion WITH explicit verifier_authority succeeds!
    _imm_auth = EvidenceAuthorityScope(
        tenant_id=t1, owner_id=o1, workspace_id=w1, source_artifact_id="art_1", caller_role="multimodal_service"
    )
    promoted = store.record_evidence(
        replace(ev, verification_status="verified", revision_number=3),
        authority=_imm_auth,
        verifier_authority="camp_a:result_verifier",
    )
    assert promoted.verification_status == "verified"

    # External vision evidence cannot be created as verified without verifier_authority
    with pytest.raises(EvidenceAuthorityError):
        store.record_evidence(
            CanonicalEvidenceV1(
                evidence_id="ev_vis_unauth",
                tenant_id=t1,
                owner_id=o1,
                workspace_id=w1,
                observation_id="obs_imm_1",
                source_artifact_id="art_1",
                claim_key="total",
                verification_status="verified",
                provenance_json={"source": "external_vision_gateway", "extractionMethod": "vision"},
            )
        )

    # Revoke evidence -> resurrection forbidden!
    store.revoke_evidence(t1, evidence_id="ev_imm_1", owner_id=o1, reason="retracted")
    with pytest.raises(EvidenceImmutabilityError):
        store.record_evidence(
            replace(ev, verification_status="unverified", revision_number=4, revoked_at=None),
            authority=_imm_auth,
        )
    with pytest.raises(EvidenceImmutabilityError):
        store.record_evidence(
            replace(ev, verification_status="verified", revision_number=4, revoked_at=None),
            authority=_imm_auth,
            verifier_authority="camp_a:result_verifier",
        )


def test_r16_04_contradiction_edge_scope_validation_and_revoked_vs_superseded() -> None:
    store = CanonicalEvidenceStore(profile="test")
    t1 = str(uuid.uuid4())
    o1, o2 = str(uuid.uuid4()), str(uuid.uuid4())
    w1, w2 = str(uuid.uuid4()), str(uuid.uuid4())
    h = hashlib.sha256(b"edge").hexdigest()

    def _add(obs_id: str, ev_id: str, owner: str, ws: str, val: str) -> None:
        _a = EvidenceAuthorityScope(
            tenant_id=t1,
            owner_id=owner,
            workspace_id=ws,
            source_artifact_id=f"art_{ev_id}",
            caller_role="multimodal_service",
        )
        store.record_observation(
            CanonicalObservationV1(
                observation_id=obs_id,
                tenant_id=t1,
                owner_id=owner,
                workspace_id=ws,
                source_artifact_id=f"art_{ev_id}",
                source_artifact_kind="mmi_artifact",
                content_hash=h,
                parser_version="1.0",
                observation_type="structured_metric",
            ),
            authority=_a,
        )
        store.record_evidence(
            CanonicalEvidenceV1(
                evidence_id=ev_id,
                tenant_id=t1,
                owner_id=owner,
                workspace_id=ws,
                observation_id=obs_id,
                source_artifact_id=f"art_{ev_id}",
                claim_key="price",
                normalized_value_json={"amount": val},
                verification_status="unverified",
            ),
            authority=_a,
        )

    _add("o_a", "e_a", o1, w1, "100")
    _add("o_b", "e_b", o1, w1, "200")
    _add("o_other_ws", "e_other_ws", o1, w2, "300")
    _add("o_other_owner", "e_other_owner", o2, w1, "400")

    # Cross-workspace edge rejected
    with pytest.raises(EvidenceAuthorityError):
        store.link_claim_relation(
            t1, claim_key="price", source_evidence_id="e_a", target_evidence_id="e_other_ws", relation="refutes"
        )
    # Cross-owner owner_private edge rejected
    with pytest.raises(EvidenceAuthorityError):
        store.link_claim_relation(
            t1, claim_key="price", source_evidence_id="e_a", target_evidence_id="e_other_owner", relation="refutes"
        )

    # Supersedes cleanly marks target as superseded (distinct from revoked)
    store.link_claim_relation(
        t1,
        claim_key="price",
        source_evidence_id="e_b",
        target_evidence_id="e_a",
        relation="supersedes",
        owner_id=o1,
        workspace_id=w1,
    )
    e_a = store.get_evidence(t1, "e_a")
    assert e_a is not None
    assert e_a.verification_status == "superseded"
    assert e_a.superseded_by_id == "e_b"
    assert e_a.revoked_at is None
    # Contradictions clear because e_a is superseded
    assert store.detect_contradictions(t1, claim_key="price", owner_id=o1, workspace_id=w1) == []

    # Superseded without superseded_by_id is rejected by contract
    with pytest.raises(ValueError, match="superseded_by_id"):
        CanonicalEvidenceV1(
            evidence_id="bad_sup",
            tenant_id=t1,
            owner_id=o1,
            workspace_id=w1,
            observation_id="o_a",
            source_artifact_id="art_e_a",
            claim_key="price",
            verification_status="superseded",
            superseded_by_id=None,
        )

    # Linking revoked evidence is forbidden
    store.revoke_evidence(t1, evidence_id="e_b", owner_id=o1)
    with pytest.raises(EvidenceImmutabilityError):
        store.link_claim_relation(
            t1, claim_key="price", source_evidence_id="e_a", target_evidence_id="e_b", relation="refutes"
        )


def test_r16_04_confidentiality_encryption_parity_with_mmi_artifacts(tmp_path: Path) -> None:
    """When MMI artifacts are encrypted at rest, canonical observations/evidence never store plaintext excerpts."""
    keys = {"k1": bytes.fromhex("33" * 32)}
    blobs = QuarantineBlobStore(
        tmp_path / "enc-blobs", encryption_keys=keys, active_key_id="k1", max_file_bytes=10 * 1024 * 1024
    )
    ev_store = CanonicalEvidenceStore(profile="test")
    service = MultimodalService(
        store=InMemoryStore(),
        blobs=blobs,
        executor=InProcessParserExecutor(),
        evidence_store=ev_store,
    )
    p = _principal()
    secret_csv = "item,price\nCONFIDENTIAL_PROJECT_OMEGA,¥987654\n".encode()
    art = _upload_admit(service, p, filename="secret.csv", media_type="text/csv", raw=secret_csv)
    assert art["metadataEncrypted"] is True
    job = service.start_parse(p, art["artifactId"], request=_make_request(art["artifactId"]), idempotency_key="enc-1")
    service.run_job(p, job.id)

    observations = ev_store.list_observations_by_artifact(p.tenant_id, art["artifactId"])
    evidence = ev_store.query_evidence_by_artifact(p.tenant_id, art["artifactId"])
    assert len(observations) > 0 and len(evidence) > 0

    for obs in observations:
        serialized = json.dumps(obs.to_dict(), ensure_ascii=False)
        assert "CONFIDENTIAL_PROJECT_OMEGA" not in serialized
        assert obs.payload_json.get("redacted") is True
        assert obs.payload_json.get("confidentialityParity") == "encrypted"
        assert "encryptedPayload" in obs.payload_json
        # Authorized caller with key ring can decrypt cleanly
        decrypted = blobs.unseal_json(
            p.tenant_id, obs.observation_id, obs.payload_json["encryptedPayload"], purpose="canonical_observation"
        )
        assert isinstance(decrypted, dict)

    for ev in evidence:
        assert ev.claim_summary == "[ENCRYPTED_EXCERPT]"
        assert ev.provenance_json.get("confidentialityParity") == "encrypted"
        assert ev.provenance_json.get("metadataEncrypted") is True
        decrypted_ev = blobs.unseal_json(
            p.tenant_id, ev.evidence_id, ev.provenance_json["encryptedClaimSummary"], purpose="canonical_evidence"
        )
        assert "987654" in decrypted_ev["claimSummary"]


def test_r16_04_production_profile_forbids_silent_in_memory_fallback_and_0072_sql(
    tmp_path: Path, monkeypatch: Any
) -> None:
    # Explicit production profile without DB -> fail closed!
    with pytest.raises(EvidenceConfigurationError, match="production"):
        CanonicalEvidenceStore(profile="production")

    # Ambient AIAGENT_PROFILE=production without DB -> fail closed!
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    with pytest.raises(EvidenceConfigurationError, match="production"):
        CanonicalEvidenceStore()

    # MultimodalService without DB in production -> fail closed!
    with pytest.raises(EvidenceConfigurationError, match="production"):
        MultimodalService(
            store=InMemoryStore(),
            blobs=QuarantineBlobStore(tmp_path / "prod-blobs", max_file_bytes=10 * 1024 * 1024),
            executor=InProcessParserExecutor(),
            profile="production",
        )

    # Verify migration 0072 SQL contains all required tables, FORCE RLS, and constraints
    repo_root = Path(__file__).resolve().parents[2]
    up_sql = (repo_root / "backend/migrations/0073_camp_g_canonical_evidence.up.sql").read_text(encoding="utf-8")
    down_sql = (repo_root / "backend/migrations/0073_camp_g_canonical_evidence.down.sql").read_text(encoding="utf-8")
    for tbl in (
        "canonical_observations",
        "canonical_evidence",
        "canonical_evidence_claim_edges",
        "canonical_evidence_projections",
    ):
        assert f"CREATE TABLE IF NOT EXISTS agent.{tbl}" in up_sql
        assert f"ALTER TABLE agent.{tbl} FORCE ROW LEVEL SECURITY" in up_sql
        assert f"DROP TABLE IF EXISTS agent.{tbl}" in down_sql
    assert "CHECK (verification_status <> 'superseded' OR superseded_by_id IS NOT NULL)" in up_sql
    for state in PROJECTION_STATES:
        assert f"'{state}'" in up_sql


# =============================================================================
# Reviewer B P1/P2 Remediations: R16-B-01, R16-B-03, R16-B-04, R16-B-06
# =============================================================================


def test_r16_b_01_same_attempt_key_retries_cannot_bypass_hard_cap() -> None:
    """R16-B-01: Repeated retries with the SAME attempt_key must consume budget per dispatch and respect $0.20 cap."""
    guard = AtomicVisionCostGuard(max_total_usd=Decimal("0.20"))
    verifier = VisionConsentVerifier(secret="r16-b01-secret", revocation_registry=VisionConsentRevocationRegistry())
    p = _principal()
    art_id = "art-r16-b01"
    img_bytes = _make_jpeg_with_exif_and_gps()
    sha = hashlib.sha256(img_bytes).hexdigest()

    calls = 0

    def _invoke(crops: Any, fields: Any, att: Any) -> VisionGatewayResponse:
        nonlocal calls
        calls += 1
        return VisionGatewayResponse(
            proposals=(VisionProposal(field_key="amount", raw_text="¥100", normalized={"amount": "100"}),),
            actual_cost_usd="0.08",
            actual_tokens=150,
        )

    gw = ModelGatewayVisionAdapter(
        attest_fn=lambda: VisionProviderAttestation(
            available=True,
            authorized=True,
            provider="gw-prov",
            model="v1",
            retention_policy="zero_retention",
            estimated_cost_usd="0.08",
            estimated_tokens=150,
        ),
        invoke_fn=_invoke,
        atomic_cost_guard=guard,
        consent_verifier=verifier,
    )
    pipe = Pipeline(MmiLimits(), InProcessParserExecutor(), vision_gateway=gw)
    det = pipe.detect(img_bytes, file_name="retry.jpg", declared_mime="image/jpeg")
    req = _make_request(art_id, requested_fields=("amount",), allow_external_vision=True)
    consent = verifier.issue_consent(
        user_id=p.owner_user_id,
        tenant_id=p.tenant_id,
        workspace_id=p.workspace_id,
        artifact_id=art_id,
        provider_id="gw-prov",
    )

    decisions: list[str] = []
    for _ in range(10):
        res = pipe.process(
            source_artifact_id=art_id,
            source_sha256=sha,
            raw=img_bytes,
            request=req,
            detection=det,
            tenant_id=p.tenant_id,
            user_id=p.owner_user_id,
            workspace_id=p.workspace_id,
            vision_consent=consent,
            vision_budget_key="bkey-same-attempt",
            vision_attempt_key="reused-attempt-key",
        )
        assert res.vision_decision is not None
        decisions.append(res.vision_decision.code)

    # At $0.08 per dispatch with $0.20 hard cap, at most 2 dispatches can succeed; the remaining 8 MUST be blocked.
    assert calls == 2
    assert decisions[:2] == [DECISION_ALLOWED, DECISION_ALLOWED]
    assert all(code == DECISION_MODEL_BUDGET for code in decisions[2:])
    assert guard.total_reserved_or_spent("bkey-same-attempt") == Decimal("0.16")
    assert guard.total_reserved_or_spent("bkey-same-attempt") <= Decimal("0.20")


def test_r16_b_03_unconditional_verifier_authority_required_for_verified() -> None:
    """R16-B-03: record_evidence & ingest_external_observation unconditionally require verifier_authority for verified."""
    from aiagent_multimodal.service import _local_projection_verifier_authority

    store = CanonicalEvidenceStore(profile="test")
    t1, o1, w1 = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    h = hashlib.sha256(b"r16-b03").hexdigest()

    obs = CanonicalObservationV1(
        observation_id="obs_b03",
        tenant_id=t1,
        owner_id=o1,
        workspace_id=w1,
        source_artifact_id="art_b03",
        source_artifact_kind="web_extraction",
        content_hash=h,
        parser_version="wex/1.0",
        observation_type="text_span",
    )
    store.record_observation(
        obs,
        authority=EvidenceAuthorityScope(
            tenant_id=t1,
            owner_id=o1,
            workspace_id=w1,
            source_artifact_id=obs.source_artifact_id,
            task_id=obs.task_id,
            run_id=obs.run_id,
            caller_role="multimodal_service",
        ),
    )

    # 1. Untagged / web_extraction create with authority=None and verifier_authority=None MUST fail closed!
    ev_untagged = CanonicalEvidenceV1(
        evidence_id="ev_b03_1",
        tenant_id=t1,
        owner_id=o1,
        workspace_id=w1,
        observation_id="obs_b03",
        source_artifact_id="art_b03",
        claim_key="price",
        verification_status="verified",
    )
    _b03_basic_auth = EvidenceAuthorityScope(
        tenant_id=t1, owner_id=o1, workspace_id=w1, source_artifact_id="art_b03", caller_role="web_extraction"
    )
    with pytest.raises(EvidenceAuthorityError, match="verifier_authority"):
        store.record_evidence(ev_untagged, authority=_b03_basic_auth, verifier_authority=None)
    with pytest.raises(EvidenceAuthorityError, match="verifier_authority"):
        store.record_evidence(ev_untagged, authority=_b03_basic_auth, verifier_authority="   ")

    # 2. Succeeds when explicit verifier_authority is provided
    _b03_auth = EvidenceAuthorityScope(
        tenant_id=t1,
        owner_id=o1,
        workspace_id=w1,
        source_artifact_id="art_b03",
        caller_role="camp_a_result_verifier",
        verifier_authority="camp_a:result_verifier",
    )
    saved = store.record_evidence(ev_untagged, authority=_b03_auth, verifier_authority="camp_a:result_verifier")
    assert saved.verification_status == "verified"

    # 3. Update path on already-verified record WITHOUT verifier_authority MUST also fail closed!
    with pytest.raises(EvidenceAuthorityError, match="verifier_authority"):
        store.record_evidence(
            replace(ev_untagged, revision_number=2), authority=_b03_basic_auth, verifier_authority=None
        )

    # 4. ingest_external_observation(..., verification_status="verified") without verifier_authority MUST fail closed!
    with pytest.raises(EvidenceAuthorityError, match="verifier_authority"):
        store.ingest_external_observation(
            t1,
            o1,
            w1,
            source_artifact_id="web_art_b03",
            source_artifact_kind="web_extraction",
            content_hash=h,
            parser_version="camp-d-sink/1.0",
            observation_type="text_span",
            payload={"snippet": "¥12,800"},
            claim_key="price",
            verification_status="verified",
        )

    # 5. service.py helper grants mmi_local_verifier ONLY to locally anchored non-OCR/non-vision candidates
    local_anchored = replace(ev_untagged, provenance_json={"mmiVerification": "anchored"})
    vision_ev = replace(
        ev_untagged,
        provenance_json={
            "source": "external_vision_gateway",
            "extractionMethod": "vision",
            "mmiVerification": "anchored",
        },
    )
    ocr_ev = replace(ev_untagged, provenance_json={"extractionMethod": "ocr", "mmiVerification": "anchored"})
    unanchored_ev = replace(ev_untagged, provenance_json={"mmiVerification": "unverified"})
    assert _local_projection_verifier_authority(local_anchored) == "mmi_local_verifier"
    assert _local_projection_verifier_authority(vision_ev) is None
    assert _local_projection_verifier_authority(ocr_ev) is None
    assert _local_projection_verifier_authority(unanchored_ev) is None


def test_r16_b_04_upsert_cannot_strip_task_id_or_run_id_bindings() -> None:
    """R16-B-04: Passing task_id=None or run_id=None on upsert must not strip existing bindings."""
    store = CanonicalEvidenceStore(profile="test")
    t1, o1, w1 = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    h = hashlib.sha256(b"r16-b04").hexdigest()

    obs = CanonicalObservationV1(
        observation_id="obs_b04",
        tenant_id=t1,
        owner_id=o1,
        workspace_id=w1,
        source_artifact_id="art_b04",
        source_artifact_kind="mmi_artifact",
        content_hash=h,
        parser_version="1.0",
        observation_type="text_span",
        task_id="task_bound",
        run_id="run_bound",
    )
    store.record_observation(
        obs,
        authority=EvidenceAuthorityScope(
            tenant_id=t1,
            owner_id=o1,
            workspace_id=w1,
            source_artifact_id=obs.source_artifact_id,
            task_id=obs.task_id,
            run_id=obs.run_id,
            caller_role="multimodal_service",
        ),
    )

    # Stripping task_id or run_id via None on observation upsert MUST fail closed
    with pytest.raises(EvidenceAuthorityError, match="task_id"):
        store.record_observation(
            replace(obs, task_id=None, revision_number=2),
            authority=EvidenceAuthorityScope(
                tenant_id=t1, owner_id=o1, workspace_id=w1, caller_role="multimodal_service"
            ),
        )
    with pytest.raises(EvidenceAuthorityError, match="run_id"):
        store.record_observation(
            replace(obs, run_id=None, revision_number=2),
            authority=EvidenceAuthorityScope(
                tenant_id=t1, owner_id=o1, workspace_id=w1, caller_role="multimodal_service"
            ),
        )
    # Preserving bindings succeeds
    updated_obs = store.record_observation(
        replace(obs, revision_number=2),
        authority=EvidenceAuthorityScope(
            tenant_id=t1,
            owner_id=o1,
            workspace_id=w1,
            source_artifact_id=obs.source_artifact_id,
            task_id=obs.task_id,
            run_id=obs.run_id,
            caller_role="multimodal_service",
        ),
    )
    assert updated_obs.task_id == "task_bound" and updated_obs.run_id == "run_bound"

    ev = CanonicalEvidenceV1(
        evidence_id="ev_b04",
        tenant_id=t1,
        owner_id=o1,
        workspace_id=w1,
        observation_id="obs_b04",
        source_artifact_id="art_b04",
        claim_key="amount",
        verification_status="unverified",
        task_id="task_bound",
        run_id="run_bound",
    )
    store.record_evidence(
        ev,
        authority=EvidenceAuthorityScope(
            tenant_id=t1,
            owner_id=o1,
            workspace_id=w1,
            source_artifact_id=ev.source_artifact_id,
            task_id=ev.task_id,
            run_id=ev.run_id,
            caller_role="multimodal_service",
        ),
    )

    # Stripping task_id or run_id via None on evidence upsert MUST fail closed
    with pytest.raises(EvidenceAuthorityError, match="task_id"):
        store.record_evidence(
            replace(ev, task_id=None, revision_number=2),
            authority=EvidenceAuthorityScope(
                tenant_id=t1, owner_id=o1, workspace_id=w1, caller_role="multimodal_service"
            ),
        )
    with pytest.raises(EvidenceAuthorityError, match="run_id"):
        store.record_evidence(
            replace(ev, run_id=None, revision_number=2),
            authority=EvidenceAuthorityScope(
                tenant_id=t1, owner_id=o1, workspace_id=w1, caller_role="multimodal_service"
            ),
        )
    # Preserving bindings succeeds
    updated_ev = store.record_evidence(
        replace(ev, revision_number=2),
        authority=EvidenceAuthorityScope(
            tenant_id=t1,
            owner_id=o1,
            workspace_id=w1,
            source_artifact_id=ev.source_artifact_id,
            task_id=ev.task_id,
            run_id=ev.run_id,
            caller_role="multimodal_service",
        ),
    )
    assert updated_ev.task_id == "task_bound" and updated_ev.run_id == "run_bound"

    # Verify PostgreSQL ON CONFLICT DO UPDATE ... WHERE SQL guards use IS NOT DISTINCT FROM for task_id & run_id
    repo_root = Path(__file__).resolve().parents[2]
    evidence_src = (repo_root / "backend/packages/core/src/aiagent_core/evidence.py").read_text(encoding="utf-8")
    assert "agent.canonical_observations.task_id IS NOT DISTINCT FROM EXCLUDED.task_id" in evidence_src
    assert "agent.canonical_observations.run_id IS NOT DISTINCT FROM EXCLUDED.run_id" in evidence_src
    assert "agent.canonical_evidence.task_id IS NOT DISTINCT FROM EXCLUDED.task_id" in evidence_src
    assert "agent.canonical_evidence.run_id IS NOT DISTINCT FROM EXCLUDED.run_id" in evidence_src


def test_r16_b_06_stale_lease_revokes_uncommitted_observations_and_evidence(tmp_path: Path) -> None:
    """R16-B-06: Strategy B STALE_LEASE must revoke uncommitted observations & evidence so zero remain active."""
    ev_store = CanonicalEvidenceStore(profile="test")
    store = InMemoryStore()
    blobs = QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=10 * 1024 * 1024)
    service = MultimodalService(
        store=store,
        blobs=blobs,
        executor=InProcessParserExecutor(),
        evidence_store=ev_store,
    )
    p = _principal()
    csv_bytes = "item,price\norange,¥450\n".encode()
    art = _upload_admit(service, p, filename="stale.csv", media_type="text/csv", raw=csv_bytes)
    job = service.start_parse(
        p,
        art["artifactId"],
        request=_make_request(art["artifactId"]),
        idempotency_key="stale-b06",
    )

    orig_finish = store.finish_job

    def _stale_finish(*args: Any, **kwargs: Any) -> bool:
        if kwargs.get("outcome") is not None:
            return False
        return orig_finish(*args, **kwargs)

    store.finish_job = _stale_finish  # type: ignore[method-assign]
    with pytest.raises(MmiError) as exc_info:
        service.run_job(p, job.id)
    assert exc_info.value.code == "STALE_LEASE"

    # Zero active observations and zero active evidence remain queryable!
    assert ev_store.list_observations_by_artifact(p.tenant_id, art["artifactId"]) == []
    assert ev_store.query_evidence_by_artifact(p.tenant_id, art["artifactId"]) == []
    assert ev_store.export_for_verifier(p.tenant_id, source_artifact_id=art["artifactId"])["counts"]["total"] == 0

    # Revoked audit trail records are marked with stale_lease_uncommitted
    revoked_obs = ev_store.list_observations_by_artifact(p.tenant_id, art["artifactId"], include_revoked=True)
    revoked_ev = ev_store.query_evidence_by_artifact(p.tenant_id, art["artifactId"], include_revoked=True)
    assert len(revoked_obs) > 0 and all(o.revoked_at is not None for o in revoked_obs)
    assert all(o.revocation_reason == "stale_lease_uncommitted" for o in revoked_obs)
    assert len(revoked_ev) > 0 and all(e.verification_status == "revoked" for e in revoked_ev)
    assert all(e.revocation_reason == "stale_lease_uncommitted" for e in revoked_ev)

    proj = ev_store.get_projection_state(p.tenant_id, job.id)
    assert proj is not None
    assert proj.state == "failed"
    assert proj.last_error == "STALE_LEASE"
    assert proj.written_observation_count == 0
    assert proj.written_evidence_count == 0
