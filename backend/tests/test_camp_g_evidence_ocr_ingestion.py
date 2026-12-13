"""CAMP-G Wave G2 verification tests: R7 (Canonical Evidence), R8 (Tool Reachability), R9 (OCR & Coordinate Integrity)."""

from __future__ import annotations

import asyncio
import hashlib
import io
import shutil
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from aiagent_core import migrate
from aiagent_core.evidence import (
    CanonicalEvidenceStore,
    CanonicalEvidenceV1,
    CanonicalObservationV1,
    EvidenceAuthorityScope,
)
from aiagent_gateways.executors import ExecutorFailed
from aiagent_gateways.multimodal_executor import MultimodalToolExecutor
from aiagent_multimodal.blobstore import QuarantineBlobStore
from aiagent_multimodal.contracts import MmiRequestV1, MmiSource
from aiagent_multimodal.limits import MmiLimits
from aiagent_multimodal.ocr.base import OcrRegion, OcrResult
from aiagent_multimodal.ocr.tesseract import TesseractOcr, exif_inverse_matrix, inverse_transform_bbox
from aiagent_multimodal.parser_registry import DEFAULT_REGISTRY
from aiagent_multimodal.parsers.base import ParseInput
from aiagent_multimodal.parsers.image import ImageParser
from aiagent_multimodal.pipeline import InProcessParserExecutor
from aiagent_multimodal.service import MultimodalService
from aiagent_multimodal.store import InMemoryStore, Principal
from PIL import Image, ImageDraw, ImageFilter, ImageFont, ImageOps

_CJK_FONT_CANDIDATES = (
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
)


def _find_cjk_font(size: int = 44) -> ImageFont.FreeTypeFont:
    for path in _CJK_FONT_CANDIDATES:
        if Path(path).is_file():
            return ImageFont.truetype(path, size)
    pytest.skip("No CJK TrueType/OpenType font installed in sandbox")


def _iso_now(offset_seconds: int = 0) -> str:
    return (datetime.now(UTC) + timedelta(seconds=offset_seconds)).isoformat().replace("+00:00", "Z")


def _make_parse_input(fmt: str, data: bytes, *, run_ocr: bool = False, languages: str = "jpn+eng") -> ParseInput:
    return ParseInput(
        source_artifact_id=f"art-{uuid.uuid4().hex[:12]}",
        source_sha256=hashlib.sha256(data).hexdigest(),
        format=fmt,
        data=data,
        parser_revision="aiagent-multimodal/1.1.0",
        build_digest=DEFAULT_REGISTRY.build_digest,
        policy_revision="mmi/1",
        limits=MmiLimits(),
        options={"run_ocr": run_ocr, "ocr_languages": languages},
    )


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


# =============================================================================
# R7: Canonical Artifact / Observation / Evidence (SPEC-GAP-0068)
# =============================================================================


def test_r7_migration_0072_and_schema_version() -> None:
    assert migrate.APP_SCHEMA_VERSION >= 74
    migrations = migrate.discover()
    assert migrations[-1].version == migrate.APP_SCHEMA_VERSION
    mig_g = next(m for m in migrations if m.version == 73 and m.name == "camp_g_canonical_evidence")
    assert mig_g.down is not None and mig_g.down.exists()

    up_sql = mig_g.up.read_text(encoding="utf-8")
    down_sql = mig_g.down.read_text(encoding="utf-8")
    for table in ("canonical_observations", "canonical_evidence", "canonical_evidence_claim_edges"):
        assert f"agent.{table}" in up_sql
        assert f"ALTER TABLE agent.{table} ENABLE ROW LEVEL SECURITY" in up_sql
        assert f"ALTER TABLE agent.{table} FORCE ROW LEVEL SECURITY" in up_sql
        assert f"DROP TABLE IF EXISTS agent.{table}" in down_sql
    assert "aiagent.tenant_id" in up_sql


def test_r7_canonical_evidence_store_lifecycle_contradictions_and_revocation() -> None:
    store = CanonicalEvidenceStore()
    tenant = str(uuid.uuid4())
    other_tenant = str(uuid.uuid4())
    owner = str(uuid.uuid4())
    workspace = str(uuid.uuid4())
    h1 = hashlib.sha256(b"doc-v1").hexdigest()
    h2 = hashlib.sha256(b"doc-v2").hexdigest()

    obs1 = CanonicalObservationV1(
        observation_id="obs_1",
        tenant_id=tenant,
        owner_id=owner,
        workspace_id=workspace,
        source_artifact_id="art_1",
        source_artifact_kind="mmi_artifact",
        content_hash=h1,
        parser_version="aiagent-multimodal/1.1.0",
        observation_type="structured_metric",
        payload_json={"rawText": "¥12,800"},
        locator_json={"page": 1, "bbox": [0.1, 0.2, 0.4, 0.3]},
        confidence=0.98,
    )
    obs2 = CanonicalObservationV1(
        observation_id="obs_2",
        tenant_id=tenant,
        owner_id=owner,
        workspace_id=workspace,
        source_artifact_id="art_2",
        source_artifact_kind="web_extraction",
        content_hash=h2,
        parser_version="wex/1.0",
        observation_type="claim_candidate",
        payload_json={"rawText": "¥15,000"},
        locator_json={"selector": "#price"},
        confidence=0.85,
    )
    auth1 = EvidenceAuthorityScope(
        tenant_id=tenant,
        owner_id=owner,
        workspace_id=workspace,
        source_artifact_id="art_1",
        caller_role="multimodal_service",
    )
    auth2 = EvidenceAuthorityScope(
        tenant_id=tenant,
        owner_id=owner,
        workspace_id=workspace,
        source_artifact_id="art_2",
        caller_role="web_extraction",
    )
    store.record_observation(obs1, authority=auth1)
    store.record_observation(obs2, authority=auth2)

    ev1 = CanonicalEvidenceV1(
        evidence_id="evd_1",
        tenant_id=tenant,
        owner_id=owner,
        workspace_id=workspace,
        observation_id="obs_1",
        source_artifact_id="art_1",
        claim_key="product.alpha.price",
        claim_summary="Alpha costs 12,800 JPY",
        normalized_value_json={"amount": "12800", "currency": "JPY"},
        verification_status="verified",
        confidence=0.98,
    )
    ev2 = CanonicalEvidenceV1(
        evidence_id="evd_2",
        tenant_id=tenant,
        owner_id=owner,
        workspace_id=workspace,
        observation_id="obs_2",
        source_artifact_id="art_2",
        claim_key="product.alpha.price",
        claim_summary="Alpha costs 15,000 JPY",
        normalized_value_json={"amount": "15000", "currency": "JPY"},
        verification_status="unverified",
        confidence=0.85,
    )
    store.record_evidence(ev1, authority=auth1, verifier_authority="camp_a:result_verifier")
    store.record_evidence(ev2, authority=auth2)

    # Tenant isolation check
    assert store.query_evidence_by_claim(other_tenant, "product.alpha.price") == []
    assert len(store.query_evidence_by_claim(tenant, "product.alpha.price")) == 2
    assert [e.evidence_id for e in store.query_evidence_by_artifact(tenant, "art_1")] == ["evd_1"]

    # Link supports & refutes edges
    edge_ref = store.link_claim_relation(
        tenant,
        claim_key="product.alpha.price",
        source_evidence_id="evd_2",
        target_evidence_id="evd_1",
        relation="refutes",
        rationale="Web listing shows higher price than invoice",
    )
    assert edge_ref.relation == "refutes"

    # Contradiction detection catches both explicit refutation and value conflict
    contradictions = store.detect_contradictions(tenant, claim_key="product.alpha.price")
    kinds = {c["kind"] for c in contradictions}
    assert "explicit_refutation" in kinds
    assert "value_conflict" in kinds

    # Export for CAMP-A ResultVerifier
    export = store.export_for_verifier(tenant, claim_key="product.alpha.price")
    assert export["schema"] == "canonical.evidence.verifier_export/1"
    assert export["counts"]["total"] == 2
    assert export["counts"]["verified"] == 1
    assert export["counts"]["unverified"] == 1
    assert export["counts"]["contradictions"] == 2
    assert export["evidence"][0]["observation"]["contentHash"] == h1

    # CAMP-D Extraction Sink ingestion
    ext_obs, ext_ev = store.ingest_external_observation(
        tenant,
        owner,
        workspace,
        source_artifact_id="web_art_3",
        source_artifact_kind="web_extraction",
        content_hash=hashlib.sha256(b"web-3").hexdigest(),
        parser_version="camp-d-sink/1.0",
        observation_type="text_span",
        payload={"snippet": "Confirmed 12,800 JPY"},
        locator={"url": "https://example.test/item"},
        confidence=0.92,
        claim_key="product.alpha.price",
        claim_summary="Corroborates 12,800 JPY",
        normalized_value={"amount": "12800", "currency": "JPY"},
        verification_status="verified",
        verifier_authority="camp_a:result_verifier",
    )
    assert ext_ev is not None
    store.link_claim_relation(
        tenant,
        claim_key="product.alpha.price",
        source_evidence_id=ext_ev.evidence_id,
        target_evidence_id="evd_1",
        relation="supports",
    )

    # Revoke conflicting evidence -> contradiction clears!
    revoked_count = store.revoke_evidence(tenant, evidence_id="evd_2", reason="stale_web_cache")
    assert revoked_count == 1
    assert store.detect_contradictions(tenant, claim_key="product.alpha.price") == []
    active = store.query_evidence_by_claim(tenant, "product.alpha.price", include_revoked=False)
    assert {e.evidence_id for e in active} == {"evd_1", ext_ev.evidence_id}
    ev2_after = store.get_evidence(tenant, "evd_2")
    assert ev2_after is not None and ev2_after.verification_status == "revoked" and ev2_after.revoked_at is not None


def test_r7_multimodal_service_projects_canonical_evidence_and_revokes(tmp_path: Path) -> None:
    evidence_store = CanonicalEvidenceStore()
    service = MultimodalService(
        store=InMemoryStore(),
        blobs=QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=MmiLimits().max_file_bytes),
        executor=InProcessParserExecutor(DEFAULT_REGISTRY),
        evidence_store=evidence_store,
    )
    principal = Principal(str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()))
    csv_bytes = "item,price\nAlpha,¥12800 税込\nBeta,¥5000 税込\n".encode()
    art = _upload_admit(service, principal, filename="prices.csv", media_type="text/csv", raw=csv_bytes)
    req = MmiRequestV1(
        source_artifact_id=art["artifactId"],
        source=MmiSource(kind="user_upload", acquired_at=_iso_now()),
        requested_fields=("amount", "effective_price"),
        preferred_locale="ja-JP",
        allow_local_ocr=False,
        idempotency_key="parse-csv-1",
        deadline_at=_iso_now(60),
    )
    job = service.start_parse(principal, art["artifactId"], request=req, idempotency_key="parse-csv-1")
    finished = service.run_job(principal, job.id)
    assert finished.status == "succeeded"

    # Canonical observations & evidence projected without duplicating raw bytes
    obs = evidence_store.list_observations_by_artifact(principal.tenant_id, art["artifactId"])
    evd = evidence_store.query_evidence_by_artifact(principal.tenant_id, art["artifactId"])
    assert len(obs) >= 2
    assert len(evd) >= 1
    assert any(e.claim_key == "amount" and e.verification_status == "verified" for e in evd)
    assert all(o.content_hash == art["sha256"] for o in obs)

    # Revoking artifact also revokes canonical evidence
    service.revoke_artifact(principal, art["artifactId"])
    assert (
        evidence_store.query_evidence_by_artifact(principal.tenant_id, art["artifactId"], include_revoked=False) == []
    )


# =============================================================================
# R8: Multimodal Ingestion & Agent Tool Reachability (SPEC-GAP-0069)
# =============================================================================


def test_r8_multimodal_tool_executor_ingest_file_readonly_selective_reading(tmp_path: Path) -> None:
    mem_store = InMemoryStore()
    blobs = QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=MmiLimits().max_file_bytes)
    evidence_store = CanonicalEvidenceStore()
    service = MultimodalService(
        store=mem_store,
        blobs=blobs,
        executor=InProcessParserExecutor(DEFAULT_REGISTRY),
        evidence_store=evidence_store,
    )
    principal = Principal(str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()))

    # Create a large CSV (100 rows) that would blow up context if dumped raw
    rows = ["item,description,price"]
    for i in range(1, 101):
        rows.append(f"SKU-{i:03d},Detailed product description number {i} with extra padding text,¥{1000 + i * 10}")
    large_csv = ("\n".join(rows) + "\n").encode("utf-8")
    art = _upload_admit(service, principal, filename="catalog.csv", media_type="text/csv", raw=large_csv)

    executor = MultimodalToolExecutor(
        db=None,
        store=mem_store,
        blobs=blobs,
        parser_executor=InProcessParserExecutor(DEFAULT_REGISTRY),
        evidence_store=evidence_store,
    )

    # 1. Authorized ingest_file_readonly triggers parse, persists canonical evidence, and slices strictly
    effect_key = "eff-ingest-1"
    executor.context[effect_key] = {
        "tenant_id": principal.tenant_id,
        "owner_user_id": principal.owner_user_id,
        "workspace_id": principal.workspace_id,
    }
    res = asyncio.run(
        executor.execute(
            effect_key,
            {
                "action": "ingest_file_readonly",
                "artifactId": art["artifactId"],
                "chunkOffset": 2,
                "chunkLimit": 3,
                "maxChars": 450,
                "requestedFields": ["amount"],
            },
            permit=None,
        )
    )
    assert res["action"] == "ingest_file_readonly"
    assert res["untrustedData"] is True
    assert res["format"] == "csv"
    assert res["parserSelected"] == "csv:CsvParser"
    assert len(res["observationIds"]) >= 1
    assert len(res["evidenceIds"]) >= 1
    assert res["truncated"] is True
    assert res["returnedChunks"] <= 3
    assert res["totalChars"] <= 450
    assert res["totalChars"] < len(large_csv)

    # 2. Unauthorized principal (different owner) is refused
    other_owner_key = "eff-ingest-unauth"
    executor.context[other_owner_key] = {
        "tenant_id": principal.tenant_id,
        "owner_user_id": str(uuid.uuid4()),
        "workspace_id": principal.workspace_id,
    }
    with pytest.raises(ExecutorFailed) as exc:
        asyncio.run(
            executor.execute(
                other_owner_key,
                {"action": "ingest_file_readonly", "artifactId": art["artifactId"]},
                permit=None,
            )
        )
    assert "POLICY_DENIED" in str(exc.value)

    # 3. Revoked artifact is refused
    service.revoke_artifact(principal, art["artifactId"])
    revoked_key = "eff-ingest-revoked"
    executor.context[revoked_key] = {
        "tenant_id": principal.tenant_id,
        "owner_user_id": principal.owner_user_id,
        "workspace_id": principal.workspace_id,
    }
    with pytest.raises(ExecutorFailed) as exc2:
        asyncio.run(
            executor.execute(
                revoked_key,
                {"action": "ingest_file_readonly", "artifactId": art["artifactId"]},
                permit=None,
            )
        )
    assert "POLICY_DENIED" in str(exc2.value)


# =============================================================================
# R9: OCR & Coordinate Integrity (SPEC-GAP-0071, MMI-007, MMI-022)
# =============================================================================


def test_r9_exif_inverse_matrix_exact_for_all_8_orientations() -> None:
    """Verify exact mathematical inverse mapping for all 8 EXIF orientations against Pillow exif_transpose."""
    w, h = 420, 280
    gt_box = (60, 35, 195, 105)
    for orientation in range(1, 9):
        raw = Image.new("L", (w, h), 255)
        draw = ImageDraw.Draw(raw)
        draw.rectangle([gt_box[0], gt_box[1], gt_box[2] - 1, gt_box[3] - 1], fill=0)
        exif = raw.getexif()
        exif[0x0112] = orientation
        buf = io.BytesIO()
        raw.save(buf, format="PNG", exif=exif.tobytes())
        buf.seek(0)
        transposed = ImageOps.exif_transpose(Image.open(buf))
        bbox_t = ImageOps.invert(transposed).getbbox()
        assert bbox_t is not None
        mapped = inverse_transform_bbox(*bbox_t, orientation, w, h)
        assert mapped == gt_box, f"Orientation {orientation} failed: got {mapped}, expected {gt_box}"


@pytest.mark.skipif(shutil.which("tesseract") is None, reason="tesseract binary not installed")
def test_r9_real_japanese_english_png_ocr_via_live_tesseract() -> None:
    font = _find_cjk_font(44)
    img = Image.new("RGB", (900, 360), "white")
    draw = ImageDraw.Draw(img)
    draw.text((60, 60), "請求書 合計 12,800円", fill="black", font=font)
    draw.text((60, 180), "Invoice Total 12800", fill="black", font=font)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    png_data = buf.getvalue()

    doc = ImageParser().parse(_make_parse_input("png", png_data, run_ocr=True, languages="jpn+eng"))
    full_text = " ".join(b.text for b in doc.blocks())
    assert "請求書" in full_text or "合計" in full_text
    assert "Invoice" in full_text or "Total" in full_text or "12800" in full_text
    assert doc.metadata["image"]["metadataStripped"] is True
    assert doc.metadata["ocr"]["engine"] == "tesseract"
    assert doc.metadata["ocr"]["transformId"] == "ocr:raw-pixels:1"
    assert doc.metadata["qualityReport"]["lowResolution"] is False
    assert doc.metadata["qualityReport"]["isBlurry"] is False
    assert all("ocr_unverified" in b.flags for b in doc.blocks())


def _build_oriented_jpeg_with_ground_truth(
    orientation: int,
    text: str,
    *,
    upright_size: tuple[int, int] = (800, 500),
    text_pos: tuple[int, int] = (80, 70),
) -> tuple[bytes, tuple[int, int], tuple[int, int, int, int]]:
    """Render upright text image, rotate raw pixels inversely for `orientation`, embed EXIF orientation + GPS,
    and return (jpeg_bytes, (raw_w, raw_h), ground_truth_raw_bbox)."""
    font = _find_cjk_font(48)
    upright = Image.new("RGB", upright_size, "white")
    draw = ImageDraw.Draw(upright)
    draw.text(text_pos, text, fill="black", font=font)

    # Compute exact ink bounding box in upright coordinates
    upright_bbox = ImageOps.invert(upright.convert("L")).getbbox()
    assert upright_bbox is not None

    # Create raw stored image such that ImageOps.exif_transpose(raw) == upright
    if orientation == 3:
        raw_img = upright.transpose(Image.Transpose.ROTATE_180)
    elif orientation == 6:
        # exif_transpose(6) applies ROTATE_270 (90 CW), so inverse to create raw is ROTATE_90 (90 CCW)
        raw_img = upright.transpose(Image.Transpose.ROTATE_90)
    elif orientation == 8:
        # exif_transpose(8) applies ROTATE_90 (90 CCW), so inverse to create raw is ROTATE_270 (90 CW)
        raw_img = upright.transpose(Image.Transpose.ROTATE_270)
    else:
        raw_img = upright

    raw_w, raw_h = raw_img.size
    gt_raw_bbox = ImageOps.invert(raw_img.convert("L")).getbbox()
    assert gt_raw_bbox is not None

    exif = raw_img.getexif()
    exif[0x0112] = orientation
    # Add fake GPS/Camera Make metadata to verify stripping from all outputs
    exif[0x010F] = "SecretCameraMake"
    exif[0x0110] = "SecretCameraModel"
    buf = io.BytesIO()
    raw_img.save(buf, format="JPEG", quality=95, exif=exif.tobytes())
    return buf.getvalue(), (raw_w, raw_h), gt_raw_bbox


@pytest.mark.skipif(shutil.which("tesseract") is None, reason="tesseract binary not installed")
@pytest.mark.parametrize("orientation", [3, 6, 8])
def test_r9_real_exif_orientations_3_6_8_inverse_mapped_bboxes(orientation: int) -> None:
    jpeg_bytes, (raw_w, raw_h), gt_raw_bbox = _build_oriented_jpeg_with_ground_truth(
        orientation, "ALPHA99", upright_size=(800, 500), text_pos=(70, 60)
    )

    doc = ImageParser().parse(_make_parse_input("jpeg", jpeg_bytes, run_ocr=True, languages="eng"))
    assert doc.metadata["image"]["exifOrientation"] == orientation
    assert doc.metadata["image"]["metadataStripped"] is True
    assert "SecretCameraMake" not in str(doc.metadata)
    assert "OCR_COORDINATES_EXIF_UNCORRECTED" not in doc.warnings
    assert doc.metadata["ocr"]["transformId"] == f"ocr:exif-inv-{orientation}:1"
    assert doc.metadata["ocr"]["exifInverseApplied"] is True
    assert doc.metadata["ocr"]["transformMatrix"] == [
        list(row) for row in exif_inverse_matrix(orientation, raw_w, raw_h)
    ]

    blocks = doc.blocks()
    assert blocks, f"Expected OCR text for orientation {orientation}"
    assert any("ALPHA" in b.text.upper() or "99" in b.text for b in blocks)

    # Combine all OCR region bboxes in raw pixel coordinates and compare to ground truth
    xs0, ys0, xs1, ys1 = [], [], [], []
    for b in blocks:
        assert b.locator.transform_id == f"ocr:exif-inv-{orientation}:1"
        assert b.locator.source_width_px == raw_w
        assert b.locator.source_height_px == raw_h
        assert b.locator.normalized_bbox is not None
        nx0, ny0, nx1, ny1 = b.locator.normalized_bbox
        xs0.append(nx0 * raw_w)
        ys0.append(ny0 * raw_h)
        xs1.append(nx1 * raw_w)
        ys1.append(ny1 * raw_h)

    ocr_box = (min(xs0), min(ys0), max(xs1), max(ys1))
    # Verify OCR inverse-mapped bbox closely matches the ground-truth text box in original unrotated pixels
    tol = 30.0
    assert abs(ocr_box[0] - gt_raw_bbox[0]) <= tol, f"x0 mismatch: ocr={ocr_box}, gt={gt_raw_bbox}"
    assert abs(ocr_box[1] - gt_raw_bbox[1]) <= tol, f"y0 mismatch: ocr={ocr_box}, gt={gt_raw_bbox}"
    assert abs(ocr_box[2] - gt_raw_bbox[2]) <= tol, f"x1 mismatch: ocr={ocr_box}, gt={gt_raw_bbox}"
    assert abs(ocr_box[3] - gt_raw_bbox[3]) <= tol, f"y1 mismatch: ocr={ocr_box}, gt={gt_raw_bbox}"


def test_r9_quality_detection_blur_low_res_and_blank() -> None:
    font = _find_cjk_font(36)

    # 1. Low-resolution image
    low_res = Image.new("RGB", (120, 80), "white")
    ImageDraw.Draw(low_res).rectangle([10, 10, 110, 70], outline="black", width=2)
    b1 = io.BytesIO()
    low_res.save(b1, format="PNG")
    doc_low = ImageParser().parse(_make_parse_input("png", b1.getvalue(), run_ocr=False))
    assert doc_low.metadata["qualityReport"]["lowResolution"] is True
    assert "IMAGE_LOW_RESOLUTION" in doc_low.warnings

    # 2. Heavily blurred image
    sharp = Image.new("RGB", (800, 320), "white")
    d = ImageDraw.Draw(sharp)
    d.text((60, 80), "Invoice Total 99,000 JPY", fill="black", font=font)
    blurred = sharp.filter(ImageFilter.GaussianBlur(radius=5))
    b2 = io.BytesIO()
    blurred.save(b2, format="PNG")
    doc_blur = ImageParser().parse(_make_parse_input("png", b2.getvalue(), run_ocr=False))
    assert doc_blur.metadata["qualityReport"]["isBlurry"] is True
    assert "IMAGE_BLURRY" in doc_blur.warnings

    # 3. Blank image
    blank = Image.new("RGB", (600, 400), "white")
    b3 = io.BytesIO()
    blank.save(b3, format="PNG")
    doc_blank = ImageParser().parse(_make_parse_input("png", b3.getvalue(), run_ocr=False))
    assert doc_blank.metadata["qualityReport"]["isBlank"] is True
    assert "IMAGE_BLANK" in doc_blank.warnings


def test_r9_low_confidence_ocr_gating_never_promotes_to_verified(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Verify OCR regions < 0.60 are marked low_confidence and NO OCR result is ever marked verified."""
    img = Image.new("RGB", (640, 360), "white")
    ImageDraw.Draw(img).rectangle([40, 40, 600, 300], outline="black", width=3)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    png_data = buf.getvalue()

    def _fake_run(self: TesseractOcr, image: bytes, **kwargs: Any) -> OcrResult:
        del self, image, kwargs
        return OcrResult(
            text="¥12,800\nUnclearText",
            regions=(
                OcrRegion(text="¥12,800", confidence=95.0, left=50, top=50, width=180, height=40),
                OcrRegion(text="UnclearText", confidence=42.0, left=50, top=140, width=200, height=40),
            ),
            engine="tesseract",
            engine_version="tesseract 5.x-test",
            languages="jpn+eng",
            language_pack_digest="sha256:test",
            transform_id="ocr:raw-pixels:1",
        )

    monkeypatch.setattr(TesseractOcr, "available", lambda self: True)
    monkeypatch.setattr(TesseractOcr, "run", _fake_run)

    evidence_store = CanonicalEvidenceStore()
    service = MultimodalService(
        store=InMemoryStore(),
        blobs=QuarantineBlobStore(tmp_path / "blobs", max_file_bytes=MmiLimits().max_file_bytes),
        executor=InProcessParserExecutor(DEFAULT_REGISTRY),
        evidence_store=evidence_store,
    )
    principal = Principal(str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4()))
    art = _upload_admit(service, principal, filename="scan.png", media_type="image/png", raw=png_data)
    req = MmiRequestV1(
        source_artifact_id=art["artifactId"],
        source=MmiSource(kind="user_upload", acquired_at=_iso_now()),
        requested_fields=("amount",),
        preferred_locale="ja-JP",
        allow_local_ocr=True,
        idempotency_key="parse-ocr-gate",
        deadline_at=_iso_now(60),
    )
    job = service.start_parse(principal, art["artifactId"], request=req, idempotency_key="parse-ocr-gate")
    finished = service.run_job(principal, job.id)
    assert finished.status == "succeeded"

    evd = evidence_store.query_evidence_by_artifact(principal.tenant_id, art["artifactId"])
    assert len(evd) >= 2
    # NO OCR evidence may ever be marked 'verified'
    assert all(e.verification_status != "verified" for e in evd)
    # Low-confidence region (< 60%) MUST be marked 'low_confidence'
    low_conf = [e for e in evd if e.verification_status == "low_confidence"]
    assert any("UnclearText" in e.claim_summary for e in low_conf)
    # High-confidence OCR region stays 'unverified', never 'verified'
    high_conf = [e for e in evd if "12,800" in e.claim_summary]
    assert high_conf and all(e.verification_status == "unverified" for e in high_conf)
