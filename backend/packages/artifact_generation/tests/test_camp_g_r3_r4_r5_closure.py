"""Comprehensive CAMP-G Wave G2 tests for R2/R3/R4/R5 & SPEC-GAP-0065/0067/0072."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import docx
import openpyxl
import pptx
import pytest
from aiagent_api.artifact_gen_routes import build_artifact_gen_router
from aiagent_artifact_generation.contracts import (
    ArtifactGenError,
    GenerationLimits,
    GenerationRequestV1,
    PptxPlanV1,
    RevisionRequestV1,
    XlsxCellPatchV1,
    XlsxPlanV1,
)
from aiagent_artifact_generation.inspector import detect_visual_qa_capabilities, inspect_artifact
from aiagent_artifact_generation.repair import RepairAction, RepairBounds, RepairPlan
from aiagent_artifact_generation.service import ArtifactGenerationService
from aiagent_artifact_generation.store import (
    ArtifactGenBlobStore,
    InMemoryAdmittedImageResolver,
    InMemoryArtifactGenStore,
    Principal,
)
from aiagent_artifact_generation.worker import SubprocessArtifactWorker
from aiagent_core.commands import Scope
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
from pptx.util import Inches


def _principal(suffix: str = "1") -> Principal:
    return Principal(
        tenant_id=f"01940000-0000-7000-8000-00000000000{suffix}",
        owner_user_id=f"01940000-0000-7000-8000-00000000010{suffix}",
        workspace_id=f"01940000-0000-7000-8000-00000000020{suffix}",
    )


def _make_service(
    tmp_path: Path,
    *,
    repair_bounds: RepairBounds | None = None,
    repair_planner: Any = None,
) -> ArtifactGenerationService:
    key = bytes.fromhex("33" * 32)
    limits = GenerationLimits()
    blobs = ArtifactGenBlobStore(
        tmp_path / "blobs",
        max_file_bytes=limits.max_output_bytes,
        encryption_keys={"k1": key},
        active_key_id="k1",
        require_encryption=True,
    )
    return ArtifactGenerationService(
        store=InMemoryArtifactGenStore(),
        blobs=blobs,
        worker=SubprocessArtifactWorker(),
        image_resolver=InMemoryAdmittedImageResolver(),
        limits=limits,
        repair_bounds=repair_bounds,
        repair_planner=repair_planner,
    )


def _make_api_client(tmp_path: Path) -> TestClient:
    app = FastAPI()

    async def auth_scope(x_test_user: str | None = Header(default="u1")) -> Scope:
        if x_test_user == "u1":
            return Scope(
                tenant_id="01940000-0000-7000-8000-000000000001",
                user_id="01940000-0000-7000-8000-000000000101",
                workspace_id="01940000-0000-7000-8000-000000000201",
            )
        raise HTTPException(401, "unauthenticated")

    router = build_artifact_gen_router(
        lambda: None,
        auth_scope,
        blob_root=tmp_path / "api_blobs",
        store=InMemoryArtifactGenStore(),
        profile="test",
    )
    app.include_router(router)
    return TestClient(app)


# ---------------------------------------------------------------------------
# SPEC-GAP-0072: Dead attributes removed from ArtifactGenerationService
# ---------------------------------------------------------------------------


def test_spec_gap_0072_dead_attributes_removed_from_service(tmp_path: Path) -> None:
    svc = _make_service(tmp_path)
    assert not hasattr(svc, "version_store")
    assert not hasattr(svc, "deckcraft_probe")
    assert not hasattr(svc, "_inspect_and_repair")


# ---------------------------------------------------------------------------
# R3: Real Structural & Visual Inspection (PDF / PPTX / DOCX / XLSX)
# ---------------------------------------------------------------------------


def test_r3_pptx_overlapping_bbox_and_cjk_garbling_detection() -> None:
    # Build a real PPTX with two deliberately overlapping textboxes and a replacement char '\ufffd'
    prs = pptx.Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    tb1 = slide.shapes.add_textbox(Inches(1.0), Inches(1.0), Inches(5.0), Inches(2.0))
    tb1.text_frame.text = "日本語タイトル"
    tb2 = slide.shapes.add_textbox(Inches(1.5), Inches(1.2), Inches(5.0), Inches(2.0))
    tb2.text_frame.text = "重複テキスト \ufffd"
    buf = io.BytesIO()
    prs.save(buf)

    plan = PptxPlanV1(
        title="日本語タイトル",
        slides=[{"layout": "title_content", "title": "日本語タイトル", "bullets": ["重複テキスト"]}],
    )
    report = inspect_artifact(buf.getvalue(), "pptx", plan, font_status="office_font_tag:Yu Gothic", warnings=[])
    codes = {d["code"] for d in report.defects}
    assert "OVERLAPPING_BBOX" in codes
    assert "CJK_GARBLING" in codes
    assert report.passed is False  # CJK_GARBLING is error severity
    assert report.inspection_capabilities["structuralQa"] is True


def test_r3_xlsx_formula_error_invalid_ref_chart_ref_and_print_layout() -> None:
    # Build a real XLSX containing formula errors, unknown sheet ref, inverted range, and missing chart
    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.title = "売上"
    ws["A1"] = "項目"
    ws["B1"] = "金額"
    ws["A2"] = "A"
    ws["B2"] = 100
    ws["A3"] = "エラー"
    ws["B3"] = "#DIV/0!"
    ws["A4"] = "不正参照"
    ws["B4"] = "=SUM(NoSuchSheet!A1:A3)"
    ws["A5"] = "逆転範囲"
    ws["B5"] = "=SUM(B5:B2)"
    buf = io.BytesIO()
    wb.save(buf)
    wb.close()

    plan = XlsxPlanV1(
        title="売上表",
        sheets=[
            {
                "name": "売上",
                "rows": [
                    ["項目", "金額"],
                    ["A", 100],
                    ["エラー", "#DIV/0!"],
                    ["不正参照", {"kind": "formula", "formula": "=SUM(NoSuchSheet!A1:A3)"}],
                    ["逆転範囲", {"kind": "formula", "formula": "=SUM(B5:B2)"}],
                ],
                "chart": {
                    "chartType": "column",
                    "title": "売上グラフ",
                    "categoriesRange": "A2:A20",
                    "valuesRange": "B2:B20",
                    "anchorCell": "D2",
                },
            }
        ],
    )
    report = inspect_artifact(buf.getvalue(), "xlsx", plan, font_status="spreadsheet_default", warnings=[])
    codes = {d["code"] for d in report.defects}
    assert "FORMULA_ERROR" in codes
    assert "INVALID_CELL_REF" in codes
    assert "INVALID_CHART_REF" in codes
    assert report.passed is False
    assert report.structured_preview is not None
    assert "printLayout" in report.structured_preview["sheets"][0]

    # Corrupt workbook rejected fail-closed
    with pytest.raises(ArtifactGenError) as exc_corrupt:
        inspect_artifact(b"not-a-zip-workbook", "xlsx", plan, font_status="spreadsheet_default", warnings=[])
    assert exc_corrupt.value.code == "VERIFICATION_FAILED"


def test_r3_visual_raster_qa_active_and_unavailable_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    svc = _make_service(tmp_path)
    owner = _principal("1")
    caps = detect_visual_qa_capabilities()

    # 1. With real pdftoppm installed, PDF visual QA performs real rasterization
    pdf_req = GenerationRequestV1(
        format="pdf",
        fileName="visual_qa.pdf",
        plan={
            "title": "ビジュアルQAテスト",
            "language": "ja",
            "blocks": [
                {"kind": "heading", "text": "概要", "level": 1},
                {"kind": "paragraph", "text": "実レンダリングされたPDFのピクセル検査。"},
            ],
        },
    )
    res_on = svc.generate(owner, pdf_req)
    if caps["pdftoppmAvailable"]:
        assert res_on["inspection"]["visualQaPerformed"] is True
        assert res_on["inspection"]["visualPreviewAvailable"] is True
        assert res_on["inspection"]["visualQaMetrics"]["renderedPages"] >= 1
        assert res_on["inspection"]["visualQaMetrics"]["tool"] == "pdftoppm+PIL"

    # 2. When visual QA tools are unavailable, explicitly records visualQaPerformed=False + limitations
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    res_off = svc.generate(
        owner,
        GenerationRequestV1(
            format="pdf",
            fileName="visual_qa_off.pdf",
            plan=pdf_req.plan,
        ),
    )
    assert res_off["inspection"]["visualQaPerformed"] is False
    assert res_off["inspection"]["visualPreviewAvailable"] is False
    assert res_off["inspection"]["inspectionLimitations"]


# ---------------------------------------------------------------------------
# R4: Automated Repair & Re-render Loop + Content Fidelity + Safe Rollback
# ---------------------------------------------------------------------------


def test_r4_pptx_overflow_auto_repair_changes_bytes_fixes_defects_and_preserves_fidelity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    svc = _make_service(tmp_path, repair_bounds=RepairBounds(max_repair_rounds=2, repair_timeout_sec=15.0))
    owner = _principal("1")

    # Inject a real TEXT_OVERFLOW defect (10 bullets with numeric values and citations)
    bullets = [
        f"項目{i}: 売上高 12,{300 + i}円 を達成し、自動化率 {80 + i}% を記録しました [ev-{i}]。" for i in range(1, 11)
    ]
    res = svc.generate(
        owner,
        GenerationRequestV1(
            format="pptx",
            fileName="overflow_deck.pptx",
            plan={
                "title": "過密スライド修復テスト",
                "slides": [
                    {"layout": "title", "title": "表紙"},
                    {"layout": "title_content", "title": "詳細データ", "bullets": bullets},
                ],
            },
        ),
    )
    assert res["status"] == "done"
    rs = res["repairState"]
    assert rs["repaired"] is True
    assert rs["rolledBack"] is False
    assert rs["roundsAttempted"] >= 1
    assert rs["originalArtifact"]["defectCount"] > 0
    assert rs["verifiedRevision"]["source"] == "repaired"
    assert rs["verifiedRevision"]["defectCount"] < rs["originalArtifact"]["defectCount"]
    assert rs["verifiedRevision"]["sha256"] != rs["originalArtifact"]["sha256"]
    assert any(c["status"] == "ACCEPTED" and c["fidelityPreserved"] is True for c in rs["repairCandidates"])
    assert rs["rejectedRevisions"] == []

    # Verify reopened repaired PPTX has continuation slides AND preserves every single number & citation!
    _, raw = svc.download_artifact(owner, res["artifact"]["artifactId"])
    prs = pptx.Presentation(io.BytesIO(raw))
    assert len(prs.slides) > 2
    all_slide_text = "\n".join(sh.text_frame.text for sl in prs.slides for sh in sl.shapes if sh.has_text_frame)
    for i in range(1, 11):
        assert f"12,{300 + i}" in all_slide_text
        assert f"{80 + i}%" in all_slide_text
        assert f"[ev-{i}]" in all_slide_text


def test_r4_degraded_or_fidelity_violating_repair_candidate_is_rejected_and_rolled_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    owner = _principal("1")

    # 1. Planner that drops numeric/citation content -> rejected for CONTENT_FIDELITY_VIOLATION and rolled back
    def _dropping_planner(fmt: Any, plan_dict: dict[str, Any], defects: list[dict[str, Any]], *, round_number: int = 1):
        mutated = dict(plan_dict)
        mutated["slides"] = [
            {"layout": "title", "title": "表紙"},
            {"layout": "title_content", "title": "詳細", "bullets": ["要約のみ"]},  # Dropped numbers & citations!
        ]
        return mutated, RepairPlan(
            round_number=round_number,
            actions=[RepairAction("TEXT_OVERFLOW", "slide:2", "truncate", "Badly truncated")],
            target_defects=defects,
        )

    svc = _make_service(tmp_path / "rb1", repair_planner=_dropping_planner)
    bullets = [f"重要データ{i}: 金額 99,{100 + i}円 [ev-{i}]" for i in range(1, 10)]
    res = svc.generate(
        owner,
        GenerationRequestV1(
            format="pptx",
            fileName="rollback_fidelity.pptx",
            plan={
                "title": "ロールバック検証",
                "slides": [
                    {"layout": "title", "title": "表紙"},
                    {"layout": "title_content", "title": "詳細", "bullets": bullets},
                ],
            },
        ),
    )
    rs = res["repairState"]
    assert rs["repaired"] is False
    assert rs["rolledBack"] is True
    assert rs["verifiedRevision"]["source"] == "original"
    assert rs["verifiedRevision"]["sha256"] == rs["originalArtifact"]["sha256"]
    assert len(rs["rejectedRevisions"]) == 1
    assert "CONTENT_FIDELITY_VIOLATION" in rs["rejectedRevisions"][0]["reason"]

    # 2. Planner that increases defects (adds a blank slide while keeping overflow) -> rejected & rolled back
    def _worsening_planner(
        fmt: Any, plan_dict: dict[str, Any], defects: list[dict[str, Any]], *, round_number: int = 1
    ):
        import copy

        mutated = copy.deepcopy(plan_dict)
        mutated["slides"].append({"layout": "blank", "title": "空スライド"})
        return mutated, RepairPlan(
            round_number=round_number,
            actions=[RepairAction("TEXT_OVERFLOW", "slide:2", "add_blank", "Worsened deck")],
            target_defects=defects,
        )

    svc2 = _make_service(tmp_path / "rb2", repair_planner=_worsening_planner)
    res2 = svc2.generate(
        owner,
        GenerationRequestV1(
            format="pptx",
            fileName="rollback_worse.pptx",
            plan={
                "title": "劣化ロールバック検証",
                "slides": [
                    {"layout": "title", "title": "表紙"},
                    {"layout": "title_content", "title": "詳細", "bullets": bullets},
                ],
            },
        ),
    )
    rs2 = res2["repairState"]
    assert rs2["repaired"] is False
    assert rs2["rolledBack"] is True
    assert rs2["verifiedRevision"]["source"] == "original"
    assert rs2["rejectedRevisions"][0]["reason"] == "DEFECT_COUNT_INCREASED_OR_REGRESSED"


def test_r4_unrepairable_xlsx_formula_error_fails_closed(tmp_path: Path) -> None:
    svc = _make_service(tmp_path)
    owner = _principal("1")
    with pytest.raises(ArtifactGenError) as exc:
        svc.generate(
            owner,
            GenerationRequestV1(
                format="xlsx",
                fileName="broken_formula.xlsx",
                plan={
                    "title": "壊れた数式",
                    "sheets": [
                        {
                            "name": "Data",
                            "rows": [
                                ["Item", "Val"],
                                ["Bad", {"kind": "formula", "formula": "=SUM(GhostSheet!A1:A2)"}],
                            ],
                        }
                    ],
                },
            ),
        )
    assert exc.value.code == "QUALITY_CHECK_FAILED"


# ---------------------------------------------------------------------------
# R5: Artifact Revision & Instruction Fidelity + Version Compare & Rollback
# ---------------------------------------------------------------------------


def test_r5_pptx_instruction_revision_targets_slide_and_preserves_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    svc = _make_service(tmp_path)
    owner = _principal("1")

    v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="pptx",
            fileName="deck.pptx",
            plan={
                "title": "企画書",
                "slides": [
                    {"layout": "title", "title": "表紙スライド"},
                    {"layout": "title_content", "title": "背景と課題", "bullets": ["現状課題A"]},
                    {"layout": "title_content", "title": "結論v1", "bullets": ["初期案"]},
                ],
            },
        ),
    )
    v1_id = v1["artifact"]["artifactId"]

    # Instruction-only revision targeting slide 3
    v2 = svc.revise(
        owner,
        v1_id,
        RevisionRequestV1(instruction="スライド3のタイトルを「最終結論v2」に変更"),
    )
    v2_id = v2["artifact"]["artifactId"]
    assert v2["artifact"]["version"] == 2
    assert v2["revisionPlan"]["targetScope"] == ["slide:3"]
    assert "slide:1" in v2["revisionPlan"]["preservedElements"]
    assert "slide:2" in v2["revisionPlan"]["preservedElements"]
    assert v2["artifact"]["sha256"] != v1["artifact"]["sha256"]

    _, v2_bytes = svc.download_artifact(owner, v2_id)
    prs = pptx.Presentation(io.BytesIO(v2_bytes))
    assert "表紙スライド" in "\n".join(s.text_frame.text for s in prs.slides[0].shapes if s.has_text_frame)
    assert "背景と課題" in "\n".join(s.text_frame.text for s in prs.slides[1].shapes if s.has_text_frame)
    assert "最終結論v2" in "\n".join(s.text_frame.text for s in prs.slides[2].shapes if s.has_text_frame)

    # Zero-effective-change instruction MUST NOT emit byte-identical copy
    with pytest.raises(ArtifactGenError) as exc_noop:
        svc.revise(owner, v2_id, RevisionRequestV1(instruction="よろしくお願いします"))
    assert exc_noop.value.code == "REVISION_NO_EFFECTIVE_CHANGE"

    # Unsupported revision element (VBA macro / animation) MUST fail explicitly
    with pytest.raises(ArtifactGenError) as exc_unsup:
        svc.revise(owner, v2_id, RevisionRequestV1(instruction="スライド2にアニメーションを追加してください"))
    assert exc_unsup.value.code == "UNSUPPORTED_REVISION_ELEMENT"


def test_r5_docx_html_xlsx_targeted_revisions_preserve_untouched_parts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    svc = _make_service(tmp_path)
    owner = _principal("1")

    # 1. DOCX instruction targeting section 2
    doc_v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="docx",
            fileName="report.docx",
            plan={
                "title": "月次レポート",
                "blocks": [
                    {"kind": "heading", "text": "1. 概要", "level": 1},
                    {"kind": "paragraph", "text": "不変の概要テキスト"},
                    {"kind": "heading", "text": "2. 結果", "level": 1},
                    {"kind": "paragraph", "text": "旧結果テキスト"},
                ],
            },
        ),
    )
    doc_v2 = svc.revise(
        owner,
        doc_v1["artifact"]["artifactId"],
        RevisionRequestV1(instruction="セクション2の本文を「最新の検証結果テキスト」に変更"),
    )
    assert "section:2" in doc_v2["revisionPlan"]["targetScope"]
    assert "section:1" in doc_v2["revisionPlan"]["preservedElements"]
    _, doc_bytes = svc.download_artifact(owner, doc_v2["artifact"]["artifactId"])
    reopened_doc = docx.Document(io.BytesIO(doc_bytes))
    doc_text = "\n".join(p.text for p in reopened_doc.paragraphs)
    assert "不変の概要テキスト" in doc_text
    assert "最新の検証結果テキスト" in doc_text
    assert "旧結果テキスト" not in doc_text

    # 2. XLSX instruction + cellUpdates preserving untouched sheet
    xl_v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="xlsx",
            fileName="budget.xlsx",
            plan={
                "title": "予算表",
                "sheets": [
                    {
                        "name": "売上",
                        "rows": [
                            ["項目", "金額"],
                            ["製品A", 1000],
                            ["製品B", 2000],
                            ["合計", {"kind": "formula", "formula": "=SUM(B2:B3)"}],
                        ],
                    },
                    {
                        "name": "備考",
                        "rows": [["メモ", "不変シート"]],
                    },
                ],
            },
        ),
    )
    xl_v2 = svc.revise(
        owner,
        xl_v1["artifact"]["artifactId"],
        RevisionRequestV1(instruction="シート売上 B2を3500に変更"),
    )
    assert "sheet:売上!B2" in xl_v2["revisionPlan"]["targetScope"]
    assert "sheet:備考" in xl_v2["revisionPlan"]["preservedElements"]
    _, xl_bytes = svc.download_artifact(owner, xl_v2["artifact"]["artifactId"])
    wb = openpyxl.load_workbook(io.BytesIO(xl_bytes), data_only=False)
    try:
        assert wb["売上"]["B2"].value == 3500
        assert wb["売上"]["B3"].value == 2000
        assert wb["売上"]["B4"].value == "=SUM(B2:B3)"
        assert wb["備考"]["B1"].value == "不変シート"
    finally:
        wb.close()

    # Structured cellUpdates also works
    xl_v3 = svc.revise(
        owner,
        xl_v2["artifact"]["artifactId"],
        RevisionRequestV1(cellUpdates=[XlsxCellPatchV1(sheet="売上", cell="B3", value=4500)]),
    )
    _, xl3_bytes = svc.download_artifact(owner, xl_v3["artifact"]["artifactId"])
    wb3 = openpyxl.load_workbook(io.BytesIO(xl3_bytes), data_only=False)
    try:
        assert wb3["売上"]["B2"].value == 3500
        assert wb3["売上"]["B3"].value == 4500
    finally:
        wb3.close()


def test_r5_api_compare_and_rollback_preserve_immutable_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    client = _make_api_client(tmp_path)

    # Create v1
    r1 = client.post(
        "/v1/artifacts/generated",
        headers={"X-Test-User": "u1"},
        json={
            "format": "html",
            "fileName": "brief.html",
            "plan": {
                "title": "計画書v1",
                "sections": [
                    {"heading": "目的", "paragraphs": ["初版の目的"]},
                    {"heading": "詳細", "paragraphs": ["不変の詳細"]},
                ],
            },
        },
    )
    assert r1.status_code == 201
    v1_id = r1.json()["artifact"]["artifactId"]

    # Revise via instruction -> v2
    r2 = client.post(
        f"/v1/artifacts/generated/{v1_id}/revise",
        headers={"X-Test-User": "u1"},
        json={"instruction": "セクション1の本文を「改訂版の目的」に変更"},
    )
    assert r2.status_code == 201, r2.text
    v2_id = r2.json()["artifact"]["artifactId"]
    assert r2.json()["artifact"]["version"] == 2
    assert r2.json()["revisionPlan"]["targetScope"] == ["section:1"]

    # Compare v1 vs v2
    cmp_res = client.get(
        f"/v1/artifacts/generated/{v1_id}/compare?other_id={v2_id}",
        headers={"X-Test-User": "u1"},
    )
    assert cmp_res.status_code == 200
    cmp_body = cmp_res.json()
    assert cmp_body["sameVersionGroup"] is True
    assert cmp_body["sha256Changed"] is True
    assert "section:1" in cmp_body["planDiff"]["changedElements"]

    # Rollback v2 -> restores v1 content as v3 while keeping v1 and v2 immutable!
    rb_res = client.post(
        f"/v1/artifacts/generated/{v2_id}/rollback",
        headers={"X-Test-User": "u1"},
        json={"targetVersion": 1},
    )
    assert rb_res.status_code == 201, rb_res.text
    rb_body = rb_res.json()
    v3_id = rb_body["artifact"]["artifactId"]
    assert rb_body["artifact"]["version"] == 3
    assert rb_body["rollback"]["restoredFromVersion"] == 1
    assert rb_body["rollback"]["preservedOriginalVersions"] is True

    # Download v1, v2, v3 and verify immutability + restored content
    dl1 = client.get(f"/v1/artifacts/generated/{v1_id}/download", headers={"X-Test-User": "u1"})
    dl2 = client.get(f"/v1/artifacts/generated/{v2_id}/download", headers={"X-Test-User": "u1"})
    dl3 = client.get(f"/v1/artifacts/generated/{v3_id}/download", headers={"X-Test-User": "u1"})
    assert "初版の目的" in dl1.text
    assert "改訂版の目的" in dl2.text
    assert "初版の目的" in dl3.text
    assert "不変の詳細" in dl3.text
