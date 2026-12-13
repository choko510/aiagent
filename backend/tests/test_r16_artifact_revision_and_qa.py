"""Comprehensive CAMP-G R16-06, R16-07, and R16-08 tests on real persisted artifacts."""

from __future__ import annotations

import hashlib
import io
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import docx
import openpyxl
import pptx
import pytest
from aiagent_artifact_generation.contracts import (
    ArtifactGenError,
    GenerationLimits,
    GenerationRequestV1,
    PptxPlanV1,
    RevisionRequestV1,
)
from aiagent_artifact_generation.deckcraft_protocol import (
    DECKCRAFT_EXTERNAL_GATE_ID,
    DECKCRAFT_PINNED_UPSTREAM_VERSION,
    inspect_deckcraft_backend,
    verify_deckcraft_binary,
)
from aiagent_artifact_generation.inspector import _extract_pdf_text_chunks, detect_visual_qa_capabilities
from aiagent_artifact_generation.renderers import render_plan
from aiagent_artifact_generation.repair import (
    RepairAction,
    RepairBounds,
    RepairPlan,
    verify_content_fidelity,
)
from aiagent_artifact_generation.revision import GatewayRevisionPlanV1
from aiagent_artifact_generation.service import ArtifactGenerationService
from aiagent_artifact_generation.store import (
    ArtifactGenBlobStore,
    InMemoryAdmittedImageResolver,
    InMemoryArtifactGenStore,
    Principal,
)
from aiagent_artifact_generation.worker import SubprocessArtifactWorker


def _principal(suffix: str = "1") -> Principal:
    return Principal(
        tenant_id=f"01950000-0000-7000-8000-00000000000{suffix}",
        owner_user_id=f"01950000-0000-7000-8000-00000000010{suffix}",
        workspace_id=f"01950000-0000-7000-8000-00000000020{suffix}",
    )


def _make_service(
    tmp_path: Path,
    *,
    repair_bounds: RepairBounds | None = None,
    repair_planner: Any = None,
    revision_gateway_adapter: Any = None,
) -> ArtifactGenerationService:
    key = bytes.fromhex("44" * 32)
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
        revision_gateway_adapter=revision_gateway_adapter,
    )


# ---------------------------------------------------------------------------
# R16-06: Artifact Revision Instruction Fidelity
# ---------------------------------------------------------------------------


def test_r16_06_pptx_slide_readability_improvement_jp_and_en(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    svc = _make_service(tmp_path)
    owner = _principal("1")

    v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="pptx",
            fileName="readability.pptx",
            plan={
                "title": "営業報告",
                "slides": [
                    {"layout": "title", "title": "表紙"},
                    {
                        "layout": "blank",
                        "title": "第2四半期サマリー",
                        "bullets": [
                            "なお、本件に関しては、売上高は12,500円となり、前年比85%の成長を達成したということになります [ev-1]。さらに新規顧客数は42件に増加したであると考えられます。",
                        ],
                    },
                    {"layout": "title_content", "title": "今後の計画", "bullets": ["不変スライド3"]},
                ],
            },
        ),
    )
    v1_id = v1["artifact"]["artifactId"]

    # JP instruction
    v2 = svc.revise(owner, v1_id, RevisionRequestV1(instruction="スライド2を読みやすくして"))
    assert v2["revisionStatus"] == "applied"
    assert "slide:2" in v2["revisionPlan"]["targetScope"]
    assert "slide:1" in v2["revisionPlan"]["preservedElements"]
    assert "slide:3" in v2["revisionPlan"]["preservedElements"]
    assert v2["artifact"]["sha256"] != v1["artifact"]["sha256"]

    _, v2_raw = svc.download_artifact(owner, v2["artifact"]["artifactId"])
    out_pptx = tmp_path / "persisted_v2.pptx"
    out_pptx.write_bytes(v2_raw)
    prs = pptx.Presentation(str(out_pptx))
    s2_text = "\n".join(sh.text_frame.text for sh in prs.slides[1].shapes if sh.has_text_frame)
    assert "12,500円" in s2_text
    assert "85%" in s2_text
    assert "[ev-1]" in s2_text
    assert "なお、本件に関しては" not in s2_text
    assert "不変スライド3" in "\n".join(sh.text_frame.text for sh in prs.slides[2].shapes if sh.has_text_frame)

    # EN instruction
    v3 = svc.revise(owner, v2["artifact"]["artifactId"], RevisionRequestV1(instruction="Make slide 2 more readable"))
    assert v3["revisionStatus"] == "applied"
    assert "slide:2" in v3["revisionPlan"]["targetScope"]
    _, v3_raw = svc.download_artifact(owner, v3["artifact"]["artifactId"])
    prs3 = pptx.Presentation(io.BytesIO(v3_raw))
    s2_text3 = "\n".join(sh.text_frame.text for sh in prs3.slides[1].shapes if sh.has_text_frame)
    assert "12,500円" in s2_text3
    assert "85%" in s2_text3


def test_r16_06_docx_and_pdf_section_shortening_jp_and_en(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    svc = _make_service(tmp_path)
    owner = _principal("1")

    long_para_jp = (
        "なお、本件に関しては、2026年度の売上目標は500万円であり、達成率は92%です [ev-2]。"
        "また、それに加えて、各拠点の運用体制や会議体の進行方法についても多角的に議論を重ねてきた経緯があります。"
        "さらに社内承認フローの細かな履歴や補足説明がここに長く続きます。"
    )
    long_para_en = (
        "It is very important to note that Q3 revenue reached $4.2M with 88% retention [ev-3]. "
        "Additionally, it should be noted that internal coordination meetings across regional offices continued throughout the quarter. "
        "Further background commentary extends this section with extra narrative detail."
    )

    # 1. DOCX JP shortening
    doc_v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="docx",
            fileName="shorten.docx",
            plan={
                "title": "事業報告",
                "blocks": [
                    {"kind": "heading", "text": "1. 概要", "level": 1},
                    {"kind": "paragraph", "text": long_para_jp},
                    {"kind": "heading", "text": "2. 補足", "level": 1},
                    {"kind": "paragraph", "text": "不変のセクション2本文"},
                ],
            },
        ),
    )
    doc_v2 = svc.revise(
        owner, doc_v1["artifact"]["artifactId"], RevisionRequestV1(instruction="セクション1を短く簡潔にして")
    )
    assert doc_v2["revisionStatus"] == "applied"
    assert doc_v2["editClassification"] == "content_edit"
    assert "section:1" in doc_v2["revisionPlan"]["targetScope"]
    assert "section:2" in doc_v2["revisionPlan"]["preservedElements"]

    _, doc_raw = svc.download_artifact(owner, doc_v2["artifact"]["artifactId"])
    doc_file = tmp_path / "shortened.docx"
    doc_file.write_bytes(doc_raw)
    reopened = docx.Document(str(doc_file))
    paras = [p.text for p in reopened.paragraphs if p.text.strip()]
    joined = "\n".join(paras)
    assert "500万円" in joined
    assert "92%" in joined
    assert "[ev-2]" in joined
    assert "不変のセクション2本文" in joined
    assert len(joined) < len(long_para_jp) + len("事業報告1. 概要2. 補足不変のセクション2本文")

    # 2. PDF EN shortening
    pdf_v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="pdf",
            fileName="shorten.pdf",
            plan={
                "title": "Quarterly Report",
                "language": "en",
                "blocks": [
                    {"kind": "heading", "text": "1. Executive Summary", "level": 1},
                    {"kind": "paragraph", "text": long_para_en},
                    {"kind": "heading", "text": "2. Appendix", "level": 1},
                    {"kind": "paragraph", "text": "Untouched appendix content."},
                ],
            },
        ),
    )
    pdf_v2 = svc.revise(owner, pdf_v1["artifact"]["artifactId"], RevisionRequestV1(instruction="Shorten section 1"))
    assert pdf_v2["revisionStatus"] == "applied"
    assert "section:1" in pdf_v2["revisionPlan"]["targetScope"]
    assert "section:2" in pdf_v2["revisionPlan"]["preservedElements"]

    _, pdf_raw = svc.download_artifact(owner, pdf_v2["artifact"]["artifactId"])
    pdf_file = tmp_path / "shortened.pdf"
    pdf_file.write_bytes(pdf_raw)
    pdf_text = "\n".join(_extract_pdf_text_chunks(pdf_file.read_bytes()))
    assert "$4.2M" in pdf_text
    assert "88%" in pdf_text
    assert "Untouched appendix content." in pdf_text
    assert "extra narrative detail" not in pdf_text


def test_r16_06_layout_only_preserves_table_data_verbatim_across_formats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    svc = _make_service(tmp_path)
    owner = _principal("1")

    headers = ["項目", "Q1", "Q2"]
    rows = [["製品A", "1,200", "1,500"], ["製品B", "800", "950"]]

    # 1. PPTX layout-only (JP)
    ppt_v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="pptx",
            fileName="table_layout.pptx",
            plan={
                "title": "売上表スライド",
                "slides": [
                    {"layout": "title_content", "title": "売上比較", "table": {"headers": headers, "rows": rows}},
                ],
            },
        ),
    )
    ppt_v2 = svc.revise(
        owner,
        ppt_v1["artifact"]["artifactId"],
        RevisionRequestV1(instruction="表のデータは変えずにレイアウトだけ整えて"),
    )
    assert ppt_v2["editClassification"] == "layout_edit"
    _, ppt_raw = svc.download_artifact(owner, ppt_v2["artifact"]["artifactId"])
    prs = pptx.Presentation(io.BytesIO(ppt_raw))
    tbl_shapes = [sh.table for sh in prs.slides[0].shapes if sh.has_table]
    assert len(tbl_shapes) == 1
    actual_rows = [[c.text.strip() for c in r.cells] for r in tbl_shapes[0].rows]
    assert actual_rows == [headers, *rows]

    # 2. DOCX layout-only (EN)
    doc_v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="docx",
            fileName="table_layout.docx",
            plan={
                "title": "Sales Table",
                "blocks": [
                    {"kind": "heading", "text": "Summary", "level": 1},
                    {"kind": "table", "headers": headers, "rows": rows},
                ],
            },
        ),
    )
    doc_v2 = svc.revise(
        owner,
        doc_v1["artifact"]["artifactId"],
        RevisionRequestV1(instruction="Adjust layout only without changing table data"),
    )
    assert doc_v2["editClassification"] == "layout_edit"
    _, doc_raw = svc.download_artifact(owner, doc_v2["artifact"]["artifactId"])
    reopened_doc = docx.Document(io.BytesIO(doc_raw))
    doc_tbl_rows = [[c.text.strip() for c in r.cells] for r in reopened_doc.tables[0].rows]
    assert doc_tbl_rows == [headers, *rows]

    # 3. XLSX layout-only (JP) -> adjusts column widths while keeping every cell & formula verbatim
    xl_v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="xlsx",
            fileName="table_layout.xlsx",
            plan={
                "title": "財務表",
                "sheets": [
                    {
                        "name": "Summary",
                        "rows": [
                            ["項目", "金額"],
                            ["製品A", 1200],
                            ["製品B", 800],
                            ["合計", {"kind": "formula", "formula": "=SUM(B2:B3)"}],
                        ],
                    }
                ],
            },
        ),
    )
    xl_v2 = svc.revise(
        owner,
        xl_v1["artifact"]["artifactId"],
        RevisionRequestV1(instruction="表のデータは変えずにレイアウトだけ整えて"),
    )
    assert xl_v2["editClassification"] == "layout_edit"
    _, xl_raw = svc.download_artifact(owner, xl_v2["artifact"]["artifactId"])
    wb = openpyxl.load_workbook(io.BytesIO(xl_raw), data_only=False)
    try:
        ws = wb["Summary"]
        assert ws["A2"].value == "製品A"
        assert ws["B2"].value == 1200
        assert ws["B3"].value == 800
        assert ws["B4"].value == "=SUM(B2:B3)"
        assert ws.column_dimensions["A"].width is not None
    finally:
        wb.close()

    # 4. PDF layout-only (EN)
    pdf_v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="pdf",
            fileName="table_layout.pdf",
            plan={
                "title": "Table PDF",
                "language": "ja",
                "blocks": [
                    {"kind": "heading", "text": "表セクション", "level": 1},
                    {"kind": "table", "headers": headers, "rows": rows},
                ],
            },
        ),
    )
    pdf_v2 = svc.revise(
        owner,
        pdf_v1["artifact"]["artifactId"],
        RevisionRequestV1(instruction="Adjust layout only without changing table data"),
    )
    assert pdf_v2["editClassification"] == "layout_edit"
    _, pdf_raw = svc.download_artifact(owner, pdf_v2["artifact"]["artifactId"])
    pdf_txt = "\n".join(_extract_pdf_text_chunks(pdf_raw))
    for token in ("項目", "製品A", "1,200", "製品B", "950"):
        assert token in pdf_txt


def test_r16_06_xlsx_cell_formula_update_preserves_other_sheets_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    svc = _make_service(tmp_path)
    owner = _principal("1")

    xl_v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="xlsx",
            fileName="multi_sheet.xlsx",
            plan={
                "title": "予実管理",
                "sheets": [
                    {
                        "name": "Summary",
                        "rows": [
                            ["項目", "金額"],
                            ["Q1", 1000],
                            ["Q2", 2000],
                            ["Q3", 3000],
                            ["合計", 0],
                        ],
                    },
                    {
                        "name": "Detail",
                        "rows": [["明細", "値"], ["行1", 123], ["行2", 456]],
                    },
                    {
                        "name": "Notes",
                        "rows": [["備考", "変更禁止シート"]],
                    },
                ],
            },
        ),
    )

    xl_v2 = svc.revise(
        owner,
        xl_v1["artifact"]["artifactId"],
        RevisionRequestV1(instruction="SummaryシートのB5を=SUM(B2:B4)に変更し、他のシートは維持して"),
    )
    assert xl_v2["revisionStatus"] == "applied"
    assert "sheet:Summary!B5" in xl_v2["revisionPlan"]["targetScope"]
    assert "sheet:Detail" in xl_v2["revisionPlan"]["preservedElements"]
    assert "sheet:Notes" in xl_v2["revisionPlan"]["preservedElements"]

    _, xl_raw = svc.download_artifact(owner, xl_v2["artifact"]["artifactId"])
    out_xlsx = tmp_path / "revised_formula.xlsx"
    out_xlsx.write_bytes(xl_raw)
    wb = openpyxl.load_workbook(str(out_xlsx), data_only=False)
    try:
        assert wb["Summary"]["B5"].value == "=SUM(B2:B4)"
        assert wb["Summary"]["B2"].value == 1000
        assert wb["Detail"]["B2"].value == 123
        assert wb["Detail"]["B3"].value == 456
        assert wb["Notes"]["B1"].value == "変更禁止シート"
    finally:
        wb.close()


def test_r16_06_multi_edit_compound_and_partial_apply_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    svc = _make_service(tmp_path)
    owner = _principal("1")

    v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="pptx",
            fileName="compound.pptx",
            plan={
                "title": "年次計画",
                "slides": [
                    {"layout": "title", "title": "旧表紙"},
                    {"layout": "title_content", "title": "KPI", "bullets": ["初期KPI"]},
                    {"layout": "title_content", "title": "まとめ", "bullets": ["不変まとめ"]},
                ],
            },
        ),
    )

    # Multi-edit compound instruction (2 slides in one request)
    v2 = svc.revise(
        owner,
        v1["artifact"]["artifactId"],
        RevisionRequestV1(
            instruction="スライド1のタイトルを「Q4最終報告」に変更し、スライド2に「自動化率92%達成」を追加して"
        ),
    )
    assert v2["revisionStatus"] == "applied"
    assert len(v2["revisionPlan"]["applied_edits"]) == 2
    assert set(v2["revisionPlan"]["targetScope"]) == {"slide:1", "slide:2"}
    assert v2["revisionPlan"]["preservedElements"] == ["slide:3"]

    _, v2_raw = svc.download_artifact(owner, v2["artifact"]["artifactId"])
    prs = pptx.Presentation(io.BytesIO(v2_raw))
    assert "Q4最終報告" in "\n".join(s.text_frame.text for s in prs.slides[0].shapes if s.has_text_frame)
    assert "自動化率92%達成" in "\n".join(s.text_frame.text for s in prs.slides[1].shapes if s.has_text_frame)

    # Partial apply: 1 valid edit + 1 missing target -> explicit partial_apply report
    v3 = svc.revise(
        owner,
        v2["artifact"]["artifactId"],
        RevisionRequestV1(instruction="スライド1のタイトルを「部分適用テスト」に変更し、スライド99を削除して"),
    )
    assert v3["revisionStatus"] == "partial_apply"
    rp = v3["revisionPlan"]
    assert rp["status"] == "partial_apply"
    assert len(rp["applied_edits"]) == 1
    assert len(rp["rejected_edits"]) == 1
    assert rp["rejected_edits"][0]["reason"] == "missing_target"

    # Mixed edit classification (layout + content in one compound request)
    v4 = svc.revise(
        owner,
        v3["artifact"]["artifactId"],
        RevisionRequestV1(instruction="スライド2を読みやすくして、スライド3のタイトルを「最終まとめ」に変更"),
    )
    assert v4["editClassification"] == "mixed"
    assert v4["revisionPlan"]["edit_classification"] == "mixed"


def test_r16_06_ambiguous_missing_and_unsupported_rejected_without_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    svc = _make_service(tmp_path)
    owner = _principal("1")

    ppt_v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="pptx",
            fileName="guard.pptx",
            plan={
                "title": "テスト資料",
                "slides": [
                    {"layout": "title", "title": "表紙"},
                    {"layout": "title_content", "title": "詳細A", "bullets": ["A1"]},
                    {"layout": "title_content", "title": "詳細B", "bullets": ["B1"]},
                ],
            },
        ),
    )
    ppt_id = ppt_v1["artifact"]["artifactId"]

    # Ambiguous target -> AMBIGUOUS_TARGET / clarification_needed
    with pytest.raises(ArtifactGenError) as exc_amb:
        svc.revise(owner, ppt_id, RevisionRequestV1(instruction="このスライドを読みやすくして"))
    assert exc_amb.value.code == "AMBIGUOUS_TARGET"
    assert "clarification_needed" in exc_amb.value.message

    # Missing target -> MISSING_TARGET
    with pytest.raises(ArtifactGenError) as exc_miss:
        svc.revise(owner, ppt_id, RevisionRequestV1(instruction="スライド99のタイトルを「不正」に変更"))
    assert exc_miss.value.code == "MISSING_TARGET"

    # Unsupported operation -> UNSUPPORTED_REVISION_ELEMENT (unsupported_operation)
    with pytest.raises(ArtifactGenError) as exc_unsup:
        svc.revise(owner, ppt_id, RevisionRequestV1(instruction="スライド2にVBAマクロを追加して"))
    assert exc_unsup.value.code == "UNSUPPORTED_REVISION_ELEMENT"
    assert "unsupported_operation" in exc_unsup.value.message

    # Multi-sheet workbook without sheet name -> AMBIGUOUS_TARGET
    xl_v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="xlsx",
            fileName="ambig.xlsx",
            plan={
                "title": "複数シート",
                "sheets": [
                    {"name": "SheetA", "rows": [["項目", "値"], ["x", 1]]},
                    {"name": "SheetB", "rows": [["項目", "値"], ["y", 2]]},
                ],
            },
        ),
    )
    with pytest.raises(ArtifactGenError) as exc_xl_amb:
        svc.revise(owner, xl_v1["artifact"]["artifactId"], RevisionRequestV1(instruction="B2を999に変更"))
    assert exc_xl_amb.value.code == "AMBIGUOUS_TARGET"

    # Non-existent sheet -> MISSING_TARGET
    with pytest.raises(ArtifactGenError) as exc_xl_miss:
        svc.revise(owner, xl_v1["artifact"]["artifactId"], RevisionRequestV1(instruction="GhostシートのB2を999に変更"))
    assert exc_xl_miss.value.code == "MISSING_TARGET"


def test_r16_06_model_gateway_revision_adapter_hook_and_schema_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    owner = _principal("1")

    class _ValidAdapter:
        def plan_revision(self, *, fmt: Any, parent_plan: dict[str, Any], instruction: str) -> GatewayRevisionPlanV1:
            return GatewayRevisionPlanV1(
                operations=[
                    {
                        "op": "update_slide_title",
                        "target": "slide:2",
                        "value": "経営層向けハイライト",
                        "classification": "content_edit",
                    }
                ]
            )

    svc = _make_service(tmp_path / "gw1", revision_gateway_adapter=_ValidAdapter())
    v1 = svc.generate(
        owner,
        GenerationRequestV1(
            format="pptx",
            fileName="gw.pptx",
            plan={
                "title": "企画",
                "slides": [
                    {"layout": "title", "title": "表紙"},
                    {"layout": "title_content", "title": "旧見出し", "bullets": ["項目1"]},
                ],
            },
        ),
    )
    v2 = svc.revise(
        owner,
        v1["artifact"]["artifactId"],
        RevisionRequestV1(instruction="エグゼクティブ向けに洗練された構成へ"),
    )
    assert v2["revisionPlan"]["plannerSource"] == "model_gateway_adapter"
    _, raw = svc.download_artifact(owner, v2["artifact"]["artifactId"])
    prs = pptx.Presentation(io.BytesIO(raw))
    assert "経営層向けハイライト" in "\n".join(s.text_frame.text for s in prs.slides[1].shapes if s.has_text_frame)

    # Malformed adapter output (extra field) MUST fail closed
    class _BadAdapter:
        def plan_revision(self, *, fmt: Any, parent_plan: dict[str, Any], instruction: str) -> dict[str, Any]:
            return {"operations": [{"op": "update_title", "target": "title", "value": "X", "evilExtra": True}]}

    svc_bad = _make_service(tmp_path / "gw2", revision_gateway_adapter=_BadAdapter())
    v1_bad = svc_bad.generate(
        owner,
        GenerationRequestV1(
            format="pptx",
            fileName="gw2.pptx",
            plan=v1["manifest"]["renderer"]
            and {
                "title": "企画",
                "slides": [{"layout": "title", "title": "表紙"}],
            },
        ),
    )
    with pytest.raises(ArtifactGenError) as exc_bad:
        svc_bad.revise(
            owner,
            v1_bad["artifact"]["artifactId"],
            RevisionRequestV1(instruction="抽象的な改善依頼"),
        )
    assert exc_bad.value.code == "INVALID_REVISION_PLAN"


# ---------------------------------------------------------------------------
# R16-07: Visual QA & Repair Acceptance Integrity
# ---------------------------------------------------------------------------


def test_r16_07_visual_qa_emits_visual_unverified_when_rasterizer_unavailable_or_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    svc = _make_service(tmp_path)
    owner = _principal("1")
    pdf_plan = {
        "title": "ビジュアルQA検証",
        "language": "ja",
        "blocks": [
            {"kind": "heading", "text": "セクション1", "level": 1},
            {"kind": "paragraph", "text": "実レンダリング検証テキスト。"},
        ],
    }

    # 1. With real pdftoppm available -> visual_qa_passed=True and visual_qa_status=VERIFIED
    caps = detect_visual_qa_capabilities()
    if caps["pdftoppmAvailable"]:
        res_ok = svc.generate(owner, GenerationRequestV1(format="pdf", fileName="ok.pdf", plan=pdf_plan))
        insp_ok = res_ok["inspection"]
        assert insp_ok["visualQaPerformed"] is True
        assert insp_ok["visual_qa_passed"] is True
        assert insp_ok["visual_qa_status"] == "VERIFIED"

    # 2. When rasterizer is disabled/unavailable -> NEVER visual_qa_passed=True, emits VISUAL_UNVERIFIED
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    res_off = svc.generate(owner, GenerationRequestV1(format="pdf", fileName="off.pdf", plan=pdf_plan))
    insp_off = res_off["inspection"]
    assert insp_off["visualQaPerformed"] is False
    assert insp_off["visual_qa_passed"] is False
    assert insp_off["visualQaPassed"] is False
    assert insp_off["visual_qa_status"] == "VISUAL_UNVERIFIED"
    assert insp_off["visualQaStatus"] == "VISUAL_UNVERIFIED"
    assert any(d["code"] == "VISUAL_UNVERIFIED" for d in insp_off["defects"])

    # 3. When pdftoppm subprocess fails (rc=1) -> emits VISUAL_UNVERIFIED
    monkeypatch.delenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", raising=False)
    from aiagent_artifact_generation import inspector as insp_mod

    orig_run = subprocess.run

    def _failing_pdftoppm(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        if cmd and "pdftoppm" in str(cmd[0]):
            return subprocess.CompletedProcess(cmd, 1, b"", b"pdftoppm failed")
        return orig_run(cmd, *args, **kwargs)

    monkeypatch.setattr(insp_mod.subprocess, "run", _failing_pdftoppm)
    # Run inspector directly on real PDF bytes so monkeypatch applies in-process
    _, pdf_bytes = svc.download_artifact(owner, res_off["artifact"]["artifactId"])
    from aiagent_artifact_generation.contracts import PdfPlanV1

    rep_fail = insp_mod.inspect_artifact(
        pdf_bytes, "pdf", PdfPlanV1.model_validate(pdf_plan), font_status="reportlab_cid:HeiseiKakuGo-W5", warnings=[]
    )
    assert rep_fail.visual_qa_performed is False
    assert rep_fail.inspection_capabilities["visual_qa_status"] == "VISUAL_UNVERIFIED"
    assert rep_fail.inspection_capabilities["visual_qa_passed"] is False
    assert any(d["code"] == "VISUAL_UNVERIFIED" for d in rep_fail.defects)


def test_r16_07_repair_bounds_wall_clock_rounds_rss_bytes_and_cancel_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    owner = _principal("1")
    overflow_bullets = [f"項目{i}: 金額 10,{100 + i}円 ({70 + i}%) [ev-{i}]" for i in range(1, 11)]
    overflow_plan = {
        "title": "境界テスト",
        "slides": [
            {"layout": "title", "title": "表紙"},
            {"layout": "title_content", "title": "過密", "bullets": overflow_bullets},
        ],
    }

    # 1. Wall-clock budget exceeded (max_total_seconds=0.0)
    svc_time = _make_service(
        tmp_path / "t",
        repair_bounds=RepairBounds(max_rounds=2, max_total_seconds=0.0),
    )
    res_time = svc_time.generate(owner, GenerationRequestV1(format="pptx", fileName="t.pptx", plan=overflow_plan))
    assert res_time["repairState"]["roundsAttempted"] == 0
    assert res_time["repairState"]["stopReason"] == "wall_clock_budget_exceeded"

    # 2. Peak RSS budget exceeded (max_rss_mb=10.0 with provider returning 512.0 MiB)
    svc_rss = _make_service(
        tmp_path / "rss",
        repair_bounds=RepairBounds(max_rounds=2, max_rss_mb=10.0),
    )
    res_rss = svc_rss.generate(
        owner,
        GenerationRequestV1(format="pptx", fileName="rss.pptx", plan=overflow_plan),
        rss_mb_provider=lambda: 512.0,
    )
    assert res_rss["repairState"]["roundsAttempted"] == 0
    assert res_rss["repairState"]["stopReason"] == "rss_budget_exceeded"
    assert res_rss["repairState"]["peakRssMb"] == 512.0

    # 3. Output byte-size cap exceeded -> rejected and rolled back
    svc_bytes = _make_service(
        tmp_path / "bytes",
        repair_bounds=RepairBounds(max_rounds=2, max_output_bytes=100),
    )
    res_bytes = svc_bytes.generate(owner, GenerationRequestV1(format="pptx", fileName="b.pptx", plan=overflow_plan))
    assert res_bytes["repairState"]["rolledBack"] is True
    assert res_bytes["repairState"]["stopReason"] == "output_bytes_exceeded"
    assert res_bytes["repairState"]["rejectedRevisions"][0]["reason"] == "CANDIDATE_EXCEEDED_BYTE_BUDGET"

    # 4. Cancellation token (cancel_check) propagates across repair rounds
    svc_cancel = _make_service(tmp_path / "cancel", repair_bounds=RepairBounds(max_rounds=2))
    with pytest.raises(ArtifactGenError) as exc_cancel:
        svc_cancel.generate(
            owner,
            GenerationRequestV1(format="pptx", fileName="c.pptx", plan=overflow_plan),
            cancel_check=lambda: True,
        )
    assert exc_cancel.value.code == "CANCELLED"


def test_r16_07_positional_content_fidelity_detects_swaps_units_formulas_and_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")

    # 1. Swapping numbers between items (same bag of numbers, broken positional binding!)
    orig_ppt = {
        "title": "比較",
        "slides": [
            {
                "layout": "title_content",
                "title": "数値",
                "bullets": ["製品A: 100円 [ev-1]", "製品B: 200円 [ev-2]"],
            }
        ],
    }
    swapped_ppt = {
        "title": "比較",
        "slides": [
            {
                "layout": "title_content",
                "title": "数値",
                "bullets": ["製品A: 200円 [ev-1]", "製品B: 100円 [ev-2]"],
            }
        ],
    }
    ok_swap, viol_swap = verify_content_fidelity("pptx", orig_ppt, swapped_ppt)
    assert ok_swap is False
    assert any(v.startswith("POSITIONAL_NUMBER_BINDING_BROKEN:") for v in viol_swap)

    # 2. Dropping unit ('円') while keeping raw number
    unit_drop_ppt = {
        "title": "比較",
        "slides": [
            {
                "layout": "title_content",
                "title": "数値",
                "bullets": ["製品A: 100  [ev-1]", "製品B: 200円 [ev-2]"],
            }
        ],
    }
    ok_unit, viol_unit = verify_content_fidelity("pptx", orig_ppt, unit_drop_ppt)
    assert ok_unit is False
    assert any(v.startswith("UNIT_VALUE_DROPPED:") for v in viol_unit)

    # 3. Swapping table cell coordinates
    orig_tbl = {
        "title": "表",
        "blocks": [
            {"kind": "heading", "text": "表", "level": 1},
            {"kind": "table", "headers": ["項目", "金額"], "rows": [["A", "100"], ["B", "200"]]},
        ],
    }
    swapped_tbl = {
        "title": "表",
        "blocks": [
            {"kind": "heading", "text": "表", "level": 1},
            {"kind": "table", "headers": ["項目", "金額"], "rows": [["A", "200"], ["B", "100"]]},
        ],
    }
    ok_tbl, viol_tbl = verify_content_fidelity("docx", orig_tbl, swapped_tbl)
    assert ok_tbl is False
    assert any(v.startswith("TABLE_CELL_COORDINATE_ALTERED:") for v in viol_tbl)

    # 4. Altering an Excel formula at cell coordinate
    orig_xl = {
        "title": "予算",
        "sheets": [
            {
                "name": "Summary",
                "rows": [
                    ["項目", "金額"],
                    ["A", 100],
                    ["B", 200],
                    ["合計", {"kind": "formula", "formula": "=SUM(B2:B3)"}],
                ],
            }
        ],
    }
    altered_xl = {
        "title": "予算",
        "sheets": [
            {
                "name": "Summary",
                "rows": [
                    ["項目", "金額"],
                    ["A", 100],
                    ["B", 200],
                    ["合計", {"kind": "formula", "formula": "=AVERAGE(B2:B3)"}],
                ],
            }
        ],
    }
    ok_xl, viol_xl = verify_content_fidelity("xlsx", orig_xl, altered_xl)
    assert ok_xl is False
    assert any(v.startswith("XLSX_FORMULA_ALTERED:") for v in viol_xl)

    # 5. End-to-end automatic rollback when repair planner breaks positional binding
    owner = _principal("1")
    bullets = [f"項目{i}: 10,{100 + i}円 ({80 + i}%) [ev-{i}]" for i in range(1, 10)]

    def _swapping_planner(fmt: Any, plan_dict: dict[str, Any], defects: list[dict[str, Any]], *, round_number: int = 1):
        import copy

        mutated = copy.deepcopy(plan_dict)
        # Swap numbers between item 1 and item 2 while keeping exact same character length!
        mutated["slides"][1]["bullets"][0] = "項目1: 10,102円 (82%) [ev-1]"
        mutated["slides"][1]["bullets"][1] = "項目2: 10,101円 (81%) [ev-2]"
        return mutated, RepairPlan(
            round_number=round_number,
            actions=[RepairAction("TEXT_OVERFLOW", "slide:2", "swap_nums", "Swapped numbers")],
            target_defects=defects,
        )

    svc = _make_service(tmp_path / "rb_pos", repair_planner=_swapping_planner)
    res = svc.generate(
        owner,
        GenerationRequestV1(
            format="pptx",
            fileName="rb_pos.pptx",
            plan={
                "title": "位置整合ロールバック",
                "slides": [
                    {"layout": "title", "title": "表紙"},
                    {"layout": "title_content", "title": "一覧", "bullets": bullets},
                ],
            },
        ),
    )
    rs = res["repairState"]
    assert rs["rolledBack"] is True
    assert rs["repaired"] is False
    assert rs["verifiedRevision"]["source"] == "original"
    assert "POSITIONAL_NUMBER_BINDING_BROKEN" in rs["rejectedRevisions"][0]["reason"]


# ---------------------------------------------------------------------------
# R16-08: DeckCraft Protocol & External Gate Integrity
# ---------------------------------------------------------------------------


def test_r16_08_deckcraft_external_gate_integrity_and_python_pptx_fallback(tmp_path: Path) -> None:
    # 1. Unconfigured environment explicitly reports EXT-DECKCRAFT-01 and never claims upstream compatibility
    status = inspect_deckcraft_backend(env={})
    assert status["active"] == "python-pptx"
    assert status["fallbackActive"] is True
    assert status["deckcraftReady"] is False
    assert status["externalGateId"] == DECKCRAFT_EXTERNAL_GATE_ID
    assert status["externalGateStatus"] == "OPEN"
    assert status["pinnedUpstreamVersion"] == DECKCRAFT_PINNED_UPSTREAM_VERSION
    assert status["upstreamBinaryVerified"] is False
    assert status["mockTestsProveUpstreamCompatibility"] is False
    assert DECKCRAFT_EXTERNAL_GATE_ID in status["verificationNote"]

    # 2. Even a locally pinned executable without live upstream attestation keeps EXT-DECKCRAFT-01 OPEN
    fake_bin = tmp_path / "mock-deckcraft-cli"
    fake_bin.write_text(f"#!{sys.executable}\nprint('ok')\n", encoding="utf-8")
    fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)
    sha = hashlib.sha256(fake_bin.read_bytes()).hexdigest()

    cfg, pinned_status = verify_deckcraft_binary(
        env={
            "AIAGENT_DECKCRAFT_MCP_BIN": str(fake_bin),
            "AIAGENT_DECKCRAFT_MCP_SHA256": sha,
            "AIAGENT_DECKCRAFT_ISOLATED": "1",
        }
    )
    assert cfg is not None
    assert pinned_status["deckcraftReady"] is True
    assert pinned_status["externalGateId"] == DECKCRAFT_EXTERNAL_GATE_ID
    assert pinned_status["externalGateStatus"] == "OPEN"
    assert pinned_status["upstreamBinaryVerified"] is False
    assert pinned_status["mockTestsProveUpstreamCompatibility"] is False

    # 3. deckBackend="auto" cleanly falls back to python-pptx and surfaces EXT-DECKCRAFT-01 warning
    plan = PptxPlanV1(
        title="フォールバック確認",
        deckBackend="auto",
        slides=[{"layout": "title_content", "title": "スライド1", "bullets": ["python-pptxフォールバック"]}],
    )
    out_path = tmp_path / "fallback.pptx"
    outcome = render_plan("pptx", plan, images={}, output_path=out_path)
    assert outcome.renderer == "python-pptx"
    assert "DECKCRAFT_UNCONFIGURED_FALLBACK_PYTHON_PPTX" in outcome.warnings
    assert f"{DECKCRAFT_EXTERNAL_GATE_ID}:UPSTREAM_BINARY_UNVERIFIED" in outcome.warnings
    assert out_path.is_file() and out_path.stat().st_size > 0
    prs = pptx.Presentation(str(out_path))
    assert len(prs.slides) == 1


def test_rev_a_002_xlsx_cross_sheet_formula_without_target_sheet_raises_ambiguous_target() -> None:
    """REV-A-002: RHS cross-sheet formula (e.g. =SUM(Detail!B2:B4)) must not silently target Detail!B5."""
    from aiagent_artifact_generation.revision import plan_and_apply_revision

    parent_plan = {
        "title": "売上レポート",
        "sheets": [
            {"name": "Summary", "rows": [["項目", "合計"], ["Q1", 100], ["Q2", 200], ["Q3", 300], ["Total", 0]]},
            {"name": "Detail", "rows": [["項目", "金額"], ["A", 10], ["B", 20], ["C", 30], ["Note", "keep"]]},
        ],
    }

    with pytest.raises(ArtifactGenError) as exc_info:
        plan_and_apply_revision(
            "xlsx",
            parent_plan,
            RevisionRequestV1(instruction="B5を=SUM(Detail!B2:B4)に変更"),
        )
    assert exc_info.value.code == "AMBIGUOUS_TARGET"

    # Explicit target sheet still succeeds and preserves the cross-sheet RHS formula verbatim.
    revised_dict, _ = plan_and_apply_revision(
        "xlsx",
        parent_plan,
        RevisionRequestV1(instruction="シート「Summary」のB5を=SUM(Detail!B2:B4)に変更"),
    )
    assert revised_dict["sheets"][0]["rows"][4][1] == {"kind": "formula", "formula": "=SUM(Detail!B2:B4)"}
    assert revised_dict["sheets"][1]["rows"][4][1] == "keep"


def test_rev_a_004_layout_only_checks_ambiguous_and_missing_targets_before_dispatch() -> None:
    """REV-A-004: Ambiguous & missing targets must be rejected before layout-only polish in PPTX and DOCX/HTML."""
    from aiagent_artifact_generation.revision import plan_and_apply_revision

    pptx_parent = {
        "title": "四半期レビュー",
        "slides": [
            {"layout": "title_content", "title": "サマリー", "bullets": ["A", "B"]},
            {"layout": "title_content", "title": "売上推移", "bullets": ["C", "D"]},
        ],
    }
    with pytest.raises(ArtifactGenError) as exc_pptx_amb:
        plan_and_apply_revision(
            "pptx",
            pptx_parent,
            RevisionRequestV1(instruction="このスライドのレイアウトを整えて"),
        )
    assert exc_pptx_amb.value.code == "AMBIGUOUS_TARGET"

    with pytest.raises(ArtifactGenError) as exc_pptx_miss:
        plan_and_apply_revision(
            "pptx",
            pptx_parent,
            RevisionRequestV1(instruction="スライド99のレイアウトを整えて"),
        )
    assert exc_pptx_miss.value.code == "MISSING_TARGET"

    html_parent = {
        "title": "製品仕様書",
        "sections": [
            {"heading": "概要", "paragraphs": ["本文1"]},
            {"heading": "詳細", "paragraphs": ["本文2"]},
        ],
    }
    with pytest.raises(ArtifactGenError) as exc_html_amb:
        plan_and_apply_revision(
            "html",
            html_parent,
            RevisionRequestV1(instruction="このセクションのレイアウトを整えて"),
        )
    assert exc_html_amb.value.code == "AMBIGUOUS_TARGET"

    with pytest.raises(ArtifactGenError) as exc_html_miss:
        plan_and_apply_revision(
            "html",
            html_parent,
            RevisionRequestV1(instruction="セクション99のレイアウトを整えて"),
        )
    assert exc_html_miss.value.code == "MISSING_TARGET"


def test_rev_a_004_gateway_plan_layout_only_polish_bounds_checks_slide_target() -> None:
    """REV-A-004: _apply_gateway_plan_operations must reject out-of-range and malformed slide targets."""
    from aiagent_artifact_generation.revision import (
        GatewayRevisionOpV1,
        _apply_gateway_plan_operations,
    )

    merged = {
        "title": "デッキ",
        "slides": [
            {"layout": "title_content", "title": "S1", "bullets": ["a"]},
            {"layout": "title_content", "title": "S2", "bullets": ["b"]},
        ],
    }
    gw_plan = GatewayRevisionPlanV1(
        operations=[
            GatewayRevisionOpV1(op="layout_only_polish", target="slide:0"),
            GatewayRevisionOpV1(op="layout_only_polish", target="slide:99"),
            GatewayRevisionOpV1(op="layout_only_polish", target="slide:abc"),
        ],
    )
    target_scope: list[str] = []
    change_set: list[dict[str, Any]] = []
    applied_edits: list[dict[str, Any]] = []
    rejected_edits: list[dict[str, Any]] = []

    _apply_gateway_plan_operations(
        "pptx",
        merged,
        gw_plan,
        target_scope,
        change_set,
        applied_edits,
        rejected_edits,
    )
    assert applied_edits == []
    assert len(rejected_edits) == 3
    assert all(item["reason"] == "missing_target" for item in rejected_edits)


def test_rev_a_005_layout_only_revision_enforces_table_snapshot_invariant() -> None:
    """REV-A-005: Layout-only instructions must enforce preserve_tables even without explicit table-keep wording."""
    from aiagent_artifact_generation.revision import plan_and_apply_revision

    parent_plan = {
        "title": "財務サマリー",
        "sheets": [
            {"name": "Summary", "rows": [["項目", "値"], ["売上", 1200], ["利益", 300]]},
        ],
    }

    with pytest.raises(ArtifactGenError) as exc_info:
        plan_and_apply_revision(
            "xlsx",
            parent_plan,
            RevisionRequestV1(
                instruction="全体のレイアウトだけ整えて",
                cellUpdates=[{"sheet": "Summary", "cell": "B2", "value": 9999}],
            ),
        )
    assert exc_info.value.code == "TABLE_DATA_MUTATION_FORBIDDEN"
