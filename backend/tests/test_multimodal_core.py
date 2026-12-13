"""Core multimodal unit tests: gates, parsers, extraction, verification."""

from __future__ import annotations

import dataclasses
import hashlib
import io
import stat
import threading
import zipfile

import pytest
from aiagent_multimodal.archive_gate import inspect_archive
from aiagent_multimodal.blobstore import QuarantineBlobStore
from aiagent_multimodal.contracts import MmiSourceLocator, canonical_parse_key
from aiagent_multimodal.detection import DeclaredInput, detect
from aiagent_multimodal.errors import MmiError
from aiagent_multimodal.extraction.fields import extract_candidates
from aiagent_multimodal.limits import MmiLimits
from aiagent_multimodal.parser_registry import ParserRegistry
from aiagent_multimodal.parsers.base import Document, ParseInput, Section, TextBlock
from aiagent_multimodal.parsers.csv import CsvParser
from aiagent_multimodal.parsers.docx import DocxParser
from aiagent_multimodal.parsers.image import ImageParser
from aiagent_multimodal.parsers.pdf import PdfParser, preflight_pdf
from aiagent_multimodal.parsers.pptx import PptxParser
from aiagent_multimodal.parsers.xlsx import XlsxParser
from aiagent_multimodal.verification import verify_candidates
from aiagent_multimodal.xml_gate import parse_xml
from multimodal_fixtures import (
    docx_bytes,
    pdf_bytes,
    png_bytes,
    pptx_bytes,
    xlsx_bytes,
    zip_bytes,
)


def make_input(fmt: str, data: bytes, *, options: dict[str, object] | None = None) -> ParseInput:
    registry = ParserRegistry()
    return ParseInput(
        source_artifact_id="art_01",
        source_sha256=hashlib.sha256(data).hexdigest(),
        format=fmt,
        data=data,
        parser_revision="1.0.0",
        build_digest=registry.build_digest,
        policy_revision="policy_01",
        options=options or {},
    )


def test_detection_pdf_and_png() -> None:
    assert detect(pdf_bytes(), DeclaredInput(file_name="a.pdf"), MmiLimits()).format == "pdf"
    assert detect(png_bytes(), DeclaredInput(file_name="a.png"), MmiLimits()).format == "png"


def test_detection_ooxml_formats() -> None:
    limits = MmiLimits()
    assert detect(xlsx_bytes([["a"]]), DeclaredInput(file_name="a.xlsx"), limits).format == "xlsx"
    assert detect(docx_bytes(["a"]), DeclaredInput(file_name="a.docx"), limits).format == "docx"
    assert detect(pptx_bytes([{"title": "a"}]), DeclaredInput(file_name="a.pptx"), limits).format == "pptx"


def test_detection_rejects_macro_and_polyglot() -> None:
    macro = zip_bytes(
        {
            "[Content_Types].xml": b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
            "word/document.xml": b"<w:document xmlns:w='x'/>",
            "word/vbaProject.bin": b"macro",
        }
    )
    with pytest.raises(MmiError) as exc:
        detect(macro, DeclaredInput(file_name="a.docx"), MmiLimits())
    assert exc.value.code == "UNSUPPORTED_ACTIVE_CONTENT"
    with pytest.raises(MmiError) as exc:
        detect(b"%PDF-1.4\n" + png_bytes(), DeclaredInput(file_name="a.pdf"), MmiLimits())
    assert exc.value.code == "AMBIGUOUS_FORMAT"


def test_detection_mime_mismatch_and_unknown_text() -> None:
    with pytest.raises(MmiError) as exc:
        detect(png_bytes(), DeclaredInput(file_name="a.pdf", declared_mime="application/pdf"), MmiLimits())
    assert exc.value.code == "MIME_MISMATCH"
    with pytest.raises(MmiError) as exc:
        detect(b"hello world\n", DeclaredInput(file_name="a.txt"), MmiLimits())
    assert exc.value.code == "UNSUPPORTED_FORMAT"


def test_detection_cp932_requires_explicit_encoding() -> None:
    data = "a,b\n1,日本\n".encode("cp932")
    with pytest.raises(MmiError) as exc:
        detect(data, DeclaredInput(file_name="a.csv"), MmiLimits())
    assert exc.value.code == "INVALID_ENCODING"
    found = detect(data, DeclaredInput(file_name="a.csv", encoding_hint="cp932"), MmiLimits())
    assert found.encoding == "cp932"


def test_archive_gate_valid_and_limits() -> None:
    report = inspect_archive(zip_bytes({"a.txt": b"hello"}), MmiLimits())
    assert report.has("a.txt")
    assert report.expanded_bytes == 5
    with pytest.raises(MmiError) as exc:
        inspect_archive(zip_bytes({"a.txt": b"x" * 1000}), MmiLimits(max_zip_ratio=2.0))
    assert exc.value.code == "EXPANSION_LIMIT"


def test_archive_rejects_traversal_duplicate_symlink_and_nested() -> None:
    for files in ({"../evil": b"x"}, {"/abs": b"x"}, {"C:/x": b"x"}, {"a:b": b"x"}):
        with pytest.raises(MmiError):
            inspect_archive(zip_bytes(files), MmiLimits())
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("dup.txt", b"a")
        zf.writestr("DUP.txt", b"b")
    with pytest.raises(MmiError) as exc:
        inspect_archive(buffer.getvalue(), MmiLimits())
    assert exc.value.code == "BAD_ARCHIVE"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"target")
    with pytest.raises(MmiError):
        inspect_archive(buffer.getvalue(), MmiLimits())
    with pytest.raises(MmiError) as exc:
        inspect_archive(zip_bytes({"inner.zip": zip_bytes({"a": b"x"})}), MmiLimits())
    assert exc.value.code == "BAD_ARCHIVE"


def test_xml_gate_rejects_dtd_and_depth() -> None:
    with pytest.raises(MmiError) as exc:
        parse_xml(b'<!DOCTYPE x [<!ENTITY e "boom">]><root>&e;</root>', MmiLimits())
    assert exc.value.code == "BAD_XML"
    with pytest.raises(MmiError) as exc:
        parse_xml(b"<a><b/></a>", MmiLimits(max_xml_depth=1))
    assert exc.value.code == "EXPANSION_LIMIT"
    assert parse_xml(b"<a><b/></a>", MmiLimits()).local == "a"


def test_csv_quoted_newline_offsets_and_missing() -> None:
    data = b'name,note,price\nA,"line1\nline2",100\nB,,200\n'
    inp = make_input("csv", data)
    doc = CsvParser().parse(inp)
    table = doc.tables()[0]
    assert table.cell(row=2, column=2).text == "line1\nline2"
    assert table.cell(row=3, column=2).text == ""
    assert table.cell(row=3, column=2).value_state != "unknown"
    quoted = table.cell(row=2, column=2)
    assert quoted.locator.byte_start is not None
    assert data[int(quoted.locator.byte_start) : int(quoted.locator.byte_end)].decode() == "line1\nline2"
    assert "CSV_INJECTION_AS_DATA" not in doc.warnings


def test_csv_injection_and_unclosed_quote() -> None:
    doc = CsvParser().parse(make_input("csv", b"a,b\n=1+1,2\n"))
    assert "CSV_INJECTION_AS_DATA" in doc.warnings
    doc = CsvParser().parse(make_input("csv", b'a,b\n"unterminated,2\n'))
    assert "UNCLOSED_QUOTE" in doc.warnings


def test_xlsx_formula_cached_error_is_not_zero() -> None:
    data = xlsx_bytes([["Item", "Value"], ["A", "ok"]], formulas={"B2": ("1/0", "#DIV/0!")})
    doc = XlsxParser().parse(make_input("xlsx", data))
    cell = doc.tables()[0].cell(a1="B2")
    assert cell is not None
    assert cell.text is None
    assert cell.cached_error == "#DIV/0!"
    assert cell.value_state == "unknown"
    assert cell.locator.kind == "sheet"
    assert "FORMULA_CACHED_ERROR" in doc.warnings


def test_xlsx_rejects_external_relationship() -> None:
    data = xlsx_bytes([["a"]], external_link=True)
    with pytest.raises(MmiError) as exc:
        XlsxParser().parse(make_input("xlsx", data))
    assert exc.value.code == "EXTERNAL_REFERENCE"


def test_docx_heading_table_and_header() -> None:
    data = docx_bytes(["見積書", "本文"], [["品目", "金額"], ["A", "100"]], header="Header")
    doc = DocxParser().parse(make_input("docx", data))
    blocks = doc.blocks()
    assert blocks[0].kind == "heading"
    assert blocks[0].level == 1
    assert any(b.kind == "header" and b.text == "Header" for b in blocks)
    table = doc.tables()[0]
    cell = table.cell(row=2, column=2)
    assert cell is not None and cell.text == "100"
    assert cell.locator.physical_page == "unknown"
    assert cell.locator.part_name == "word/document.xml"


def test_pptx_slide_order_and_table() -> None:
    data = pptx_bytes(
        [
            {"title": "First", "body": "one", "table": [["k", "v"], ["a", "1"]]},
            {"title": "Second", "body": "two"},
        ]
    )
    doc = PptxParser().parse(make_input("pptx", data))
    assert [s.label for s in doc.sections] == ["Slide 1", "Slide 2"]
    assert doc.sections[0].blocks[0].kind == "slide_title"
    cell = doc.tables()[0].cell(row=2, column=2)
    assert cell is not None and cell.text == "1"
    assert cell.locator.slide1 == 1
    assert cell.locator.physical_page == "unknown"


def test_pdf_preflight_rejects_active_content() -> None:
    with pytest.raises(MmiError) as exc:
        preflight_pdf(pdf_bytes(extra="/JavaScript"), MmiLimits())
    assert exc.value.code == "UNSUPPORTED_ACTIVE_CONTENT"
    with pytest.raises(MmiError) as exc:
        preflight_pdf(pdf_bytes(extra="/Encrypt"), MmiLimits())
    assert exc.value.code == "PASSWORD_REQUIRED"
    info = preflight_pdf(pdf_bytes(), MmiLimits())
    assert info.page_count == 1
    doc = PdfParser().parse(make_input("pdf", pdf_bytes()))
    assert doc.metadata["pageCount"] == 1
    # Embedded subset font names (/AAAAAA+DejaVuSans) and binary stream bytes must not false-positive as /AA or /JS
    benign_font_pdf = pdf_bytes(extra="/BaseFont /AAAAAA+DejaVuSans")
    assert preflight_pdf(benign_font_pdf, MmiLimits()).page_count == 1
    with pytest.raises(MmiError) as exc_aa:
        preflight_pdf(pdf_bytes(extra="/AA << /O 1 0 R >>"), MmiLimits())
    assert exc_aa.value.code == "UNSUPPORTED_ACTIVE_CONTENT"


def test_pdf_native_text_and_page_locator() -> None:
    pytest.importorskip("pdfplumber")
    doc = PdfParser().parse(make_input("pdf", pdf_bytes("Price 100 yen", pages=2)))
    assert doc.partial is False
    assert doc.warnings == ()
    assert [b.text for b in doc.blocks()] == ["Price 100 yen", "Price 100 yen"]
    assert [b.locator.page1 for b in doc.blocks()] == [1, 2]
    assert all(b.locator.kind == "pdf" for b in doc.blocks())


def test_png_parse_records_container_without_inventing_text() -> None:
    doc = ImageParser().parse(make_input("png", png_bytes(3, 4)))
    image = doc.metadata["image"]
    assert image["container"] == "png"
    assert (image["widthPx"], image["heightPx"]) == (3, 4)
    assert doc.blocks() == []
    assert "LOCAL_OCR_DISABLED" in doc.warnings
    assert doc.sections[0].images[0].digest == hashlib.sha256(png_bytes(3, 4)).hexdigest()


def test_png_dimensions_and_pixel_limit() -> None:
    doc = ImageParser().parse(make_input("png", png_bytes(3, 4)))
    assert doc.metadata["image"]["widthPx"] == 3
    assert doc.metadata["image"]["heightPx"] == 4
    assert "LOCAL_OCR_DISABLED" in doc.warnings
    huge = bytearray(png_bytes(1, 1))
    huge[16:20] = (20_000).to_bytes(4, "big")
    with pytest.raises(MmiError) as exc:
        ImageParser().parse(make_input("png", bytes(huge)))
    assert exc.value.code == "PIXEL_LIMIT"


def test_money_tax_unknown_and_verification() -> None:
    data = 'item,price\nA,"¥ 12,800"\n'.encode()
    doc = CsvParser().parse(make_input("csv", data))
    extraction = extract_candidates(doc, ["amount", "effective_price", "tax"], locale="ja-JP")
    amount = next(c for c in extraction.candidates if c.field_key == "amount")
    assert amount.value_state == "observed"
    assert amount.normalized["amount"] == "12800"
    assert amount.normalized["currency"] == "JPY"
    assert amount.normalized["tax"] == "unknown"
    effective = next(c for c in extraction.candidates if c.field_key == "effective_price")
    assert effective.value_state == "unknown"
    assert effective.missing_reason == "UNKNOWN_TAX_TREATMENT"
    result = verify_candidates(doc, extraction.candidates, data, locale="ja-JP")
    verified_amount = next(c for c in result.candidates if c.field_key == "amount")
    assert verified_amount.verification == "anchored"
    assert result.contradicted == 0


def test_tax_included_allows_derived_effective_price() -> None:
    data = 'item,price\nA,"¥ 12,800 税込"\n'.encode()
    doc = CsvParser().parse(make_input("csv", data))
    extraction = extract_candidates(doc, ["amount", "effective_price"], locale="ja-JP")
    effective = next(c for c in extraction.candidates if c.field_key == "effective_price")
    assert effective.value_state == "derived"
    assert effective.normalized["amount"] == "12800"
    result = verify_candidates(doc, extraction.candidates, data, locale="ja-JP")
    assert all(c.verification == "anchored" for c in result.candidates)


def test_verification_detects_tampered_source() -> None:
    data = b"a,b\n1,2\n"
    doc = CsvParser().parse(make_input("csv", data))
    extraction = extract_candidates(doc, ["amount"])
    with pytest.raises(MmiError) as exc:
        verify_candidates(doc, extraction.candidates, b"a,b\n1,3\n")
    assert exc.value.code == "SOURCE_MISMATCH"


def test_contract_locator_and_canonical_key() -> None:
    locator = MmiSourceLocator(
        kind="office",
        artifact_id="a",
        source_sha256="0" * 64,
        format="docx",
        part_name="word/document.xml",
        paragraph1=1,
        physical_page="unknown",
    )
    assert locator.to_dict()["physicalPage"] == "unknown"
    with pytest.raises(ValueError):
        MmiSourceLocator(
            kind="office",
            artifact_id="a",
            source_sha256="0" * 64,
            format="docx",
            part_name="word/document.xml",
            physical_page="1",
        )
    from aiagent_multimodal.contracts import MmiRequestV1, MmiSource

    request = MmiRequestV1(
        source_artifact_id="a",
        source=MmiSource(kind="user_upload", acquired_at="2026-01-01T00:00:00Z"),
        requested_fields=("amount",),
        idempotency_key="k",
        deadline_at="2026-01-01T01:00:00Z",
    )
    base = canonical_parse_key(
        tenant_id="t",
        owner_id="u",
        source_artifact_id="a",
        source_sha256="0" * 64,
        request=request,
        policy_revision="p1",
        parser_build_digest="b1",
    )
    changed = canonical_parse_key(
        tenant_id="t",
        owner_id="u",
        source_artifact_id="a",
        source_sha256="0" * 64,
        request=request,
        policy_revision="p2",
        parser_build_digest="b1",
    )
    assert base != changed
    assert len(base) == 64


def test_ocr_candidate_is_never_anchored_by_self_reparse() -> None:
    data = b"not-a-real-pdf"
    sha = hashlib.sha256(data).hexdigest()
    locator = MmiSourceLocator(
        kind="pdf",
        artifact_id="art_ocr",
        source_sha256=sha,
        page1=1,
        layer="ocr",
        rotation_deg=0,
        normalized_bbox=(0.1, 0.1, 0.9, 0.2),
    )
    block = TextBlock(
        block_id="ocr:1",
        kind="paragraph",
        text="100\u5186",
        locator=locator,
        recognition_confidence_raw=99.0,
        extraction_method="ocr",
    )
    document = Document(
        source_artifact_id="art_ocr",
        source_sha256=sha,
        format="pdf",
        sections=[Section(section_id="page:1", kind="page", ordinal1=1, label="Page 1", locator=None, blocks=[block])],
        parser_revision="test",
        build_digest="test-build",
    )
    extraction = extract_candidates(document, ("amount",))
    result = verify_candidates(document, extraction.candidates, data, locale="ja-JP")
    assert result.candidates
    assert all(candidate.verification == "unverified" for candidate in result.candidates)
    assert result.anchored == 0


def test_pipeline_never_reparses_untrusted_bytes_in_parent() -> None:
    from aiagent_multimodal.contracts import MmiRequestV1, MmiSource
    from aiagent_multimodal.pipeline import InProcessParserExecutor, Pipeline

    data = b"amount,currency\n100,JPY\n"
    sha = hashlib.sha256(data).hexdigest()

    class _ForbidParentParseRegistry(ParserRegistry):
        def parse(self, inp: ParseInput) -> Document:
            raise AssertionError("parent process must never invoke registry.parse directly")

    class _SpyExecutor:
        def __init__(self) -> None:
            self.calls = 0

        def execute(
            self,
            inp: ParseInput,
            deadline: float,
            *,
            cancel_event: threading.Event | None = None,
        ) -> Document:
            del cancel_event
            self.calls += 1
            return InProcessParserExecutor().execute(inp, deadline)

    spy_exec = _SpyExecutor()
    pipeline = Pipeline(MmiLimits(), spy_exec, registry=_ForbidParentParseRegistry())
    detection = pipeline.detect(data, file_name="amount.csv", declared_mime="text/csv")
    request = MmiRequestV1(
        source_artifact_id="art_worker",
        source=MmiSource(kind="user_upload", acquired_at="2026-01-01T00:00:00Z"),
        requested_fields=("amount",),
        idempotency_key="worker-trust",
        deadline_at="2026-01-01T00:05:00Z",
    )
    result = pipeline.process(
        source_artifact_id="art_worker",
        source_sha256=sha,
        raw=data,
        request=request,
        detection=detection,
    )
    assert spy_exec.calls == 1
    amount = result.outcome["candidates"][0]
    assert amount["rawText"] == "100"
    assert amount["locator"]["kind"] == "csv"

    class _TypeErrorExecutor:
        def __init__(self) -> None:
            self.calls = 0

        def execute(
            self,
            inp: ParseInput,
            deadline: float,
            *,
            cancel_event: threading.Event | None = None,
        ) -> Document:
            del inp, deadline, cancel_event
            self.calls += 1
            raise TypeError("internal bug must not retry execute")

    err_exec = _TypeErrorExecutor()
    err_pipeline = Pipeline(MmiLimits(), err_exec, registry=_ForbidParentParseRegistry())
    with pytest.raises(TypeError, match="internal bug"):
        err_pipeline.process(
            source_artifact_id="art_worker",
            source_sha256=sha,
            raw=data,
            request=request,
            detection=detection,
        )
    assert err_exec.calls == 1


def test_xlsx_cached_formula_value_is_estimated_and_unverified() -> None:
    data = xlsx_bytes(
        [["Item", "Price"], ["A", None]],
        formulas={"B2": ("1+1", "100\u5186")},
        formula_types={"B2": "str"},
    )
    doc = XlsxParser().parse(make_input("xlsx", data))
    extraction = extract_candidates(doc, ["amount"])
    candidate = next(c for c in extraction.candidates if c.raw_text == "100\u5186")
    assert candidate.value_state == "estimated"
    assert "formula_cached_value" in candidate.conditions
    result = verify_candidates(doc, [candidate], data, locale="ja-JP")
    assert result.candidates[0].verification == "unverified"


def test_normalized_value_without_replay_is_not_anchored() -> None:
    data = "price\n100\u5186\n".encode()
    doc = CsvParser().parse(make_input("csv", data))
    extraction = extract_candidates(doc, ["amount"])
    candidate = next(c for c in extraction.candidates if c.raw_text == "100\u5186")
    changed = dataclasses.replace(
        candidate,
        normalized={"schema": "mmi.money/1", "amount": "999", "currency": "JPY", "tax": "unknown"},
    )
    assert verify_candidates(doc, [changed], data).candidates[0].verification == "contradicted"
    no_replay = dataclasses.replace(candidate, field_key="quantity")
    assert verify_candidates(doc, [no_replay], data).candidates[0].verification == "unverified"


def test_amount_ignores_unrelated_bare_numbers() -> None:
    data = "item,qty,code,price\nA,3\u500b,1234,100\u5186\n".encode()
    doc = CsvParser().parse(make_input("csv", data))
    extraction = extract_candidates(doc, ["amount", "quantity"], locale="ja-JP")
    amounts = [c for c in extraction.candidates if c.field_key == "amount"]
    assert [c.raw_text for c in amounts] == ["100\u5186"]
    quantities = [c for c in extraction.candidates if c.field_key == "quantity"]
    assert [c.raw_text for c in quantities] == ["3"]


def test_conflicting_currency_evidence_is_not_normalized_to_a_guess() -> None:
    data = b"amount,currency\n$100,CAD\n"
    doc = CsvParser().parse(make_input("csv", data))
    extraction = extract_candidates(doc, ["amount"])
    candidate = next(c for c in extraction.candidates if c.field_key == "amount")
    assert candidate.value_state == "unknown"
    assert candidate.missing_reason == "CONFLICTING_CURRENCY"
    assert candidate.normalized is None


def test_shipping_label_is_not_the_price_amount() -> None:
    data = 'label,value\n"価格: 100円","送料: 500円"\n'.encode()
    doc = CsvParser().parse(make_input("csv", data))
    extraction = extract_candidates(doc, ["amount"])
    amounts = [c for c in extraction.candidates if c.field_key == "amount"]
    assert [c.raw_text for c in amounts] == ["100円"]
    assert amounts[0].value_state == "observed"


def test_bare_price_without_currency_evidence_is_unknown() -> None:
    data = b"price\n100\n"
    doc = CsvParser().parse(make_input("csv", data))
    extraction = extract_candidates(doc, ["amount"])
    candidate = next(c for c in extraction.candidates if c.field_key == "amount")
    assert candidate.value_state == "unknown"
    assert candidate.missing_reason == "UNKNOWN_CURRENCY"


def test_malformed_grouping_and_truncated_date_are_not_values() -> None:
    data = b'date,price\n2026/11/270,"1,23"\n'
    doc = CsvParser().parse(make_input("csv", data))
    extraction = extract_candidates(doc, ["amount", "date"])
    assert not [c for c in extraction.candidates if c.field_key == "amount"]
    assert not [c for c in extraction.candidates if c.field_key == "date"]


def test_context_search_reaches_rows_beyond_the_old_400_chunk_cap() -> None:
    from aiagent_multimodal.context import retrieve

    lines = ["item,price"] + [f"item{i},{i}" for i in range(1, 401)] + ["needle,999"]
    doc = CsvParser().parse(make_input("csv", ("\n".join(lines) + "\n").encode()))
    selected = retrieve(doc, "needle", limit=1, max_chars=5_000)
    assert selected
    assert "needle" in selected[0].text


def test_context_projects_formula_state_and_cell_locators() -> None:
    from aiagent_multimodal.context import chunks_for

    data = xlsx_bytes(
        [["Item", "Price"], ["A", None]],
        formulas={"B2": ("1+1", "100\u5186")},
        formula_types={"B2": "str"},
    )
    doc = XlsxParser().parse(make_input("xlsx", data))
    row = next(chunk for chunk in chunks_for(doc) if chunk.kind == "table_row" and "B2" in chunk.text)
    assert row.value_state == "estimated"
    assert "formula_not_evaluated" in row.flags
    assert "[estimated]" in row.text
    b2 = next(observation for observation in row.observations if observation["a1"] == "B2")
    assert b2["valueState"] == "estimated"
    assert b2["formula"] == "1+1"
    assert b2["locator"]["cellA1"] == "B2"


def test_hidden_sheet_price_is_unknown_and_flagged() -> None:
    from aiagent_multimodal.context import chunks_for

    data = xlsx_bytes(
        [["Item", "Price"], ["A", None]],
        formulas={"B2": ("1+1", "100")},
        formula_types={"B2": "str"},
        hidden_sheet=True,
    )
    doc = XlsxParser().parse(make_input("xlsx", data))
    extraction = extract_candidates(doc, ["amount"])
    amount = next(c for c in extraction.candidates if c.field_key == "amount")
    assert amount.value_state == "unknown"
    assert "hidden_source" in amount.conditions
    row = next(chunk for chunk in chunks_for(doc) if chunk.kind == "table_row" and "[hidden]" in chunk.text)
    assert row.value_state == "unknown"
    assert "hidden_source" in row.flags
    # Hidden raw values/formulas are omitted from the prompt/context projection, not merely labelled.
    assert "100" not in row.text
    b2 = next(observation for observation in row.observations if observation["column"] == 2)
    assert b2["text"] is None
    assert b2["formula"] is None
    assert b2["hidden"] is True


def test_ocr_block_context_is_estimated_with_confidence() -> None:
    from aiagent_multimodal.context import ContextChunk, _append_block
    from aiagent_multimodal.parsers.base import TextBlock

    locator = MmiSourceLocator(
        kind="image",
        artifact_id="a",
        source_sha256="0" * 64,
        source_width_px=100,
        source_height_px=50,
        normalized_bbox=(0.1, 0.1, 0.5, 0.2),
        transform_id="t",
        layer="ocr",
    )
    block = TextBlock(
        block_id="ocr:1",
        kind="paragraph",
        text="100",
        locator=locator,
        recognition_confidence_raw=42.0,
        extraction_method="ocr",
    )
    out: list[ContextChunk] = []
    _append_block(out, block)
    assert out[0].value_state == "estimated"
    assert "ocr_unverified" in out[0].flags
    assert "[estimated]" in out[0].text
    assert out[0].observations[0]["recognitionConfidenceRaw"] == 42.0


def test_formula_error_cell_is_an_explicit_unknown_candidate() -> None:
    data = xlsx_bytes(
        [["Item", "Price"], ["A", None]],
        formulas={"B2": ("1/0", None)},
        formula_types={"B2": "e"},
    )
    doc = XlsxParser().parse(make_input("xlsx", data))
    extraction = extract_candidates(doc, ["amount"])
    candidate = next(c for c in extraction.candidates if c.field_key == "amount")
    assert candidate.value_state == "unknown"
    assert candidate.missing_reason == "FORMULA_CACHED_ERROR"
    assert candidate.locator is not None
    assert candidate.locator.cell_a1 == "B2"


def test_date_replay_accepts_slash_form() -> None:
    data = b"date\n2026/11/27\n"
    doc = CsvParser().parse(make_input("csv", data))
    extraction = extract_candidates(doc, ["date"])
    result = verify_candidates(doc, extraction.candidates, data)
    assert result.anchored == 1


def test_non_price_label_without_colon_does_not_become_the_amount() -> None:
    data = 'memo\n"価格 100円 送料 500円"\n'.encode()
    doc = CsvParser().parse(make_input("csv", data))
    extraction = extract_candidates(doc, ["amount"])
    amounts = [c.raw_text for c in extraction.candidates if c.field_key == "amount" and c.raw_text]
    assert amounts == ["100円"]


def test_xlsx_shipping_column_is_not_the_amount() -> None:
    data = xlsx_bytes([["item", "price", "送料"], ["apple", "100", "500"]])
    doc = XlsxParser().parse(make_input("xlsx", data))
    extraction = extract_candidates(doc, ["amount"])
    amounts = [c.raw_text for c in extraction.candidates if c.field_key == "amount" and c.raw_text]
    assert amounts == ["100"]


def test_xlsx_unit_price_and_total_are_not_promoted_to_the_amount() -> None:
    data = xlsx_bytes([["item", "単価", "合計金額"], ["apple", "100", "200"]])
    doc = XlsxParser().parse(make_input("xlsx", data))
    extraction = extract_candidates(doc, ["amount"])
    assert [c for c in extraction.candidates if c.field_key == "amount" and c.raw_text] == []


def test_compound_price_labels_do_not_shift_the_role() -> None:
    total_doc = CsvParser().parse(make_input("csv", 'memo\n"合計金額 200円"\n'.encode()))
    total_amounts = [
        c.raw_text
        for c in extract_candidates(total_doc, ["amount"]).candidates
        if c.field_key == "amount" and c.raw_text
    ]
    assert total_amounts == []
    price_doc = CsvParser().parse(make_input("csv", 'memo\n"税込価格 100円"\n'.encode()))
    price_amounts = [
        c.raw_text
        for c in extract_candidates(price_doc, ["amount"]).candidates
        if c.field_key == "amount" and c.raw_text
    ]
    assert price_amounts == ["100円"]


def test_context_budget_skips_an_oversized_first_hit() -> None:
    from aiagent_multimodal.context import retrieve

    def locator(record: int) -> MmiSourceLocator:
        return MmiSourceLocator(
            kind="csv",
            artifact_id="a",
            source_sha256="0" * 64,
            record1=record,
            field1=1,
            byte_start="0",
            byte_end="1",
            format="csv",
        )

    big = TextBlock("b1", "paragraph", "apple " + "x" * 300, locator(1))
    small = TextBlock("b2", "paragraph", "banana apple 100", locator(2))
    doc = Document(
        source_artifact_id="a",
        source_sha256="0" * 64,
        format="csv",
        sections=[Section("s1", "body", 1, "body", None, blocks=[big, small])],
        parser_revision="1",
        build_digest="d",
    )
    selected = retrieve(doc, "apple", max_chars=500)
    assert any("banana" in chunk.text for chunk in selected)


def test_expired_deadline_stops_extraction_and_verification() -> None:
    data = b"item,price\napple,100\n"
    doc = CsvParser().parse(make_input("csv", data))
    expiry = 0.0
    with pytest.raises(MmiError) as extraction:
        extract_candidates(doc, ["amount"], deadline_monotonic=expiry)
    assert extraction.value.code == "PARSE_TIMEOUT"
    candidates = extract_candidates(doc, ["amount"]).candidates
    with pytest.raises(MmiError) as verification:
        verify_candidates(doc, candidates, data, deadline_monotonic=expiry)
    assert verification.value.code == "PARSE_TIMEOUT"


def test_csv_record_field_locator_is_independently_checked() -> None:
    data = b"item,price\napple,100\n"
    doc = CsvParser().parse(make_input("csv", data))
    candidate = next(c for c in extract_candidates(doc, ["amount"]).candidates if c.field_key == "amount")
    assert candidate.locator is not None
    forged = dataclasses.replace(candidate, locator=dataclasses.replace(candidate.locator, field1=1))
    result = verify_candidates(doc, [forged], data)
    assert result.candidates[0].verification == "contradicted"


def test_concurrent_chunk_publish_does_not_overwrite(tmp_path) -> None:
    store = QuarantineBlobStore(tmp_path, max_file_bytes=1024)
    barrier = threading.Barrier(2)
    outcomes: list[tuple[str, str]] = []

    def writer(payload: bytes) -> None:
        barrier.wait()
        try:
            digest = store.put_chunk(
                "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", 0, payload
            )
        except MmiError as exc:
            outcomes.append(("error", exc.code))
        else:
            outcomes.append(("ok", digest))

    threads = [threading.Thread(target=writer, args=(b"first",)), threading.Thread(target=writer, args=(b"second",))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len([o for o in outcomes if o[0] == "ok"]) == 1
    assert len([o for o in outcomes if o[0] == "error"]) == 1
    winner = next(o[1] for o in outcomes if o[0] == "ok")
    part = (
        tmp_path
        / "staging"
        / "11111111-1111-4111-8111-111111111111"
        / "22222222-2222-4222-8222-222222222222"
        / "00000.part"
    )
    assert hashlib.sha256(part.read_bytes()).hexdigest() == winner


def test_pdf_verification_is_limited_to_the_candidate_bbox() -> None:
    data = "page\n100\u5186\n".encode()
    sha = hashlib.sha256(data).hexdigest()
    page_locator = MmiSourceLocator(
        kind="pdf", artifact_id="art_bbox", source_sha256=sha, page1=1, layer="native", rotation_deg=0
    )
    block = TextBlock(
        block_id="p1:b1",
        kind="paragraph",
        text="100\u5186",
        locator=MmiSourceLocator(
            kind="pdf",
            artifact_id="art_bbox",
            source_sha256=sha,
            page1=1,
            layer="native",
            rotation_deg=0,
            normalized_bbox=(0.1, 0.1, 0.3, 0.2),
        ),
    )
    document = Document(
        source_artifact_id="art_bbox",
        source_sha256=sha,
        format="pdf",
        sections=[
            Section(section_id="page:1", kind="page", ordinal1=1, label="Page 1", locator=page_locator, blocks=[block])
        ],
        parser_revision="test",
        build_digest="test-build",
    )
    extraction = extract_candidates(document, ("amount",), locale="ja-JP")
    candidate = extraction.candidates[0]
    assert candidate.locator is not None
    outside = dataclasses.replace(
        candidate, locator=dataclasses.replace(candidate.locator, normalized_bbox=(0.7, 0.7, 0.9, 0.9))
    )
    result = verify_candidates(document, [outside], data)
    assert result.candidates[0].verification == "unverified"
    assert "bounding box" in result.candidates[0].provenance["verificationReason"]


def test_jail_executor_aborts_when_worker_ignores_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess
    import sys
    import time
    from typing import Any

    from aiagent_multimodal.jail_executor import SubprocessJailParserExecutor
    from aiagent_multimodal.parsers.base import ParseInput

    real_popen = subprocess.Popen

    def _stalling_popen(_cmd: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
        # Ignore stdin completely and sleep so a pipe-saturating payload would deadlock a blocking write.
        return real_popen([sys.executable, "-c", "import time; time.sleep(10)"], **kwargs)

    monkeypatch.setattr("aiagent_multimodal.jail_executor.subprocess.Popen", _stalling_popen)
    large_csv = ("a,b\n" + ("1234567890,abcdefghij\n" * 35_000)).encode("utf-8")
    inp = ParseInput(
        source_artifact_id="art-stdin-hang",
        source_sha256=hashlib.sha256(large_csv).hexdigest(),
        format="csv",
        data=large_csv,
        parser_revision="1",
        build_digest="d1",
        policy_revision="mmi/1",
        limits=MmiLimits(),
        options={},
    )
    executor = SubprocessJailParserExecutor()
    t0 = time.monotonic()
    with pytest.raises(MmiError) as err:
        executor.execute(inp, time.monotonic() + 0.35)
    elapsed = time.monotonic() - t0
    assert err.value.code == "PARSE_TIMEOUT"
    assert elapsed < 3.0


def test_non_independent_formats_stay_unverified_while_contradictions_rejected() -> None:
    data = pptx_bytes([{"title": "item", "body": "100円"}])
    doc = PptxParser().parse(make_input("pptx", data))
    extraction = extract_candidates(doc, ["amount"], locale="ja-JP")
    assert extraction.candidates
    res = verify_candidates(doc, extraction.candidates, data, locale="ja-JP")
    assert all(c.verification == "unverified" for c in res.candidates)
    assert res.anchored == 0

    wrong_doc = dataclasses.replace(
        extraction.candidates[0], normalized={"schema": "mmi.money/1", "amount": "999", "currency": "JPY"}
    )
    contradicted = verify_candidates(doc, [wrong_doc], data, locale="ja-JP")
    assert contradicted.candidates[0].verification == "contradicted"


def test_w3_independent_raw_verifiers_xlsx_docx_pdf_and_unverified_ocr_formula() -> None:
    # 1. XLSX: regular raw cells verify `anchored`; cached formula cells stay `unverified`; wrong amount is `contradicted`.
    import openpyxl

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Sheet1"
    ws["A1"] = "品目"
    ws["B1"] = "金額"
    ws["A2"] = "本体価格"
    ws["B2"] = "1280円"
    ws["A3"] = "合計"
    ws["B3"] = "=B2"
    buf = io.BytesIO()
    wb.save(buf)
    xlsx_raw = buf.getvalue()

    doc_xlsx = XlsxParser().parse(make_input("xlsx", xlsx_raw))
    ext_xlsx = extract_candidates(doc_xlsx, ["amount"], locale="ja-JP")
    assert ext_xlsx.candidates
    ver_xlsx = verify_candidates(doc_xlsx, ext_xlsx.candidates, xlsx_raw, locale="ja-JP")
    assert ver_xlsx.anchored >= 1
    assert any(c.verification == "anchored" for c in ver_xlsx.candidates)

    formula_cand = dataclasses.replace(
        ext_xlsx.candidates[0],
        locator=MmiSourceLocator(
            kind="sheet",
            artifact_id="art_01",
            source_sha256=doc_xlsx.source_sha256,
            sheet_name="Sheet1",
            sheet_ordinal1=1,
            cell_a1="B3",
            hidden_state="visible",
            raw_type="formula",
        ),
        provenance={**ext_xlsx.candidates[0].provenance, "hasFormula": True},
    )
    ver_formula = verify_candidates(doc_xlsx, [formula_cand], xlsx_raw, locale="ja-JP")
    assert ver_formula.candidates[0].verification == "unverified"

    # 2. DOCX: independent ZIP + word/document.xml paragraph/table verification (Japanese UTF-8).
    docx_raw = docx_bytes(["請求書 2026年04月01日", "合計金額 4,500円"])
    doc_docx = DocxParser().parse(make_input("docx", docx_raw))
    ext_docx = extract_candidates(doc_docx, ["amount", "date"], locale="ja-JP")
    ver_docx = verify_candidates(doc_docx, ext_docx.candidates, docx_raw, locale="ja-JP")
    assert ver_docx.anchored >= 1
    assert any(c.verification == "anchored" for c in ver_docx.candidates)
    bad_docx = dataclasses.replace(
        ext_docx.candidates[0], normalized={"schema": "mmi.money/1", "amount": "99999", "currency": "JPY"}
    )
    assert (
        verify_candidates(doc_docx, [bad_docx], docx_raw, locale="ja-JP").candidates[0].verification == "contradicted"
    )

    # 3. PDF: raw PDF stream text verifies `anchored` independently of pdfplumber, while OCR remains `unverified`.
    pdf_raw = pdf_bytes("Total $1980 Date 2026-04-01")
    pdf_sha = hashlib.sha256(pdf_raw).hexdigest()
    pdf_loc = MmiSourceLocator(
        kind="pdf", artifact_id="art_01", source_sha256=pdf_sha, page1=1, layer="native", rotation_deg=0
    )
    doc_pdf = Document(
        source_artifact_id="art_01",
        source_sha256=pdf_sha,
        format="pdf",
        sections=[
            Section(
                section_id="page:1",
                kind="page",
                ordinal1=1,
                label="Page 1",
                locator=pdf_loc,
                blocks=[
                    TextBlock(block_id="p1:b1", kind="paragraph", text="Total $1980 Date 2026-04-01", locator=pdf_loc)
                ],
            )
        ],
        parser_revision="1.0.0",
        build_digest="test-build",
    )
    ext_pdf = extract_candidates(doc_pdf, ["amount", "date"], locale="en-US")
    assert ext_pdf.candidates
    ver_pdf = verify_candidates(doc_pdf, ext_pdf.candidates, pdf_raw, locale="en-US")
    assert ver_pdf.anchored >= 1
    assert any(c.verification == "anchored" for c in ver_pdf.candidates)

    anchored_pdf = next(c for c in ver_pdf.candidates if c.verification == "anchored")
    bad_pdf = dataclasses.replace(
        anchored_pdf,
        normalized=(
            {"schema": "mmi.date/1", "value": "2099-01-01"}
            if anchored_pdf.field_key == "date"
            else {"schema": "mmi.money/1", "amount": "99999", "currency": "USD"}
        ),
    )
    assert verify_candidates(doc_pdf, [bad_pdf], pdf_raw, locale="en-US").candidates[0].verification == "contradicted"

    ocr_cand = dataclasses.replace(
        anchored_pdf,
        extraction_method="ocr",
        provenance={**anchored_pdf.provenance, "ocrConfidence": 0.99},
    )
    ver_ocr = verify_candidates(doc_pdf, [ocr_cand], pdf_raw, locale="en-US")
    assert ver_ocr.candidates[0].verification == "unverified"
    assert ver_ocr.anchored == 0
