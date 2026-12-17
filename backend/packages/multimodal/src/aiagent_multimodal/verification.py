"""Independent source verification (15-01 §13).

The verifier does not trust the extractor's own model. It re-reads the immutable
source bytes (CSV byte spans, direct XLSX ZIP+XML worksheets, direct DOCX ZIP+XML
paragraphs/tables, and raw PDF page content streams), recomputes the normalized
value, and only then marks a candidate `anchored`. OCR guesses and cached XLSX
formula results always stay `unverified`; a value whose source disagrees is
`contradicted` and is never promoted to evidence.
"""

from __future__ import annotations

import base64
import csv
import io
import posixpath
import re
import time
import xml.etree.ElementTree as ET
import zlib
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import date
from functools import lru_cache
from hashlib import sha256

from .archive_gate import inspect_archive, read_entry
from .contracts import MmiCandidate
from .errors import MmiError
from .extraction.normalization import parse_money, tax_condition
from .limits import MmiLimits
from .parsers.base import Document, TextBlock
from .provenance.locators import parse_a1

_MAX_REASON = 500
_DATE_RE = re.compile(r"(?P<y>20\d{2})\s*[-/年]\s*(?P<m>\d{1,2})\s*[-/月]\s*(?P<d>\d{1,2})\s*日?(?!\d)")
_DOCX_ALLOWED_PARTS = re.compile(r"^word/(?:document|footnotes|endnotes|header\d+|footer\d+)\.xml$")
_PDF_ACTIVE_RE = re.compile(
    rb"/(?:Encrypt|JavaScript|JS|Launch|OpenAction|AA|EmbeddedFile|EmbeddedFiles|RichMedia|XFA)\b"
)
_PDF_OBJ_RE = re.compile(rb"(\d+)\s+(\d+)\s+obj\b(.*?)\bendobj", re.S)
_PDF_STREAM_RE = re.compile(rb"(<<.*?>>)\s*stream\r?\n(.*?)\r?\n?endstream", re.S)
_PDF_BFCHAR_RE = re.compile(rb"beginbfchar(.*?)endbfchar", re.S)
_PDF_CMAP_PAIR_RE = re.compile(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>")
_PDF_CID_FONT_RE = re.compile(rb"/Name\s*(/F\d+).*?/Encoding\s*/(?:UniJIS-UCS2-H|Identity-H)", re.S)
_PDF_PAGES_RE = re.compile(rb"/Type\s*/Pages\b")
_PDF_PAGE_RE = re.compile(rb"/Type\s*/Page(?![sA-Za-z])")
_PDF_KIDS_RE = re.compile(rb"/Kids\s*\[(.*?)\]", re.S)
_PDF_OBJ_REF_RE = re.compile(rb"(\d+)\s+\d+\s+R")
_PDF_CONTENTS_ARR_RE = re.compile(rb"/Contents\s*\[(.*?)\]", re.S)
_PDF_CONTENTS_ONE_RE = re.compile(rb"/Contents\s+(\d+)\s+\d+\s+R")
_PDF_FONT_RE = re.compile(rb"(/F\d+)\b")
_PDF_WS_RE = re.compile(rb"\s+")
_PDF_HEX_RE = re.compile(rb"[0-9A-Fa-f]+")


@dataclass(frozen=True, slots=True)
class VerificationResult:
    candidates: tuple[MmiCandidate, ...]
    anchored: int
    unverified: int
    contradicted: int
    warnings: tuple[str, ...]


def verify_candidates(
    document: Document,
    candidates: Iterable[MmiCandidate],
    raw_bytes: bytes,
    *,
    owner_revoked: bool = False,
    locale: str | None = None,
    deadline_monotonic: float | None = None,
) -> VerificationResult:
    if owner_revoked:
        raise MmiError("OWNER_REVOKED", "source owner revoked access during verification")
    if sha256(raw_bytes).hexdigest() != document.source_sha256:
        raise MmiError("SOURCE_MISMATCH", "source bytes no longer match the parsed artifact")
    out: list[MmiCandidate] = []
    counts = {"anchored": 0, "unverified": 0, "contradicted": 0}
    for candidate in candidates:
        if deadline_monotonic is not None and time.monotonic() > deadline_monotonic:
            raise MmiError("PARSE_TIMEOUT", "verification deadline exceeded", retryable=True)
        state, reason = _verify_one(document, candidate, raw_bytes, locale)
        metadata = dict(candidate.provenance)
        metadata["verificationReason"] = reason[:_MAX_REASON]
        metadata["verifierVersion"] = "1.1.0"
        verified = replace(candidate, verification=state, provenance=metadata)
        counts[state] += 1
        out.append(verified)
    warnings: tuple[str, ...] = ()
    if counts["contradicted"]:
        warnings = ("SOURCE_CONTRADICTION",)
    return VerificationResult(tuple(out), counts["anchored"], counts["unverified"], counts["contradicted"], warnings)


def _downgrade_unindependent(state: str, reason: str, kind: str) -> tuple[str, str]:
    """Formats without an independent raw-source verifier keep contradictions rejected but stay unverified."""
    if state == "anchored":
        return (
            "unverified",
            f"{kind} has no independent raw-source verifier outside worker Document; keeping unverified",
        )
    return state, reason


def _verify_one(document: Document, candidate: MmiCandidate, raw_bytes: bytes, locale: str | None) -> tuple[str, str]:
    locator = candidate.locator
    if locator is None:
        return "unverified", "candidate has no locator"
    if candidate.extraction_method == "ocr" or "ocr_unverified" in candidate.conditions:
        # OCR is model output, not source text. Re-reading the same OCR result through the parser
        # would be self-verification; keep it unverified until a separate pixel-level check exists.
        return "unverified", "OCR text is not independently verifiable"
    if locator.artifact_id != document.source_artifact_id:
        return "contradicted", "locator belongs to a different artifact"
    if locator.source_sha256 != document.source_sha256:
        return "contradicted", "locator source digest differs"
    if locator.kind == "csv":
        return _verify_csv(document, candidate, raw_bytes, locale)
    if locator.kind == "sheet":
        return _verify_xlsx_raw(document, candidate, raw_bytes, locale)
    if locator.kind == "office":
        if locator.format == "docx":
            return _verify_docx_raw(document, candidate, raw_bytes, locale)
        return _downgrade_unindependent(*_verify_office(document, candidate, locale), kind="office")
    if locator.kind == "pdf":
        return _verify_pdf_raw(document, candidate, raw_bytes, locale)
    if locator.kind == "image":
        return _downgrade_unindependent(*_verify_image(document, candidate), kind="image")
    return "unverified", "unsupported locator kind"


@lru_cache(maxsize=1)
def _csv_rows(raw_bytes: bytes, encoding: str, delimiter: str) -> tuple[tuple[str, ...], ...]:
    source_text = raw_bytes.decode("utf-8-sig" if encoding.lower() == "utf-8" else encoding, "strict")
    return tuple(
        tuple(row) for row in csv.reader(io.StringIO(source_text, newline=""), delimiter=delimiter, strict=True)
    )


def _verify_csv(document: Document, candidate: MmiCandidate, raw_bytes: bytes, locale: str | None) -> tuple[str, str]:
    locator = candidate.locator
    assert locator is not None
    try:
        start = int(locator.byte_start or "")
        end = int(locator.byte_end or "")
    except ValueError:
        return "contradicted", "CSV byte span is not numeric"
    if start < 0 or end < start or end > len(raw_bytes):
        return "contradicted", "CSV byte span is outside the source"
    encoding = str(document.metadata.get("encoding", "utf-8"))
    try:
        text = raw_bytes[start:end].decode(encoding, "strict")
    except (UnicodeDecodeError, LookupError):
        return "contradicted", "CSV byte span does not decode in the recorded encoding"
    # Reconstruct the logical record/field with a separate strict RFC4180 reader. A byte span that
    # merely contains the raw text does not prove the field/record locator is correct.
    try:
        delimiter = str(document.metadata.get("delimiter", ","))
        rows = _csv_rows(raw_bytes, encoding, delimiter)
        record1 = locator.record1
        field1 = locator.field1
        if record1 is None or field1 is None:
            return "unverified", "CSV locator has no logical record/field"
        field_value = rows[record1 - 1][field1 - 1]
    except (UnicodeDecodeError, LookupError, csv.Error, IndexError):
        return "unverified", "CSV logical record/field is not independently reconstructible"
    raw_text = (candidate.raw_text or "").strip()
    if candidate.field_key == "amount" and raw_text and raw_text not in field_value:
        return "contradicted", "CSV record/field does not contain the candidate raw text"
    return _compare_text(candidate, text, locale)


def _safe_xml_root(data: bytes) -> ET.Element:
    upper = data[:8192].upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise MmiError("BAD_XML", "XML DTD or ENTITY declaration is forbidden")
    try:
        return ET.fromstring(data)  # noqa: S314
    except ET.ParseError as exc:
        raise MmiError("BAD_XML", "malformed OOXML XML during verification") from exc


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].rsplit(":", 1)[-1]


def _attr_local(elem: ET.Element, name: str) -> str | None:
    if name in elem.attrib:
        return elem.attrib[name]
    for k, v in elem.attrib.items():
        if _local(k) == name:
            return v
    return None


def _verify_xlsx_raw(
    document: Document, candidate: MmiCandidate, raw_bytes: bytes, locale: str | None
) -> tuple[str, str]:
    del document
    locator = candidate.locator
    assert locator is not None
    if not locator.sheet_name or not locator.cell_a1:
        return "unverified", "sheet locator missing sheetName or cellA1"
    limits = MmiLimits()
    try:
        report = inspect_archive(raw_bytes, limits)
        names = set(report.names)
        if any("vbaProject.bin" in n or "/activeX/" in n or "/embeddings/" in n for n in names):
            return "contradicted", "XLSX archive contains active content"
        if "xl/workbook.xml" not in names:
            return "contradicted", "XLSX workbook.xml missing in raw archive"
        wb_root = _safe_xml_root(read_entry(raw_bytes, "xl/workbook.xml", limits, max_bytes=8 * 1024 * 1024))
        rels_map: dict[str, str] = {}
        if "xl/_rels/workbook.xml.rels" in names:
            rels_root = _safe_xml_root(read_entry(raw_bytes, "xl/_rels/workbook.xml.rels", limits))
            for rel in rels_root:
                if _local(rel.tag) != "Relationship":
                    continue
                if (_attr_local(rel, "TargetMode") or "").lower() == "external":
                    return "contradicted", "XLSX external relationship forbidden"
                rid = _attr_local(rel, "Id") or ""
                tgt = _attr_local(rel, "Target") or ""
                if rid and tgt:
                    resolved = posixpath.normpath(tgt.lstrip("/") if tgt.startswith("/") else posixpath.join("xl", tgt))
                    if resolved.startswith("../"):
                        return "contradicted", "unsafe OOXML relationship target"
                    rels_map[rid] = resolved

        target_sheet_path: str | None = None
        sheet_state = "visible"
        for elem in wb_root.iter():
            if _local(elem.tag) == "sheet" and (_attr_local(elem, "name") or "") == locator.sheet_name:
                rid = _attr_local(elem, "id") or ""
                sheet_state = _attr_local(elem, "state") or "visible"
                target_sheet_path = rels_map.get(rid)
                break
        if target_sheet_path is None or target_sheet_path not in names:
            return "contradicted", "target worksheet not found in raw XLSX archive"
        if sheet_state != "visible" or locator.hidden_state in {"hidden", "veryHidden"}:
            return "unverified", "hidden worksheet/cell is kept unverified"

        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            sst_root = _safe_xml_root(
                read_entry(raw_bytes, "xl/sharedStrings.xml", limits, max_bytes=limits.max_shared_strings_bytes)
            )
            for si in sst_root:
                if _local(si.tag) == "si":
                    shared_strings.append("".join(si.itertext()))

        ws_root = _safe_xml_root(read_entry(raw_bytes, target_sheet_path, limits))
    except MmiError as exc:
        return "contradicted", f"XLSX archive/XML validation failed: {exc.code}"

    target_row, target_col = parse_a1(locator.cell_a1)
    hidden_cols: list[tuple[int, int]] = []
    for cols_elem in ws_root:
        if _local(cols_elem.tag) == "cols":
            for col_elem in cols_elem:
                if _local(col_elem.tag) == "col" and (_attr_local(col_elem, "hidden") or "").lower() in {"1", "true"}:
                    lo = int(_attr_local(col_elem, "min") or "1")
                    hi = int(_attr_local(col_elem, "max") or str(lo))
                    hidden_cols.append((lo, hi))
    if any(lo <= target_col <= hi for lo, hi in hidden_cols):
        return "unverified", "hidden column cell is kept unverified"

    target_cell: ET.Element | None = None
    row_hidden = False
    for child in ws_root:
        if _local(child.tag) != "sheetData":
            continue
        for row_elem in child:
            if _local(row_elem.tag) != "row":
                continue
            r_attr = _attr_local(row_elem, "r")
            if r_attr is not None and int(r_attr) == target_row:
                row_hidden = (_attr_local(row_elem, "hidden") or "").lower() in {"1", "true"}
            for c_elem in row_elem:
                if _local(c_elem.tag) == "c" and (_attr_local(c_elem, "r") or "").upper() == locator.cell_a1.upper():
                    target_cell = c_elem
                    row_hidden = (_attr_local(row_elem, "hidden") or "").lower() in {"1", "true"}
                    break
            if target_cell is not None:
                break

    if target_cell is None:
        return "unverified", "source cell is not present in raw worksheet XML"
    if row_hidden:
        return "unverified", "hidden row cell is kept unverified"

    has_formula = any(_local(ch.tag) == "f" for ch in target_cell)
    if (
        has_formula
        or candidate.value_state in {"unknown", "estimated"}
        or "formula_cached_value" in candidate.conditions
    ):
        # Cached formula results are never re-evaluated and must stay explicitly unverified.
        return "unverified", "formula cached result is not independently computed"

    cell_type = (_attr_local(target_cell, "t") or "n").strip()
    v_elem = next((ch for ch in target_cell if _local(ch.tag) == "v"), None)
    is_elem = next((ch for ch in target_cell if _local(ch.tag) == "is"), None)
    raw_v = v_elem.text if v_elem is not None else None

    if cell_type == "e":
        return "unverified", "cell has cached formula error"
    if cell_type == "s":
        if raw_v is None or not raw_v.strip().isdigit():
            return "contradicted", "invalid shared string index in raw XLSX cell"
        idx = int(raw_v)
        if idx < 0 or idx >= len(shared_strings):
            return "contradicted", "shared string index out of bounds in raw XLSX"
        cell_text: str | None = shared_strings[idx]
    elif cell_type == "inlineStr":
        cell_text = "".join(is_elem.itertext()) if is_elem is not None else (raw_v or "")
    else:
        cell_text = raw_v

    if cell_text is None or not cell_text:
        return "contradicted", "source cell is empty in raw worksheet XML"
    return _compare_text(candidate, cell_text, locale)


def _docx_paragraph_text_raw(p_elem: ET.Element) -> str:
    parts: list[str] = []

    def walk(node: ET.Element) -> None:
        loc = _local(node.tag)
        if loc == "t":
            parts.append(node.text or "")
            return
        if loc == "tab":
            parts.append("\t")
            return
        if loc in {"br", "cr"}:
            parts.append("\n")
            return
        if loc == "noBreakHyphen":
            parts.append("-")
            return
        if loc in {"delText", "instrText"}:
            return
        for ch in node:
            walk(ch)

    walk(p_elem)
    text = "".join(parts).replace("\u00a0", " ")
    for node in p_elem.iter():
        if _local(node.tag) in {"docPr", "cNvPr"}:
            alt = _attr_local(node, "descr") or _attr_local(node, "title")
            if alt and alt not in text:
                text = f"{text}\n{alt}".strip()
    return text


def _verify_docx_raw(
    document: Document, candidate: MmiCandidate, raw_bytes: bytes, locale: str | None
) -> tuple[str, str]:
    locator = candidate.locator
    assert locator is not None
    part_name = locator.part_name or ""
    if not _DOCX_ALLOWED_PARTS.fullmatch(part_name):
        return "contradicted", "DOCX locator references non-allowlisted part"
    limits = MmiLimits()
    try:
        report = inspect_archive(raw_bytes, limits)
        names = set(report.names)
        if any(
            n.startswith(("word/vbaProject.bin", "word/embeddings/", "word/activeX/", "word/oleObject")) for n in names
        ):
            return "contradicted", "DOCX archive contains active or embedded OLE content"
        for name in sorted(names):
            if not name.endswith(".rels"):
                continue
            rels_root = _safe_xml_root(read_entry(raw_bytes, name, limits))
            base = posixpath.dirname(posixpath.dirname(name))
            for rel in rels_root:
                if _local(rel.tag) != "Relationship":
                    continue
                if (_attr_local(rel, "TargetMode") or "").lower() == "external":
                    return "contradicted", "DOCX contains external relationship"
                tgt = _attr_local(rel, "Target") or ""
                if tgt:
                    resolved = posixpath.normpath(tgt.lstrip("/") if tgt.startswith("/") else posixpath.join(base, tgt))
                    if resolved.startswith("../"):
                        return "contradicted", "DOCX relationship escapes archive"
                    if resolved.startswith("word/media/") and resolved not in names:
                        return "contradicted", "DOCX referenced embedded media is missing"
        for img_meta in document.metadata.get("embeddedImages") or []:
            part_ref = img_meta.get("part") if isinstance(img_meta, dict) else None
            if isinstance(part_ref, str) and part_ref.startswith("word/media/") and part_ref not in names:
                return "contradicted", "DOCX embedded image part missing from archive"
        if part_name not in names:
            return "contradicted", "DOCX target part missing from raw archive"
        root = _safe_xml_root(read_entry(raw_bytes, part_name, limits))
    except MmiError as exc:
        return "contradicted", f"DOCX archive/XML validation failed: {exc.code}"

    if locator.paragraph1 is not None:
        if part_name == "word/document.xml":
            body = next((ch for ch in root if _local(ch.tag) == "body"), None)
            if body is None:
                return "contradicted", "DOCX body missing in raw XML"
            paragraphs = [ch for ch in body if _local(ch.tag) == "p"]
        else:
            paragraphs = [el for el in root.iter() if _local(el.tag) == "p"]
        idx = locator.paragraph1 - 1
        if idx < 0 or idx >= len(paragraphs):
            return "contradicted", "target paragraph ordinal not present in raw DOCX XML"
        return _compare_text(candidate, _docx_paragraph_text_raw(paragraphs[idx]), locale)

    if locator.table1 is not None and locator.row1 is not None and locator.column1 is not None:
        body = next((ch for ch in root if _local(ch.tag) == "body"), None)
        if body is None:
            return "contradicted", "DOCX body missing in raw XML"
        tables: list[ET.Element] = []
        for ch in body:
            loc = _local(ch.tag)
            if loc == "tbl":
                tables.append(ch)
            elif loc == "sdt":
                sdt_content = next((s for s in ch if _local(s.tag) == "sdtContent"), None)
                if sdt_content is not None:
                    tables.extend(s for s in sdt_content if _local(s.tag) == "tbl")
        t_idx = locator.table1 - 1
        if t_idx < 0 or t_idx >= len(tables):
            return "contradicted", "target table ordinal not present in raw DOCX XML"
        rows = [r for r in tables[t_idx] if _local(r.tag) == "tr"]
        r_idx = locator.row1 - 1
        if r_idx < 0 or r_idx >= len(rows):
            return "contradicted", "target table row not present in raw DOCX XML"
        col_cursor = 0
        matched_tc: ET.Element | None = None
        for tc in rows[r_idx]:
            if _local(tc.tag) != "tc":
                continue
            tc_pr = next((x for x in tc if _local(x.tag) == "tcPr"), None)
            grid_span = 1
            if tc_pr is not None:
                gs = next((x for x in tc_pr if _local(x.tag) == "gridSpan"), None)
                if gs is not None:
                    try:
                        grid_span = max(1, min(64, int(_attr_local(gs, "val") or "1")))
                    except ValueError:
                        grid_span = 1
            start_col = col_cursor + 1
            end_col = col_cursor + grid_span
            if start_col <= locator.column1 <= end_col:
                matched_tc = tc
                break
            col_cursor = end_col
        if matched_tc is None:
            return "contradicted", "target table column not present in raw DOCX XML"
        cell_text = "\n".join(_docx_paragraph_text_raw(p) for p in matched_tc if _local(p.tag) == "p").strip()
        if not cell_text:
            return "contradicted", "source table cell is empty in raw DOCX XML"
        return _compare_text(candidate, cell_text, locale)

    return "unverified", "DOCX locator has no verifiable paragraph or table cell coordinate"


def _decode_pdf_literal(raw_lit: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(raw_lit)
    while i < n:
        ch = raw_lit[i]
        if ch != 0x5C:
            out.append(ch)
            i += 1
            continue
        i += 1
        if i >= n:
            break
        nxt = raw_lit[i]
        if nxt in b"01234567":
            oct_digits = bytes([nxt])
            j = i + 1
            while j < n and len(oct_digits) < 3 and raw_lit[j] in b"01234567":
                oct_digits += bytes([raw_lit[j]])
                j += 1
            out.append(int(oct_digits, 8) & 0xFF)
            i = j
        elif nxt == ord("n"):
            out.append(0x0A)
            i += 1
        elif nxt == ord("r"):
            out.append(0x0D)
            i += 1
        elif nxt == ord("t"):
            out.append(0x09)
            i += 1
        elif nxt == ord("b"):
            out.append(0x08)
            i += 1
        elif nxt == ord("f"):
            out.append(0x0C)
            i += 1
        elif nxt in (0x0A, 0x0D):
            if nxt == 0x0D and i + 1 < n and raw_lit[i + 1] == 0x0A:
                i += 2
            else:
                i += 1
        else:
            out.append(nxt)
            i += 1
    return bytes(out)


def _decode_pdf_stream_body(header: bytes, payload: bytes) -> bytes:
    data = payload.strip(b"\r\n")
    if b"/ASCII85Decode" in header or data.endswith(b"~>"):
        try:
            body = data if data.startswith(b"<~") else b"<~" + data
            data = base64.a85decode(body, adobe=True)
        except Exception:
            return b""
    if b"/FlateDecode" in header:
        try:
            decomp = zlib.decompressobj()
            out = decomp.decompress(data, 16 * 1024 * 1024 + 1)
            if len(out) > 16 * 1024 * 1024:
                return b""
            return out
        except zlib.error:
            return b""
    return data


def _extract_pdf_page_texts_raw(raw_bytes: bytes) -> list[str]:
    objects: dict[int, bytes] = {}
    for m in _PDF_OBJ_RE.finditer(raw_bytes):
        obj_id = int(m.group(1))
        objects[obj_id] = m.group(3)

    # Parse ToUnicode CMaps if present
    cmap: dict[int, str] = {}
    for body in objects.values():
        sm = _PDF_STREAM_RE.search(body)
        if sm is None:
            continue
        decoded = _decode_pdf_stream_body(sm.group(1), sm.group(2))
        if b"begincmap" not in decoded:
            continue
        for sec in _PDF_BFCHAR_RE.finditer(decoded):
            for cm in _PDF_CMAP_PAIR_RE.finditer(sec.group(1)):
                cid = int(cm.group(1), 16)
                cmap[cid] = bytes.fromhex(cm.group(2).decode("ascii")).decode("utf-16-be", errors="ignore")

    cid_fonts = {m.group(1) for m in _PDF_CID_FONT_RE.finditer(raw_bytes)}

    # Resolve ordered pages via /Type /Pages tree or /Type /Page objects in id order.
    page_bodies: list[bytes] = []
    pages_roots = [b for b in objects.values() if _PDF_PAGES_RE.search(b)]
    visited_pages: set[int] = set()

    def _collect_kids(node_body: bytes) -> None:
        kids_m = _PDF_KIDS_RE.search(node_body)
        if kids_m is None:
            return
        for ref_m in _PDF_OBJ_REF_RE.finditer(kids_m.group(1)):
            kid_id = int(ref_m.group(1))
            if kid_id in visited_pages or kid_id not in objects:
                continue
            visited_pages.add(kid_id)
            kid_body = objects[kid_id]
            if _PDF_PAGES_RE.search(kid_body):
                _collect_kids(kid_body)
            elif _PDF_PAGE_RE.search(kid_body):
                page_bodies.append(kid_body)

    if pages_roots:
        for pr in pages_roots:
            if b"/Parent" not in pr:
                _collect_kids(pr)
        if not page_bodies:
            _collect_kids(pages_roots[0])
    if not page_bodies:
        for obj_id in sorted(objects):
            body = objects[obj_id]
            if _PDF_PAGE_RE.search(body):
                page_bodies.append(body)

    def _decode_bytes_text(raw_t: bytes, is_cid: bool) -> str:
        if not raw_t:
            return ""
        if cmap and len(raw_t) % 2 == 0:
            mapped = [
                mapped_ch
                for i in range(0, len(raw_t), 2)
                if (mapped_ch := cmap.get(int.from_bytes(raw_t[i : i + 2], "big"))) is not None
            ]
            if mapped:
                return "".join(mapped)
        if raw_t.startswith(b"\xfe\xff"):
            return raw_t[2:].decode("utf-16-be", errors="ignore")
        if is_cid and len(raw_t) % 2 == 0:
            return raw_t.decode("utf-16-be", errors="ignore")
        if b"\x00" in raw_t and len(raw_t) % 2 == 0:
            return raw_t.decode("utf-16-be", errors="ignore")
        return raw_t.decode("latin1", errors="ignore")

    page_texts: list[str] = []
    for pbody in page_bodies:
        content_ids: list[int] = []
        arr_m = _PDF_CONTENTS_ARR_RE.search(pbody)
        if arr_m is not None:
            content_ids = [int(x.group(1)) for x in _PDF_OBJ_REF_RE.finditer(arr_m.group(1))]
        else:
            one_m = _PDF_CONTENTS_ONE_RE.search(pbody)
            if one_m is not None:
                content_ids = [int(one_m.group(1))]
        chunks: list[str] = []
        for cid in content_ids:
            cobj = objects.get(cid)
            if cobj is None:
                continue
            sm = _PDF_STREAM_RE.search(cobj)
            if sm is None:
                continue
            stream_bytes = _decode_pdf_stream_body(sm.group(1), sm.group(2))
            if not stream_bytes or b"BT" not in stream_bytes:
                continue
            is_cid = False
            i = 0
            n = len(stream_bytes)
            while i < n:
                if stream_bytes[i : i + 2] == b"/F":
                    fm = _PDF_FONT_RE.match(stream_bytes, i)
                    if fm:
                        is_cid = fm.group(1) in cid_fonts or bool(cid_fonts)
                        i += len(fm.group(1))
                        continue
                if stream_bytes[i] == 0x28:
                    j = i + 1
                    depth = 1
                    lit = bytearray()
                    while j < n and depth > 0:
                        b = stream_bytes[j]
                        if b == 0x5C and j + 1 < n:
                            lit.extend(stream_bytes[j : j + 2])
                            j += 2
                            continue
                        if b == 0x28:
                            depth += 1
                        elif b == 0x29:
                            depth -= 1
                            if depth == 0:
                                j += 1
                                break
                        lit.append(b)
                        j += 1
                    tail = stream_bytes[j : j + 12].lstrip()
                    if tail.startswith((b"Tj", b"'", b'"', b"]")):
                        txt = _decode_bytes_text(_decode_pdf_literal(bytes(lit)), is_cid)
                        if txt.strip():
                            chunks.append(txt.strip())
                    i = j
                    continue
                if stream_bytes[i] == 0x3C and stream_bytes[i : i + 2] != b"<<":
                    end = stream_bytes.find(b">", i + 1)
                    if end != -1:
                        hex_body = _PDF_WS_RE.sub(b"", stream_bytes[i + 1 : end])
                        if hex_body and _PDF_HEX_RE.fullmatch(hex_body):
                            if len(hex_body) % 2 == 1:
                                hex_body += b"0"
                            txt = _decode_bytes_text(bytes.fromhex(hex_body.decode("ascii")), is_cid)
                            if txt.strip():
                                chunks.append(txt.strip())
                        i = end + 1
                        continue
                i += 1
        page_texts.append(" ".join(chunks))
    return page_texts


def _verify_pdf_raw(
    document: Document, candidate: MmiCandidate, raw_bytes: bytes, locale: str | None
) -> tuple[str, str]:
    locator = candidate.locator
    assert locator is not None
    section = next(
        (s for s in document.sections if s.locator and s.locator.kind == "pdf" and s.locator.page1 == locator.page1),
        None,
    )
    if section is None:
        return "unverified", "source page is not present"
    blocks = section.blocks
    if locator.normalized_bbox is not None:
        x0, y0, x1, y1 = locator.normalized_bbox
        if not (0 <= x0 < x1 <= 1 and 0 <= y0 < y1 <= 1):
            return "contradicted", "PDF normalized bounding box is invalid"
        blocks = [block for block in blocks if _bbox_overlaps(block.locator.normalized_bbox, locator.normalized_bbox)]
        if not blocks:
            return "unverified", "no source text lies inside the candidate bounding box"
    if not raw_bytes.startswith(b"%PDF-"):
        return "unverified", "raw source is not a PDF container; keeping unverified"
    if _PDF_ACTIVE_RE.search(raw_bytes):
        return "contradicted", "PDF contains forbidden encryption or active content"
    page_texts = _extract_pdf_page_texts_raw(raw_bytes)
    page1 = locator.page1 or 0
    if page1 < 1 or page1 > len(page_texts):
        return "contradicted", "target PDF page does not exist in raw source"
    raw_page_text = page_texts[page1 - 1]
    if not raw_page_text.strip():
        return "unverified", "raw PDF page has no independently decodable native text"
    if locator.normalized_bbox is not None:
        return (
            "unverified",
            "PDF bounding-box coordinates cannot be independently verified from raw page stream",
        )
    return _compare_text(candidate, raw_page_text, locale)


def _verify_office(document: Document, candidate: MmiCandidate, locale: str | None) -> tuple[str, str]:
    locator = candidate.locator
    assert locator is not None
    for block in document.blocks():
        other = block.locator
        if other.kind != "office" or other.part_name != locator.part_name:
            continue
        if locator.slide1 is not None:
            if (
                other.slide1 == locator.slide1
                and (locator.shape_id is None or other.shape_id == locator.shape_id)
                and (locator.paragraph1 is None or other.paragraph1 == locator.paragraph1)
            ):
                return _compare_text(candidate, block.text, locale)
            continue
        if locator.paragraph1 is not None and other.paragraph1 == locator.paragraph1:
            return _compare_text(candidate, block.text, locale)
    for table in document.tables():
        for cell in table.cells:
            other = cell.locator
            if other.kind != "office" or other.part_name != locator.part_name:
                continue
            if (locator.table1, locator.row1, locator.column1) == (other.table1, other.row1, other.column1):
                if cell.text is None:
                    return "contradicted", "source table cell is empty"
                return _compare_text(candidate, cell.text, locale)
    return "unverified", "source paragraph/cell is not present"


def _verify_image(document: Document, candidate: MmiCandidate) -> tuple[str, str]:
    locator = candidate.locator
    assert locator is not None
    if locator.source_width_px is None or locator.source_height_px is None:
        return "contradicted", "image locator has no source dimensions"
    section = next((s for s in document.sections if s.kind == "image"), None)
    if section is None or not section.images:
        return "unverified", "image metadata is missing"
    image = section.images[0]
    if (image.width_px, image.height_px) != (locator.source_width_px, locator.source_height_px):
        return "contradicted", "image dimensions differ from the parsed source"
    return "unverified", "pixel content cannot be re-read independently; OCR remains unverified"


def _bbox_overlaps(left: tuple[float, float, float, float] | None, right: tuple[float, float, float, float]) -> bool:
    if left is None:
        return False
    return not (left[2] <= right[0] or left[0] >= right[2] or left[3] <= right[1] or left[1] >= right[3])


def _compare_text(candidate: MmiCandidate, source_text: str, locale: str | None) -> tuple[str, str]:
    raw = (candidate.raw_text or "").strip()
    if not raw:
        return "unverified", "candidate has no raw text"
    if raw not in source_text:
        return "contradicted", "raw text is not present at the source coordinate"
    replayed = _replay(candidate, source_text, locale)
    if replayed is False:
        return "contradicted", "normalized value does not match a fresh parse of the raw text"
    if replayed is None:
        # Raw presence is not semantic verification. Without a type-specific replay,
        # do not promote the candidate to evidence.
        return "unverified", "normalized value cannot be independently replayed for this field"
    return "anchored", "raw text and normalized value replay at the source coordinate"


def _replay(candidate: MmiCandidate, source_text: str, locale: str | None) -> bool | None:
    raw = candidate.raw_text or ""
    normalized = candidate.normalized or {}
    if candidate.value_state in {"unknown", "estimated"}:
        return None
    if candidate.field_key in {"amount", "effective_price"} and isinstance(normalized, dict):
        parsed = parse_money(raw, locale=locale, near_text=source_text)
        if parsed.amount is None or parsed.currency is None:
            return None
        if parsed.amount != normalized.get("amount") or parsed.currency != normalized.get("currency"):
            return False
        if tax_condition(source_text) != normalized.get("tax"):
            # The candidate's tax context may come from a different block than the verifier's
            # page text. That is not proof of a wrong amount; leave it unverified.
            return None
        return True
    if candidate.field_key == "date" and isinstance(normalized, dict):
        match = _DATE_RE.search(raw)
        if match is None:
            return None
        try:
            value = date(int(match.group("y")), int(match.group("m")), int(match.group("d"))).isoformat()
        except ValueError:
            return False
        return value == normalized.get("value")
    return None


def block_text(document: Document) -> str:
    return "\n".join(b.text for b in document.blocks())


def _unused(block: TextBlock) -> None:  # pragma: no cover - typing helper
    _ = block
