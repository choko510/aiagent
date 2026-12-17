"""Independent post-write artifact re-open inspection and preview availability reporting."""

from __future__ import annotations

import base64
import io
import math
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from PIL import Image

from .contracts import (
    ArtifactFormat,
    ArtifactGenError,
    ChartImagePlanV1,
    DocxHeadingBlock,
    DocxImageBlock,
    DocxParagraphBlock,
    DocxPlanV1,
    DocxTableBlock,
    HtmlPlanV1,
    InspectionDefectV1,
    InspectionReportV1,
    PdfHeadingBlock,
    PdfPageBreakBlock,
    PdfParagraphBlock,
    PdfPlanV1,
    PdfTableBlock,
    PptxPlanV1,
    TypedPlan,
    XlsxFormulaCell,
    XlsxPlanV1,
    XlsxTypedCell,
)

_PDF_PAGE_RE = re.compile(rb"/Type\s*/Page(?![sA-Za-z])")
_PDF_FORBIDDEN_ACTIVE_RE = re.compile(
    rb"/(?:Encrypt|JavaScript|JS|Launch|OpenAction|AA|EmbeddedFile|EmbeddedFiles|RichMedia|XFA|URI)\b"
)
_DANGEROUS_HTML_OUTPUT_RE = re.compile(
    r"<\s*(?:script|iframe|object|embed|form)\b|\bon[a-z]+\s*=|(?:javascript|vbscript|data)\s*:|https?://|file://",
    re.IGNORECASE,
)
_DANGEROUS_SVG_RE = re.compile(
    r"<\s*(?:script|foreignObject)\b|\bon[a-z]+\s*=|(?:javascript|vbscript|data)\s*:|(?:href|xlink:href)\s*=\s*['\"]\s*(?:https?:|file:|javascript:|vbscript:|data:)",
    re.IGNORECASE,
)
_OOXML_FORBIDDEN_PART_RE = re.compile(r"(?:^|/)(?:vbaProject\.bin|activeX/|embeddings/|oleObject)", re.IGNORECASE)
_OOXML_SAFE_CHART_XLSX_RE = re.compile(r"^ppt/embeddings/[^/]+\.xlsx$", re.IGNORECASE)
_OOXML_EXTERNAL_REL_RE = re.compile(rb'TargetMode\s*=\s*["\']External["\']', re.IGNORECASE)


def _verify_ooxml_archive_safe(raw: bytes, *, depth: int = 0) -> None:
    """Independently verify generated OOXML ZIP contains no macros, OLE/ActiveX, DTDs, or external relationships."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            infos = zf.infolist()
            if len(infos) > 2000:
                raise ArtifactGenError("VERIFICATION_FAILED", "OOXML entry count exceeds safety limit")
            total_size = 0
            for info in infos:
                name = info.filename
                if name.startswith("/") or ".." in name.split("/"):
                    raise ArtifactGenError("VERIFICATION_FAILED", f"unsafe archive member name: {name}")
                if info.file_size > 32 * 1024 * 1024:
                    raise ArtifactGenError("VERIFICATION_FAILED", "OOXML entry exceeds size limit")
                total_size += info.file_size
                if total_size > 100 * 1024 * 1024:
                    raise ArtifactGenError("VERIFICATION_FAILED", "OOXML total expanded size exceeds limit")
                if _OOXML_FORBIDDEN_PART_RE.search(name):
                    # python-pptx chart slides embed a backing .xlsx sheet under ppt/embeddings/.
                    if depth == 0 and _OOXML_SAFE_CHART_XLSX_RE.fullmatch(name):
                        _verify_ooxml_archive_safe(zf.read(info), depth=depth + 1)
                        continue
                    raise ArtifactGenError("VERIFICATION_FAILED", f"disallowed active/embedded OOXML part: {name}")
                if name.endswith(".rels") or name.endswith(".xml"):
                    data = zf.read(info)
                    if b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
                        raise ArtifactGenError("VERIFICATION_FAILED", f"XML DTD/ENTITY forbidden in {name}")
                    if name.endswith(".rels") and _OOXML_EXTERNAL_REL_RE.search(data):
                        raise ArtifactGenError(
                            "VERIFICATION_FAILED", f"external OOXML relationship forbidden in {name}"
                        )
    except zipfile.BadZipFile as exc:
        raise ArtifactGenError("VERIFICATION_FAILED", "generated OOXML archive is invalid") from exc


def _decode_pdf_literal_bytes(raw_lit: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(raw_lit)
    while i < n:
        ch = raw_lit[i]
        if ch != 0x5C:  # backslash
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


def _decode_pdf_stream(header: bytes, payload: bytes) -> bytes:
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
                raise ArtifactGenError("VERIFICATION_FAILED", "PDF stream expansion exceeded safety limit")
            return out
        except ArtifactGenError:
            raise
        except zlib.error:
            return b""
    return data


def _parse_single_tounicode_cmap(stream_bytes: bytes) -> tuple[int, dict[int, str]]:
    """Parse one PDF ToUnicode CMap stream into `(code_width_bytes, {code: unicode_str})`."""
    mapping: dict[int, str] = {}
    code_width = 0
    for cs_sec in re.finditer(rb"begincodespacerange(.*?)endcodespacerange", stream_bytes, re.S):
        for cm in re.finditer(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", cs_sec.group(1)):
            code_width = max(1, len(cm.group(1)) // 2)
            break
        if code_width:
            break
    for sec in re.finditer(rb"beginbfchar(.*?)endbfchar", stream_bytes, re.S):
        for m in re.finditer(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", sec.group(1)):
            key_hex = m.group(1)
            if not code_width:
                code_width = max(1, len(key_hex) // 2)
            cid = int(key_hex, 16)
            uni = bytes.fromhex(m.group(2).decode("ascii")).decode("utf-16-be", errors="ignore")
            mapping[cid] = uni
    for sec in re.finditer(rb"beginbfrange(.*?)endbfrange", stream_bytes, re.S):
        for m in re.finditer(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", sec.group(1)):
            key_hex = m.group(1)
            if not code_width:
                code_width = max(1, len(key_hex) // 2)
            start = int(key_hex, 16)
            end = int(m.group(2), 16)
            dst = int(m.group(3), 16)
            for offset in range(min(end - start + 1, 4096)):
                mapping[start + offset] = chr(dst + offset)
    return (code_width or 2), mapping


def _parse_tounicode_cmaps(streams: list[bytes]) -> dict[int, str]:
    cmap: dict[int, str] = {}
    for s in streams:
        if b"begincmap" not in s:
            continue
        _width, parsed = _parse_single_tounicode_cmap(s)
        cmap.update(parsed)
    return cmap


def _decode_pdf_text_bytes(
    raw_bytes: bytes,
    *,
    is_cid_font: bool,
    cmap: dict[int, str],
    code_width: int = 2,
) -> str:
    if not raw_bytes:
        return ""
    if cmap:
        if code_width == 1:
            mapped_1b: list[str] = []
            hit_1b = 0
            for b in raw_bytes:
                if b in cmap:
                    mapped_1b.append(cmap[b])
                    hit_1b += 1
                elif 0x20 <= b <= 0x7E:
                    mapped_1b.append(chr(b))
            if hit_1b:
                return "".join(mapped_1b)
        elif len(raw_bytes) % 2 == 0:
            mapped = []
            hit = 0
            for i in range(0, len(raw_bytes), 2):
                code = int.from_bytes(raw_bytes[i : i + 2], "big")
                if code in cmap:
                    mapped.append(cmap[code])
                    hit += 1
            if hit:
                return "".join(mapped)
    if raw_bytes.startswith(b"\xfe\xff"):
        return raw_bytes[2:].decode("utf-16-be", errors="ignore")
    if is_cid_font and len(raw_bytes) >= 2 and len(raw_bytes) % 2 == 0:
        return raw_bytes.decode("utf-16-be", errors="ignore")
    if b"\x00" in raw_bytes and len(raw_bytes) % 2 == 0:
        return raw_bytes.decode("utf-16-be", errors="ignore")
    return raw_bytes.decode("latin1", errors="ignore")


def _extract_pdf_text_chunks(raw: bytes) -> list[str]:
    font_alias_re = rb"(/F\d+(?:\+\d+)?)"
    cid_fonts = {
        m.group(1) for m in re.finditer(font_alias_re + rb".*?/Encoding\s*/(?:UniJIS-UCS2-H|Identity-H)", raw, re.S)
    }
    obj_bodies: dict[int, bytes] = {}
    obj_streams: dict[int, bytes] = {}
    decoded_streams: list[bytes] = []
    for om in re.finditer(rb"(\d+)\s+0\s+obj\b(.*?)endobj", raw, re.S):
        oid = int(om.group(1))
        body = om.group(2)
        obj_bodies[oid] = body
        sm = re.search(rb"(<<.*?>>)\s*stream\r?\n(.*?)\r?\n?endstream", body, re.S)
        if sm is not None:
            dec = _decode_pdf_stream(sm.group(1), sm.group(2))
            if dec:
                obj_streams[oid] = dec
    for m in re.finditer(rb"(<<.*?>>)\s*stream\r?\n(.*?)\r?\n?endstream", raw, re.S):
        decoded = _decode_pdf_stream(m.group(1), m.group(2))
        if decoded:
            decoded_streams.append(decoded)

    font_cmaps: dict[bytes, tuple[int, dict[int, str]]] = {}
    for body in obj_bodies.values():
        nm = re.search(rb"/Name\s*" + font_alias_re, body)
        tum = re.search(rb"/ToUnicode\s+(\d+)\s+0\s+R", body)
        if nm and tum:
            tu_stream = obj_streams.get(int(tum.group(1)))
            if tu_stream and b"begincmap" in tu_stream:
                font_cmaps[nm.group(1)] = _parse_single_tounicode_cmap(tu_stream)
        for fm in re.finditer(font_alias_re + rb"\s+(\d+)\s+0\s+R", body):
            alias = fm.group(1)
            if alias in font_cmaps:
                continue
            target_body = obj_bodies.get(int(fm.group(2)), b"")
            if re.search(rb"/Encoding\s*/(?:UniJIS-UCS2-H|Identity-H)", target_body):
                cid_fonts.add(alias)
            target_tum = re.search(rb"/ToUnicode\s+(\d+)\s+0\s+R", target_body)
            if target_tum:
                tu_stream = obj_streams.get(int(target_tum.group(1)))
                if tu_stream and b"begincmap" in tu_stream:
                    font_cmaps[alias] = _parse_single_tounicode_cmap(tu_stream)

    cmap = _parse_tounicode_cmaps(decoded_streams)
    chunks: list[str] = []
    for stream_bytes in decoded_streams:
        if b"BT" not in stream_bytes:
            continue
        is_cid = False
        active_width = 2
        active_cmap = cmap
        i = 0
        n = len(stream_bytes)
        while i < n:
            if stream_bytes[i : i + 2] == b"/F":
                font_match = re.match(font_alias_re + rb"(?=[\s/\[\(<>]|$)", stream_bytes[i:])
                if font_match:
                    fname = font_match.group(1)
                    is_cid = fname in cid_fonts or bool(cid_fonts)
                    active_width, active_cmap = font_cmaps.get(fname, (2, cmap))
                    i += len(fname)
                    continue
            if stream_bytes[i] == 0x28:  # '('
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
                    txt = _decode_pdf_text_bytes(
                        _decode_pdf_literal_bytes(bytes(lit)),
                        is_cid_font=is_cid,
                        cmap=active_cmap,
                        code_width=active_width,
                    )
                    if txt.strip():
                        chunks.append(txt.strip())
                i = j
                continue
            if stream_bytes[i] == 0x3C and stream_bytes[i : i + 2] != b"<<":
                end = stream_bytes.find(b">", i + 1)
                if end != -1:
                    hex_body = re.sub(rb"\s+", b"", stream_bytes[i + 1 : end])
                    if hex_body and re.fullmatch(rb"[0-9A-Fa-f]+", hex_body):
                        if len(hex_body) % 2 == 1:
                            hex_body += b"0"
                        txt = _decode_pdf_text_bytes(
                            bytes.fromhex(hex_body.decode("ascii")),
                            is_cid_font=is_cid,
                            cmap=active_cmap,
                            code_width=active_width,
                        )
                        if txt.strip():
                            chunks.append(txt.strip())
                    i = end + 1
                    continue
            i += 1
    return chunks


_CJK_CHAR_RE = re.compile(r"[\u3040-\u30ff\u4e00-\u9fff]")
_MOJIBAKE_RE = re.compile(r"(?:\ufffd|ï¿½|Ã[\x80-\xbf]|ã[\x80-\xbf]{2}|â€[™œ”˜“]|æ—¥æœ¬)")
_EXCEL_ERROR_TOKENS = ("#REF!", "#DIV/0!", "#VALUE!", "#NAME?", "#N/A", "#NUM!", "#NULL!")
_FORMULA_SHEET_REF_RE = re.compile(
    r"(?:'([^']+)'|([A-Za-z0-9_\u3000-\u9FFF-]+))!(\$?[A-Z]{1,3}\$?[1-9][0-9]{0,5}(?::\$?[A-Z]{1,3}\$?[1-9][0-9]{0,5})?)"
)
_FORMULA_RANGE_RE = re.compile(r"\$?([A-Z]{1,3})\$?([1-9][0-9]{0,5}):\$?([A-Z]{1,3})\$?([1-9][0-9]{0,5})")
_SIMPLE_RANGE_RE = re.compile(
    r"^(?:(?:'([^']+)'|([A-Za-z0-9_\u3000-\u9FFF-]+))!)?\$?([A-Z]{1,3})\$?([1-9][0-9]{0,5})(?::\$?([A-Z]{1,3})\$?([1-9][0-9]{0,5}))?$"
)


def _col_to_num(col: str) -> int:
    n = 0
    for ch in col.upper():
        n = n * 26 + (ord(ch) - ord("A") + 1)
    return n


def detect_visual_qa_capabilities() -> dict[str, Any]:
    """Probe real rasterization tools (pdftoppm, soffice/libreoffice, PIL) available in the runtime."""
    disabled = os.environ.get("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "0").strip().lower() in {"1", "true", "yes"}
    pdftoppm_bin = None if disabled else shutil.which("pdftoppm")
    soffice_bin = None if disabled else (shutil.which("soffice") or shutil.which("libreoffice"))
    pdf_visual = bool(pdftoppm_bin)
    office_visual = bool(soffice_bin and pdftoppm_bin)
    return {
        "disabledByEnv": disabled,
        "pdftoppmAvailable": bool(pdftoppm_bin),
        "sofficeAvailable": bool(soffice_bin),
        "pillowAvailable": True,
        "perFormat": {
            "pdf": {
                "structuralQa": True,
                "visualRasterQa": pdf_visual,
                "tools": ["pypdf", "pdf-raw-stream"] + (["pdftoppm", "PIL"] if pdf_visual else []),
                "limitations": [] if pdf_visual else ["pdftoppm unavailable; visual raster QA skipped"],
            },
            "docx": {
                "structuralQa": True,
                "visualRasterQa": office_visual,
                "tools": ["python-docx"] + (["soffice", "pdftoppm", "PIL"] if office_visual else []),
                "limitations": [] if office_visual else ["soffice/pdftoppm unavailable; visual raster QA skipped"],
            },
            "pptx": {
                "structuralQa": True,
                "visualRasterQa": office_visual,
                "tools": ["python-pptx", "bbox-geometry"] + (["soffice", "pdftoppm", "PIL"] if office_visual else []),
                "limitations": [] if office_visual else ["soffice/pdftoppm unavailable; visual raster QA skipped"],
            },
            "xlsx": {
                "structuralQa": True,
                "visualRasterQa": False,
                "tools": ["openpyxl", "formula-audit", "chart-ref-audit", "page-setup-audit"],
                "limitations": [
                    "spreadsheet formulas not evaluated in-process",
                    "visual raster QA not applied to xlsx",
                ],
            },
            "png": {
                "structuralQa": True,
                "visualRasterQa": True,
                "tools": ["PIL"],
                "limitations": [],
            },
            "svg": {
                "structuralQa": True,
                "visualRasterQa": False,
                "tools": ["xml-svg-check"],
                "limitations": ["vector SVG inspected structurally without rasterization"],
            },
            "html": {
                "structuralQa": True,
                "visualRasterQa": False,
                "tools": ["html-csp-check"],
                "limitations": ["static HTML inspected structurally without headless browser rendering"],
            },
        },
    }


def _visual_unverified_defect(fmt: ArtifactFormat, reason: str, detail_msg: str) -> InspectionDefectV1:
    return InspectionDefectV1(
        code="VISUAL_UNVERIFIED",
        severity="warning",
        location="document",
        message=f"Visual QA unverified for {fmt}: {detail_msg}",
        repairable=False,
        details={
            "visualQaStatus": "VISUAL_UNVERIFIED",
            "visualQaPassed": False,
            "reason": reason,
        },
    )


def summarize_visual_qa_status(
    *,
    visual_qa_performed: bool,
    defects: list[InspectionDefectV1] | list[dict[str, Any]],
    structural_passed: bool,
) -> dict[str, Any]:
    """Compute honest visual QA status; NEVER claims visual_qa_passed=True when only structural QA ran."""
    visual_defect_codes = {"VISUAL_BLANK_PAGE", "VISUAL_CLIPPING_OVERFLOW", "VISUAL_UNVERIFIED"}
    has_visual_defect = False
    for d in defects:
        code = d.code if isinstance(d, InspectionDefectV1) else str(d.get("code") or "")
        if code in visual_defect_codes:
            has_visual_defect = True
            break
    if not visual_qa_performed:
        status = "VISUAL_UNVERIFIED"
        visual_passed = False
    elif has_visual_defect:
        status = "VISUAL_DEFECTS_DETECTED"
        visual_passed = False
    else:
        status = "VERIFIED"
        visual_passed = True
    return {
        "visualQaStatus": status,
        "visual_qa_status": status,
        "visualQaPassed": visual_passed,
        "visual_qa_passed": visual_passed,
        "visualQaPerformed": bool(visual_qa_performed),
        "structuralQaPassed": bool(structural_passed),
    }


def _detect_cjk_garbling(
    extracted_text: str,
    expected_text: str,
    *,
    location: str = "document",
) -> list[InspectionDefectV1]:
    defects: list[InspectionDefectV1] = []
    if "\ufffd" in extracted_text or _MOJIBAKE_RE.search(extracted_text):
        defects.append(
            InspectionDefectV1(
                code="CJK_GARBLING",
                severity="error",
                location=location,
                message="extracted text contains Unicode replacement characters or mojibake sequences",
                repairable=False,
            )
        )
    elif _CJK_CHAR_RE.search(expected_text) and not _CJK_CHAR_RE.search(extracted_text):
        defects.append(
            InspectionDefectV1(
                code="CJK_GARBLING",
                severity="error",
                location=location,
                message="expected CJK/Japanese characters missing from extracted output (possible missing CJK glyphs)",
                repairable=False,
            )
        )
    return defects


def _analyze_pil_image_metrics(img: Image.Image, *, page_label: str) -> tuple[dict[str, Any], list[InspectionDefectV1]]:
    gray = img.convert("L")
    width, height = gray.size
    raw_pixels: list[int] = list(gray.tobytes())
    total = max(1, len(raw_pixels))
    white_count = sum(1 for px in raw_pixels if px >= 245)
    whitespace_ratio = white_count / total
    mean = sum(raw_pixels) / total
    variance = sum((px - mean) ** 2 for px in raw_pixels) / total
    std_dev = math.sqrt(variance)

    # Check outermost 3px border strips for clipping/overflow ink
    border_pixels: list[int] = []
    margin = min(3, max(1, min(width, height) // 40))
    if width > margin * 2 and height > margin * 2:
        for y in range(margin):
            row_off = y * width
            border_pixels.extend(raw_pixels[row_off : row_off + width])
        for y in range(height - margin, height):
            row_off = y * width
            border_pixels.extend(raw_pixels[row_off : row_off + width])
        for y in range(margin, height - margin):
            row_off = y * width
            border_pixels.extend(raw_pixels[row_off : row_off + margin])
            border_pixels.extend(raw_pixels[row_off + width - margin : row_off + width])
    border_ink_ratio = sum(1 for px in border_pixels if px < 220) / max(1, len(border_pixels)) if border_pixels else 0.0

    defects: list[InspectionDefectV1] = []
    if whitespace_ratio > 0.9985 and std_dev < 1.5:
        defects.append(
            InspectionDefectV1(
                code="VISUAL_BLANK_PAGE",
                severity="warning",
                location=page_label,
                message=f"{page_label} rendered visually blank (whitespaceRatio={whitespace_ratio:.4f}, stdDev={std_dev:.2f})",
                repairable=True,
                details={"whitespaceRatio": round(whitespace_ratio, 5), "stdDev": round(std_dev, 3)},
            )
        )
    elif border_ink_ratio > 0.25 and whitespace_ratio < 0.95:
        defects.append(
            InspectionDefectV1(
                code="VISUAL_CLIPPING_OVERFLOW",
                severity="warning",
                location=page_label,
                message=f"{page_label} shows significant ink at page border (borderInkRatio={border_ink_ratio:.3f})",
                repairable=True,
                details={"borderInkRatio": round(border_ink_ratio, 4)},
            )
        )

    metrics = {
        "location": page_label,
        "widthPx": width,
        "heightPx": height,
        "whitespaceRatio": round(whitespace_ratio, 5),
        "pixelVariance": round(variance, 3),
        "pixelStdDev": round(std_dev, 3),
        "borderInkRatio": round(border_ink_ratio, 4),
    }
    return metrics, defects


def _run_visual_raster_qa(
    raw: bytes,
    fmt: ArtifactFormat,
) -> tuple[bool, bool, str | None, dict[str, Any] | None, list[InspectionDefectV1], list[str]]:
    """Render PDF/DOCX/PPTX to PNG pages in a temp dir via pdftoppm (+ soffice for Office) and run PIL QA."""
    caps = detect_visual_qa_capabilities()
    if caps["disabledByEnv"]:
        if fmt in {"pdf", "docx", "pptx"}:
            reason = "PDF_PREVIEW_RENDERER_UNAVAILABLE" if fmt == "pdf" else "OFFICE_RASTER_PREVIEW_UNAVAILABLE"
            return (
                False,
                False,
                reason,
                None,
                [_visual_unverified_defect(fmt, reason, "visual QA disabled by environment")],
                ["VISUAL_QA_DISABLED_BY_ENV"],
            )
        return False, False, None, None, [], ["VISUAL_QA_DISABLED_BY_ENV"]

    pdftoppm_bin = shutil.which("pdftoppm")
    soffice_bin = shutil.which("soffice") or shutil.which("libreoffice")

    if fmt == "pdf":
        if not pdftoppm_bin:
            reason = "PDF_PREVIEW_RENDERER_UNAVAILABLE"
            return (
                False,
                False,
                reason,
                None,
                [_visual_unverified_defect(fmt, reason, "pdftoppm not installed")],
                ["pdftoppm not installed"],
            )
    elif fmt in {"docx", "pptx"}:
        if not pdftoppm_bin or not soffice_bin:
            reason = "OFFICE_RASTER_PREVIEW_UNAVAILABLE"
            return (
                False,
                False,
                reason,
                None,
                [_visual_unverified_defect(fmt, reason, "soffice or pdftoppm not installed")],
                ["soffice or pdftoppm not installed"],
            )
    else:
        return False, False, None, None, [], []

    try:
        with tempfile.TemporaryDirectory(prefix=f"artgen-vqa-{fmt}-") as tmpdir:
            tmp = Path(tmpdir)
            if fmt == "pdf":
                pdf_path = tmp / "input.pdf"
                pdf_path.write_bytes(raw)
                tool_label = "pdftoppm+PIL"
            else:
                src_path = tmp / f"input.{fmt}"
                src_path.write_bytes(raw)
                lo_profile = tmp / "lo_profile"
                assert soffice_bin is not None
                conv = subprocess.run(  # noqa: S603
                    [
                        soffice_bin,
                        "--headless",
                        "--nologo",
                        "--nofirststartwizard",
                        f"-env:UserInstallation=file://{lo_profile}",
                        "--convert-to",
                        "pdf",
                        "--outdir",
                        str(tmp),
                        str(src_path),
                    ],
                    capture_output=True,
                    timeout=20,
                    check=False,
                )
                pdf_path = tmp / "input.pdf"
                if conv.returncode != 0 or not pdf_path.is_file():
                    reason = "OFFICE_RASTER_PREVIEW_UNAVAILABLE"
                    msg = f"soffice conversion failed (rc={conv.returncode})"
                    return (
                        False,
                        False,
                        reason,
                        None,
                        [_visual_unverified_defect(fmt, reason, msg)],
                        [msg],
                    )
                tool_label = "soffice+pdftoppm+PIL"

            assert pdftoppm_bin is not None
            rast = subprocess.run(  # noqa: S603
                [pdftoppm_bin, "-png", "-r", "96", str(pdf_path), str(tmp / "page")],
                capture_output=True,
                timeout=15,
                check=False,
            )
            pngs = sorted(tmp.glob("page-*.png"))
            if rast.returncode != 0 or not pngs:
                reason = "PDF_PREVIEW_RENDERER_UNAVAILABLE" if fmt == "pdf" else "OFFICE_RASTER_PREVIEW_UNAVAILABLE"
                msg = f"pdftoppm failed (rc={rast.returncode})"
                return False, False, reason, None, [_visual_unverified_defect(fmt, reason, msg)], [msg]

            page_metrics: list[dict[str, Any]] = []
            visual_defects: list[InspectionDefectV1] = []
            from PIL import Image

            unit = "slide" if fmt == "pptx" else "page"
            for idx, png_path in enumerate(pngs, start=1):
                with Image.open(png_path) as im:
                    m, defs = _analyze_pil_image_metrics(im, page_label=f"{unit}:{idx}")
                    page_metrics.append(m)
                    visual_defects.extend(defs)

            metrics_summary = {
                "tool": tool_label,
                "dpi": 96,
                "renderedPages": len(pngs),
                "pages": page_metrics,
            }
            return True, True, None, metrics_summary, visual_defects, []
    except Exception as exc:
        reason = "PDF_PREVIEW_RENDERER_UNAVAILABLE" if fmt == "pdf" else "OFFICE_RASTER_PREVIEW_UNAVAILABLE"
        msg = f"visual raster QA error: {type(exc).__name__}"
        return False, False, reason, None, [_visual_unverified_defect(fmt, reason, msg)], [msg]


def _inspect_docx(raw: bytes, plan: DocxPlanV1, *, font_status: str, warnings: list[str]) -> InspectionReportV1:
    import docx

    _verify_ooxml_archive_safe(raw)
    try:
        doc = docx.Document(io.BytesIO(raw))
    except Exception as exc:
        raise ArtifactGenError("VERIFICATION_FAILED", f"re-opened docx is corrupt: {exc}") from exc

    paragraphs = [p.text.strip() for p in doc.paragraphs if p.text.strip()]
    table_texts: list[str] = []
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                txt = cell.text.strip()
                if txt:
                    table_texts.append(txt)
    all_text = "\n".join([*paragraphs, *table_texts])
    expected_texts = [plan.title]
    defects: list[InspectionDefectV1] = []

    for idx, b in enumerate(plan.blocks, start=1):
        if isinstance(b, (DocxHeadingBlock, DocxParagraphBlock)):
            expected_texts.append(b.text[:80])
            if isinstance(b, DocxParagraphBlock) and len(b.text) > 3500:
                defects.append(
                    InspectionDefectV1(
                        code="TEXT_OVERFLOW",
                        severity="warning",
                        location=f"block:{idx}",
                        message=f"DOCX paragraph block {idx} exceeds 3500 characters ({len(b.text)} chars)",
                        repairable=True,
                        details={"charCount": len(b.text), "maxChars": 3500},
                    )
                )
        elif isinstance(b, DocxTableBlock):
            expected_texts.extend(b.headers[:3])
            if len(b.headers) > 10:
                defects.append(
                    InspectionDefectV1(
                        code="TEXT_OVERFLOW",
                        severity="warning",
                        location=f"block:{idx}",
                        message=f"DOCX table block {idx} has {len(b.headers)} columns which may overflow page width",
                        repairable=False,
                    )
                )

    expected_images = sum(1 for b in plan.blocks if isinstance(b, DocxImageBlock))
    missing_texts = [t for t in expected_texts if t not in all_text]
    if missing_texts or len(doc.inline_shapes) < expected_images:
        raise ArtifactGenError("VERIFICATION_FAILED", "re-opened docx missing expected text or images")

    if not paragraphs and not doc.tables:
        defects.append(
            InspectionDefectV1(
                code="INVALID_PAGE_STRUCTURE",
                severity="error",
                location="document",
                message="DOCX contains zero paragraphs and zero tables",
                repairable=False,
            )
        )

    defects.extend(_detect_cjk_garbling(all_text, "\n".join(expected_texts), location="document"))

    vis_avail, vis_qa, vis_reason, vis_metrics, vis_defects, limitations = _run_visual_raster_qa(raw, "docx")
    defects.extend(vis_defects)
    rendered_pages = vis_metrics["renderedPages"] if vis_metrics else None

    caps = dict(detect_visual_qa_capabilities()["perFormat"]["docx"])
    eff_limitations = list(limitations) or list(caps["limitations"])
    passed = not any(d.severity == "error" for d in defects)
    caps.update(summarize_visual_qa_status(visual_qa_performed=vis_qa, defects=defects, structural_passed=passed))

    return InspectionReportV1(
        passed=passed,
        format="docx",
        verifier="python-docx",
        slide_count=None,
        sheet_count=None,
        paragraph_count=len(paragraphs),
        page_count=rendered_pages,
        row_counts={"tables": len(doc.tables), "inlineShapes": len(doc.inline_shapes)},
        formula_cells=[],
        formulas_evaluated=False,
        extracted_text_sample=paragraphs[:8],
        numeric_values_found=[],
        required_texts_present=True,
        font_status=font_status,
        warnings=list(warnings),
        preview_kind="structured_summary",
        preview_available=True,
        preview_reason=None,
        visual_preview_available=vis_avail,
        visual_preview_reason=vis_reason,
        structured_preview={
            "title": plan.title,
            "paragraphCount": len(paragraphs),
            "tableCount": len(doc.tables),
            "inlineShapeCount": len(doc.inline_shapes),
            "renderedPageCount": rendered_pages,
            "paragraphs": paragraphs[:12],
        },
        visual_qa_performed=vis_qa,
        defects=[d.to_dict() for d in defects],
        inspection_capabilities=dict(caps),
        inspection_limitations=eff_limitations,
        visual_qa_metrics=vis_metrics,
    )


def _inspect_xlsx(raw: bytes, plan: XlsxPlanV1, *, font_status: str, warnings: list[str]) -> InspectionReportV1:
    import openpyxl

    _verify_ooxml_archive_safe(raw)
    try:
        wb = openpyxl.load_workbook(io.BytesIO(raw), data_only=False)
    except Exception as exc:
        raise ArtifactGenError("VERIFICATION_FAILED", f"re-opened xlsx workbook is corrupt: {exc}") from exc

    wb_cached = None
    try:
        wb_cached = openpyxl.load_workbook(io.BytesIO(raw), data_only=True)
    except Exception:
        wb_cached = None

    try:
        expected_names = [s.name for s in plan.sheets]
        if wb.sheetnames != expected_names:
            raise ArtifactGenError("VERIFICATION_FAILED", "re-opened xlsx sheet names mismatch plan")
        sheet_name_set = set(wb.sheetnames)
        row_counts: dict[str, int] = {}
        formula_cells: list[dict[str, str]] = []
        numeric_values: list[float] = []
        text_sample: list[str] = []
        all_texts: list[str] = []
        expected_texts: list[str] = [plan.title]
        sheets_preview: list[dict[str, Any]] = []
        defects: list[InspectionDefectV1] = []

        expected_formulas = 0
        for s in plan.sheets:
            for row in s.rows:
                for cell in row:
                    if isinstance(cell, XlsxFormulaCell):
                        expected_formulas += 1
                    elif isinstance(cell, str):
                        expected_texts.append(cell)
                    elif isinstance(cell, XlsxTypedCell) and isinstance(cell.value, str):
                        expected_texts.append(cell.value)

        plan_sheets_by_name = {s.name: s for s in plan.sheets}

        for name in wb.sheetnames:
            ws = wb[name]
            ws_cached = wb_cached[name] if wb_cached is not None and name in wb_cached.sheetnames else None
            planned_sheet = plan_sheets_by_name[name]
            row_counts[name] = ws.max_row
            preview_rows: list[list[Any]] = []
            non_empty_cells = 0

            for r_idx, row in enumerate(ws.iter_rows(values_only=False), start=1):
                preview_row: list[Any] = []
                for c_idx, cell in enumerate(row, start=1):
                    val = cell.value
                    coord = str(cell.coordinate)
                    preview_row.append(val)
                    if val is not None and str(val) != "":
                        non_empty_cells += 1

                    # Check cached value for formula errors too
                    if ws_cached is not None:
                        cached_val = ws_cached.cell(r_idx, c_idx).value
                        if isinstance(cached_val, str) and any(err in cached_val for err in _EXCEL_ERROR_TOKENS):
                            defects.append(
                                InspectionDefectV1(
                                    code="FORMULA_ERROR",
                                    severity="error",
                                    location=f"sheet:{name}!{coord}",
                                    message=f"cached formula error '{cached_val}' at {name}!{coord}",
                                    repairable=False,
                                )
                            )

                    if isinstance(val, str):
                        if any(err in val for err in _EXCEL_ERROR_TOKENS):
                            defects.append(
                                InspectionDefectV1(
                                    code="FORMULA_ERROR",
                                    severity="error",
                                    location=f"sheet:{name}!{coord}",
                                    message=f"spreadsheet error token in cell {name}!{coord}: {val}",
                                    repairable=False,
                                )
                            )
                        if val.startswith("="):
                            formula_cells.append({"sheet": name, "cell": coord, "formula": val})
                            # Validate cross-sheet references in formula
                            for sm in _FORMULA_SHEET_REF_RE.finditer(val):
                                ref_sheet = sm.group(1) or sm.group(2)
                                if ref_sheet and ref_sheet not in sheet_name_set:
                                    defects.append(
                                        InspectionDefectV1(
                                            code="INVALID_CELL_REF",
                                            severity="error",
                                            location=f"sheet:{name}!{coord}",
                                            message=f"formula references unknown sheet '{ref_sheet}' at {name}!{coord}",
                                            repairable=False,
                                        )
                                    )
                            # Validate range bounds (start <= end)
                            for rm in _FORMULA_RANGE_RE.finditer(val):
                                c1, r1, c2, r2 = (
                                    _col_to_num(rm.group(1)),
                                    int(rm.group(2)),
                                    _col_to_num(rm.group(3)),
                                    int(rm.group(4)),
                                )
                                if c1 > c2 or r1 > r2:
                                    defects.append(
                                        InspectionDefectV1(
                                            code="INVALID_CELL_REF",
                                            severity="error",
                                            location=f"sheet:{name}!{coord}",
                                            message=f"formula has inverted range {rm.group(0)} at {name}!{coord}",
                                            repairable=False,
                                        )
                                    )
                        else:
                            all_texts.append(val)
                            if len(text_sample) < 12:
                                text_sample.append(val)
                    elif isinstance(val, (int, float)) and not isinstance(val, bool) and len(numeric_values) < 50:
                        numeric_values.append(float(val))

                    # Verify explicit planned number format
                    if r_idx - 1 < len(planned_sheet.rows) and c_idx - 1 < len(planned_sheet.rows[r_idx - 1]):
                        p_cell = planned_sheet.rows[r_idx - 1][c_idx - 1]
                        req_fmt = getattr(p_cell, "numFormat", None)
                        if req_fmt and cell.number_format == "General":
                            defects.append(
                                InspectionDefectV1(
                                    code="MISSING_NUMBER_FORMAT",
                                    severity="warning",
                                    location=f"sheet:{name}!{coord}",
                                    message=f"requested numFormat '{req_fmt}' not applied at {name}!{coord}",
                                    repairable=False,
                                )
                            )
                if r_idx <= 10:
                    preview_rows.append(preview_row[:12])

            if non_empty_cells == 0:
                defects.append(
                    InspectionDefectV1(
                        code="MISSING_DATA",
                        severity="error",
                        location=f"sheet:{name}",
                        message=f"worksheet '{name}' has zero populated cells",
                        repairable=False,
                    )
                )

            # Chart reference validation
            if planned_sheet.chart is not None:
                c_spec = planned_sheet.chart
                actual_charts = getattr(ws, "_charts", [])
                if not actual_charts:
                    defects.append(
                        InspectionDefectV1(
                            code="INVALID_CHART_REF",
                            severity="error",
                            location=f"sheet:{name}",
                            message=f"planned chart '{c_spec.title}' missing from worksheet '{name}'",
                            repairable=False,
                        )
                    )
                for rng_label, rng_str in (
                    ("categoriesRange", c_spec.categoriesRange),
                    ("valuesRange", c_spec.valuesRange),
                ):
                    rng_match = _SIMPLE_RANGE_RE.fullmatch(rng_str.strip())
                    if rng_match is None:
                        defects.append(
                            InspectionDefectV1(
                                code="INVALID_CHART_REF",
                                severity="error",
                                location=f"sheet:{name}",
                                message=f"chart {rng_label} '{rng_str}' is malformed",
                                repairable=False,
                            )
                        )
                        continue
                    ref_sheet = rng_match.group(1) or rng_match.group(2) or name
                    if ref_sheet not in sheet_name_set:
                        defects.append(
                            InspectionDefectV1(
                                code="INVALID_CHART_REF",
                                severity="error",
                                location=f"sheet:{name}",
                                message=f"chart {rng_label} references missing sheet '{ref_sheet}'",
                                repairable=False,
                            )
                        )
                        continue
                    r1 = int(rng_match.group(4))
                    r2 = int(rng_match.group(6)) if rng_match.group(6) else r1
                    target_ws = wb[ref_sheet]
                    if r1 > r2 or r2 > max(1, target_ws.max_row):
                        defects.append(
                            InspectionDefectV1(
                                code="INVALID_CHART_REF",
                                severity="warning",
                                location=f"sheet:{name}",
                                message=f"chart {rng_label} '{rng_str}' exceeds populated row count ({target_ws.max_row})",
                                repairable=True,
                                details={"sheet": name, "maxRow": target_ws.max_row, "range": rng_str},
                            )
                        )

            # Print layout check (page_setup)
            ps = ws.page_setup
            print_layout = {
                "orientation": getattr(ps, "orientation", None),
                "paperSize": getattr(ps, "paperSize", None),
                "fitToWidth": getattr(ps, "fitToWidth", None),
                "fitToHeight": getattr(ps, "fitToHeight", None),
                "printArea": str(ws.print_area) if getattr(ws, "print_area", None) else None,
            }
            sheets_preview.append(
                {
                    "name": name,
                    "rows": ws.max_row,
                    "cols": ws.max_column,
                    "nonEmptyCells": non_empty_cells,
                    "chartCount": len(getattr(ws, "_charts", [])),
                    "printLayout": print_layout,
                    "sample": preview_rows,
                }
            )

        if len(formula_cells) != expected_formulas:
            raise ArtifactGenError(
                "VERIFICATION_FAILED",
                f"formula cell count mismatch: expected {expected_formulas}, got {len(formula_cells)}",
            )

        defects.extend(_detect_cjk_garbling("\n".join(all_texts), "\n".join(expected_texts), location="workbook"))

        caps = dict(detect_visual_qa_capabilities()["perFormat"]["xlsx"])
        passed = not any(d.severity == "error" for d in defects)
        caps.update(summarize_visual_qa_status(visual_qa_performed=False, defects=defects, structural_passed=passed))

        return InspectionReportV1(
            passed=passed,
            format="xlsx",
            verifier="openpyxl",
            slide_count=None,
            sheet_count=len(wb.sheetnames),
            paragraph_count=None,
            page_count=None,
            row_counts=row_counts,
            formula_cells=formula_cells,
            formulas_evaluated=False,
            extracted_text_sample=text_sample,
            numeric_values_found=numeric_values,
            required_texts_present=True,
            font_status=font_status,
            warnings=list(warnings),
            preview_kind="structured_summary",
            preview_available=True,
            preview_reason=None,
            visual_preview_available=False,
            visual_preview_reason="OFFICE_RASTER_PREVIEW_UNAVAILABLE",
            structured_preview={
                "title": plan.title,
                "sheetNames": list(wb.sheetnames),
                "formulasEvaluated": False,
                "sheets": sheets_preview,
            },
            visual_qa_performed=False,
            defects=[d.to_dict() for d in defects],
            inspection_capabilities=dict(caps),
            inspection_limitations=list(caps["limitations"]),
            visual_qa_metrics=None,
        )
    finally:
        wb.close()
        if wb_cached is not None:
            wb_cached.close()


def _detect_pptx_bbox_overlaps(slide: Any, slide_idx: int) -> list[InspectionDefectV1]:
    """Detect real overlapping shape bounding boxes on a PPTX slide using EMU coordinates."""
    boxes: list[tuple[str, int, int, int, int]] = []
    for s_idx, shape in enumerate(slide.shapes):
        left = getattr(shape, "left", None)
        top = getattr(shape, "top", None)
        width = getattr(shape, "width", None)
        height = getattr(shape, "height", None)
        if left is None or top is None or width is None or height is None:
            continue
        if width <= 0 or height <= 0:
            continue
        label = str(getattr(shape, "name", f"shape_{s_idx}"))
        boxes.append((label, int(left), int(top), int(left + width), int(top + height)))

    defects: list[InspectionDefectV1] = []
    for i in range(len(boxes)):
        name_a, ax1, ay1, ax2, ay2 = boxes[i]
        area_a = max(1, (ax2 - ax1) * (ay2 - ay1))
        for j in range(i + 1, len(boxes)):
            name_b, bx1, by1, bx2, by2 = boxes[j]
            ix1 = max(ax1, bx1)
            iy1 = max(ay1, by1)
            ix2 = min(ax2, bx2)
            iy2 = min(ay2, by2)
            if ix2 > ix1 and iy2 > iy1:
                inter_area = (ix2 - ix1) * (iy2 - iy1)
                area_b = max(1, (bx2 - bx1) * (by2 - by1))
                overlap_ratio = inter_area / min(area_a, area_b)
                if overlap_ratio > 0.08:
                    defects.append(
                        InspectionDefectV1(
                            code="OVERLAPPING_BBOX",
                            severity="warning",
                            location=f"slide:{slide_idx}",
                            message=f"slide {slide_idx} shapes '{name_a}' and '{name_b}' overlap ({overlap_ratio:.0%})",
                            repairable=False,
                            details={
                                "shapeA": name_a,
                                "shapeB": name_b,
                                "overlapRatio": round(overlap_ratio, 3),
                            },
                        )
                    )
    return defects


def _inspect_pptx(raw: bytes, plan: PptxPlanV1, *, font_status: str, warnings: list[str]) -> InspectionReportV1:
    import pptx

    _verify_ooxml_archive_safe(raw)
    try:
        prs = pptx.Presentation(io.BytesIO(raw))
    except Exception as exc:
        raise ArtifactGenError("VERIFICATION_FAILED", f"re-opened pptx is corrupt: {exc}") from exc

    if len(prs.slides) != len(plan.slides):
        raise ArtifactGenError(
            "VERIFICATION_FAILED",
            f"re-opened pptx slide count mismatch: expected {len(plan.slides)}, got {len(prs.slides)}",
        )
    slide_summaries: list[dict[str, Any]] = []
    samples: list[str] = []
    defects: list[InspectionDefectV1] = []
    all_extracted: list[str] = []
    all_expected: list[str] = [plan.title]

    for idx, (slide, planned) in enumerate(zip(prs.slides, plan.slides, strict=True), start=1):
        texts: list[str] = []
        has_table = False
        has_chart = False
        has_picture = False
        for shape in slide.shapes:
            if shape.has_text_frame:
                txt = shape.text_frame.text.strip()
                if txt:
                    texts.append(txt)
            if shape.has_table:
                has_table = True
                for row in shape.table.rows:
                    for cell in row.cells:
                        ct = cell.text.strip()
                        if ct:
                            texts.append(ct)
            if shape.has_chart:
                has_chart = True
            if shape.shape_type == 13:  # PICTURE
                has_picture = True
        notes = ""
        if slide.has_notes_slide:
            notes = slide.notes_slide.notes_text_frame.text.strip()
        joined = "\n".join(texts)
        all_extracted.append(joined)
        all_expected.append(planned.title)
        all_expected.extend(planned.bullets)

        if planned.title not in joined:
            raise ArtifactGenError("VERIFICATION_FAILED", f"slide {idx} missing expected title")
        if planned.table is not None and not has_table:
            raise ArtifactGenError("VERIFICATION_FAILED", f"slide {idx} missing expected table")
        if planned.chart is not None and not has_chart:
            raise ArtifactGenError("VERIFICATION_FAILED", f"slide {idx} missing expected chart")
        if planned.image is not None and not has_picture:
            raise ArtifactGenError("VERIFICATION_FAILED", f"slide {idx} missing expected picture")
        if planned.speakerNotes and planned.speakerNotes not in notes:
            raise ArtifactGenError("VERIFICATION_FAILED", f"slide {idx} missing expected speaker notes")

        # Blank slide check
        has_body = bool(planned.bullets or planned.subtitle or has_table or has_chart or has_picture)
        if planned.layout == "blank" and not has_body:
            defects.append(
                InspectionDefectV1(
                    code="BLANK_SLIDE",
                    severity="warning",
                    location=f"slide:{idx}",
                    message=f"slide {idx} uses blank layout with no body content",
                    repairable=True,
                )
            )

        # Text overflow / length bounds check
        total_bullet_chars = sum(len(b) for b in planned.bullets)
        max_single_bullet = max((len(b) for b in planned.bullets), default=0)
        if len(planned.bullets) > 7 or total_bullet_chars > 550 or max_single_bullet > 200:
            defects.append(
                InspectionDefectV1(
                    code="TEXT_OVERFLOW",
                    severity="warning",
                    location=f"slide:{idx}",
                    message=(
                        f"slide {idx} body text exceeds layout capacity "
                        f"(bullets={len(planned.bullets)}, chars={total_bullet_chars})"
                    ),
                    repairable=True,
                    details={
                        "bulletCount": len(planned.bullets),
                        "charCount": total_bullet_chars,
                        "maxBulletChars": max_single_bullet,
                    },
                )
            )

        # Real bounding box overlap detection
        defects.extend(_detect_pptx_bbox_overlaps(slide, idx))

        samples.append(f"[{idx}] {planned.title}")
        slide_summaries.append(
            {
                "slideNumber": idx,
                "title": planned.title,
                "textCount": len(texts),
                "hasTable": has_table,
                "hasChart": has_chart,
                "hasPicture": has_picture,
                "hasNotes": bool(notes),
                "texts": texts[:6],
            }
        )

    defects.extend(_detect_cjk_garbling("\n".join(all_extracted), "\n".join(all_expected), location="deck"))

    vis_avail, vis_qa, vis_reason, vis_metrics, vis_defects, limitations = _run_visual_raster_qa(raw, "pptx")
    defects.extend(vis_defects)

    caps = dict(detect_visual_qa_capabilities()["perFormat"]["pptx"])
    eff_limitations = list(limitations) or list(caps["limitations"])
    passed = not any(d.severity == "error" for d in defects)
    caps.update(summarize_visual_qa_status(visual_qa_performed=vis_qa, defects=defects, structural_passed=passed))

    return InspectionReportV1(
        passed=passed,
        format="pptx",
        verifier="python-pptx",
        slide_count=len(prs.slides),
        sheet_count=None,
        paragraph_count=None,
        page_count=vis_metrics["renderedPages"] if vis_metrics else len(prs.slides),
        row_counts=None,
        formula_cells=[],
        formulas_evaluated=False,
        extracted_text_sample=samples[:12],
        numeric_values_found=[],
        required_texts_present=True,
        font_status=font_status,
        warnings=list(warnings),
        preview_kind="structured_summary",
        preview_available=True,
        preview_reason=None,
        visual_preview_available=vis_avail,
        visual_preview_reason=vis_reason,
        structured_preview={"title": plan.title, "aspectRatio": plan.aspectRatio, "slides": slide_summaries},
        visual_qa_performed=vis_qa,
        defects=[d.to_dict() for d in defects],
        inspection_capabilities=dict(caps),
        inspection_limitations=eff_limitations,
        visual_qa_metrics=vis_metrics,
    )


def _inspect_pdf(raw: bytes, plan: PdfPlanV1, *, font_status: str, warnings: list[str]) -> InspectionReportV1:
    if not raw.startswith(b"%PDF-") or b"%%EOF" not in raw[-1024:]:
        raise ArtifactGenError("VERIFICATION_FAILED", "invalid PDF header or EOF trailer")
    if _PDF_FORBIDDEN_ACTIVE_RE.search(raw):
        raise ArtifactGenError("VERIFICATION_FAILED", "PDF contains disallowed active or external URI content")

    defects: list[InspectionDefectV1] = []
    per_page_texts: list[str] = []
    page_count = len(_PDF_PAGE_RE.findall(raw))
    verifier = "pdf-raw-stream-check"

    try:
        from pypdf import PdfReader  # type: ignore[import-not-found]

        reader = PdfReader(io.BytesIO(raw))
        page_count = len(reader.pages)
        verifier = "pypdf+pdf-raw-stream-check"
        for p_idx, page in enumerate(reader.pages, start=1):
            p_txt = (page.extract_text() or "").strip()
            per_page_texts.append(p_txt)
            # Check for blank page (no text and no images/XObjects)
            res = page.get("/Resources") or {}
            xobjs = res.get("/XObject") if hasattr(res, "get") else None
            if not p_txt and not xobjs:
                defects.append(
                    InspectionDefectV1(
                        code="BLANK_PAGE",
                        severity="warning",
                        location=f"page:{p_idx}",
                        message=f"PDF page {p_idx} contains no extractable text or images",
                        repairable=True,
                    )
                )
    except Exception:
        per_page_texts = []

    min_expected_pages = 1 + sum(1 for b in plan.blocks if isinstance(b, PdfPageBreakBlock))
    if page_count < min_expected_pages:
        raise ArtifactGenError(
            "VERIFICATION_FAILED",
            f"PDF page count {page_count} lower than expected {min_expected_pages}",
        )

    text_chunks = _extract_pdf_text_chunks(raw)
    joined_text = "\n".join([*text_chunks, *per_page_texts])
    expected_texts = [plan.title]

    if plan.title not in joined_text:
        raise ArtifactGenError("VERIFICATION_FAILED", "PDF content stream missing planned title")
    for idx, blk in enumerate(plan.blocks, start=1):
        if isinstance(blk, PdfHeadingBlock):
            expected_texts.append(blk.text)
            if blk.text[:40] not in joined_text:
                raise ArtifactGenError("VERIFICATION_FAILED", "PDF content stream missing planned heading")
        elif isinstance(blk, PdfParagraphBlock):
            expected_texts.append(blk.text)
            if blk.text.splitlines()[0][:20] not in joined_text:
                raise ArtifactGenError("VERIFICATION_FAILED", "PDF content stream missing planned paragraph")
            if len(blk.text) > 2600:
                defects.append(
                    InspectionDefectV1(
                        code="TEXT_OVERFLOW",
                        severity="warning",
                        location=f"block:{idx}",
                        message=f"PDF paragraph block {idx} exceeds 2600 chars ({len(blk.text)} chars)",
                        repairable=True,
                        details={"charCount": len(blk.text), "maxChars": 2600},
                    )
                )
        elif isinstance(blk, PdfTableBlock):
            expected_texts.extend(blk.headers)
            for hdr in blk.headers[:3]:
                if hdr[:20] not in joined_text:
                    raise ArtifactGenError("VERIFICATION_FAILED", "PDF content stream missing planned table header")

    # Font embedding / fallback check
    if "fallback_ascii_only" in font_status and _CJK_CHAR_RE.search("\n".join(expected_texts)):
        defects.append(
            InspectionDefectV1(
                code="MISSING_FONT",
                severity="error",
                location="document",
                message=f"CJK text rendered with ASCII-only fallback font ({font_status})",
                repairable=False,
            )
        )
    elif "reportlab_cid" in font_status:
        # Advisory note only (CID font works in PDF viewers, not embedded TTF)
        pass

    defects.extend(_detect_cjk_garbling(joined_text, "\n".join(expected_texts), location="document"))

    vis_avail, vis_qa, vis_reason, vis_metrics, vis_defects, limitations = _run_visual_raster_qa(raw, "pdf")
    defects.extend(vis_defects)

    caps = dict(detect_visual_qa_capabilities()["perFormat"]["pdf"])
    eff_limitations = list(limitations) or list(caps["limitations"])
    passed = not any(d.severity == "error" for d in defects)
    caps.update(summarize_visual_qa_status(visual_qa_performed=vis_qa, defects=defects, structural_passed=passed))

    return InspectionReportV1(
        passed=passed,
        format="pdf",
        verifier=verifier,
        slide_count=None,
        sheet_count=None,
        paragraph_count=len(plan.blocks),
        page_count=page_count,
        row_counts=None,
        formula_cells=[],
        formulas_evaluated=False,
        extracted_text_sample=text_chunks[:12] or per_page_texts[:12] or [plan.title],
        numeric_values_found=[],
        required_texts_present=True,
        font_status=font_status,
        warnings=list(warnings),
        preview_kind="image" if vis_avail else "unavailable",
        preview_available=vis_avail,
        preview_reason=None if vis_avail else (vis_reason or "PDF_PREVIEW_RENDERER_UNAVAILABLE"),
        visual_preview_available=vis_avail,
        visual_preview_reason=vis_reason,
        structured_preview={"title": plan.title, "pageCount": page_count, "blockCount": len(plan.blocks)},
        visual_qa_performed=vis_qa,
        defects=[d.to_dict() for d in defects],
        inspection_capabilities=dict(caps),
        inspection_limitations=eff_limitations,
        visual_qa_metrics=vis_metrics,
    )


def _inspect_png(raw: bytes, plan: ChartImagePlanV1, *, font_status: str, warnings: list[str]) -> InspectionReportV1:
    from PIL import Image

    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ArtifactGenError("VERIFICATION_FAILED", "invalid PNG signature")
    with Image.open(io.BytesIO(raw)) as img:
        img.verify()
    with Image.open(io.BytesIO(raw)) as img:
        width, height = img.size
        if width != plan.widthPx or height != plan.heightPx:
            raise ArtifactGenError(
                "VERIFICATION_FAILED",
                f"PNG dimensions {width}x{height} mismatch planned {plan.widthPx}x{plan.heightPx}",
            )
        metrics, vis_defects = _analyze_pil_image_metrics(img, page_label="image:1")
    caps = dict(detect_visual_qa_capabilities()["perFormat"]["png"])
    passed = not any(d.severity == "error" for d in vis_defects)
    caps.update(summarize_visual_qa_status(visual_qa_performed=True, defects=vis_defects, structural_passed=passed))
    return InspectionReportV1(
        passed=passed,
        format="png",
        verifier="pillow-png",
        slide_count=None,
        sheet_count=None,
        paragraph_count=None,
        page_count=None,
        row_counts={"widthPx": width, "heightPx": height},
        formula_cells=[],
        formulas_evaluated=False,
        extracted_text_sample=[plan.title],
        numeric_values_found=[float(v) for s in plan.series for v in s.values[:10]],
        required_texts_present=True,
        font_status=font_status,
        warnings=list(warnings),
        preview_kind="image",
        preview_available=True,
        preview_reason=None,
        visual_preview_available=True,
        visual_preview_reason=None,
        structured_preview=None,
        visual_qa_performed=True,
        defects=[d.to_dict() for d in vis_defects],
        inspection_capabilities=dict(caps),
        inspection_limitations=list(caps["limitations"]),
        visual_qa_metrics={"tool": "PIL", "renderedPages": 1, "pages": [metrics]},
    )


def _inspect_svg(raw: bytes, plan: ChartImagePlanV1, *, font_status: str, warnings: list[str]) -> InspectionReportV1:
    text = raw.decode("utf-8")
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ArtifactGenError("VERIFICATION_FAILED", "SVG must not contain DTD or ENTITY declarations")
    if _DANGEROUS_SVG_RE.search(text):
        raise ArtifactGenError("VERIFICATION_FAILED", "SVG contains disallowed script/URL content")
    root = ET.fromstring(text)  # noqa: S314
    if not root.tag.endswith("svg"):
        raise ArtifactGenError("VERIFICATION_FAILED", "root element is not svg")
    defects = _detect_cjk_garbling(text, plan.title, location="svg:1")
    caps = dict(detect_visual_qa_capabilities()["perFormat"]["svg"])
    passed = not any(d.severity == "error" for d in defects)
    caps.update(summarize_visual_qa_status(visual_qa_performed=False, defects=defects, structural_passed=passed))
    return InspectionReportV1(
        passed=passed,
        format="svg",
        verifier="xml-svg-check",
        slide_count=None,
        sheet_count=None,
        paragraph_count=None,
        page_count=None,
        row_counts=None,
        formula_cells=[],
        formulas_evaluated=False,
        extracted_text_sample=[plan.title],
        numeric_values_found=[float(v) for s in plan.series for v in s.values[:10]],
        required_texts_present=True,
        font_status=font_status,
        warnings=list(warnings),
        preview_kind="image",
        preview_available=True,
        preview_reason=None,
        visual_preview_available=True,
        visual_preview_reason=None,
        structured_preview=None,
        visual_qa_performed=False,
        defects=[d.to_dict() for d in defects],
        inspection_capabilities=dict(caps),
        inspection_limitations=list(caps["limitations"]),
        visual_qa_metrics=None,
    )


def _inspect_html(raw: bytes, plan: HtmlPlanV1, *, font_status: str, warnings: list[str]) -> InspectionReportV1:
    text = raw.decode("utf-8")
    if 'http-equiv="Content-Security-Policy"' not in text:
        raise ArtifactGenError("VERIFICATION_FAILED", "HTML missing CSP meta header")
    if _DANGEROUS_HTML_OUTPUT_RE.search(text):
        raise ArtifactGenError("VERIFICATION_FAILED", "HTML output contains forbidden script or external URL")
    defects: list[InspectionDefectV1] = []
    expected_texts = [plan.title]
    for s_idx, sec in enumerate(plan.sections, start=1):
        expected_texts.append(sec.heading)
        if sec.heading not in text:
            from html import escape

            if escape(sec.heading, quote=True) not in text:
                raise ArtifactGenError("VERIFICATION_FAILED", "HTML output missing expected section heading")
        for p_txt in sec.paragraphs:
            expected_texts.append(p_txt)
            if len(p_txt) > 3500:
                defects.append(
                    InspectionDefectV1(
                        code="TEXT_OVERFLOW",
                        severity="warning",
                        location=f"section:{s_idx}",
                        message=f"HTML section {s_idx} paragraph exceeds 3500 chars ({len(p_txt)} chars)",
                        repairable=True,
                        details={"charCount": len(p_txt), "maxChars": 3500},
                    )
                )
    defects.extend(_detect_cjk_garbling(text, "\n".join(expected_texts), location="document"))
    caps = dict(detect_visual_qa_capabilities()["perFormat"]["html"])
    passed = not any(d.severity == "error" for d in defects)
    caps.update(summarize_visual_qa_status(visual_qa_performed=False, defects=defects, structural_passed=passed))
    return InspectionReportV1(
        passed=passed,
        format="html",
        verifier="html-csp-check",
        slide_count=None,
        sheet_count=None,
        paragraph_count=sum(len(s.paragraphs) for s in plan.sections),
        page_count=None,
        row_counts={"sections": len(plan.sections)},
        formula_cells=[],
        formulas_evaluated=False,
        extracted_text_sample=[plan.title, *[s.heading for s in plan.sections[:6]]],
        numeric_values_found=[],
        required_texts_present=True,
        font_status=font_status,
        warnings=list(warnings),
        preview_kind="html_sandbox",
        preview_available=True,
        preview_reason=None,
        visual_preview_available=True,
        visual_preview_reason=None,
        structured_preview=None,
        visual_qa_performed=False,
        defects=[d.to_dict() for d in defects],
        inspection_capabilities=dict(caps),
        inspection_limitations=list(caps["limitations"]),
        visual_qa_metrics=None,
    )


def inspect_artifact(
    raw: bytes,
    fmt: ArtifactFormat,
    plan: TypedPlan,
    *,
    font_status: str,
    warnings: list[str],
) -> InspectionReportV1:
    """Re-open and verify generated bytes before committing to the artifact store."""
    if not raw:
        raise ArtifactGenError("VERIFICATION_FAILED", "generated artifact is empty")
    if fmt == "docx" and isinstance(plan, DocxPlanV1):
        return _inspect_docx(raw, plan, font_status=font_status, warnings=warnings)
    if fmt == "xlsx" and isinstance(plan, XlsxPlanV1):
        return _inspect_xlsx(raw, plan, font_status=font_status, warnings=warnings)
    if fmt == "pptx" and isinstance(plan, PptxPlanV1):
        return _inspect_pptx(raw, plan, font_status=font_status, warnings=warnings)
    if fmt == "pdf" and isinstance(plan, PdfPlanV1):
        return _inspect_pdf(raw, plan, font_status=font_status, warnings=warnings)
    if fmt == "png" and isinstance(plan, ChartImagePlanV1):
        return _inspect_png(raw, plan, font_status=font_status, warnings=warnings)
    if fmt == "svg" and isinstance(plan, ChartImagePlanV1):
        return _inspect_svg(raw, plan, font_status=font_status, warnings=warnings)
    if fmt == "html" and isinstance(plan, HtmlPlanV1):
        return _inspect_html(raw, plan, font_status=font_status, warnings=warnings)
    raise ArtifactGenError("UNSUPPORTED_FORMAT", f"no inspector for format {fmt}")
