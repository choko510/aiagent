"""Isolated, deterministic document/chart/deck renderers with Japanese font handling and DeckCraft slot."""

from __future__ import annotations

import importlib.metadata
import io
import math
import os
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from xml.sax.saxutils import escape as xml_escape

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
    sanitize_spreadsheet_text,
)
from .deckcraft_protocol import (
    DECKCRAFT_EXTERNAL_GATE_ID,
    DeckCraftGatewayHook,
    DeckCraftRenderResult,
    inspect_deckcraft_backend,
    render_deck_via_deckcraft,
)
from .deckcraft_protocol import (
    DEFAULT_TIMEOUT_SECONDS as DECKCRAFT_DEFAULT_TIMEOUT_SECONDS,
)

_CJK_FONT_CANDIDATES_NAMES = (
    "Noto Sans CJK JP",
    "Noto Sans JP",
    "BIZ UDPGothic",
    "BIZ UDGothic",
    "Yu Gothic",
    "Meiryo",
    "IPAGothic",
    "IPAexGothic",
    "TakaoPGothic",
    "MS Gothic",
)

_CJK_STATIC_TTF_CANDIDATES = (
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/fonts-japanese-gothic.ttf",
    "/usr/share/fonts/opentype/ipafont-gothic/ipag.ttf",
    "/usr/share/fonts/truetype/ipaexg/ipaexg.ttf",
)


@dataclass(frozen=True, slots=True)
class RenderOutcome:
    renderer: str
    renderer_version: str
    font_status: str
    warnings: list[str]
    formulas_evaluated: bool = False


class DeckRenderer(Protocol):
    """Exchangeable deck backend interface (docs/03-tools/deckcraft-mcp-roadmap.md)."""

    backend_id: str
    backend_version: str

    def render(
        self,
        plan: PptxPlanV1,
        *,
        images: dict[str, bytes],
        output_path: Path,
    ) -> RenderOutcome: ...


def _set_docx_east_asia_font(run: Any, font_name: str) -> None:
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn

    run.font.name = font_name
    r_pr = run._element.get_or_add_rPr()
    r_fonts = r_pr.find(qn("w:rFonts"))
    if r_fonts is None:
        r_fonts = OxmlElement("w:rFonts")
        r_pr.insert(0, r_fonts)
    r_fonts.set(qn("w:ascii"), font_name)
    r_fonts.set(qn("w:hAnsi"), font_name)
    r_fonts.set(qn("w:eastAsia"), font_name)


def _set_pptx_east_asia_font(run: Any, font_name: str) -> None:
    from pptx.oxml import parse_xml
    from pptx.oxml.ns import nsdecls, qn

    run.font.name = font_name
    r_pr = run._r.get_or_add_rPr()
    for tag in ("a:ea", "a:cs"):
        existing = r_pr.find(qn(tag))
        if existing is not None:
            existing.set("typeface", font_name)
        else:
            r_pr.append(parse_xml(f'<{tag} {nsdecls("a")} typeface="{xml_escape(font_name)}"/>'))


class PythonPptxDeckRenderer:
    """Verified active 16:9 PPTX backend using python-pptx."""

    backend_id = "python-pptx"
    try:
        backend_version = importlib.metadata.version("python-pptx")
    except importlib.metadata.PackageNotFoundError:
        backend_version = "1.0.2"

    def render(
        self,
        plan: PptxPlanV1,
        *,
        images: dict[str, bytes],
        output_path: Path,
    ) -> RenderOutcome:
        import pptx
        from pptx.chart.data import CategoryChartData
        from pptx.dml.color import RGBColor
        from pptx.enum.chart import XL_CHART_TYPE
        from pptx.util import Inches, Pt

        prs = pptx.Presentation()
        prs.slide_width = Inches(13.333)
        prs.slide_height = Inches(7.5)
        blank_layout = prs.slide_layouts[6]
        font_name = plan.fontFamily or "Yu Gothic"
        warnings: list[str] = []

        chart_type_map = {
            "column": XL_CHART_TYPE.COLUMN_CLUSTERED,
            "bar": XL_CHART_TYPE.BAR_CLUSTERED,
            "line": XL_CHART_TYPE.LINE_MARKERS,
            "pie": XL_CHART_TYPE.PIE,
        }

        for idx, slide_spec in enumerate(plan.slides, start=1):
            slide = prs.slides.add_slide(blank_layout)

            # Title box
            title_box = slide.shapes.add_textbox(Inches(0.7), Inches(0.45), Inches(11.9), Inches(0.95))
            tf = title_box.text_frame
            tf.word_wrap = True
            p = tf.paragraphs[0]
            run = p.add_run()
            run.text = slide_spec.title
            run.font.size = Pt(30 if slide_spec.layout == "title" else 24)
            run.font.bold = True
            run.font.color.rgb = RGBColor(0x1E, 0x2F, 0x45)  # type: ignore[no-untyped-call]
            _set_pptx_east_asia_font(run, font_name)

            top_offset = 1.5
            if slide_spec.subtitle:
                sub_box = slide.shapes.add_textbox(Inches(0.7), Inches(top_offset), Inches(11.9), Inches(0.65))
                stf = sub_box.text_frame
                stf.word_wrap = True
                sp = stf.paragraphs[0]
                srun = sp.add_run()
                srun.text = slide_spec.subtitle
                srun.font.size = Pt(16)
                srun.font.color.rgb = RGBColor(0x4E, 0x62, 0x7A)  # type: ignore[no-untyped-call]
                _set_pptx_east_asia_font(srun, font_name)
                top_offset += 0.75

            if slide_spec.bullets:
                body_width = Inches(5.8) if (slide_spec.table or slide_spec.chart or slide_spec.image) else Inches(11.8)
                body_box = slide.shapes.add_textbox(Inches(0.7), Inches(top_offset), body_width, Inches(4.8))
                btf = body_box.text_frame
                btf.word_wrap = True
                total_b_chars = sum(len(b) for b in slide_spec.bullets)
                if len(slide_spec.bullets) <= 4 and total_b_chars <= 220:
                    bullet_pt, bullet_space = 18, 10
                elif len(slide_spec.bullets) <= 6 and total_b_chars <= 420:
                    bullet_pt, bullet_space = 16, 8
                else:
                    bullet_pt, bullet_space = 14, 6
                for b_idx, bullet in enumerate(slide_spec.bullets):
                    bp = btf.paragraphs[0] if b_idx == 0 else btf.add_paragraph()
                    bp.space_after = Pt(bullet_space)
                    brun = bp.add_run()
                    brun.text = f"• {bullet}"
                    brun.font.size = Pt(bullet_pt)
                    brun.font.color.rgb = RGBColor(0x28, 0x35, 0x47)  # type: ignore[no-untyped-call]
                    _set_pptx_east_asia_font(brun, font_name)

            right_left = Inches(6.8) if slide_spec.bullets else Inches(0.8)
            right_width = Inches(5.8) if slide_spec.bullets else Inches(11.7)

            if slide_spec.table is not None:
                tbl_spec = slide_spec.table
                nrows = 1 + len(tbl_spec.rows)
                ncols = len(tbl_spec.headers)
                tbl_shape = slide.shapes.add_table(
                    nrows,
                    ncols,
                    right_left,
                    Inches(top_offset),
                    right_width,
                    Inches(min(4.8, 0.5 * nrows)),
                )
                tbl = tbl_shape.table
                for c_idx, hdr in enumerate(tbl_spec.headers):
                    cell = tbl.cell(0, c_idx)
                    cell.text = ""
                    r = cell.text_frame.paragraphs[0].add_run()
                    r.text = hdr
                    r.font.bold = True
                    r.font.size = Pt(12)
                    _set_pptx_east_asia_font(r, font_name)
                for r_idx, row_vals in enumerate(tbl_spec.rows, start=1):
                    for c_idx, val in enumerate(row_vals):
                        cell = tbl.cell(r_idx, c_idx)
                        cell.text = ""
                        r = cell.text_frame.paragraphs[0].add_run()
                        r.text = val
                        r.font.size = Pt(11)
                        _set_pptx_east_asia_font(r, font_name)

            if slide_spec.chart is not None:
                c_spec = slide_spec.chart
                cdata = CategoryChartData()  # type: ignore[no-untyped-call]
                cdata.categories = list(c_spec.categories)
                for s in c_spec.series:
                    cdata.add_series(s.name, tuple(s.values))  # type: ignore[no-untyped-call]
                chart_shape = slide.shapes.add_chart(
                    chart_type_map[c_spec.chartType],
                    right_left,
                    Inches(top_offset),
                    right_width,
                    Inches(4.5),
                    cdata,
                )
                chart_obj = chart_shape.chart
                if c_spec.title:
                    chart_obj.has_title = True
                    chart_obj.chart_title.text_frame.text = c_spec.title

            if slide_spec.image is not None:
                img_bytes = images.get(slide_spec.image.artifactId)
                if img_bytes is None:
                    raise ArtifactGenError(
                        "IMAGE_NOT_FOUND",
                        f"admitted image artifact not available for slide {idx}: {slide_spec.image.artifactId}",
                    )
                slide.shapes.add_picture(
                    io.BytesIO(img_bytes),
                    right_left,
                    Inches(top_offset),
                    width=Inches(5.2),
                )

            if slide_spec.speakerNotes:
                notes_frame = slide.notes_slide.notes_text_frame
                notes_frame.text = slide_spec.speakerNotes

        prs.save(str(output_path))
        return RenderOutcome(
            renderer=self.backend_id,
            renderer_version=self.backend_version,
            font_status=f"office_font_tag:{font_name}",
            warnings=warnings,
        )


def deck_backend_status() -> dict[str, Any]:
    """Report real DeckCraft / python-pptx backend availability without exaggerating unverified capabilities."""
    return inspect_deckcraft_backend()


class DeckCraftSlotRenderer:
    """Headless DeckCraft MCP backend (docs/03-tools/deckcraft-mcp-roadmap.md, CAMP-G R6).

    Delegates to :mod:`aiagent_artifact_generation.deckcraft_protocol`. Fails closed unless a
    pinned, SHA-256-verified, non-symlink headless DeckCraft CLI worker is attested as isolated.
    ``PythonPptxDeckRenderer`` remains the mandatory default fallback.
    """

    backend_id = "deckcraft-mcp"
    backend_version = "unconfigured"

    def __init__(
        self,
        *,
        gateway_hook: DeckCraftGatewayHook | Callable[..., Any] | None = None,
        timeout_seconds: float = DECKCRAFT_DEFAULT_TIMEOUT_SECONDS,
        export_pdf: bool = False,
        render_previews: bool = False,
    ) -> None:
        self._gateway_hook = gateway_hook
        self._timeout_seconds = timeout_seconds
        self._export_pdf = export_pdf
        self._render_previews = render_previews
        self.last_result: DeckCraftRenderResult | None = None

    def render(
        self,
        plan: PptxPlanV1,
        *,
        images: dict[str, bytes],
        output_path: Path,
        cancel_event: threading.Event | None = None,
    ) -> RenderOutcome:
        result = render_deck_via_deckcraft(
            plan,
            images=images,
            timeout_seconds=self._timeout_seconds,
            cancel_event=cancel_event,
            gateway_hook=self._gateway_hook,
            export_pdf=self._export_pdf,
            render_previews=self._render_previews,
        )
        self.last_result = result
        output_path.write_bytes(result.pptx_bytes)
        return RenderOutcome(
            renderer=self.backend_id,
            renderer_version=result.server_version,
            font_status=f"deckcraft_font:{result.font_family}",
            warnings=list(result.warnings),
        )


_DECK_RENDERERS: dict[str, DeckRenderer] = {
    "python-pptx": PythonPptxDeckRenderer(),
    "deckcraft-mcp": DeckCraftSlotRenderer(),
}


def render_docx(plan: DocxPlanV1, *, images: dict[str, bytes], output_path: Path) -> RenderOutcome:
    import docx
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Inches as DocxInches
    from docx.shared import Pt as DocxPt

    doc = docx.Document()
    font_name = plan.fontFamily or "Yu Gothic"
    normal_style = doc.styles["Normal"]
    normal_style.font.name = font_name
    normal_style.font.size = DocxPt(11)
    r_pr = normal_style.element.get_or_add_rPr()
    r_fonts = r_pr.find(qn("w:rFonts"))
    if r_fonts is None:
        r_fonts = OxmlElement("w:rFonts")
        r_pr.insert(0, r_fonts)
    r_fonts.set(qn("w:eastAsia"), font_name)

    title_p = doc.add_heading("", level=0)
    t_run = title_p.add_run(plan.title)
    _set_docx_east_asia_font(t_run, font_name)

    if plan.subtitle:
        sub_p = doc.add_paragraph()
        s_run = sub_p.add_run(plan.subtitle)
        s_run.italic = True
        _set_docx_east_asia_font(s_run, font_name)

    for block in plan.blocks:
        if isinstance(block, DocxHeadingBlock):
            h = doc.add_heading("", level=block.level)
            hr = h.add_run(block.text)
            _set_docx_east_asia_font(hr, font_name)
        elif isinstance(block, DocxParagraphBlock):
            p = doc.add_paragraph()
            pr = p.add_run(block.text)
            pr.bold = block.bold
            _set_docx_east_asia_font(pr, font_name)
        elif isinstance(block, DocxTableBlock):
            tbl = doc.add_table(rows=1 + len(block.rows), cols=len(block.headers))
            tbl.style = "Table Grid"
            for c_idx, htext in enumerate(block.headers):
                cell_p = tbl.rows[0].cells[c_idx].paragraphs[0]
                cr = cell_p.add_run(htext)
                cr.bold = True
                _set_docx_east_asia_font(cr, font_name)
            for r_idx, row_vals in enumerate(block.rows, start=1):
                for c_idx, val in enumerate(row_vals):
                    cell_p = tbl.rows[r_idx].cells[c_idx].paragraphs[0]
                    cr = cell_p.add_run(val)
                    _set_docx_east_asia_font(cr, font_name)
        elif isinstance(block, DocxImageBlock):
            img_bytes = images.get(block.artifactId)
            if img_bytes is None:
                raise ArtifactGenError("IMAGE_NOT_FOUND", f"admitted image artifact not available: {block.artifactId}")
            width = DocxInches(block.widthInches or 4.8)
            doc.add_picture(io.BytesIO(img_bytes), width=width)
            if block.caption:
                cap_p = doc.add_paragraph()
                cap_r = cap_p.add_run(block.caption)
                cap_r.italic = True
                _set_docx_east_asia_font(cap_r, font_name)

    doc.save(str(output_path))
    return RenderOutcome(
        renderer="python-docx",
        renderer_version=str(getattr(docx, "__version__", "1.2.0")),
        font_status=f"office_font_tag:{font_name}",
        warnings=[],
    )


def render_xlsx(plan: XlsxPlanV1, *, output_path: Path) -> RenderOutcome:
    import xlsxwriter

    wb = xlsxwriter.Workbook(str(output_path), {"constant_memory": False})
    warnings: list[str] = ["FORMULAS_NOT_EVALUATED_IN_PROCESS"]
    sanitized_count = 0
    has_formulas = False

    fmt_cache: dict[str, Any] = {}

    def _get_fmt(num_format: str | None) -> Any:
        if not num_format:
            return None
        if num_format not in fmt_cache:
            fmt_cache[num_format] = wb.add_format({"num_format": num_format})
        return fmt_cache[num_format]

    try:
        for sheet_spec in plan.sheets:
            ws = wb.add_worksheet(sheet_spec.name)
            for col in sheet_spec.columns:
                ws.set_column(col.index, col.index, col.width)
            for r_idx, row in enumerate(sheet_spec.rows):
                for c_idx, cell in enumerate(row):
                    if isinstance(cell, XlsxFormulaCell):
                        has_formulas = True
                        ws.write_formula(r_idx, c_idx, cell.formula, _get_fmt(cell.numFormat))
                    elif isinstance(cell, XlsxTypedCell):
                        fmt = _get_fmt(cell.numFormat)
                        if cell.kind == "empty" or cell.value is None:
                            ws.write_blank(r_idx, c_idx, None, fmt)
                        elif cell.kind == "bool":
                            ws.write_boolean(r_idx, c_idx, bool(cell.value), fmt)
                        elif cell.kind == "number":
                            num = float(cell.value)
                            if not math.isfinite(num):
                                raise ArtifactGenError("INVALID_PLAN", "non-finite number in spreadsheet cell")
                            ws.write_number(r_idx, c_idx, num, fmt)
                        else:
                            safe_txt, was_sanitized = sanitize_spreadsheet_text(str(cell.value))
                            if was_sanitized:
                                sanitized_count += 1
                            ws.write_string(r_idx, c_idx, safe_txt, fmt)
                    elif cell is None:
                        continue
                    elif isinstance(cell, bool):
                        ws.write_boolean(r_idx, c_idx, cell)
                    elif isinstance(cell, (int, float)):
                        num = float(cell)
                        if not math.isfinite(num):
                            raise ArtifactGenError("INVALID_PLAN", "non-finite number in spreadsheet cell")
                        ws.write_number(r_idx, c_idx, num)
                    else:
                        safe_txt, was_sanitized = sanitize_spreadsheet_text(str(cell))
                        if was_sanitized:
                            sanitized_count += 1
                        ws.write_string(r_idx, c_idx, safe_txt)

            if sheet_spec.chart is not None:
                c_spec = sheet_spec.chart
                chart = wb.add_chart({"type": c_spec.chartType})
                chart.set_title({"name": c_spec.title})
                cat_ref = (
                    c_spec.categoriesRange
                    if "!" in c_spec.categoriesRange
                    else f"'{sheet_spec.name}'!{c_spec.categoriesRange}"
                )
                val_ref = (
                    c_spec.valuesRange if "!" in c_spec.valuesRange else f"'{sheet_spec.name}'!{c_spec.valuesRange}"
                )
                chart.add_series({"categories": cat_ref, "values": val_ref})
                ws.insert_chart(c_spec.anchorCell, chart)
    finally:
        wb.close()

    if sanitized_count:
        warnings.append(f"SPREADSHEET_FORMULA_INJECTION_SANITIZED:{sanitized_count}")
    if not has_formulas:
        warnings = [w for w in warnings if w != "FORMULAS_NOT_EVALUATED_IN_PROCESS"]
    return RenderOutcome(
        renderer="XlsxWriter",
        renderer_version=str(getattr(xlsxwriter, "__version__", "3.3.5")),
        font_status="spreadsheet_default",
        warnings=warnings,
        formulas_evaluated=False,
    )


def _resolve_pdf_cjk_font() -> tuple[str, str, list[str]]:
    """Register an explicit CJK font for ReportLab and report honest font provenance."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
    from reportlab.pdfbase.ttfonts import TTFont

    warnings: list[str] = []
    override = os.environ.get("AIAGENT_ARTIFACT_GEN_CJK_FONT_PATH", "").strip()
    candidates = ([override] if override else []) + list(_CJK_STATIC_TTF_CANDIDATES)
    for path_str in candidates:
        p = Path(path_str)
        if p.is_file():
            try:
                font_name = f"CJK_{p.stem}"
                pdfmetrics.registerFont(TTFont(font_name, str(p)))
                return font_name, f"ttf_embedded:{p.name}", warnings
            except Exception as exc:
                warnings.append(f"PDF_FONT_REGISTER_SKIPPED:{p.name}:{type(exc).__name__}")
    try:
        pdfmetrics.registerFont(UnicodeCIDFont("HeiseiKakuGo-W5"))
        warnings.append("PDF_USING_CID_FONT_NOT_EMBEDDED_TTF")
        return "HeiseiKakuGo-W5", "reportlab_cid:HeiseiKakuGo-W5", warnings
    except Exception:
        warnings.append("PDF_CJK_FONT_UNAVAILABLE_FALLBACK_HELVETICA")
        return "Helvetica", "fallback_ascii_only:Helvetica", warnings


def render_pdf(plan: PdfPlanV1, *, output_path: Path) -> RenderOutcome:
    import reportlab
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    font_name, font_status, warnings = _resolve_pdf_cjk_font()
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "DocTitle",
        parent=styles["Title"],
        fontName=font_name,
        fontSize=20,
        leading=26,
        spaceAfter=14,
    )
    heading_styles = {
        1: ParagraphStyle("H1", parent=styles["Heading1"], fontName=font_name, fontSize=15, leading=20, spaceAfter=8),
        2: ParagraphStyle("H2", parent=styles["Heading2"], fontName=font_name, fontSize=13, leading=17, spaceAfter=6),
        3: ParagraphStyle("H3", parent=styles["Heading3"], fontName=font_name, fontSize=11, leading=15, spaceAfter=4),
    }
    body_style = ParagraphStyle(
        "DocBody",
        parent=styles["Normal"],
        fontName=font_name,
        fontSize=10.5,
        leading=15,
        spaceAfter=8,
    )

    story: list[Any] = [Paragraph(xml_escape(plan.title), title_style), Spacer(1, 6)]
    for block in plan.blocks:
        if isinstance(block, PdfHeadingBlock):
            story.append(Paragraph(xml_escape(block.text), heading_styles[block.level]))
        elif isinstance(block, PdfParagraphBlock):
            story.append(Paragraph(xml_escape(block.text).replace("\n", "<br/>"), body_style))
        elif isinstance(block, PdfTableBlock):
            data = [[Paragraph(xml_escape(h), body_style) for h in block.headers]]
            for row in block.rows:
                data.append([Paragraph(xml_escape(c), body_style) for c in row])
            tbl = Table(data, repeatRows=1)
            tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EEF6")),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#BCC8D8")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(tbl)
            story.append(Spacer(1, 10))
        elif isinstance(block, PdfPageBreakBlock):
            story.append(PageBreak())

    doc = SimpleDocTemplate(str(output_path), pagesize=A4, title=plan.title)
    doc.build(story)
    return RenderOutcome(
        renderer="reportlab",
        renderer_version=str(getattr(reportlab, "__version__", "4.5.1")),
        font_status=font_status,
        warnings=warnings,
    )


def _resolve_matplotlib_cjk_font() -> tuple[str, str, list[str]]:
    import matplotlib.font_manager as fm

    available = {f.name for f in fm.fontManager.ttflist}
    for name in _CJK_FONT_CANDIDATES_NAMES:
        if name in available:
            return name, f"mpl_system:{name}", []
    return "DejaVu Sans", "mpl_fallback:DejaVu Sans", ["CJK_FONT_UNAVAILABLE_FALLBACK_ASCII"]


def render_chart_image(plan: ChartImagePlanV1, *, output_path: Path) -> RenderOutcome:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    font_name, font_status, warnings = _resolve_matplotlib_cjk_font()
    plt.rcParams["font.family"] = [font_name, "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False

    dpi = 100
    fig, ax = plt.subplots(figsize=(plan.widthPx / dpi, plan.heightPx / dpi), dpi=dpi)
    try:
        x_indices = list(range(len(plan.categories)))
        n_series = len(plan.series)
        if plan.chartType == "bar":
            width = 0.8 / max(1, n_series)
            for idx, s in enumerate(plan.series):
                offsets = [x - 0.4 + width * (idx + 0.5) for x in x_indices]
                ax.bar(offsets, s.values, width=width, label=s.name)
            ax.set_xticks(x_indices)
            ax.set_xticklabels(plan.categories)
        elif plan.chartType == "scatter":
            for s in plan.series:
                ax.scatter(x_indices, s.values, label=s.name)
            ax.set_xticks(x_indices)
            ax.set_xticklabels(plan.categories)
        else:
            for s in plan.series:
                ax.plot(x_indices, s.values, marker="o", label=s.name)
            ax.set_xticks(x_indices)
            ax.set_xticklabels(plan.categories)

        ax.set_title(plan.title)
        if plan.xLabel:
            ax.set_xlabel(plan.xLabel)
        if plan.yLabel:
            ax.set_ylabel(plan.yLabel)
        ax.grid(True, linestyle="--", alpha=0.35)
        ax.legend()
        fig.tight_layout()
        fig.savefig(str(output_path), format=plan.format, dpi=dpi)
    finally:
        plt.close(fig)

    if plan.format == "svg":
        svg_text = output_path.read_text(encoding="utf-8")
        svg_text = re.sub(r"<!DOCTYPE\s+svg[^>]*>\s*", "", svg_text, count=1, flags=re.IGNORECASE | re.DOTALL)
        svg_text = re.sub(r"<metadata>.*?</metadata>\s*", "", svg_text, count=1, flags=re.IGNORECASE | re.DOTALL)
        output_path.write_text(svg_text, encoding="utf-8")

    return RenderOutcome(
        renderer="matplotlib",
        renderer_version=str(getattr(matplotlib, "__version__", "3.11.2")),
        font_status=font_status,
        warnings=warnings,
    )


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="{{ language }}">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none';" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{{ title }}</title>
  <style>
    body { font-family: "Hiragino Kaku Gothic ProN", "Yu Gothic", "Meiryo", system-ui, sans-serif; color: #1f2d3d; background: #f8fafc; margin: 0; padding: 32px 20px; line-height: 1.7; }
    main { max-width: 900px; margin: 0 auto; background: #ffffff; border: 1px solid #dce4ef; border-radius: 12px; padding: 32px; }
    h1 { margin: 0 0 8px; font-size: 26px; color: #162436; }
    .subtitle { margin: 0 0 24px; color: #5b6d82; font-size: 14px; }
    h2 { margin: 24px 0 10px; font-size: 18px; color: #243952; border-bottom: 1px solid #e6edf5; padding-bottom: 6px; }
    p { margin: 0 0 12px; }
    table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 13px; }
    th, td { border: 1px solid #d5dfec; padding: 8px 10px; text-align: left; }
    th { background: #f0f5fb; color: #233850; }
  </style>
</head>
<body>
  <main>
    <h1>{{ title }}</h1>
    {% if subtitle %}<p class="subtitle">{{ subtitle }}</p>{% endif %}
    {% for sec in sections %}
    <section>
      <h2>{{ sec.heading }}</h2>
      {% for p in sec.paragraphs %}
      <p>{{ p }}</p>
      {% endfor %}
      {% if sec.table %}
      <table>
        <thead>
          <tr>{% for h in sec.table.headers %}<th>{{ h }}</th>{% endfor %}</tr>
        </thead>
        <tbody>
          {% for row in sec.table.rows %}
          <tr>{% for cell in row %}<td>{{ cell }}</td>{% endfor %}</tr>
          {% endfor %}
        </tbody>
      </table>
      {% endif %}
    </section>
    {% endfor %}
  </main>
</body>
</html>
"""


_HTML_COMPILED_TEMPLATE: Any = None


def render_html(plan: HtmlPlanV1, *, output_path: Path) -> RenderOutcome:
    global _HTML_COMPILED_TEMPLATE
    import jinja2

    if _HTML_COMPILED_TEMPLATE is None:
        _HTML_COMPILED_TEMPLATE = jinja2.Environment(autoescape=True).from_string(_HTML_TEMPLATE)
    rendered = _HTML_COMPILED_TEMPLATE.render(
        language=plan.language,
        title=plan.title,
        subtitle=plan.subtitle,
        sections=plan.sections,
    )
    output_path.write_text(rendered, encoding="utf-8")
    return RenderOutcome(
        renderer="Jinja2",
        renderer_version=str(getattr(jinja2, "__version__", "3.1.6")),
        font_status="css_system_japanese_stack",
        warnings=[],
    )


def render_plan(
    fmt: ArtifactFormat,
    plan: TypedPlan,
    *,
    images: dict[str, bytes],
    output_path: Path,
) -> RenderOutcome:
    if isinstance(plan, DocxPlanV1):
        return render_docx(plan, images=images, output_path=output_path)
    if isinstance(plan, XlsxPlanV1):
        return render_xlsx(plan, output_path=output_path)
    if isinstance(plan, PptxPlanV1):
        if plan.deckBackend == "auto":
            if deck_backend_status()["deckcraftReady"]:
                return _DECK_RENDERERS["deckcraft-mcp"].render(plan, images=images, output_path=output_path)
            outcome = _DECK_RENDERERS["python-pptx"].render(plan, images=images, output_path=output_path)
            return RenderOutcome(
                renderer=outcome.renderer,
                renderer_version=outcome.renderer_version,
                font_status=outcome.font_status,
                warnings=[
                    *outcome.warnings,
                    "DECKCRAFT_UNCONFIGURED_FALLBACK_PYTHON_PPTX",
                    f"{DECKCRAFT_EXTERNAL_GATE_ID}:UPSTREAM_BINARY_UNVERIFIED",
                ],
                formulas_evaluated=outcome.formulas_evaluated,
            )
        backend = _DECK_RENDERERS.get(plan.deckBackend)
        if backend is None:
            raise ArtifactGenError("UNSUPPORTED_FORMAT", f"unknown deck backend: {plan.deckBackend}")
        return backend.render(plan, images=images, output_path=output_path)
    if isinstance(plan, PdfPlanV1):
        return render_pdf(plan, output_path=output_path)
    if isinstance(plan, ChartImagePlanV1):
        return render_chart_image(plan, output_path=output_path)
    if isinstance(plan, HtmlPlanV1):
        return render_html(plan, output_path=output_path)
    raise ArtifactGenError("UNSUPPORTED_FORMAT", f"unsupported format: {fmt}")
