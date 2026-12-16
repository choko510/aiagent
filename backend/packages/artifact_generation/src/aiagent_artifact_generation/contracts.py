"""Versioned contracts, limits, security validation, and typed structural plans for AI-02 Artifact Generation."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, Final, Literal

from aiagent_domain import is_uuid7
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ArtifactFormat = Literal["docx", "xlsx", "pptx", "pdf", "png", "svg", "html"]

MIME_TYPES: Final[dict[str, str]] = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "pdf": "application/pdf",
    "png": "image/png",
    "svg": "image/svg+xml",
    "html": "text/html; charset=utf-8",
}

ROUND_TRIP_EDIT_SUPPORTED_FORMATS: Final[frozenset[str]] = frozenset()

FORMAT_CAPABILITIES: Final[dict[str, dict[str, Any]]] = {
    fmt: {
        "mimeType": mime,
        "planRegenerationSupported": True,
        "roundTripEditSupported": fmt in ROUND_TRIP_EDIT_SUPPORTED_FORMATS,
    }
    for fmt, mime in MIME_TYPES.items()
}

_URL_SCHEME_RE: Final = re.compile(
    r"(?:https?|ftp|file|javascript|vbscript|data)\s*:|^\s*//",
    re.IGNORECASE,
)
_DANGEROUS_HTML_RE: Final = re.compile(
    r"<\s*/?\s*(?:script|iframe|object|embed|link|meta|base|form)\b|on[a-z]+\s*=|javascript\s*:|vbscript\s*:|data\s*:",
    re.IGNORECASE,
)
_DANGEROUS_FORMULA_RE: Final = re.compile(
    r"(?:\b(?:WEBSERVICE|HYPERLINK|CALL|REGISTER\.ID|EXEC|MSEXCEL|CMD|SHELL|SYSTEM|RTD|FILTERXML|ENCODEURL|IMPORTXML|IMPORTHTML|IMPORTDATA|IMPORTRANGE|IMAGE)\b|\||\[|\]|https?://|file://|\\\\)",
    re.IGNORECASE,
)
_SHEET_NAME_FORBIDDEN_RE: Final = re.compile(r"[:\\/?*\[\]]")
_CELL_REF_RE: Final = re.compile(r"^[A-Z]{1,3}[1-9][0-9]{0,5}$")
_RANGE_REF_RE: Final = re.compile(
    r"^(?:[A-Za-z0-9_\u3000-\u9FFF-]+!|\'[A-Za-z0-9_\u3000-\u9FFF -]+\'!)?\$?[A-Z]{1,3}\$?[1-9][0-9]{0,5}(?::\$?[A-Z]{1,3}\$?[1-9][0-9]{0,5})?$"
)
_PATH_UNSAFE_RE: Final = re.compile(r"[/\\\x00]|^[A-Za-z]:")
_FORMULA_INJECTION_PREFIXES: Final = ("=", "+", "-", "@", "\t", "\r", "\n")


class ArtifactGenError(RuntimeError):
    """Structured fail-closed error for artifact generation."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        http_status: int = 422,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.retryable = retryable


def artgen_availability_decision(
    *,
    profile: str | None = None,
    enabled_env: str | None = None,
    attested_worker_env: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str]:
    """Default-off and production fail-closed availability policy aligned with capability_gate (R16-01 / SPEC-GAP-0066)."""
    del attested_worker_env  # bare env self-assertion must never unlock production
    eff_env = env if env is not None else os.environ
    if (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    ):
        return True, "OK_UNLOCK_ALL"
    enabled = (
        (enabled_env if enabled_env is not None else eff_env.get("AIAGENT_ARTIFACT_GEN_ENABLED", "0")).strip().lower()
    )
    if enabled not in {"1", "true", "yes", "on"}:
        return False, "ARTGEN_DISABLED"
    eff_profile = (profile if profile is not None else eff_env.get("AIAGENT_PROFILE", "production")).strip().lower()
    if eff_profile == "production":
        isolated_worker = eff_env.get("AIAGENT_ARTIFACT_GEN_ISOLATED_WORKER", "").strip().lower()
        if isolated_worker in {"1", "true", "yes", "on"}:
            from aiagent_core.capability_gate import (
                has_cross_subsystem_worker_identity_collision,
                verify_isolated_worker_attestation,
            )

            if not has_cross_subsystem_worker_identity_collision(eff_env):
                raw_att = eff_env.get("AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION", "").strip()
                if not raw_att:
                    att_file = eff_env.get("AIAGENT_ARTIFACT_GEN_WORKER_ATTESTATION_FILE", "").strip()
                    if att_file:
                        try:
                            p = Path(att_file)
                            if p.is_file():
                                raw_att = p.read_text(encoding="utf-8").strip()
                        except OSError:
                            raw_att = ""
                attested_ok, _unmet = verify_isolated_worker_attestation(
                    raw_att,
                    env=eff_env,
                    expected_worker_identity=eff_env.get("AIAGENT_ARTIFACT_GEN_WORKER_IDENTITY", "").strip() or None,
                    expected_deployment_identity=eff_env.get("AIAGENT_DEPLOYMENT_IDENTITY", "").strip() or None,
                    expected_runtime_config_digest=eff_env.get("AIAGENT_ARTIFACT_GEN_RUNTIME_CONFIG_DIGEST", "").strip()
                    or None,
                    require_bindings=True,
                )
                if attested_ok:
                    return True, "OK_ISOLATED_WORKER"
        return False, "ARTGEN_PRODUCTION_DISABLED"
    return True, "OK"


@dataclass(frozen=True, slots=True)
class GenerationLimits:
    max_request_bytes: int = 2 * 1024 * 1024
    max_output_bytes: int = 25 * 1024 * 1024
    wall_timeout_seconds: float = 30.0
    max_slides: int = 100
    max_paragraphs: int = 2000
    max_sheets: int = 20
    max_rows_per_sheet: int = 10_000
    max_cols_per_sheet: int = 100
    max_cells: int = 100_000
    max_series: int = 16
    max_points_per_series: int = 5_000
    max_embedded_images: int = 20
    max_image_bytes: int = 10 * 1024 * 1024
    max_pdf_pages: int = 100


def sanitize_filename(raw_name: str, fmt: ArtifactFormat) -> str:
    """Validate and normalize a client-supplied basename without path separators or traversal."""
    if not isinstance(raw_name, str):
        raise ArtifactGenError("UNSAFE_PATH", "fileName must be a string")
    name = raw_name.strip()
    if not name or len(name) > 160:
        raise ArtifactGenError("UNSAFE_PATH", "fileName length out of bounds")
    if _PATH_UNSAFE_RE.search(name) or ".." in name or name.startswith("."):
        raise ArtifactGenError("UNSAFE_PATH", "fileName contains unsafe path characters")
    if _URL_SCHEME_RE.search(name):
        raise ArtifactGenError("EXTERNAL_URL_FORBIDDEN", "fileName must not contain a URL")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ArtifactGenError("UNSAFE_PATH", "fileName contains control characters")
    expected_ext = f".{fmt}"
    if not name.lower().endswith(expected_ext):
        stem = name.rsplit(".", 1)[0] if "." in name else name
        if not stem or len(stem) > 150:
            raise ArtifactGenError("UNSAFE_PATH", "invalid fileName stem")
        name = f"{stem}{expected_ext}"
    return name


def assert_no_external_url(text: str, *, field_name: str = "input") -> str:
    """Reject external URLs or active URI schemes."""
    if _URL_SCHEME_RE.search(text):
        raise ArtifactGenError("EXTERNAL_URL_FORBIDDEN", f"external URLs are forbidden in {field_name}")
    return text


def assert_safe_artifact_id(value: str, *, field_name: str = "artifactId") -> str:
    """Reject paths, URLs, and non-UUIDv7 artifact identifiers."""
    if not isinstance(value, str):
        raise ArtifactGenError("INVALID_REQUEST", f"{field_name} must be a string")
    stripped = value.strip()
    if _PATH_UNSAFE_RE.search(stripped) or ".." in stripped:
        raise ArtifactGenError("UNSAFE_PATH", f"{field_name} must be an opaque UUIDv7, not a filesystem path")
    if _URL_SCHEME_RE.search(stripped):
        raise ArtifactGenError("EXTERNAL_URL_FORBIDDEN", f"{field_name} must be an opaque UUIDv7, not a URL")
    if not is_uuid7(stripped):
        raise ArtifactGenError("INVALID_REQUEST", f"{field_name} must be a valid UUIDv7")
    return stripped


def sanitize_spreadsheet_text(value: str) -> tuple[str, bool]:
    """Neutralize CSV/Excel formula injection in string cells."""
    if not value:
        return value, False
    stripped = value.lstrip(" ")
    if value.startswith(_FORMULA_INJECTION_PREFIXES) or stripped.startswith(("=", "+", "-", "@")):
        return "'" + value, True
    return value, False


def validate_safe_formula(formula: str) -> str:
    """Allow safe arithmetic/aggregation Excel formulas while blocking network/macro/DDE functions."""
    f = formula.strip()
    if not f.startswith("=") or len(f) > 512 or len(f) < 2:
        raise ArtifactGenError("INVALID_PLAN", "formula must start with '=' and be 2..512 chars")
    if _DANGEROUS_FORMULA_RE.search(f):
        raise ArtifactGenError("POLICY_DENIED", "formula uses forbidden external/macro/DDE expression")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in f):
        raise ArtifactGenError("INVALID_PLAN", "formula contains control characters")
    return f


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


# ------------------------------------------------------------------ DOCX Plan


class DocxHeadingBlock(_StrictModel):
    kind: Literal["heading"] = "heading"
    text: str = Field(min_length=1, max_length=1000)
    level: int = Field(default=1, ge=1, le=4)


class DocxParagraphBlock(_StrictModel):
    kind: Literal["paragraph"] = "paragraph"
    text: str = Field(min_length=1, max_length=20000)
    bold: bool = False


class DocxTableBlock(_StrictModel):
    kind: Literal["table"] = "table"
    headers: list[str] = Field(min_length=1, max_length=32)
    rows: list[list[str]] = Field(default_factory=list, max_length=500)

    @model_validator(mode="after")
    def _check_cols(self) -> DocxTableBlock:
        ncols = len(self.headers)
        for row in self.rows:
            if len(row) != ncols:
                raise ValueError("table row width must match headers length")
        return self


class DocxImageBlock(_StrictModel):
    kind: Literal["image"] = "image"
    artifactId: str = Field(min_length=1, max_length=128)
    caption: str | None = Field(default=None, max_length=500)
    widthInches: float | None = Field(default=None, gt=0.2, le=7.0)

    @field_validator("artifactId")
    @classmethod
    def _check_id(cls, v: str) -> str:
        return assert_safe_artifact_id(v, field_name="docx.image.artifactId")


DocxBlock = Annotated[
    DocxHeadingBlock | DocxParagraphBlock | DocxTableBlock | DocxImageBlock,
    Field(discriminator="kind"),
]


class DocxPlanV1(_StrictModel):
    format: Literal["docx"] = "docx"
    title: str = Field(min_length=1, max_length=300)
    subtitle: str | None = Field(default=None, max_length=500)
    language: str = Field(default="ja", min_length=2, max_length=16)
    fontFamily: str | None = Field(default=None, max_length=64)
    blocks: list[DocxBlock] = Field(min_length=1, max_length=2000)


# ------------------------------------------------------------------ XLSX Plan


class XlsxColumnSpec(_StrictModel):
    index: int = Field(ge=0, le=99)
    width: float = Field(ge=4.0, le=120.0)


class XlsxFormulaCell(_StrictModel):
    kind: Literal["formula"] = "formula"
    formula: str = Field(min_length=2, max_length=512)
    numFormat: str | None = Field(default=None, max_length=64)

    @field_validator("formula")
    @classmethod
    def _check_formula(cls, v: str) -> str:
        return validate_safe_formula(v)


class XlsxTypedCell(_StrictModel):
    kind: Literal["string", "number", "bool", "empty"]
    value: str | int | float | bool | None = None
    numFormat: str | None = Field(default=None, max_length=64)


XlsxCellValue = str | int | float | bool | None | XlsxFormulaCell | XlsxTypedCell


class XlsxChartSpec(_StrictModel):
    chartType: Literal["bar", "column", "line", "pie"] = "column"
    title: str = Field(min_length=1, max_length=200)
    categoriesRange: str = Field(min_length=2, max_length=128)
    valuesRange: str = Field(min_length=2, max_length=128)
    anchorCell: str = Field(default="E2", min_length=2, max_length=12)

    @field_validator("categoriesRange", "valuesRange")
    @classmethod
    def _check_range(cls, v: str) -> str:
        if not _RANGE_REF_RE.fullmatch(v.strip()):
            raise ValueError("invalid chart range")
        return v.strip()

    @field_validator("anchorCell")
    @classmethod
    def _check_anchor(cls, v: str) -> str:
        c = v.strip().upper()
        if not _CELL_REF_RE.fullmatch(c):
            raise ValueError("invalid chart anchorCell")
        return c


class XlsxSheetSpec(_StrictModel):
    name: str = Field(min_length=1, max_length=31)
    columns: list[XlsxColumnSpec] = Field(default_factory=list, max_length=100)
    rows: list[list[XlsxCellValue]] = Field(min_length=1, max_length=10000)
    chart: XlsxChartSpec | None = None

    @field_validator("name")
    @classmethod
    def _check_sheet_name(cls, v: str) -> str:
        if _SHEET_NAME_FORBIDDEN_RE.search(v) or not v.strip():
            raise ValueError("invalid sheet name")
        return v.strip()


class XlsxPlanV1(_StrictModel):
    format: Literal["xlsx"] = "xlsx"
    title: str = Field(min_length=1, max_length=300)
    sheets: list[XlsxSheetSpec] = Field(min_length=1, max_length=20)

    @model_validator(mode="after")
    def _check_unique_sheet_names_and_cells(self) -> XlsxPlanV1:
        names = [s.name.lower() for s in self.sheets]
        if len(set(names)) != len(names):
            raise ValueError("sheet names must be unique")
        total_cells = sum(sum(len(r) for r in s.rows) for s in self.sheets)
        if total_cells > 100_000:
            raise ArtifactGenError("MAX_INPUT", "total spreadsheet cells exceed 100,000 limit")
        return self


# ------------------------------------------------------------------ PPTX Plan


class PptxTableSpec(_StrictModel):
    headers: list[str] = Field(min_length=1, max_length=16)
    rows: list[list[str]] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _check_cols(self) -> PptxTableSpec:
        ncols = len(self.headers)
        for row in self.rows:
            if len(row) != ncols:
                raise ValueError("pptx table row width must match headers length")
        return self


class PptxChartSeries(_StrictModel):
    name: str = Field(min_length=1, max_length=100)
    values: list[float] = Field(min_length=1, max_length=100)


class PptxChartSpec(_StrictModel):
    chartType: Literal["column", "bar", "line", "pie"] = "column"
    title: str | None = Field(default=None, max_length=200)
    categories: list[str] = Field(min_length=1, max_length=100)
    series: list[PptxChartSeries] = Field(min_length=1, max_length=8)

    @model_validator(mode="after")
    def _check_lengths(self) -> PptxChartSpec:
        n = len(self.categories)
        for s in self.series:
            if len(s.values) != n:
                raise ValueError("series values length must match categories length")
        return self


class PptxImageSpec(_StrictModel):
    artifactId: str = Field(min_length=1, max_length=128)
    caption: str | None = Field(default=None, max_length=300)

    @field_validator("artifactId")
    @classmethod
    def _check_id(cls, v: str) -> str:
        return assert_safe_artifact_id(v, field_name="pptx.image.artifactId")


class PptxSlideSpec(_StrictModel):
    slideNumber: int | None = Field(default=None, ge=1, le=100)
    layout: Literal["title", "title_content", "table", "chart", "image", "blank"] = "title_content"
    title: str = Field(min_length=1, max_length=300)
    subtitle: str | None = Field(default=None, max_length=500)
    bullets: list[str] = Field(default_factory=list, max_length=30)
    table: PptxTableSpec | None = None
    chart: PptxChartSpec | None = None
    image: PptxImageSpec | None = None
    speakerNotes: str | None = Field(default=None, max_length=4000)


class PptxPlanV1(_StrictModel):
    format: Literal["pptx"] = "pptx"
    title: str = Field(min_length=1, max_length=300)
    aspectRatio: Literal["16:9"] = "16:9"
    language: str = Field(default="ja", min_length=2, max_length=16)
    fontFamily: str | None = Field(default=None, max_length=64)
    deckBackend: Literal["python-pptx", "deckcraft-mcp", "auto"] = "python-pptx"
    slides: list[PptxSlideSpec] = Field(min_length=1, max_length=100)


# ------------------------------------------------------------------ PDF Plan


class PdfHeadingBlock(_StrictModel):
    kind: Literal["heading"] = "heading"
    text: str = Field(min_length=1, max_length=1000)
    level: int = Field(default=1, ge=1, le=3)


class PdfParagraphBlock(_StrictModel):
    kind: Literal["paragraph"] = "paragraph"
    text: str = Field(min_length=1, max_length=20000)


class PdfTableBlock(_StrictModel):
    kind: Literal["table"] = "table"
    headers: list[str] = Field(min_length=1, max_length=16)
    rows: list[list[str]] = Field(default_factory=list, max_length=500)

    @model_validator(mode="after")
    def _check_cols(self) -> PdfTableBlock:
        ncols = len(self.headers)
        for row in self.rows:
            if len(row) != ncols:
                raise ValueError("pdf table row width must match headers length")
        return self


class PdfPageBreakBlock(_StrictModel):
    kind: Literal["page_break"] = "page_break"


PdfBlock = Annotated[
    PdfHeadingBlock | PdfParagraphBlock | PdfTableBlock | PdfPageBreakBlock,
    Field(discriminator="kind"),
]


class PdfPlanV1(_StrictModel):
    format: Literal["pdf"] = "pdf"
    title: str = Field(min_length=1, max_length=300)
    language: str = Field(default="ja", min_length=2, max_length=16)
    blocks: list[PdfBlock] = Field(min_length=1, max_length=1000)


# ------------------------------------------------------------------ PNG / SVG Chart Plan


class ChartSeriesSpec(_StrictModel):
    name: str = Field(min_length=1, max_length=120)
    values: list[float] = Field(min_length=1, max_length=5000)


class ChartImagePlanV1(_StrictModel):
    format: Literal["png", "svg"]
    title: str = Field(min_length=1, max_length=300)
    chartType: Literal["bar", "line", "scatter"] = "bar"
    xLabel: str | None = Field(default=None, max_length=120)
    yLabel: str | None = Field(default=None, max_length=120)
    categories: list[str] = Field(min_length=1, max_length=5000)
    series: list[ChartSeriesSpec] = Field(min_length=1, max_length=16)
    widthPx: int = Field(default=960, ge=200, le=4096)
    heightPx: int = Field(default=540, ge=200, le=4096)

    @model_validator(mode="after")
    def _check_lengths(self) -> ChartImagePlanV1:
        n = len(self.categories)
        for s in self.series:
            if len(s.values) != n:
                raise ValueError("series values length must match categories length")
        return self


# ------------------------------------------------------------------ HTML Plan


class HtmlTableSpec(_StrictModel):
    headers: list[str] = Field(min_length=1, max_length=24)
    rows: list[list[str]] = Field(default_factory=list, max_length=500)

    @model_validator(mode="after")
    def _check_cols(self) -> HtmlTableSpec:
        ncols = len(self.headers)
        for row in self.rows:
            if len(row) != ncols:
                raise ValueError("html table row width must match headers length")
        return self


class HtmlSectionSpec(_StrictModel):
    heading: str = Field(min_length=1, max_length=300)
    paragraphs: list[str] = Field(default_factory=list, max_length=200)
    table: HtmlTableSpec | None = None


class HtmlPlanV1(_StrictModel):
    format: Literal["html"] = "html"
    title: str = Field(min_length=1, max_length=300)
    subtitle: str | None = Field(default=None, max_length=500)
    language: str = Field(default="ja", min_length=2, max_length=16)
    sections: list[HtmlSectionSpec] = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def _forbid_external_urls_and_scripts(self) -> HtmlPlanV1:
        texts = [self.title]
        if self.subtitle:
            texts.append(self.subtitle)
        for sec in self.sections:
            texts.append(sec.heading)
            texts.extend(sec.paragraphs)
            if sec.table is not None:
                texts.extend(sec.table.headers)
                for row in sec.table.rows:
                    texts.extend(row)
        for t in texts:
            if _URL_SCHEME_RE.search(t):
                raise ArtifactGenError("EXTERNAL_URL_FORBIDDEN", "HTML plan must not include external URLs or schemes")
            if _DANGEROUS_HTML_RE.search(t):
                raise ArtifactGenError("POLICY_DENIED", "HTML plan must not include scripts or active HTML")
        return self


TypedPlan = DocxPlanV1 | XlsxPlanV1 | PptxPlanV1 | PdfPlanV1 | ChartImagePlanV1 | HtmlPlanV1

_PLAN_BY_FORMAT: dict[ArtifactFormat, type[BaseModel]] = {
    "docx": DocxPlanV1,
    "xlsx": XlsxPlanV1,
    "pptx": PptxPlanV1,
    "pdf": PdfPlanV1,
    "png": ChartImagePlanV1,
    "svg": ChartImagePlanV1,
    "html": HtmlPlanV1,
}


def _scan_plan_strings(obj: Any) -> None:
    if isinstance(obj, str):
        if _DANGEROUS_HTML_RE.search(obj) or re.search(r"(?:file|javascript|vbscript|data)\s*:", obj, re.IGNORECASE):
            raise ArtifactGenError("POLICY_DENIED", "plan contains disallowed active content or URI scheme")
        if re.search(r"<\s*img\b[^>]*\bsrc\s*=", obj, re.IGNORECASE):
            raise ArtifactGenError("EXTERNAL_URL_FORBIDDEN", "plan must not embed external image tags")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in {"imageurl", "image_url", "src", "href", "externalurl", "external_url"}:
                raise ArtifactGenError("EXTERNAL_URL_FORBIDDEN", f"external image/URL field forbidden: {k}")
            _scan_plan_strings(v)
    elif isinstance(obj, list):
        for item in obj:
            _scan_plan_strings(item)


def validate_plan(fmt: ArtifactFormat, raw_plan: dict[str, Any]) -> TypedPlan:
    """Validate raw plan dict against the strict format-specific plan schema."""
    if not isinstance(raw_plan, dict):
        raise ArtifactGenError("INVALID_PLAN", "plan must be a JSON object")
    model_cls = _PLAN_BY_FORMAT.get(fmt)
    if model_cls is None:
        raise ArtifactGenError("UNSUPPORTED_FORMAT", f"unsupported format: {fmt}")
    plan_data = dict(raw_plan)
    declared_fmt = plan_data.get("format")
    if declared_fmt is not None and declared_fmt != fmt:
        raise ArtifactGenError("INVALID_PLAN", f"plan format '{declared_fmt}' mismatches request format '{fmt}'")
    plan_data.setdefault("format", fmt)
    try:
        validated = model_cls.model_validate(plan_data)
    except ArtifactGenError:
        raise
    except Exception as exc:
        raise ArtifactGenError("INVALID_PLAN", f"invalid {fmt} plan: {exc}") from exc
    _scan_plan_strings(validated.model_dump(mode="json"))
    return validated  # type: ignore[return-value]


def extract_referenced_image_ids(plan: TypedPlan) -> list[str]:
    """Collect all owner-scoped image artifactIds referenced in the plan."""
    ids: list[str] = []
    if isinstance(plan, DocxPlanV1):
        for b in plan.blocks:
            if isinstance(b, DocxImageBlock):
                ids.append(b.artifactId)
    elif isinstance(plan, PptxPlanV1):
        for s in plan.slides:
            if s.image is not None:
                ids.append(s.image.artifactId)
    if len(ids) > GenerationLimits().max_embedded_images:
        raise ArtifactGenError("MAX_INPUT", "too many embedded images in plan")
    # Preserve order while deduplicating
    seen: set[str] = set()
    unique: list[str] = []
    for aid in ids:
        if aid not in seen:
            seen.add(aid)
            unique.append(aid)
    return unique


class PptxSlidePatchV1(_StrictModel):
    slideNumber: int = Field(ge=1, le=100)
    slide: PptxSlideSpec


class XlsxCellPatchV1(_StrictModel):
    sheet: str = Field(min_length=1, max_length=31)
    cell: str = Field(min_length=2, max_length=12)
    value: XlsxCellValue

    @field_validator("cell")
    @classmethod
    def _check_cell(cls, v: str) -> str:
        c = v.strip().upper()
        if not _CELL_REF_RE.fullmatch(c):
            raise ValueError("invalid cell coordinate")
        return c


class GenerationRequestV1(_StrictModel):
    schemaVersion: Literal["1.0"] = "1.0"
    format: ArtifactFormat
    fileName: str = Field(min_length=1, max_length=160)
    plan: dict[str, Any]
    parentArtifactId: str | None = None
    idempotencyKey: str | None = Field(default=None, min_length=1, max_length=256)
    taskId: str | None = None
    runId: str | None = None
    timeoutSeconds: float | None = Field(default=None, gt=0.1, le=30.0)

    @field_validator("parentArtifactId", "taskId", "runId")
    @classmethod
    def _check_optional_uuid(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return assert_safe_artifact_id(v, field_name="identifier")

    @model_validator(mode="after")
    def _normalize_and_validate(self) -> GenerationRequestV1:
        self.fileName = sanitize_filename(self.fileName, self.format)
        validate_plan(self.format, self.plan)
        return self


class RevisionRequestV1(_StrictModel):
    schemaVersion: Literal["1.0"] = "1.0"
    fileName: str | None = Field(default=None, min_length=1, max_length=160)
    plan: dict[str, Any] | None = None
    slideUpdates: list[PptxSlidePatchV1] = Field(default_factory=list, max_length=100)
    sectionUpdates: list[dict[str, Any]] = Field(default_factory=list, max_length=100)
    pageUpdates: list[dict[str, Any]] = Field(default_factory=list, max_length=100)
    sheetUpdates: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    cellUpdates: list[XlsxCellPatchV1] = Field(default_factory=list, max_length=500)
    title: str | None = Field(default=None, min_length=1, max_length=300)
    instruction: str | None = Field(default=None, max_length=1000)
    idempotencyKey: str | None = Field(default=None, min_length=1, max_length=256)
    timeoutSeconds: float | None = Field(default=None, gt=0.1, le=30.0)
    editMode: Literal["plan_regeneration", "file_edit", "round_trip_edit", "in_place_edit"] = "plan_regeneration"
    expectedParentSha256: str | None = Field(default=None, min_length=64, max_length=64)
    confirmOverwrite: bool | None = None
    requireOverwriteApproval: bool = False

    @model_validator(mode="after")
    def _check_nonempty_revision(self) -> RevisionRequestV1:
        has_instruction = bool(self.instruction and self.instruction.strip())
        if (
            self.plan is None
            and not self.slideUpdates
            and not self.sectionUpdates
            and not self.pageUpdates
            and not self.sheetUpdates
            and not self.cellUpdates
            and self.title is None
            and not has_instruction
        ):
            raise ValueError(
                "revision must provide plan, slideUpdates, sectionUpdates, pageUpdates, sheetUpdates, cellUpdates, title, or instruction"
            )
        return self


def apply_partial_revision(
    parent_format: ArtifactFormat,
    parent_plan_dict: dict[str, Any],
    revision: RevisionRequestV1,
) -> dict[str, Any]:
    """Produce a revised plan dict from a parent plan without mutating the parent."""
    from .revision import plan_and_apply_revision

    revised, _rev_plan = plan_and_apply_revision(parent_format, parent_plan_dict, revision)
    return revised


def json_deepcopy_dict(obj: dict[str, Any]) -> dict[str, Any]:
    import json

    return json.loads(json.dumps(obj, ensure_ascii=False))  # type: ignore[no-any-return]


@dataclass(frozen=True, slots=True)
class InspectionDefectV1:
    code: str
    severity: Literal["error", "warning"]
    location: str
    message: str
    repairable: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "location": self.location,
            "message": self.message,
            "repairable": self.repairable,
            "details": dict(self.details),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InspectionDefectV1:
        return cls(
            code=str(data["code"]),
            severity="error" if data.get("severity") == "error" else "warning",
            location=str(data.get("location") or "document"),
            message=str(data.get("message") or ""),
            repairable=bool(data.get("repairable", False)),
            details=dict(data.get("details") or {}),
        )


@dataclass(frozen=True, slots=True)
class InspectionReportV1:
    passed: bool
    format: ArtifactFormat
    verifier: str
    slide_count: int | None
    sheet_count: int | None
    paragraph_count: int | None
    page_count: int | None
    row_counts: dict[str, int] | None
    formula_cells: list[dict[str, str]]
    formulas_evaluated: bool
    extracted_text_sample: list[str]
    numeric_values_found: list[float]
    required_texts_present: bool
    font_status: str
    warnings: list[str]
    preview_kind: Literal["html_sandbox", "image", "structured_summary", "unavailable"]
    preview_available: bool
    preview_reason: str | None
    visual_preview_available: bool
    visual_preview_reason: str | None
    structured_preview: dict[str, Any] | None = None
    visual_qa_performed: bool = False
    defects: list[dict[str, Any]] = field(default_factory=list)
    inspection_capabilities: dict[str, Any] = field(default_factory=dict)
    inspection_limitations: list[str] = field(default_factory=list)
    visual_qa_metrics: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "format": self.format,
            "verifier": self.verifier,
            "slideCount": self.slide_count,
            "sheetCount": self.sheet_count,
            "paragraphCount": self.paragraph_count,
            "pageCount": self.page_count,
            "rowCounts": self.row_counts,
            "formulaCells": self.formula_cells,
            "formulasEvaluated": self.formulas_evaluated,
            "extractedTextSample": self.extracted_text_sample,
            "numericValuesFound": self.numeric_values_found,
            "requiredTextsPresent": self.required_texts_present,
            "fontStatus": self.font_status,
            "warnings": self.warnings,
            "previewKind": self.preview_kind,
            "previewAvailable": self.preview_available,
            "previewReason": self.preview_reason,
            "visualPreviewAvailable": self.visual_preview_available,
            "visualPreviewReason": self.visual_preview_reason,
            "visualQaPerformed": self.visual_qa_performed,
            "structuredPreview": self.structured_preview,
            "defects": list(self.defects),
            "inspectionCapabilities": dict(self.inspection_capabilities),
            "inspectionLimitations": list(self.inspection_limitations),
            "visualQaMetrics": self.visual_qa_metrics,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InspectionReportV1:
        return cls(
            passed=bool(data["passed"]),
            format=data["format"],
            verifier=str(data["verifier"]),
            slide_count=data.get("slideCount"),
            sheet_count=data.get("sheetCount"),
            paragraph_count=data.get("paragraphCount"),
            page_count=data.get("pageCount"),
            row_counts=data.get("rowCounts"),
            formula_cells=list(data.get("formulaCells") or []),
            formulas_evaluated=bool(data.get("formulasEvaluated", False)),
            extracted_text_sample=list(data.get("extractedTextSample") or []),
            numeric_values_found=[float(x) for x in (data.get("numericValuesFound") or [])],
            required_texts_present=bool(data.get("requiredTextsPresent", False)),
            font_status=str(data.get("fontStatus") or "unknown"),
            warnings=list(data.get("warnings") or []),
            preview_kind=data.get("previewKind", "unavailable"),
            preview_available=bool(data.get("previewAvailable", False)),
            preview_reason=data.get("previewReason"),
            visual_preview_available=bool(data.get("visualPreviewAvailable", False)),
            visual_preview_reason=data.get("visualPreviewReason"),
            structured_preview=data.get("structuredPreview"),
            visual_qa_performed=bool(data.get("visualQaPerformed", False)),
            defects=list(data.get("defects") or []),
            inspection_capabilities=dict(data.get("inspectionCapabilities") or {}),
            inspection_limitations=list(data.get("inspectionLimitations") or []),
            visual_qa_metrics=data.get("visualQaMetrics"),
        )


@dataclass(frozen=True, slots=True)
class ArtifactManifestV1:
    format: ArtifactFormat
    mime_type: str
    byte_size: int
    sha256: str
    renderer: str
    renderer_version: str
    font_status: str
    warnings: list[str]
    parent_artifact_id: str | None = None
    formulas_evaluated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "mimeType": self.mime_type,
            "byteSize": self.byte_size,
            "sha256": self.sha256,
            "renderer": self.renderer,
            "rendererVersion": self.renderer_version,
            "fontStatus": self.font_status,
            "warnings": self.warnings,
            "parentArtifactId": self.parent_artifact_id,
            "formulasEvaluated": self.formulas_evaluated,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ArtifactManifestV1:
        return cls(
            format=data["format"],
            mime_type=str(data["mimeType"]),
            byte_size=int(data["byteSize"]),
            sha256=str(data["sha256"]),
            renderer=str(data["renderer"]),
            renderer_version=str(data["rendererVersion"]),
            font_status=str(data["fontStatus"]),
            warnings=list(data.get("warnings") or []),
            parent_artifact_id=data.get("parentArtifactId"),
            formulas_evaluated=bool(data.get("formulasEvaluated", False)),
        )
