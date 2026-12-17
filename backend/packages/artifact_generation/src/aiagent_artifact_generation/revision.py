"""Structured revision planning, instruction-driven targeted edits, and version diffing (R5 / R16-06)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from aiagent_domain.canonical import canonical_json
from pydantic import BaseModel, ConfigDict, Field

from .contracts import (
    ArtifactFormat,
    ArtifactGenError,
    RevisionRequestV1,
    json_deepcopy_dict,
    sanitize_filename,
    validate_plan,
)

_MASK_QUOTED_OR_FORMULA_RE = re.compile(r"「[^」]*」|『[^』]*』|\"[^\"]*\"|\'[^\']*\'|=[A-Za-z0-9_]+\([^)]*\)")
_WS_RUN_RE = re.compile(r"\s+")
_LONG_PAREN_RE = re.compile(r"（[^）]{12,}）|\([^)]{12,}\)")
_WS_2PLUS_RE = re.compile(r"\s{2,}")
_JP_PERIOD_2PLUS_RE = re.compile(r"。{2,}")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[。！？.!?])\s+")
_JP_SENTENCE_SPLIT_RE = re.compile(r"(?<=[。.])\s*")
_LAST_SLIDE_RE = re.compile(r"最後のスライド|最終スライド|\blast\s+slide\b", re.IGNORECASE)
_FIRST_SLIDE_RE = re.compile(r"最初のスライド|表紙スライド|\bfirst\s+slide\b", re.IGNORECASE)
_ALL_SLIDES_RE = re.compile(r"全スライド|すべてのスライド|\ball\s+slides\b", re.IGNORECASE)
_THIS_SLIDE_RE = re.compile(r"(?:この|その|あの)?スライド(?:を|の)|(?:\b(?:the|this|that)\s+slide\b)", re.IGNORECASE)
_DELETE_SLIDE_RE = re.compile(r"削除|\b(?:delete|remove)\s+slide\b", re.IGNORECASE)
_ADD_SLIDE_RE = re.compile(r"スライド(?:を)?追加|\b(?:add|append)\s+(?:a\s+)?(?:new\s+)?slide\b", re.IGNORECASE)
_ADD_WORD_RE = re.compile(r"追加|\b(?:add|append)\b", re.IGNORECASE)
_DELETE_WORD_RE = re.compile(r"削除|\b(?:delete|remove)\b", re.IGNORECASE)
_ADD_SECTION_RE = re.compile(r"セクション(?:を)?追加|\b(?:add|append)\s+(?:a\s+)?(?:new\s+)?section\b", re.IGNORECASE)
_FORMULA_CALL_RE = re.compile(r"=[A-Za-z0-9_]+\([^)]*\)")
_CELL_COORD_SEARCH_RE = re.compile(r"[A-Z]{1,3}[1-9][0-9]{0,4}")
_CELL_WORD_RE = re.compile(r"セル(?:を|の値)|\b(?:the\s+)?cell\b", re.IGNORECASE)

_UNSUPPORTED_FEATURE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:vba|macro|macros|activex|ole)\b|マクロ", re.IGNORECASE), "macros_or_vba"),
    (
        re.compile(r"\b(?:animation|animations|transition|transitions)\b|アニメーション|画面切り替え", re.IGNORECASE),
        "slide_animations_or_transitions",
    ),
    (
        re.compile(
            r"\b(?:embed\s+video|audio\s+track|sound\s+effect|mp4|mp3)\b|動画埋め込み|音声埋め込み", re.IGNORECASE
        ),
        "embedded_video_or_audio",
    ),
    (
        re.compile(
            r"\b(?:javascript|script\s+tag|external\s+url|hyperlink\s+to\s+http)\b|外部リンク|外部URL", re.IGNORECASE
        ),
        "scripts_or_external_urls",
    ),
    (
        re.compile(
            r"\b(?:password\s+protect|encrypt\s+pdf\s+password|digital\s+signature)\b|パスワード保護|電子署名",
            re.IGNORECASE,
        ),
        "document_password_or_signature",
    ),
    (
        re.compile(
            r"\b(?:pivot\s*table|3d\s*model|mail\s*merge)\b|ピボットテーブル|3Dモデル|差し込み印刷", re.IGNORECASE
        ),
        "unsupported_office_feature",
    ),
)

_CELL_COORD_RE = re.compile(r"^([A-Z]{1,3})([1-9][0-9]{0,4})$")
_NUMBER_OR_CITE_RE = re.compile(r"(?:\[[^\]]{1,40}\]|-?\d+(?:,\d{3})*(?:\.\d+)?%?)")

_READABILITY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"読みやすく|見やすく|視認性|すっきり|整理して|コンパクトに", re.IGNORECASE),
    re.compile(
        r"\b(?:more\s+readable|improve\s+readability|easier\s+to\s+read|clean\s+up|make\s+.*\s+readable)\b",
        re.IGNORECASE,
    ),
)
_SHORTEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"短く|簡潔に|要約して|圧縮して|スリムに", re.IGNORECASE),
    re.compile(r"\b(?:shorten|make\s+.*\s+(?:shorter|concise|brief)|condense|summarize|trim)\b", re.IGNORECASE),
)
_LAYOUT_ONLY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"レイアウト(?:だけ|のみ|を)(?:整え|調整|改善|変更)|配置(?:だけ|のみ)(?:整え|調整)", re.IGNORECASE),
    re.compile(r"\b(?:adjust|improve|fix|change)\s+(?:the\s+)?layout\s+only\b|\blayout[- ]only\b", re.IGNORECASE),
)
_PRESERVE_TABLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:表|テーブル)(?:の)?(?:データ|数値|中身|内容)(?:は|を)(?:変えず|変更せず|維持|そのまま)", re.IGNORECASE
    ),
    re.compile(
        r"(?:without\s+(?:changing|modifying|altering)\s+(?:the\s+)?table\s+data|preserv(?:e|ing)\s+table\s+data)",
        re.IGNORECASE,
    ),
)
_KEEP_OTHER_SHEETS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"他のシート(?:は|を)(?:維持|そのまま|変えず|保持)", re.IGNORECASE),
    re.compile(
        r"\b(?:keep|preserve|leave)\s+(?:all\s+)?other\s+sheets?\s+(?:unchanged|intact|untouched)\b", re.IGNORECASE
    ),
)

_FILLER_REPLACEMENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"ということになります。?"), "。"),
    (re.compile(r"であると考えられます。?"), "。"),
    (re.compile(r"することが非常に重要であると言えます。?"), "が重要です。"),
    (re.compile(r"なお、本件に関しては、?"), ""),
    (re.compile(r"具体的には、?"), ""),
    (re.compile(r"また、それに加えて、?"), "さらに"),
    (re.compile(r"\bIt is (?:very )?important to note that\s+", re.IGNORECASE), ""),
    (re.compile(r"\bIn order to\s+", re.IGNORECASE), "To "),
    (re.compile(r"\bAs a matter of fact,\s*", re.IGNORECASE), ""),
    (re.compile(r"\bAdditionally, it should be noted that\s+", re.IGNORECASE), ""),
)

RevisionStatus = Literal[
    "applied",
    "partial_apply",
    "clarification_needed",
    "unsupported_operation",
    "missing_target",
    "no_effective_change",
]
EditClassification = Literal["content_edit", "layout_edit", "mixed"]


class GatewayRevisionOpV1(BaseModel):
    """Strict schema for a single edit operation emitted by an optional Model Gateway adapter."""

    model_config = ConfigDict(extra="forbid")

    op: Literal[
        "update_title",
        "update_slide_title",
        "update_slide_subtitle",
        "add_bullet",
        "replace_bullets",
        "improve_slide_readability",
        "shorten_section",
        "update_section_heading",
        "update_section_text",
        "append_paragraph",
        "update_cell",
        "layout_only_polish",
        "replace_text",
    ]
    target: str = Field(min_length=1, max_length=120)
    value: Any = None
    oldText: str | None = Field(default=None, max_length=500)
    classification: Literal["content_edit", "layout_edit"] = "content_edit"


class GatewayRevisionPlanV1(BaseModel):
    """Strict schema for an optional Model Gateway typed revision plan (NO second Agent Runtime)."""

    model_config = ConfigDict(extra="forbid")

    schemaVersion: Literal["1.0"] = "1.0"
    operations: list[GatewayRevisionOpV1] = Field(min_length=1, max_length=50)
    preserveTableData: bool = False
    notes: str | None = Field(default=None, max_length=500)


class ModelGatewayRevisionAdapter(Protocol):
    """Optional single-shot Model Gateway adapter converting complex instructions to typed GatewayRevisionPlanV1."""

    def plan_revision(
        self,
        *,
        fmt: ArtifactFormat,
        parent_plan: dict[str, Any],
        instruction: str,
    ) -> dict[str, Any] | GatewayRevisionPlanV1 | None: ...


@dataclass(frozen=True, slots=True)
class RevisionPlan:
    parent_artifact_id: str | None
    instruction: str | None
    target_scope: list[str] = field(default_factory=list)
    change_set: list[dict[str, Any]] = field(default_factory=list)
    preserved_elements: list[str] = field(default_factory=list)
    unsupported_elements: list[str] = field(default_factory=list)
    requires_regeneration: bool = True
    status: RevisionStatus = "applied"
    applied_edits: list[dict[str, Any]] = field(default_factory=list)
    skipped_edits: list[dict[str, Any]] = field(default_factory=list)
    rejected_edits: list[dict[str, Any]] = field(default_factory=list)
    edit_classification: EditClassification = "content_edit"
    ambiguity_candidates: list[str] = field(default_factory=list)
    planner_source: Literal["deterministic", "model_gateway_adapter", "structured_patch", "full_plan"] = "deterministic"

    def to_dict(self) -> dict[str, Any]:
        return {
            "parentArtifactId": self.parent_artifact_id,
            "instruction": self.instruction,
            "status": self.status,
            "targetScope": list(self.target_scope),
            "changeSet": list(self.change_set),
            "preservedElements": list(self.preserved_elements),
            "unsupportedElements": list(self.unsupported_elements),
            "requiresRegeneration": self.requires_regeneration,
            "appliedEdits": list(self.applied_edits),
            "skippedEdits": list(self.skipped_edits),
            "rejectedEdits": list(self.rejected_edits),
            "editClassification": self.edit_classification,
            "applied_edits": list(self.applied_edits),
            "skipped_edits": list(self.skipped_edits),
            "rejected_edits": list(self.rejected_edits),
            "edit_classification": self.edit_classification,
            "ambiguityCandidates": list(self.ambiguity_candidates),
            "plannerSource": self.planner_source,
        }


def _col_letters_to_index(letters: str) -> int:
    idx = 0
    for ch in letters.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _parse_cell_coord(coord: str) -> tuple[int, int]:
    m = _CELL_COORD_RE.fullmatch(coord.strip().upper())
    if m is None:
        raise ArtifactGenError("INVALID_REQUEST", f"invalid cell coordinate: {coord}")
    col_idx = _col_letters_to_index(m.group(1))
    row_idx = int(m.group(2)) - 1
    return row_idx, col_idx


def _parse_scalar_cell_value(raw_val: str) -> Any:
    s = raw_val.strip()
    if s.startswith("="):
        return {"kind": "formula", "formula": s}
    if s.lower() == "true":
        return True
    if s.lower() == "false":
        return False
    num_candidate = s.replace(",", "")
    if re.fullmatch(r"-?\d+", num_candidate):
        return int(num_candidate)
    if re.fullmatch(r"-?\d+\.\d+", num_candidate):
        return float(num_candidate)
    return s


def _strip_quotes(text: str) -> str:
    t = text.strip()
    pairs = [("「", "」"), ("『", "』"), ('"', '"'), ("'", "'")]
    for left, right in pairs:
        if len(t) >= 2 and t.startswith(left) and t.endswith(right):
            return t[1:-1].strip()
    return t


def _detect_unsupported_elements(instruction: str | None) -> list[str]:
    if not instruction:
        return []
    found: list[str] = []
    for pat, label in _UNSUPPORTED_FEATURE_PATTERNS:
        if pat.search(instruction) and label not in found:
            found.append(label)
    return found


def _is_readability_request(text: str) -> bool:
    return any(p.search(text) for p in _READABILITY_PATTERNS)


def _is_shorten_request(text: str) -> bool:
    return any(p.search(text) for p in _SHORTEN_PATTERNS)


def _is_layout_only_request(text: str) -> bool:
    return any(p.search(text) for p in _LAYOUT_ONLY_PATTERNS) or any(p.search(text) for p in _PRESERVE_TABLE_PATTERNS)


def _has_preserve_table_constraint(text: str) -> bool:
    return any(p.search(text) for p in _PRESERVE_TABLE_PATTERNS)


def _is_keep_other_sheets_clause(text: str) -> bool:
    return any(p.search(text) for p in _KEEP_OTHER_SHEETS_PATTERNS)


def _split_compound_clauses(instruction: str) -> list[str]:
    """Split a multi-edit instruction into clauses without splitting inside quotes or Excel formulas."""
    text = instruction.strip()
    if not text:
        return []

    # Protect quoted substrings and parenthesized formula expressions from splitting
    placeholders: dict[str, str] = {}
    counter = 0

    def _mask(match: re.Match[str]) -> str:
        nonlocal counter
        key = f"__MASK_{counter}__"
        counter += 1
        placeholders[key] = match.group(0)
        return key

    masked = _MASK_QUOTED_OR_FORMULA_RE.sub(_mask, text)

    # Split on explicit clause separators
    raw_parts = re.split(
        r"(?:\r?\n+|;\s*|；\s*|。\s*|し、\s*|して、\s*|、さらに\s*|、また\s*|,\s*and\s+|\s+and\s+(?=(?:make|update|change|set|add|append|insert|delete|remove|shorten|rename|replace|slide|section|sheet|cell|[A-Z]{1,3}[1-9]))|\s+then\s+)",
        masked,
        flags=re.IGNORECASE,
    )

    clauses: list[str] = []
    for part in raw_parts:
        restored = part.strip().strip("、,")
        for key, orig in placeholders.items():
            restored = restored.replace(key, orig)
        restored = restored.strip()
        if restored:
            clauses.append(restored)
    return clauses or [text]


def _extract_replace_pair(instruction: str) -> tuple[str, str] | None:
    patterns = [
        r"[「『\"']([^」』\"']+)[」』\"']\s*を\s*[「『\"']([^」』\"']+)[」』\"']\s*に(?:変更|置換|書き換え|更新)",
        r"replace\s+[\"']([^\"']+)[\"']\s+with\s+[\"']([^\"']+)[\"']",
    ]
    for pat in patterns:
        m = re.search(pat, instruction, re.IGNORECASE)
        if m:
            return m.group(1).strip(), m.group(2).strip()
    return None


def _extract_title_change(instruction: str) -> str | None:
    patterns = [
        r"タイトル(?:を)?\s*[「『\"']([^」』\"']+)[」』\"']\s*(?:に変更|に更新|にする|へ変更)?",
        r"タイトルを\s*([^\s、。,.]+?)(?:に変更|に更新|にする|へ変更)",
        r"(?:change|update|rename|set)\s+(?:the\s+)?(?:slide\s*\d+\s+|first\s+slide\s+|last\s+slide\s+)?title\s+to\s+[\"']([^\"']+)[\"']",
        r"(?:change|update|rename|set)\s+(?:the\s+)?(?:slide\s*\d+\s+|first\s+slide\s+|last\s+slide\s+)?title\s+to\s+([^\n.;,]+)",
    ]
    for pat in patterns:
        m = re.search(pat, instruction, re.IGNORECASE)
        if m:
            val = _strip_quotes(m.group(1))
            if val:
                return val
    return None


def _extract_subtitle_change(instruction: str) -> str | None:
    patterns = [
        r"サブタイトル(?:を)?\s*[「『\"']([^」』\"']+)[」』\"']\s*(?:に変更|に更新|にする)?",
        r"(?:change|update|set)\s+(?:the\s+)?subtitle\s+to\s+[\"']([^\"']+)[\"']",
        r"(?:change|update|set)\s+(?:the\s+)?subtitle\s+to\s+([^\n.;,]+)",
    ]
    for pat in patterns:
        m = re.search(pat, instruction, re.IGNORECASE)
        if m:
            val = _strip_quotes(m.group(1))
            if val:
                return val
    return None


def _extract_addition_text(instruction: str) -> str | None:
    patterns = [
        r"[「『\"']([^」』\"']+)[」』\"']\s*(?:を|という項目を|という段落を|という箇条書きを)?(?:追加|追記|挿入)",
        r"(?:追加|追記|挿入)\s*[:：]\s*(.+)",
        r"(?:add|append|insert)\s+(?:a\s+)?(?:bullet|point|item|paragraph|line|text|note)?\s*[\"']([^\"']+)[\"']",
        r"(?:add|append|insert)\s+(?:a\s+)?(?:bullet|point|item|paragraph|line|text|note)\s*[:：]?\s+([^\n.;]+)",
    ]
    for pat in patterns:
        m = re.search(pat, instruction, re.IGNORECASE)
        if m:
            val = _strip_quotes(m.group(1))
            if val:
                return val
    return None


def _extract_body_replacement(instruction: str) -> str | None:
    patterns = [
        r"(?:本文|内容|テキスト)(?:を)?\s*[「『\"']([^」』\"']+)[」』\"']\s*(?:に変更|に更新|に書き換え)?",
        r"(?:change|update|set)\s+(?:the\s+)?(?:body|content|text|paragraph)\s+to\s+[\"']([^\"']+)[\"']",
    ]
    for pat in patterns:
        m = re.search(pat, instruction, re.IGNORECASE)
        if m:
            val = _strip_quotes(m.group(1))
            if val:
                return val
    return None


def _extract_notes_change(instruction: str) -> str | None:
    patterns = [
        r"(?:スピーカーノート|発表者ノート|ノート)(?:を)?\s*[「『\"']([^」』\"']+)[」』\"']\s*(?:に変更|に更新|に設定)?",
        r"(?:change|update|set)\s+(?:speaker\s+)?notes?\s+to\s+[\"']([^\"']+)[\"']",
    ]
    for pat in patterns:
        m = re.search(pat, instruction, re.IGNORECASE)
        if m:
            val = _strip_quotes(m.group(1))
            if val:
                return val
    return None


def _compact_text_preserving_key_data(text: str, *, aggressive: bool = False) -> str:
    """Shorten verbose text while preserving numeric tokens, percentages, and citations."""
    orig = text.strip()
    if not orig:
        return orig

    cleaned = _WS_RUN_RE.sub(" ", orig)
    for pat, repl in _FILLER_REPLACEMENTS:
        cleaned = pat.sub(repl, cleaned)
    cleaned = _LONG_PAREN_RE.sub("", cleaned)
    cleaned = _WS_2PLUS_RE.sub(" ", cleaned).strip()
    cleaned = _JP_PERIOD_2PLUS_RE.sub("。", cleaned)

    if aggressive or len(cleaned) >= len(orig):
        # Split into sentences and keep the lead sentence + any sentence carrying numbers/citations
        sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(cleaned) if s.strip()]
        if len(sentences) >= 2:
            kept: list[str] = [sentences[0]]
            orig_tokens = set(_NUMBER_OR_CITE_RE.findall(orig))
            kept_tokens = set(_NUMBER_OR_CITE_RE.findall(sentences[0]))
            for sent in sentences[1:]:
                sent_tokens = set(_NUMBER_OR_CITE_RE.findall(sent))
                missing_important = sent_tokens - kept_tokens
                if missing_important and orig_tokens:
                    kept.append(sent)
                    kept_tokens |= sent_tokens
            candidate = " ".join(kept).strip()
            if candidate and len(candidate) < len(orig):
                cleaned = candidate
        if len(cleaned) >= len(orig) and len(cleaned) > 24:
            # Trim redundant clauses after '、' or ', ' if no key tokens are lost
            sep = "、" if "、" in cleaned else (", " if ", " in cleaned else None)
            if sep is not None:
                parts = [p.strip() for p in cleaned.split(sep) if p.strip()]
                if len(parts) >= 2:
                    orig_tokens = set(_NUMBER_OR_CITE_RE.findall(orig))
                    kept_parts = [parts[0]]
                    for part in parts[1:]:
                        if set(_NUMBER_OR_CITE_RE.findall(part)) - set(
                            _NUMBER_OR_CITE_RE.findall(sep.join(kept_parts))
                        ):
                            kept_parts.append(part)
                    cand = sep.join(kept_parts).strip()
                    if cand and set(_NUMBER_OR_CITE_RE.findall(cand)) >= orig_tokens and len(cand) < len(orig):
                        cleaned = cand + ("。" if orig.endswith("。") and not cand.endswith("。") else "")
            if len(cleaned) >= len(orig) and len(cleaned) > 36:
                # Final deterministic condensation: keep prefix + ensure all key tokens survive
                target_len = max(18, int(len(orig) * 0.65))
                prefix = cleaned[:target_len].rstrip("、, ")
                missing_toks = [t for t in _NUMBER_OR_CITE_RE.findall(orig) if t not in prefix]
                if missing_toks:
                    suffix = " (" + ", ".join(missing_toks) + ")"
                    cand = f"{prefix}{suffix}"
                else:
                    cand = prefix + ("。" if orig.endswith("。") and not prefix.endswith("。") else "")
                if len(cand) < len(orig):
                    cleaned = cand

    return cleaned if cleaned else orig


def _snapshot_tables(fmt: ArtifactFormat, plan_dict: dict[str, Any]) -> Any:
    """Capture canonical snapshot of all table/sheet data to enforce layout-only table preservation."""
    if fmt == "pptx":
        return [
            {
                "slide": idx + 1,
                "table": json_deepcopy_dict(s["table"]) if isinstance(s.get("table"), dict) else None,
            }
            for idx, s in enumerate(plan_dict.get("slides", []))
        ]
    if fmt in {"docx", "pdf"}:
        return [
            {
                "headers": list(b.get("headers") or []),
                "rows": [list(r) for r in (b.get("rows") or [])],
            }
            for b in plan_dict.get("blocks", [])
            if b.get("kind") == "table"
        ]
    if fmt == "html":
        return [
            {
                "headers": list(s["table"].get("headers") or []),
                "rows": [list(r) for r in (s["table"].get("rows") or [])],
            }
            for s in plan_dict.get("sections", [])
            if isinstance(s.get("table"), dict)
        ]
    if fmt == "xlsx":
        return [
            {"name": s.get("name"), "rows": json_deepcopy_dict({"rows": s.get("rows") or []})["rows"]}
            for s in plan_dict.get("sheets", [])
        ]
    return None


def _apply_layout_only_polish(
    fmt: ArtifactFormat,
    merged: dict[str, Any],
    *,
    target_slide_idx: int | None = None,
    target_scope: list[str],
    change_set: list[dict[str, Any]],
    applied_edits: list[dict[str, Any]],
) -> bool:
    """Apply layout-only visual refinements without mutating any table or spreadsheet cell data."""
    changed = False
    if fmt == "pptx":
        slides = list(merged.get("slides", []))
        indices = [target_slide_idx] if target_slide_idx is not None else list(range(len(slides)))
        for idx in indices:
            if idx < 0 or idx >= len(slides):
                continue
            slide = slides[idx]
            scope_id = f"slide:{idx + 1}"
            if slide.get("table") is not None and not slide.get("bullets") and slide.get("layout") != "table":
                before = slide.get("layout")
                slide["layout"] = "table"
                changed = True
                if scope_id not in target_scope:
                    target_scope.append(scope_id)
                edit = {
                    "target": scope_id,
                    "operation": "layout_only_polish",
                    "classification": "layout_edit",
                    "before": before,
                    "after": "table",
                }
                change_set.append(edit)
                applied_edits.append(edit)
            elif slide.get("layout") == "blank":
                before = slide.get("layout")
                slide["layout"] = "table" if slide.get("table") is not None else "title_content"
                changed = True
                if scope_id not in target_scope:
                    target_scope.append(scope_id)
                edit = {
                    "target": scope_id,
                    "operation": "layout_only_polish",
                    "classification": "layout_edit",
                    "before": before,
                    "after": slide["layout"],
                }
                change_set.append(edit)
                applied_edits.append(edit)
        if not changed:
            cur_font = merged.get("fontFamily")
            next_font = "BIZ UDPGothic" if cur_font != "BIZ UDPGothic" else "Noto Sans JP"
            merged["fontFamily"] = next_font
            changed = True
            scope_id = f"slide:{target_slide_idx + 1}" if target_slide_idx is not None else "deck:layout"
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "layout_only_polish",
                "classification": "layout_edit",
                "before": cur_font,
                "after": next_font,
            }
            change_set.append(edit)
            applied_edits.append(edit)
        merged["slides"] = slides

    elif fmt == "docx":
        cur_font = merged.get("fontFamily")
        next_font = "BIZ UDPGothic" if cur_font != "BIZ UDPGothic" else "Meiryo"
        merged["fontFamily"] = next_font
        changed = True
        target_scope.append("document:layout")
        edit = {
            "target": "document:layout",
            "operation": "layout_only_polish",
            "classification": "layout_edit",
            "before": cur_font,
            "after": next_font,
        }
        change_set.append(edit)
        applied_edits.append(edit)

    elif fmt == "pdf":
        blocks = list(merged.get("blocks", []))
        # Insert a clean page break before the first table block if preceded by content and not already a page_break
        inserted = False
        for i, blk in enumerate(blocks):
            if blk.get("kind") == "table" and i > 0 and blocks[i - 1].get("kind") != "page_break":
                blocks.insert(i, {"kind": "page_break"})
                inserted = True
                break
        if not inserted:
            # Adjust heading level hierarchy (e.g., level 1 -> level 2 for secondary headings) without touching tables
            for i, blk in enumerate(blocks):
                if blk.get("kind") == "heading" and i > 0:
                    cur_lvl = int(blk.get("level", 1))
                    next_lvl = 2 if cur_lvl == 1 else 1
                    blk["level"] = next_lvl
                    inserted = True
                    break
            if not inserted and blocks and blocks[0].get("kind") == "heading":
                cur_lvl = int(blocks[0].get("level", 1))
                blocks[0]["level"] = 2 if cur_lvl == 1 else 1
                inserted = True
        if inserted:
            merged["blocks"] = blocks
            changed = True
            target_scope.append("document:layout")
            edit = {
                "target": "document:layout",
                "operation": "layout_only_polish",
                "classification": "layout_edit",
                "before": "default_layout",
                "after": "polished_layout",
            }
            change_set.append(edit)
            applied_edits.append(edit)

    elif fmt == "xlsx":
        sheets = list(merged.get("sheets", []))
        for s in sheets:
            rows = list(s.get("rows") or [])
            max_cols = max((len(r) for r in rows), default=0)
            new_cols: list[dict[str, Any]] = []
            for c_idx in range(max_cols):
                max_len = 8
                for r in rows:
                    if c_idx < len(r) and r[c_idx] is not None:
                        cell = r[c_idx]
                        if isinstance(cell, dict):
                            txt = str(cell.get("formula") or cell.get("value") or "")
                        else:
                            txt = str(cell)
                        max_len = max(max_len, len(txt) + 4)
                new_cols.append({"index": c_idx, "width": float(min(60, max(12, max_len)))})
            if new_cols != list(s.get("columns") or []):
                before_cols = list(s.get("columns") or [])
                s["columns"] = new_cols
                changed = True
                scope_id = f"sheet:{s['name']}:layout"
                target_scope.append(scope_id)
                edit = {
                    "target": scope_id,
                    "operation": "layout_only_polish",
                    "classification": "layout_edit",
                    "before": before_cols,
                    "after": new_cols,
                }
                change_set.append(edit)
                applied_edits.append(edit)
        merged["sheets"] = sheets

    return changed


def _resolve_pptx_target_slide(instruction: str, num_slides: int) -> tuple[int | None, str | None]:
    """Return (0-based slide index or None, missing_target_reason or None)."""
    for pat in (
        r"スライド\s*(\d+)",
        r"slide\s*#?\s*(\d+)",
        r"(\d+)\s*枚目",
        r"(\d+)\s*番目のスライド",
    ):
        m = re.search(pat, instruction, re.IGNORECASE)
        if m:
            n = int(m.group(1))
            if n < 1 or n > num_slides:
                return None, f"slideNumber {n} out of range (1..{num_slides})"
            return n - 1, None
    if _LAST_SLIDE_RE.search(instruction):
        return num_slides - 1, None
    if _FIRST_SLIDE_RE.search(instruction):
        return 0, None
    return None, None


def _is_ambiguous_pptx_clause(clause: str, num_slides: int) -> bool:
    if num_slides <= 1:
        return False
    if _ALL_SLIDES_RE.search(clause):
        return False
    # Mentions "slide" generically ("このスライド", "そのスライド", "スライドを読みやすく", "the slide", "this slide") without an index
    if _THIS_SLIDE_RE.search(clause):
        idx, missing = _resolve_pptx_target_slide(clause, num_slides)
        if idx is None and missing is None:
            return True
    return False


def _improve_pptx_slide_readability(
    merged: dict[str, Any],
    idx: int,
    target_scope: list[str],
    change_set: list[dict[str, Any]],
    applied_edits: list[dict[str, Any]],
) -> bool:
    """Improve slide readability (layout normalization, bullet compaction/splitting, font) without dropping key data."""
    slides: list[dict[str, Any]] = list(merged.get("slides", []))
    slide = slides[idx]
    scope_id = f"slide:{idx + 1}"
    changed = False
    edit_kind: Literal["layout_edit", "content_edit"] = "layout_edit"

    if slide.get("layout") == "blank":
        slide["layout"] = "table" if slide.get("table") is not None else "title_content"
        changed = True

    orig_bullets = list(slide.get("bullets") or [])
    if orig_bullets:
        compacted: list[str] = []
        for b in orig_bullets:
            c = _compact_text_preserving_key_data(str(b), aggressive=len(str(b)) > 80)
            # If a single bullet still contains multiple distinct sentences, split into scannable bullets
            if len(c) > 95 and ("。" in c or ". " in c):
                parts = [p.strip() for p in _JP_SENTENCE_SPLIT_RE.split(c) if p.strip()]
                compacted.extend(parts if parts else [c])
            else:
                compacted.append(c)
        if compacted != orig_bullets:
            slide["bullets"] = compacted
            changed = True
            edit_kind = "content_edit"

    # Also ensure crisp readable font family if nothing else changed
    if not changed:
        cur_font = merged.get("fontFamily")
        next_font = "BIZ UDPGothic" if cur_font != "BIZ UDPGothic" else "Noto Sans JP"
        merged["fontFamily"] = next_font
        changed = True
    elif not merged.get("fontFamily"):
        merged["fontFamily"] = "BIZ UDPGothic"

    slides[idx] = slide
    merged["slides"] = slides
    if scope_id not in target_scope:
        target_scope.append(scope_id)
    edit = {
        "target": scope_id,
        "operation": "improve_slide_readability",
        "classification": edit_kind,
        "before": {"bulletCount": len(orig_bullets), "layout": slide.get("layout")},
        "after": {"bulletCount": len(slide.get("bullets") or []), "layout": slide.get("layout")},
    }
    change_set.append(edit)
    applied_edits.append(edit)
    return True


def _apply_pptx_clause(
    merged: dict[str, Any],
    clause: str,
    target_scope: list[str],
    change_set: list[dict[str, Any]],
    applied_edits: list[dict[str, Any]],
    rejected_edits: list[dict[str, Any]],
    ambiguity_candidates: list[str],
) -> None:
    slides: list[dict[str, Any]] = list(merged.get("slides", []))
    if not slides:
        return

    # 1. Delete slide
    if _DELETE_SLIDE_RE.search(clause):
        idx, missing = _resolve_pptx_target_slide(clause, len(slides))
        if missing is not None:
            rejected_edits.append({"clause": clause, "reason": "missing_target", "message": missing})
            return
        if idx is not None:
            if len(slides) <= 1:
                raise ArtifactGenError("INVALID_REQUEST", "cannot delete the only remaining slide")
            removed = slides.pop(idx)
            merged["slides"] = slides
            target_scope.append(f"slide:{idx + 1}")
            edit = {
                "target": f"slide:{idx + 1}",
                "operation": "delete_slide",
                "classification": "content_edit",
                "before": removed.get("title"),
                "after": None,
            }
            change_set.append(edit)
            applied_edits.append(edit)
            return

    # 2. Add new slide
    if _ADD_SLIDE_RE.search(clause):
        new_title = _extract_title_change(clause) or _extract_addition_text(clause) or f"追加スライド {len(slides) + 1}"
        bullets: list[str] = []
        body_txt = _extract_body_replacement(clause)
        if body_txt:
            bullets.append(body_txt)
        new_slide = {
            "slideNumber": len(slides) + 1,
            "layout": "title_content",
            "title": new_title,
            "bullets": bullets,
        }
        slides.append(new_slide)
        merged["slides"] = slides
        target_scope.append(f"slide:{len(slides)}")
        edit = {
            "target": f"slide:{len(slides)}",
            "operation": "add_slide",
            "classification": "content_edit",
            "before": None,
            "after": new_title,
        }
        change_set.append(edit)
        applied_edits.append(edit)
        return

    # 3. Ambiguous slide reference check (must precede layout-only polish dispatch)
    if _is_ambiguous_pptx_clause(clause, len(slides)):
        candidates = [f"slide:{i + 1} ({s.get('title')})" for i, s in enumerate(slides)]
        ambiguity_candidates.extend(candidates)
        rejected_edits.append(
            {
                "clause": clause,
                "reason": "ambiguous_target",
                "message": "multiple slides exist; specify slide number",
                "candidates": candidates,
            }
        )
        return

    # 4. Resolve target slide & missing-target check (must precede layout-only polish dispatch)
    idx, missing = _resolve_pptx_target_slide(clause, len(slides))
    if missing is not None:
        rejected_edits.append({"clause": clause, "reason": "missing_target", "message": missing})
        return

    # 5. Layout-only polish (may target specific slide or whole deck)
    if _is_layout_only_request(clause) and not _extract_title_change(clause) and not _extract_addition_text(clause):
        _apply_layout_only_polish(
            "pptx",
            merged,
            target_slide_idx=idx,
            target_scope=target_scope,
            change_set=change_set,
            applied_edits=applied_edits,
        )
        return

    if idx is not None:
        slide = slides[idx]
        scope_id = f"slide:{idx + 1}"
        changed_here = False

        if _is_readability_request(clause) or _is_shorten_request(clause):
            _improve_pptx_slide_readability(merged, idx, target_scope, change_set, applied_edits)
            slide = merged["slides"][idx]
            changed_here = True

        extracted_title = _extract_title_change(clause)
        if extracted_title and extracted_title != slide.get("title"):
            before = slide.get("title")
            slide["title"] = extracted_title
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            title_edit: dict[str, Any] = {
                "target": scope_id,
                "operation": "update_slide_title",
                "classification": "content_edit",
                "before": before,
                "after": extracted_title,
            }
            change_set.append(title_edit)
            applied_edits.append(title_edit)
            changed_here = True

        new_sub = _extract_subtitle_change(clause)
        if new_sub and new_sub != slide.get("subtitle"):
            before = slide.get("subtitle")
            slide["subtitle"] = new_sub
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "update_slide_subtitle",
                "classification": "content_edit",
                "before": before,
                "after": new_sub,
            }
            change_set.append(edit)
            applied_edits.append(edit)
            changed_here = True

        new_notes = _extract_notes_change(clause)
        if new_notes and new_notes != slide.get("speakerNotes"):
            before = slide.get("speakerNotes")
            slide["speakerNotes"] = new_notes
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "update_speaker_notes",
                "classification": "content_edit",
                "before": before,
                "after": new_notes,
            }
            change_set.append(edit)
            applied_edits.append(edit)
            changed_here = True

        rep = _extract_replace_pair(clause)
        if rep is not None:
            old_s, new_s = rep
            if old_s in str(slide.get("title", "")):
                before = slide["title"]
                slide["title"] = str(slide["title"]).replace(old_s, new_s)
                if scope_id not in target_scope:
                    target_scope.append(scope_id)
                edit = {
                    "target": scope_id,
                    "operation": "replace_text",
                    "classification": "content_edit",
                    "before": before,
                    "after": slide["title"],
                }
                change_set.append(edit)
                applied_edits.append(edit)
                changed_here = True
            new_bullets = []
            bullet_changed = False
            for b in list(slide.get("bullets") or []):
                if old_s in b:
                    new_bullets.append(b.replace(old_s, new_s))
                    bullet_changed = True
                else:
                    new_bullets.append(b)
            if bullet_changed:
                before = list(slide.get("bullets") or [])
                slide["bullets"] = new_bullets
                if scope_id not in target_scope:
                    target_scope.append(scope_id)
                edit = {
                    "target": scope_id,
                    "operation": "replace_bullet_text",
                    "classification": "content_edit",
                    "before": before,
                    "after": new_bullets,
                }
                change_set.append(edit)
                applied_edits.append(edit)
                changed_here = True

        body_rep = _extract_body_replacement(clause)
        if body_rep and not changed_here:
            before = list(slide.get("bullets") or [])
            slide["bullets"] = [body_rep]
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "replace_bullets",
                "classification": "content_edit",
                "before": before,
                "after": [body_rep],
            }
            change_set.append(edit)
            applied_edits.append(edit)
            changed_here = True

        add_txt = _extract_addition_text(clause)
        if add_txt and not extracted_title:
            bullets = list(slide.get("bullets") or [])
            bullets.append(add_txt)
            slide["bullets"] = bullets
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "add_bullet",
                "classification": "content_edit",
                "before": None,
                "after": add_txt,
            }
            change_set.append(edit)
            applied_edits.append(edit)
            changed_here = True

        slides[idx] = slide
        merged["slides"] = slides
        return

    # 5. Deck-level title or global replace if no specific slide targeted
    new_deck_title = _extract_title_change(clause)
    if new_deck_title and new_deck_title != merged.get("title"):
        before = merged.get("title")
        merged["title"] = new_deck_title
        target_scope.append("title")
        edit = {
            "target": "title",
            "operation": "update_title",
            "classification": "content_edit",
            "before": before,
            "after": new_deck_title,
        }
        change_set.append(edit)
        applied_edits.append(edit)
        return

    rep = _extract_replace_pair(clause)
    if rep is not None:
        old_s, new_s = rep
        for s_idx, slide in enumerate(slides):
            s_changed = False
            if old_s in str(slide.get("title", "")):
                slide["title"] = str(slide["title"]).replace(old_s, new_s)
                s_changed = True
            new_bullets = [b.replace(old_s, new_s) if old_s in b else b for b in list(slide.get("bullets") or [])]
            if new_bullets != list(slide.get("bullets") or []):
                slide["bullets"] = new_bullets
                s_changed = True
            if s_changed:
                scope_id = f"slide:{s_idx + 1}"
                if scope_id not in target_scope:
                    target_scope.append(scope_id)
                edit = {
                    "target": scope_id,
                    "operation": "replace_text",
                    "classification": "content_edit",
                    "before": old_s,
                    "after": new_s,
                }
                change_set.append(edit)
                applied_edits.append(edit)
        merged["slides"] = slides


def _docx_pdf_section_ranges(blocks: list[dict[str, Any]]) -> list[tuple[int, int, str]]:
    """Group DOCX/PDF blocks into logical sections keyed by headings (1-based index)."""
    heading_indices = [i for i, b in enumerate(blocks) if b.get("kind") == "heading"]
    if not heading_indices:
        return [(0, len(blocks), "section:1")]
    ranges: list[tuple[int, int, str]] = []
    for pos, h_idx in enumerate(heading_indices):
        end = heading_indices[pos + 1] if pos + 1 < len(heading_indices) else len(blocks)
        ranges.append((h_idx, end, str(blocks[h_idx].get("text") or f"section:{pos + 1}")))
    return ranges


def _apply_docx_or_pdf_patches(
    merged: dict[str, Any],
    patches: list[dict[str, Any]],
    target_scope: list[str],
    change_set: list[dict[str, Any]],
    applied_edits: list[dict[str, Any]],
) -> None:
    blocks: list[dict[str, Any]] = list(merged.get("blocks", []))
    for patch in patches:
        sec_idx = patch.get("sectionIndex")
        blk_idx = patch.get("blockIndex")
        heading_match = patch.get("heading")
        delete_flag = bool(patch.get("delete", False))

        if blk_idx is not None:
            i = int(blk_idx) - 1
            if i < 0 or i >= len(blocks):
                raise ArtifactGenError("MISSING_TARGET", f"blockIndex {blk_idx} out of range (1..{len(blocks)})")
            if delete_flag:
                if len(blocks) <= 1:
                    raise ArtifactGenError("INVALID_REQUEST", "cannot delete the only remaining block")
                removed = blocks.pop(i)
                target_scope.append(f"block:{blk_idx}")
                edit = {
                    "target": f"block:{blk_idx}",
                    "operation": "delete_block",
                    "classification": "content_edit",
                    "before": removed,
                    "after": None,
                }
                change_set.append(edit)
                applied_edits.append(edit)
            elif patch.get("text") is not None and blocks[i].get("kind") in {"heading", "paragraph"}:
                before = blocks[i].get("text")
                blocks[i]["text"] = str(patch["text"])
                target_scope.append(f"block:{blk_idx}")
                edit = {
                    "target": f"block:{blk_idx}",
                    "operation": "update_block_text",
                    "classification": "content_edit",
                    "before": before,
                    "after": blocks[i]["text"],
                }
                change_set.append(edit)
                applied_edits.append(edit)
            continue

        ranges = _docx_pdf_section_ranges(blocks)
        chosen_pos: int | None = None
        if sec_idx is not None:
            pos = int(sec_idx) - 1
            if pos < 0 or pos >= len(ranges):
                raise ArtifactGenError("MISSING_TARGET", f"sectionIndex {sec_idx} out of range (1..{len(ranges)})")
            chosen_pos = pos
        elif heading_match:
            matches = [pos for pos, (_s, _e, h_txt) in enumerate(ranges) if str(heading_match) in h_txt]
            if len(matches) > 1:
                raise ArtifactGenError("AMBIGUOUS_TARGET", f"multiple sections match heading '{heading_match}'")
            if not matches:
                raise ArtifactGenError("MISSING_TARGET", f"section heading not found: {heading_match}")
            chosen_pos = matches[0]
        else:
            continue

        start, end, h_txt = ranges[chosen_pos]
        scope_id = f"section:{chosen_pos + 1}"
        if delete_flag:
            if end - start >= len(blocks):
                raise ArtifactGenError("INVALID_REQUEST", "cannot delete all document blocks")
            del blocks[start:end]
            target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "delete_section",
                "classification": "content_edit",
                "before": h_txt,
                "after": None,
            }
            change_set.append(edit)
            applied_edits.append(edit)
            continue

        if patch.get("newHeading") is not None and blocks[start].get("kind") == "heading":
            before = blocks[start].get("text")
            blocks[start]["text"] = str(patch["newHeading"])
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "update_heading",
                "classification": "content_edit",
                "before": before,
                "after": blocks[start]["text"],
            }
            change_set.append(edit)
            applied_edits.append(edit)

        if patch.get("paragraphs") is not None:
            new_paras = [{"kind": "paragraph", "text": str(t)} for t in list(patch["paragraphs"]) if str(t).strip()]
            keep_head = blocks[start : start + 1] if blocks[start].get("kind") == "heading" else []
            non_para = [b for b in blocks[start + len(keep_head) : end] if b.get("kind") != "paragraph"]
            before_count = sum(1 for b in blocks[start:end] if b.get("kind") == "paragraph")
            blocks[start:end] = [*keep_head, *new_paras, *non_para]
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            rep_edit: dict[str, Any] = {
                "target": scope_id,
                "operation": "replace_paragraphs",
                "classification": "content_edit",
                "before": before_count,
                "after": len(new_paras),
            }
            change_set.append(rep_edit)
            applied_edits.append(rep_edit)
        elif patch.get("appendParagraphs") is not None:
            add_paras = [
                {"kind": "paragraph", "text": str(t)} for t in list(patch["appendParagraphs"]) if str(t).strip()
            ]
            blocks[end:end] = add_paras
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            app_edit: dict[str, Any] = {
                "target": scope_id,
                "operation": "append_paragraphs",
                "classification": "content_edit",
                "before": None,
                "after": [p["text"] for p in add_paras],
            }
            change_set.append(app_edit)
            applied_edits.append(app_edit)
        elif patch.get("text") is not None:
            replaced = False
            for j in range(start, end):
                if blocks[j].get("kind") == "paragraph":
                    before = blocks[j].get("text")
                    blocks[j]["text"] = str(patch["text"])
                    replaced = True
                    if scope_id not in target_scope:
                        target_scope.append(scope_id)
                    edit = {
                        "target": scope_id,
                        "operation": "update_paragraph",
                        "classification": "content_edit",
                        "before": before,
                        "after": blocks[j]["text"],
                    }
                    change_set.append(edit)
                    applied_edits.append(edit)
                    break
            if not replaced:
                blocks.insert(end, {"kind": "paragraph", "text": str(patch["text"])})
                if scope_id not in target_scope:
                    target_scope.append(scope_id)
                edit = {
                    "target": scope_id,
                    "operation": "insert_paragraph",
                    "classification": "content_edit",
                    "before": None,
                    "after": str(patch["text"]),
                }
                change_set.append(edit)
                applied_edits.append(edit)
    merged["blocks"] = blocks


def _apply_html_patches(
    merged: dict[str, Any],
    patches: list[dict[str, Any]],
    target_scope: list[str],
    change_set: list[dict[str, Any]],
    applied_edits: list[dict[str, Any]],
) -> None:
    sections: list[dict[str, Any]] = list(merged.get("sections", []))
    for patch in patches:
        sec_idx = patch.get("sectionIndex")
        heading_match = patch.get("heading")
        delete_flag = bool(patch.get("delete", False))
        chosen: int | None = None
        if sec_idx is not None:
            pos = int(sec_idx) - 1
            if pos < 0 or pos >= len(sections):
                raise ArtifactGenError("MISSING_TARGET", f"sectionIndex {sec_idx} out of range (1..{len(sections)})")
            chosen = pos
        elif heading_match:
            matches = [pos for pos, s in enumerate(sections) if str(heading_match) in str(s.get("heading", ""))]
            if len(matches) > 1:
                raise ArtifactGenError("AMBIGUOUS_TARGET", f"multiple sections match heading '{heading_match}'")
            if not matches:
                raise ArtifactGenError("MISSING_TARGET", f"section heading not found: {heading_match}")
            chosen = matches[0]
        else:
            continue

        scope_id = f"section:{chosen + 1}"
        if delete_flag:
            if len(sections) <= 1:
                raise ArtifactGenError("INVALID_REQUEST", "cannot delete the only remaining section")
            removed = sections.pop(chosen)
            target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "delete_section",
                "classification": "content_edit",
                "before": removed.get("heading"),
                "after": None,
            }
            change_set.append(edit)
            applied_edits.append(edit)
            continue
        sec = sections[chosen]
        if patch.get("newHeading") is not None:
            before = sec.get("heading")
            sec["heading"] = str(patch["newHeading"])
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "update_heading",
                "classification": "content_edit",
                "before": before,
                "after": sec["heading"],
            }
            change_set.append(edit)
            applied_edits.append(edit)
        if patch.get("paragraphs") is not None:
            before = list(sec.get("paragraphs") or [])
            sec["paragraphs"] = [str(p) for p in list(patch["paragraphs"])]
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "replace_paragraphs",
                "classification": "content_edit",
                "before": before,
                "after": sec["paragraphs"],
            }
            change_set.append(edit)
            applied_edits.append(edit)
        elif patch.get("appendParagraphs") is not None:
            added = [str(p) for p in list(patch["appendParagraphs"])]
            sec["paragraphs"] = [*list(sec.get("paragraphs") or []), *added]
            if scope_id not in target_scope:
                target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "append_paragraphs",
                "classification": "content_edit",
                "before": None,
                "after": added,
            }
            change_set.append(edit)
            applied_edits.append(edit)
    merged["sections"] = sections


def _shorten_section(
    fmt: ArtifactFormat,
    merged: dict[str, Any],
    sec_num: int,
    target_scope: list[str],
    change_set: list[dict[str, Any]],
    applied_edits: list[dict[str, Any]],
    rejected_edits: list[dict[str, Any]],
) -> None:
    scope_id = f"section:{sec_num}"
    if fmt == "html":
        sections = list(merged.get("sections", []))
        pos = sec_num - 1
        if pos < 0 or pos >= len(sections):
            rejected_edits.append(
                {
                    "target": scope_id,
                    "reason": "missing_target",
                    "message": f"sectionIndex {sec_num} out of range (1..{len(sections)})",
                }
            )
            return
        sec = sections[pos]
        orig_ps = list(sec.get("paragraphs") or [])
        new_ps = [_compact_text_preserving_key_data(str(p), aggressive=True) for p in orig_ps]
        if len(new_ps) > 1 and sum(len(x) for x in new_ps) >= sum(len(x) for x in orig_ps):
            new_ps = [new_ps[0]]
        sec["paragraphs"] = new_ps
        merged["sections"] = sections
        if scope_id not in target_scope:
            target_scope.append(scope_id)
        edit = {
            "target": scope_id,
            "operation": "shorten_section",
            "classification": "content_edit",
            "before": sum(len(x) for x in orig_ps),
            "after": sum(len(x) for x in new_ps),
        }
        change_set.append(edit)
        applied_edits.append(edit)
        return

    blocks = list(merged.get("blocks", []))
    ranges = _docx_pdf_section_ranges(blocks)
    pos = sec_num - 1
    if pos < 0 or pos >= len(ranges):
        rejected_edits.append(
            {
                "target": scope_id,
                "reason": "missing_target",
                "message": f"sectionIndex {sec_num} out of range (1..{len(ranges)})",
            }
        )
        return
    start, end, _h_txt = ranges[pos]
    orig_len = 0
    new_len = 0
    para_indices = [j for j in range(start, end) if blocks[j].get("kind") == "paragraph"]
    for j in para_indices:
        orig_txt = str(blocks[j].get("text") or "")
        orig_len += len(orig_txt)
        compacted = _compact_text_preserving_key_data(orig_txt, aggressive=True)
        blocks[j]["text"] = compacted
        new_len += len(compacted)
    # If multiple paragraphs exist and shortening didn't reduce total length, merge/drop trailing redundant paragraph
    if len(para_indices) >= 2 and new_len >= orig_len:
        last_j = para_indices[-1]
        blocks.pop(last_j)
        new_len = sum(len(str(blocks[j].get("text") or "")) for j in para_indices[:-1])
    merged["blocks"] = blocks
    if scope_id not in target_scope:
        target_scope.append(scope_id)
    edit = {
        "target": scope_id,
        "operation": "shorten_section",
        "classification": "content_edit",
        "before": orig_len,
        "after": new_len,
    }
    change_set.append(edit)
    applied_edits.append(edit)


def _apply_doc_or_html_clause(
    fmt: ArtifactFormat,
    merged: dict[str, Any],
    clause: str,
    target_scope: list[str],
    change_set: list[dict[str, Any]],
    applied_edits: list[dict[str, Any]],
    rejected_edits: list[dict[str, Any]],
    ambiguity_candidates: list[str],
) -> None:
    # Section index detection
    sec_num: int | None = None
    for pat in (r"セクション\s*(\d+)", r"section\s*#?\s*(\d+)", r"(\d+)\s*ページ目", r"page\s*#?\s*(\d+)"):
        m = re.search(pat, clause, re.IGNORECASE)
        if m:
            sec_num = int(m.group(1))
            break

    section_count = (
        len(merged.get("sections", []))
        if fmt == "html"
        else len(_docx_pdf_section_ranges(list(merged.get("blocks", []))))
    )

    # Ambiguous section reference when multiple sections exist and no index given (must precede layout-only polish)
    if (
        sec_num is None
        and section_count > 1
        and re.search(
            r"(?:この|その|あの)?セクション(?:を|の)|(?:\b(?:the|this|that)\s+section\b)", clause, re.IGNORECASE
        )
        and not _ADD_WORD_RE.search(clause)
    ):
        if fmt == "html":
            cands = [f"section:{i + 1} ({s.get('heading')})" for i, s in enumerate(merged.get("sections", []))]
        else:
            cands = [
                f"section:{i + 1} ({h})"
                for i, (_s, _e, h) in enumerate(_docx_pdf_section_ranges(list(merged.get("blocks", []))))
            ]
        ambiguity_candidates.extend(cands)
        rejected_edits.append(
            {
                "clause": clause,
                "reason": "ambiguous_target",
                "message": "multiple sections exist; specify section number",
                "candidates": cands,
            }
        )
        return

    # Missing section index check (must precede layout-only polish)
    if sec_num is not None and (sec_num < 1 or sec_num > section_count):
        rejected_edits.append(
            {
                "clause": clause,
                "reason": "missing_target",
                "message": f"sectionIndex {sec_num} out of range (1..{section_count})",
            }
        )
        return

    # Layout-only polish (preserves table data verbatim)
    if _is_layout_only_request(clause) and not _extract_title_change(clause) and not _extract_body_replacement(clause):
        _apply_layout_only_polish(
            fmt,
            merged,
            target_scope=target_scope,
            change_set=change_set,
            applied_edits=applied_edits,
        )
        return

    # Shorten section
    if sec_num is not None and _is_shorten_request(clause):
        _shorten_section(fmt, merged, sec_num, target_scope, change_set, applied_edits, rejected_edits)
        return

    # Delete section
    if sec_num is not None and _DELETE_WORD_RE.search(clause):
        if fmt == "html":
            _apply_html_patches(
                merged, [{"sectionIndex": sec_num, "delete": True}], target_scope, change_set, applied_edits
            )
        else:
            _apply_docx_or_pdf_patches(
                merged, [{"sectionIndex": sec_num, "delete": True}], target_scope, change_set, applied_edits
            )
        return

    # Add section
    if _ADD_SECTION_RE.search(clause):
        heading = _extract_title_change(clause) or _extract_addition_text(clause) or "追加セクション"
        body = _extract_body_replacement(clause) or ""
        if fmt == "html":
            sections = list(merged.get("sections", []))
            sections.append({"heading": heading, "paragraphs": [body] if body else [heading]})
            merged["sections"] = sections
            scope_id = f"section:{len(sections)}"
        else:
            blocks = list(merged.get("blocks", []))
            blocks.append({"kind": "heading", "text": heading, "level": 1})
            if body:
                blocks.append({"kind": "paragraph", "text": body})
            merged["blocks"] = blocks
            scope_id = f"section:{len(_docx_pdf_section_ranges(blocks))}"
        target_scope.append(scope_id)
        edit = {
            "target": scope_id,
            "operation": "add_section",
            "classification": "content_edit",
            "before": None,
            "after": heading,
        }
        change_set.append(edit)
        applied_edits.append(edit)
        return

    # Targeted section edit
    if sec_num is not None:
        patch: dict[str, Any] = {"sectionIndex": sec_num}
        new_heading_m = re.search(
            r"(?:見出し|タイトル)(?:を)?\s*[「『\"']([^」』\"']+)[」』\"']\s*(?:に変更|に更新)?|(?:rename|change)\s+(?:heading|title)\s+to\s+[\"']([^\"']+)[\"']",
            clause,
            re.IGNORECASE,
        )
        if new_heading_m:
            patch["newHeading"] = (new_heading_m.group(1) or new_heading_m.group(2)).strip()
        body_rep = _extract_body_replacement(clause)
        if body_rep:
            if fmt == "html":
                patch["paragraphs"] = [body_rep]
            else:
                patch["text"] = body_rep
        add_txt = _extract_addition_text(clause)
        if add_txt and "newHeading" not in patch and "paragraphs" not in patch and "text" not in patch:
            patch["appendParagraphs"] = [add_txt]
        if len(patch) > 1:
            if fmt == "html":
                _apply_html_patches(merged, [patch], target_scope, change_set, applied_edits)
            else:
                _apply_docx_or_pdf_patches(merged, [patch], target_scope, change_set, applied_edits)
            return

    # Title update
    new_title = _extract_title_change(clause)
    if new_title and new_title != merged.get("title"):
        before = merged.get("title")
        merged["title"] = new_title
        target_scope.append("title")
        edit = {
            "target": "title",
            "operation": "update_title",
            "classification": "content_edit",
            "before": before,
            "after": new_title,
        }
        change_set.append(edit)
        applied_edits.append(edit)
        return

    # Global string replace
    rep = _extract_replace_pair(clause)
    if rep is not None:
        old_s, new_s = rep
        if old_s in str(merged.get("title", "")):
            before = merged["title"]
            merged["title"] = str(merged["title"]).replace(old_s, new_s)
            target_scope.append("title")
            edit = {
                "target": "title",
                "operation": "replace_text",
                "classification": "content_edit",
                "before": before,
                "after": merged["title"],
            }
            change_set.append(edit)
            applied_edits.append(edit)
        if fmt == "html":
            for idx, sec in enumerate(merged.get("sections", [])):
                s_changed = False
                if old_s in str(sec.get("heading", "")):
                    sec["heading"] = str(sec["heading"]).replace(old_s, new_s)
                    s_changed = True
                new_ps = [p.replace(old_s, new_s) if old_s in p else p for p in list(sec.get("paragraphs") or [])]
                if new_ps != list(sec.get("paragraphs") or []):
                    sec["paragraphs"] = new_ps
                    s_changed = True
                if s_changed:
                    scope_id = f"section:{idx + 1}"
                    if scope_id not in target_scope:
                        target_scope.append(scope_id)
                    edit = {
                        "target": scope_id,
                        "operation": "replace_text",
                        "classification": "content_edit",
                        "before": old_s,
                        "after": new_s,
                    }
                    change_set.append(edit)
                    applied_edits.append(edit)
        else:
            for idx, blk in enumerate(merged.get("blocks", [])):
                if blk.get("kind") in {"heading", "paragraph"} and old_s in str(blk.get("text", "")):
                    blk["text"] = str(blk["text"]).replace(old_s, new_s)
                    scope_id = f"block:{idx + 1}"
                    if scope_id not in target_scope:
                        target_scope.append(scope_id)
                    edit = {
                        "target": scope_id,
                        "operation": "replace_text",
                        "classification": "content_edit",
                        "before": old_s,
                        "after": new_s,
                    }
                    change_set.append(edit)
                    applied_edits.append(edit)
        return

    # Append paragraph to document
    add_txt = _extract_addition_text(clause)
    if add_txt:
        if fmt == "html":
            sections = list(merged.get("sections", []))
            if sections:
                sections[-1]["paragraphs"] = [*list(sections[-1].get("paragraphs") or []), add_txt]
                scope_id = f"section:{len(sections)}"
                target_scope.append(scope_id)
                edit = {
                    "target": scope_id,
                    "operation": "append_paragraph",
                    "classification": "content_edit",
                    "before": None,
                    "after": add_txt,
                }
                change_set.append(edit)
                applied_edits.append(edit)
        else:
            blocks = list(merged.get("blocks", []))
            blocks.append({"kind": "paragraph", "text": add_txt})
            merged["blocks"] = blocks
            scope_id = f"block:{len(blocks)}"
            target_scope.append(scope_id)
            edit = {
                "target": scope_id,
                "operation": "append_paragraph",
                "classification": "content_edit",
                "before": None,
                "after": add_txt,
            }
            change_set.append(edit)
            applied_edits.append(edit)


def _apply_xlsx_cell_update(
    sheets: list[dict[str, Any]],
    sheet_name: str,
    coord: str,
    value: Any,
    target_scope: list[str],
    change_set: list[dict[str, Any]],
    applied_edits: list[dict[str, Any]],
) -> None:
    target_sheet = next((s for s in sheets if s.get("name") == sheet_name), None)
    if target_sheet is None:
        raise ArtifactGenError("MISSING_TARGET", f"sheet not found: {sheet_name}")
    row_idx, col_idx = _parse_cell_coord(coord)
    rows: list[list[Any]] = list(target_sheet.get("rows", []))
    while len(rows) <= row_idx:
        rows.append([])
    while len(rows[row_idx]) <= col_idx:
        rows[row_idx].append(None)
    before = rows[row_idx][col_idx]
    rows[row_idx][col_idx] = value
    target_sheet["rows"] = rows
    scope_id = f"sheet:{sheet_name}!{coord.upper()}"
    if scope_id not in target_scope:
        target_scope.append(scope_id)
    edit = {
        "target": scope_id,
        "operation": "update_cell",
        "classification": "content_edit",
        "before": before,
        "after": value,
    }
    change_set.append(edit)
    applied_edits.append(edit)


def _strip_xlsx_rhs_for_sheet_detection(clause: str) -> str:
    """Strip RHS formula expressions and quoted RHS cell values before sheet-target extraction."""
    # Mask formula expressions such as =SUM(Detail!B2:B4) so cross-sheet RHS references
    # are never misidentified as the target sheet to mutate.
    masked = _FORMULA_CALL_RE.sub(" ", clause)
    # Mask quoted RHS values (after を / の値を / to) while preserving quoted sheet names
    # such as シート「Summary」 or on sheet "Summary".
    masked = re.sub(
        r"((?:の値を|を|\bto)\s*)(?:[「『\"'][^」』\"']*[」』\"'])",
        r"\1 ",
        masked,
        flags=re.IGNORECASE,
    )
    return masked


def _extract_xlsx_sheet_reference(clause: str, sheets: list[dict[str, Any]]) -> tuple[str | None, str | None]:
    """Extract an explicitly referenced sheet name. Returns (matched_sheet_name, missing_sheet_name)."""
    sheet_names = [str(s.get("name")) for s in sheets]
    patterns = (
        r"シート\s*[「『\"']([^」』\"']+)[」』\"']",
        r"([A-Za-z0-9_\u3040-\u9FFF-]+)\s*シート",
        r"シート\s*([A-Za-z0-9_\u3040-\u9FFF-]+)",
        r"(?:on|in)\s+sheet\s+[\"']([^\"']+)[\"']",
        r"(?:on|in)\s+sheet\s+([A-Za-z0-9_\u3040-\u9FFF-]+)",
        r"sheet\s+[\"']([^\"']+)[\"']",
        r"sheet\s+([A-Za-z0-9_\u3040-\u9FFF-]+)",
        r"([A-Za-z0-9_\u3040-\u9FFF-]+)![A-Z]{1,3}[1-9][0-9]{0,4}",
    )
    skip_words = {"他の", "別", "全", "すべて", "other", "all", "this", "the", "that"}
    for pat in patterns:
        for m in re.finditer(pat, clause, re.IGNORECASE):
            cand = m.group(1).strip()
            if not cand or cand.lower() in skip_words:
                continue
            if cand in sheet_names:
                return cand, None
            # Case-insensitive fallback match
            ci = next((sn for sn in sheet_names if sn.lower() == cand.lower()), None)
            if ci is not None:
                return ci, None
            return None, cand
    return None, None


def _apply_xlsx_patches_and_instruction(
    merged: dict[str, Any],
    revision: RevisionRequestV1,
    target_scope: list[str],
    change_set: list[dict[str, Any]],
    applied_edits: list[dict[str, Any]],
    skipped_edits: list[dict[str, Any]],
    rejected_edits: list[dict[str, Any]],
    ambiguity_candidates: list[str],
) -> None:
    sheets: list[dict[str, Any]] = list(merged.get("sheets", []))

    for patch in revision.sheetUpdates:
        name = str(patch.get("name") or "")
        delete_flag = bool(patch.get("delete", False))
        idx = next((i for i, s in enumerate(sheets) if s.get("name") == name), None)
        if idx is None:
            if patch.get("rows") is not None and not delete_flag:
                new_sheet = {"name": name, "rows": list(patch["rows"])}
                sheets.append(new_sheet)
                target_scope.append(f"sheet:{name}")
                edit = {
                    "target": f"sheet:{name}",
                    "operation": "add_sheet",
                    "classification": "content_edit",
                    "before": None,
                    "after": name,
                }
                change_set.append(edit)
                applied_edits.append(edit)
                continue
            raise ArtifactGenError("MISSING_TARGET", f"sheet not found: {name}")
        if delete_flag:
            if len(sheets) <= 1:
                raise ArtifactGenError("INVALID_REQUEST", "cannot delete the only remaining sheet")
            sheets.pop(idx)
            target_scope.append(f"sheet:{name}")
            edit = {
                "target": f"sheet:{name}",
                "operation": "delete_sheet",
                "classification": "content_edit",
                "before": name,
                "after": None,
            }
            change_set.append(edit)
            applied_edits.append(edit)
            continue
        if patch.get("newName"):
            before = sheets[idx]["name"]
            sheets[idx]["name"] = str(patch["newName"])
            target_scope.append(f"sheet:{before}")
            edit = {
                "target": f"sheet:{before}",
                "operation": "rename_sheet",
                "classification": "content_edit",
                "before": before,
                "after": sheets[idx]["name"],
            }
            change_set.append(edit)
            applied_edits.append(edit)
        if patch.get("rows") is not None:
            before_len = len(sheets[idx].get("rows", []))
            sheets[idx]["rows"] = list(patch["rows"])
            target_scope.append(f"sheet:{sheets[idx]['name']}")
            rows_edit: dict[str, Any] = {
                "target": f"sheet:{sheets[idx]['name']}",
                "operation": "replace_rows",
                "classification": "content_edit",
                "before": before_len,
                "after": len(sheets[idx]["rows"]),
            }
            change_set.append(rows_edit)
            applied_edits.append(rows_edit)
        elif patch.get("appendRows") is not None:
            added = list(patch["appendRows"])
            sheets[idx]["rows"] = [*list(sheets[idx].get("rows", [])), *added]
            target_scope.append(f"sheet:{sheets[idx]['name']}")
            add_rows_edit: dict[str, Any] = {
                "target": f"sheet:{sheets[idx]['name']}",
                "operation": "append_rows",
                "classification": "content_edit",
                "before": None,
                "after": len(added),
            }
            change_set.append(add_rows_edit)
            applied_edits.append(add_rows_edit)

    for cell_patch in revision.cellUpdates:
        dump_fn = getattr(cell_patch.value, "model_dump", None)
        val = dump_fn(mode="json") if callable(dump_fn) else cell_patch.value
        _apply_xlsx_cell_update(sheets, cell_patch.sheet, cell_patch.cell, val, target_scope, change_set, applied_edits)

    instruction = (revision.instruction or "").strip()
    if instruction:
        clauses = _split_compound_clauses(instruction)
        active_sheet: str | None = None
        for clause in clauses:
            if _is_keep_other_sheets_clause(clause) and not _CELL_COORD_SEARCH_RE.search(clause):
                continue

            # Layout-only polish for xlsx (auto column widths, preserving cell data & formulas verbatim)
            if _is_layout_only_request(clause) and not _CELL_COORD_SEARCH_RE.search(clause):
                _apply_layout_only_polish(
                    "xlsx",
                    merged,
                    target_scope=target_scope,
                    change_set=change_set,
                    applied_edits=applied_edits,
                )
                continue

            unsup = _detect_unsupported_elements(clause)
            if unsup:
                rejected_edits.append(
                    {
                        "clause": clause,
                        "reason": "unsupported_operation",
                        "unsupportedElements": unsup,
                    }
                )
                continue

            sheet_name, missing_sheet = _extract_xlsx_sheet_reference(
                _strip_xlsx_rhs_for_sheet_detection(clause), sheets
            )
            if missing_sheet is not None:
                rejected_edits.append(
                    {
                        "clause": clause,
                        "reason": "missing_target",
                        "message": f"sheet not found: {missing_sheet}",
                    }
                )
                continue

            if sheet_name is not None:
                active_sheet = sheet_name

            # Cell update patterns supporting formulas like =SUM(B2:B4), =AVERAGE(A1:A5), etc.
            cell_patterns = [
                r"(?:セル\s*)?([A-Z]{1,3}[1-9][0-9]{0,4})\s*(?:の値を|を)\s*(?:[「『\"']([^」』\"']+)[」』\"']|(=[A-Za-z0-9_]+\([^)]*\))|([^」』\"'\s、。;]+?)(?=\s*(?:に変更|に更新|に設定|にする|にして|へ変更|と変更|[、。;\s]|$)))",
                r"(?:set|update|change)\s+(?:cell\s+)?(?:[A-Za-z0-9_\u3040-\u9FFF-]+!)?([A-Z]{1,3}[1-9][0-9]{0,4})(?:\s+(?:on|in)\s+sheet\s+[\"']?[A-Za-z0-9_\u3040-\u9FFF-]+[\"']?)?\s+to\s+(?:[\"']([^\"']+)[\"']|(=[A-Za-z0-9_]+\([^)]*\))|([^\"'\n,;]+?)(?=\s+(?:and|while|preserving|keeping)\b|[,;\n]|$))",
            ]
            matched_cell = False
            for pat in cell_patterns:
                matches = list(re.finditer(pat, clause, re.IGNORECASE))
                if not matches:
                    continue
                target_sheet_name = active_sheet or (sheets[0]["name"] if len(sheets) == 1 else None)
                if target_sheet_name is None:
                    cands = [f"sheet:{s['name']}" for s in sheets]
                    ambiguity_candidates.extend(cands)
                    rejected_edits.append(
                        {
                            "clause": clause,
                            "reason": "ambiguous_target",
                            "message": "multiple sheets exist; specify target sheet name",
                            "candidates": cands,
                        }
                    )
                    matched_cell = True
                    break
                for cm in matches:
                    coord = cm.group(1).upper()
                    raw_cell_val = next(g for g in cm.groups()[1:] if g is not None)
                    parsed_val = _parse_scalar_cell_value(raw_cell_val)
                    _apply_xlsx_cell_update(
                        sheets,
                        target_sheet_name,
                        coord,
                        parsed_val,
                        target_scope,
                        change_set,
                        applied_edits,
                    )
                    matched_cell = True
                if matched_cell:
                    break

            if matched_cell:
                continue

            # Ambiguous generic cell/sheet mention
            if _CELL_WORD_RE.search(clause):
                cands = [f"sheet:{s['name']}" for s in sheets]
                ambiguity_candidates.extend(cands)
                rejected_edits.append(
                    {
                        "clause": clause,
                        "reason": "ambiguous_target",
                        "message": "cell coordinate or target sheet not specified",
                        "candidates": cands,
                    }
                )
                continue

            new_title = _extract_title_change(clause)
            if new_title and new_title != merged.get("title"):
                before = merged.get("title")
                merged["title"] = new_title
                target_scope.append("title")
                edit = {
                    "target": "title",
                    "operation": "update_title",
                    "classification": "content_edit",
                    "before": before,
                    "after": new_title,
                }
                change_set.append(edit)
                applied_edits.append(edit)
                continue

            rep = _extract_replace_pair(clause)
            if rep is not None:
                old_s, new_s = rep
                replaced_any = False
                for s in sheets:
                    if active_sheet and s.get("name") != active_sheet:
                        continue
                    for r_idx, row in enumerate(s.get("rows", [])):
                        for c_idx, cell in enumerate(row):
                            if isinstance(cell, str) and old_s in cell:
                                row[c_idx] = cell.replace(old_s, new_s)
                                scope_id = f"sheet:{s['name']}!R{r_idx + 1}C{c_idx + 1}"
                                target_scope.append(scope_id)
                                edit = {
                                    "target": scope_id,
                                    "operation": "replace_cell_text",
                                    "classification": "content_edit",
                                    "before": old_s,
                                    "after": new_s,
                                }
                                change_set.append(edit)
                                applied_edits.append(edit)
                                replaced_any = True
                if not replaced_any:
                    skipped_edits.append(
                        {"clause": clause, "reason": "no_match", "message": f"text '{old_s}' not found"}
                    )

    merged["sheets"] = sheets


def _apply_gateway_plan_operations(
    fmt: ArtifactFormat,
    merged: dict[str, Any],
    gw_plan: GatewayRevisionPlanV1,
    target_scope: list[str],
    change_set: list[dict[str, Any]],
    applied_edits: list[dict[str, Any]],
    rejected_edits: list[dict[str, Any]],
) -> None:
    """Execute schema-validated GatewayRevisionPlanV1 operations deterministically."""
    for op in gw_plan.operations:
        if op.op == "update_title" and isinstance(op.value, str) and op.value.strip():
            before = merged.get("title")
            merged["title"] = op.value.strip()
            target_scope.append("title")
            edit = {
                "target": "title",
                "operation": "update_title",
                "classification": "content_edit",
                "before": before,
                "after": merged["title"],
            }
            change_set.append(edit)
            applied_edits.append(edit)
        elif op.op == "layout_only_polish":
            slide_idx = None
            if fmt == "pptx" and op.target.startswith("slide:"):
                raw_idx = op.target[6:]
                slides = list(merged.get("slides", []))
                if not raw_idx.isdigit():
                    rejected_edits.append(
                        {
                            "target": op.target,
                            "reason": "missing_target",
                            "message": f"malformed slide target {op.target}",
                        }
                    )
                    continue
                idx = int(raw_idx) - 1
                if idx < 0 or idx >= len(slides):
                    rejected_edits.append(
                        {"target": op.target, "reason": "missing_target", "message": f"invalid slide {op.target}"}
                    )
                    continue
                slide_idx = idx
            _apply_layout_only_polish(
                fmt,
                merged,
                target_slide_idx=slide_idx,
                target_scope=target_scope,
                change_set=change_set,
                applied_edits=applied_edits,
            )
        elif op.op == "improve_slide_readability" and fmt == "pptx":
            slides = list(merged.get("slides", []))
            if op.target.startswith("slide:") and op.target[6:].isdigit():
                idx = int(op.target[6:]) - 1
                if 0 <= idx < len(slides):
                    _improve_pptx_slide_readability(merged, idx, target_scope, change_set, applied_edits)
                else:
                    rejected_edits.append(
                        {"target": op.target, "reason": "missing_target", "message": f"invalid slide {op.target}"}
                    )
            else:
                rejected_edits.append(
                    {"target": op.target, "reason": "ambiguous_target", "message": "slide index required"}
                )
        elif op.op == "update_slide_title" and fmt == "pptx" and isinstance(op.value, str):
            slides = list(merged.get("slides", []))
            if op.target.startswith("slide:") and op.target[6:].isdigit():
                idx = int(op.target[6:]) - 1
                if 0 <= idx < len(slides):
                    before = slides[idx].get("title")
                    slides[idx]["title"] = op.value.strip()
                    merged["slides"] = slides
                    if op.target not in target_scope:
                        target_scope.append(op.target)
                    edit = {
                        "target": op.target,
                        "operation": "update_slide_title",
                        "classification": "content_edit",
                        "before": before,
                        "after": slides[idx]["title"],
                    }
                    change_set.append(edit)
                    applied_edits.append(edit)
                else:
                    rejected_edits.append(
                        {"target": op.target, "reason": "missing_target", "message": f"invalid slide {op.target}"}
                    )
        elif op.op == "add_bullet" and fmt == "pptx" and isinstance(op.value, str):
            slides = list(merged.get("slides", []))
            if op.target.startswith("slide:") and op.target[6:].isdigit():
                idx = int(op.target[6:]) - 1
                if 0 <= idx < len(slides):
                    bullets = list(slides[idx].get("bullets") or [])
                    bullets.append(op.value.strip())
                    slides[idx]["bullets"] = bullets
                    merged["slides"] = slides
                    if op.target not in target_scope:
                        target_scope.append(op.target)
                    edit = {
                        "target": op.target,
                        "operation": "add_bullet",
                        "classification": "content_edit",
                        "before": None,
                        "after": op.value.strip(),
                    }
                    change_set.append(edit)
                    applied_edits.append(edit)
                else:
                    rejected_edits.append(
                        {"target": op.target, "reason": "missing_target", "message": f"invalid slide {op.target}"}
                    )
        elif op.op == "shorten_section" and fmt in {"docx", "pdf", "html"}:
            if op.target.startswith("section:") and op.target[8:].isdigit():
                _shorten_section(
                    fmt, merged, int(op.target[8:]), target_scope, change_set, applied_edits, rejected_edits
                )
            else:
                rejected_edits.append(
                    {"target": op.target, "reason": "ambiguous_target", "message": "section index required"}
                )
        elif op.op == "update_section_text" and fmt in {"docx", "pdf", "html"} and isinstance(op.value, str):
            if op.target.startswith("section:") and op.target[8:].isdigit():
                sec_num = int(op.target[8:])
                patch = (
                    {"sectionIndex": sec_num, "paragraphs": [op.value.strip()]}
                    if fmt == "html"
                    else {"sectionIndex": sec_num, "text": op.value.strip()}
                )
                if fmt == "html":
                    _apply_html_patches(merged, [patch], target_scope, change_set, applied_edits)
                else:
                    _apply_docx_or_pdf_patches(merged, [patch], target_scope, change_set, applied_edits)
        elif op.op == "update_cell" and fmt == "xlsx":
            if op.target.startswith("sheet:") and "!" in op.target:
                sname, coord = op.target[6:].split("!", 1)
                val = _parse_scalar_cell_value(op.value) if isinstance(op.value, str) else op.value
                _apply_xlsx_cell_update(
                    merged.get("sheets", []), sname, coord, val, target_scope, change_set, applied_edits
                )
            else:
                rejected_edits.append(
                    {"target": op.target, "reason": "missing_target", "message": f"invalid cell target {op.target}"}
                )
        else:
            rejected_edits.append(
                {"target": op.target, "reason": "unsupported_operation", "message": f"op {op.op} unsupported for {fmt}"}
            )


def _classify_edits(applied_edits: list[dict[str, Any]]) -> EditClassification:
    kinds = {str(e.get("classification") or "content_edit") for e in applied_edits}
    if not kinds:
        return "content_edit"
    if kinds == {"layout_edit"}:
        return "layout_edit"
    if kinds == {"content_edit"}:
        return "content_edit"
    return "mixed"


def _compute_preserved_elements(
    fmt: ArtifactFormat,
    plan_dict: dict[str, Any],
    target_scope: list[str],
) -> list[str]:
    touched = set(target_scope)
    preserved: list[str] = []
    if fmt == "pptx":
        for i in range(1, len(plan_dict.get("slides", [])) + 1):
            key = f"slide:{i}"
            if key not in touched:
                preserved.append(key)
    elif fmt == "html":
        for i in range(1, len(plan_dict.get("sections", [])) + 1):
            key = f"section:{i}"
            if key not in touched:
                preserved.append(key)
    elif fmt in {"docx", "pdf"}:
        ranges = _docx_pdf_section_ranges(list(plan_dict.get("blocks", [])))
        for i in range(1, len(ranges) + 1):
            key = f"section:{i}"
            if key not in touched:
                preserved.append(key)
    elif fmt == "xlsx":
        for s in plan_dict.get("sheets", []):
            sname = str(s.get("name"))
            if not any(t == f"sheet:{sname}" or t.startswith(f"sheet:{sname}!") for t in touched):
                preserved.append(f"sheet:{sname}")
    return preserved


def plan_and_apply_revision(
    parent_format: ArtifactFormat,
    parent_plan_dict: dict[str, Any],
    revision: RevisionRequestV1,
    *,
    parent_artifact_id: str | None = None,
    parent_file_name: str | None = None,
    gateway_adapter: ModelGatewayRevisionAdapter | None = None,
) -> tuple[dict[str, Any], RevisionPlan]:
    """Plan and apply a structured or instruction-driven revision with full fidelity reporting."""
    instruction = (revision.instruction or "").strip()
    clauses = _split_compound_clauses(instruction) if instruction else []

    # Check if the ENTIRE instruction is unsupported (single-clause or all clauses unsupported)
    unsupported_all = _detect_unsupported_elements(instruction)
    if unsupported_all and len(clauses) <= 1:
        raise ArtifactGenError(
            "UNSUPPORTED_REVISION_ELEMENT",
            f"unsupported_operation: requested revision includes unsupported element(s): {', '.join(unsupported_all)}",
            http_status=422,
        )

    target_scope: list[str] = []
    change_set: list[dict[str, Any]] = []
    applied_edits: list[dict[str, Any]] = []
    skipped_edits: list[dict[str, Any]] = []
    rejected_edits: list[dict[str, Any]] = []
    ambiguity_candidates: list[str] = []
    planner_source: Literal["deterministic", "model_gateway_adapter", "structured_patch", "full_plan"] = "deterministic"

    if revision.plan is not None:
        candidate = json_deepcopy_dict(revision.plan)
        candidate.setdefault("format", parent_format)
        validate_plan(parent_format, candidate)
        if canonical_json(candidate) == canonical_json(parent_plan_dict) and (
            revision.fileName is None or revision.fileName == parent_file_name
        ):
            raise ArtifactGenError(
                "REVISION_NO_EFFECTIVE_CHANGE",
                "revision plan produced zero effective changes compared to parent artifact",
                http_status=422,
            )
        target_scope.append("full_plan")
        edit = {
            "target": "full_plan",
            "operation": "replace_plan",
            "classification": "content_edit",
            "before": None,
            "after": "updated",
        }
        change_set.append(edit)
        applied_edits.append(edit)
        rev_plan = RevisionPlan(
            parent_artifact_id=parent_artifact_id,
            instruction=revision.instruction,
            target_scope=target_scope,
            change_set=change_set,
            preserved_elements=[],
            unsupported_elements=[],
            requires_regeneration=True,
            status="applied",
            applied_edits=applied_edits,
            skipped_edits=[],
            rejected_edits=[],
            edit_classification="content_edit",
            planner_source="full_plan",
        )
        return candidate, rev_plan

    if parent_format != "pptx" and revision.slideUpdates:
        raise ArtifactGenError("INVALID_REQUEST", "slideUpdates is only supported for pptx artifacts")
    if parent_format != "xlsx" and (revision.sheetUpdates or revision.cellUpdates):
        raise ArtifactGenError("INVALID_REQUEST", "sheetUpdates/cellUpdates are only supported for xlsx artifacts")
    if parent_format not in {"docx", "pdf", "html"} and (revision.sectionUpdates or revision.pageUpdates):
        raise ArtifactGenError(
            "INVALID_REQUEST", "sectionUpdates/pageUpdates are only supported for docx, pdf, or html artifacts"
        )

    merged = json_deepcopy_dict(parent_plan_dict)
    preserve_tables = _has_preserve_table_constraint(instruction) or _is_layout_only_request(instruction)
    table_snapshot_before = _snapshot_tables(parent_format, merged) if preserve_tables else None

    if revision.title is not None and revision.title != merged.get("title"):
        before = merged.get("title")
        merged["title"] = revision.title
        target_scope.append("title")
        edit = {
            "target": "title",
            "operation": "update_title",
            "classification": "content_edit",
            "before": before,
            "after": revision.title,
        }
        change_set.append(edit)
        applied_edits.append(edit)
        planner_source = "structured_patch"

    if parent_format == "pptx":
        if revision.slideUpdates:
            planner_source = "structured_patch"
            slides = list(merged.get("slides", []))
            for patch in revision.slideUpdates:
                idx = patch.slideNumber - 1
                if idx < 0 or idx >= len(slides):
                    raise ArtifactGenError(
                        "MISSING_TARGET",
                        f"slideNumber {patch.slideNumber} out of range (1..{len(slides)})",
                    )
                before_title = slides[idx].get("title")
                slide_dict = patch.slide.model_dump(mode="json")
                slide_dict["slideNumber"] = patch.slideNumber
                slides[idx] = slide_dict
                scope_id = f"slide:{patch.slideNumber}"
                target_scope.append(scope_id)
                edit = {
                    "target": scope_id,
                    "operation": "replace_slide",
                    "classification": "content_edit",
                    "before": before_title,
                    "after": slide_dict.get("title"),
                }
                change_set.append(edit)
                applied_edits.append(edit)
            merged["slides"] = slides
        for clause in clauses:
            unsup = _detect_unsupported_elements(clause)
            if unsup:
                rejected_edits.append(
                    {"clause": clause, "reason": "unsupported_operation", "unsupportedElements": unsup}
                )
                continue
            _apply_pptx_clause(
                merged,
                clause,
                target_scope,
                change_set,
                applied_edits,
                rejected_edits,
                ambiguity_candidates,
            )

    elif parent_format in {"docx", "pdf"}:
        patches = [*list(revision.sectionUpdates), *list(revision.pageUpdates)]
        if patches:
            planner_source = "structured_patch"
            _apply_docx_or_pdf_patches(merged, patches, target_scope, change_set, applied_edits)
        for clause in clauses:
            unsup = _detect_unsupported_elements(clause)
            if unsup:
                rejected_edits.append(
                    {"clause": clause, "reason": "unsupported_operation", "unsupportedElements": unsup}
                )
                continue
            _apply_doc_or_html_clause(
                parent_format,
                merged,
                clause,
                target_scope,
                change_set,
                applied_edits,
                rejected_edits,
                ambiguity_candidates,
            )

    elif parent_format == "html":
        patches = [*list(revision.sectionUpdates), *list(revision.pageUpdates)]
        if patches:
            planner_source = "structured_patch"
            _apply_html_patches(merged, patches, target_scope, change_set, applied_edits)
        for clause in clauses:
            unsup = _detect_unsupported_elements(clause)
            if unsup:
                rejected_edits.append(
                    {"clause": clause, "reason": "unsupported_operation", "unsupportedElements": unsup}
                )
                continue
            _apply_doc_or_html_clause(
                "html",
                merged,
                clause,
                target_scope,
                change_set,
                applied_edits,
                rejected_edits,
                ambiguity_candidates,
            )

    elif parent_format == "xlsx":
        if revision.sheetUpdates or revision.cellUpdates:
            planner_source = "structured_patch"
        _apply_xlsx_patches_and_instruction(
            merged,
            revision,
            target_scope,
            change_set,
            applied_edits,
            skipped_edits,
            rejected_edits,
            ambiguity_candidates,
        )

    elif parent_format in {"png", "svg"} and instruction:
        new_title = _extract_title_change(instruction)
        if new_title and new_title != merged.get("title"):
            before = merged.get("title")
            merged["title"] = new_title
            target_scope.append("title")
            edit = {
                "target": "title",
                "operation": "update_title",
                "classification": "content_edit",
                "before": before,
                "after": new_title,
            }
            change_set.append(edit)
            applied_edits.append(edit)

    # Optional typed RevisionPlan adapter hook via Model Gateway for complex free-form instructions
    if (
        gateway_adapter is not None
        and instruction
        and not applied_edits
        and not rejected_edits
        and not ambiguity_candidates
    ):
        raw_gw = gateway_adapter.plan_revision(
            fmt=parent_format,
            parent_plan=json_deepcopy_dict(parent_plan_dict),
            instruction=instruction,
        )
        if raw_gw is not None:
            try:
                gw_plan = (
                    raw_gw
                    if isinstance(raw_gw, GatewayRevisionPlanV1)
                    else GatewayRevisionPlanV1.model_validate(raw_gw)
                )
            except Exception as exc:
                raise ArtifactGenError(
                    "INVALID_REVISION_PLAN",
                    f"model gateway revision adapter returned invalid schema: {exc}",
                    http_status=422,
                ) from exc
            if gw_plan.preserveTableData:
                preserve_tables = True
                table_snapshot_before = _snapshot_tables(parent_format, merged)
            _apply_gateway_plan_operations(
                parent_format,
                merged,
                gw_plan,
                target_scope,
                change_set,
                applied_edits,
                rejected_edits,
            )
            if applied_edits:
                planner_source = "model_gateway_adapter"

    # Enforce layout-only table preservation invariant
    if preserve_tables and table_snapshot_before is not None:
        table_snapshot_after = _snapshot_tables(parent_format, merged)
        if canonical_json(table_snapshot_after) != canonical_json(table_snapshot_before):
            raise ArtifactGenError(
                "TABLE_DATA_MUTATION_FORBIDDEN",
                "layout-only revision attempted to modify table data",
                http_status=422,
            )

    # If zero edits were applied, raise explicit structured error matching the failure reason
    if not applied_edits:
        if ambiguity_candidates or any(r.get("reason") == "ambiguous_target" for r in rejected_edits):
            raise ArtifactGenError(
                "AMBIGUOUS_TARGET",
                f"clarification_needed (ambiguous_target): specify target among {', '.join(ambiguity_candidates[:8])}",
                http_status=422,
            )
        if any(r.get("reason") == "unsupported_operation" for r in rejected_edits):
            unsup_list = [el for r in rejected_edits for el in (r.get("unsupportedElements") or [])]
            raise ArtifactGenError(
                "UNSUPPORTED_REVISION_ELEMENT",
                f"unsupported_operation: {', '.join(unsup_list) or 'unsupported feature'}",
                http_status=422,
            )
        if any(r.get("reason") == "missing_target" for r in rejected_edits):
            msgs = [
                str(r.get("message") or "missing target") for r in rejected_edits if r.get("reason") == "missing_target"
            ]
            raise ArtifactGenError(
                "MISSING_TARGET",
                f"missing_target: {'; '.join(msgs)}",
                http_status=422,
            )

    validate_plan(parent_format, merged)

    normalized_file_name = (
        sanitize_filename(revision.fileName, parent_format) if revision.fileName is not None else None
    )
    file_renamed = (
        normalized_file_name is not None and parent_file_name is not None and normalized_file_name != parent_file_name
    )
    if canonical_json(merged) == canonical_json(parent_plan_dict) and not file_renamed:
        raise ArtifactGenError(
            "REVISION_NO_EFFECTIVE_CHANGE",
            "revision request produced zero effective changes against parent plan; specify a concrete target or edit",
            http_status=422,
        )

    preserved = _compute_preserved_elements(parent_format, merged, target_scope)
    status: RevisionStatus = "partial_apply" if (rejected_edits or skipped_edits) else "applied"
    edit_classification = _classify_edits(applied_edits)
    unsup_recorded = [el for r in rejected_edits for el in (r.get("unsupportedElements") or [])]

    rev_plan = RevisionPlan(
        parent_artifact_id=parent_artifact_id,
        instruction=revision.instruction,
        target_scope=target_scope,
        change_set=change_set,
        preserved_elements=preserved,
        unsupported_elements=unsup_recorded,
        requires_regeneration=True,
        status=status,
        applied_edits=applied_edits,
        skipped_edits=skipped_edits,
        rejected_edits=rejected_edits,
        edit_classification=edit_classification,
        ambiguity_candidates=ambiguity_candidates,
        planner_source=planner_source,
    )
    return merged, rev_plan


def diff_plans(
    fmt: ArtifactFormat,
    base_plan: dict[str, Any],
    other_plan: dict[str, Any],
) -> dict[str, Any]:
    """Compute a structured format-aware diff between two artifact plans."""
    diff: dict[str, Any] = {
        "titleChanged": base_plan.get("title") != other_plan.get("title"),
        "baseTitle": base_plan.get("title"),
        "otherTitle": other_plan.get("title"),
        "changedElements": [],
        "addedElements": [],
        "removedElements": [],
    }
    if fmt == "pptx":
        base_slides = list(base_plan.get("slides", []))
        other_slides = list(other_plan.get("slides", []))
        shared = min(len(base_slides), len(other_slides))
        for i in range(shared):
            if canonical_json(base_slides[i]) != canonical_json(other_slides[i]):
                diff["changedElements"].append(f"slide:{i + 1}")
        for i in range(shared, len(other_slides)):
            diff["addedElements"].append(f"slide:{i + 1}")
        for i in range(shared, len(base_slides)):
            diff["removedElements"].append(f"slide:{i + 1}")
    elif fmt == "html":
        base_secs = list(base_plan.get("sections", []))
        other_secs = list(other_plan.get("sections", []))
        shared = min(len(base_secs), len(other_secs))
        for i in range(shared):
            if canonical_json(base_secs[i]) != canonical_json(other_secs[i]):
                diff["changedElements"].append(f"section:{i + 1}")
        for i in range(shared, len(other_secs)):
            diff["addedElements"].append(f"section:{i + 1}")
        for i in range(shared, len(base_secs)):
            diff["removedElements"].append(f"section:{i + 1}")
    elif fmt in {"docx", "pdf"}:
        base_blks = list(base_plan.get("blocks", []))
        other_blks = list(other_plan.get("blocks", []))
        shared = min(len(base_blks), len(other_blks))
        for i in range(shared):
            if canonical_json(base_blks[i]) != canonical_json(other_blks[i]):
                diff["changedElements"].append(f"block:{i + 1}")
        for i in range(shared, len(other_blks)):
            diff["addedElements"].append(f"block:{i + 1}")
        for i in range(shared, len(base_blks)):
            diff["removedElements"].append(f"block:{i + 1}")
    elif fmt == "xlsx":
        base_map = {str(s.get("name")): s for s in base_plan.get("sheets", [])}
        other_map = {str(s.get("name")): s for s in other_plan.get("sheets", [])}
        for name, other_sheet in other_map.items():
            if name not in base_map:
                diff["addedElements"].append(f"sheet:{name}")
            elif canonical_json(base_map[name]) != canonical_json(other_sheet):
                diff["changedElements"].append(f"sheet:{name}")
        for name in base_map:
            if name not in other_map:
                diff["removedElements"].append(f"sheet:{name}")
    return diff
