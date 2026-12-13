"""Adapters bridging HTTP Fetch / Browser Snapshots into ExtractRequest and AI-01/AI-06/AI-07 Observation records."""

from __future__ import annotations

import base64
import html as html_stdlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any, Final, Literal, Protocol, cast
from urllib.parse import urlsplit, urlunsplit

from aiagent_domain import uuid7

from .contracts import (
    DEFAULT_LIMITS,
    TRUST_LEVEL_UNTRUSTED_WEB,
    ExpectedFieldSpec,
    ExtractRequest,
    ExtractResult,
    ProvenanceKind,
    QualityState,
    ResponseArtifact,
    SelectorQuery,
    WebExtractionError,
    sanitize_url,
    utc_now_iso,
    validate_sha256,
)
from .extractor import (
    _IN_STOCK_RE,
    _OUT_OF_STOCK_RE,
    _PREORDER_RE,
    _SHIPPING_KW_RE,
    _TAX_KW_RE,
    _TOTAL_KW_RE,
    _UNIT_KW_RE,
    _classify_dom_price_role,
    _eval_bounded_elements,
    _extract_json_ld_blocks,
    _extract_main_text,
    _norm_ws,
    _parse_money_text,
    _strip_non_content_nodes,
    decode_html_bytes,
    parse_html_tree,
)
from .service import OwnerPrincipal, StoredWebArtifact, WebArtifactStore, _parse_utc

if TYPE_CHECKING:
    from aiagent_automation.change_intelligence import (
        ChangeSeriesKey,
        ChangeSnapshot,
    )


def from_http_fetch_response(
    response: Any,
    *,
    artifact_id: str | None = None,
    provenance_kind: ProvenanceKind = "USER_PROVIDED",
    expected_fields: tuple[ExpectedFieldSpec, ...] = (),
    selectors: tuple[SelectorQuery, ...] = (),
    locale_hint: str | None = None,
    timezone_hint: str | None = None,
    char_budget: int = 16_384,
    token_budget: int = 4_096,
    max_claims: int = 100,
) -> ExtractRequest:
    """Build an ExtractRequest from `FetchedHttpResponse` or a serialized fetch result dict."""
    if isinstance(response, Mapping):
        raw_url = str(response.get("finalUrl") or response.get("url") or response.get("baseUrl") or "")
        status_code = int(response.get("status") or response.get("statusCode") or 200)
        content_type = str(response.get("contentType") or "text/html; charset=utf-8")
        fetched_at = str(response.get("observedAt") or response.get("fetchedAt") or utc_now_iso())
        truncated = bool(response.get("truncated", False))
        declared_sha = response.get("contentSha256") or response.get("sourceDigest")
        if isinstance(response.get("body"), (bytes, bytearray)):
            body = bytes(response["body"])
        elif isinstance(response.get("bodyB64"), str):
            body = base64.b64decode(response["bodyB64"].encode("ascii"), validate=True)
        elif isinstance(response.get("html"), str):
            body = response["html"].encode("utf-8")
        elif isinstance(response.get("text"), str):
            body = response["text"].encode("utf-8")
        else:
            raise WebExtractionError("INVALID_REQUEST", "fetch response missing body/html")
    else:
        raw_url = str(getattr(response, "final_url", ""))
        status_code = int(getattr(response, "status", 200))
        content_type = str(getattr(response, "content_type", "text/html; charset=utf-8"))
        fetched_at = str(getattr(response, "observed_at", utc_now_iso()))
        truncated = bool(getattr(response, "truncated", False))
        declared_sha = getattr(response, "content_sha256", None)
        body = bytes(getattr(response, "body", b""))

    digest = sha256(body).hexdigest()
    if declared_sha is not None and str(declared_sha) != digest:
        raise WebExtractionError("SOURCE_DIGEST_MISMATCH", "fetch response digest mismatch")

    artifact = ResponseArtifact(
        source_digest=digest,
        base_url=raw_url,
        status_code=status_code,
        content_type=content_type,
        fetched_at=fetched_at,
        content_bytes=body,
        truncated=truncated,
        artifact_id=artifact_id,
        source_kind="http_fetch",
        provenance_kind=provenance_kind,
    )
    return ExtractRequest(
        artifact=artifact,
        expected_fields=expected_fields,
        selectors=selectors,
        locale_hint=locale_hint,
        timezone_hint=timezone_hint,
        char_budget=char_budget,
        token_budget=token_budget,
        max_claims=max_claims,
    )


def from_browser_snapshot(
    snapshot: Any,
    *,
    base_url: str | None = None,
    html_bytes: bytes | None = None,
    artifact_id: str | None = None,
    provenance_kind: ProvenanceKind = "USER_PROVIDED",
    expected_fields: tuple[ExpectedFieldSpec, ...] = (),
    selectors: tuple[SelectorQuery, ...] = (),
    char_budget: int = 16_384,
    token_budget: int = 4_096,
) -> ExtractRequest:
    """Adapt a Browser `Observation` or snapshot dict into an ExtractRequest."""
    if isinstance(snapshot, Mapping):
        url = str(base_url or snapshot.get("currentUrl") or snapshot.get("baseUrl") or "fixture://browser.snapshot/")
        status_code = int(snapshot.get("statusCode") or 200)
        fetched_at = str(snapshot.get("observedAt") or snapshot.get("fetchedAt") or utc_now_iso())
        truncated = bool(snapshot.get("truncated", False))
        if html_bytes is not None:
            raw = html_bytes
        elif isinstance(snapshot.get("html"), str) and snapshot["html"].strip():
            raw = snapshot["html"].encode("utf-8")
        elif isinstance(snapshot.get("observation"), str):
            escaped = html_stdlib.escape(snapshot["observation"])
            raw = f"<html><body><pre>{escaped}</pre></body></html>".encode()
        else:
            raise WebExtractionError("INVALID_REQUEST", "browser snapshot missing html or observation")
    else:
        url = str(base_url or f"fixture://browser.session/{getattr(snapshot, 'session_id', 'unknown')}")
        status_code = 200
        fetched_at = utc_now_iso()
        truncated = bool(getattr(snapshot, "text_truncated", False))
        if html_bytes is not None:
            raw = html_bytes
        else:
            escaped = html_stdlib.escape(str(getattr(snapshot, "text", "")))
            raw = f"<html><body><pre>{escaped}</pre></body></html>".encode()

    artifact = ResponseArtifact.from_bytes(
        content_bytes=raw,
        base_url=url,
        status_code=status_code,
        content_type="text/html; charset=utf-8",
        fetched_at=fetched_at,
        truncated=truncated,
        artifact_id=artifact_id,
        source_kind="browser_snapshot",
        provenance_kind=provenance_kind,
    )
    return ExtractRequest(
        artifact=artifact,
        expected_fields=expected_fields,
        selectors=selectors,
        char_budget=char_budget,
        token_budget=token_budget,
    )


def _text_matches_excerpt(candidate_text: str, excerpt: str) -> bool:
    if not excerpt or not excerpt.strip():
        return False
    if excerpt in candidate_text:
        return True
    norm_cand = _norm_ws(html_stdlib.unescape(candidate_text))
    norm_exc = _norm_ws(html_stdlib.unescape(excerpt))
    return bool(norm_exc and norm_exc in norm_cand)


def _resolve_json_pointer(doc: Any, pointer: str) -> tuple[bool, Any]:
    if not pointer.startswith("/"):
        return False, None
    cur: Any = doc
    for raw_part in pointer.lstrip("/").split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return False, None
        elif isinstance(cur, Mapping):
            if part not in cur:
                return False, None
            cur = cur[part]
        else:
            return False, None
    return True, cur


_VOID_HTML_TAGS: frozenset[str] = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)
_STRUCTURAL_ROOT_TAGS: frozenset[str] = frozenset({"html", "head", "body"})


def _element_key(tag: str, el_id: str | None, el_cls: str | None) -> tuple[str, str, tuple[str, ...]]:
    return (
        tag.lower(),
        (el_id or "").strip(),
        tuple((el_cls or "").split()),
    )


class _HtmlSourceSpanIndexer(HTMLParser):
    """Map `(tag, id, classes)` pre-order occurrences to `[start, end)` character offsets in `decoded_text`."""

    def __init__(self, text: str) -> None:
        super().__init__(convert_charrefs=False)
        self._text = text
        self._line_starts: list[int] = [0]
        pos = 0
        while True:
            idx = text.find("\n", pos)
            if idx < 0:
                break
            self._line_starts.append(idx + 1)
            pos = idx + 1
        self._counts: dict[tuple[str, str, tuple[str, ...]], int] = {}
        self._stack: list[tuple[str, tuple[str, str, tuple[str, ...]], int, int]] = []
        self.ranges: dict[tuple[tuple[str, str, tuple[str, ...]], int], tuple[int, int]] = {}

    def _offset(self) -> int:
        lineno, col = self.getpos()
        idx = lineno - 1
        base = self._line_starts[idx] if 0 <= idx < len(self._line_starts) else len(self._text)
        return min(len(self._text), base + col)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        low = tag.lower()
        if low in _STRUCTURAL_ROOT_TAGS:
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        key = _element_key(low, attr_map.get("id"), attr_map.get("class"))
        ord_idx = self._counts.get(key, 0)
        self._counts[key] = ord_idx + 1
        start = self._offset()
        raw_start = self.get_starttag_text() or ""
        tag_end = min(len(self._text), start + len(raw_start))
        if low in _VOID_HTML_TAGS:
            self.ranges[(key, ord_idx)] = (start, tag_end)
        else:
            self._stack.append((low, key, ord_idx, start))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        low = tag.lower()
        if low in _STRUCTURAL_ROOT_TAGS:
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        key = _element_key(low, attr_map.get("id"), attr_map.get("class"))
        ord_idx = self._counts.get(key, 0)
        self._counts[key] = ord_idx + 1
        start = self._offset()
        raw_start = self.get_starttag_text() or ""
        tag_end = min(len(self._text), start + len(raw_start))
        self.ranges[(key, ord_idx)] = (start, tag_end)

    def handle_endtag(self, tag: str) -> None:
        low = tag.lower()
        if low in _STRUCTURAL_ROOT_TAGS:
            return
        pos = self._offset()
        gt = self._text.find(">", pos)
        end = min(len(self._text), gt + 1) if gt >= 0 else pos
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == low:
                for _, key, ord_idx, start in self._stack[idx:]:
                    self.ranges[(key, ord_idx)] = (start, end)
                del self._stack[idx:]
                return

    def finalize(self) -> None:
        self.feed(self._text)
        self.close()
        end_all = len(self._text)
        for _, key, ord_idx, start in self._stack:
            self.ranges[(key, ord_idx)] = (start, end_all)
        self._stack.clear()


def _index_lxml_elements(tree: Any) -> dict[int, tuple[tuple[str, str, tuple[str, ...]], int]]:
    counts: dict[tuple[str, str, tuple[str, ...]], int] = {}
    out: dict[int, tuple[tuple[str, str, tuple[str, ...]], int]] = {}
    for el in tree.iter():
        if not isinstance(getattr(el, "tag", None), str):
            continue
        low = el.tag.lower()
        if low in _STRUCTURAL_ROOT_TAGS:
            continue
        key = _element_key(low, el.get("id"), el.get("class"))
        ord_idx = counts.get(key, 0)
        counts[key] = ord_idx + 1
        out[id(el)] = (key, ord_idx)
    return out


def _visible_tree_text(node: Any) -> str:
    parts: list[str] = []

    def _walk(el: Any) -> None:
        tag = el.tag.lower() if isinstance(getattr(el, "tag", None), str) else ""
        if tag in {"script", "style", "noscript"}:
            return
        if el.text:
            parts.append(el.text)
        for child in el:
            _walk(child)
            if child.tail:
                parts.append(child.tail)

    _walk(node)
    return _norm_ws(" ".join(parts))


def resolve_locator_node_against_bytes(
    artifact: ResponseArtifact,
    locator: Mapping[str, Any] | None,
) -> tuple[bool, str, Any | None, Any | None]:
    """Resolve an Evidence locator against immutable bytes and return `(ok, located_text, matched_node, parsed_tree)`.

    Enforces:
    - non-empty excerpt and SHA-256/URL integrity,
    - exact alignment between `byteSpan` and `charSpan` in `decoded_text`,
    - positional containment of span inside the DOM element selected by `selector`,
    - rejection of ambiguous multi-match CSS/XPath/meta/JSON-LD selectors when unanchored.
    """
    actual_sha = sha256(artifact.content_bytes).hexdigest()
    if actual_sha != artifact.source_digest:
        raise WebExtractionError(
            "SOURCE_DIGEST_MISMATCH", "artifact bytes failed integrity verification", http_status=422
        )

    if not isinstance(locator, Mapping) or not locator:
        return False, "", None, None

    if locator.get("sourceDigest") is not None and str(locator["sourceDigest"]) != artifact.source_digest:
        raise WebExtractionError("SOURCE_DIGEST_MISMATCH", "locator sourceDigest mismatch", http_status=422)

    if locator.get("url"):
        cleaned = sanitize_url(str(locator["url"]), allow_fixture=True)
        if not cleaned or cleaned != artifact.base_url:
            return False, "", None, None

    decoded_text, encoding_used, _ = decode_html_bytes(
        artifact.content_bytes,
        content_type=artifact.content_type,
        declared_encoding=artifact.encoding,
    )
    excerpt = str(locator.get("excerpt") or "")
    if not excerpt.strip():
        return False, "", None, None

    matched_text: str | None = None
    span_char_bounds: tuple[int, int] | None = None

    raw_bs = locator.get("byteSpan")
    if raw_bs is not None:
        if not isinstance(raw_bs, (list, tuple)) or len(raw_bs) != 2 or any(isinstance(v, bool) for v in raw_bs):
            return False, "", None, None
        try:
            start_b, end_b = int(raw_bs[0]), int(raw_bs[1])
        except (TypeError, ValueError):
            return False, "", None, None
        if start_b < 0 or end_b <= start_b or end_b > len(artifact.content_bytes):
            return False, "", None, None
        slice_bytes = artifact.content_bytes[start_b:end_b]
        slice_text, _, _ = decode_html_bytes(
            slice_bytes,
            content_type=artifact.content_type,
            declared_encoding=encoding_used,
        )
        if not _text_matches_excerpt(slice_text, excerpt):
            return False, "", None, None
        try:
            prefix_text = artifact.content_bytes[:start_b].decode(encoding_used, errors="strict")
            slice_strict = slice_bytes.decode(encoding_used, errors="strict")
        except UnicodeDecodeError:
            return False, "", None, None
        if decoded_text[len(prefix_text) : len(prefix_text) + len(slice_strict)] != slice_strict:
            return False, "", None, None
        span_char_bounds = (len(prefix_text), len(prefix_text) + len(slice_strict))
        matched_text = slice_text

    raw_cs = locator.get("charSpan")
    if raw_cs is None and isinstance(locator.get("textRange"), Mapping):
        tr = locator["textRange"]
        if "start" in tr and "end" in tr:
            raw_cs = [tr["start"], tr["end"]]
    if raw_cs is not None:
        if not isinstance(raw_cs, (list, tuple)) or len(raw_cs) != 2 or any(isinstance(v, bool) for v in raw_cs):
            return False, "", None, None
        try:
            start_c, end_c = int(raw_cs[0]), int(raw_cs[1])
        except (TypeError, ValueError):
            return False, "", None, None
        if start_c < 0 or end_c <= start_c or end_c > len(decoded_text):
            return False, "", None, None
        slice_c = decoded_text[start_c:end_c]
        if not _text_matches_excerpt(slice_c, excerpt):
            return False, "", None, None
        if span_char_bounds is not None and span_char_bounds != (start_c, end_c):
            return False, "", None, None
        span_char_bounds = (start_c, end_c)
        matched_text = matched_text or slice_c

    kind = str(locator.get("kind") or "").strip().lower()
    selector = str(locator.get("selector") or locator.get("fragment") or "").strip()

    if selector:
        tree = parse_html_tree(decoded_text, content_type=artifact.content_type)
        if kind == "json_ld":
            if span_char_bounds is not None:
                return False, "", None, tree
            blocks, _dups = _extract_json_ld_blocks(tree, DEFAULT_LIMITS, [])
            ptr = selector
            resolved_vals: list[str] = []
            parts = ptr.lstrip("/").split("/", 1)
            explicit_block = bool(parts and parts[0].isdigit())
            if explicit_block:
                b_idx = int(parts[0])
                sub_ptr = f"/{parts[1]}" if len(parts) > 1 else "/"
                if 0 <= b_idx < len(blocks):
                    ok_p, val = _resolve_json_pointer(blocks, ptr)
                    if not ok_p:
                        ok_p, val = _resolve_json_pointer(blocks[b_idx], sub_ptr)
                    if ok_p:
                        resolved_vals.append(val if isinstance(val, str) else json.dumps(val, ensure_ascii=False))
            else:
                for blk in blocks:
                    ok_p, val = _resolve_json_pointer(blk, ptr)
                    if ok_p:
                        resolved_vals.append(val if isinstance(val, str) else json.dumps(val, ensure_ascii=False))
            str_hits = [rv for rv in resolved_vals if _text_matches_excerpt(rv, excerpt)]
            if len(str_hits) != 1:
                return False, "", None, tree
            return True, str_hits[0], None, tree

        if kind == "meta":
            if span_char_bounds is not None:
                return False, "", None, tree
            if selector == "title":
                nodes = tree.xpath("//head/title | //title")
                el_hits: list[tuple[Any, str]] = [
                    (n, "".join(n.itertext())) for n in nodes if _text_matches_excerpt("".join(n.itertext()), excerpt)
                ]
                if len(el_hits) != 1:
                    return False, "", None, tree
                return True, el_hits[0][1], el_hits[0][0], tree
            try:
                el_matches = _eval_bounded_elements(tree, "css", selector, DEFAULT_LIMITS, attribute="content")
            except WebExtractionError:
                el_matches = []
            el_hits = [(el, mt) for el, mt, _ in el_matches if _text_matches_excerpt(mt, excerpt)]
            if len(el_hits) != 1:
                return False, "", None, tree
            return True, el_hits[0][1], el_hits[0][0], tree

        if kind in ("css", "xpath", "table_cell", ""):
            eff_kind: Literal["css", "xpath"] = "xpath" if (kind == "xpath" or selector.startswith("/")) else "css"
            try:
                el_matches = _eval_bounded_elements(tree, eff_kind, selector, DEFAULT_LIMITS)
            except WebExtractionError:
                return False, "", None, tree
            el_hits = [(el, mt) for el, mt, _ in el_matches if _text_matches_excerpt(mt, excerpt)]
            if not el_hits:
                return False, "", None, tree
            if span_char_bounds is not None:
                sc_start, sc_end = span_char_bounds
                span_indexer = _HtmlSourceSpanIndexer(decoded_text)
                span_indexer.finalize()
                lxml_index = _index_lxml_elements(tree)
                contained: list[tuple[Any, str]] = []
                for el, mt in el_hits:
                    if el is None:
                        continue
                    tag_low = el.tag.lower() if isinstance(getattr(el, "tag", None), str) else ""
                    if tag_low in _STRUCTURAL_ROOT_TAGS:
                        contained.append((el, mt))
                        continue
                    k_ord = lxml_index.get(id(el))
                    if k_ord is None:
                        continue
                    el_bounds = span_indexer.ranges.get(k_ord)
                    if el_bounds is not None and el_bounds[0] <= sc_start and sc_end <= el_bounds[1]:
                        contained.append((el, mt))
                if len(contained) != 1:
                    return False, "", None, tree
                return True, contained[0][1], contained[0][0], tree
            if len(el_hits) != 1:
                return False, "", None, tree
            return True, el_hits[0][1], el_hits[0][0], tree

        return False, "", None, tree

    if matched_text is not None:
        return True, matched_text, None, None
    return False, "", None, None


def resolve_locator_against_bytes(artifact: ResponseArtifact, locator: Mapping[str, Any] | None) -> tuple[bool, str]:
    """Deterministically resolve an Evidence locator against immutable artifact bytes.

    Requires a non-empty excerpt and rejects whole-page fallbacks for selectors/spans.
    Returns `(True, matched_located_text)` only when all supplied constraints hold.
    """
    ok, txt, _, _ = resolve_locator_node_against_bytes(artifact, locator)
    return ok, txt


def verify_locator_against_bytes(artifact: ResponseArtifact, locator: Mapping[str, Any] | None) -> bool:
    """Verify an Evidence locator's digest, URL, spans, selector, and excerpt against the original bytes."""
    ok, _ = resolve_locator_against_bytes(artifact, locator)
    return ok


def _acquisition_status(result: ExtractResult) -> str:
    if result.status_code in (401, 403, 429):
        return "restricted"
    if result.status == "complete":
        return "ok"
    if result.status == "partial":
        return "incomplete"
    return "failed"


def to_observation_records(
    result: ExtractResult,
    *,
    task_id: str | None = None,
    run_id: str | None = None,
    watch_id: str | None = None,
    owner_user_id: str | None = None,
    artifact_id: str | None = None,
) -> list[dict[str, Any]]:
    """Emit AI-01 (`ObservationV1`) / AI-07 watch-compatible normalized records."""
    acq = _acquisition_status(result)
    pub_values = [
        str(f.normalized_value).strip()
        for f in result.fields
        if f.role == "published_at" and f.normalized_value and str(f.normalized_value).strip()
    ]
    published_at: str | None = None
    if pub_values:
        norm_instants: set[str] = set()
        for pv in pub_values:
            dt = _parse_utc(pv)
            norm_instants.add(dt.astimezone(UTC).isoformat() if dt is not None else pv)
        if len(norm_instants) == 1:
            published_at = pub_values[0]
    valid_until = next(
        (str(f.normalized_value) for f in result.fields if f.role == "valid_until" and f.normalized_value),
        None,
    )
    safe_url = sanitize_url(result.base_url, allow_fixture=True)
    records: list[dict[str, Any]] = []
    for f in result.fields:
        val = None if f.value_state == "unknown" else f.normalized_value
        web_locator: dict[str, Any] | None = None
        if f.locator is not None:
            text_range = (
                {"start": f.locator.char_span[0], "end": f.locator.char_span[1]}
                if f.locator.char_span is not None
                else None
            )
            web_locator = {
                "type": "web",
                "url": safe_url,
                "fragment": f.locator.selector,
                "textRange": text_range,
                "kind": f.locator.kind,
                "selector": f.locator.selector,
                "byteSpan": list(f.locator.byte_span) if f.locator.byte_span is not None else None,
                "excerpt": f.raw_excerpt,
                "sourceDigest": f.source_digest,
            }
        records.append(
            {
                "schemaVersion": "1.0",
                "observationId": uuid7(),
                "taskId": task_id,
                "runId": run_id,
                "watchId": watch_id,
                "ownerUserId": owner_user_id,
                "sourceArtifactId": artifact_id,
                "sourceDigest": result.source_digest,
                "acquisition": acq,
                "fetchedAt": result.fetched_at,
                "observedAt": result.extracted_at,
                "publishedAt": published_at,
                "validUntil": valid_until,
                "sourceUrlSanitized": safe_url,
                "fieldKey": f.field_key,
                "role": f.role,
                "valueState": f.value_state,
                "value": val,
                "currency": f.currency,
                "unit": f.unit,
                "condition": f.condition,
                "sourceLayer": f.source_layer,
                "extractorName": result.parser_name,
                "extractorVersion": result.parser_version,
                "provenanceKind": result.provenance_kind,
                "verifiedLocator": f.verified,
                "verifiedAcquisition": result.provenance_kind in ("SERVER_FETCH", "SERVER_BROWSER"),
                "verified": bool(f.verified and result.provenance_kind in ("SERVER_FETCH", "SERVER_BROWSER")),
                "unknownReason": f.unknown_reason,
                "locator": web_locator,
                "untrustedData": True,
            }
        )
    return records


CANONICAL_EVIDENCE_STORAGE_OWNER: Final[Literal["CAMP-G"]] = "CAMP-G"
PARALLEL_EVIDENCE_STORE_FORBIDDEN: Final[Literal[True]] = True


def canonical_evidence_reference(artifact_id: str, content_hash: str) -> str:
    """Build an immutable CAMP-G Evidence pointer bound to `artifact_id` + SHA-256 `content_hash`."""
    if not isinstance(artifact_id, str) or not artifact_id.strip():
        raise WebExtractionError("INVALID_REQUEST", "artifact_id is required for canonical evidence reference")
    digest = validate_sha256(content_hash, "content_hash")
    return f"evidence:wex:{artifact_id.strip()}:{digest[:16]}"


@dataclass(frozen=True, slots=True)
class EvidenceProjection:
    """Immutable CAMP-G Canonical Evidence Boundary projection (zero duplicate Evidence Store tables).

    `web_extraction` MUST NOT create or maintain a parallel Evidence Store table; it emits
    read-only `EvidenceProjection` values and canonical `evidence_reference` pointers bound
    cryptographically to `artifact_id` + SHA-256 `content_hash` for CAMP-G ingestion.
    """

    evidence_reference: str
    artifact_id: str
    content_hash: str
    source_url: str
    retrieved_at: str
    extraction_method: str
    quality_state: QualityState
    provenance_kind: ProvenanceKind
    verified_acquisition: bool
    field_citations: tuple[dict[str, Any], ...]
    prompt_injection_signals: tuple[str, ...] = ()
    trust_level: Literal["UNTRUSTED_WEB_CONTENT"] = TRUST_LEVEL_UNTRUSTED_WEB
    executable_instructions: Literal[False] = False
    canonical_store_owner: Literal["CAMP-G"] = CANONICAL_EVIDENCE_STORAGE_OWNER
    duplicate_store_forbidden: Literal[True] = PARALLEL_EVIDENCE_STORE_FORBIDDEN

    def __post_init__(self) -> None:
        validate_sha256(self.content_hash, "content_hash")
        expected_ref = canonical_evidence_reference(self.artifact_id, self.content_hash)
        if self.evidence_reference != expected_ref:
            raise WebExtractionError(
                "SOURCE_DIGEST_MISMATCH",
                "evidence_reference is not bound to artifact_id and content_hash",
                http_status=422,
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidenceReference": self.evidence_reference,
            "artifactId": self.artifact_id,
            "contentHash": self.content_hash,
            "sourceUrl": self.source_url,
            "retrievedAt": self.retrieved_at,
            "extractionMethod": self.extraction_method,
            "qualityState": self.quality_state,
            "provenanceKind": self.provenance_kind,
            "verifiedAcquisition": self.verified_acquisition,
            "trustLevel": self.trust_level,
            "executableInstructions": self.executable_instructions,
            "promptInjectionSignals": list(self.prompt_injection_signals),
            "fieldCitations": [dict(c) for c in self.field_citations],
            "canonicalStoreOwner": self.canonical_store_owner,
            "duplicateStoreForbidden": self.duplicate_store_forbidden,
        }


def to_evidence_records(
    result: ExtractResult,
    *,
    artifact_id: str | None = None,
) -> list[dict[str, Any]]:
    """Project verified/unverified extracted fields into grounded Evidence citation entries."""
    verified_acq = result.provenance_kind in ("SERVER_FETCH", "SERVER_BROWSER")
    ev_ref = (
        canonical_evidence_reference(artifact_id, result.source_digest) if artifact_id else result.evidence_reference
    )
    out: list[dict[str, Any]] = []
    for f in result.fields:
        eff_verified = bool(f.verified and verified_acq)
        out.append(
            {
                "artifactId": artifact_id,
                "evidenceReference": ev_ref,
                "fieldKey": f.field_key,
                "role": f.role,
                "valueState": f.value_state,
                "normalizedValue": None if f.value_state == "unknown" else f.normalized_value,
                "currency": f.currency,
                "unit": f.unit,
                "condition": f.condition,
                "sourceLayer": f.source_layer,
                "rawExcerpt": f.raw_excerpt,
                "sourceDigest": f.source_digest,
                "baseUrl": result.base_url,
                "fetchedAt": result.fetched_at,
                "provenanceKind": result.provenance_kind,
                "verifiedLocator": f.verified,
                "verifiedAcquisition": verified_acq,
                "verified": eff_verified,
                "verification": (
                    "verified" if eff_verified else ("locator_only_unverified_source" if f.verified else "unverified")
                ),
                "unknownReason": f.unknown_reason,
                "locator": f.locator.to_dict() if f.locator is not None else None,
                "untrustedData": True,
                "trustLevel": TRUST_LEVEL_UNTRUSTED_WEB,
                "executableInstructions": False,
            }
        )
    return out


def project_to_camp_g_evidence(
    result: ExtractResult,
    *,
    artifact_id: str,
    extraction_method: str | None = None,
) -> EvidenceProjection:
    """Emit an immutable CAMP-G EvidenceProjection bound to `artifact_id` + SHA-256 `content_hash`."""
    ev_ref = canonical_evidence_reference(artifact_id, result.source_digest)
    citations = tuple(to_evidence_records(result, artifact_id=artifact_id))
    return EvidenceProjection(
        evidence_reference=ev_ref,
        artifact_id=artifact_id,
        content_hash=result.source_digest,
        source_url=result.base_url,
        retrieved_at=result.fetched_at,
        extraction_method=extraction_method or result.extraction_method,
        quality_state=result.effective_quality_state,
        provenance_kind=result.provenance_kind,
        verified_acquisition=result.provenance_kind in ("SERVER_FETCH", "SERVER_BROWSER"),
        field_citations=citations,
        prompt_injection_signals=result.prompt_injection_signals,
    )


class CanonicalObservationPort(Protocol):
    """Port contract converting DB-verified WEX artifacts + ExtractResult into AI-07 ChangeSnapshots."""

    def to_canonical_observation_snapshot(
        self,
        *,
        extract_result: ExtractResult,
        owner: OwnerPrincipal,
        watch_id: str,
        watch_definition_revision: int,
        series_key: ChangeSeriesKey,
        stored_artifact: StoredWebArtifact | None = None,
        store: WebArtifactStore | None = None,
        artifact_id: str | None = None,
        snapshot_id: str | None = None,
        observation_id: str | None = None,
        require_verified_server_artifact: bool = False,
        now: datetime | None = None,
    ) -> ChangeSnapshot: ...


_PUBLISHED_META_KEYS: frozenset[str] = frozenset(
    {
        "article:published_time",
        "og:published_time",
        "pubdate",
        "publishdate",
        "publish_date",
        "published_time",
        "datepublished",
        "dc.date.issued",
        "dcterms.issued",
        "parsely-pub-date",
        "citation_publication_date",
    }
)
_PUBLISHED_JSON_LD_KEYS: frozenset[str] = frozenset({"datePublished", "publishedAt"})
_PUBLISHED_TIME_CUE_RE = re.compile(
    r"(?i)(?:datepublished|published[\s_-]*(?:at|time|date)?|pubdate|publish[\s_-]*(?:date|time)|"
    r"公開日|公開日時|掲載日|投稿日|発行日)"
)
_NON_PUBLISHED_TIME_RE = re.compile(
    r"(?i)(?:datecreated|created[\s_-]*(?:at|time|date)?|release[\s_-]*date|"
    r"updated|modified|datemodified|last[\s_-]*mod|valid[\s_-]*(?:until|from|through)|"
    r"expir|fetched|retrieved|extracted|作成日|発売日|更新|最終更新|変更日|有効期限|取得日)"
)


def _verify_published_at_semantics(
    field_key: str,
    locator: Mapping[str, Any],
    matched_node: Any | None,
    located_text: str,
) -> bool:
    """Ensure a verified `published_at` locator actually denotes publication time (not `updated_at`/modified/expiry)."""
    if _NON_PUBLISHED_TIME_RE.search(field_key):
        return False
    kind = str(locator.get("kind") or "").strip().lower()
    selector = str(locator.get("selector") or locator.get("fragment") or "").strip()
    if kind == "meta":
        if matched_node is None or str(getattr(matched_node, "tag", "") or "").lower() != "meta":
            return False
        meta_key = str(
            matched_node.get("property") or matched_node.get("name") or matched_node.get("itemprop") or ""
        ).strip()
        low_key = meta_key.lower()
        return low_key in _PUBLISHED_META_KEYS and not bool(_NON_PUBLISHED_TIME_RE.search(low_key))
    if kind == "json_ld":
        leaf = selector.rstrip("/").rsplit("/", 1)[-1]
        return leaf in _PUBLISHED_JSON_LD_KEYS and not bool(_NON_PUBLISHED_TIME_RE.search(leaf))
    if matched_node is None:
        return False
    node_attrs = " ".join(
        str(matched_node.get(attr) or "")
        for attr in ("class", "id", "itemprop", "data-role", "property", "name", "aria-label")
    )
    sem_ctx = f"{node_attrs} {located_text}".strip()
    if _NON_PUBLISHED_TIME_RE.search(sem_ctx):
        return False
    return bool(_PUBLISHED_TIME_CUE_RE.search(sem_ctx))


def _http_redacted_url(raw_url: str) -> str | None:
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https"):
        return None
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, ""))


def to_canonical_observation_snapshot(
    *,
    extract_result: ExtractResult,
    owner: OwnerPrincipal,
    watch_id: str,
    watch_definition_revision: int,
    series_key: ChangeSeriesKey,
    stored_artifact: StoredWebArtifact | None = None,
    store: WebArtifactStore | None = None,
    artifact_id: str | None = None,
    snapshot_id: str | None = None,
    observation_id: str | None = None,
    require_verified_server_artifact: bool = False,
    now: datetime | None = None,
) -> ChangeSnapshot:
    """Convert a DB/store-verified WEX artifact + ExtractResult into a canonical AI-07 ChangeSnapshot.

    `provenance="SERVER_OBSERVATION"` is emitted ONLY when the resolved immutable artifact in DB/store
    has `provenance_kind` in (`SERVER_FETCH`, `SERVER_BROWSER`), is unrevoked, unexpired, and its SHA-256
    bytes match `extract_result.source_digest`. Caller strings on `ExtractResult` cannot forge it.
    """
    from aiagent_automation.change_intelligence import (
        ArticleValue,
        ChangeSnapshot,
        ChangeValidationError,
        FieldObservation,
        ObservationProvenance,
        SnapshotStatus,
        StockValue,
        TaxMode,
        ValidityPeriodValue,
        normalize_stock_availability,
        parse_money_value,
        parse_utc_iso,
    )

    if store is not None:
        target_aid = artifact_id or (stored_artifact.artifact_id if stored_artifact is not None else None)
        if not target_aid:
            raise WebExtractionError("INVALID_REQUEST", "artifact_id is required when store is supplied")
        resolved = store.get(owner, target_aid)
    else:
        if not isinstance(stored_artifact, StoredWebArtifact):
            raise WebExtractionError(
                "UNVERIFIED_ACQUISITION",
                "stored_artifact must be a StoredWebArtifact resolved from store",
                http_status=403,
            )
        if stored_artifact.owner != owner:
            raise WebExtractionError("NOT_FOUND", "artifact not found", http_status=404)
        if stored_artifact.revoked_at is not None:
            raise WebExtractionError("ARTIFACT_REVOKED", "artifact has been revoked", http_status=410)
        if stored_artifact.expires_at is not None:
            exp_dt = _parse_utc(stored_artifact.expires_at)
            ref_now = now or datetime.now(UTC)
            if exp_dt is not None and exp_dt <= ref_now:
                raise WebExtractionError("ARTIFACT_EXPIRED", "artifact has expired", http_status=410)
        resolved = stored_artifact

    actual_sha = sha256(resolved.artifact.content_bytes).hexdigest()
    if actual_sha != resolved.artifact.source_digest or resolved.artifact.source_digest != extract_result.source_digest:
        raise WebExtractionError("SOURCE_DIGEST_MISMATCH", "artifact bytes do not match ExtractResult", http_status=422)

    is_server_acq = resolved.artifact.provenance_kind in ("SERVER_FETCH", "SERVER_BROWSER")
    if require_verified_server_artifact and not is_server_acq:
        raise WebExtractionError(
            "UNVERIFIED_ACQUISITION",
            "SERVER_OBSERVATION requires SERVER_FETCH or SERVER_BROWSER artifact",
            http_status=403,
        )
    provenance: ObservationProvenance = "SERVER_OBSERVATION" if is_server_acq else "USER_PROVIDED"

    fields: list[FieldObservation] = []
    seen_paths: set[str] = set()
    price_roles = ("total_price", "item_price", "unit_price")
    decoded_html, _, _ = decode_html_bytes(
        resolved.artifact.content_bytes,
        content_type=resolved.artifact.content_type,
        declared_encoding=resolved.artifact.encoding,
    )
    parsed_tree = parse_html_tree(decoded_html, content_type=resolved.artifact.content_type)
    clean_article_tree = _strip_non_content_nodes(parsed_tree)
    canonical_main_raw, _ = _extract_main_text(clean_article_tree, DEFAULT_LIMITS.max_text_chars)
    canonical_main_stored = _norm_ws(canonical_main_raw[:1024])
    canonical_titles = {
        _norm_ws("".join(n.itertext()))
        for n in parsed_tree.xpath("//head/title | //title | //h1")
        if _norm_ws("".join(n.itertext()))
    }
    verified_published_candidates: list[datetime] = []
    published_at_ambiguous = False

    for f in extract_result.fields:
        loc_verified = False
        located_text = ""
        matched_node: Any | None = None
        loc_dict: dict[str, Any] = {}
        if f.locator is not None:
            loc_dict = f.locator.to_dict()
            loc_dict["url"] = resolved.artifact.base_url
            loc_verified, located_text, matched_node, _ = resolve_locator_node_against_bytes(
                resolved.artifact, loc_dict
            )
            loc_verified = loc_verified and f.verified
        src_locator = f"{f.locator.kind}:{f.locator.selector}" if f.locator is not None else "unknown"
        conf: Literal["verified_extraction", "estimated", "unknown"] = (
            "verified_extraction" if (loc_verified and is_server_acq) else "estimated"
        )

        if f.role in price_roles:
            fpath = "price.current" if "price.current" not in seen_paths else f"price.{f.field_key}"
            if f.value_state == "unknown" or f.normalized_value is None or not f.currency:
                fields.append(
                    FieldObservation(
                        field_path=fpath,
                        kind="price",
                        value=None,
                        status="missing",
                        source_locator=src_locator,
                        confidence="unknown",
                    )
                )
                seen_paths.add(fpath)
                continue
            value_matches_bytes = False
            replayed_tax_mode: TaxMode = "unknown"
            if loc_verified and located_text:
                p_dec, p_cur, p_cond, _ = _parse_money_text(located_text)
                if p_dec is not None and p_cur is not None and p_cur.upper() == f.currency.upper():
                    try:
                        value_matches_bytes = Decimal(p_dec) == Decimal(str(f.normalized_value))
                    except Exception:
                        value_matches_bytes = False
                if (f.condition == "tax_included" and p_cond != "tax_included") or (
                    f.condition == "tax_excluded" and p_cond != "tax_excluded"
                ):
                    value_matches_bytes = False
                if matched_node is not None:
                    replayed_role = _classify_dom_price_role(matched_node, located_text)
                elif _SHIPPING_KW_RE.search(located_text):
                    replayed_role = "shipping_fee"
                elif _TAX_KW_RE.search(located_text):
                    replayed_role = "tax"
                elif _UNIT_KW_RE.search(located_text):
                    replayed_role = "unit_price"
                elif _TOTAL_KW_RE.search(located_text):
                    replayed_role = "total_price"
                else:
                    replayed_role = "item_price"
                if replayed_role != f.role:
                    value_matches_bytes = False
                if p_cond == "tax_included":
                    replayed_tax_mode = "included"
                elif p_cond == "tax_excluded":
                    replayed_tax_mode = "excluded"
            if not value_matches_bytes:
                loc_verified = False
                conf = "unknown"
            tax_mode: TaxMode = (
                "included"
                if f.condition == "tax_included"
                else ("excluded" if f.condition == "tax_excluded" else replayed_tax_mode)
            )
            try:
                money = parse_money_value(str(f.normalized_value), f.currency, tax_mode=tax_mode)
                fields.append(
                    FieldObservation(
                        field_path=fpath,
                        kind="price",
                        value=money if loc_verified else None,
                        status="valid" if loc_verified else "ambiguous",
                        source_locator=src_locator,
                        confidence=conf if loc_verified else "unknown",
                    )
                )
            except ChangeValidationError:
                fields.append(
                    FieldObservation(
                        field_path=fpath,
                        kind="price",
                        value=None,
                        status="ambiguous",
                        source_locator=src_locator,
                        confidence="unknown",
                    )
                )
            seen_paths.add(fpath)
        elif f.role == "stock" and "stock.availability" not in seen_paths:
            if f.value_state == "unknown" or f.normalized_value is None:
                fields.append(
                    FieldObservation(
                        field_path="stock.availability",
                        kind="stock",
                        value=StockValue(availability="unknown"),
                        status="valid",
                        source_locator=src_locator,
                        confidence="unknown",
                    )
                )
            else:
                try:
                    avail = normalize_stock_availability(str(f.normalized_value))
                except ChangeValidationError:
                    avail = "unknown"
                replayed_avail: str = "unknown"
                if loc_verified and located_text:
                    low_compact = located_text.lower().replace("_", "").replace("-", "").replace(" ", "")
                    has_out = bool(_OUT_OF_STOCK_RE.search(located_text) or "outofstock" in low_compact)
                    has_in = bool(_IN_STOCK_RE.search(located_text) or ("instock" in low_compact and not has_out))
                    has_pre = bool(_PREORDER_RE.search(located_text) or "preorder" in low_compact)
                    if has_out and has_in:
                        replayed_avail = "unknown"
                    elif has_out:
                        replayed_avail = "out_of_stock"
                    elif has_in:
                        replayed_avail = "in_stock"
                    elif has_pre:
                        replayed_avail = "preorder"
                eff_ok = loc_verified and avail != "unknown" and replayed_avail == avail
                fields.append(
                    FieldObservation(
                        field_path="stock.availability",
                        kind="stock",
                        value=StockValue(availability=avail if eff_ok else "unknown"),
                        status="valid" if eff_ok else "ambiguous",
                        source_locator=src_locator,
                        confidence=conf if eff_ok else "unknown",
                    )
                )
            seen_paths.add("stock.availability")
        elif f.role in ("sku", "model") and f"identifier.{f.role}" not in seen_paths and f.normalized_value:
            val_ok = loc_verified and _text_matches_excerpt(located_text, str(f.normalized_value))
            fields.append(
                FieldObservation(
                    field_path=f"identifier.{f.role}",
                    kind="identifier",
                    value=str(f.normalized_value) if val_ok else "",
                    status="valid" if val_ok else "ambiguous",
                    source_locator=src_locator,
                    confidence=conf if val_ok else "unknown",
                )
            )
            seen_paths.add(f"identifier.{f.role}")
        elif f.role == "valid_until" and "validity.period" not in seen_paths and f.normalized_value:
            try:
                vu = parse_utc_iso(str(f.normalized_value), field_name="valid_until")
                val_ok = loc_verified and _text_matches_excerpt(located_text, str(f.normalized_value))
                fields.append(
                    FieldObservation(
                        field_path="validity.period",
                        kind="validity_period",
                        value=ValidityPeriodValue(valid_until=vu),
                        status="valid" if val_ok else "ambiguous",
                        source_locator=src_locator,
                        confidence=conf if val_ok else "unknown",
                    )
                )
                seen_paths.add("validity.period")
            except ChangeValidationError:
                pass

        elif (
            f.role == "published_at"
            and f.normalized_value
            and is_server_acq
            and loc_verified
            and _text_matches_excerpt(located_text, str(f.normalized_value))
            and _verify_published_at_semantics(f.field_key, loc_dict, matched_node, located_text)
        ):
            try:
                parsed_pub = parse_utc_iso(str(f.normalized_value), field_name="published_at").astimezone(UTC)
            except ChangeValidationError:
                published_at_ambiguous = True
            else:
                verified_published_candidates.append(parsed_pub)

    if (extract_result.title or extract_result.main_text) and "article.main" not in seen_paths:
        main_stored = _norm_ws(extract_result.main_text[:1024])
        title_snippet = _norm_ws(extract_result.title or "")
        body_matched = bool(
            (main_stored or title_snippet)
            and (not main_stored or (canonical_main_stored != "" and main_stored == canonical_main_stored))
            and (not title_snippet or title_snippet in canonical_titles)
        )
        article_conf: Literal["verified_extraction", "estimated", "unknown"] = (
            "verified_extraction" if (is_server_acq and body_matched) else "unknown"
        )
        fields.append(
            FieldObservation(
                field_path="article.main",
                kind="article",
                value=(
                    ArticleValue(title=title_snippet, normalized_text=main_stored)
                    if body_matched
                    else ArticleValue(title="", normalized_text="")
                ),
                status="valid" if body_matched else "ambiguous",
                source_locator="dom:main",
                confidence=article_conf,
            )
        )

    sc = resolved.artifact.status_code
    has_valid = any(fld.status == "valid" for fld in fields)
    snap_status: SnapshotStatus
    if sc in (401, 403):
        snap_status = "unauthorized"
    elif sc == 304:
        snap_status = "not_modified"
    elif sc in (404, 429) or sc >= 500 or extract_result.status == "unavailable":
        snap_status = "unavailable"
    elif extract_result.status == "failed" or not has_valid:
        snap_status = "extraction_failed"
    else:
        snap_status = "ok"

    retrieved_dt = parse_utc_iso(resolved.artifact.fetched_at, field_name="fetched_at")
    observed_dt = (
        retrieved_dt if is_server_acq else parse_utc_iso(extract_result.extracted_at, field_name="extracted_at")
    )
    source_dt: datetime | None = None
    if not published_at_ambiguous and verified_published_candidates:
        distinct_instants = {dt.astimezone(UTC) for dt in verified_published_candidates}
        if len(distinct_instants) == 1:
            source_dt = next(iter(distinct_instants))

    return ChangeSnapshot(
        snapshot_id=snapshot_id or uuid7(),
        observation_id=observation_id or uuid7(),
        watch_id=watch_id,
        watch_definition_revision=watch_definition_revision,
        series_key=series_key,
        status=snap_status,
        retrieved_at=retrieved_dt,
        observed_at=observed_dt if snap_status == "ok" else None,
        source_at=source_dt,
        evidence_ref=f"wex:{resolved.artifact_id}:{resolved.artifact.source_digest[:16]}",
        source_url_redacted=_http_redacted_url(resolved.artifact.base_url),
        raw_html_sha256=resolved.artifact.source_digest,
        fields=tuple(fields),
        error_code=None if snap_status == "ok" else f"WEX_{snap_status.upper()}",
        provenance=provenance,
    )


def persist_web_extraction_to_canonical_evidence(
    db: Any,
    *,
    tenant_id: str,
    owner_id: str,
    workspace_id: str,
    artifact_id: str,
    result: ExtractResult | Mapping[str, Any],
    source_url: str | None = None,
    task_id: str | None = None,
    run_id: str | None = None,
    goal_revision: int | None = None,
    claim_key: str | None = None,
    extraction_method: str | None = None,
    observation_type: str = "text_span",
    valid_until: str | None = None,
    retention_until: str | None = None,
    conn: Any = None,
) -> tuple[Any, Any]:
    """Atomically persist a web extraction result into CAMP-G CanonicalEvidenceStore (single TX).

    Enforces untrusted-web guardrails:
    - verification_status is ALWAYS 'unverified' (untrusted web content is never unconditionally promoted).
    - provenance_json records trust_level='untrusted_web', unverified_web_content=True,
      prompt_injection_guarded=True, source_url, goal_revision, evidence_reference, and extraction_method.
    - source_artifact_kind='web_extraction' and observation_type validated against CanonicalObservationV1.
    """
    from aiagent_core.evidence import (
        OBSERVATION_TYPES,
        CanonicalEvidenceStore,
        CanonicalEvidenceV1,
        CanonicalObservationV1,
        EvidenceAuthorityScope,
    )

    if observation_type not in OBSERVATION_TYPES:
        raise ValueError(
            f"unsupported observation_type: {observation_type!r}; expected one of {sorted(OBSERVATION_TYPES)}"
        )

    store = db if isinstance(db, CanonicalEvidenceStore) else CanonicalEvidenceStore(db=db)

    if isinstance(result, ExtractResult):
        raw_url = source_url or result.base_url
        content_hash = result.source_digest
        parser_version = (
            f"{result.parser_name}/{result.parser_version}" if result.parser_name else result.parser_version
        )
        eff_method = extraction_method or result.extraction_method or "html_extract"
        title = result.title or ""
        main_text = result.main_text or ""
        fetched_at = result.fetched_at
        extracted_at = result.extracted_at
        injection_signals = tuple(result.prompt_injection_signals)
        quality_flags = tuple(
            dict.fromkeys(
                [
                    str(result.effective_quality_state),
                    *(str(w) for w in result.warnings),
                    *(f"prompt_injection:{s}" for s in injection_signals),
                ]
            )
        )
        fields_payload = [f.to_dict() for f in result.fields]
        primary_locator = next(
            (f.locator.to_dict() for f in result.fields if f.locator is not None),
            None,
        )
        provenance_kind = result.provenance_kind
    elif isinstance(result, Mapping):
        raw_url = source_url or str(result.get("sourceUrl") or result.get("baseUrl") or result.get("url") or "")
        raw_hash = (
            str(result.get("sourceDigest") or result.get("contentHash") or result.get("sha256") or "").strip().lower()
        )
        title = str(result.get("title") or "")
        main_text = str(result.get("mainText") or result.get("main_text") or result.get("text") or "")
        if len(raw_hash) == 64 and all(ch in "0123456789abcdef" for ch in raw_hash):
            content_hash = raw_hash
        else:
            canonical_blob = json.dumps(dict(result), sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")
            content_hash = sha256(canonical_blob).hexdigest()
        parser_version = str(result.get("parserVersion") or result.get("parser_version") or "web_extraction/1.0")
        eff_method = str(
            extraction_method or result.get("extractionMethod") or result.get("extraction_method") or "html_extract"
        )
        fetched_at = str(result.get("fetchedAt") or result.get("fetched_at") or utc_now_iso())
        extracted_at = str(result.get("extractedAt") or result.get("extracted_at") or utc_now_iso())
        raw_signals = result.get("promptInjectionSignals") or result.get("prompt_injection_signals") or ()
        injection_signals = tuple(str(s) for s in raw_signals) if isinstance(raw_signals, (list, tuple)) else ()
        raw_warnings = result.get("warnings") or ()
        quality_flags = tuple(
            dict.fromkeys(
                [
                    str(result.get("qualityState") or result.get("quality_state") or "complete"),
                    *(str(w) for w in raw_warnings if isinstance(raw_warnings, (list, tuple))),
                    *(f"prompt_injection:{s}" for s in injection_signals),
                ]
            )
        )
        raw_fields = result.get("fields")
        fields_payload = [dict(f) for f in raw_fields if isinstance(f, Mapping)] if isinstance(raw_fields, list) else []
        primary_locator = next(
            (dict(f["locator"]) for f in fields_payload if isinstance(f.get("locator"), Mapping)),
            None,
        )
        raw_pk = str(result.get("provenanceKind") or result.get("provenance_kind") or "USER_PROVIDED")
        provenance_kind = (
            cast(Literal["SERVER_FETCH", "SERVER_BROWSER", "USER_PROVIDED"], raw_pk)
            if raw_pk in ("SERVER_FETCH", "SERVER_BROWSER", "USER_PROVIDED")
            else "USER_PROVIDED"
        )
    else:
        raise WebExtractionError("INVALID_REQUEST", f"unsupported web extraction result type: {type(result).__name__}")

    safe_url = sanitize_url(raw_url, allow_fixture=True) if raw_url else ""
    if not safe_url:
        safe_url = "fixture://web_extraction/unknown"

    content_hash = validate_sha256(content_hash, "content_hash")
    ev_ref = canonical_evidence_reference(artifact_id, content_hash)
    now_iso = utc_now_iso()

    locator_json: dict[str, Any] = {
        "type": "web",
        "url": safe_url,
        "sourceDigest": content_hash,
    }
    if primary_locator is not None:
        if primary_locator.get("selector"):
            locator_json["selector"] = str(primary_locator["selector"])
        if primary_locator.get("kind"):
            locator_json["kind"] = str(primary_locator["kind"])
        if primary_locator.get("charSpan") is not None:
            locator_json["charSpan"] = primary_locator["charSpan"]
        if primary_locator.get("byteSpan") is not None:
            locator_json["byteSpan"] = primary_locator["byteSpan"]

    provenance_json: dict[str, Any] = {
        "trust_level": "untrusted_web",
        "unverified_web_content": True,
        "prompt_injection_guarded": True,
        "source_url": safe_url,
        "goal_revision": goal_revision,
        "evidence_reference": ev_ref,
        "extraction_method": eff_method,
        "provenance_kind": provenance_kind,
        "prompt_injection_signals": list(injection_signals),
    }

    summary_parts = [part.strip() for part in (title, main_text[:500]) if part and part.strip()]
    claim_summary = " — ".join(summary_parts)[:1000] if summary_parts else f"Web extraction from {safe_url}"
    eff_claim_key = (claim_key or f"web_extraction:{artifact_id}")[:256]

    obs_id = f"obs_{uuid7()}"
    ev_id = f"evd_{uuid7()}"
    obs = CanonicalObservationV1(
        observation_id=obs_id,
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        source_artifact_id=artifact_id,
        source_artifact_kind="web_extraction",
        content_hash=content_hash,
        parser_version=parser_version[:128] or "web_extraction/1.0",
        observation_type=observation_type,
        payload_json={
            "title": title,
            "mainText": main_text,
            "fields": fields_payload,
            "sourceUrl": safe_url,
            "evidenceReference": ev_ref,
        },
        locator_json=locator_json,
        confidence=0.5,
        quality_flags_json=quality_flags,
        provenance_json=provenance_json,
        observed_at=extracted_at or now_iso,
        fetched_at=fetched_at,
        valid_until=valid_until,
        retention_until=retention_until,
        access_authority="owner_private",
        created_at=now_iso,
        task_id=task_id,
        run_id=run_id,
    )
    ev = CanonicalEvidenceV1(
        evidence_id=ev_id,
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        observation_id=obs_id,
        source_artifact_id=artifact_id,
        claim_key=eff_claim_key,
        claim_summary=claim_summary,
        normalized_value_json={
            "sourceUrl": safe_url,
            "title": title,
            "fields": fields_payload,
            "evidenceReference": ev_ref,
        },
        verification_status="unverified",
        confidence=0.5,
        provenance_json=provenance_json,
        observed_at=extracted_at or now_iso,
        valid_until=valid_until,
        retention_until=retention_until,
        access_authority="owner_private",
        created_at=now_iso,
        task_id=task_id,
        run_id=run_id,
    )
    authority = EvidenceAuthorityScope(
        tenant_id=tenant_id,
        owner_id=owner_id,
        workspace_id=workspace_id,
        source_artifact_id=artifact_id,
        task_id=task_id,
        run_id=run_id,
        caller_role="web_extraction",
    )
    saved_obs, saved_evs = store.project_observation_and_evidence(
        obs,
        (ev,),
        authority=authority,
        conn=conn,
    )
    return saved_obs, saved_evs[0]
