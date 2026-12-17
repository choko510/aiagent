"""Adapter hooks for AI-06 extraction output & AI-01 entity mapping (without hard coupling).

Provides:
- EntityMappingAdapter protocol + DefaultEntityMappingAdapter
- ExtractionAdapter protocol + DefaultExtractionAdapter (safe bounded HTML/JSON parser
  that strips ad/timestamp/session/CSRF noise and never triggers purely on raw HTML diff)
- adapt_ai06_extraction() hook for AI-06 multimodal/structured extraction payloads
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from html.parser import HTMLParser
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit, urlunsplit

from .change_intelligence import (
    MAX_FIELDS_PER_SNAPSHOT,
    ArticleValue,
    ChangePolicy,
    ChangeSeriesKey,
    ChangeSnapshot,
    ChangeValidationError,
    FieldObservation,
    ObservationProvenance,
    SnapshotStatus,
    StockValue,
    StructuredAttributesValue,
    TaxMode,
    ValidityPeriodValue,
    normalize_article_text,
    normalize_stock_availability,
    parse_money_value,
    parse_utc_iso,
)

MAX_HTML_BYTES = 2 * 1024 * 1024  # 2 MiB decompressed cap
MAX_FIELD_BYTES = 16 * 1024
MAX_DOM_ELEMENTS = 5000

_SENSITIVE_QUERY_KEYS = frozenset(
    {"token", "access_token", "auth", "key", "api_key", "apikey", "secret", "session", "sid", "sig", "signature"}
)
_NOISE_TAG_NAMES = frozenset({"script", "style", "noscript", "aside"})
_NOISE_ATTR_TOKENS = ("ad-", "ads", "banner", "promo-clock", "timestamp", "clock", "session", "csrf", "nonce")
_PRICE_RE = re.compile(r"(?:¥|￥|\$|€|£)?\s*([0-9][0-9,]*(?:\.[0-9]+)?)")


def redact_source_url(raw_url: str | None) -> str | None:
    """Strip userinfo and sensitive query params from source URLs before storing/rendering."""
    if not raw_url:
        return None
    try:
        parts = urlsplit(raw_url.strip())
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    netloc = parts.hostname.lower()
    if parts.port is not None:
        default = 443 if parts.scheme.lower() == "https" else 80
        if parts.port != default:
            netloc = f"{netloc}:{parts.port}"
    safe_pairs: list[str] = []
    if parts.query:
        for segment in parts.query.split("&"):
            if "=" in segment:
                k, v = segment.split("=", 1)
                if k.lower() in _SENSITIVE_QUERY_KEYS:
                    safe_pairs.append(f"{k}=REDACTED")
                else:
                    safe_pairs.append(f"{k}={v}")
            elif segment:
                safe_pairs.append(segment)
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", "&".join(safe_pairs), ""))


@dataclass(frozen=True, slots=True)
class EntityMappingResolution:
    entity_id: str | None
    mapping_revision: str | None
    canonical_identity_key: str | None = None
    confidence: Literal["confirmed", "unresolved", "not_applicable"] = "not_applicable"

    def to_series_ref(self) -> str:
        eid = self.entity_id or "unmapped"
        rev = self.mapping_revision or "0"
        return f"{eid}:{rev}"


class EntityMappingAdapter(Protocol):
    def resolve(
        self,
        *,
        tenant_id: str,
        target_id: str,
        raw_attributes: Mapping[str, Any] | None = None,
    ) -> EntityMappingResolution: ...


class DefaultEntityMappingAdapter:
    """Deterministic pass-through adapter when AI-01 entity resolution is not wired."""

    def resolve(
        self,
        *,
        tenant_id: str,
        target_id: str,
        raw_attributes: Mapping[str, Any] | None = None,
    ) -> EntityMappingResolution:
        del tenant_id
        attrs = raw_attributes or {}
        entity_id = str(attrs["entityId"]).strip() if attrs.get("entityId") else None
        mapping_rev = str(attrs["mappingRevision"]).strip() if attrs.get("mappingRevision") else None
        if entity_id and mapping_rev:
            return EntityMappingResolution(
                entity_id=entity_id,
                mapping_revision=mapping_rev,
                canonical_identity_key=f"{entity_id}:{mapping_rev}",
                confidence="confirmed",
            )
        return EntityMappingResolution(entity_id=None, mapping_revision=None, canonical_identity_key=target_id)


class ExtractionAdapter(Protocol):
    def extract(
        self,
        *,
        snapshot_id: str,
        observation_id: str,
        watch_id: str,
        watch_definition_revision: int,
        series_key: ChangeSeriesKey,
        raw_payload: str | bytes,
        content_type: str,
        retrieved_at: datetime,
        source_url: str | None = None,
        source_at: datetime | None = None,
        evidence_ref: str | None = None,
        etag_hash: str | None = None,
        fetch_status: SnapshotStatus = "ok",
        error_code: str | None = None,
        max_freshness_seconds: int = 3600,
        restore_incarnation: int = 1,
    ) -> ChangeSnapshot: ...


class _SafeHtmlCollector(HTMLParser):
    """Linear-time bounded HTML text & attribute collector that isolates noise elements."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.dom_count = 0
        self.noise_stack: list[tuple[str, str]] = []
        self.noise_fields: list[str] = []
        self.title_parts: list[str] = []
        self.in_title = False
        self.body_parts: list[str] = []
        self.data_fields: dict[str, str] = {}
        self.active_field: str | None = None
        self.active_field_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.dom_count += 1
        if self.dom_count > MAX_DOM_ELEMENTS:
            raise ChangeValidationError("DOM_ELEMENT_LIMIT_EXCEEDED")
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        cls_id = f"{attr_map.get('class', '')} {attr_map.get('id', '')} {attr_map.get('data-testid', '')}".lower()
        is_noise = (
            tag_l in _NOISE_TAG_NAMES
            or attr_map.get("data-ad") is not None
            or attr_map.get("data-noise") is not None
            or any(tok in cls_id for tok in _NOISE_ATTR_TOKENS)
        )
        if is_noise:
            label = attr_map.get("id") or attr_map.get("class") or tag_l
            self.noise_stack.append((tag_l, f"dom:{label[:48]}"))
            if f"dom:{label[:48]}" not in self.noise_fields:
                self.noise_fields.append(f"dom:{label[:48]}")
            return
        if tag_l == "title" and not self.noise_stack:
            self.in_title = True
        field_key = attr_map.get("data-change-field") or attr_map.get("itemprop")
        if field_key and not self.noise_stack:
            self.active_field = field_key.strip()[:64]
            self.active_field_parts = []
        if tag_l == "meta" and not self.noise_stack:
            name = (attr_map.get("name") or attr_map.get("property") or "").strip().lower()
            if name in ("csrf-token", "nonce", "session-id"):
                self.noise_fields.append(f"meta:{name}")
            elif name in ("price", "product:price:amount", "release:tag"):
                content = attr_map.get("content", "").strip()
                if content:
                    self.data_fields[name] = content[:MAX_FIELD_BYTES]

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if self.noise_stack:
            if self.noise_stack[-1][0] == tag_l:
                self.noise_stack.pop()
            return
        if tag_l == "title":
            self.in_title = False
        if self.active_field is not None:
            val = " ".join(self.active_field_parts).strip()
            if val:
                self.data_fields[self.active_field] = val[:MAX_FIELD_BYTES]
            self.active_field = None
            self.active_field_parts = []

    def handle_data(self, data: str) -> None:
        if self.noise_stack:
            return
        text = data.strip()
        if not text:
            return
        if self.in_title:
            self.title_parts.append(text)
        if self.active_field is not None:
            self.active_field_parts.append(text)
        self.body_parts.append(text)


class DefaultExtractionAdapter:
    """Bounded deterministic HTML / JSON / text extractor for Change Intelligence."""

    def extract(
        self,
        *,
        snapshot_id: str,
        observation_id: str,
        watch_id: str,
        watch_definition_revision: int,
        series_key: ChangeSeriesKey,
        raw_payload: str | bytes,
        content_type: str,
        retrieved_at: datetime,
        source_url: str | None = None,
        source_at: datetime | None = None,
        evidence_ref: str | None = None,
        etag_hash: str | None = None,
        fetch_status: SnapshotStatus = "ok",
        error_code: str | None = None,
        max_freshness_seconds: int = 3600,
        restore_incarnation: int = 1,
    ) -> ChangeSnapshot:
        raw_bytes = raw_payload.encode("utf-8") if isinstance(raw_payload, str) else raw_payload
        raw_sha = hashlib.sha256(raw_bytes).hexdigest() if raw_bytes else None
        safe_url = redact_source_url(source_url)

        if fetch_status != "ok":
            return ChangeSnapshot(
                snapshot_id=snapshot_id,
                observation_id=observation_id,
                watch_id=watch_id,
                watch_definition_revision=watch_definition_revision,
                series_key=series_key,
                status=fetch_status,
                retrieved_at=retrieved_at,
                observed_at=None,
                source_at=source_at,
                evidence_ref=evidence_ref,
                source_url_redacted=safe_url,
                etag_hash=etag_hash,
                raw_html_sha256=raw_sha,
                fields=(),
                error_code=error_code or f"FETCH_{fetch_status.upper()}",
                max_freshness_seconds=max_freshness_seconds,
                restore_incarnation=restore_incarnation,
            )

        if len(raw_bytes) > MAX_HTML_BYTES:
            return ChangeSnapshot(
                snapshot_id=snapshot_id,
                observation_id=observation_id,
                watch_id=watch_id,
                watch_definition_revision=watch_definition_revision,
                series_key=series_key,
                status="extraction_failed",
                retrieved_at=retrieved_at,
                observed_at=None,
                source_at=source_at,
                evidence_ref=evidence_ref,
                source_url_redacted=safe_url,
                etag_hash=etag_hash,
                raw_html_sha256=raw_sha,
                fields=(),
                error_code="PAYLOAD_TOO_LARGE",
                max_freshness_seconds=max_freshness_seconds,
                restore_incarnation=restore_incarnation,
            )

        text = raw_bytes.decode("utf-8", errors="replace")
        ctype = content_type.split(";", 1)[0].strip().lower()
        fields: list[FieldObservation] = []
        noise_fields: list[str] = []

        try:
            if ctype == "application/json":
                doc = json.loads(text)
                if not isinstance(doc, dict):
                    raise ChangeValidationError("JSON_OBJECT_REQUIRED")
                fields, noise_fields = self._extract_from_json(doc, series_key)
            elif ctype in ("text/html", "application/xhtml+xml"):
                fields, noise_fields = self._extract_from_html(text, series_key)
            else:
                norm = normalize_article_text(text)
                if norm:
                    fields.append(
                        FieldObservation(
                            field_path="article.main",
                            kind="article",
                            value=ArticleValue(title="", normalized_text=norm),
                            status="valid",
                            source_locator="text:body",
                            confidence="verified_extraction",
                        )
                    )
        except ChangeValidationError as exc:
            return ChangeSnapshot(
                snapshot_id=snapshot_id,
                observation_id=observation_id,
                watch_id=watch_id,
                watch_definition_revision=watch_definition_revision,
                series_key=series_key,
                status="extraction_failed",
                retrieved_at=retrieved_at,
                observed_at=None,
                source_at=source_at,
                evidence_ref=evidence_ref,
                source_url_redacted=safe_url,
                etag_hash=etag_hash,
                raw_html_sha256=raw_sha,
                fields=(),
                noise_fields=tuple(noise_fields),
                error_code=exc.code,
                max_freshness_seconds=max_freshness_seconds,
                restore_incarnation=restore_incarnation,
            )
        except ValueError:
            return ChangeSnapshot(
                snapshot_id=snapshot_id,
                observation_id=observation_id,
                watch_id=watch_id,
                watch_definition_revision=watch_definition_revision,
                series_key=series_key,
                status="extraction_failed",
                retrieved_at=retrieved_at,
                observed_at=None,
                source_at=source_at,
                evidence_ref=evidence_ref,
                source_url_redacted=safe_url,
                etag_hash=etag_hash,
                raw_html_sha256=raw_sha,
                fields=(),
                error_code="PARSE_ERROR",
                max_freshness_seconds=max_freshness_seconds,
                restore_incarnation=restore_incarnation,
            )

        status: SnapshotStatus = "ok" if fields else "extraction_failed"
        return ChangeSnapshot(
            snapshot_id=snapshot_id,
            observation_id=observation_id,
            watch_id=watch_id,
            watch_definition_revision=watch_definition_revision,
            series_key=series_key,
            status=status,
            retrieved_at=retrieved_at,
            observed_at=retrieved_at if status == "ok" else None,
            source_at=source_at,
            evidence_ref=evidence_ref,
            source_url_redacted=safe_url,
            etag_hash=etag_hash,
            raw_html_sha256=raw_sha,
            fields=tuple(fields[:MAX_FIELDS_PER_SNAPSHOT]),
            noise_fields=tuple(noise_fields),
            error_code=None if status == "ok" else "NO_EXTRACTED_FIELDS",
            max_freshness_seconds=max_freshness_seconds,
            restore_incarnation=restore_incarnation,
        )

    def _extract_from_json(
        self, doc: Mapping[str, Any], series_key: ChangeSeriesKey
    ) -> tuple[list[FieldObservation], list[str]]:
        fields: list[FieldObservation] = []
        noise: list[str] = []
        for noise_k in ("timestamp", "generatedAt", "csrfToken", "nonce", "sessionId", "adBanner"):
            if noise_k in doc:
                noise.append(f"json:{noise_k}")

        if "price" in doc and doc["price"] is not None:
            raw_p = doc["price"]
            if isinstance(raw_p, dict):
                curr = str(raw_p.get("currency") or series_key.currency).upper()
                tax_mode: TaxMode = raw_p.get("taxMode", "included")
                amount = raw_p.get("minorUnits", raw_p.get("amount"))
                if amount is None:
                    raise ChangeValidationError("MISSING_PRICE_AMOUNT")
                money = parse_money_value(amount, curr, tax_mode=tax_mode)
            else:
                curr = str(doc.get("currency") or series_key.currency).upper()
                tax_mode = doc.get("taxMode", "included")
                money = parse_money_value(raw_p, curr, tax_mode=tax_mode)
            fields.append(
                FieldObservation(
                    field_path="price.current",
                    kind="price",
                    value=money,
                    status="valid",
                    source_locator="json:$.price",
                )
            )
        if "stock" in doc and doc["stock"] is not None:
            raw_s = doc["stock"]
            if isinstance(raw_s, dict):
                avail = normalize_stock_availability(str(raw_s.get("availability", "unknown")))
                qty = raw_s.get("quantity")
                sv = StockValue(availability=avail, quantity=int(qty) if qty is not None else None)
            else:
                sv = StockValue(availability=normalize_stock_availability(str(raw_s)))
            fields.append(
                FieldObservation(
                    field_path="stock.availability",
                    kind="stock",
                    value=sv,
                    status="valid",
                    source_locator="json:$.stock",
                )
            )
        if "validity" in doc and isinstance(doc["validity"], dict):
            val = doc["validity"]
            vf = parse_utc_iso(str(val["validFrom"]), field_name="validFrom") if val.get("validFrom") else None
            vu = parse_utc_iso(str(val["validUntil"]), field_name="validUntil") if val.get("validUntil") else None
            fields.append(
                FieldObservation(
                    field_path="campaign.validity",
                    kind="validity_period",
                    value=ValidityPeriodValue(
                        valid_from=vf,
                        valid_until=vu,
                        label=str(val["label"]) if val.get("label") is not None else None,
                    ),
                    status="valid",
                    source_locator="json:$.validity",
                )
            )
        if "article" in doc and isinstance(doc["article"], dict):
            art = doc["article"]
            fields.append(
                FieldObservation(
                    field_path="article.main",
                    kind="article",
                    value=ArticleValue(
                        title=str(art.get("title", "")),
                        normalized_text=str(art.get("text", art.get("body", ""))),
                        identifier=str(art["identifier"]) if art.get("identifier") is not None else None,
                    ),
                    status="valid",
                    source_locator="json:$.article",
                )
            )
        if "identifier" in doc and doc["identifier"] is not None:
            fields.append(
                FieldObservation(
                    field_path="release.identifier",
                    kind="identifier",
                    value=str(doc["identifier"]).strip(),
                    status="valid",
                    source_locator="json:$.identifier",
                )
            )
        if "attributes" in doc and isinstance(doc["attributes"], dict):
            fields.append(
                FieldObservation(
                    field_path="terms.attributes",
                    kind="attributes",
                    value=StructuredAttributesValue(attributes=doc["attributes"]),
                    status="valid",
                    source_locator="json:$.attributes",
                )
            )
        return fields, noise

    def _extract_from_html(self, html: str, series_key: ChangeSeriesKey) -> tuple[list[FieldObservation], list[str]]:
        parser = _SafeHtmlCollector()
        parser.feed(html)
        parser.close()
        fields: list[FieldObservation] = []

        price_text = parser.data_fields.get("price") or parser.data_fields.get("product:price:amount")
        if price_text is not None:
            m = _PRICE_RE.search(price_text)
            if not m:
                raise ChangeValidationError("UNPARSEABLE_HTML_PRICE")
            curr = series_key.currency if series_key.currency != "NONE" else "JPY"
            money = parse_money_value(m.group(1), curr, tax_mode="included")
            fields.append(
                FieldObservation(
                    field_path="price.current",
                    kind="price",
                    value=money,
                    status="valid",
                    source_locator="html:[data-change-field=price]",
                    noise_suppressed=tuple(parser.noise_fields),
                )
            )

        stock_text = parser.data_fields.get("stock")
        if stock_text is not None:
            fields.append(
                FieldObservation(
                    field_path="stock.availability",
                    kind="stock",
                    value=StockValue(availability=normalize_stock_availability(stock_text)),
                    status="valid",
                    source_locator="html:[data-change-field=stock]",
                )
            )

        release_text = parser.data_fields.get("identifier") or parser.data_fields.get("release:tag")
        if release_text is not None:
            fields.append(
                FieldObservation(
                    field_path="release.identifier",
                    kind="identifier",
                    value=release_text.strip(),
                    status="valid",
                    source_locator="html:[data-change-field=identifier]",
                )
            )

        title = " ".join(parser.title_parts).strip()
        body = " ".join(parser.body_parts).strip()
        norm_title = normalize_article_text(title)
        norm_body = normalize_article_text(body)
        if norm_title or norm_body:
            fields.append(
                FieldObservation(
                    field_path="article.main",
                    kind="article",
                    value=ArticleValue(title=norm_title, normalized_text=norm_body, identifier=release_text),
                    status="valid",
                    source_locator="html:body",
                    noise_suppressed=tuple(parser.noise_fields),
                )
            )
        return fields, parser.noise_fields


def adapt_ai06_extraction(
    *,
    snapshot_id: str,
    observation_id: str,
    watch_id: str,
    watch_definition_revision: int,
    series_key: ChangeSeriesKey,
    retrieved_at: datetime,
    ai06_outcome: Mapping[str, Any],
    ai06_citations: Sequence[Mapping[str, Any]] = (),
    evidence_ref: str | None = None,
    source_at: datetime | None = None,
) -> ChangeSnapshot:
    """Plug-in adapter for AI-06 multimodal/structured extraction outputs without hard dependency.

    Maps AI-06 `candidates` / `citations` into typed `FieldObservation` entries. Unverified
    or conditional candidates with unknown tax/currency remain `ambiguous` (fail closed).
    """
    candidates = ai06_outcome.get("candidates") or []
    fields: list[FieldObservation] = []
    if isinstance(candidates, Sequence):
        for idx, cand in enumerate(candidates):
            if not isinstance(cand, Mapping):
                continue
            field_key = str(cand.get("fieldKey") or f"ai06.field_{idx}")
            verification = str(cand.get("verification") or "unknown")
            conditions = tuple(str(c) for c in (cand.get("conditions") or ()))
            raw_val = cand.get("value")
            locator = "ai06:candidate"
            if idx < len(ai06_citations) and isinstance(ai06_citations[idx], Mapping):
                loc = ai06_citations[idx].get("locator")
                if isinstance(loc, Mapping):
                    locator = f"ai06:{loc.get('kind', 'doc')}:{loc.get('row', loc.get('page', idx))}"

            if field_key in ("amount", "price", "price.current") and raw_val is not None:
                curr = str(cand.get("currency") or series_key.currency).upper()
                tax_mode: TaxMode = "unknown" if "tax:unknown" in conditions else "included"
                try:
                    money = parse_money_value(raw_val, curr, tax_mode=tax_mode)
                    status: Literal["valid", "ambiguous"] = "valid" if tax_mode != "unknown" else "ambiguous"
                    fields.append(
                        FieldObservation(
                            field_path="price.current",
                            kind="price",
                            value=money,
                            status=status,
                            source_locator=locator,
                            confidence="verified_extraction" if verification == "anchored" else "estimated",
                        )
                    )
                except ChangeValidationError:
                    fields.append(
                        FieldObservation(
                            field_path="price.current",
                            kind="price",
                            value=None,
                            status="ambiguous",
                            source_locator=locator,
                            confidence="unknown",
                        )
                    )
            elif raw_val is not None:
                fields.append(
                    FieldObservation(
                        field_path=field_key,
                        kind="article",
                        value=ArticleValue(title=field_key, normalized_text=str(raw_val)),
                        status="valid" if verification == "anchored" else "ambiguous",
                        source_locator=locator,
                        confidence="verified_extraction" if verification == "anchored" else "estimated",
                    )
                )

    has_valid = any(f.status == "valid" for f in fields)
    return ChangeSnapshot(
        snapshot_id=snapshot_id,
        observation_id=observation_id,
        watch_id=watch_id,
        watch_definition_revision=watch_definition_revision,
        series_key=series_key,
        status="ok" if has_valid else "extraction_failed",
        retrieved_at=retrieved_at,
        observed_at=retrieved_at if has_valid else None,
        source_at=source_at,
        evidence_ref=evidence_ref,
        fields=tuple(fields),
        error_code=None if has_valid else "AI06_NO_VALID_CANDIDATES",
    )


class ObservationProjectionPort(Protocol):
    """Port projecting WEX/MMI/AI-05 canonical observation payloads into (ChangeSnapshot, ChangePolicy)."""

    def project_observation(
        self,
        *,
        watch_id: str,
        watch_definition_revision: int,
        tenant_id: str,
        owner_user_id: str,
        payload: Mapping[str, Any],
        default_now: datetime,
        provenance: ObservationProvenance = "SERVER_OBSERVATION",
        series_defaults: Mapping[str, Any] | None = None,
    ) -> tuple[ChangeSnapshot, ChangePolicy]: ...


_WEX_ACQ_TO_STATUS: dict[str, SnapshotStatus] = {
    "ok": "ok",
    "succeeded": "ok",
    "not_modified": "not_modified",
    "unavailable": "unavailable",
    "failed": "unavailable",
    "network_error": "unavailable",
    "timeout": "unavailable",
    "rate_limited": "unavailable",
    "unauthorized": "unauthorized",
    "auth_required": "unauthorized",
    "access_denied": "unauthorized",
    "stale": "stale",
    "expired": "stale",
    "extraction_failed": "extraction_failed",
    "parse_error": "extraction_failed",
    "unknown": "extraction_failed",
}


class DefaultObservationProjectionAdapter:
    """Default ObservationProjectionPort supporting WEX records, MMI candidates, AI-05 hooks, and raw payloads."""

    def project_observation(
        self,
        *,
        watch_id: str,
        watch_definition_revision: int,
        tenant_id: str,
        owner_user_id: str,
        payload: Mapping[str, Any],
        default_now: datetime,
        provenance: ObservationProvenance = "SERVER_OBSERVATION",
        series_defaults: Mapping[str, Any] | None = None,
    ) -> tuple[ChangeSnapshot, ChangePolicy]:
        from .change_store import build_snapshot_from_dict

        # AI-05 integration hook: if an upstream canonical snapshot provider is attached, delegate cleanly.
        canonical_fn = getattr(payload, "to_canonical_observation_snapshot", None)
        if callable(canonical_fn):
            projected = canonical_fn(
                watch_id=watch_id,
                watch_definition_revision=watch_definition_revision,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                default_now=default_now,
                provenance=provenance,
            )
            if isinstance(projected, tuple) and len(projected) == 2:
                return projected
            if isinstance(projected, Mapping):
                payload = projected

        merged: dict[str, Any] = dict(series_defaults or {})
        merged.update(dict(payload))

        policy_raw = merged.get("policy")
        policy = ChangePolicy.from_wire(policy_raw) if isinstance(policy_raw, dict) else ChangePolicy()

        # 0. Direct verified WEX ExtractResult + Artifact Store canonical snapshot (AI-04/05 -> AI-06)
        if (
            provenance == "SERVER_OBSERVATION"
            and merged.get("wexExtractResult") is not None
            and (merged.get("wexStoredArtifact") is not None or merged.get("wexStore") is not None)
        ):
            from aiagent_web_extraction.adapters import to_canonical_observation_snapshot
            from aiagent_web_extraction.service import OwnerPrincipal

            series_key = self._series_key_from_dict(
                merged, watch_id=watch_id, tenant_id=tenant_id, owner_user_id=owner_user_id
            )
            snap = to_canonical_observation_snapshot(
                extract_result=merged["wexExtractResult"],
                owner=OwnerPrincipal(
                    tenant_id=tenant_id,
                    owner_user_id=owner_user_id,
                    workspace_id=str(merged.get("workspaceId") or f"ws:{tenant_id}"),
                ),
                watch_id=watch_id,
                watch_definition_revision=watch_definition_revision,
                series_key=series_key,
                stored_artifact=merged.get("wexStoredArtifact"),
                store=merged.get("wexStore"),
                artifact_id=str(merged["wexArtifactId"])
                if merged.get("wexArtifactId")
                else (str(merged["artifactId"]) if merged.get("artifactId") else None),
                snapshot_id=str(merged["snapshotId"]) if merged.get("snapshotId") else None,
                observation_id=str(merged["observationId"]) if merged.get("observationId") else None,
                require_verified_server_artifact=(
                    provenance == "SERVER_OBSERVATION" and merged.get("provenanceKind") != "USER_PROVIDED"
                ),
                now=default_now,
            )
            return snap, policy

        # 1. WEX observationRecords projection (from aiagent_web_extraction.adapters.to_observation_records)
        wex_records: list[Mapping[str, Any]] | None = None
        if isinstance(merged.get("observationRecords"), list):
            wex_records = [r for r in merged["observationRecords"] if isinstance(r, Mapping)]
        elif "acquisition" in merged and ("fieldKey" in merged or "valueState" in merged):
            wex_records = [merged]

        if wex_records is not None:
            return self._project_wex_records(
                wex_records,
                merged=merged,
                policy=policy,
                watch_id=watch_id,
                watch_definition_revision=watch_definition_revision,
                tenant_id=tenant_id,
                owner_user_id=owner_user_id,
                default_now=default_now,
                provenance=provenance,
            )

        # 2. MMI / AI-06 candidates projection
        if isinstance(merged.get("ai06Outcome"), Mapping) or isinstance(merged.get("candidates"), Sequence):
            ai06_outcome = merged["ai06Outcome"] if isinstance(merged.get("ai06Outcome"), Mapping) else merged
            series_key = self._series_key_from_dict(
                merged, watch_id=watch_id, tenant_id=tenant_id, owner_user_id=owner_user_id
            )
            snap_id = str(merged.get("snapshotId") or merged.get("observationId") or f"snap-{watch_id}")
            obs_id = str(merged.get("observationId") or snap_id)
            ret_at = (
                parse_utc_iso(str(merged["retrievedAt"]), field_name="retrievedAt")
                if merged.get("retrievedAt")
                else default_now
            )
            src_at = parse_utc_iso(str(merged["sourceAt"]), field_name="sourceAt") if merged.get("sourceAt") else None
            raw_cites = merged.get("ai06Citations") or merged.get("citations") or ()
            cites = [c for c in raw_cites if isinstance(c, Mapping)] if isinstance(raw_cites, Sequence) else ()
            snap = adapt_ai06_extraction(
                snapshot_id=snap_id,
                observation_id=obs_id,
                watch_id=watch_id,
                watch_definition_revision=watch_definition_revision,
                series_key=series_key,
                retrieved_at=ret_at,
                ai06_outcome=ai06_outcome,
                ai06_citations=cites,
                evidence_ref=str(merged["evidenceRef"]) if merged.get("evidenceRef") else None,
                source_at=src_at,
            )
            eff_prov: ObservationProvenance = (
                "USER_PROVIDED" if merged.get("provenanceKind") == "USER_PROVIDED" else provenance
            )
            snap = ChangeSnapshot(**{**snap.__dict__, "provenance": eff_prov})
            return snap, policy

        # 3. Default ChangeSnapshot / rawPayload projection
        eff_prov_default: ObservationProvenance = (
            "USER_PROVIDED" if merged.get("provenanceKind") == "USER_PROVIDED" else provenance
        )
        return build_snapshot_from_dict(
            watch_id=watch_id,
            watch_definition_revision=watch_definition_revision,
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            body=merged,
            default_now=default_now,
            provenance=eff_prov_default,
        )

    def _series_key_from_dict(
        self,
        data: Mapping[str, Any],
        *,
        watch_id: str,
        tenant_id: str,
        owner_user_id: str,
    ) -> ChangeSeriesKey:
        entity_res = DefaultEntityMappingAdapter().resolve(
            tenant_id=tenant_id,
            target_id=str(data.get("targetId") or f"watch:{watch_id}"),
            raw_attributes={"entityId": data.get("entityId"), "mappingRevision": data.get("mappingRevision")},
        )
        return ChangeSeriesKey(
            tenant_id=tenant_id,
            owner_user_id=owner_user_id,
            target_id=str(data.get("targetId") or f"watch:{watch_id}").strip(),
            entity_mapping_ref=str(data.get("entityMappingRef") or entity_res.to_series_ref()).strip(),
            locale=str(data.get("locale") or "ja-JP").strip(),
            region=str(data.get("region") or "JP").strip(),
            session_profile=str(data.get("sessionProfile") or "anonymous").strip(),
            condition=str(data.get("condition") or "default").strip(),
            currency=str(data.get("currency") or "JPY").strip().upper(),
            extractor_revision=str(data.get("extractorRevision") or "v1").strip(),
        )

    def _project_wex_records(
        self,
        records: list[Mapping[str, Any]],
        *,
        merged: Mapping[str, Any],
        policy: ChangePolicy,
        watch_id: str,
        watch_definition_revision: int,
        tenant_id: str,
        owner_user_id: str,
        default_now: datetime,
        provenance: ObservationProvenance,
    ) -> tuple[ChangeSnapshot, ChangePolicy]:
        first = records[0] if records else {}
        prov_kind = str(merged.get("provenanceKind") or first.get("provenanceKind") or "")
        eff_prov: ObservationProvenance = "USER_PROVIDED" if prov_kind == "USER_PROVIDED" else provenance

        raw_acq = str(merged.get("acquisition") or first.get("acquisition") or "unknown").strip().lower()
        acq_status = _WEX_ACQ_TO_STATUS.get(raw_acq, "extraction_failed")
        snap_id = str(merged.get("snapshotId") or first.get("observationId") or f"wex-{watch_id}").strip()
        obs_id = str(merged.get("observationId") or first.get("observationId") or snap_id).strip()
        raw_ret = merged.get("fetchedAt") or first.get("fetchedAt") or merged.get("retrievedAt")
        retrieved_at = parse_utc_iso(str(raw_ret), field_name="retrievedAt") if raw_ret else default_now
        raw_obs = merged.get("observedAt") or first.get("observedAt")
        observed_at = parse_utc_iso(str(raw_obs), field_name="observedAt") if raw_obs else retrieved_at
        raw_src = merged.get("publishedAt") or first.get("publishedAt") or merged.get("sourceAt")
        source_at = parse_utc_iso(str(raw_src), field_name="sourceAt") if raw_src else None
        if source_at is None and eff_prov == "SERVER_OBSERVATION":
            pub_candidates: list[datetime] = []
            for rec in records:
                if (
                    str(rec.get("role") or "").strip().lower() == "published_at"
                    and str(rec.get("valueState") or "").strip().lower() in ("ok", "valid")
                    and rec.get("value") is not None
                    and bool(rec.get("verifiedLocator", False))
                    and bool(rec.get("verifiedAcquisition", False))
                ):
                    try:
                        pub_candidates.append(parse_utc_iso(str(rec["value"]), field_name="published_at"))
                    except ChangeValidationError:
                        pass
            distinct_pubs = {dt.isoformat() for dt in pub_candidates}
            if len(distinct_pubs) == 1:
                source_at = pub_candidates[0]
        source_url = redact_source_url(
            str(merged.get("sourceUrlSanitized") or first.get("sourceUrlSanitized") or merged.get("sourceUrl") or "")
        )
        evidence_ref = (
            str(
                merged.get("evidenceRef") or first.get("sourceArtifactId") or merged.get("sourceArtifactId") or ""
            ).strip()
            or None
        )

        series_data = dict(merged)
        if not series_data.get("currency") and first.get("currency"):
            series_data["currency"] = first["currency"]
        if not series_data.get("condition") and first.get("condition"):
            series_data["condition"] = first["condition"]
        if not series_data.get("extractorRevision") and first.get("extractorVersion"):
            series_data["extractorRevision"] = first["extractorVersion"]
        series_key = self._series_key_from_dict(
            series_data, watch_id=watch_id, tenant_id=tenant_id, owner_user_id=owner_user_id
        )

        if acq_status != "ok":
            return (
                ChangeSnapshot(
                    snapshot_id=snap_id,
                    observation_id=obs_id,
                    watch_id=watch_id,
                    watch_definition_revision=watch_definition_revision,
                    series_key=series_key,
                    status=acq_status,
                    retrieved_at=retrieved_at,
                    observed_at=None,
                    source_at=source_at,
                    evidence_ref=evidence_ref,
                    source_url_redacted=source_url,
                    fields=(),
                    error_code=str(merged.get("errorCode") or first.get("unknownReason") or f"WEX_{raw_acq.upper()}"),
                    max_freshness_seconds=policy.max_freshness_seconds,
                    provenance=eff_prov,
                ),
                policy,
            )

        fields: list[FieldObservation] = []
        err_reason: str | None = None
        for rec in records[:MAX_FIELDS_PER_SNAPSHOT]:
            role = str(rec.get("role") or "").strip().lower()
            field_key = str(rec.get("fieldKey") or role or "field").strip()
            value_state = str(rec.get("valueState") or "unknown").strip().lower()
            raw_val = rec.get("value")
            loc_obj = rec.get("locator")
            locator = (
                str(loc_obj.get("selector") or loc_obj.get("fragment") or "wex:field")
                if isinstance(loc_obj, Mapping)
                else "wex:field"
            )
            verified = bool(rec.get("verifiedLocator", False)) and bool(rec.get("verifiedAcquisition", False))
            conf: Literal["verified_extraction", "estimated", "unknown"] = (
                "verified_extraction" if verified else "estimated"
            )
            if value_state not in ("ok", "valid") or raw_val is None:
                err_reason = err_reason or str(rec.get("unknownReason") or "WEX_FIELD_UNKNOWN")
                continue
            if role in ("price", "amount", "total_price", "item_price", "unit_price") or field_key.startswith("price"):
                curr = str(rec.get("currency") or series_key.currency).upper()
                cond_raw = str(rec.get("condition") or "").strip().lower()
                raw_tm = rec.get("taxMode")
                if raw_tm in ("included", "excluded", "unknown"):
                    tax_mode: TaxMode = raw_tm
                elif cond_raw == "tax_excluded":
                    tax_mode = "excluded"
                elif cond_raw == "tax_unknown":
                    tax_mode = "unknown"
                else:
                    tax_mode = "included"
                p_role = (
                    role
                    if role in ("total_price", "item_price", "unit_price")
                    else (str(rec["priceRole"]).strip() if rec.get("priceRole") else None)
                )
                raw_qty = rec.get("quantity")
                qty = int(raw_qty) if isinstance(raw_qty, int) and not isinstance(raw_qty, bool) else None
                try:
                    money = parse_money_value(raw_val, curr, tax_mode=tax_mode, price_role=p_role, quantity=qty)
                    fields.append(
                        FieldObservation(
                            field_path="price.current"
                            if field_key in ("price", "amount", "total_price", "item_price", "unit_price")
                            else field_key,
                            kind="price",
                            value=money,
                            status="valid",
                            source_locator=locator,
                            confidence=conf,
                        )
                    )
                except ChangeValidationError as exc:
                    err_reason = err_reason or exc.code
            elif role in ("stock", "availability") or field_key.startswith("stock"):
                fields.append(
                    FieldObservation(
                        field_path="stock.availability" if field_key == "stock" else field_key,
                        kind="stock",
                        value=StockValue(availability=normalize_stock_availability(str(raw_val))),
                        status="valid",
                        source_locator=locator,
                        confidence=conf,
                    )
                )
            elif role in ("valid_until", "published_at") or field_key.startswith("campaign."):
                try:
                    dt = parse_utc_iso(str(raw_val), field_name=field_key)
                except ChangeValidationError:
                    err_reason = err_reason or "INVALID_VALIDITY_INSTANT"
                    continue
                fields.append(
                    FieldObservation(
                        field_path=field_key if "." in field_key else "campaign.validity",
                        kind="validity_period",
                        value=ValidityPeriodValue(
                            valid_until=dt if role == "valid_until" else None,
                            valid_from=dt if role == "published_at" else None,
                        ),
                        status="valid",
                        source_locator=locator,
                        confidence=conf,
                    )
                )
            elif role == "identifier" or field_key.startswith("release."):
                fields.append(
                    FieldObservation(
                        field_path=field_key if "." in field_key else "release.identifier",
                        kind="identifier",
                        value=str(raw_val).strip(),
                        status="valid",
                        source_locator=locator,
                        confidence=conf,
                    )
                )
            else:
                norm = normalize_article_text(str(raw_val))
                if norm:
                    fields.append(
                        FieldObservation(
                            field_path=field_key if "." in field_key else f"article.{field_key}",
                            kind="article",
                            value=ArticleValue(title=field_key, normalized_text=norm),
                            status="valid",
                            source_locator=locator,
                            confidence=conf,
                        )
                    )

        final_status: SnapshotStatus = "ok" if fields else "extraction_failed"
        return (
            ChangeSnapshot(
                snapshot_id=snap_id,
                observation_id=obs_id,
                watch_id=watch_id,
                watch_definition_revision=watch_definition_revision,
                series_key=series_key,
                status=final_status,
                retrieved_at=retrieved_at,
                observed_at=observed_at if final_status == "ok" else None,
                source_at=source_at,
                evidence_ref=evidence_ref,
                source_url_redacted=source_url,
                fields=tuple(fields),
                error_code=None if final_status == "ok" else (err_reason or "NO_VALID_OBSERVATION_FIELDS"),
                max_freshness_seconds=policy.max_freshness_seconds,
                provenance=eff_prov,
            ),
            policy,
        )
