"""Provider Adapters and Declared Static Manifests for AI-05 Connector Framework.

Adapters included:
1. GenericHttpsJsonAdapter (`https_json`) - declarative read-only JSON + cursor/page extractor.
2. GitHubPublicReadonlyAdapter (`github_public`) - read-only repo/releases/issues metadata (distinct from `dev_github_pr`).
3. GoogleDriveReadonlyAdapter (`google_drive`) - declared OAuth2 readonly manifest; fails closed when uncredentialed.
4. GoogleGmailReadonlyAdapter (`google_gmail`) - declared OAuth2 readonly manifest + disabled write op; fails closed when uncredentialed.
5. AmazonKeepaReadonlyAdapter (`amazon_keepa`) - declared API-key manifest preserving negative sentinels as missing (never 0).
6. XResearchReadonlyAdapter (`x_research`) - declared manifest with compliance gate (`tos_approved=False` until operator attests) + OAuth2.
7. HotelResearchReadonlyAdapter (`hotel_research`) - declared Amadeus v3 hotel-offers readonly manifest preserving occupancy/fee completeness.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .amazon_creators_provider import (
    AMAZON_CREATORS_ADAPTER_KIND,
    AMAZON_CREATORS_MANIFEST,
    AmazonCreatorsAdapter,
)
from .buyback_provider import (
    BUYBACK_ADAPTER_KIND,
    BUYBACK_JP_MANIFEST,
    BuybackJpAdapter,
)
from .contracts import (
    ComplianceSpec,
    ConnectorError,
    ConnectorManifest,
    ConnectorOperationSpec,
    CredentialType,
    OAuthProviderConfig,
    RateLimitSpec,
    normalize_origin_parts,
    redact_url_secrets,
)
from .dispatcher import ConnectorAdapterPort, ExtractedPage
from .hotel_provider import (
    AMADEUS_ADAPTER_KIND,
    AMADEUS_HOTEL_MANIFEST,
    RAKUTEN_ADAPTER_KIND,
    RAKUTEN_TRAVEL_MANIFEST,
    AmadeusHotelAdapter,
    RakutenTravelAdapter,
)
from .keepa_provider import (
    KEEPA_ADAPTER_KIND,
    KEEPA_MANIFEST,
    KeepaConnectorAdapter,
)

_LINK_NEXT_RE = re.compile(r'<([^>\s]+)[^>]*>;\s*rel="([^"]+)"', re.IGNORECASE)
_GITHUB_PAGE_RE = re.compile(r"[?&]page=(\d+)")


def extract_dot_path(obj: Any, path: str | None) -> Any:
    """Safely traverse a dotted path over JSON dicts/lists without dynamic eval."""
    if not path:
        return obj
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            if part not in cur:
                return None
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            if idx < 0 or idx >= len(cur):
                return None
            cur = cur[idx]
        else:
            return None
    return cur


def _extract_next_cursor_from_link(
    link_header: str | None,
    *,
    expected_origin: str,
    param: str,
    allow_insecure_for_tests: bool = False,
) -> str | None:
    if not link_header:
        return None
    for raw_url, rel_val in _LINK_NEXT_RE.findall(link_header):
        rels = {r.strip().lower() for r in rel_val.split()}
        if "next" not in rels:
            continue
        parsed = urlsplit(raw_url)
        if parsed.scheme and parsed.netloc:
            try:
                _, _, _, link_origin = normalize_origin_parts(
                    f"{parsed.scheme}://{parsed.netloc}",
                    allow_insecure_for_tests=allow_insecure_for_tests,
                )
            except ConnectorError:
                continue
            if link_origin != expected_origin:
                continue
        qs = parse_qs(parsed.query)
        vals = qs.get(param)
        if vals:
            return str(vals[0])
    return None


class GenericHttpsJsonAdapter:
    """Generic read-only HTTPS JSON extractor driven purely by static manifest mappings."""

    adapter_kind = "https_json"

    def check_preconditions(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: dict[str, Any],
    ) -> Any:
        del manifest, op, arguments
        return None

    def extract_page(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        payload: Any,
        *,
        headers: dict[str, str],
        fetched_at: str,
        request_url: str,
    ) -> ExtractedPage:
        del fetched_at, request_url
        mapping = op.output_mapping
        items_path = mapping.get("items_path")
        raw_items = extract_dot_path(payload, str(items_path)) if items_path else payload

        records: list[Any]
        if isinstance(raw_items, list):
            records = raw_items
        elif isinstance(raw_items, dict):
            records = [raw_items]
        else:
            records = []

        fields_map = mapping.get("fields")
        missing: list[str] = []
        normalized: list[dict[str, Any]] = []
        if isinstance(fields_map, dict) and fields_map:
            for rec in records:
                item_out: dict[str, Any] = {}
                for dest_key, src_path in fields_map.items():
                    val = extract_dot_path(rec, str(src_path))
                    if val is None and dest_key not in missing:
                        missing.append(dest_key)
                    item_out[str(dest_key)] = val
                normalized.append(item_out)
        else:
            for rec in records:
                if isinstance(rec, dict):
                    normalized.append(dict(rec))
                else:
                    normalized.append({"value": rec})

        next_cursor: str | None = None
        cursor_path = mapping.get("next_cursor_path")
        if isinstance(cursor_path, str) and cursor_path:
            raw_cur = extract_dot_path(payload, cursor_path)
            if raw_cur is not None and raw_cur != "":
                next_cursor = str(raw_cur)
        if next_cursor is None and mapping.get("next_link_header"):
            cur_param = str(op.pagination.get("cursor_param") or op.pagination.get("page_param") or "cursor")
            next_cursor = _extract_next_cursor_from_link(
                headers.get("link"), expected_origin=manifest.origin, param=cur_param
            )

        conditions: dict[str, Any] = {}
        cond_map = mapping.get("conditions_fields")
        if isinstance(cond_map, dict):
            for ck, cp in cond_map.items():
                cv = extract_dot_path(payload, str(cp))
                if cv is not None:
                    conditions[str(ck)] = cv

        event_at: str | None = None
        event_at_path = mapping.get("event_at_path")
        if isinstance(event_at_path, str) and event_at_path:
            ev = extract_dot_path(payload, event_at_path)
            if isinstance(ev, str) and ev:
                event_at = ev

        return ExtractedPage(
            items=normalized,
            next_cursor=next_cursor,
            conditions=conditions,
            missing_fields=sorted(set(missing)),
            event_at=event_at,
            claim_kind="observed",
        )


class GitHubPublicReadonlyAdapter:
    """Read-only GitHub public repo metadata/releases/issues adapter (distinct from `dev_github_pr`)."""

    adapter_kind = "github_public"

    def check_preconditions(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: dict[str, Any],
    ) -> Any:
        del manifest, op, arguments
        return None

    def extract_page(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        payload: Any,
        *,
        headers: dict[str, str],
        fetched_at: str,
        request_url: str,
    ) -> ExtractedPage:
        del fetched_at, request_url
        missing: list[str] = []
        items: list[dict[str, Any]] = []
        event_at: str | None = None

        if op.operation_id == "get_repo" and isinstance(payload, dict):
            event_at = _opt_str(payload.get("updated_at") or payload.get("pushed_at"))
            items.append(
                {
                    "id": payload.get("id"),
                    "full_name": payload.get("full_name"),
                    "description": payload.get("description"),
                    "default_branch": payload.get("default_branch"),
                    "stargazers_count": payload.get("stargazers_count"),
                    "open_issues_count": payload.get("open_issues_count"),
                    "license": (payload.get("license") or {}).get("spdx_id")
                    if isinstance(payload.get("license"), dict)
                    else None,
                    "archived": payload.get("archived"),
                    "html_url": payload.get("html_url"),
                    "updated_at": event_at,
                }
            )
        elif op.operation_id == "list_releases" and isinstance(payload, list):
            for rel in payload:
                if not isinstance(rel, dict):
                    continue
                pub_at = _opt_str(rel.get("published_at") or rel.get("created_at"))
                if event_at is None and pub_at:
                    event_at = pub_at
                items.append(
                    {
                        "id": rel.get("id"),
                        "tag_name": rel.get("tag_name"),
                        "name": rel.get("name"),
                        "prerelease": rel.get("prerelease"),
                        "published_at": pub_at,
                        "html_url": rel.get("html_url"),
                    }
                )
        elif op.operation_id == "list_issues" and isinstance(payload, list):
            for iss in payload:
                if not isinstance(iss, dict):
                    continue
                # GitHub /issues includes PRs; record is_pull_request explicitly.
                upd_at = _opt_str(iss.get("updated_at") or iss.get("created_at"))
                if event_at is None and upd_at:
                    event_at = upd_at
                items.append(
                    {
                        "number": iss.get("number"),
                        "title": iss.get("title"),
                        "state": iss.get("state"),
                        "is_pull_request": "pull_request" in iss,
                        "updated_at": upd_at,
                        "html_url": iss.get("html_url"),
                    }
                )
        elif op.operation_id == "get_issue" and isinstance(payload, dict):
            event_at = _opt_str(payload.get("updated_at") or payload.get("created_at"))
            user_obj = payload.get("user")
            raw_labels = payload.get("labels")
            labels = [
                str(lb.get("name"))
                for lb in (raw_labels if isinstance(raw_labels, list) else [])
                if isinstance(lb, dict) and lb.get("name")
            ]
            body_raw = payload.get("body")
            items.append(
                {
                    "id": payload.get("id"),
                    "number": payload.get("number"),
                    "title": payload.get("title"),
                    "state": payload.get("state"),
                    "author": user_obj.get("login") if isinstance(user_obj, dict) else None,
                    "labels": labels,
                    "body": str(body_raw)[:8192] if isinstance(body_raw, str) else None,
                    "is_pull_request": "pull_request" in payload,
                    "created_at": _opt_str(payload.get("created_at")),
                    "updated_at": event_at,
                    "html_url": payload.get("html_url"),
                }
            )
        else:
            missing.append("payload")

        next_page = _extract_next_cursor_from_link(
            headers.get("link"),
            expected_origin=manifest.origin,
            param="page",
            allow_insecure_for_tests=manifest.allow_insecure_for_tests,
        )
        return ExtractedPage(
            items=items,
            next_cursor=next_page,
            conditions={"provider": self.adapter_kind, "read_only": True},
            missing_fields=missing,
            event_at=event_at,
            claim_kind="observed",
        )


class GitHubReadonlyAdapter(GitHubPublicReadonlyAdapter):
    """Authenticated read-only GitHub repo/releases/issues adapter (distinct from `dev_github_pr`)."""

    adapter_kind = "github_readonly"


class GoogleDriveReadonlyAdapter(GenericHttpsJsonAdapter):
    """Read-only Google Drive v3 files metadata adapter (`list_files`, `get_file`)."""

    adapter_kind = "google_drive"

    def extract_page(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        payload: Any,
        *,
        headers: dict[str, str],
        fetched_at: str,
        request_url: str,
    ) -> ExtractedPage:
        del headers, fetched_at, request_url
        if not isinstance(payload, dict):
            return ExtractedPage(items=[], missing_fields=["payload"], claim_kind="unverified")
        missing: list[str] = []
        items: list[dict[str, Any]] = []
        event_at: str | None = None
        if op.operation_id == "get_file":
            mod = _opt_str(payload.get("modifiedTime"))
            event_at = mod
            for req_key in ("id", "name", "mimeType"):
                if payload.get(req_key) is None:
                    missing.append(req_key)
            web_link = _opt_str(payload.get("webViewLink"))
            items.append(
                {
                    "id": payload.get("id"),
                    "name": payload.get("name"),
                    "mimeType": payload.get("mimeType"),
                    "modifiedTime": mod,
                    "size": payload.get("size"),
                    "trashed": payload.get("trashed"),
                    "webViewLink": redact_url_secrets(web_link) if web_link else None,
                }
            )
            return ExtractedPage(
                items=items,
                next_cursor=None,
                conditions={"provider": "google_drive", "read_only": True},
                missing_fields=sorted(set(missing)),
                event_at=event_at,
                claim_kind="observed",
            )
        if op.operation_id == "list_files":
            raw_files = payload.get("files")
            if not isinstance(raw_files, list):
                return ExtractedPage(items=[], missing_fields=["files"], claim_kind="observed")
            for f in raw_files:
                if not isinstance(f, dict):
                    continue
                mod = _opt_str(f.get("modifiedTime"))
                if event_at is None and mod:
                    event_at = mod
                web_link = _opt_str(f.get("webViewLink"))
                items.append(
                    {
                        "id": f.get("id"),
                        "name": f.get("name"),
                        "mimeType": f.get("mimeType"),
                        "modifiedTime": mod,
                        "size": f.get("size"),
                        "webViewLink": redact_url_secrets(web_link) if web_link else None,
                    }
                )
            return ExtractedPage(
                items=items,
                next_cursor=_opt_str(payload.get("nextPageToken")),
                conditions={"provider": "google_drive", "read_only": True},
                missing_fields=missing,
                event_at=event_at,
                claim_kind="observed",
            )
        return super().extract_page(manifest, op, payload, headers={}, fetched_at="", request_url="")


_SAFE_GMAIL_HEADERS = frozenset({"subject", "from", "to", "date", "message-id"})


class GoogleGmailReadonlyAdapter(GenericHttpsJsonAdapter):
    """Read-only Google Gmail v1 messages adapter (`list_messages`, `get_message`)."""

    adapter_kind = "google_gmail"

    def extract_page(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        payload: Any,
        *,
        headers: dict[str, str],
        fetched_at: str,
        request_url: str,
    ) -> ExtractedPage:
        del headers, fetched_at, request_url
        if not isinstance(payload, dict):
            return ExtractedPage(items=[], missing_fields=["payload"], claim_kind="unverified")
        if op.operation_id == "get_message":
            msg_payload = payload.get("payload")
            hdr_list = msg_payload.get("headers") if isinstance(msg_payload, dict) else None
            safe_headers: dict[str, str] = {}
            if isinstance(hdr_list, list):
                for hdr in hdr_list:
                    if not isinstance(hdr, dict):
                        continue
                    hname = str(hdr.get("name") or "").strip()
                    if hname.lower() in _SAFE_GMAIL_HEADERS and hdr.get("value") is not None:
                        safe_headers[hname.lower()] = str(hdr["value"])[:512]
            snippet = payload.get("snippet")
            label_ids = payload.get("labelIds")
            return ExtractedPage(
                items=[
                    {
                        "id": payload.get("id"),
                        "threadId": payload.get("threadId"),
                        "labelIds": [str(x) for x in label_ids] if isinstance(label_ids, list) else [],
                        "snippet": str(snippet)[:500] if isinstance(snippet, str) else None,
                        "internalDate": _opt_str(payload.get("internalDate")),
                        "headers": safe_headers,
                    }
                ],
                next_cursor=None,
                conditions={"provider": "google_gmail", "read_only": True},
                missing_fields=["id"] if payload.get("id") is None else [],
                event_at=safe_headers.get("date"),
                claim_kind="observed",
            )
        if op.operation_id == "list_history":
            raw_hist = payload.get("history")
            items_h: list[dict[str, Any]] = []
            seen_h: set[str] = set()
            if isinstance(raw_hist, list):
                for entry in raw_hist:
                    if not isinstance(entry, dict):
                        continue
                    for added in entry.get("messagesAdded") or []:
                        if not isinstance(added, dict):
                            continue
                        msg = added.get("message")
                        if not isinstance(msg, dict):
                            continue
                        mid = str(msg.get("id") or "").strip()
                        if not mid or mid in seen_h:
                            continue
                        seen_h.add(mid)
                        items_h.append({"id": mid, "threadId": msg.get("threadId"), "historyId": entry.get("id")})
            return ExtractedPage(
                items=items_h,
                next_cursor=_opt_str(payload.get("nextPageToken")),
                conditions={
                    "provider": "google_gmail",
                    "read_only": True,
                    "historyId": _opt_str(payload.get("historyId")),
                },
                missing_fields=[],
                event_at=None,
                claim_kind="observed",
            )
        if op.operation_id == "list_messages":
            raw_msgs = payload.get("messages")
            items: list[dict[str, Any]] = []
            if isinstance(raw_msgs, list):
                for m in raw_msgs:
                    if isinstance(m, dict):
                        items.append({"id": m.get("id"), "threadId": m.get("threadId")})
            return ExtractedPage(
                items=items,
                next_cursor=_opt_str(payload.get("nextPageToken")),
                conditions={
                    "provider": "google_gmail",
                    "read_only": True,
                    "result_size_estimate": payload.get("resultSizeEstimate"),
                },
                missing_fields=[],
                claim_kind="observed",
            )
        return super().extract_page(manifest, op, payload, headers={}, fetched_at="", request_url="")


class AmazonKeepaReadonlyAdapter:
    """Keepa product API adapter obeying CON-FW & amazon-keepa.md zero-fabrication rules.

    Negative Keepa sentinel values (-1, -2) mean missing/unavailable data, NEVER 0 price or False stock.
    """

    adapter_kind = "amazon_keepa"

    def check_preconditions(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: dict[str, Any],
    ) -> Any:
        del manifest, op, arguments
        return None

    def extract_page(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        payload: Any,
        *,
        headers: dict[str, str],
        fetched_at: str,
        request_url: str,
    ) -> ExtractedPage:
        del manifest, op, headers, fetched_at, request_url
        if not isinstance(payload, dict):
            return ExtractedPage(items=[], missing_fields=["products"], claim_kind="unverified")
        tokens_left = payload.get("tokensLeft")
        partial_reason = "KEEPA_TOKENS_EXHAUSTED" if isinstance(tokens_left, int) and tokens_left < 0 else None
        raw_products_val = payload.get("products")
        raw_products: list[Any] = raw_products_val if isinstance(raw_products_val, list) else []
        items: list[dict[str, Any]] = []
        missing: list[str] = []
        for prod in raw_products:
            if not isinstance(prod, dict):
                continue
            stats_val = prod.get("stats")
            stats: dict[str, Any] = stats_val if isinstance(stats_val, dict) else {}
            current_val = stats.get("current")
            current: list[Any] = current_val if isinstance(current_val, list) else []
            # Keepa index 0 = Amazon price (cents), index 1 = New 3P price, -1/-2 = missing
            raw_amz = current[0] if len(current) > 0 and isinstance(current[0], int) else -1
            raw_new = current[1] if len(current) > 1 and isinstance(current[1], int) else -1
            amz_price = None if raw_amz < 0 else raw_amz
            new_price = None if raw_new < 0 else raw_new
            if amz_price is None:
                missing.append("amazon_price_minor")
            if new_price is None:
                missing.append("new_price_minor")
            items.append(
                {
                    "asin": prod.get("asin"),
                    "title": prod.get("title"),
                    "domain_id": prod.get("domainId"),
                    "amazon_price_minor": amz_price,
                    "new_price_minor": new_price,
                    "out_of_stock_percentage_90d": _nonneg_or_none(stats.get("outOfStockPercentage90")),
                }
            )
        return ExtractedPage(
            items=items,
            next_cursor=None,
            conditions={"tokens_left": tokens_left},
            missing_fields=sorted(set(missing)),
            claim_kind="observed",
            partial_reason=partial_reason,
        )


class XResearchReadonlyAdapter:
    """Official X API v2 / approved user-session adapter; never scrapes without permission."""

    adapter_kind = "x_research"

    def check_preconditions(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: dict[str, Any],
    ) -> Any:
        del manifest, op, arguments
        return None

    def extract_page(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        payload: Any,
        *,
        headers: dict[str, str],
        fetched_at: str,
        request_url: str,
    ) -> ExtractedPage:
        del manifest, op, headers, fetched_at, request_url
        if not isinstance(payload, dict):
            return ExtractedPage(items=[], missing_fields=["data"])
        rows_val = payload.get("data")
        rows: list[Any] = rows_val if isinstance(rows_val, list) else []
        meta_val = payload.get("meta")
        meta: dict[str, Any] = meta_val if isinstance(meta_val, dict) else {}
        items: list[dict[str, Any]] = []
        event_at: str | None = None
        for post in rows:
            if not isinstance(post, dict):
                continue
            created = _opt_str(post.get("created_at"))
            if event_at is None and created:
                event_at = created
            items.append(
                {
                    "id": post.get("id"),
                    "author_id": post.get("author_id"),
                    "text": post.get("text"),
                    "created_at": created,
                    "public_metrics": post.get("public_metrics"),
                }
            )
        nxt = _opt_str(meta.get("next_token"))
        return ExtractedPage(
            items=items,
            next_cursor=nxt,
            conditions={"result_count": meta.get("result_count")},
            event_at=event_at,
            claim_kind="observed",
        )


class HotelResearchReadonlyAdapter:
    """Amadeus v3 Hotel Offers read-only adapter preserving occupancy and fee/policy completeness."""

    adapter_kind = "hotel_research"

    def check_preconditions(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        arguments: dict[str, Any],
    ) -> Any:
        del manifest, op, arguments
        return None

    def extract_page(
        self,
        manifest: ConnectorManifest,
        op: ConnectorOperationSpec,
        payload: Any,
        *,
        headers: dict[str, str],
        fetched_at: str,
        request_url: str,
    ) -> ExtractedPage:
        del manifest, op, headers, fetched_at, request_url
        if not isinstance(payload, dict):
            return ExtractedPage(items=[], missing_fields=["data"])
        rows_val = payload.get("data")
        rows: list[Any] = rows_val if isinstance(rows_val, list) else []
        missing: list[str] = []
        items: list[dict[str, Any]] = []
        for entry in rows:
            if not isinstance(entry, dict):
                continue
            hotel_val = entry.get("hotel")
            hotel: dict[str, Any] = hotel_val if isinstance(hotel_val, dict) else {}
            offers_val = entry.get("offers")
            offers: list[Any] = offers_val if isinstance(offers_val, list) else []
            for offer in offers:
                if not isinstance(offer, dict):
                    continue
                price_val = offer.get("price")
                price: dict[str, Any] = price_val if isinstance(price_val, dict) else {}
                policies_val = offer.get("policies")
                policies: dict[str, Any] = policies_val if isinstance(policies_val, dict) else {}
                taxes = price.get("taxes")
                if taxes is None:
                    missing.append("taxes")
                cancellation = policies.get("cancellation") or policies.get("cancellations")
                if cancellation is None:
                    missing.append("cancellation_policy")
                items.append(
                    {
                        "hotel_id": hotel.get("hotelId"),
                        "name": hotel.get("name"),
                        "offer_id": offer.get("id"),
                        "check_in_date": offer.get("checkInDate"),
                        "check_out_date": offer.get("checkOutDate"),
                        "guests": offer.get("guests"),
                        "total_price": price.get("total"),
                        "currency": price.get("currency"),
                        "taxes": taxes,
                        "cancellation_policy": cancellation,
                        "url_hint": redact_url_secrets(str(offer.get("self") or "")) if offer.get("self") else None,
                    }
                )
        return ExtractedPage(
            items=items,
            next_cursor=None,
            conditions={"available_flag_seen": any(isinstance(r, dict) and r.get("available") for r in rows)},
            missing_fields=sorted(set(missing)),
            claim_kind="observed",
        )


def _opt_str(val: Any) -> str | None:
    return val if isinstance(val, str) and val else None


def _nonneg_or_none(val: Any) -> Any:
    if isinstance(val, (int, float)) and val < 0:
        return None
    return val


def make_https_json_manifest(
    *,
    provider_id: str,
    display_name: str,
    origin: str,
    operation_id: str,
    path_pattern: str,
    input_schema: dict[str, Any],
    output_schema: dict[str, Any] | None = None,
    version: str = "1.0.0",
    credential_type: CredentialType = "none",
    scope: str = "read",
    max_pages: int = 5,
    max_items: int = 100,
    max_bytes: int = 524_288,
    deadline_s: float = 15.0,
    output_mapping: dict[str, Any] | None = None,
    pagination: dict[str, Any] | None = None,
    rate_limit: RateLimitSpec | None = None,
    oauth_config: OAuthProviderConfig | None = None,
    allow_insecure_for_tests: bool = False,
) -> ConnectorManifest:
    """Convenience constructor for administrator-approved static HTTPS JSON manifests."""
    return ConnectorManifest(
        provider_id=provider_id,
        version=version,
        display_name=display_name,
        adapter_kind="https_json",
        origin=origin,
        operations=(
            ConnectorOperationSpec(
                operation_id=operation_id,
                method="GET",
                path_pattern=path_pattern,
                input_schema=input_schema,
                output_schema=output_schema or {"type": "object"},
                scope=scope,
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type=credential_type,
                rate_limit=rate_limit or RateLimitSpec(),
                max_bytes=max_bytes,
                max_pages=max_pages,
                max_items=max_items,
                deadline_s=deadline_s,
                output_mapping=output_mapping or {},
                pagination=pagination or {},
            ),
        ),
        compliance=ComplianceSpec(
            basis="official_api",
            evidence_ref=f"static-manifest:{provider_id}:{version}",
            tos_approved=True,
            reviewed_at="2026-01-01T00:00:00Z",
            expires_at="2028-01-01T00:00:00Z",
        ),
        oauth_config=oauth_config,
        allow_insecure_for_tests=allow_insecure_for_tests,
    )


def _github_readonly_operations(*, credential_type: CredentialType, scope: str) -> tuple[ConnectorOperationSpec, ...]:
    return (
        ConnectorOperationSpec(
            operation_id="get_repo",
            method="GET",
            path_pattern="/repos/{owner}/{repo}",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "owner": {"type": "string", "minLength": 1, "maxLength": 100},
                    "repo": {"type": "string", "minLength": 1, "maxLength": 100},
                },
                "required": ["owner", "repo"],
            },
            output_schema={"type": "object"},
            scope=scope,
            risk_class="read",
            read_only=True,
            enabled_by_default=True,
            credential_type=credential_type,
            max_pages=1,
            max_items=1,
        ),
        ConnectorOperationSpec(
            operation_id="list_releases",
            method="GET",
            path_pattern="/repos/{owner}/{repo}/releases",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "owner": {"type": "string", "minLength": 1, "maxLength": 100},
                    "repo": {"type": "string", "minLength": 1, "maxLength": 100},
                    "per_page": {"type": "integer", "minimum": 1, "maximum": 50},
                },
                "required": ["owner", "repo"],
            },
            output_schema={"type": "array"},
            scope=scope,
            risk_class="read",
            read_only=True,
            enabled_by_default=True,
            credential_type=credential_type,
            max_pages=3,
            max_items=50,
            pagination={"style": "page", "page_param": "page", "limit_param": "per_page"},
        ),
        ConnectorOperationSpec(
            operation_id="list_issues",
            method="GET",
            path_pattern="/repos/{owner}/{repo}/issues",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "owner": {"type": "string", "minLength": 1, "maxLength": 100},
                    "repo": {"type": "string", "minLength": 1, "maxLength": 100},
                    "state": {"type": "string", "enum": ["open", "closed", "all"]},
                    "per_page": {"type": "integer", "minimum": 1, "maximum": 50},
                },
                "required": ["owner", "repo"],
            },
            output_schema={"type": "array"},
            scope=scope,
            risk_class="read",
            read_only=True,
            enabled_by_default=True,
            credential_type=credential_type,
            max_pages=3,
            max_items=50,
            pagination={"style": "page", "page_param": "page", "limit_param": "per_page"},
        ),
        ConnectorOperationSpec(
            operation_id="get_issue",
            method="GET",
            path_pattern="/repos/{owner}/{repo}/issues/{issue_number}",
            input_schema={
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "owner": {"type": "string", "minLength": 1, "maxLength": 100},
                    "repo": {"type": "string", "minLength": 1, "maxLength": 100},
                    "issue_number": {"type": "integer", "minimum": 1},
                },
                "required": ["owner", "repo", "issue_number"],
            },
            output_schema={"type": "object"},
            scope=scope,
            risk_class="read",
            read_only=True,
            enabled_by_default=True,
            credential_type=credential_type,
            max_pages=1,
            max_items=1,
        ),
    )


def build_builtin_manifests() -> tuple[ConnectorManifest, ...]:
    """Static administrator-declared built-in connector manifests (ZERO network I/O)."""
    github_public = ConnectorManifest(
        provider_id="github_public",
        version="1.0.0",
        display_name="GitHub Public Metadata (Read-only)",
        adapter_kind="github_public",
        origin="https://api.github.com",
        operations=_github_readonly_operations(credential_type="none", scope="public:repo:read"),
        compliance=ComplianceSpec(
            basis="official_api",
            evidence_ref="github-rest-api-public-readonly-2026",
            tos_approved=True,
            reviewed_at="2026-01-01T00:00:00Z",
            expires_at="2028-01-01T00:00:00Z",
        ),
    )

    github_readonly = ConnectorManifest(
        provider_id="github_readonly",
        version="1.0.0",
        display_name="GitHub Authenticated Metadata (Read-only)",
        adapter_kind="github_readonly",
        origin="https://api.github.com",
        operations=_github_readonly_operations(credential_type="oauth2", scope="repo:status"),
        oauth_config=OAuthProviderConfig(
            authorization_url="https://github.com/login/oauth/authorize",
            token_url="https://github.com/login/oauth/access_token",  # noqa: S106
            allowed_redirect_uris=(
                "https://localhost/v1/connectors/providers/github_readonly/oauth/callback",
                "https://localhost/v1/connectors/oauth/callback",
            ),
            allowed_scopes=("repo:status", "read:user"),
        ),
        compliance=ComplianceSpec(
            basis="official_api",
            evidence_ref="github-rest-api-oauth-readonly-2026",
            tos_approved=True,
            reviewed_at="2026-01-01T00:00:00Z",
            expires_at="2028-01-01T00:00:00Z",
        ),
    )

    google_drive = ConnectorManifest(
        provider_id="google_drive",
        version="1.0.0",
        display_name="Google Drive (Read-only)",
        adapter_kind="google_drive",
        origin="https://www.googleapis.com",
        operations=(
            ConnectorOperationSpec(
                operation_id="list_files",
                method="GET",
                path_pattern="/drive/v3/files",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "q": {"type": "string", "minLength": 1, "maxLength": 512},
                        "pageSize": {"type": "integer", "minimum": 1, "maximum": 100},
                    },
                },
                output_schema={"type": "object"},
                scope="https://www.googleapis.com/auth/drive.readonly",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                max_pages=5,
                max_items=100,
                pagination={"style": "cursor", "cursor_param": "pageToken"},
                output_mapping={
                    "items_path": "files",
                    "next_cursor_path": "nextPageToken",
                    "fields": {"id": "id", "name": "name", "mimeType": "mimeType", "modifiedTime": "modifiedTime"},
                },
            ),
            ConnectorOperationSpec(
                operation_id="get_file",
                method="GET",
                path_pattern="/drive/v3/files/{file_id}",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "file_id": {"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[A-Za-z0-9_-]+$"},
                        "fields": {"type": "string", "minLength": 1, "maxLength": 256},
                    },
                    "required": ["file_id"],
                },
                output_schema={"type": "object"},
                scope="https://www.googleapis.com/auth/drive.readonly",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                max_pages=1,
                max_items=1,
                max_bytes=524_288,
                deadline_s=15.0,
            ),
        ),
        oauth_config=OAuthProviderConfig(
            authorization_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",  # noqa: S106
            allowed_redirect_uris=(
                "https://localhost/v1/connectors/providers/google_drive/oauth/callback",
                "https://localhost/v1/connectors/oauth/callback",
            ),
            allowed_scopes=("https://www.googleapis.com/auth/drive.readonly",),
        ),
        compliance=ComplianceSpec(
            basis="official_api",
            evidence_ref="google-drive-v3-readonly-2026",
            tos_approved=True,
            reviewed_at="2026-01-01T00:00:00Z",
            expires_at="2028-01-01T00:00:00Z",
        ),
    )

    google_gmail = ConnectorManifest(
        provider_id="google_gmail",
        version="1.0.0",
        display_name="Google Gmail (Read-only Metadata/Search)",
        adapter_kind="google_gmail",
        origin="https://gmail.googleapis.com",
        operations=(
            ConnectorOperationSpec(
                operation_id="list_messages",
                method="GET",
                path_pattern="/gmail/v1/users/me/messages",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "q": {"type": "string", "minLength": 1, "maxLength": 512},
                        "maxResults": {"type": "integer", "minimum": 1, "maximum": 50},
                    },
                },
                output_schema={"type": "object"},
                scope="https://www.googleapis.com/auth/gmail.readonly",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                max_pages=5,
                max_items=50,
                pagination={"style": "cursor", "cursor_param": "pageToken"},
                output_mapping={
                    "items_path": "messages",
                    "next_cursor_path": "nextPageToken",
                    "fields": {"id": "id", "threadId": "threadId"},
                },
            ),
            ConnectorOperationSpec(
                operation_id="list_history",
                method="GET",
                path_pattern="/gmail/v1/users/me/history",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "startHistoryId": {"type": "string", "minLength": 1, "maxLength": 64},
                        "pageToken": {"type": "string", "minLength": 1, "maxLength": 512},
                        "maxResults": {"type": "integer", "minimum": 1, "maximum": 100},
                        "historyTypes": {"type": "string", "enum": ["messageAdded"]},
                    },
                    "required": ["startHistoryId"],
                },
                output_schema={"type": "object"},
                scope="https://www.googleapis.com/auth/gmail.readonly",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                max_pages=5,
                max_items=100,
                pagination={"style": "cursor", "cursor_param": "pageToken"},
                output_mapping={
                    "items_path": "history",
                    "next_cursor_path": "nextPageToken",
                    "fields": {"id": "id"},
                },
            ),
            ConnectorOperationSpec(
                                operation_id="get_message",
                method="GET",
                path_pattern="/gmail/v1/users/me/messages/{message_id}",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "message_id": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 128,
                            "pattern": "^[A-Za-z0-9_-]+$",
                        },
                        "format": {"type": "string", "enum": ["minimal", "metadata", "full"]},
                    },
                    "required": ["message_id"],
                },
                output_schema={"type": "object"},
                scope="https://www.googleapis.com/auth/gmail.readonly",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                max_pages=1,
                max_items=1,
                max_bytes=524_288,
                deadline_s=15.0,
            ),
            ConnectorOperationSpec(
                operation_id="send_message_disabled",
                method="POST",
                path_pattern="/gmail/v1/users/me/messages/send",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                scope="https://www.googleapis.com/auth/gmail.send",
                risk_class="external_irreversible",
                read_only=False,
                enabled_by_default=False,
                credential_type="oauth2",
                max_pages=1,
                max_items=1,
            ),
        ),
        oauth_config=OAuthProviderConfig(
            authorization_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",  # noqa: S106
            allowed_redirect_uris=(
                "https://localhost/v1/connectors/providers/google_gmail/oauth/callback",
                "https://localhost/v1/connectors/oauth/callback",
            ),
            allowed_scopes=("https://www.googleapis.com/auth/gmail.readonly",),
        ),
        compliance=ComplianceSpec(
            basis="official_api",
            evidence_ref="google-gmail-v1-readonly-2026",
            tos_approved=True,
            reviewed_at="2026-01-01T00:00:00Z",
            expires_at="2028-01-01T00:00:00Z",
        ),
    )

    x_research = ConnectorManifest(
        provider_id="x_research",
        version="1.0.0",
        display_name="X Research (Compliance-Gated Official API)",
        adapter_kind="x_research",
        origin="https://api.x.com",
        operations=(
            ConnectorOperationSpec(
                operation_id="search_recent",
                method="GET",
                path_pattern="/2/tweets/search/recent",
                input_schema={
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "query": {"type": "string", "minLength": 1, "maxLength": 512},
                        "max_results": {"type": "integer", "minimum": 10, "maximum": 100},
                    },
                    "required": ["query"],
                },
                output_schema={"type": "object"},
                scope="tweet.read",
                risk_class="read",
                read_only=True,
                enabled_by_default=True,
                credential_type="oauth2",
                max_pages=3,
                max_items=100,
                pagination={"style": "cursor", "cursor_param": "next_token"},
            ),
        ),
        oauth_config=OAuthProviderConfig(
            authorization_url="https://x.com/i/oauth2/authorize",
            token_url="https://api.x.com/2/oauth2/token",  # noqa: S106
            allowed_redirect_uris=("https://localhost/v1/connectors/oauth/callback",),
            allowed_scopes=("tweet.read", "users.read"),
        ),
        compliance=ComplianceSpec(
            basis="official_api",
            evidence_ref="x-developer-tos-requires-operator-attestation",
            tos_approved=False,
            reviewed_at="2026-01-01T00:00:00Z",
            expires_at="2028-01-01T00:00:00Z",
        ),
    )

    return (
        github_public,
        github_readonly,
        google_drive,
        google_gmail,
        KEEPA_MANIFEST,
        AMAZON_CREATORS_MANIFEST,
        BUYBACK_JP_MANIFEST,
        x_research,
        AMADEUS_HOTEL_MANIFEST,
        RAKUTEN_TRAVEL_MANIFEST,
    )


BUILTIN_STATIC_MANIFESTS: tuple[ConnectorManifest, ...] = build_builtin_manifests()

_keepa_adapter = KeepaConnectorAdapter()
_creators_adapter = AmazonCreatorsAdapter()
_buyback_adapter = BuybackJpAdapter()
_amadeus_adapter = AmadeusHotelAdapter()
_rakuten_adapter = RakutenTravelAdapter()

BUILTIN_ADAPTERS: dict[str, ConnectorAdapterPort] = {
    "https_json": GenericHttpsJsonAdapter(),
    "github_public": GitHubPublicReadonlyAdapter(),
    "github_readonly": GitHubReadonlyAdapter(),
    "google_drive": GoogleDriveReadonlyAdapter(),
    "google_gmail": GoogleGmailReadonlyAdapter(),
    "amazon_keepa": _keepa_adapter,
    KEEPA_ADAPTER_KIND: _keepa_adapter,
    "amazon_creators": _creators_adapter,
    AMAZON_CREATORS_ADAPTER_KIND: _creators_adapter,
    "buyback_jp": _buyback_adapter,
    BUYBACK_ADAPTER_KIND: _buyback_adapter,
    "x_research": XResearchReadonlyAdapter(),
    "hotel_research": _amadeus_adapter,
    AMADEUS_ADAPTER_KIND: _amadeus_adapter,
    "rakuten_travel_jp": _rakuten_adapter,
    RAKUTEN_ADAPTER_KIND: _rakuten_adapter,
}
