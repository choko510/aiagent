"""Model catalog metadata merging, tri-state capability model, and sync service (Spec Section 6.6).

Static bundled snapshots are pure Python data so catalog sync NEVER imports `litellm`.
"""

from __future__ import annotations

import asyncio
import copy
import json
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Literal

CapabilitySupport = Literal["supported", "unsupported", "unknown"]
AvailabilityStatus = Literal["verified", "unverified", "deprecated", "unavailable"]

CAPABILITY_KEYS: tuple[str, ...] = (
    "image",
    "audio",
    "video",
    "tools",
    "structured_output",
    "reasoning",
    "streaming",
)

SOURCE_PRECEDENCE: dict[str, int] = {
    "provider_explicit": 0,
    "verified_connection": 1,
    "bundled_litellm_static": 2,
    "models_dev": 3,
}

# Keys that manual overrides are NEVER permitted to relax or alter.
_PROTECTED_CAP_KEYS: frozenset[str] = frozenset(
    {
        "max_budget_micro_usd",
        "budget_cap",
        "permission_level",
        "allow_autonomous",
        "bypass_approval",
        "provider_hard_cap_verified",
        "can_run_autonomous",
    }
)

PUBLIC_SYNC_INTERVAL_S = 86_400
CONNECTION_SYNC_INTERVAL_S = 21_600
MANUAL_SYNC_COOLDOWN_S = 60
MAX_PAYLOAD_BYTES = 5 * 1024 * 1024
MAX_MODEL_COUNT = 5_000
MASS_DROP_THRESHOLD = 0.5


class CatalogSyncError(RuntimeError):
    """Raised on catalog sync validation, cooldown, or rate-limit rejections."""

    def __init__(self, code: str, message: str, *, retry_after_s: float | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.retry_after_s = retry_after_s


class SyncCooldownError(CatalogSyncError):
    """Raised when a manual per-connection sync is invoked inside the 60s cooldown window."""

    def __init__(self, remaining_s: float) -> None:
        super().__init__(
            "SYNC_COOLDOWN",
            f"manual sync cooldown active ({remaining_s:.1f}s remaining)",
            retry_after_s=remaining_s,
        )


@dataclass(frozen=True, slots=True)
class PricingInfo:
    input_micro_usd_per_1m: int | None = None
    output_micro_usd_per_1m: int | None = None
    cached_micro_usd_per_1m: int | None = None
    currency: str = "USD"
    unit: str = "1M_tokens"
    region: str = "global"
    contract: str = "standard"
    pricing_generation: int = 1

    def is_known(self) -> bool:
        return self.input_micro_usd_per_1m is not None and self.output_micro_usd_per_1m is not None

    def comparison_key(self, version_id: str) -> tuple[str, str, str, str, str]:
        return (version_id, self.region, self.contract, self.currency, self.unit)


def default_unknown_capabilities() -> dict[str, CapabilitySupport]:
    return dict.fromkeys(CAPABILITY_KEYS, "unknown")


@dataclass(slots=True)
class ModelMetadataRecord:
    provider_id: str
    model_id: str
    version_id: str
    display_name: str
    source: str
    observed_at: str
    availability: AvailabilityStatus = "unverified"
    is_new: bool = False
    changed: bool = False
    deprecated: bool = False
    deprecation_date: str | None = None
    replacement_model: str | None = None
    capabilities: dict[str, CapabilitySupport] = field(default_factory=default_unknown_capabilities)
    max_context_tokens: int | None = None
    max_output_tokens: int | None = None
    pricing: PricingInfo | None = None
    manual_overrides: dict[str, Any] = field(default_factory=dict)
    conflicts: list[dict[str, Any]] = field(default_factory=list)
    opted_in: bool = False
    _base_snapshot: dict[str, Any] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self.version_id = str(self.version_id or "")[:128]
        merged_caps = default_unknown_capabilities()
        for k in CAPABILITY_KEYS:
            val = self.capabilities.get(k, "unknown")
            if val not in ("supported", "unsupported", "unknown"):
                raise ValueError(f"invalid capability value {val!r} for {k!r}")
            merged_caps[k] = val
        self.capabilities = merged_caps
        if not self._base_snapshot:
            self._base_snapshot = {
                "display_name": self.display_name,
                "capabilities": dict(self.capabilities),
                "max_context_tokens": self.max_context_tokens,
                "max_output_tokens": self.max_output_tokens,
            }

    def has_pricing_conflict(self) -> bool:
        return any(c.get("field") == "pricing" for c in self.conflicts)

    def can_run_autonomous(self, *, opted_in: bool = False) -> bool:
        """Return True only when pricing is known & non-conflicting and new models are opted in."""
        if self.availability in ("deprecated", "unavailable") or self.deprecated:
            return False
        if self.pricing is None or not self.pricing.is_known():
            return False
        if self.has_pricing_conflict():
            return False
        return not (self.is_new and not (opted_in or self.opted_in))

    def apply_manual_overrides(self, overrides: Mapping[str, Any]) -> None:
        """Apply operator/user metadata overrides separately without ever relaxing budget/permission caps."""
        for key in overrides:
            if key in _PROTECTED_CAP_KEYS:
                raise CatalogSyncError(
                    "OVERRIDE_FORBIDDEN",
                    f"manual override cannot modify protected budget/permission key {key!r}",
                )
        for key, value in overrides.items():
            if key == "display_name" and isinstance(value, str) and value.strip():
                self.manual_overrides[key] = value.strip()
                self.display_name = value.strip()
            elif key == "max_context_tokens" and isinstance(value, int) and not isinstance(value, bool) and value > 0:
                # Never allow manual override to raise above known smaller safe limit if set.
                base_ctx = self._base_snapshot.get("max_context_tokens")
                eff = min(base_ctx, value) if isinstance(base_ctx, int) else value
                self.manual_overrides[key] = eff
                self.max_context_tokens = eff
            elif key == "max_output_tokens" and isinstance(value, int) and not isinstance(value, bool) and value > 0:
                base_out = self._base_snapshot.get("max_output_tokens")
                eff = min(base_out, value) if isinstance(base_out, int) else value
                self.manual_overrides[key] = eff
                self.max_output_tokens = eff
            elif key == "capabilities" and isinstance(value, Mapping):
                ov_caps: dict[str, CapabilitySupport] = {}
                for ck, cv in value.items():
                    if ck in CAPABILITY_KEYS and cv in ("supported", "unsupported", "unknown"):
                        ov_caps[ck] = cv
                        self.capabilities[ck] = cv
                self.manual_overrides["capabilities"] = ov_caps
            elif key == "opted_in" and isinstance(value, bool):
                self.manual_overrides["opted_in"] = value
                self.opted_in = value
            else:
                raise CatalogSyncError("INVALID_OVERRIDE", f"unsupported or invalid manual override {key!r}")

    def reset_manual_overrides(self) -> None:
        """Clear manual overrides and restore the merged baseline metadata."""
        self.manual_overrides.clear()
        self.display_name = str(self._base_snapshot["display_name"])
        self.capabilities = dict(self._base_snapshot["capabilities"])
        self.max_context_tokens = self._base_snapshot["max_context_tokens"]
        self.max_output_tokens = self._base_snapshot["max_output_tokens"]
        self.opted_in = False


# Static bundled snapshots (pure Python, zero `litellm` SDK import).
BUNDLED_LITELLM_STATIC_MODELS: tuple[dict[str, Any], ...] = (
    {
        "provider_id": "deepseek",
        "model_id": "deepseek-chat",
        "version_id": "deepseek-v3",
        "display_name": "DeepSeek Chat",
        "source": "bundled_litellm_static",
        "observed_at": "2026-12-01T00:00:00Z",
        "availability": "verified",
        "capabilities": {
            "image": "unsupported",
            "audio": "unsupported",
            "video": "unsupported",
            "tools": "supported",
            "structured_output": "supported",
            "reasoning": "unsupported",
            "streaming": "supported",
        },
        "max_context_tokens": 64_000,
        "max_output_tokens": 8_192,
        "pricing": {
            "input_micro_usd_per_1m": 270_000,
            "output_micro_usd_per_1m": 1_100_000,
            "cached_micro_usd_per_1m": 70_000,
            "currency": "USD",
            "unit": "1M_tokens",
            "region": "global",
            "contract": "standard",
        },
    },
    {
        "provider_id": "groq",
        "model_id": "llama-3.3-70b-versatile",
        "version_id": "llama-3.3-70b",
        "display_name": "Llama 3.3 70B Versatile (Groq)",
        "source": "bundled_litellm_static",
        "observed_at": "2026-12-01T00:00:00Z",
        "availability": "verified",
        "capabilities": {
            "image": "unsupported",
            "audio": "unsupported",
            "video": "unsupported",
            "tools": "supported",
            "structured_output": "supported",
            "reasoning": "unsupported",
            "streaming": "supported",
        },
        "max_context_tokens": 128_000,
        "max_output_tokens": 32_768,
        "pricing": {
            "input_micro_usd_per_1m": 590_000,
            "output_micro_usd_per_1m": 790_000,
            "currency": "USD",
            "unit": "1M_tokens",
            "region": "global",
            "contract": "standard",
        },
    },
    {
        "provider_id": "mistral",
        "model_id": "mistral-large-latest",
        "version_id": "mistral-large-2411",
        "display_name": "Mistral Large",
        "source": "bundled_litellm_static",
        "observed_at": "2026-12-01T00:00:00Z",
        "availability": "verified",
        "capabilities": {
            "image": "unsupported",
            "audio": "unsupported",
            "video": "unsupported",
            "tools": "supported",
            "structured_output": "supported",
            "reasoning": "unsupported",
            "streaming": "supported",
        },
        "max_context_tokens": 128_000,
        "max_output_tokens": 8_192,
        "pricing": {
            "input_micro_usd_per_1m": 2_000_000,
            "output_micro_usd_per_1m": 6_000_000,
            "currency": "USD",
            "unit": "1M_tokens",
            "region": "global",
            "contract": "standard",
        },
    },
)

BUNDLED_MODELS_DEV_SNAPSHOT: tuple[dict[str, Any], ...] = (
    {
        "provider_id": "openai",
        "model_id": "gpt-4o",
        "version_id": "gpt-4o-2024-11-20",
        "display_name": "GPT-4o",
        "source": "models_dev",
        "observed_at": "2026-12-01T00:00:00Z",
        "availability": "verified",
        "capabilities": {
            "image": "supported",
            "audio": "unsupported",
            "video": "unsupported",
            "tools": "supported",
            "structured_output": "supported",
            "reasoning": "unsupported",
            "streaming": "supported",
        },
        "max_context_tokens": 128_000,
        "max_output_tokens": 16_384,
        "pricing": {
            "input_micro_usd_per_1m": 2_500_000,
            "output_micro_usd_per_1m": 10_000_000,
            "cached_micro_usd_per_1m": 1_250_000,
            "currency": "USD",
            "unit": "1M_tokens",
            "region": "global",
            "contract": "standard",
        },
    },
    {
        "provider_id": "anthropic",
        "model_id": "claude-sonnet-4-5",
        "version_id": "claude-sonnet-4-5",
        "display_name": "Claude Sonnet 4.5",
        "source": "models_dev",
        "observed_at": "2026-12-01T00:00:00Z",
        "availability": "verified",
        "capabilities": {
            "image": "supported",
            "audio": "unsupported",
            "video": "unsupported",
            "tools": "supported",
            "structured_output": "supported",
            "reasoning": "supported",
            "streaming": "supported",
        },
        "max_context_tokens": 200_000,
        "max_output_tokens": 16_384,
        "pricing": {
            "input_micro_usd_per_1m": 3_000_000,
            "output_micro_usd_per_1m": 15_000_000,
            "cached_micro_usd_per_1m": 300_000,
            "currency": "USD",
            "unit": "1M_tokens",
            "region": "global",
            "contract": "standard",
        },
    },
    {
        "provider_id": "gemini",
        "model_id": "gemini-2.5-pro",
        "version_id": "gemini-2.5-pro",
        "display_name": "Gemini 2.5 Pro",
        "source": "models_dev",
        "observed_at": "2026-12-01T00:00:00Z",
        "availability": "verified",
        "capabilities": {
            "image": "supported",
            "audio": "supported",
            "video": "supported",
            "tools": "supported",
            "structured_output": "supported",
            "reasoning": "supported",
            "streaming": "supported",
        },
        "max_context_tokens": 1_000_000,
        "max_output_tokens": 65_536,
        "pricing": {
            "input_micro_usd_per_1m": 1_250_000,
            "output_micro_usd_per_1m": 10_000_000,
            "currency": "USD",
            "unit": "1M_tokens",
            "region": "global",
            "contract": "standard",
        },
    },
)


def _intersect_capability(model_val: CapabilitySupport, adapter_val: CapabilitySupport) -> CapabilitySupport:
    if model_val == "unsupported" or adapter_val == "unsupported":
        return "unsupported"
    if model_val == "supported" and adapter_val == "supported":
        return "supported"
    return "unknown"


def _source_rank(source: str) -> int:
    return SOURCE_PRECEDENCE.get(source, 99)


def merge_model_metadata(
    records: Sequence[ModelMetadataRecord],
    *,
    adapter_capabilities: Mapping[str, CapabilitySupport] | None = None,
) -> ModelMetadataRecord:
    """Merge multi-source metadata for one model using strict precedence and safe conflict handling."""
    if not records:
        raise ValueError("at least one ModelMetadataRecord is required")

    ordered = sorted(records, key=lambda r: _source_rank(r.source))
    primary = ordered[0]
    conflicts: list[dict[str, Any]] = []

    # Merge capabilities: record conflict and fall back to "unknown" when sources disagree.
    merged_caps: dict[str, CapabilitySupport] = {}
    for cap_key in CAPABILITY_KEYS:
        non_unknown: list[tuple[str, CapabilitySupport]] = []
        for rec in ordered:
            val = rec.capabilities.get(cap_key, "unknown")
            if val != "unknown":
                non_unknown.append((rec.source, val))
        distinct_vals = {v for _, v in non_unknown}
        if len(distinct_vals) > 1:
            conflicts.append(
                {
                    "field": f"capabilities.{cap_key}",
                    "values": {src: val for src, val in non_unknown},
                    "resolution": "unknown",
                }
            )
            eff_cap: CapabilitySupport = "unknown"
        elif non_unknown:
            eff_cap = non_unknown[0][1]
        else:
            eff_cap = "unknown"

        if adapter_capabilities is not None and cap_key in adapter_capabilities:
            eff_cap = _intersect_capability(eff_cap, adapter_capabilities[cap_key])
        merged_caps[cap_key] = eff_cap

    # Merge numeric limits: choose safe smaller limit on conflict.
    def _merge_limit(attr_name: str) -> int | None:
        observed: list[tuple[str, int]] = []
        for rec in ordered:
            val = getattr(rec, attr_name)
            if isinstance(val, int) and not isinstance(val, bool) and val > 0:
                observed.append((rec.source, val))
        if not observed:
            return None
        distinct = {v for _, v in observed}
        chosen = min(distinct)
        if len(distinct) > 1:
            conflicts.append(
                {
                    "field": attr_name,
                    "values": {src: val for src, val in observed},
                    "resolution": chosen,
                }
            )
        return chosen

    max_ctx = _merge_limit("max_context_tokens")
    max_out = _merge_limit("max_output_tokens")

    # Merge pricing: compare only when (version_id, region, contract, currency, unit) match.
    known_pricings: list[tuple[str, str, PricingInfo]] = [
        (rec.source, rec.version_id, rec.pricing)
        for rec in ordered
        if rec.pricing is not None and rec.pricing.is_known()
    ]
    chosen_pricing: PricingInfo | None = None
    if known_pricings:
        primary_src, primary_ver, primary_price = known_pricings[0]
        chosen_pricing = replace(primary_price)
        base_key = primary_price.comparison_key(primary_ver)
        comparable_diffs: dict[str, dict[str, int | None]] = {}
        for src, ver, price in known_pricings[1:]:
            if price.comparison_key(ver) != base_key:
                continue
            if (
                price.input_micro_usd_per_1m != primary_price.input_micro_usd_per_1m
                or price.output_micro_usd_per_1m != primary_price.output_micro_usd_per_1m
                or price.cached_micro_usd_per_1m != primary_price.cached_micro_usd_per_1m
            ):
                comparable_diffs[primary_src] = {
                    "input": primary_price.input_micro_usd_per_1m,
                    "output": primary_price.output_micro_usd_per_1m,
                    "cached": primary_price.cached_micro_usd_per_1m,
                }
                comparable_diffs[src] = {
                    "input": price.input_micro_usd_per_1m,
                    "output": price.output_micro_usd_per_1m,
                    "cached": price.cached_micro_usd_per_1m,
                }
        if comparable_diffs:
            conflicts.append(
                {
                    "field": "pricing",
                    "comparisonKey": list(base_key),
                    "values": comparable_diffs,
                    "resolution": "blocked_for_autonomous",
                }
            )

    deprecated = any(r.deprecated or r.availability == "deprecated" for r in ordered)
    deprecation_date = next((r.deprecation_date for r in ordered if r.deprecation_date), None)
    replacement_model = next((r.replacement_model for r in ordered if r.replacement_model), None)
    availability: AvailabilityStatus = "deprecated" if deprecated else primary.availability

    return ModelMetadataRecord(
        provider_id=primary.provider_id,
        model_id=primary.model_id,
        version_id=primary.version_id,
        display_name=primary.display_name,
        source=primary.source,
        observed_at=primary.observed_at,
        availability=availability,
        is_new=primary.is_new,
        changed=primary.changed,
        deprecated=deprecated,
        deprecation_date=deprecation_date,
        replacement_model=replacement_model,
        capabilities=merged_caps,
        max_context_tokens=max_ctx,
        max_output_tokens=max_out,
        pricing=chosen_pricing,
        manual_overrides=copy.deepcopy(primary.manual_overrides),
        conflicts=conflicts,
        opted_in=primary.opted_in,
    )


def record_from_dict(raw: Mapping[str, Any]) -> ModelMetadataRecord:
    """Validate and parse a single raw model metadata dict."""
    if not isinstance(raw, Mapping):
        raise CatalogSyncError("INVALID_PAYLOAD", "model entry must be an object")
    for req in ("provider_id", "model_id", "display_name", "source", "observed_at"):
        val = raw.get(req)
        if not isinstance(val, str) or not val.strip():
            raise CatalogSyncError("INVALID_PAYLOAD", f"model entry missing valid {req!r}")

    max_ctx = raw.get("max_context_tokens")
    if max_ctx is not None and (isinstance(max_ctx, bool) or not isinstance(max_ctx, int) or max_ctx <= 0):
        raise CatalogSyncError("INVALID_PAYLOAD", "max_context_tokens must be a positive integer")
    max_out = raw.get("max_output_tokens")
    if max_out is not None and (isinstance(max_out, bool) or not isinstance(max_out, int) or max_out <= 0):
        raise CatalogSyncError("INVALID_PAYLOAD", "max_output_tokens must be a positive integer")

    raw_caps = raw.get("capabilities") or {}
    if not isinstance(raw_caps, Mapping):
        raise CatalogSyncError("INVALID_PAYLOAD", "capabilities must be an object")
    caps: dict[str, CapabilitySupport] = default_unknown_capabilities()
    for k, v in raw_caps.items():
        if k in CAPABILITY_KEYS:
            if v not in ("supported", "unsupported", "unknown"):
                raise CatalogSyncError("INVALID_PAYLOAD", f"invalid capability {k!r}={v!r}")
            caps[k] = v

    pricing_obj: PricingInfo | None = None
    raw_pricing = raw.get("pricing")
    if raw_pricing is not None:
        if not isinstance(raw_pricing, Mapping):
            raise CatalogSyncError("INVALID_PAYLOAD", "pricing must be an object")
        inp = raw_pricing.get("input_micro_usd_per_1m")
        outp = raw_pricing.get("output_micro_usd_per_1m")
        cached = raw_pricing.get("cached_micro_usd_per_1m")
        for pname, pval in (("input", inp), ("output", outp), ("cached", cached)):
            if pval is not None and (isinstance(pval, bool) or not isinstance(pval, int) or pval < 0):
                raise CatalogSyncError("INVALID_PAYLOAD", f"pricing {pname} must be a non-negative integer")
        pricing_obj = PricingInfo(
            input_micro_usd_per_1m=inp,
            output_micro_usd_per_1m=outp,
            cached_micro_usd_per_1m=cached,
            currency=str(raw_pricing.get("currency", "USD")),
            unit=str(raw_pricing.get("unit", "1M_tokens")),
            region=str(raw_pricing.get("region", "global")),
            contract=str(raw_pricing.get("contract", "standard")),
            pricing_generation=int(raw_pricing.get("pricing_generation", 1)),
        )

    avail = raw.get("availability", "unverified")
    if avail not in ("verified", "unverified", "deprecated", "unavailable"):
        raise CatalogSyncError("INVALID_PAYLOAD", f"invalid availability {avail!r}")

    return ModelMetadataRecord(
        provider_id=str(raw["provider_id"]),
        model_id=str(raw["model_id"]),
        version_id=str(raw.get("version_id") or raw["model_id"]).strip()[:128],
        display_name=str(raw["display_name"]),
        source=str(raw["source"]),
        observed_at=str(raw["observed_at"]),
        availability=avail,
        is_new=bool(raw.get("is_new", False)),
        changed=bool(raw.get("changed", False)),
        deprecated=bool(raw.get("deprecated", False)),
        deprecation_date=str(raw["deprecation_date"]) if raw.get("deprecation_date") else None,
        replacement_model=str(raw["replacement_model"]) if raw.get("replacement_model") else None,
        capabilities=caps,
        max_context_tokens=max_ctx,
        max_output_tokens=max_out,
        pricing=pricing_obj,
    )


@dataclass(slots=True)
class SyncResult:
    scope: str
    status: str  # synced | skipped_disabled | rate_limited | mass_drop_retained | fenced_discarded
    model_count: int
    retry_after_s: float | None = None
    reason: str | None = None


class ModelCatalogSyncService:
    """Scheduled & manual catalog sync with dedup lock, 429 backoff, mass-drop guard, and generation fencing."""

    PUBLIC_SYNC_INTERVAL_S = PUBLIC_SYNC_INTERVAL_S
    CONNECTION_SYNC_INTERVAL_S = CONNECTION_SYNC_INTERVAL_S
    MANUAL_SYNC_COOLDOWN_S = MANUAL_SYNC_COOLDOWN_S

    def __init__(
        self,
        *,
        now_fn: Callable[[], float] | None = None,
        external_sync_enabled: bool = True,
        max_payload_bytes: int = MAX_PAYLOAD_BYTES,
        max_model_count: int = MAX_MODEL_COUNT,
    ) -> None:
        self._now = now_fn if now_fn is not None else time.monotonic
        self.external_sync_enabled = external_sync_enabled
        self._max_payload_bytes = max_payload_bytes
        self._max_model_count = max_model_count
        self._locks: dict[str, asyncio.Lock] = {}
        self._snapshots: dict[str, dict[str, ModelMetadataRecord]] = {}
        self._last_sync_at: dict[str, float] = {}
        self._last_manual_sync_at: dict[str, float] = {}
        self._rate_limit_until: dict[str, float] = {}

    def _lock_for(self, scope: str) -> asyncio.Lock:
        lock = self._locks.get(scope)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[scope] = lock
        return lock

    def get_snapshot(self, scope: str) -> dict[str, ModelMetadataRecord]:
        return dict(self._snapshots.get(scope, {}))

    def is_due(self, scope: str, *, is_public: bool) -> bool:
        last = self._last_sync_at.get(scope)
        if last is None:
            return True
        interval = self.PUBLIC_SYNC_INTERVAL_S if is_public else self.CONNECTION_SYNC_INTERVAL_S
        return (self._now() - last) >= interval

    def load_bundled_snapshot(self) -> dict[str, ModelMetadataRecord]:
        """Load static bundled metadata without ever importing litellm."""
        grouped: dict[str, list[ModelMetadataRecord]] = {}
        for item in (*BUNDLED_LITELLM_STATIC_MODELS, *BUNDLED_MODELS_DEV_SNAPSHOT):
            rec = record_from_dict(item)
            key = f"{rec.provider_id}:{rec.model_id}"
            grouped.setdefault(key, []).append(rec)
        merged = {k: merge_model_metadata(v) for k, v in grouped.items()}
        self._snapshots["public"] = merged
        return dict(merged)

    def _validate_payload(self, raw_items: Any) -> list[ModelMetadataRecord]:
        if not isinstance(raw_items, list):
            raise CatalogSyncError("INVALID_PAYLOAD", "sync payload must be a list of model records")
        if len(raw_items) > self._max_model_count:
            raise CatalogSyncError("PAYLOAD_TOO_MANY_MODELS", f"model count exceeds limit {self._max_model_count}")
        encoded = json.dumps(raw_items, default=str).encode("utf-8")
        if len(encoded) > self._max_payload_bytes:
            raise CatalogSyncError("PAYLOAD_TOO_LARGE", f"payload exceeds {self._max_payload_bytes} bytes")
        records: list[ModelMetadataRecord] = []
        for item in raw_items:
            if isinstance(item, ModelMetadataRecord):
                records.append(item)
            else:
                records.append(record_from_dict(item))
        return records

    async def sync_scope(
        self,
        scope: str,
        fetcher: Callable[[], Awaitable[list[dict[str, Any]] | list[ModelMetadataRecord]]],
        *,
        is_public: bool = False,
        manual: bool = False,
        expected_generation: int | None = None,
        generation_check: Callable[[], int | None] | None = None,
    ) -> SyncResult:
        if is_public and not self.external_sync_enabled:
            return SyncResult(
                scope=scope,
                status="skipped_disabled",
                model_count=len(self._snapshots.get(scope, {})),
                reason="external_sync_disabled",
            )

        lock = self._lock_for(scope)
        async with lock:
            now = self._now()
            rl_until = self._rate_limit_until.get(scope, 0.0)
            if now < rl_until:
                return SyncResult(
                    scope=scope,
                    status="rate_limited",
                    model_count=len(self._snapshots.get(scope, {})),
                    retry_after_s=rl_until - now,
                    reason="rate_limit_backoff",
                )

            if manual:
                last_manual = self._last_manual_sync_at.get(scope)
                if last_manual is not None:
                    elapsed = now - last_manual
                    if elapsed < self.MANUAL_SYNC_COOLDOWN_S:
                        raise SyncCooldownError(self.MANUAL_SYNC_COOLDOWN_S - elapsed)
            # Re-check generation before fetching.
            if generation_check is not None and expected_generation is not None:
                current_gen = generation_check()
                if current_gen is None or current_gen != expected_generation:
                    return SyncResult(
                        scope=scope,
                        status="fenced_discarded",
                        model_count=len(self._snapshots.get(scope, {})),
                        reason="generation_changed_or_deleted",
                    )

            try:
                raw_payload = await fetcher()
            except CatalogSyncError as exc:
                if exc.code == "RATE_LIMITED" and exc.retry_after_s is not None:
                    self._rate_limit_until[scope] = self._now() + max(0.0, exc.retry_after_s)
                    return SyncResult(
                        scope=scope,
                        status="rate_limited",
                        model_count=len(self._snapshots.get(scope, {})),
                        retry_after_s=exc.retry_after_s,
                        reason="upstream_429",
                    )
                raise
            except Exception as exc:
                status_code = getattr(exc, "status_code", None)
                if status_code == 429:
                    retry_after = float(getattr(exc, "retry_after", 60.0))
                    self._rate_limit_until[scope] = self._now() + max(0.0, retry_after)
                    return SyncResult(
                        scope=scope,
                        status="rate_limited",
                        model_count=len(self._snapshots.get(scope, {})),
                        retry_after_s=retry_after,
                        reason="upstream_429",
                    )
                raise

            # Re-check generation AFTER fetching (fencing against delete/rotate mid-sync).
            if generation_check is not None and expected_generation is not None:
                current_gen = generation_check()
                if current_gen is None or current_gen != expected_generation:
                    return SyncResult(
                        scope=scope,
                        status="fenced_discarded",
                        model_count=len(self._snapshots.get(scope, {})),
                        reason="generation_changed_or_deleted_mid_sync",
                    )

            prev = self._snapshots.get(scope, {})
            try:
                parsed = self._validate_payload(raw_payload)
            except CatalogSyncError:
                if prev:
                    return SyncResult(
                        scope=scope,
                        status="mass_drop_retained",
                        model_count=len(prev),
                        reason="corrupt_payload_retained_last_known_good",
                    )
                raise

            new_map: dict[str, ModelMetadataRecord] = {}
            for rec in parsed:
                key = f"{rec.provider_id}:{rec.model_id}"
                new_map[key] = rec

            # Mass-drop guard on deduplicated model keys: retain last known good if empty or >50% vanish.
            if prev and (len(new_map) == 0 or len(new_map) < len(prev) * MASS_DROP_THRESHOLD):
                return SyncResult(
                    scope=scope,
                    status="mass_drop_retained",
                    model_count=len(prev),
                    reason=f"mass_drop_detected ({len(prev)} -> {len(new_map)})",
                )

            for key, rec in new_map.items():
                if key not in prev:
                    rec.is_new = True

            self._snapshots[scope] = new_map
            ts = self._now()
            self._last_sync_at[scope] = ts
            if manual:
                self._last_manual_sync_at[scope] = ts

            return SyncResult(scope=scope, status="synced", model_count=len(new_map))
