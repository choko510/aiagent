"""Canonical JSON and digests used for request hashes, snapshot identities and approval binding."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any

_orjson: Any
try:
    import orjson as _orjson
except ImportError:  # pragma: no cover
    _orjson = None


def _has_nonfinite_float(obj: Any) -> bool:
    t = type(obj)
    if t is float:
        return not math.isfinite(obj)
    if t is dict:
        return any(_has_nonfinite_float(v) for v in obj.values())
    if t is list or t is tuple:
        return any(_has_nonfinite_float(v) for v in obj)
    return False


def canonical_json_bytes(obj: Any) -> bytes:
    """Compact, key-sorted UTF-8 canonical JSON bytes (allow_nan=False).

    Uses `orjson` on the fast path (~6-7x faster than stdlib `json.dumps`) and falls back
    to stdlib `json.dumps` on non-64-bit ints or non-str dict keys, preserving byte-for-byte
    equivalence for HMAC signatures and SHA-256 digests.
    """
    if _orjson is not None:
        try:
            raw: bytes = _orjson.dumps(obj, option=_orjson.OPT_SORT_KEYS)
        except TypeError:
            return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode(
                "utf-8"
            )
        if b"null" in raw and _has_nonfinite_float(obj):
            raise ValueError("Out of range float values are not JSON compliant")
        return raw
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def canonical_json(obj: Any) -> str:
    return canonical_json_bytes(obj).decode("utf-8")


def fast_json_dumps_bytes(obj: Any) -> bytes:
    """Fast compact UTF-8 JSON bytes for non-signature hot paths (SSE, telemetry, cache)."""
    if _orjson is not None:
        try:
            res: bytes = _orjson.dumps(obj)
            return res
        except TypeError:
            pass
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def fast_json_dumps(obj: Any) -> str:
    return fast_json_dumps_bytes(obj).decode("utf-8")


def fast_json_loads(raw: str | bytes | bytearray | memoryview) -> Any:
    if _orjson is not None:
        return _orjson.loads(raw)
    if isinstance(raw, (bytes, bytearray)):
        return json.loads(raw.decode("utf-8"))
    if isinstance(raw, memoryview):
        return json.loads(bytes(raw).decode("utf-8"))
    return json.loads(raw)


def sha256_hex(obj: Any) -> str:
    """Full 64-hex SHA-256 of the canonical JSON form."""
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
