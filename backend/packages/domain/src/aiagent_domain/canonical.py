"""Canonical JSON and digests used for request hashes, snapshot identities and approval binding."""

from __future__ import annotations

import copy
import hashlib
import json
import math
from typing import Any, TypeVar

_T = TypeVar("_T")

_orjson: Any
try:
    import orjson as _orjson
except ImportError:  # pragma: no cover
    _orjson = None


def _has_nonfinite_float(obj: Any) -> bool:
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, dict):
        return any(_has_nonfinite_float(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_has_nonfinite_float(v) for v in obj)
    return False


def canonical_json_bytes(obj: Any) -> bytes:
    """Compact, key-sorted UTF-8 canonical JSON bytes (allow_nan=False).

    Uses stdlib `json.dumps` so float formatting (e.g. `< 1e-4`), container subclasses,
    and strict JSON type rejection remain 100% byte-for-byte identical across all services
    and persisted HMAC/SHA-256 digests.
    """
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def fast_json_dumps_bytes(obj: Any, *, allow_nan: bool = False) -> bytes:
    """Fast compact UTF-8 JSON bytes for non-signature hot paths (API responses, SSE, telemetry)."""
    if _orjson is not None:
        try:
            res: bytes = _orjson.dumps(obj)
        except TypeError:
            return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=allow_nan).encode("utf-8")
        if not allow_nan and b"null" in res and _has_nonfinite_float(obj):
            raise ValueError("Out of range float values are not JSON compliant")
        return res
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=allow_nan).encode("utf-8")


def fast_json_dumps(obj: Any, *, allow_nan: bool = False) -> str:
    return fast_json_dumps_bytes(obj, allow_nan=allow_nan).decode("utf-8")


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


def _fast_clone_inner(obj: _T) -> _T:
    t = type(obj)
    if t is dict:
        d: dict[Any, Any] = obj  # type: ignore[assignment]
        return {k: _fast_clone_inner(v) for k, v in d.items()}  # type: ignore[return-value]
    if t is list:
        lst: list[Any] = obj  # type: ignore[assignment]
        return [_fast_clone_inner(v) for v in lst]  # type: ignore[return-value]
    if t is str or t is int or t is float or t is bool or obj is None:
        return obj
    if t is tuple:
        tup: tuple[Any, ...] = obj  # type: ignore[assignment]
        return tuple(_fast_clone_inner(v) for v in tup)  # type: ignore[return-value]
    return copy.deepcopy(obj)


def fast_clone(obj: _T) -> _T:
    """Type-preserving fast deep clone for JSON-like dicts/lists/tuples (~4x faster than copy.deepcopy).

    Falls back to `copy.deepcopy` on cyclic structures so callers never hit `RecursionError`.
    """
    try:
        return _fast_clone_inner(obj)
    except RecursionError:
        return copy.deepcopy(obj)
