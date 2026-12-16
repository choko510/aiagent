"""Thin re-export wrapper for the canonical catalog implementation in aiagent_core.marketplace_catalog."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

try:
    from aiagent_core import marketplace_catalog as _canonical
except ModuleNotFoundError:
    _core_src = Path(__file__).resolve().parents[3] / "packages" / "core" / "src"
    if _core_src.is_dir() and str(_core_src) not in sys.path:
        sys.path.insert(0, str(_core_src))
    from aiagent_core import marketplace_catalog as _canonical

from aiagent_core.marketplace_catalog import (  # noqa: F401
    BASE_URLS,
    MAX_CURSOR_LENGTH,
    MAX_ID_LENGTH,
    MAX_QUERY_LENGTH,
    MAX_RESPONSE_BYTES,
    CachedJSONTransport,
    CatalogError,
    CatalogService,
    FixedSourceHTTP,
    JSONTransport,
    _catalog_id,
    _clawhub_item,
    _mcp_item,
    _read_id,
    time,
)

__all__ = [name for name in dir(_canonical) if not name.startswith("__")]


def __getattr__(name: str) -> Any:
    return getattr(_canonical, name)
