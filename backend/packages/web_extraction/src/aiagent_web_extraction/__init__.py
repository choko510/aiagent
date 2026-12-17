"""AI-06: Isolated offline deterministic Web Extraction Engine.

Parser stack decision (2026-11):
- Uses `lxml` (BSD-3-Clause) + `beautifulsoup4` (MIT) + `cssselect` (BSD-3-Clause) directly.
- Evaluated `scrapling` 0.5.2 on PyPI (BSD-3-Clause; base deps: lxml, cssselect, orjson, tld, w3lib,
  typing_extensions; browser/stealth deps like curl_cffi/patchright/playwright are optional under
  `[fetchers]`). Chose `lxml` + `beautifulsoup4` + `cssselect` directly so the runtime/worker carries
  zero `StealthyFetcher`/`Fetcher` code surface and retains direct control over
  `lxml.html.HTMLParser(resolve_entities=False, no_network=True)`."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

PARSER_NAME = "aiagent-web-extraction"
PARSER_VERSION = "1.0.0"

if TYPE_CHECKING:
    from .adapters import (
        CanonicalObservationPort,
        resolve_locator_against_bytes,
        resolve_locator_node_against_bytes,
        to_canonical_observation_snapshot,
        verify_locator_against_bytes,
    )

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "CanonicalObservationPort": (".adapters", "CanonicalObservationPort"),
    "resolve_locator_against_bytes": (".adapters", "resolve_locator_against_bytes"),
    "resolve_locator_node_against_bytes": (".adapters", "resolve_locator_node_against_bytes"),
    "to_canonical_observation_snapshot": (".adapters", "to_canonical_observation_snapshot"),
    "verify_locator_against_bytes": (".adapters", "verify_locator_against_bytes"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name, __name__), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "PARSER_NAME",
    "PARSER_VERSION",
    "CanonicalObservationPort",
    "resolve_locator_against_bytes",
    "resolve_locator_node_against_bytes",
    "to_canonical_observation_snapshot",
    "verify_locator_against_bytes",
]
