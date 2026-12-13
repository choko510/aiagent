"""Safe multimodal ingestion (15-01, CAMP-G R1).

The package keeps four boundaries explicit:

* a raw byte is **untrusted input** and never becomes a model instruction;
* a parser result is a **candidate**, not verified evidence;
* a locator binds a candidate to the immutable source artifact and SHA-256;
* production parsing requires a fail-closed isolation attestation (never a
  silent fallback inside the trusted runtime).

Formally adopted parsing engines (required in production multimodal images):
* ``pdfplumber`` (MIT) — PDF text, layout, and table extraction (core dependency).
* ``Pillow`` (MIT-CMU) — image decoding, EXIF orientation normalization, and
  quality checks (core dependency).
* ``Tesseract`` (Apache-2.0) — system OCR binary with ``eng`` and ``jpn``
  traineddata (installed in multimodal/artifact Docker images).

Explicitly ``CANDIDATE_ONLY`` (not adopted, not installed):
* ``PyMuPDF`` — AGPLv3 / commercial licensing unresolved; excluded from runtime.
* ``PaddleOCR`` — heavy ML runtime and model weight footprint; excluded from runtime.

Parsers still import optional system/library hooks lazily so minimal dev/test
environments degrade with explicit warnings rather than silently altering meaning.
"""

from typing import Final

from .contracts import (
    MmiCandidate,
    MmiOutcomeV1,
    MmiRequestV1,
    MmiSource,
    MmiSourceLocator,
    canonical_parse_key,
)
from .errors import MmiError
from .limits import MmiLimits

ADOPTED_PARSING_LIBRARIES: Final[dict[str, str]] = {
    "pdfplumber": "ADOPTED_CORE_DEPENDENCY",
    "Pillow": "ADOPTED_CORE_DEPENDENCY",
    "Tesseract": "ADOPTED_SYSTEM_RUNTIME",
}

CANDIDATE_ONLY_LIBRARIES: Final[dict[str, str]] = {
    "PyMuPDF": "CANDIDATE_ONLY",
    "PaddleOCR": "CANDIDATE_ONLY",
}

__all__ = [
    "ADOPTED_PARSING_LIBRARIES",
    "CANDIDATE_ONLY_LIBRARIES",
    "MmiCandidate",
    "MmiError",
    "MmiLimits",
    "MmiOutcomeV1",
    "MmiRequestV1",
    "MmiSource",
    "MmiSourceLocator",
    "canonical_parse_key",
]
