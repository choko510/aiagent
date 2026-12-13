"""Fixed-binary Tesseract adapter with EXIF inverse coordinate mapping.

The command line is built only from constants and a validated language tag
list. No document text, file name or environment value is interpolated into
the command. Output and wall time are capped, and the language pack version is
recorded so cached coordinates are invalidated when it changes.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import time
from hashlib import sha256
from pathlib import Path
from typing import Any

from .base import OcrRegion, OcrResult

_LANGS = re.compile(r"^[a-z][a-z0-9_+]{0,63}$")
_MAX_OUTPUT = 4 * 1024 * 1024
_DEFAULT_TESSDATA_DIRS = (
    "/usr/share/tesseract-ocr/5/tessdata",
    "/usr/share/tesseract-ocr/4.00/tessdata",
    "/usr/share/tessdata",
)


class TesseractUnavailable(RuntimeError):
    pass


def exif_inverse_matrix(orientation: int, width: int, height: int) -> tuple[tuple[int, int, int], ...]:
    """Return the exact 3x3 affine matrix mapping transposed upright pixels back to raw source (width x height)."""
    w = max(1, int(width))
    h = max(1, int(height))
    if orientation == 2:
        return ((-1, 0, w), (0, 1, 0), (0, 0, 1))
    if orientation == 3:
        return ((-1, 0, w), (0, -1, h), (0, 0, 1))
    if orientation == 4:
        return ((1, 0, 0), (0, -1, h), (0, 0, 1))
    if orientation == 5:
        return ((0, 1, 0), (1, 0, 0), (0, 0, 1))
    if orientation == 6:
        return ((0, 1, 0), (-1, 0, h), (0, 0, 1))
    if orientation == 7:
        return ((0, -1, w), (-1, 0, h), (0, 0, 1))
    if orientation == 8:
        return ((0, -1, w), (1, 0, 0), (0, 0, 1))
    return ((1, 0, 0), (0, 1, 0), (0, 0, 1))


def inverse_transform_bbox(
    left: int,
    top: int,
    right: int,
    bottom: int,
    orientation: int,
    width: int,
    height: int,
) -> tuple[int, int, int, int]:
    """Map an upright transposed pixel bounding box back to raw unrotated source image coordinates."""
    if orientation == 1 or not (1 <= orientation <= 8):
        return (left, top, right, bottom)
    m = exif_inverse_matrix(orientation, width, height)
    corners = ((left, top), (right, top), (left, bottom), (right, bottom))
    xs = [m[0][0] * x + m[0][1] * y + m[0][2] for x, y in corners]
    ys = [m[1][0] * x + m[1][1] * y + m[1][2] for x, y in corners]
    x0 = max(0, min(width, *xs))
    y0 = max(0, min(height, *ys))
    x1 = max(x0, min(width, max(xs)))
    y1 = max(y0, min(height, max(ys)))
    return (x0, y0, x1, y1)


def _transpose_and_strip_exif(image: bytes, orientation: int) -> tuple[bytes, int, int] | None:
    """Transpose image to upright display orientation via Pillow and strip all EXIF/GPS metadata."""
    try:
        from PIL import Image, ImageOps
    except ImportError:
        return None
    try:
        with Image.open(io.BytesIO(image)) as raw_img:
            orig_w, orig_h = raw_img.size
            if orientation != 1:
                # Apply EXIF transpose based on the detected orientation even if container EXIF differs.
                exif = raw_img.getexif()
                upright: Any
                if exif.get(0x0112) == orientation:
                    upright = ImageOps.exif_transpose(raw_img)
                else:
                    upright = _apply_orientation(raw_img, orientation)
            else:
                upright = raw_img.copy()
            # Re-encode as clean PNG without EXIF/GPS/comment metadata.
            clean = Image.new(upright.mode if upright.mode in {"L", "RGB", "RGBA"} else "RGB", upright.size)
            clean.paste(upright.convert(clean.mode))
            buf = io.BytesIO()
            clean.save(buf, format="PNG")
            return buf.getvalue(), orig_w, orig_h
    except Exception:
        return None


def _apply_orientation(img: object, orientation: int) -> object:
    from PIL import Image

    trans = getattr(Image, "Transpose", Image)
    mapping = {
        2: trans.FLIP_LEFT_RIGHT,
        3: trans.ROTATE_180,
        4: trans.FLIP_TOP_BOTTOM,
        5: trans.TRANSPOSE,
        6: trans.ROTATE_270,
        7: trans.TRANSVERSE,
        8: trans.ROTATE_90,
    }
    op = mapping.get(orientation)
    return img.transpose(op) if op is not None else img.copy()  # type: ignore[attr-defined]


class TesseractOcr:
    def __init__(self, *, binary: str = "tesseract", timeout_seconds: int = 20, max_regions: int = 20) -> None:
        self._binary = binary
        self._timeout = timeout_seconds
        self._max_regions = max_regions
        self._version: str | None = None

    def available(self) -> bool:
        return shutil.which(self._binary) is not None

    def run(
        self,
        image: bytes,
        *,
        languages: str = "jpn+eng",
        exif_orientation: int = 1,
        source_width_px: int | None = None,
        source_height_px: int | None = None,
    ) -> OcrResult:
        if not _LANGS.fullmatch(languages):
            raise ValueError("invalid OCR language tag")
        if not self.available():
            raise TesseractUnavailable("tesseract binary is not installed")

        ocr_input = image
        applied_exif_inverse = False
        orig_w = source_width_px
        orig_h = source_height_px
        if exif_orientation != 1 and 1 <= exif_orientation <= 8:
            transposed = _transpose_and_strip_exif(image, exif_orientation)
            if transposed is not None:
                ocr_input, detected_w, detected_h = transposed
                orig_w = orig_w or detected_w
                orig_h = orig_h or detected_h
                applied_exif_inverse = True

        started = time.monotonic()
        try:
            proc = subprocess.run(  # noqa: S603 - fixed binary and constant arguments
                [self._binary, "stdin", "stdout", "-l", languages, "--psm", "6", "tsv"],
                input=ocr_input,
                capture_output=True,
                timeout=self._timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError("tesseract timeout") from exc
        if time.monotonic() - started > self._timeout:
            raise TimeoutError("tesseract timeout")
        if proc.returncode != 0:
            raise TesseractUnavailable(f"tesseract exited {proc.returncode}")
        if len(proc.stdout) > _MAX_OUTPUT:
            raise TesseractUnavailable("tesseract output exceeds limit")

        regions = _parse_tsv(proc.stdout.decode("utf-8", "replace"), self._max_regions)
        if applied_exif_inverse and orig_w and orig_h:
            mapped: list[OcrRegion] = []
            for r in regions:
                x0, y0, x1, y1 = inverse_transform_bbox(
                    r.left,
                    r.top,
                    r.left + max(1, r.width),
                    r.top + max(1, r.height),
                    exif_orientation,
                    orig_w,
                    orig_h,
                )
                mapped.append(
                    OcrRegion(
                        text=r.text,
                        confidence=r.confidence,
                        left=x0,
                        top=y0,
                        width=max(1, x1 - x0),
                        height=max(1, y1 - y0),
                        line=r.line,
                        page=r.page,
                    )
                )
            regions = mapped
            transform_id = f"ocr:exif-inv-{exif_orientation}:1"
        else:
            transform_id = "ocr:raw-pixels:1"

        text = "\n".join(r.text for r in regions if r.text)
        return OcrResult(
            text=text,
            regions=tuple(regions),
            engine="tesseract",
            engine_version=self.version(),
            languages=languages,
            language_pack_digest=self.language_pack_digest(languages),
            transform_id=transform_id,
        )

    def version(self) -> str:
        if self._version is not None:
            return self._version
        try:
            proc = subprocess.run(  # noqa: S603
                [self._binary, "--version"], capture_output=True, timeout=5, check=False
            )
            first = proc.stdout.decode("utf-8", "replace").splitlines()[0] if proc.stdout else "unknown"
        except (OSError, subprocess.TimeoutExpired):
            first = "unknown"
        self._version = first[:120]
        return self._version

    def language_pack_digest(self, languages: str) -> str:
        roots = []
        env_root = os.environ.get("TESSDATA_PREFIX")
        if env_root:
            roots.append(Path(env_root))
        roots.extend(Path(p) for p in _DEFAULT_TESSDATA_DIRS)
        for root in roots:
            if not root.is_dir():
                continue
            digest = sha256()
            all_found = True
            for lang in sorted(set(languages.split("+"))):
                path = root / f"{lang}.traineddata"
                if not path.is_file():
                    all_found = False
                    break
                with path.open("rb") as handle:
                    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                        digest.update(chunk)
            if all_found:
                return f"sha256:{digest.hexdigest()}"
        return "unverified"


def _parse_tsv(tsv: str, max_regions: int) -> list[OcrRegion]:
    lines = tsv.splitlines()
    if not lines:
        return []
    header = lines[0].split("\t")
    index = {name: i for i, name in enumerate(header)}
    required = {"text", "conf", "left", "top", "width", "height"}
    if not required <= set(index):
        return []
    regions: list[OcrRegion] = []
    for line in lines[1:]:
        parts = line.split("\t")
        if len(parts) < len(header):
            continue
        text = parts[index["text"]].strip()
        if not text:
            continue
        try:
            confidence = float(parts[index["conf"]])
            left = int(parts[index["left"]])
            top = int(parts[index["top"]])
            width = int(parts[index["width"]])
            height = int(parts[index["height"]])
        except ValueError:
            continue
        if confidence < 0:
            continue
        regions.append(
            OcrRegion(
                text=text,
                confidence=max(0.0, min(100.0, confidence)),
                left=left,
                top=top,
                width=width,
                height=height,
                line=int(parts[index["page_num"]]) if "page_num" in index and parts[index["page_num"]].isdigit() else 0,
            )
        )
        if len(regions) >= max_regions:
            break
    return regions
