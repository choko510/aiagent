# CAMP-G R1 — Production Dependency Closure (`SPEC-GAP-0005`, `SPEC-GAP-0006`, `SPEC-GAP-0012`)

## 1. Scope & Closure Summary

R1 closes the production dependency gaps for `aiagent-multimodal` and `aiagent-artifact-generation` across Python packaging (`pyproject.toml` + `backend/uv.lock`), Docker runtime images (`deploy/docker/Dockerfile`), post-build smoke verification (`deploy/docker/build.sh`), and explicit `ADOPTED` vs `CANDIDATE_ONLY` library classification.

| Gap ID | Requirement | Resolution |
|---|---|---|
| `SPEC-GAP-0005` | Production OCR (`tesseract-ocr`, `eng` + `jpn`), PDF utilities (`poppler-utils`), and Japanese fonts in multimodal/artifact Docker images while keeping lean control images small | Conditionally installed in `deploy/docker/Dockerfile` only when `aiagent_multimodal` or `aiagent_artifact_generation` is present in `/opt/venv` (`api`, `gateways`, `all`). `runtime`, `sentinel`, `migrate`, and `cell` remain lean. Smoke assertions added in `deploy/docker/build.sh`. |
| `SPEC-GAP-0006` | `pdfplumber` must be a core production dependency rather than an optional extra | Promoted `pdfplumber>=0.11.10,<0.12` from `[project.optional-dependencies].pdf` to `[project].dependencies` in `backend/packages/multimodal/pyproject.toml` (keeping `pdf = []` for backward compatibility) and locked in `backend/uv.lock`. |
| `SPEC-GAP-0012` | `Pillow` core dependency alignment for EXIF/image quality checks and explicit `CANDIDATE_ONLY` clarity for `PyMuPDF` / `PaddleOCR` | Promoted `Pillow>=12.2,<14` to `[project].dependencies` (keeping `image = []`), exported `ADOPTED_PARSING_LIBRARIES` and `CANDIDATE_ONLY_LIBRARIES` in `aiagent_multimodal.__init__`, and updated `docs/15-multimodal/multimodal-ingestion.md`. |

## 2. Locked Python Dependencies (`backend/uv.lock`)

Verified via `uv export --locked --no-dev --no-hashes --no-editable --package aiagent-multimodal`:

| Package | Locked Version | License | Role |
|---|---|---|---|
| `pdfplumber` | `0.11.11` | MIT | Core PDF text, layout, and table extraction (`aiagent-multimodal`) |
| `pdfminer.six` | `20260107` | MIT | Transitive PDF parser engine for `pdfplumber` |
| `pypdfium2` | `5.15.2` | Apache-2.0 / BSD-3-Clause | Transitive PDF rasterizer for `pdfplumber` |
| `pillow` | `13.0.0` | MIT-CMU | Core image decoding, EXIF orientation normalization, and quality checks (`aiagent-multimodal`) |
| `cryptography` | `50.0.2` | Apache-2.0 / BSD-3-Clause | Blob encryption & integrity (`aiagent-multimodal`, `aiagent-artifact-generation`) |
| `python-docx` | `1.2.0` | MIT | DOCX generation & inspection (`aiagent-artifact-generation`) |
| `openpyxl` | `3.1.5` | MIT | XLSX inspection (`aiagent-artifact-generation`) |
| `XlsxWriter` | `3.3.5` | BSD-2-Clause | XLSX generation (`aiagent-artifact-generation`) |
| `python-pptx` | `1.0.2` | MIT | Default PPTX generation & inspection (`aiagent-artifact-generation`) |
| `reportlab` | `4.5.1` | BSD-3-Clause | PDF generation (`aiagent-artifact-generation`) |
| `matplotlib` | `3.11.2` | PSF-based | PNG/SVG chart rendering (`aiagent-artifact-generation`) |
| `Jinja2` | `3.1.6` | BSD-3-Clause | CSP-protected HTML generation (`aiagent-artifact-generation`) |

## 3. System APT Packages, Licenses & Image Size Delta

Measured via `apt-cache show` against Debian 12 (`python:3.13-slim` base):

| APT Package | Version | License | Download Size | Installed Size | Adopted? |
|---|---|---|---|---|---|
| `tesseract-ocr` | `5.3.0-2` | Apache-2.0 | 0.40 MB | 2.14 MiB | **Adopted** |
| `tesseract-ocr-eng` | `1:4.1.0-2` | Apache-2.0 | 1.59 MB | 4.03 MiB | **Adopted** |
| `tesseract-ocr-jpn` | `1:4.1.0-2` | Apache-2.0 | 1.39 MB | 2.43 MiB | **Adopted** |
| `poppler-utils` | `22.12.0-2+deb12u3` | GPL-2.0+ (CLI subprocess, no linking) | 0.19 MB | 0.72 MiB | **Adopted** |
| `fonts-ipafont-gothic` | `00303-23` | IPA Font License v1.0 | 3.51 MB | 12.22 MiB | **Adopted** |
| `fonts-noto-cjk` | `1:20220127+repack1-1` | SIL OFL 1.1 | 56.55 MB | 91.00 MiB | Not selected (replaced by `fonts-ipafont-gothic`) |

### Font Selection Rationale (`fonts-ipafont-gothic` vs `fonts-noto-cjk`)
1. **Size savings**: `fonts-ipafont-gothic` adds **12.22 MiB** installed vs **91.00 MiB** for `fonts-noto-cjk`, saving **~78.8 MiB** per multimodal/artifact image.
2. **Direct ReportLab `.ttf` compatibility**: `fonts-ipafont-gothic` installs a standalone static TrueType font at `/usr/share/fonts/opentype/ipafont-gothic/ipag.ttf` (already listed in `_CJK_STATIC_TTF_CANDIDATES` in `renderers.py`), avoiding `.ttc` TrueType Collection subfont indexing issues in ReportLab `TTFont`.
3. **Total Docker image delta**: Including transitive shared libraries (`libtesseract5`, `liblept5`, `libpoppler*`, `fontconfig`), the conditional multimodal/artifact layer adds approximately **~45–55 MiB** uncompressed (~20 MiB compressed) ONLY to `api`, `gateways`, and `all`.

### Image Matrix & CPU/RAM Overhead

| Image | Includes `aiagent-multimodal` / `aiagent-artifact-generation`? | Installs OCR + Poppler + `fonts-ipafont-gothic`? | Incremental Runtime Overhead |
|---|---|---|---|
| `api` | Yes | **Yes** | Idle RAM: 0 MiB (CLI invoked per-job); peak OCR subprocess ~80–150 MiB RAM / 1 CPU core bounded by job limits |
| `gateways` | Yes | **Yes** | Same as `api` |
| `all` | Yes | **Yes** | Same as `api` |
| `runtime` | No | **No** (stays lean) | 0 MiB |
| `sentinel` | No | **No** (stays lean) | 0 MiB |
| `migrate` | No | **No** (stays lean) | 0 MiB |
| `cell` | No (`Dockerfile.cell` carries only `domain`, `sandbox`, Playwright/Chromium) | **No** (stays lean) | 0 MiB |

## 4. Formally Adopted vs `CANDIDATE_ONLY` Libraries

| Library | Status | Runtime Installed? | Rationale |
|---|---|---|---|
| `pdfplumber` (`0.11.11`) | **Formally Adopted** (`ADOPTED_CORE_DEPENDENCY`) | Yes | MIT license; deterministic bbox + table extraction |
| `Pillow` (`13.0.0`) | **Formally Adopted** (`ADOPTED_CORE_DEPENDENCY`) | Yes | MIT-CMU license; EXIF normalization & image quality validation |
| `Tesseract OCR` (`5.3.0`, `eng` + `jpn`) | **Formally Adopted** (`ADOPTED_SYSTEM_RUNTIME`) | Yes (`api`/`gateways`/`all`) | Apache-2.0; lightweight CPU-only OCR subprocess |
| `PyMuPDF` (`fitz`) | **`CANDIDATE_ONLY`** | **No** | AGPLv3 / commercial licensing unresolved; excluded from production dependencies |
| `PaddleOCR` | **`CANDIDATE_ONLY`** | **No** | Heavy ML runtime and model weight footprint; excluded from production dependencies |

## 5. Post-Build Smoke Verification (`deploy/docker/build.sh`)

When `deploy/docker/build.sh --verify-entrypoints` runs:
* `api`, `gateways`, and `all` assert:
  1. `import pdfplumber, PIL, pypdfium2, docx, openpyxl, pptx, reportlab` succeeds.
  2. `shutil.which("tesseract")` and `shutil.which("pdftoppm")` are non-null.
  3. `tesseract --list-langs` contains both `eng` and `jpn`.
  4. `/usr/share/fonts/opentype/ipafont-gothic/ipag.ttf` exists.
* `runtime`, `sentinel`, and `migrate` assert `shutil.which("tesseract") is None` (verifying lean control-plane isolation).
