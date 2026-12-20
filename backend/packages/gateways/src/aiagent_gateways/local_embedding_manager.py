"""Pinned local ONNX embedding model downloader and cache manager.

Design mirrors ``aiagent_multimodal.asr.model_manager`` with strict supply-chain
and SSRF hardening:
- Pinned Hugging Face commit SHA + exact byte size + SHA-256 for every file.
- HTTPS-only (port 443), host allowlist (``huggingface.co``, ``*.cdn.hf.co``,
  ``*.xethub.hf.co``), DNS resolution with public-IP enforcement, and pinned-IP
  TLS sockets with SNI + hostname verification on every redirect hop.
- Path-traversal and symlink containment checks on cache paths.
- Per-model ``fcntl.flock`` + in-process lock, disk-headroom precheck, atomic
  temp-file + ``os.replace``, and auto-generated ``manifest.json`` so
  ``LocalOnnxEmbeddingProvider`` verifies all files offline with zero network I/O.
- Zero top-level ``onnxruntime``, ``tokenizers``, ``numpy``, ``torch``, or
  ``transformers`` imports.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aiagent_core import config as core_config

HARRIER_ONNX_REPO_ID = "onnx-community/harrier-oss-v1-0.6b-ONNX"
HARRIER_ONNX_REVISION = "e4daffa011e666dcd2ff2a3c6c05084090ac314d"
_HARRIER_BASE_URL = f"https://huggingface.co/{HARRIER_ONNX_REPO_ID}/resolve/{HARRIER_ONNX_REVISION}"

ALLOWED_EXACT_HOSTS: frozenset[str] = frozenset({"huggingface.co"})
ALLOWED_HOST_SUFFIXES: tuple[str, ...] = (".cdn.hf.co", ".xethub.hf.co")

DISK_HEADROOM_BYTES: int = 64 * 1024 * 1024
DOWNLOAD_CHUNK_BYTES: int = 1024 * 1024
MAX_REDIRECTS: int = 10
DEFAULT_DOWNLOAD_TIMEOUT_SECONDS: float = 60.0
_ACTIVE_MODEL_FILENAME: str = "active_model.json"


_log = logging.getLogger(__name__)


class EmbeddingModelManagerError(RuntimeError):
    """Typed, public-safe error raised by ``LocalEmbeddingModelManager``."""

    def __init__(self, code: str, message: str, *, status_code: int = 500) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code

    def to_public_dict(self) -> dict[str, Any]:
        return {"error": self.code, "message": self.message}


@dataclass(frozen=True, slots=True)
class EmbeddingModelFileSpec:
    filename: str
    url: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True, slots=True)
class EmbeddingModelManifest:
    model_id: str
    display_name: str
    description: str
    precision: str
    dimensions: int
    pooling: str
    onnx_file: str
    repo_id: str
    revision: str
    license: str
    recommended_for: str
    files: tuple[EmbeddingModelFileSpec, ...]

    @property
    def total_size_bytes(self) -> int:
        return sum(spec.size_bytes for spec in self.files)


@dataclass(frozen=True, slots=True)
class EmbeddingModelVerificationResult:
    model_id: str
    is_valid: bool
    missing_files: tuple[str, ...] = ()
    corrupt_files: tuple[str, ...] = ()


@dataclass(slots=True)
class _DownloadProgress:
    state: str = "idle"  # idle | downloading | verifying | ready | failed
    downloaded_bytes: int = 0
    total_bytes: int = 0
    current_file: str = ""
    error: str = ""


_SHARED_HARRIER_TOKENIZER = EmbeddingModelFileSpec(
    filename="tokenizer.json",
    url=f"{_HARRIER_BASE_URL}/tokenizer.json",
    size_bytes=9_117_473,
    sha256="2320ebaed2032c36f5c539cb8531d0642a10024e164f1d81ebbe163b259e3ba5",
)

PINNED_EMBEDDING_MODELS: dict[str, EmbeddingModelManifest] = {
    "harrier-oss-v1-0.6b-int8": EmbeddingModelManifest(
        model_id="harrier-oss-v1-0.6b-int8",
        display_name="Harrier OSS v1 0.6B (INT8)",
        description="日本語・多言語対応の高精度ローカル Embedding モデル（標準推奨・約 682 MB）",
        precision="int8",
        dimensions=1024,
        pooling="last_token",
        onnx_file="model_quantized.onnx",
        repo_id=HARRIER_ONNX_REPO_ID,
        revision=HARRIER_ONNX_REVISION,
        license="MIT",
        recommended_for="標準（精度バランス重視）",
        files=(
            EmbeddingModelFileSpec(
                filename="model_quantized.onnx",
                url=f"{_HARRIER_BASE_URL}/onnx/model_quantized.onnx",
                size_bytes=393_942,
                sha256="3c7c03247bf681338ea079ca3875fa48d6b339bacd3abb6b7ce81afa5a357861",
            ),
            EmbeddingModelFileSpec(
                filename="model_quantized.onnx_data",
                url=f"{_HARRIER_BASE_URL}/onnx/model_quantized.onnx_data",
                size_bytes=706_117_632,
                sha256="95e9e447398ba3ef59d54888c820ee8c1b80e4373c56cc5d09b2358ee25d893c",
            ),
            _SHARED_HARRIER_TOKENIZER,
        ),
    ),
    "harrier-oss-v1-0.6b-q4": EmbeddingModelManifest(
        model_id="harrier-oss-v1-0.6b-q4",
        display_name="Harrier OSS v1 0.6B (Q4 軽量版)",
        description="省メモリ・高速ダウンロード向けの 4-bit 量子化モデル（16 GB RAM 環境向け・約 389 MB）",
        precision="q4",
        dimensions=1024,
        pooling="last_token",
        onnx_file="model_q4.onnx",
        repo_id=HARRIER_ONNX_REPO_ID,
        revision=HARRIER_ONNX_REVISION,
        license="MIT",
        recommended_for="省メモリ・高速導入",
        files=(
            EmbeddingModelFileSpec(
                filename="model_q4.onnx",
                url=f"{_HARRIER_BASE_URL}/onnx/model_q4.onnx",
                size_bytes=389_110,
                sha256="4a41218d088c2e31fd6a3953d838d08536a27e98cf987796104a9511f9d9a671",
            ),
            EmbeddingModelFileSpec(
                filename="model_q4.onnx_data",
                url=f"{_HARRIER_BASE_URL}/onnx/model_q4.onnx_data",
                size_bytes=398_813_184,
                sha256="5dee6d2aecd2657464eb80e833ce79593a94430c3abca3d0c1f5424f0713e59e",
            ),
            _SHARED_HARRIER_TOKENIZER,
        ),
    ),
}


def default_embedding_cache_dir(env: Mapping[str, str] | None = None) -> Path:
    """Resolve the managed cache directory for downloaded local embedding models."""
    e = env if env is not None else os.environ
    explicit = e.get("AIAGENT_MEMORY_EMBEDDING_CACHE_DIR", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    system_models = Path("/var/lib/aiagent/embedding-models")
    if system_models.is_dir() and os.access(system_models, os.W_OK):
        return system_models
    system_base = Path("/var/lib/aiagent")
    if system_base.is_dir() and os.access(system_base, os.W_OK):
        return system_models
    return Path.home() / ".cache" / "aiagent" / "embedding-models"


def is_allowed_download_host(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    if host in ALLOWED_EXACT_HOSTS:
        return True
    return any(host.endswith(suffix) and len(host) > len(suffix) for suffix in ALLOWED_HOST_SUFFIXES)


def _is_public_ip(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _validate_and_resolve_download_url(
    url: str,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[str, str, str]:
    """Validate URL (HTTPS, port 443, allowlisted host, public IPs) and return ``(url, host, pinned_ip)``."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise EmbeddingModelManagerError(
            "SSRF_BLOCKED",
            f"Only HTTPS downloads are allowed (got scheme {parsed.scheme!r})",
            status_code=403,
        )
    if parsed.username is not None or parsed.password is not None:
        raise EmbeddingModelManagerError(
            "SSRF_BLOCKED",
            "Credentials in download URL are forbidden",
            status_code=403,
        )
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname or not is_allowed_download_host(hostname):
        raise EmbeddingModelManagerError(
            "SSRF_BLOCKED",
            f"Download host is not in the allowlist: {hostname!r}",
            status_code=403,
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise EmbeddingModelManagerError("SSRF_BLOCKED", f"Invalid port in URL: {exc}", status_code=403) from exc
    if port is not None and port != 443:
        raise EmbeddingModelManagerError(
            "SSRF_BLOCKED",
            f"Only HTTPS port 443 is allowed (got {port})",
            status_code=403,
        )

    getaddrinfo_fn = resolver or socket.getaddrinfo
    try:
        infos = getaddrinfo_fn(hostname, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise EmbeddingModelManagerError(
            "DOWNLOAD_NETWORK_ERROR",
            f"Failed to resolve download host {hostname!r}: {exc}",
            status_code=503,
        ) from exc
    if not infos:
        raise EmbeddingModelManagerError(
            "DOWNLOAD_NETWORK_ERROR",
            f"DNS returned no addresses for {hostname!r}",
            status_code=503,
        )
    pinned_ip: str | None = None
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        try:
            if not _is_public_ip(ip_str):
                raise EmbeddingModelManagerError(
                    "SSRF_BLOCKED",
                    f"Download host {hostname!r} resolved to non-public IP {ip_str}",
                    status_code=403,
                )
        except ValueError as exc:
            raise EmbeddingModelManagerError(
                "SSRF_BLOCKED",
                f"Download host {hostname!r} returned invalid IP {ip_str!r}",
                status_code=403,
            ) from exc
        if pinned_ip is None:
            pinned_ip = ip_str
    assert pinned_ip is not None
    return url, hostname, pinned_ip


class _PinnedIPHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated IP while verifying TLS against the original hostname."""

    def __init__(
        self,
        host: str,
        *,
        pinned_ip: str,
        port: int = 443,
        timeout: float = DEFAULT_DOWNLOAD_TIMEOUT_SECONDS,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._tls_hostname = host
        self._ssl_ctx = context or ssl.create_default_context()

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._ssl_ctx.wrap_socket(raw_sock, server_hostname=self._tls_hostname)
        except Exception:
            raw_sock.close()
            raise


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(
        self,
        *,
        hostname: str,
        pinned_ip: str,
        timeout_seconds: float,
        ssl_context: ssl.SSLContext,
    ) -> None:
        super().__init__()
        self._hostname = hostname
        self._pinned_ip = pinned_ip
        self._timeout_seconds = timeout_seconds
        self._ssl_context = ssl_context

    def _build_conn(self, _host: str, **_kwargs: Any) -> _PinnedIPHTTPSConnection:
        return _PinnedIPHTTPSConnection(
            self._hostname,
            pinned_ip=self._pinned_ip,
            port=443,
            timeout=self._timeout_seconds,
            context=self._ssl_context,
        )

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(self._build_conn, req)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _open_pinned_https(
    url: str,
    *,
    timeout_seconds: float = DEFAULT_DOWNLOAD_TIMEOUT_SECONDS,
    resolver: Callable[..., list[Any]] | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> Any:
    """Open an SSRF-safe HTTPS response following up to ``MAX_REDIRECTS`` validated hops."""
    ctx = ssl_context or ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    current_url = url
    for _ in range(MAX_REDIRECTS + 1):
        validated_url, hostname, pinned_ip = _validate_and_resolve_download_url(current_url, resolver=resolver)

        opener = urllib.request.build_opener(
            _PinnedHTTPSHandler(
                hostname=hostname,
                pinned_ip=pinned_ip,
                timeout_seconds=timeout_seconds,
                ssl_context=ctx,
            ),
            _NoRedirectHandler(),
        )
        req = urllib.request.Request(  # noqa: S310 - HTTPS + allowlist + public-IP validated above
            validated_url,
            headers={
                "User-Agent": "aiagent-local-embedding-downloader/1.0",
                "Accept-Encoding": "identity",
            },
            method="GET",
        )
        try:
            return opener.open(req, timeout=timeout_seconds)
        except urllib.error.HTTPError as exc:
            if exc.code in {301, 302, 303, 307, 308}:
                location = exc.headers.get("Location") if exc.headers is not None else None
                exc.close()
                if not location:
                    raise EmbeddingModelManagerError(
                        "DOWNLOAD_NETWORK_ERROR",
                        f"Redirect ({exc.code}) missing Location header",
                        status_code=503,
                    ) from exc
                current_url = urllib.parse.urljoin(validated_url, location)
                continue
            exc.close()
            raise EmbeddingModelManagerError(
                "DOWNLOAD_NETWORK_ERROR",
                f"Download failed with HTTP {exc.code}",
                status_code=503,
            ) from exc
        except urllib.error.URLError as exc:
            raise EmbeddingModelManagerError(
                "DOWNLOAD_NETWORK_ERROR",
                f"Download connection failed: {exc.reason}",
                status_code=503,
            ) from exc
    raise EmbeddingModelManagerError(
        "SSRF_BLOCKED",
        f"Exceeded maximum redirects ({MAX_REDIRECTS})",
        status_code=403,
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(DOWNLOAD_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class LocalEmbeddingModelManager:
    """Manages pinned local ONNX embedding models inside a single cache directory."""

    def __init__(
        self,
        cache_dir: str | Path,
        *,
        offline_mode: bool = False,
        manifests: Mapping[str, EmbeddingModelManifest] | None = None,
        timeout_seconds: float = DEFAULT_DOWNLOAD_TIMEOUT_SECONDS,
        opener: Callable[[str], Any] | None = None,
        resolver: Callable[..., list[Any]] | None = None,
        disk_usage_fn: Callable[[Path], Any] | None = None,
    ) -> None:
        self._cache_dir = Path(cache_dir).expanduser().resolve()
        self._offline_mode = bool(offline_mode)
        self._manifests: dict[str, EmbeddingModelManifest] = dict(
            manifests if manifests is not None else PINNED_EMBEDDING_MODELS
        )
        self._timeout_seconds = max(5.0, float(timeout_seconds))
        self._opener = opener
        self._resolver = resolver
        self._disk_usage_fn = disk_usage_fn or shutil.disk_usage
        self._state_lock = threading.Lock()
        self._thread_locks: dict[str, threading.Lock] = {}
        self._progress: dict[str, _DownloadProgress] = {}

    @classmethod
    def from_env(
        cls,
        *,
        env: Mapping[str, str] | None = None,
        manifests: Mapping[str, EmbeddingModelManifest] | None = None,
    ) -> LocalEmbeddingModelManager:
        e = env if env is not None else os.environ
        cache_dir = default_embedding_cache_dir(env=e)
        offline_raw = e.get("AIAGENT_MEMORY_EMBEDDING_OFFLINE_MODE", "0").strip().lower()
        offline_mode = offline_raw in {"1", "true", "yes", "on"}
        return cls(cache_dir, offline_mode=offline_mode, manifests=manifests)

    @property
    def cache_dir(self) -> Path:
        return self._cache_dir

    @property
    def offline_mode(self) -> bool:
        return self._offline_mode

    def list_manifests(self) -> tuple[EmbeddingModelManifest, ...]:
        return tuple(self._manifests.values())

    def get_manifest(self, model_id: str) -> EmbeddingModelManifest:
        self._validate_model_id(model_id)
        manifest = self._manifests.get(model_id)
        if manifest is None:
            raise EmbeddingModelManagerError(
                "MODEL_NOT_FOUND",
                f"Unknown embedding model: {model_id!r}",
                status_code=404,
            )
        return manifest

    def _validate_model_id(self, model_id: str) -> None:
        if (
            not isinstance(model_id, str)
            or not model_id
            or "\x00" in model_id
            or "/" in model_id
            or "\\" in model_id
            or model_id in {".", ".."}
            or ".." in model_id
        ):
            raise EmbeddingModelManagerError(
                "PATH_TRAVERSAL",
                f"Invalid model_id: {model_id!r}",
                status_code=400,
            )

    def _safe_model_dir(self, model_id: str) -> Path:
        self._validate_model_id(model_id)
        target = self._cache_dir / model_id
        if target.is_symlink():
            raise EmbeddingModelManagerError(
                "PATH_TRAVERSAL",
                f"Model directory must not be a symlink: {model_id!r}",
                status_code=400,
            )
        resolved = target.resolve()
        try:
            resolved.relative_to(self._cache_dir)
        except ValueError as exc:
            raise EmbeddingModelManagerError(
                "PATH_TRAVERSAL",
                f"Model directory escapes cache root: {model_id!r}",
                status_code=400,
            ) from exc
        return resolved

    def _safe_file_path(self, model_dir: Path, filename: str) -> Path:
        if (
            not filename
            or "\x00" in filename
            or "/" in filename
            or "\\" in filename
            or filename in {".", ".."}
            or ".." in filename
        ):
            raise EmbeddingModelManagerError(
                "PATH_TRAVERSAL",
                f"Invalid filename: {filename!r}",
                status_code=400,
            )
        path = model_dir / filename
        if path.is_symlink():
            raise EmbeddingModelManagerError(
                "PATH_TRAVERSAL",
                f"Model file must not be a symlink: {filename!r}",
                status_code=400,
            )
        resolved = path.resolve()
        try:
            resolved.relative_to(model_dir)
        except ValueError as exc:
            raise EmbeddingModelManagerError(
                "PATH_TRAVERSAL",
                f"File escapes model directory: {filename!r}",
                status_code=400,
            ) from exc
        return resolved

    def _get_thread_lock(self, model_id: str) -> threading.Lock:
        with self._state_lock:
            lock = self._thread_locks.get(model_id)
            if lock is None:
                lock = threading.Lock()
                self._thread_locks[model_id] = lock
            return lock

    @contextmanager
    def _acquire_model_lock(self, model_id: str) -> Iterator[None]:
        tlock = self._get_thread_lock(model_id)
        with tlock:
            locks_dir = self._cache_dir / ".locks"
            if locks_dir.is_symlink():
                raise EmbeddingModelManagerError(
                    "PATH_TRAVERSAL", "Lock directory must not be a symlink", status_code=400
                )
            locks_dir.mkdir(parents=True, exist_ok=True)
            lock_path = locks_dir / f"{model_id}.lock"
            if lock_path.is_symlink():
                raise EmbeddingModelManagerError("PATH_TRAVERSAL", "Lock file must not be a symlink", status_code=400)
            with lock_path.open("a+b") as lock_fh:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def _set_progress(
        self,
        model_id: str,
        *,
        state: str,
        downloaded_bytes: int,
        total_bytes: int,
        current_file: str = "",
        error: str = "",
    ) -> None:
        with self._state_lock:
            self._progress[model_id] = _DownloadProgress(
                state=state,
                downloaded_bytes=downloaded_bytes,
                total_bytes=total_bytes,
                current_file=current_file,
                error=error,
            )

    def _get_progress_snapshot(self, model_id: str) -> _DownloadProgress | None:
        with self._state_lock:
            p = self._progress.get(model_id)
            if p is None:
                return None
            return _DownloadProgress(
                state=p.state,
                downloaded_bytes=p.downloaded_bytes,
                total_bytes=p.total_bytes,
                current_file=p.current_file,
                error=p.error,
            )

    def is_downloading(self, model_id: str) -> bool:
        p = self._get_progress_snapshot(model_id)
        return p is not None and p.state in {"downloading", "verifying"}

    def mark_download_starting(self, model_id: str) -> None:
        manifest = self.get_manifest(model_id)
        self._set_progress(
            model_id,
            state="downloading",
            downloaded_bytes=0,
            total_bytes=manifest.total_size_bytes,
        )

    def _manifest_file_path(self, model_dir: Path) -> Path:
        return self._safe_file_path(model_dir, "manifest.json")

    def _write_local_manifest(self, model_dir: Path, manifest: EmbeddingModelManifest) -> None:
        payload = {
            "model_id": manifest.model_id,
            "repo_id": manifest.repo_id,
            "revision": manifest.revision,
            "onnx_file": manifest.onnx_file,
            "dimensions": manifest.dimensions,
            "pooling": manifest.pooling,
            "license": manifest.license,
            "files": {spec.filename: spec.sha256 for spec in manifest.files},
        }
        raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        dest = self._manifest_file_path(model_dir)
        fd, tmp_name = tempfile.mkstemp(prefix=".manifest.", suffix=".tmp", dir=str(model_dir))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, dest)
        except Exception:
            with _suppress_oserror():
                tmp_path.unlink(missing_ok=True)
            raise

    def verify_model(self, model_id: str, *, check_hashes: bool = True) -> EmbeddingModelVerificationResult:
        manifest = self.get_manifest(model_id)
        model_dir = self._safe_model_dir(model_id)
        if not model_dir.is_dir():
            return EmbeddingModelVerificationResult(
                model_id=model_id,
                is_valid=False,
                missing_files=tuple(spec.filename for spec in manifest.files),
            )
        missing: list[str] = []
        corrupt: list[str] = []
        for spec in manifest.files:
            fpath = self._safe_file_path(model_dir, spec.filename)
            if not fpath.is_file():
                missing.append(spec.filename)
                continue
            try:
                st = fpath.stat()
            except OSError:
                missing.append(spec.filename)
                continue
            if st.st_size != spec.size_bytes:
                corrupt.append(spec.filename)
                continue
            if check_hashes and _sha256_file(fpath) != spec.sha256.lower():
                corrupt.append(spec.filename)
        if not missing and not corrupt:
            mpath = self._manifest_file_path(model_dir)
            if not mpath.is_file():
                missing.append("manifest.json")
        return EmbeddingModelVerificationResult(
            model_id=model_id,
            is_valid=not missing and not corrupt,
            missing_files=tuple(missing),
            corrupt_files=tuple(corrupt),
        )

    def _check_disk_space(self, required_bytes: int) -> None:
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        usage = self._disk_usage_fn(self._cache_dir)
        free_bytes = int(usage.free)
        needed = required_bytes + DISK_HEADROOM_BYTES
        if free_bytes < needed:
            raise EmbeddingModelManagerError(
                "DISK_FULL",
                f"Insufficient disk space: need {needed} bytes, available {free_bytes} bytes",
                status_code=507,
            )

    def _download_single_file(
        self,
        model_id: str,
        model_dir: Path,
        spec: EmbeddingModelFileSpec,
        *,
        completed_bytes_before: int,
        total_model_bytes: int,
    ) -> None:
        dest = self._safe_file_path(model_dir, spec.filename)
        if self._opener is not None:
            resp = self._opener(spec.url)
        else:
            resp = _open_pinned_https(
                spec.url,
                timeout_seconds=self._timeout_seconds,
                resolver=self._resolver,
            )
        fd, tmp_name = tempfile.mkstemp(prefix=f".{spec.filename}.", suffix=".part", dir=str(model_dir))
        tmp_path = Path(tmp_name)
        hasher = hashlib.sha256()
        written = 0
        try:
            with resp, os.fdopen(fd, "wb") as out_fh:
                while True:
                    chunk = resp.read(DOWNLOAD_CHUNK_BYTES)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > spec.size_bytes:
                        raise EmbeddingModelManagerError(
                            "MODEL_CORRUPT",
                            f"Downloaded file {spec.filename!r} exceeded expected size ({spec.size_bytes} bytes)",
                            status_code=500,
                        )
                    hasher.update(chunk)
                    out_fh.write(chunk)
                    self._set_progress(
                        model_id,
                        state="downloading",
                        downloaded_bytes=min(total_model_bytes, completed_bytes_before + written),
                        total_bytes=total_model_bytes,
                        current_file=spec.filename,
                    )
                out_fh.flush()
                os.fsync(out_fh.fileno())
            if written != spec.size_bytes:
                raise EmbeddingModelManagerError(
                    "MODEL_CORRUPT",
                    f"Downloaded file {spec.filename!r} size mismatch: expected {spec.size_bytes}, got {written}",
                    status_code=500,
                )
            digest = hasher.hexdigest()
            if not hmac.compare_digest(digest, spec.sha256.lower()):
                raise EmbeddingModelManagerError(
                    "MODEL_CORRUPT",
                    f"SHA-256 mismatch for {spec.filename!r}",
                    status_code=500,
                )
            os.replace(tmp_path, dest)
        except OSError as exc:
            with _suppress_oserror():
                tmp_path.unlink(missing_ok=True)
            if exc.errno == errno.ENOSPC:
                raise EmbeddingModelManagerError("DISK_FULL", "No space left on device", status_code=507) from exc
            _log.warning("Failed writing model file %r for %r: %s", spec.filename, model_id, exc)
            raise EmbeddingModelManagerError(
                "DOWNLOAD_IO_ERROR",
                f"Failed writing model file {spec.filename!r}",
                status_code=500,
            ) from exc
        except Exception:
            with _suppress_oserror():
                tmp_path.unlink(missing_ok=True)
            raise

    def ensure_model(self, model_id: str) -> Path:
        """Ensure ``model_id`` is downloaded, verified, and has a valid ``manifest.json``."""
        manifest = self.get_manifest(model_id)
        model_dir = self._safe_model_dir(model_id)
        total_bytes = manifest.total_size_bytes

        with self._acquire_model_lock(model_id):
            initial = self.verify_model(model_id, check_hashes=True)
            if initial.is_valid:
                self._set_progress(
                    model_id,
                    state="ready",
                    downloaded_bytes=total_bytes,
                    total_bytes=total_bytes,
                )
                return model_dir

            if self._offline_mode:
                raise EmbeddingModelManagerError(
                    "OFFLINE_MODEL_MISSING",
                    f"Offline mode is enabled and model {model_id!r} is not installed in cache",
                    status_code=503,
                )

            try:
                model_dir.mkdir(parents=True, exist_ok=True)
                for orphan in model_dir.glob(".*.part"):
                    if orphan.is_file() and not orphan.is_symlink():
                        with _suppress_oserror():
                            orphan.unlink(missing_ok=True)
                files_to_download: list[EmbeddingModelFileSpec] = []
                already_valid_bytes = 0
                for spec in manifest.files:
                    fpath = self._safe_file_path(model_dir, spec.filename)
                    if (
                        fpath.is_file()
                        and fpath.stat().st_size == spec.size_bytes
                        and hmac.compare_digest(_sha256_file(fpath), spec.sha256.lower())
                    ):
                        already_valid_bytes += spec.size_bytes
                    else:
                        files_to_download.append(spec)

                remaining_bytes = sum(spec.size_bytes for spec in files_to_download)
                self._check_disk_space(remaining_bytes)

                self._set_progress(
                    model_id,
                    state="downloading",
                    downloaded_bytes=already_valid_bytes,
                    total_bytes=total_bytes,
                    current_file=files_to_download[0].filename if files_to_download else "",
                )

                completed_bytes = already_valid_bytes
                for spec in files_to_download:
                    self._download_single_file(
                        model_id,
                        model_dir,
                        spec,
                        completed_bytes_before=completed_bytes,
                        total_model_bytes=total_bytes,
                    )
                    completed_bytes += spec.size_bytes

                self._set_progress(
                    model_id,
                    state="verifying",
                    downloaded_bytes=total_bytes,
                    total_bytes=total_bytes,
                    current_file="manifest.json",
                )
                self._write_local_manifest(model_dir, manifest)

                final = self.verify_model(model_id, check_hashes=True)
                if not final.is_valid:
                    raise EmbeddingModelManagerError(
                        "MODEL_CORRUPT",
                        f"Post-download verification failed for {model_id!r}",
                        status_code=500,
                    )

                self._set_progress(
                    model_id,
                    state="ready",
                    downloaded_bytes=total_bytes,
                    total_bytes=total_bytes,
                )
                # If no active model selection has been recorded yet, default to the newly installed model.
                with self._acquire_active_model_lock():
                    if self.get_active_model_id() is None:
                        self._write_active_model_id(model_id)
                return model_dir
            except EmbeddingModelManagerError as exc:
                self._set_progress(
                    model_id,
                    state="failed",
                    downloaded_bytes=0,
                    total_bytes=total_bytes,
                    error=exc.message,
                )
                raise
            except Exception as exc:
                _log.warning("Model download failed for %r: %s", model_id, exc)
                safe_msg = f"Model download failed for {model_id!r}"
                self._set_progress(
                    model_id,
                    state="failed",
                    downloaded_bytes=0,
                    total_bytes=total_bytes,
                    error=safe_msg,
                )
                raise EmbeddingModelManagerError(
                    "DOWNLOAD_FAILED",
                    safe_msg,
                    status_code=500,
                ) from exc

    def delete_model(self, model_id: str) -> bool:
        """Delete a downloaded model directory from cache. Returns True if removed."""
        self.get_manifest(model_id)
        if self.is_downloading(model_id):
            raise EmbeddingModelManagerError(
                "DOWNLOAD_IN_PROGRESS",
                f"Cannot delete {model_id!r} while download is in progress",
                status_code=409,
            )
        model_dir = self._safe_model_dir(model_id)
        with self._acquire_model_lock(model_id):
            if self.is_downloading(model_id):
                raise EmbeddingModelManagerError(
                    "DOWNLOAD_IN_PROGRESS",
                    f"Cannot delete {model_id!r} while download is in progress",
                    status_code=409,
                )
            if not model_dir.exists():
                self._set_progress(model_id, state="idle", downloaded_bytes=0, total_bytes=0)
                return False
            shutil.rmtree(model_dir)
            self._set_progress(model_id, state="idle", downloaded_bytes=0, total_bytes=0)
            with self._acquire_active_model_lock():
                if self.get_active_model_id() == model_id:
                    self._clear_active_model_id()
            return True

    def _active_model_file(self) -> Path:
        return self._cache_dir / _ACTIVE_MODEL_FILENAME

    @contextmanager
    def _acquire_active_model_lock(self) -> Iterator[None]:
        locks_dir = self._cache_dir / ".locks"
        locks_dir.mkdir(parents=True, exist_ok=True)
        lock_path = locks_dir / "_active_model.lock"
        if lock_path.is_symlink():
            raise EmbeddingModelManagerError(
                "PATH_TRAVERSAL", "Active model lock path must not be a symlink", status_code=400
            )
        with open(lock_path, "a+", encoding="utf-8") as lock_fh:
            if fcntl is not None:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def get_active_model_id(self) -> str | None:
        path = self._active_model_file()
        if path.is_symlink() or not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None
        raw = str(data.get("model_id", "")).strip() if isinstance(data, dict) else ""
        if raw and raw in self._manifests:
            return raw
        return None

    def _write_active_model_id(self, model_id: str) -> None:
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        dest = self._active_model_file()
        if dest.is_symlink():
            raise EmbeddingModelManagerError(
                "PATH_TRAVERSAL", "active_model.json must not be a symlink", status_code=400
            )
        raw = (json.dumps({"model_id": model_id}, indent=2) + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(prefix=".active_model.", suffix=".tmp", dir=str(self._cache_dir))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, dest)
        except Exception:
            with _suppress_oserror():
                tmp_path.unlink(missing_ok=True)
            raise

    def _clear_active_model_id(self) -> None:
        path = self._active_model_file()
        if path.is_file() and not path.is_symlink():
            with _suppress_oserror():
                path.unlink(missing_ok=True)

    def activate_model(self, model_id: str) -> Path:
        """Select an already-installed pinned model as the active managed local model."""
        self.get_manifest(model_id)
        with self._acquire_model_lock(model_id):
            ver = self.verify_model(model_id, check_hashes=False)
            if not ver.is_valid:
                raise EmbeddingModelManagerError(
                    "MODEL_NOT_INSTALLED",
                    f"Model {model_id!r} must be downloaded before activation",
                    status_code=409,
                )
            with self._acquire_active_model_lock():
                self._write_active_model_id(model_id)
            return self._safe_model_dir(model_id)

    def resolve_installed_model_dir(self, preferred_model_id: str | None = None) -> tuple[str, Path] | None:
        """Return ``(model_id, model_dir)`` for the best installed managed model, or ``None``.

        Resolution order:
        1. Explicit ``preferred_model_id`` if provided and installed.
        2. Persisted ``active_model.json`` selection if installed.
        3. Default pinned model (``harrier-oss-v1-0.6b-int8``), then any other installed pinned model.
        """
        candidates: list[str] = []
        if preferred_model_id and preferred_model_id in self._manifests:
            candidates.append(preferred_model_id)
        active = self.get_active_model_id()
        if active and active not in candidates:
            candidates.append(active)
        for mid in self._manifests:
            if mid not in candidates:
                candidates.append(mid)
        for mid in candidates:
            ver = self.verify_model(mid, check_hashes=False)
            if ver.is_valid:
                return mid, self._safe_model_dir(mid)
        return None

    def get_status(
        self,
        model_id: str | None = None,
        *,
        check_hashes: bool = False,
        env: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Return public-safe JSON status for all (or one) pinned local embedding models."""
        e = env if env is not None else os.environ
        try:
            configured_provider, _, configured_dims = core_config.configured_embedding_provider_and_model(env=e)
        except Exception:
            configured_provider = e.get("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "fake").strip().lower() or "fake"
            configured_dims = core_config.DEFAULT_LOCAL_EMBEDDING_DIMS

        explicit_model_env = e.get("AIAGENT_MEMORY_EMBEDDING_MODEL", "").strip()
        explicit_dir_env = e.get("AIAGENT_MEMORY_EMBEDDING_MODEL_DIR", "").strip()
        active_selection = self.get_active_model_id()
        effective_model_id = explicit_model_env or active_selection or core_config.DEFAULT_LOCAL_EMBEDDING_MODEL
        resolved_installed = self.resolve_installed_model_dir(preferred_model_id=explicit_model_env or None)

        target_ids = [model_id] if model_id is not None else list(self._manifests.keys())
        items: list[dict[str, Any]] = []
        for mid in target_ids:
            manifest = self.get_manifest(mid)
            ver = self.verify_model(mid, check_hashes=check_hashes)
            mdir = self._safe_model_dir(mid)
            installed_size = 0
            if mdir.is_dir():
                for spec in manifest.files:
                    fp = self._safe_file_path(mdir, spec.filename)
                    if fp.is_file():
                        with _suppress_oserror():
                            installed_size += fp.stat().st_size
            prog = self._get_progress_snapshot(mid)
            if prog is not None and prog.state in {"downloading", "verifying"}:
                dl_state = prog.state
                dl_bytes = prog.downloaded_bytes
                dl_total = prog.total_bytes or manifest.total_size_bytes
                dl_pct = round((dl_bytes / dl_total) * 100) if dl_total > 0 else 0
                dl_file = prog.current_file
                dl_err = ""
            elif ver.is_valid:
                dl_state = "ready"
                dl_bytes = manifest.total_size_bytes
                dl_total = manifest.total_size_bytes
                dl_pct = 100
                dl_file = ""
                dl_err = ""
            elif prog is not None and prog.state == "failed":
                dl_state = "failed"
                dl_bytes = prog.downloaded_bytes
                dl_total = manifest.total_size_bytes
                dl_pct = 0
                dl_file = ""
                dl_err = prog.error
            else:
                dl_state = "not_installed"
                dl_bytes = installed_size
                dl_total = manifest.total_size_bytes
                dl_pct = 0
                dl_file = ""
                dl_err = ""

            is_active = bool(not explicit_dir_env and resolved_installed is not None and resolved_installed[0] == mid)
            items.append(
                {
                    "modelId": manifest.model_id,
                    "displayName": manifest.display_name,
                    "description": manifest.description,
                    "precision": manifest.precision,
                    "dimensions": manifest.dimensions,
                    "pooling": manifest.pooling,
                    "repoId": manifest.repo_id,
                    "revision": manifest.revision,
                    "license": manifest.license,
                    "recommendedFor": manifest.recommended_for,
                    "installed": ver.is_valid,
                    "valid": ver.is_valid,
                    "isActive": is_active,
                    "isConfigured": mid == effective_model_id,
                    "totalSizeBytes": manifest.total_size_bytes,
                    "installedSizeBytes": installed_size,
                    "downloadState": dl_state,
                    "downloadedBytes": dl_bytes,
                    "downloadPercent": max(0, min(100, dl_pct)),
                    "currentFile": dl_file,
                    "error": dl_err,
                    "missingFiles": list(ver.missing_files),
                    "corruptFiles": list(ver.corrupt_files),
                }
            )

        return {
            "cacheDir": str(self._cache_dir),
            "offlineMode": self._offline_mode,
            "configuredProvider": configured_provider,
            "configuredModel": effective_model_id,
            "configuredDims": configured_dims,
            "explicitModelDirConfigured": bool(explicit_dir_env),
            "explicitModelEnvPinned": bool(explicit_model_env),
            "activeModelId": resolved_installed[0] if (not explicit_dir_env and resolved_installed) else None,
            "anyInstalled": any(item["installed"] for item in items),
            "models": items,
        }


@contextmanager
def _suppress_oserror() -> Iterator[None]:
    try:
        yield
    except OSError:
        pass


def resolve_local_embedding_model_dir(
    *,
    env: Mapping[str, str] | None = None,
    manager: LocalEmbeddingModelManager | None = None,
    auto_download: bool | None = None,
) -> tuple[str, str]:
    """Resolve ``(model_dir, model_id)`` from explicit env or managed cache directory.

    Precedence:
    1. Explicit ``AIAGENT_MEMORY_EMBEDDING_MODEL_DIR`` (returns ``(dir, configured_model)``).
    2. Managed cache directory via ``LocalEmbeddingModelManager``:
       - If an installed model matches (explicit env model > UI active selection > default), returns it.
       - If ``auto_download`` (or ``AIAGENT_MEMORY_EMBEDDING_AUTO_DOWNLOAD=1``) is enabled, downloads
         the target pinned model into the managed cache directory and returns it.
    3. Otherwise returns ``("", configured_model)`` (fail-closed, zero network I/O).
    """
    e = env if env is not None else os.environ
    explicit_dir = e.get("AIAGENT_MEMORY_EMBEDDING_MODEL_DIR", "").strip()
    explicit_model = e.get("AIAGENT_MEMORY_EMBEDDING_MODEL", "").strip()
    target_model = explicit_model or core_config.DEFAULT_LOCAL_EMBEDDING_MODEL

    if explicit_dir:
        return explicit_dir, target_model

    mgr = manager or LocalEmbeddingModelManager.from_env(env=e)
    resolved = mgr.resolve_installed_model_dir(preferred_model_id=explicit_model or None)
    if resolved is not None:
        return str(resolved[1]), resolved[0]

    should_auto = (
        auto_download
        if auto_download is not None
        else e.get("AIAGENT_MEMORY_EMBEDDING_AUTO_DOWNLOAD", "0").strip().lower() in {"1", "true", "yes", "on"}
    )
    if should_auto and target_model in mgr._manifests:
        downloaded_dir = mgr.ensure_model(target_model)
        return str(downloaded_dir), target_model

    return "", target_model


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint: ``python -m aiagent_gateways.local_embedding_manager``."""
    parser = argparse.ArgumentParser(description="Manage local ONNX embedding models.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_status = sub.add_parser("status", help="Show pinned local embedding model status")
    p_status.add_argument("--verify", action="store_true", help="Verify SHA-256 hashes of installed files")

    p_dl = sub.add_parser("download", help="Download and verify a pinned local embedding model")
    p_dl.add_argument("model_id", nargs="?", default=core_config.DEFAULT_LOCAL_EMBEDDING_MODEL)

    p_act = sub.add_parser("activate", help="Set an installed model as active")
    p_act.add_argument("model_id")

    p_del = sub.add_parser("delete", help="Delete a downloaded model from cache")
    p_del.add_argument("model_id")

    args = parser.parse_args(argv)
    mgr = LocalEmbeddingModelManager.from_env()
    try:
        if args.cmd == "status":
            print(json.dumps(mgr.get_status(check_hashes=bool(args.verify)), ensure_ascii=False, indent=2))
            return 0
        if args.cmd == "download":
            path = mgr.ensure_model(args.model_id)
            print(json.dumps({"status": "ready", "modelId": args.model_id, "path": str(path)}, ensure_ascii=False))
            return 0
        if args.cmd == "activate":
            path = mgr.activate_model(args.model_id)
            print(json.dumps({"status": "activated", "modelId": args.model_id, "path": str(path)}, ensure_ascii=False))
            return 0
        if args.cmd == "delete":
            deleted = mgr.delete_model(args.model_id)
            print(
                json.dumps(
                    {"status": "deleted" if deleted else "not_found", "modelId": args.model_id}, ensure_ascii=False
                )
            )
            return 0
    except EmbeddingModelManagerError as exc:
        print(json.dumps(exc.to_public_dict(), ensure_ascii=False), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
