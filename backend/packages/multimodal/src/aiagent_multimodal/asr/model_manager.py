from __future__ import annotations

import errno
import fcntl
import hashlib
import hmac
import http.client
import ipaddress
import os
import shutil
import socket
import ssl
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aiagent_multimodal.asr.contracts import AsrError, AsrErrorCode, AsrPrecision

KANARIA_REVISION = "fcacf1edea2ba8d3446a0bf5968a8c6e721dca7d"
SILERO_VAD_REVISION = "63d4a2a7bfce8cd9bb39ed8fa0afcb5236d73e01"

_KANARIA_BASE_URL = f"https://huggingface.co/Parakeet-Inc/kanaria/resolve/{KANARIA_REVISION}/onnx/v1_0"
_SILERO_BASE_URL = f"https://raw.githubusercontent.com/snakers4/silero-vad/{SILERO_VAD_REVISION}/src/silero_vad/data"

ALLOWED_EXACT_HOSTS: frozenset[str] = frozenset({"huggingface.co", "raw.githubusercontent.com"})
ALLOWED_HOST_SUFFIXES: tuple[str, ...] = (".cdn.hf.co", ".xethub.hf.co")

DISK_HEADROOM_BYTES: int = 64 * 1024 * 1024
DOWNLOAD_CHUNK_BYTES: int = 1024 * 1024
MAX_REDIRECTS: int = 10
DEFAULT_DOWNLOAD_TIMEOUT_SECONDS: float = 60.0


@dataclass(frozen=True, slots=True)
class ModelFileSpec:
    filename: str
    url: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True, slots=True)
class ModelManifest:
    model_id: str
    repo_id: str
    revision: str
    precision: AsrPrecision | None
    license: str
    files: tuple[ModelFileSpec, ...]

    @property
    def total_size_bytes(self) -> int:
        return sum(spec.size_bytes for spec in self.files)


@dataclass(frozen=True, slots=True)
class ModelVerificationResult:
    model_id: str
    is_valid: bool
    missing_files: tuple[str, ...] = ()
    corrupt_files: tuple[str, ...] = ()


_SHARED_KANARIA_FILES: tuple[ModelFileSpec, ...] = (
    ModelFileSpec(
        filename="decoder.onnx",
        url=f"{_KANARIA_BASE_URL}/decoder.onnx",
        size_bytes=11796276,
        sha256="c707b1ec5a984187731492ffe7fdcf71d07c3100d00994df95407dd0814b456b",
    ),
    ModelFileSpec(
        filename="joiner.onnx",
        url=f"{_KANARIA_BASE_URL}/joiner.onnx",
        size_bytes=10748942,
        sha256="d5adbd7cc44de800307c89b55dfc3f6aa7888b071c553e367618c563d5f9071e",
    ),
    ModelFileSpec(
        filename="tokens.txt",
        url=f"{_KANARIA_BASE_URL}/tokens.txt",
        size_bytes=45861,
        sha256="591d1ef10411dda0bda1d01c3d7f17d3e6b9bdf4127b617186fae724fd1ba254",
    ),
    ModelFileSpec(
        filename="model.json",
        url=f"{_KANARIA_BASE_URL}/model.json",
        size_bytes=4044,
        sha256="5e3a9e0a4844cd766e5494948716eea51bfeaaf4aeeb7befc33bcc0bbad20fec",
    ),
)

PINNED_MODELS: dict[str, ModelManifest] = {
    "kanaria-v1.0-int8": ModelManifest(
        model_id="kanaria-v1.0-int8",
        repo_id="Parakeet-Inc/kanaria",
        revision=KANARIA_REVISION,
        precision=AsrPrecision.INT8,
        license="Apache-2.0",
        files=(
            ModelFileSpec(
                filename="encoder.q8.onnx",
                url=f"{_KANARIA_BASE_URL}/encoder.q8.onnx",
                size_bytes=264416316,
                sha256="462b7554baad4a64ec9272cfe5126904c296c5be7e6ca6ada9aa4709d33af115",
            ),
            *_SHARED_KANARIA_FILES,
        ),
    ),
    "kanaria-v1.0-fp32": ModelManifest(
        model_id="kanaria-v1.0-fp32",
        repo_id="Parakeet-Inc/kanaria",
        revision=KANARIA_REVISION,
        precision=AsrPrecision.FP32,
        license="Apache-2.0",
        files=(
            ModelFileSpec(
                filename="encoder.onnx",
                url=f"{_KANARIA_BASE_URL}/encoder.onnx",
                size_bytes=1031438346,
                sha256="423067bc6402049ef88d61e3131940fc4024e103fd23491db249660bda2d5364",
            ),
            *_SHARED_KANARIA_FILES,
        ),
    ),
    "silero-vad-v6.3": ModelManifest(
        model_id="silero-vad-v6.3",
        repo_id="snakers4/silero-vad",
        revision=SILERO_VAD_REVISION,
        precision=None,
        license="MIT",
        files=(
            ModelFileSpec(
                filename="silero_vad.onnx",
                url=f"{_SILERO_BASE_URL}/silero_vad.onnx",
                size_bytes=2204103,
                sha256="f6f4407b41e05e277e7f5cfd9b9ae957b1dfe763c6076a934734c0b448e09b31",
            ),
        ),
    ),
}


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
        raise AsrError(
            AsrErrorCode.SSRF_BLOCKED,
            f"Only HTTPS model download URLs are permitted, got scheme {parsed.scheme!r}",
            details={"scheme": parsed.scheme},
        )
    if parsed.username is not None or parsed.password is not None:
        raise AsrError(
            AsrErrorCode.SSRF_BLOCKED,
            "Credentials embedded in download URL are forbidden",
        )

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise AsrError(
            AsrErrorCode.SSRF_BLOCKED,
            f"Invalid port in model download URL: {exc}",
        ) from exc

    if explicit_port is not None and explicit_port != 443:
        raise AsrError(
            AsrErrorCode.SSRF_BLOCKED,
            f"Only HTTPS port 443 is permitted for model downloads, got port {explicit_port}",
            details={"port": explicit_port},
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not is_allowed_download_host(hostname):
        raise AsrError(
            AsrErrorCode.SSRF_BLOCKED,
            f"Download host '{hostname}' is not in the ASR model host allowlist",
            details={"host": hostname},
        )

    port = 443
    dns_resolver = socket.getaddrinfo if resolver is None else resolver
    try:
        infos = dns_resolver(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise AsrError(
            AsrErrorCode.SSRF_BLOCKED,
            f"Failed to resolve download host '{hostname}': {exc}",
            retryable=True,
            details={"host": hostname},
        ) from exc

    if not infos:
        raise AsrError(
            AsrErrorCode.SSRF_BLOCKED,
            f"DNS resolution returned no addresses for '{hostname}'",
            details={"host": hostname},
        )

    validated_ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        try:
            if not _is_public_ip(ip_str):
                raise AsrError(
                    AsrErrorCode.SSRF_BLOCKED,
                    f"Download host '{hostname}' resolved to non-public IP address",
                    details={"host": hostname, "ip": ip_str},
                )
        except ValueError as exc:
            raise AsrError(
                AsrErrorCode.SSRF_BLOCKED,
                f"Invalid IP address resolved for '{hostname}'",
                details={"host": hostname},
            ) from exc
        validated_ips.append(ip_str)

    return url, hostname, validated_ips[0]


def validate_download_url(
    url: str,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> str:
    """Validate that `url` is HTTPS on port 443, on the host allowlist, and resolves only to public IPs."""
    validated_url, _, _ = _validate_and_resolve_download_url(url, resolver=resolver)
    return validated_url


def _safe_join(base_dir: Path, *parts: str) -> Path:
    base_resolved = base_dir.resolve()
    for part in parts:
        if not part or part in {".", ".."} or "/" in part or "\\" in part or "\x00" in part:
            raise AsrError(
                AsrErrorCode.PATH_TRAVERSAL,
                f"Unsafe path segment rejected: {part!r}",
                details={"segment": part},
            )
    candidate = (base_resolved.joinpath(*parts)).resolve()
    if not candidate.is_relative_to(base_resolved):
        raise AsrError(
            AsrErrorCode.PATH_TRAVERSAL,
            "Resolved path escapes model cache root",
            details={"parts": list(parts)},
        )
    return candidate


def compute_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(DOWNLOAD_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated IP while preserving TLS SNI and hostname verification."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        sni_hostname: str,
        context: ssl.SSLContext | None = None,
        **kwargs: Any,
    ) -> None:
        ssl_ctx = context if context is not None else ssl.create_default_context()
        super().__init__(host, port=port or 443, context=ssl_ctx, **kwargs)
        self._pinned_ip = pinned_ip
        self._sni_hostname = sni_hostname
        self._ssl_ctx = ssl_ctx

    def connect(self) -> None:
        raw_sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            getattr(self, "source_address", None),
        )
        self.sock = self._ssl_ctx.wrap_socket(raw_sock, server_hostname=self._sni_hostname)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPSHandler that pins connections to the DNS-validated IP to prevent DNS rebinding TOCTOU."""

    def __init__(self, *, pinned_ip: str, sni_hostname: str, context: ssl.SSLContext | None = None) -> None:
        ssl_ctx = context if context is not None else ssl.create_default_context()
        super().__init__(context=ssl_ctx)
        self._pinned_ip = pinned_ip
        self._sni_hostname = sni_hostname
        self._ssl_ctx = ssl_ctx

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        pinned_ip = self._pinned_ip
        sni_hostname = self._sni_hostname
        ssl_ctx = self._ssl_ctx

        def _factory(host: str, **kwargs: Any) -> _PinnedHTTPSConnection:
            kwargs.pop("context", None)
            return _PinnedHTTPSConnection(
                host,
                pinned_ip=pinned_ip,
                sni_hostname=sni_hostname,
                context=ssl_ctx,
                **kwargs,
            )

        return self.do_open(_factory, req)


class AsrModelManager:
    """Integrity-verified, SSRF-hardened, concurrency-safe ASR model cache manager."""

    def __init__(
        self,
        cache_dir: Path,
        *,
        offline_mode: bool = False,
        manifests: dict[str, ModelManifest] | None = None,
        download_timeout_seconds: float = DEFAULT_DOWNLOAD_TIMEOUT_SECONDS,
        dns_resolver: Callable[..., list[Any]] | None = None,
    ) -> None:
        self._cache_dir = cache_dir.expanduser().resolve()
        self._state_lock = threading.RLock()
        self._offline_mode = bool(offline_mode)
        self._offline_abort_event = threading.Event()
        if self._offline_mode:
            self._offline_abort_event.set()
        self._manifests: dict[str, ModelManifest] = dict(PINNED_MODELS if manifests is None else manifests)
        self._download_timeout = download_timeout_seconds
        self._dns_resolver = dns_resolver
        self._model_locks: dict[str, threading.RLock] = {}
        self._lock_depths: dict[str, int] = {}
        self._refcounts: dict[str, int] = {}

    @property
    def cache_dir(self) -> Path:
        return self._cache_dir

    @property
    def offline_mode(self) -> bool:
        with self._state_lock:
            return self._offline_mode

    def set_offline_mode(self, enabled: bool) -> None:
        """Dynamically toggle offline mode and abort any in-flight model downloads when enabled."""
        flag = bool(enabled)
        with self._state_lock:
            self._offline_mode = flag
            if flag:
                self._offline_abort_event.set()
            else:
                self._offline_abort_event.clear()

    def _check_not_offline_for_download(self, *, model_id: str, offline_override: bool | None) -> None:
        is_offline = self.offline_mode if offline_override is None else offline_override
        if is_offline or (offline_override is None and self._offline_abort_event.is_set()):
            raise AsrError(
                AsrErrorCode.OFFLINE_MODEL_MISSING,
                f"Model '{model_id}' download blocked because offline mode is enabled",
                details={"model_id": model_id},
            )

    def get_manifest(self, model_id: str) -> ModelManifest:
        manifest = self._manifests.get(model_id)
        if manifest is None:
            raise AsrError(
                AsrErrorCode.MODEL_NOT_FOUND,
                f"Unknown ASR model '{model_id}'",
                details={"model_id": model_id, "available_models": sorted(self._manifests.keys())},
            )
        return manifest

    def model_dir(self, model_id: str) -> Path:
        return _safe_join(self._cache_dir, model_id)

    def _get_thread_lock(self, model_id: str) -> threading.RLock:
        with self._state_lock:
            lock = self._model_locks.get(model_id)
            if lock is None:
                lock = threading.RLock()
                self._model_locks[model_id] = lock
            return lock

    def _open_model_lock_file(self, model_id: str) -> Any:
        try:
            locks_dir = _safe_join(self._cache_dir, ".locks")
            locks_dir.mkdir(parents=True, exist_ok=True)
            lock_file = _safe_join(locks_dir, f"{model_id}.lock")
            return lock_file.open("a+b")
        except OSError as exc:
            if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
                raise
            # Support read-only model volume mounts (e.g. :ro in hardened Docker containers)
            cache_digest = hashlib.sha256(str(self._cache_dir).encode("utf-8")).hexdigest()[:16]
            uid = os.getuid() if hasattr(os, "getuid") else 0
            fallback_dir = Path(tempfile.gettempdir()) / f"aiagent-asr-model-locks-{uid}" / cache_digest
            fallback_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            fallback_lock = _safe_join(fallback_dir, f"{model_id}.lock")
            return fallback_lock.open("a+b")

    @contextmanager
    def _model_lock(self, model_id: str) -> Iterator[None]:
        thread_lock = self._get_thread_lock(model_id)

        with thread_lock:
            depth = self._lock_depths.get(model_id, 0)
            self._lock_depths[model_id] = depth + 1
            try:
                if depth > 0:
                    yield
                else:
                    with self._open_model_lock_file(model_id) as fd:
                        fcntl.flock(fd.fileno(), fcntl.LOCK_EX)
                        try:
                            yield
                        finally:
                            fcntl.flock(fd.fileno(), fcntl.LOCK_UN)
            finally:
                remaining = self._lock_depths.get(model_id, 1) - 1
                if remaining <= 0:
                    self._lock_depths.pop(model_id, None)
                else:
                    self._lock_depths[model_id] = remaining

    def verify_model(self, model_id: str, *, check_hashes: bool = True) -> ModelVerificationResult:
        manifest = self.get_manifest(model_id)
        target_dir = self.model_dir(model_id)

        missing: list[str] = []
        corrupt: list[str] = []
        for spec in manifest.files:
            file_path = _safe_join(target_dir, spec.filename)
            if not file_path.is_file():
                missing.append(spec.filename)
                continue
            actual_size = file_path.stat().st_size
            if actual_size != spec.size_bytes:
                corrupt.append(spec.filename)
                continue
            if check_hashes and not hmac.compare_digest(compute_sha256(file_path), spec.sha256.lower()):
                corrupt.append(spec.filename)

        return ModelVerificationResult(
            model_id=model_id,
            is_valid=not missing and not corrupt,
            missing_files=tuple(missing),
            corrupt_files=tuple(corrupt),
        )

    def _check_disk_headroom(self, manifest: ModelManifest, target_dir: Path) -> None:
        needed_bytes = 0
        for spec in manifest.files:
            final_path = _safe_join(target_dir, spec.filename)
            if final_path.is_file() and final_path.stat().st_size == spec.size_bytes:
                continue
            part_path = _safe_join(target_dir, f"{spec.filename}.part")
            existing_part = part_path.stat().st_size if part_path.is_file() else 0
            remaining = max(0, spec.size_bytes - min(existing_part, spec.size_bytes))
            needed_bytes += remaining

        required = needed_bytes + DISK_HEADROOM_BYTES
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        free_bytes = shutil.disk_usage(self._cache_dir).free
        if free_bytes < required:
            raise AsrError(
                AsrErrorCode.DISK_FULL,
                (
                    f"Insufficient disk space to download model '{manifest.model_id}': "
                    f"need {required} bytes (including 64 MiB headroom), only {free_bytes} bytes free"
                ),
                retryable=False,
                details={
                    "model_id": manifest.model_id,
                    "required_bytes": required,
                    "free_bytes": free_bytes,
                },
            )

    def _open_validated_stream(
        self,
        url: str,
        *,
        range_start: int = 0,
    ) -> tuple[http.client.HTTPResponse, int]:
        current_url = url

        for _ in range(MAX_REDIRECTS + 1):
            _, hostname, pinned_ip = _validate_and_resolve_download_url(current_url, resolver=self._dns_resolver)
            opener = urllib.request.build_opener(
                _NoRedirectHandler,
                _PinnedHTTPSHandler(pinned_ip=pinned_ip, sni_hostname=hostname),
            )
            headers: dict[str, str] = {"User-Agent": "aiagent-multimodal-asr/1.0", "Host": hostname}
            if range_start > 0:
                headers["Range"] = f"bytes={range_start}-"
            req = urllib.request.Request(current_url, headers=headers, method="GET")  # noqa: S310

            try:
                response: http.client.HTTPResponse = opener.open(req, timeout=self._download_timeout)
                return response, int(response.status)
            except urllib.error.HTTPError as exc:
                if exc.code in {301, 302, 303, 307, 308}:
                    location = exc.headers.get("Location")
                    exc.close()
                    if not location:
                        raise AsrError(
                            AsrErrorCode.INFERENCE_FAILED,
                            f"Redirect response {exc.code} missing Location header",
                            retryable=True,
                        ) from exc
                    current_url = urllib.parse.urljoin(current_url, location)
                    continue
                exc.close()
                raise AsrError(
                    AsrErrorCode.INFERENCE_FAILED,
                    f"HTTP error {exc.code} downloading model asset from {current_url}",
                    retryable=exc.code >= 500 or exc.code == 429,
                    details={"status_code": exc.code},
                ) from exc
            except OSError as exc:
                raise AsrError(
                    AsrErrorCode.INFERENCE_FAILED,
                    f"Network error downloading model asset: {exc}",
                    retryable=True,
                ) from exc

        raise AsrError(
            AsrErrorCode.SSRF_BLOCKED,
            f"Exceeded maximum redirect limit ({MAX_REDIRECTS}) while downloading model asset",
        )

    def _download_file(
        self,
        spec: ModelFileSpec,
        target_dir: Path,
        *,
        model_id: str = "",
        offline_override: bool | None = None,
        progress_callback: Callable[[str, int, int], None] | None = None,
    ) -> None:
        final_path = _safe_join(target_dir, spec.filename)
        part_path = _safe_join(target_dir, f"{spec.filename}.part")

        if final_path.is_file():
            if final_path.stat().st_size == spec.size_bytes and hmac.compare_digest(
                compute_sha256(final_path), spec.sha256.lower()
            ):
                return
            final_path.unlink(missing_ok=True)

        existing_bytes = 0
        if part_path.is_file():
            part_size = part_path.stat().st_size
            if 0 < part_size < spec.size_bytes:
                existing_bytes = part_size
            elif part_size == spec.size_bytes:
                if hmac.compare_digest(compute_sha256(part_path), spec.sha256.lower()):
                    os.replace(part_path, final_path)
                    return
                part_path.unlink(missing_ok=True)
            else:
                part_path.unlink(missing_ok=True)

        self._check_not_offline_for_download(model_id=model_id or spec.filename, offline_override=offline_override)

        response, status = self._open_validated_stream(spec.url, range_start=existing_bytes)
        try:
            if existing_bytes > 0 and status == 206:
                mode = "ab"
                written = existing_bytes
            else:
                mode = "wb"
                written = 0

            with part_path.open(mode) as handle:
                while True:
                    self._check_not_offline_for_download(
                        model_id=model_id or spec.filename,
                        offline_override=offline_override,
                    )
                    chunk = response.read(DOWNLOAD_CHUNK_BYTES)
                    if not chunk:
                        break
                    self._check_not_offline_for_download(
                        model_id=model_id or spec.filename,
                        offline_override=offline_override,
                    )
                    written += len(chunk)
                    if written > spec.size_bytes:
                        handle.close()
                        part_path.unlink(missing_ok=True)
                        raise AsrError(
                            AsrErrorCode.MODEL_CORRUPT,
                            f"Downloaded asset '{spec.filename}' exceeded expected size {spec.size_bytes} bytes",
                            details={"filename": spec.filename, "expected_bytes": spec.size_bytes},
                        )
                    handle.write(chunk)
                    if progress_callback is not None:
                        progress_callback(spec.filename, written, spec.size_bytes)
        finally:
            response.close()

        actual_size = part_path.stat().st_size
        if actual_size != spec.size_bytes:
            part_path.unlink(missing_ok=True)
            raise AsrError(
                AsrErrorCode.MODEL_CORRUPT,
                f"Downloaded asset '{spec.filename}' size mismatch: got {actual_size}, expected {spec.size_bytes}",
                retryable=True,
                details={
                    "filename": spec.filename,
                    "actual_bytes": actual_size,
                    "expected_bytes": spec.size_bytes,
                },
            )

        actual_hash = compute_sha256(part_path)
        if not hmac.compare_digest(actual_hash, spec.sha256.lower()):
            part_path.unlink(missing_ok=True)
            raise AsrError(
                AsrErrorCode.MODEL_CORRUPT,
                f"SHA-256 verification failed for '{spec.filename}'",
                retryable=True,
                details={
                    "filename": spec.filename,
                    "expected_sha256": spec.sha256,
                    "actual_sha256": actual_hash,
                },
            )

        os.replace(part_path, final_path)

    def ensure_model(
        self,
        model_id: str,
        *,
        offline: bool | None = None,
        progress_callback: Callable[[str, int, int], None] | None = None,
    ) -> Path:
        manifest = self.get_manifest(model_id)
        target_dir = self.model_dir(model_id)

        with self._model_lock(model_id):
            verification = self.verify_model(model_id, check_hashes=True)
            if verification.is_valid:
                return target_dir

            is_offline = self.offline_mode if offline is None else offline
            if is_offline:
                raise AsrError(
                    AsrErrorCode.OFFLINE_MODEL_MISSING,
                    f"Model '{model_id}' is not installed or failed integrity check in offline mode",
                    details={
                        "model_id": model_id,
                        "missing_files": list(verification.missing_files),
                        "corrupt_files": list(verification.corrupt_files),
                    },
                )

            target_dir.mkdir(parents=True, exist_ok=True)
            self._check_disk_headroom(manifest, target_dir)

            for spec in manifest.files:
                self._check_not_offline_for_download(model_id=model_id, offline_override=offline)
                self._download_file(
                    spec,
                    target_dir,
                    model_id=model_id,
                    offline_override=offline,
                    progress_callback=progress_callback,
                )

            final_check = self.verify_model(model_id, check_hashes=True)
            if not final_check.is_valid:
                raise AsrError(
                    AsrErrorCode.MODEL_CORRUPT,
                    f"Model '{model_id}' failed post-download verification",
                    details={
                        "model_id": model_id,
                        "missing_files": list(final_check.missing_files),
                        "corrupt_files": list(final_check.corrupt_files),
                    },
                )
            return target_dir

    def acquire_model(
        self,
        model_id: str,
        *,
        offline: bool | None = None,
        progress_callback: Callable[[str, int, int], None] | None = None,
    ) -> Path:
        """Ensure a model is available and increment its in-use reference count."""
        with self._model_lock(model_id):
            path = self.ensure_model(model_id, offline=offline, progress_callback=progress_callback)
            with self._state_lock:
                self._refcounts[model_id] = self._refcounts.get(model_id, 0) + 1
            return path

    def release_model(self, model_id: str) -> None:
        """Decrement the in-use reference count for a previously acquired model."""
        with self._state_lock:
            current = self._refcounts.get(model_id, 0)
            if current <= 1:
                self._refcounts.pop(model_id, None)
            else:
                self._refcounts[model_id] = current - 1

    def get_refcount(self, model_id: str) -> int:
        with self._state_lock:
            return self._refcounts.get(model_id, 0)

    def delete_model(self, model_id: str) -> bool:
        self.get_manifest(model_id)
        target_dir = self.model_dir(model_id)

        with self._model_lock(model_id):
            with self._state_lock:
                refcount = self._refcounts.get(model_id, 0)
                if refcount > 0:
                    raise AsrError(
                        AsrErrorCode.PERMISSION_DENIED,
                        f"Cannot delete model '{model_id}' while in use (refcount={refcount})",
                        retryable=True,
                        details={"model_id": model_id, "refcount": refcount},
                    )
            if not target_dir.exists():
                return False
            shutil.rmtree(target_dir)
            return True

    def get_status(self, model_id: str | None = None, *, check_hashes: bool = False) -> dict[str, Any]:
        model_ids = [model_id] if model_id is not None else sorted(self._manifests.keys())
        entries: dict[str, dict[str, Any]] = {}
        for mid in model_ids:
            manifest = self.get_manifest(mid)
            verification = self.verify_model(mid, check_hashes=check_hashes)
            entries[mid] = {
                "model_id": manifest.model_id,
                "repo_id": manifest.repo_id,
                "revision": manifest.revision,
                "precision": manifest.precision.value if manifest.precision is not None else None,
                "license": manifest.license,
                "total_size_bytes": manifest.total_size_bytes,
                "installed": verification.is_valid,
                "missing_files": list(verification.missing_files),
                "corrupt_files": list(verification.corrupt_files),
                "refcount": self.get_refcount(mid),
            }
        if model_id is not None:
            return entries[model_id]
        return {"models": entries}
