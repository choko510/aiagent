"""Local ONNX embedding provider (offline-first, lazy-loaded, zero-network, PyTorch-free).

Implements the same duck-typed embedding provider contract as `FakeEmbeddingProvider`,
`OpenAIEmbeddingProvider`, and `GeminiEmbeddingProvider` in `aiagent_gateways.providers`:
- `capability(model: str) -> EmbeddingCapability`
- `embed_sync(model: str, text: str, *, purpose: str = "memory_search") -> tuple[list[float], dict[str, int]]`
- `async def embed(model: str, text: str, *, purpose: str = "memory_search") -> tuple[list[float], dict[str, int]]`
- `warmup() -> None` / `async def awarmup() -> None`
- `close() -> None` / `async def aclose() -> None`

Security & lazy-loading invariants:
- Never imports `onnxruntime`, `tokenizers`, or `numpy` at module import time.
- Performs zero network I/O during load or inference (local file paths only).
- Prevents path traversal on `onnx_file` and symlink escapes outside `model_dir`
  (mount `model_dir` read-only in production to eliminate host-side TOCTOU).
- Supports optional strict SHA-256 verification via `AIAGENT_MEMORY_EMBEDDING_MANIFEST_SHA256`
  and/or `model_dir/manifest.json` (fail-closed on empty/partial/mismatched manifest or
  unverified external `.onnx.data` / `.onnx_data` weight files).
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import hmac
import json
import math
import os
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from aiagent_core import config as core_config

from .providers import EmbeddingCapability, ProviderError

DEFAULT_LOCAL_EMBEDDING_MODEL = core_config.DEFAULT_LOCAL_EMBEDDING_MODEL
DEFAULT_LOCAL_EMBEDDING_DIMS = core_config.DEFAULT_LOCAL_EMBEDDING_DIMS
DEFAULT_QUERY_PREFIX = core_config.DEFAULT_LOCAL_EMBEDDING_QUERY_PREFIX
DEFAULT_DOC_PREFIX = ""
DEFAULT_MAX_SEQ_LENGTH = 512
MIN_SEQ_LENGTH = 32
MAX_SEQ_LENGTH = 8192
MIN_DIMENSIONS = 1
MAX_DIMENSIONS = 4096
MAX_THREADS = 64
ONNX_CANDIDATE_FILENAMES: tuple[str, ...] = (
    "model_quantized.onnx",
    "model_int8.onnx",
    "model_q4.onnx",
    "model.onnx",
)
ALLOWED_POOLING_MODES: tuple[Literal["last_token", "mean"], ...] = ("last_token", "mean")
SUPPORTED_ONNX_INPUTS: frozenset[str] = frozenset({"input_ids", "attention_mask", "token_type_ids", "position_ids"})
PREFERRED_ONNX_OUTPUT_NAMES: tuple[str, ...] = (
    "sentence_embedding",
    "last_hidden_state",
    "token_embeddings",
)
_HASH_CHUNK_BYTES = 1024 * 1024


def _validate_relative_filename(filename: str) -> str:
    """Validate that `filename` is a clean relative POSIX path without traversal or absolute prefixes."""
    raw = filename.strip()
    if not raw or "\x00" in raw:
        raise ProviderError("EMBEDDING_MODEL_PATH_INVALID", False)
    if raw.startswith(("/", "\\")) or (len(raw) >= 2 and raw[1] == ":"):
        raise ProviderError("EMBEDDING_MODEL_PATH_INVALID", False)
    normalized = raw.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ProviderError("EMBEDDING_MODEL_PATH_INVALID", False)
    if Path(normalized).is_absolute() or ".." in Path(normalized).parts:
        raise ProviderError("EMBEDDING_MODEL_PATH_INVALID", False)
    return "/".join(parts)


@dataclass(frozen=True, slots=True)
class LocalEmbeddingModelSpec:
    """Resolved, validated local ONNX model file paths inside `model_dir`."""

    model_dir: Path
    onnx_path: Path
    tokenizer_path: Path
    manifest_path: Path | None = None
    expected_onnx_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class _LoadedLocalRuntime:
    """Immutable runtime bundle swapped atomically between `_ensure_loaded()` and `close()`."""

    session: Any
    tokenizer: Any
    input_names: frozenset[str]
    output_name: str | None
    spec: LocalEmbeddingModelSpec


@dataclass(frozen=True, slots=True)
class LocalEmbeddingConfig:
    """Validated runtime configuration for `LocalOnnxEmbeddingProvider`."""

    model_dir: str
    model_name: str = DEFAULT_LOCAL_EMBEDDING_MODEL
    dimensions: int = DEFAULT_LOCAL_EMBEDDING_DIMS
    onnx_file: str = ""
    pooling: Literal["last_token", "mean"] = "last_token"
    max_seq_length: int = DEFAULT_MAX_SEQ_LENGTH
    threads: int = 2
    query_prefix: str = DEFAULT_QUERY_PREFIX
    doc_prefix: str = DEFAULT_DOC_PREFIX
    manifest_sha256: str = ""
    execution_providers: tuple[str, ...] = ("CPUExecutionProvider",)
    provider_name: str = "local"

    def __post_init__(self) -> None:
        if not isinstance(self.model_dir, str) or not self.model_dir.strip():
            raise ProviderError("EMBEDDING_MODEL_DIR_MISSING", False)
        if not isinstance(self.model_name, str) or not self.model_name.strip() or ":" in self.model_name:
            raise ProviderError("EMBEDDING_MODEL_CONFIG_INVALID", False)
        if not isinstance(self.dimensions, int) or not (MIN_DIMENSIONS <= self.dimensions <= MAX_DIMENSIONS):
            raise ProviderError("EMBEDDING_MODEL_CONFIG_INVALID", False)
        if self.pooling not in ALLOWED_POOLING_MODES:
            raise ProviderError("EMBEDDING_MODEL_CONFIG_INVALID", False)
        if not isinstance(self.max_seq_length, int) or not (MIN_SEQ_LENGTH <= self.max_seq_length <= MAX_SEQ_LENGTH):
            raise ProviderError("EMBEDDING_MODEL_CONFIG_INVALID", False)
        if not isinstance(self.threads, int) or not (1 <= self.threads <= MAX_THREADS):
            raise ProviderError("EMBEDDING_MODEL_CONFIG_INVALID", False)
        if self.onnx_file:
            _validate_relative_filename(self.onnx_file)
        if self.manifest_sha256:
            cleaned = self.manifest_sha256.strip().lower()
            if len(cleaned) != 64 or any(c not in "0123456789abcdef" for c in cleaned):
                raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False)
        if not self.execution_providers:
            raise ProviderError("EMBEDDING_MODEL_CONFIG_INVALID", False)

    @classmethod
    def from_env(
        cls,
        *,
        dimensions: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> LocalEmbeddingConfig:
        raw = core_config.local_embedding_settings(env=env)
        dims = int(dimensions) if dimensions is not None else int(raw["dimensions"])
        pooling_raw = str(raw["pooling"])
        if pooling_raw not in ALLOWED_POOLING_MODES:
            raise ProviderError("EMBEDDING_MODEL_CONFIG_INVALID", False)
        pooling: Literal["last_token", "mean"] = "mean" if pooling_raw == "mean" else "last_token"
        exec_providers = tuple(str(p) for p in raw["execution_providers"] if str(p).strip()) or (
            "CPUExecutionProvider",
        )
        resolved_model_dir = str(raw["model_dir"])
        resolved_model_name = str(raw["model"])
        if not resolved_model_dir:
            from .local_embedding_manager import resolve_local_embedding_model_dir

            resolved_model_dir, resolved_model_name = resolve_local_embedding_model_dir(env=env)
        return cls(
            model_dir=resolved_model_dir,
            model_name=resolved_model_name,
            dimensions=dims,
            onnx_file=str(raw["onnx_file"]),
            pooling=pooling,
            max_seq_length=int(raw["max_seq_length"]),
            threads=int(raw["threads"]),
            query_prefix=str(raw["query_prefix"]),
            doc_prefix=str(raw["doc_prefix"]),
            manifest_sha256=str(raw["manifest_sha256"]),
            execution_providers=exec_providers,
            provider_name="local",
        )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest().lower()


def _resolve_contained_file(base_dir: Path, rel_name: str, *, missing_code: str) -> Path:
    clean_rel = _validate_relative_filename(rel_name)
    candidate = (base_dir / clean_rel).resolve()
    try:
        if not candidate.is_relative_to(base_dir):
            raise ProviderError("EMBEDDING_MODEL_PATH_INVALID", False)
    except ValueError as exc:
        raise ProviderError("EMBEDDING_MODEL_PATH_INVALID", False) from exc
    if not candidate.is_file():
        raise ProviderError(missing_code, False)
    return candidate


def _adjacent_external_data_candidates(onnx_path: Path) -> tuple[Path, ...]:
    candidates: list[Path] = []
    for ext_name in (f"{onnx_path.name}.data", f"{onnx_path.stem}.onnx_data"):
        ext_candidate = onnx_path.parent / ext_name
        if os.path.lexists(ext_candidate):
            candidates.append(ext_candidate)
    return tuple(candidates)


def resolve_local_model_spec(cfg: LocalEmbeddingConfig) -> LocalEmbeddingModelSpec:
    """Resolve and verify required local model directory files without opening network sockets."""
    model_dir = Path(cfg.model_dir).expanduser().resolve()
    if not model_dir.is_dir():
        raise ProviderError("EMBEDDING_MODEL_DIR_MISSING", False)

    manifest_candidate = model_dir / "manifest.json"
    manifest_path: Path | None = None
    manifest_onnx_file: str | None = None
    if os.path.lexists(manifest_candidate):
        manifest_path = _resolve_contained_file(
            model_dir, "manifest.json", missing_code="EMBEDDING_MODEL_INTEGRITY_FAILED"
        )
        if not cfg.onnx_file:
            try:
                raw_mf = json.loads(manifest_path.read_text(encoding="utf-8"))
                if isinstance(raw_mf, dict):
                    cand = raw_mf.get("onnx_file")
                    if isinstance(cand, str) and cand.strip():
                        manifest_onnx_file = cand.strip()
            except (OSError, ValueError):
                manifest_onnx_file = None

    if cfg.onnx_file:
        onnx_path = _resolve_contained_file(model_dir, cfg.onnx_file, missing_code="EMBEDDING_MODEL_FILE_MISSING")
    elif manifest_onnx_file is not None:
        onnx_path = _resolve_contained_file(model_dir, manifest_onnx_file, missing_code="EMBEDDING_MODEL_FILE_MISSING")
    else:
        onnx_path_opt: Path | None = None
        for candidate_name in ONNX_CANDIDATE_FILENAMES:
            raw_candidate = model_dir / candidate_name
            if os.path.lexists(raw_candidate):
                onnx_path_opt = _resolve_contained_file(
                    model_dir, candidate_name, missing_code="EMBEDDING_MODEL_FILE_MISSING"
                )
                break
        if onnx_path_opt is None:
            raise ProviderError("EMBEDDING_MODEL_FILE_MISSING", False)
        onnx_path = onnx_path_opt

    tokenizer_path = _resolve_contained_file(model_dir, "tokenizer.json", missing_code="EMBEDDING_TOKENIZER_MISSING")

    expected_sha = cfg.manifest_sha256.strip().lower() or None
    return LocalEmbeddingModelSpec(
        model_dir=model_dir,
        onnx_path=onnx_path,
        tokenizer_path=tokenizer_path,
        manifest_path=manifest_path,
        expected_onnx_sha256=expected_sha,
    )


def verify_local_model_integrity(spec: LocalEmbeddingModelSpec) -> None:
    """Strictly verify SHA-256 digests against env override and/or `manifest.json` (fail-closed)."""
    onnx_verified = False
    if spec.expected_onnx_sha256 is not None:
        actual = _sha256_file(spec.onnx_path)
        if not hmac.compare_digest(actual, spec.expected_onnx_sha256):
            raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False)
        onnx_verified = True
        # If external ONNX weight files exist alongside the graph without manifest.json, fail closed
        # because a single ONNX SHA-256 cannot attest the external tensor payload.
        if spec.manifest_path is None and _adjacent_external_data_candidates(spec.onnx_path):
            raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False)

    if spec.manifest_path is not None:
        try:
            raw_manifest = json.loads(spec.manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False) from exc
        if not isinstance(raw_manifest, dict) or not raw_manifest:
            raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False)
        if "files" in raw_manifest:
            files_map = raw_manifest.get("files")
            if not isinstance(files_map, dict) or not files_map:
                raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False)
        else:
            files_map = raw_manifest
        verified_paths: set[Path] = set()
        for rel_name, expected in files_map.items():
            if not isinstance(rel_name, str) or not isinstance(expected, str):
                raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False)
            expected_norm = expected.strip().lower()
            if len(expected_norm) != 64 or any(c not in "0123456789abcdef" for c in expected_norm):
                raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False)
            target = _resolve_contained_file(spec.model_dir, rel_name, missing_code="EMBEDDING_MODEL_INTEGRITY_FAILED")
            actual = _sha256_file(target)
            if not hmac.compare_digest(actual, expected_norm):
                raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False)
            verified_paths.add(target)

        if spec.tokenizer_path not in verified_paths:
            raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False)
        if not onnx_verified and spec.onnx_path not in verified_paths:
            raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False)

        for ext_candidate in _adjacent_external_data_candidates(spec.onnx_path):
            resolved_ext = _resolve_contained_file(
                spec.model_dir,
                str(ext_candidate.relative_to(spec.model_dir)),
                missing_code="EMBEDDING_MODEL_INTEGRITY_FAILED",
            )
            if resolved_ext not in verified_paths:
                raise ProviderError("EMBEDDING_MODEL_INTEGRITY_FAILED", False)


def _default_tokenizer_factory(tokenizer_path: Path, cfg: LocalEmbeddingConfig) -> Any:
    try:
        from tokenizers import Tokenizer
    except ImportError as exc:
        raise ProviderError("LOCAL_EMBEDDING_DEPENDENCY_MISSING", False) from exc

    # Note: For `last_token` pooling on Qwen3/Harrier decoder-based embedding models,
    # ensure the exported `tokenizer.json` post-processor appends EOS as expected by the model.
    tokenizer = Tokenizer.from_file(str(tokenizer_path))
    tokenizer.enable_truncation(max_length=cfg.max_seq_length)

    if getattr(tokenizer, "padding", None) is None:
        for candidate_tok in ("<|endoftext|>", "[PAD]", "<pad>", "</s>"):
            tok_id = tokenizer.token_to_id(candidate_tok)
            if tok_id is not None:
                tokenizer.enable_padding(direction="right", pad_id=int(tok_id), pad_token=candidate_tok)
                break
    return tokenizer


def _default_session_factory(onnx_path: Path, cfg: LocalEmbeddingConfig) -> Any:
    try:
        import onnxruntime as ort
    except ImportError as exc:
        raise ProviderError("LOCAL_EMBEDDING_DEPENDENCY_MISSING", False) from exc

    sess_opts = ort.SessionOptions()
    sess_opts.intra_op_num_threads = cfg.threads
    sess_opts.inter_op_num_threads = 1
    sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

    available = set(ort.get_available_providers())
    selected = [p for p in cfg.execution_providers if p in available]
    if not selected:
        if "CPUExecutionProvider" in available:
            selected = ["CPUExecutionProvider"]
        else:
            raise ProviderError("LOCAL_EMBEDDING_PROVIDER_UNAVAILABLE", False)

    return ort.InferenceSession(str(onnx_path), sess_options=sess_opts, providers=selected)


def _select_output_name(session: Any) -> str | None:
    raw_outputs = session.get_outputs() if hasattr(session, "get_outputs") else []
    output_names = [str(out.name) for out in raw_outputs if getattr(out, "name", None)]
    if not output_names:
        return None
    for preferred in PREFERRED_ONNX_OUTPUT_NAMES:
        if preferred in output_names:
            return preferred
    return output_names[0]


class LocalOnnxEmbeddingProvider:
    """Offline local ONNX Runtime embedding provider with lazy init, pooling, and L2 normalization."""

    def __init__(
        self,
        config: LocalEmbeddingConfig,
        *,
        _session_factory: Callable[[Path, LocalEmbeddingConfig], Any] | None = None,
        _tokenizer_factory: Callable[[Path, LocalEmbeddingConfig], Any] | None = None,
    ) -> None:
        self.config = config
        self.provider_name = config.provider_name
        self.external_recipient = False
        self.dimensions = config.dimensions
        self._session_factory = _session_factory
        self._tokenizer_factory = _tokenizer_factory
        self._lock = threading.Lock()
        self._runtime: _LoadedLocalRuntime | None = None
        self._executor: concurrent.futures.ThreadPoolExecutor | None = None
        self._closed = False

    @property
    def is_loaded(self) -> bool:
        return self._runtime is not None

    @property
    def _session(self) -> Any | None:
        rt = self._runtime
        return rt.session if rt is not None else None

    @property
    def _tokenizer(self) -> Any | None:
        rt = self._runtime
        return rt.tokenizer if rt is not None else None

    @classmethod
    def from_env(
        cls,
        *,
        dimensions: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> LocalOnnxEmbeddingProvider:
        return cls(LocalEmbeddingConfig.from_env(dimensions=dimensions, env=env))

    def capability(self, model: str) -> EmbeddingCapability:
        del model
        # Gateway intake caps text at 2000 (search) / 8000 (index) chars; longer inputs are
        # truncated cleanly to `self.config.max_seq_length` tokens by the local tokenizer.
        return EmbeddingCapability(self.provider_name, False, self.dimensions, 8000)

    def _get_executor(self) -> concurrent.futures.ThreadPoolExecutor:
        with self._lock:
            if self._closed:
                raise ProviderError("EMBEDDING_PROVIDER_CLOSED", False)
            if self._executor is None:
                self._executor = concurrent.futures.ThreadPoolExecutor(
                    max_workers=1,
                    thread_name_prefix="local-embed",
                )
            return self._executor

    def _ensure_loaded(self) -> _LoadedLocalRuntime:
        rt = self._runtime
        if rt is not None:
            return rt
        with self._lock:
            rt = self._runtime
            if rt is not None:
                return rt
            if self._closed:
                raise ProviderError("EMBEDDING_PROVIDER_CLOSED", False)

            spec = resolve_local_model_spec(self.config)
            verify_local_model_integrity(spec)

            try:
                import numpy as _np

                del _np
            except ImportError as exc:
                raise ProviderError("LOCAL_EMBEDDING_DEPENDENCY_MISSING", False) from exc

            tok_factory = self._tokenizer_factory or _default_tokenizer_factory
            sess_factory = self._session_factory or _default_session_factory
            tokenizer = tok_factory(spec.tokenizer_path, self.config)
            session = sess_factory(spec.onnx_path, self.config)

            raw_inputs = session.get_inputs() if hasattr(session, "get_inputs") else []
            input_names = frozenset(str(inp.name) for inp in raw_inputs if getattr(inp, "name", None))
            unsupported = input_names - SUPPORTED_ONNX_INPUTS
            if unsupported:
                raise ProviderError("EMBEDDING_MODEL_UNSUPPORTED_INPUTS", False)

            output_name = _select_output_name(session)
            loaded = _LoadedLocalRuntime(
                session=session,
                tokenizer=tokenizer,
                input_names=input_names,
                output_name=output_name,
                spec=spec,
            )
            self._runtime = loaded
            return loaded

    def warmup(self) -> None:
        """Synchronously verify and load the local ONNX session ahead of the first embed call."""
        self._ensure_loaded()

    async def awarmup(self) -> None:
        """Asynchronously verify and load the local ONNX session on the dedicated worker thread."""
        loop = asyncio.get_running_loop()
        executor = self._get_executor()
        await loop.run_in_executor(executor, self.warmup)

    def _format_text(self, text: str, purpose: str) -> str:
        if purpose == "memory_search":
            return f"{self.config.query_prefix}{text}" if self.config.query_prefix else text
        return f"{self.config.doc_prefix}{text}" if self.config.doc_prefix else text

    def embed_sync(
        self,
        model: str,
        text: str,
        *,
        purpose: str = "memory_search",
    ) -> tuple[list[float], dict[str, int]]:
        del model
        rt = self._ensure_loaded()
        try:
            import numpy as np
        except ImportError as exc:
            raise ProviderError("LOCAL_EMBEDDING_DEPENDENCY_MISSING", False) from exc

        formatted = self._format_text(text, purpose)
        encoded = rt.tokenizer.encode(formatted)
        ids_seq = list(encoded.ids)
        mask_seq = list(encoded.attention_mask)
        if not ids_seq or len(ids_seq) != len(mask_seq):
            raise ProviderError("INVALID_EMBEDDING_RESPONSE", False)

        input_ids = np.asarray([ids_seq], dtype=np.int64)
        attention_mask = np.asarray([mask_seq], dtype=np.int64)

        feeds: dict[str, Any] = {}
        if not rt.input_names or "input_ids" in rt.input_names:
            feeds["input_ids"] = input_ids
        if not rt.input_names or "attention_mask" in rt.input_names:
            feeds["attention_mask"] = attention_mask
        if "token_type_ids" in rt.input_names:
            feeds["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)
        if "position_ids" in rt.input_names:
            pos = np.cumsum(attention_mask, axis=1) - 1
            feeds["position_ids"] = np.where(attention_mask > 0, pos, 0).astype(np.int64)

        requested_outputs = [rt.output_name] if rt.output_name is not None else None
        try:
            outputs = rt.session.run(requested_outputs, feeds)
        except ProviderError:
            raise
        except Exception as exc:
            raise ProviderError("EMBEDDING_INFERENCE_FAILED", False) from exc
        if not outputs:
            raise ProviderError("INVALID_EMBEDDING_RESPONSE", False)

        try:
            raw = np.asarray(outputs[0], dtype=np.float32)
        except (TypeError, ValueError) as exc:
            raise ProviderError("INVALID_EMBEDDING_RESPONSE", False) from exc

        if raw.ndim == 2:
            if raw.shape[0] < 1:
                raise ProviderError("INVALID_EMBEDDING_RESPONSE", False)
            pooled = raw[0]
        elif raw.ndim == 3:
            if raw.shape[0] < 1 or raw.shape[1] != attention_mask.shape[1]:
                raise ProviderError("INVALID_EMBEDDING_RESPONSE", False)
            nonzero = np.flatnonzero(attention_mask[0] > 0)
            if nonzero.size == 0:
                raise ProviderError("INVALID_EMBEDDING_RESPONSE", False)
            if self.config.pooling == "last_token":
                pooled = raw[0, int(nonzero[-1]), :]
            else:
                mask_f = attention_mask.astype(np.float32)
                denom = np.clip(mask_f.sum(axis=1, keepdims=True), 1e-9, None)
                pooled = ((raw * mask_f[..., None]).sum(axis=1) / denom)[0]
        else:
            raise ProviderError("INVALID_EMBEDDING_RESPONSE", False)

        if pooled.ndim != 1 or pooled.shape[0] != self.dimensions:
            raise ProviderError("EMBEDDING_DIMENSION_MISMATCH", False)
        if not bool(np.all(np.isfinite(pooled))):
            raise ProviderError("INVALID_EMBEDDING_RESPONSE", False)

        norm = float(np.linalg.norm(pooled))
        if not math.isfinite(norm) or norm <= 1e-12:
            raise ProviderError("INVALID_EMBEDDING_RESPONSE", False)

        normalized = pooled / max(norm, 1e-12)
        vec = [float(x) for x in normalized.tolist()]
        token_count = max(1, int(attention_mask.sum()))
        return vec, {"input_tokens": token_count, "output_tokens": 0}

    async def embed(
        self,
        model: str,
        text: str,
        *,
        purpose: str = "memory_search",
    ) -> tuple[list[float], dict[str, int]]:
        loop = asyncio.get_running_loop()
        executor = self._get_executor()
        return await loop.run_in_executor(executor, lambda: self.embed_sync(model, text, purpose=purpose))

    def close(self) -> None:
        executor: concurrent.futures.ThreadPoolExecutor | None = None
        with self._lock:
            self._runtime = None
            self._closed = True
            executor = self._executor
            self._executor = None
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)

    async def aclose(self) -> None:
        self.close()
