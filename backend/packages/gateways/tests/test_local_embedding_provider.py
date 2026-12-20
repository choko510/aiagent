"""Offline unit and integration tests for LocalOnnxEmbeddingProvider and ModelGateway/Mem0 wiring."""

from __future__ import annotations

import hashlib
import json
import math
import os
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal

import numpy as np
import pytest
from aiagent_context.models import Scope
from aiagent_core import config
from aiagent_gateways.local_embedding import (
    DEFAULT_LOCAL_EMBEDDING_DIMS,
    DEFAULT_LOCAL_EMBEDDING_MODEL,
    DEFAULT_QUERY_PREFIX,
    LocalEmbeddingConfig,
    LocalOnnxEmbeddingProvider,
    resolve_local_model_spec,
    verify_local_model_integrity,
)
from aiagent_gateways.memory_indexer import _is_local_only_embedding_provider
from aiagent_gateways.model_gateway import PRICING_SOURCE_VERIFIED_FREE, ModelGateway
from aiagent_gateways.providers import ProviderError
from aiagent_gateways.servers import load_embedding_providers_from_env
from aiagent_memory.mem0_adapter import InMemorySemanticVectorStore, Mem0SemanticAdapter
from aiagent_memory.retrieval import MemoryRecord


@dataclass
class _FakeEncoded:
    ids: list[int]
    attention_mask: list[int]


class _FakeTokenizer:
    """Deterministic local tokenizer fixture reading a real temporary tokenizer.json."""

    def __init__(
        self,
        tokenizer_path: Path,
        *,
        pad_side: Literal["right", "left"] = "right",
        fixed_len: int | None = None,
    ) -> None:
        json.loads(tokenizer_path.read_text(encoding="utf-8"))
        self.pad_side = pad_side
        self.fixed_len = fixed_len
        self.seen_texts: list[str] = []

    def encode(self, text: str) -> _FakeEncoded:
        self.seen_texts.append(text)
        tokens = [w for w in text.split() if w] or ["<empty>"]
        ids = [(int.from_bytes(hashlib.sha256(tok.encode("utf-8")).digest()[:2], "big") % 997) + 1 for tok in tokens]
        mask = [1] * len(ids)
        if self.fixed_len is not None and len(ids) < self.fixed_len:
            pad_n = self.fixed_len - len(ids)
            if self.pad_side == "right":
                ids = ids + [0] * pad_n
                mask = mask + [0] * pad_n
            else:
                ids = [0] * pad_n + ids
                mask = [0] * pad_n + mask
        return _FakeEncoded(ids=ids, attention_mask=mask)


class _FakeOnnxSession:
    """Deterministic mock ONNX session supporting 2D and 3D outputs and extra inputs."""

    def __init__(
        self,
        *,
        input_names: tuple[str, ...] = ("input_ids", "attention_mask"),
        output_fn: Any,
    ) -> None:
        self._inputs = [SimpleNamespace(name=n) for n in input_names]
        self._output_fn = output_fn
        self.seen_feeds: list[dict[str, np.ndarray[Any, Any]]] = []

    def get_inputs(self) -> list[Any]:
        return list(self._inputs)

    def run(self, output_names: Any, feeds: dict[str, np.ndarray[Any, Any]]) -> list[np.ndarray[Any, Any]]:
        del output_names
        self.seen_feeds.append(feeds)
        return [self._output_fn(feeds)]


def _create_model_dir(tmp_path: Path, onnx_name: str = "model_quantized.onnx") -> Path:
    model_dir = tmp_path / "local-embed-model"
    model_dir.mkdir(parents=True, exist_ok=True)
    (model_dir / onnx_name).write_bytes(b"FAKE_ONNX_MODEL_BYTES_V1")
    (model_dir / "tokenizer.json").write_text(json.dumps({"version": "1.0", "model": {}}), encoding="utf-8")
    return model_dir


def test_config_resolves_local_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "local")
    monkeypatch.delenv("AIAGENT_MEMORY_EMBEDDING_MODEL", raising=False)
    monkeypatch.delenv("AIAGENT_MEMORY_EMBEDDING_DIMS", raising=False)

    provider, version, dims = config.configured_embedding_provider_and_model()
    assert provider == "local"
    assert version == f"local:{DEFAULT_LOCAL_EMBEDDING_MODEL}:{DEFAULT_LOCAL_EMBEDDING_DIMS}"
    assert dims == 1024


def test_config_resolves_local_custom_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "local")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_MODEL", "ruri-v3-310m-int8")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_DIMS", "768")

    provider, version, dims = config.configured_embedding_provider_and_model()
    assert provider == "local"
    assert version == "local:ruri-v3-310m-int8:768"
    assert dims == 768


def test_config_rejects_colon_in_model_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "local")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_MODEL", "bad:model:name")
    with pytest.raises(config.ConfigError):
        config.configured_embedding_provider_and_model()


def test_local_embedding_settings_allows_empty_query_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "local")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_QUERY_PREFIX", "")
    settings = config.local_embedding_settings()
    assert settings["query_prefix"] == ""

    monkeypatch.delenv("AIAGENT_MEMORY_EMBEDDING_QUERY_PREFIX", raising=False)
    settings_default = config.local_embedding_settings()
    assert settings_default["query_prefix"] == DEFAULT_QUERY_PREFIX


def test_lazy_import_isolation_when_semantic_memory_disabled() -> None:
    env = dict(os.environ)
    env["AIAGENT_MEMORY_SEMANTIC_ENABLED"] = "0"
    script = (
        "import sys\n"
        "import aiagent_gateways.servers\n"
        "import aiagent_gateways.local_embedding\n"
        "import aiagent_memory.mem0_adapter\n"
        "loaded = [m for m in ('onnxruntime', 'tokenizers', 'mem0') if m in sys.modules]\n"
        "assert not loaded, f'Unexpectedly imported: {loaded}'\n"
    )
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_provider_init_is_lazy_and_does_not_load_model(tmp_path: Path) -> None:
    called = {"session": 0, "tokenizer": 0}
    model_dir = _create_model_dir(tmp_path)
    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4)

    def _sess_factory(_path: Path, _cfg: LocalEmbeddingConfig) -> Any:
        called["session"] += 1
        return _FakeOnnxSession(output_fn=lambda _f: np.array([[1.0, 2.0, 3.0, 4.0]], dtype=np.float32))

    def _tok_factory(path: Path, _cfg: LocalEmbeddingConfig) -> Any:
        called["tokenizer"] += 1
        return _FakeTokenizer(path)

    provider = LocalOnnxEmbeddingProvider(cfg, _session_factory=_sess_factory, _tokenizer_factory=_tok_factory)
    assert called == {"session": 0, "tokenizer": 0}

    provider.embed_sync("harrier-oss-v1-0.6b-int8", "hello world", purpose="memory_index")
    assert called == {"session": 1, "tokenizer": 1}

    provider.embed_sync("harrier-oss-v1-0.6b-int8", "second call", purpose="memory_search")
    assert called == {"session": 1, "tokenizer": 1}


def test_last_token_pooling_right_padded_and_l2_normalized(tmp_path: Path) -> None:
    model_dir = _create_model_dir(tmp_path)
    cfg = LocalEmbeddingConfig(
        model_dir=str(model_dir),
        dimensions=4,
        pooling="last_token",
        query_prefix="QUERY: ",
    )

    def _output_fn(feeds: dict[str, np.ndarray[Any, Any]]) -> np.ndarray[Any, Any]:
        seq_len = feeds["input_ids"].shape[1]
        arr = np.zeros((1, seq_len, 4), dtype=np.float32)
        arr[0, 0] = [10.0, 0.0, 0.0, 0.0]
        arr[0, 1] = [3.0, 4.0, 0.0, 0.0]
        arr[0, 2:] = [99.0, 99.0, 99.0, 99.0]
        return arr

    session = _FakeOnnxSession(
        input_names=("input_ids", "attention_mask", "token_type_ids", "position_ids"),
        output_fn=_output_fn,
    )
    tok = _FakeTokenizer(model_dir / "tokenizer.json", pad_side="right", fixed_len=5)
    provider = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: session,
        _tokenizer_factory=lambda _p, _c: tok,
    )

    vec, usage = provider.embed_sync("m", "hello world", purpose="memory_index")
    assert len(vec) == 4
    assert math.isclose(math.sqrt(sum(v * v for v in vec)), 1.0, rel_tol=1e-5)
    assert vec == pytest.approx([0.6, 0.8, 0.0, 0.0], abs=1e-5)
    assert usage == {"input_tokens": 2, "output_tokens": 0}
    assert "token_type_ids" in session.seen_feeds[0]
    assert "position_ids" in session.seen_feeds[0]


def test_last_token_pooling_left_padded(tmp_path: Path) -> None:
    model_dir = _create_model_dir(tmp_path)
    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4, pooling="last_token", query_prefix="")

    def _output_fn(feeds: dict[str, np.ndarray[Any, Any]]) -> np.ndarray[Any, Any]:
        seq_len = feeds["input_ids"].shape[1]
        arr = np.zeros((1, seq_len, 4), dtype=np.float32)
        arr[0, :-1] = [50.0, 0.0, 0.0, 0.0]
        arr[0, -1] = [0.0, 0.0, 6.0, 8.0]
        return arr

    session = _FakeOnnxSession(output_fn=_output_fn)
    tok = _FakeTokenizer(model_dir / "tokenizer.json", pad_side="left", fixed_len=5)
    provider = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: session,
        _tokenizer_factory=lambda _p, _c: tok,
    )

    vec, _ = provider.embed_sync("m", "hello world", purpose="memory_index")
    assert vec == pytest.approx([0.0, 0.0, 0.6, 0.8], abs=1e-5)


def test_mean_pooling_excludes_padding(tmp_path: Path) -> None:
    model_dir = _create_model_dir(tmp_path)
    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4, pooling="mean", query_prefix="")

    def _output_fn(feeds: dict[str, np.ndarray[Any, Any]]) -> np.ndarray[Any, Any]:
        seq_len = feeds["input_ids"].shape[1]
        arr = np.full((1, seq_len, 4), 1000.0, dtype=np.float32)
        arr[0, 0] = [2.0, 0.0, 0.0, 0.0]
        arr[0, 1] = [4.0, 8.0, 0.0, 0.0]
        return arr

    session = _FakeOnnxSession(output_fn=_output_fn)
    tok = _FakeTokenizer(model_dir / "tokenizer.json", pad_side="right", fixed_len=5)
    provider = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: session,
        _tokenizer_factory=lambda _p, _c: tok,
    )

    vec, _ = provider.embed_sync("m", "hello world", purpose="memory_index")
    assert math.isclose(math.sqrt(sum(v * v for v in vec)), 1.0, rel_tol=1e-5)
    assert vec == pytest.approx([0.6, 0.8, 0.0, 0.0], abs=1e-5)


@pytest.mark.asyncio
async def test_asymmetric_query_prefix_applied_only_for_memory_search(tmp_path: Path) -> None:
    model_dir = _create_model_dir(tmp_path)
    cfg = LocalEmbeddingConfig(
        model_dir=str(model_dir),
        dimensions=4,
        query_prefix="Instruct: retrieve\nQuery: ",
        doc_prefix="",
    )
    tok = _FakeTokenizer(model_dir / "tokenizer.json")
    session = _FakeOnnxSession(output_fn=lambda _f: np.array([[1.0, 0.0, 0.0, 0.0]], dtype=np.float32))
    provider = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: session,
        _tokenizer_factory=lambda _p, _c: tok,
    )

    await provider.embed("m", "kyoto hotel preference", purpose="memory_search")
    await provider.embed("m", "kyoto hotel preference", purpose="memory_index")

    assert tok.seen_texts == [
        "Instruct: retrieve\nQuery: kyoto hotel preference",
        "kyoto hotel preference",
    ]


def test_fail_closed_missing_dir_onnx_and_tokenizer(tmp_path: Path) -> None:
    missing_cfg = LocalEmbeddingConfig(model_dir=str(tmp_path / "does-not-exist"), dimensions=4)
    with pytest.raises(ProviderError) as exc_dir:
        resolve_local_model_spec(missing_cfg)
    assert exc_dir.value.code == "EMBEDDING_MODEL_DIR_MISSING"

    no_onnx_dir = tmp_path / "no-onnx"
    no_onnx_dir.mkdir()
    (no_onnx_dir / "tokenizer.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ProviderError) as exc_onnx:
        resolve_local_model_spec(LocalEmbeddingConfig(model_dir=str(no_onnx_dir), dimensions=4))
    assert exc_onnx.value.code == "EMBEDDING_MODEL_FILE_MISSING"

    no_tok_dir = tmp_path / "no-tok"
    no_tok_dir.mkdir()
    (no_tok_dir / "model.onnx").write_bytes(b"onnx")
    with pytest.raises(ProviderError) as exc_tok:
        resolve_local_model_spec(LocalEmbeddingConfig(model_dir=str(no_tok_dir), dimensions=4))
    assert exc_tok.value.code == "EMBEDDING_TOKENIZER_MISSING"


def test_fail_closed_path_traversal_rejected(tmp_path: Path) -> None:
    model_dir = _create_model_dir(tmp_path)
    for bad_name in ("../evil.onnx", "/etc/passwd", "..\\evil.onnx", "sub/../../evil.onnx"):
        with pytest.raises(ProviderError) as exc:
            LocalEmbeddingConfig(model_dir=str(model_dir), onnx_file=bad_name, dimensions=4)
        assert exc.value.code == "EMBEDDING_MODEL_PATH_INVALID"


def test_fail_closed_sha256_integrity_mismatch_and_match(tmp_path: Path) -> None:
    model_dir = _create_model_dir(tmp_path)
    onnx_bytes = (model_dir / "model_quantized.onnx").read_bytes()
    good_sha = hashlib.sha256(onnx_bytes).hexdigest()
    bad_sha = "0" * 64

    cfg_bad = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4, manifest_sha256=bad_sha)
    spec_bad = resolve_local_model_spec(cfg_bad)
    with pytest.raises(ProviderError) as exc:
        verify_local_model_integrity(spec_bad)
    assert exc.value.code == "EMBEDDING_MODEL_INTEGRITY_FAILED"

    cfg_good = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4, manifest_sha256=good_sha)
    spec_good = resolve_local_model_spec(cfg_good)
    verify_local_model_integrity(spec_good)

    (model_dir / "manifest.json").write_text(
        json.dumps({"model_quantized.onnx": bad_sha}),
        encoding="utf-8",
    )
    spec_manifest_bad = resolve_local_model_spec(LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4))
    with pytest.raises(ProviderError) as exc_m:
        verify_local_model_integrity(spec_manifest_bad)
    assert exc_m.value.code == "EMBEDDING_MODEL_INTEGRITY_FAILED"

    tok_sha = hashlib.sha256((model_dir / "tokenizer.json").read_bytes()).hexdigest()
    (model_dir / "manifest.json").write_text(
        json.dumps({"model_quantized.onnx": good_sha, "tokenizer.json": tok_sha}),
        encoding="utf-8",
    )
    verify_local_model_integrity(resolve_local_model_spec(LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4)))


@pytest.mark.parametrize(
    ("bad_vec", "expected_code"),
    [
        (np.array([[1.0, 2.0, 3.0]], dtype=np.float32), "EMBEDDING_DIMENSION_MISMATCH"),
        (np.array([[1.0, float("nan"), 0.0, 0.0]], dtype=np.float32), "INVALID_EMBEDDING_RESPONSE"),
        (np.array([[1.0, float("inf"), 0.0, 0.0]], dtype=np.float32), "INVALID_EMBEDDING_RESPONSE"),
        (np.array([[0.0, 0.0, 0.0, 0.0]], dtype=np.float32), "INVALID_EMBEDDING_RESPONSE"),
    ],
)
def test_fail_closed_bad_model_outputs(tmp_path: Path, bad_vec: np.ndarray[Any, Any], expected_code: str) -> None:
    model_dir = _create_model_dir(tmp_path)
    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4)
    session = _FakeOnnxSession(output_fn=lambda _f: bad_vec)
    tok = _FakeTokenizer(model_dir / "tokenizer.json")
    provider = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: session,
        _tokenizer_factory=lambda _p, _c: tok,
    )
    with pytest.raises(ProviderError) as exc:
        provider.embed_sync("m", "hello", purpose="memory_index")
    assert exc.value.code == expected_code


def test_load_embedding_providers_from_env_production_registers_local_not_fake(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model_dir = _create_model_dir(tmp_path)
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "local")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_MODEL_DIR", str(model_dir))
    monkeypatch.delenv("AIAGENT_OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("AIAGENT_OPENAI_API_KEY_FILE", raising=False)
    monkeypatch.delenv("AIAGENT_GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("AIAGENT_GEMINI_API_KEY_FILE", raising=False)
    monkeypatch.delenv("AIAGENT_OPENAI_COMPAT_EMBED_URL", raising=False)

    emb = load_embedding_providers_from_env()
    assert "local" in emb
    assert "fake" not in emb
    assert isinstance(emb["local"], LocalOnnxEmbeddingProvider)
    assert _is_local_only_embedding_provider("local", emb["local"]) is True


def test_load_embedding_providers_without_model_dir_fails_closed_without_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "local")
    monkeypatch.delenv("AIAGENT_MEMORY_EMBEDDING_MODEL_DIR", raising=False)

    emb = load_embedding_providers_from_env()
    assert "local" not in emb
    gw = ModelGateway(db=None, providers={}, routes={}, embedding_providers=emb)  # type: ignore[arg-type]
    info = gw.embedding_info()
    assert info["provider"] == "local"
    assert info["providerWired"] is False
    assert info["externalRecipient"] is False


@pytest.mark.asyncio
async def test_model_gateway_embedding_info_zero_cost_and_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model_dir = _create_model_dir(tmp_path)
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "local")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_DIMS", "4")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_MODEL_DIR", str(model_dir))

    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4)
    session = _FakeOnnxSession(output_fn=lambda _f: np.array([[1.0, 0.0, 0.0, 0.0]], dtype=np.float32))
    tok = _FakeTokenizer(model_dir / "tokenizer.json")
    provider = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: session,
        _tokenizer_factory=lambda _p, _c: tok,
    )

    gw = ModelGateway(
        db=None,  # type: ignore[arg-type]
        providers={},
        routes={},
        embedding_providers={"local": provider},
        route_rates={},
        require_known_rates=True,
        run_micro_usd_limit=50_000,
        daily_micro_usd_limit=100_000,
    )

    info = gw.embedding_info()
    assert info["provider"] == "local"
    assert info["externalRecipient"] is False
    assert info["providerWired"] is True
    assert info["dimensions"] == 4
    assert info["rate"]["configured"] is True
    assert info["rate"]["inputMicroUsdPer1M"] == 0
    assert info["rate"]["outputMicroUsdPer1M"] == 0
    assert info["rate"]["source"] == "local_zero_cost"

    rate, pricing_source = gw._resolve_embedding_pricing(
        "local",
        DEFAULT_LOCAL_EMBEDDING_MODEL,
        f"local:{DEFAULT_LOCAL_EMBEDDING_MODEL}:4",
        external_recipient=False,
    )
    assert rate is not None
    assert rate.input_micro_usd_per_1m == 0
    assert rate.output_micro_usd_per_1m == 0
    assert rate.source == "local_zero_cost"
    assert pricing_source == PRICING_SOURCE_VERIFIED_FREE

    await provider.embed("m", "warmup", purpose="memory_index")
    assert provider._session is not None
    await gw.close()
    assert provider._session is None
    assert provider._tokenizer is None


def test_mem0_adapter_with_local_onnx_provider_indexes_and_searches_without_plaintext(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    model_dir = _create_model_dir(tmp_path)
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_MEM0_DIR", str(tmp_path / "mem0-isolated"))

    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4, query_prefix="Query: ")
    tok = _FakeTokenizer(model_dir / "tokenizer.json")

    def _semantic_output(feeds: dict[str, np.ndarray[Any, Any]]) -> np.ndarray[Any, Any]:
        ids = feeds["input_ids"][0]
        v = np.array([1.0, 0.5, 0.25, float(len(ids))], dtype=np.float32)
        return v.reshape(1, 4)

    session = _FakeOnnxSession(output_fn=_semantic_output)
    local_provider = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: session,
        _tokenizer_factory=lambda _p, _c: tok,
    )

    class _LocalEmbeddingPort:
        @property
        def model_version(self) -> str:
            return f"local:{DEFAULT_LOCAL_EMBEDDING_MODEL}:4"

        @property
        def dimensions(self) -> int:
            return 4

        def embed(
            self,
            text: str,
            *,
            purpose: Literal["memory_index", "memory_search"],
            tenant_id: str,
            owner_id: str,
            task_id: str,
            deadline_ms: int = 1500,
        ) -> tuple[float, ...]:
            del tenant_id, owner_id, task_id, deadline_ms
            vec, _ = local_provider.embed_sync(DEFAULT_LOCAL_EMBEDDING_MODEL, text, purpose=purpose)
            return tuple(vec)

    store = InMemorySemanticVectorStore()
    adapter = Mem0SemanticAdapter(_LocalEmbeddingPort(), store)
    scope = Scope("tenant-1", "owner-1", "task-1", "run-1")
    plaintext = "User prefers quiet ryokan near Kyoto Station"
    rec = MemoryRecord(
        ref="mem-local-1",
        tenant_id=scope.tenant_id,
        owner_id=scope.owner_id,
        scope_task_id=scope.task_id,
        text=plaintext,
        source_refs=("source:known",),
        observed_at="2026-12-19T00:00:00Z",
        expires_at=(datetime.now(UTC) + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        status="active",
        revision=1,
    )

    adapter.index_record(rec, task_id=scope.task_id, source_epoch=1)
    candidates = adapter.search_candidates(scope, "quiet Kyoto hotel", limit=3)
    assert len(candidates) == 1
    assert candidates[0].ref == "mem-local-1"

    forbidden = {"text", "data", "memory", "content", "plaintext", "secret", "token", "password", "api_key", "key"}
    assert store._rows, "Expected indexed row in InMemorySemanticVectorStore"
    for row in store._rows.values():
        assert not (forbidden & set(row.keys()))
        assert plaintext not in json.dumps(row, ensure_ascii=False, default=str)


# ---------------------------------------------------------------------------
# 6. Hardening & Review-Driven Edge-Case Tests
# ---------------------------------------------------------------------------


def test_config_rejects_oversized_version_unicode_digits_and_excessive_threads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "local")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_MODEL", "a" * 120)
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_DIMS", "1024")
    with pytest.raises(config.ConfigError, match="128"):
        config.configured_embedding_provider_and_model()

    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_MODEL", "harrier-oss-v1-0.6b-int8")
    for unicode_digit in ("²", "٢"):
        monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_DIMS", unicode_digit)
        with pytest.raises(config.ConfigError):
            config.configured_embedding_provider_and_model()

    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_DIMS", "1024")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_THREADS", "1000")
    with pytest.raises(config.ConfigError):
        config.local_embedding_settings()

    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_THREADS", "²")
    with pytest.raises(config.ConfigError):
        config.local_embedding_settings()

    monkeypatch.delenv("AIAGENT_MEMORY_EMBEDDING_THREADS", raising=False)
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_MAX_SEQ_LENGTH", "²")
    with pytest.raises(config.ConfigError):
        config.local_embedding_settings()


def test_manifest_rejects_empty_partial_external_data_and_broken_symlink(tmp_path: Path) -> None:
    model_dir = _create_model_dir(tmp_path)
    onnx_sha = hashlib.sha256((model_dir / "model_quantized.onnx").read_bytes()).hexdigest()
    tok_sha = hashlib.sha256((model_dir / "tokenizer.json").read_bytes()).hexdigest()

    # Empty manifest.json must fail closed
    (model_dir / "manifest.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ProviderError) as exc_empty:
        verify_local_model_integrity(
            resolve_local_model_spec(LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4))
        )
    assert exc_empty.value.code == "EMBEDDING_MODEL_INTEGRITY_FAILED"

    # Partial manifest (tokenizer only, missing onnx) must fail closed
    (model_dir / "manifest.json").write_text(json.dumps({"tokenizer.json": tok_sha}), encoding="utf-8")
    with pytest.raises(ProviderError) as exc_partial:
        verify_local_model_integrity(
            resolve_local_model_spec(LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4))
        )
    assert exc_partial.value.code == "EMBEDDING_MODEL_INTEGRITY_FAILED"

    # Adjacent .onnx.data uncovered by manifest.json must fail closed
    (model_dir / "model_quantized.onnx.data").write_bytes(b"EXTERNAL_WEIGHTS")
    (model_dir / "manifest.json").write_text(
        json.dumps({"model_quantized.onnx": onnx_sha, "tokenizer.json": tok_sha}),
        encoding="utf-8",
    )
    with pytest.raises(ProviderError) as exc_ext:
        verify_local_model_integrity(
            resolve_local_model_spec(LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4))
        )
    assert exc_ext.value.code == "EMBEDDING_MODEL_INTEGRITY_FAILED"

    # Covering .onnx.data in manifest.json passes
    ext_sha = hashlib.sha256((model_dir / "model_quantized.onnx.data").read_bytes()).hexdigest()
    (model_dir / "manifest.json").write_text(
        json.dumps(
            {
                "model_quantized.onnx": onnx_sha,
                "tokenizer.json": tok_sha,
                "model_quantized.onnx.data": ext_sha,
            }
        ),
        encoding="utf-8",
    )
    verify_local_model_integrity(resolve_local_model_spec(LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4)))

    # Broken symlink for manifest.json must fail closed (not silently skipped)
    (model_dir / "manifest.json").unlink()
    (model_dir / "manifest.json").symlink_to(model_dir / "nonexistent-target.json")
    with pytest.raises(ProviderError) as exc_sym:
        resolve_local_model_spec(LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4))
    assert exc_sym.value.code == "EMBEDDING_MODEL_INTEGRITY_FAILED"


def test_onnx_multi_output_priority_unsupported_inputs_float16_and_internal_zero_mask(tmp_path: Path) -> None:
    model_dir = _create_model_dir(tmp_path)
    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4, pooling="last_token", query_prefix="")
    tok = _FakeTokenizer(model_dir / "tokenizer.json")

    # Unsupported required input (e.g. use_cache_branch) must fail closed at load time
    bad_input_sess = _FakeOnnxSession(
        input_names=("input_ids", "attention_mask", "use_cache_branch"),
        output_fn=lambda _f: np.array([[1.0, 0.0, 0.0, 0.0]], dtype=np.float32),
    )
    bad_prov = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: bad_input_sess,
        _tokenizer_factory=lambda _p, _c: tok,
    )
    with pytest.raises(ProviderError) as exc_in:
        bad_prov.embed_sync("m", "hello", purpose="memory_index")
    assert exc_in.value.code == "EMBEDDING_MODEL_UNSUPPORTED_INPUTS"

    # Multi-output session: prefers sentence_embedding over token_embeddings
    class _MultiOutputSession:
        def __init__(self) -> None:
            self.requested: list[Any] = []

        def get_inputs(self) -> list[Any]:
            return [SimpleNamespace(name="input_ids"), SimpleNamespace(name="attention_mask")]

        def get_outputs(self) -> list[Any]:
            return [SimpleNamespace(name="token_embeddings"), SimpleNamespace(name="sentence_embedding")]

        def run(self, output_names: Any, feeds: dict[str, Any]) -> list[np.ndarray[Any, Any]]:
            del feeds
            self.requested.append(output_names)
            return [np.array([[3.0, 4.0, 0.0, 0.0]], dtype=np.float16)]

    multi_sess = _MultiOutputSession()
    multi_prov = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: multi_sess,
        _tokenizer_factory=lambda _p, _c: tok,
    )
    vec, _ = multi_prov.embed_sync("m", "hello", purpose="memory_index")
    assert multi_sess.requested == [["sentence_embedding"]]
    assert vec == pytest.approx([0.6, 0.8, 0.0, 0.0], abs=1e-3)

    # Internal-zero mask [1, 0, 1, 0, 0] must select index 2 (not index 1)
    class _InternalZeroTokenizer:
        def encode(self, _text: str) -> _FakeEncoded:
            return _FakeEncoded(ids=[10, 0, 20, 0, 0], attention_mask=[1, 0, 1, 0, 0])

    def _mask_out(_feeds: dict[str, Any]) -> np.ndarray[Any, Any]:
        arr = np.zeros((1, 5, 4), dtype=np.float32)
        arr[0, 1] = [1.0, 0.0, 0.0, 0.0]  # masked position
        arr[0, 2] = [0.0, 0.0, 3.0, 4.0]  # last active token
        return arr

    mask_prov = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: _FakeOnnxSession(output_fn=_mask_out),
        _tokenizer_factory=lambda _p, _c: _InternalZeroTokenizer(),
    )
    vec_m, _ = mask_prov.embed_sync("m", "hello", purpose="memory_index")
    assert vec_m == pytest.approx([0.0, 0.0, 0.6, 0.8], abs=1e-5)

    # Runtime exception from session.run is wrapped as ProviderError("EMBEDDING_INFERENCE_FAILED")
    class _FailingSession(_FakeOnnxSession):
        def run(self, output_names: Any, feeds: dict[str, Any]) -> list[np.ndarray[Any, Any]]:
            del output_names, feeds
            raise RuntimeError("ort crash")

    fail_prov = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: _FailingSession(output_fn=lambda _f: np.zeros((1, 4))),
        _tokenizer_factory=lambda _p, _c: tok,
    )
    with pytest.raises(ProviderError) as exc_run:
        fail_prov.embed_sync("m", "hello", purpose="memory_index")
    assert exc_run.value.code == "EMBEDDING_INFERENCE_FAILED"


def test_missing_dependency_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins

    model_dir = _create_model_dir(tmp_path)
    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4)
    real_import = builtins.__import__

    def _block_tokenizers(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "tokenizers" or name.startswith("tokenizers."):
            raise ImportError("No module named 'tokenizers'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _block_tokenizers)
    provider = LocalOnnxEmbeddingProvider(cfg)
    with pytest.raises(ProviderError) as exc:
        provider.embed_sync("m", "hello", purpose="memory_index")
    assert exc.value.code == "LOCAL_EMBEDDING_DEPENDENCY_MISSING"


def test_embed_timeout_and_forbid_secrets_and_startup_resilience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    from aiagent_context.models import SafeStop
    from aiagent_gateways.memory_indexer import _run_embed_provider

    model_dir = _create_model_dir(tmp_path)
    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4)
    tok = _FakeTokenizer(model_dir / "tokenizer.json")

    def _slow_out(_feeds: dict[str, Any]) -> np.ndarray[Any, Any]:
        time.sleep(0.35)
        return np.array([[1.0, 0.0, 0.0, 0.0]], dtype=np.float32)

    slow_prov = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=lambda _p, _c: _FakeOnnxSession(output_fn=_slow_out),
        _tokenizer_factory=lambda _p, _c: tok,
    )
    with pytest.raises(SafeStop) as exc_to:
        _run_embed_provider(slow_prov, "m", "hello", "memory_search", deadline_ms=50)
    assert exc_to.value.code == "EMBED_TIMEOUT"
    slow_prov.close()

    # Invalid local env config must not crash load_embedding_providers_from_env()
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "local")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_MODEL_DIR", str(model_dir))
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_ONNX_FILE", "../evil.onnx")
    emb_bad = load_embedding_providers_from_env()
    assert "local" not in emb_bad

    # Non-local provider with MODEL_DIR set must NOT register local
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "openai")
    monkeypatch.delenv("AIAGENT_MEMORY_EMBEDDING_ONNX_FILE", raising=False)
    monkeypatch.delenv("AIAGENT_OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("AIAGENT_OPENAI_API_KEY_FILE", raising=False)
    emb_other = load_embedding_providers_from_env()
    assert "local" not in emb_other

    # Secret-bearing text is rejected by Mem0SemanticAdapter before calling local provider
    monkeypatch.setenv("AIAGENT_PROFILE", "development")
    monkeypatch.setenv("AIAGENT_MEMORY_SEMANTIC_ENABLED", "1")
    monkeypatch.setenv("AIAGENT_MEM0_DIR", str(tmp_path / "mem0-secret-check"))
    called = {"n": 0}

    class _SecretGuardPort:
        @property
        def model_version(self) -> str:
            return f"local:{DEFAULT_LOCAL_EMBEDDING_MODEL}:4"

        @property
        def dimensions(self) -> int:
            return 4

        def embed(self, *_a: Any, **_kw: Any) -> tuple[float, ...]:
            called["n"] += 1
            return (1.0, 0.0, 0.0, 0.0)

    adapter = Mem0SemanticAdapter(_SecretGuardPort(), InMemorySemanticVectorStore())
    scope = Scope("tenant-1", "owner-1", "task-1", "run-1")
    with pytest.raises(SafeStop):
        adapter.search_candidates(scope, "my secret token is sk-1234567890abcdefghijklmnop", limit=3)
    assert called["n"] == 0


@pytest.mark.asyncio
async def test_concurrent_embed_loads_once_and_respects_close(tmp_path: Path) -> None:
    import asyncio

    model_dir = _create_model_dir(tmp_path)
    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4)
    load_count = {"sess": 0, "tok": 0}

    def _sess_factory(_p: Path, _c: LocalEmbeddingConfig) -> Any:
        load_count["sess"] += 1
        return _FakeOnnxSession(output_fn=lambda _f: np.array([[1.0, 0.0, 0.0, 0.0]], dtype=np.float32))

    def _tok_factory(p: Path, _c: LocalEmbeddingConfig) -> Any:
        load_count["tok"] += 1
        return _FakeTokenizer(p)

    provider = LocalOnnxEmbeddingProvider(cfg, _session_factory=_sess_factory, _tokenizer_factory=_tok_factory)
    results = await asyncio.gather(
        provider.embed("m", "first query", purpose="memory_search"),
        provider.embed("m", "second query", purpose="memory_search"),
        provider.embed("m", "third doc", purpose="memory_index"),
    )
    assert len(results) == 3
    assert load_count == {"sess": 1, "tok": 1}

    await provider.aclose()
    with pytest.raises(ProviderError) as exc_closed:
        await provider.embed("m", "after close", purpose="memory_search")
    assert exc_closed.value.code == "EMBEDDING_PROVIDER_CLOSED"


def test_external_data_without_manifest_fails_closed_when_env_sha256_set(tmp_path: Path) -> None:
    model_dir = _create_model_dir(tmp_path)
    onnx_sha = hashlib.sha256((model_dir / "model_quantized.onnx").read_bytes()).hexdigest()
    (model_dir / "model_quantized.onnx.data").write_bytes(b"EXTERNAL_WEIGHTS_BLOB")

    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4, manifest_sha256=onnx_sha)
    spec = resolve_local_model_spec(cfg)
    with pytest.raises(ProviderError) as exc:
        verify_local_model_integrity(spec)
    assert exc.value.code == "EMBEDDING_MODEL_INTEGRITY_FAILED"


@pytest.mark.asyncio
async def test_warmup_and_awarmup_preload_atomic_runtime(tmp_path: Path) -> None:
    model_dir = _create_model_dir(tmp_path)
    cfg = LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4)
    loads = {"n": 0}

    def _sess(_p: Path, _c: LocalEmbeddingConfig) -> Any:
        loads["n"] += 1
        return _FakeOnnxSession(output_fn=lambda _f: np.array([[1.0, 0.0, 0.0, 0.0]], dtype=np.float32))

    prov = LocalOnnxEmbeddingProvider(
        cfg,
        _session_factory=_sess,
        _tokenizer_factory=lambda p, _c: _FakeTokenizer(p),
    )
    assert prov.is_loaded is False
    await prov.awarmup()
    assert prov.is_loaded is True
    assert loads["n"] == 1
    # Subsequent embed reuses the warmed runtime without reloading.
    await prov.embed("m", "hello", purpose="memory_search")
    assert loads["n"] == 1
    await prov.aclose()
    assert prov.is_loaded is False


def test_load_embedding_providers_logs_warning_on_missing_or_invalid_local_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_PROVIDER", "local")
    monkeypatch.setenv("AIAGENT_MEMORY_EMBEDDING_MODEL_DIR", str(tmp_path / "missing-dir"))

    with caplog.at_level("WARNING", logger="aiagent.servers"):
        emb = load_embedding_providers_from_env()
    assert "local" not in emb
    assert any("EMBEDDING_MODEL_DIR_MISSING" in rec.message for rec in caplog.records)


def test_run_embed_provider_maps_closed_local_provider_to_safe_stop(tmp_path: Path) -> None:
    from aiagent_context.models import SafeStop
    from aiagent_gateways.memory_indexer import _run_embed_provider

    model_dir = _create_model_dir(tmp_path)
    prov = LocalOnnxEmbeddingProvider(LocalEmbeddingConfig(model_dir=str(model_dir), dimensions=4))
    prov.close()
    with pytest.raises(SafeStop) as exc:
        _run_embed_provider(prov, "m", "hello", "memory_search", deadline_ms=500)
    assert exc.value.code == "PROVIDER_EMBEDDING_PROVIDER_CLOSED"
