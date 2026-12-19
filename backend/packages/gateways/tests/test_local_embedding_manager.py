"""Offline unit & security tests for LocalEmbeddingModelManager and cache resolution."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from typing import Any

import pytest
from aiagent_gateways.local_embedding_manager import (
    PINNED_EMBEDDING_MODELS,
    EmbeddingModelFileSpec,
    EmbeddingModelManagerError,
    EmbeddingModelManifest,
    LocalEmbeddingModelManager,
    _validate_and_resolve_download_url,
    is_allowed_download_host,
    resolve_local_embedding_model_dir,
)


def _make_test_manifest(model_id: str = "test-harrier-int8") -> tuple[EmbeddingModelManifest, dict[str, bytes]]:
    onnx_bytes = b"ONNX-GRAPH-BYTES-0123456789"
    data_bytes = b"WEIGHTS-DATA-BYTES-" * 64
    tok_bytes = b'{"version":"1.0","added_tokens":[]}'
    payloads = {
        "https://huggingface.co/onnx-community/test/resolve/rev1/onnx/model_quantized.onnx": onnx_bytes,
        "https://huggingface.co/onnx-community/test/resolve/rev1/onnx/model_quantized.onnx_data": data_bytes,
        "https://huggingface.co/onnx-community/test/resolve/rev1/tokenizer.json": tok_bytes,
    }
    manifest = EmbeddingModelManifest(
        model_id=model_id,
        display_name="Test Harrier INT8",
        description="Test model",
        precision="int8",
        dimensions=1024,
        pooling="last_token",
        onnx_file="model_quantized.onnx",
        repo_id="onnx-community/test",
        revision="rev1",
        license="MIT",
        recommended_for="test",
        files=(
            EmbeddingModelFileSpec(
                filename="model_quantized.onnx",
                url="https://huggingface.co/onnx-community/test/resolve/rev1/onnx/model_quantized.onnx",
                size_bytes=len(onnx_bytes),
                sha256=hashlib.sha256(onnx_bytes).hexdigest(),
            ),
            EmbeddingModelFileSpec(
                filename="model_quantized.onnx_data",
                url="https://huggingface.co/onnx-community/test/resolve/rev1/onnx/model_quantized.onnx_data",
                size_bytes=len(data_bytes),
                sha256=hashlib.sha256(data_bytes).hexdigest(),
            ),
            EmbeddingModelFileSpec(
                filename="tokenizer.json",
                url="https://huggingface.co/onnx-community/test/resolve/rev1/tokenizer.json",
                size_bytes=len(tok_bytes),
                sha256=hashlib.sha256(tok_bytes).hexdigest(),
            ),
        ),
    )
    return manifest, payloads


def test_pinned_manifests_have_valid_sha256_and_https_urls() -> None:
    assert "harrier-oss-v1-0.6b-int8" in PINNED_EMBEDDING_MODELS
    assert "harrier-oss-v1-0.6b-q4" in PINNED_EMBEDDING_MODELS
    for mid, m in PINNED_EMBEDDING_MODELS.items():
        assert m.model_id == mid
        assert m.dimensions == 1024
        assert m.pooling == "last_token"
        assert m.total_size_bytes > 0
        filenames = {f.filename for f in m.files}
        assert "tokenizer.json" in filenames
        assert m.onnx_file in filenames
        for f in m.files:
            assert f.url.startswith("https://huggingface.co/")
            assert len(f.sha256) == 64
            assert all(c in "0123456789abcdef" for c in f.sha256)


def test_ssrf_host_allowlist_and_private_ip_blocking() -> None:
    assert is_allowed_download_host("huggingface.co")
    assert is_allowed_download_host("cas-bridge.xethub.hf.co")
    assert is_allowed_download_host("us.cdn.hf.co")
    assert not is_allowed_download_host("evil.example.com")
    assert not is_allowed_download_host("cdn.hf.co")
    assert not is_allowed_download_host("127.0.0.1")

    with pytest.raises(EmbeddingModelManagerError) as exc_http:
        _validate_and_resolve_download_url("http://huggingface.co/a")
    assert exc_http.value.code == "SSRF_BLOCKED"

    with pytest.raises(EmbeddingModelManagerError) as exc_port:
        _validate_and_resolve_download_url("https://huggingface.co:8443/a")
    assert exc_port.value.code == "SSRF_BLOCKED"

    with pytest.raises(EmbeddingModelManagerError) as exc_cred:
        _validate_and_resolve_download_url("https://user:pass@huggingface.co/a")
    assert exc_cred.value.code == "SSRF_BLOCKED"

    def _private_resolver(_host: str, _port: int, **_kw: Any) -> list[Any]:
        return [(2, 1, 6, "", ("127.0.0.1", 443))]

    with pytest.raises(EmbeddingModelManagerError) as exc_priv:
        _validate_and_resolve_download_url("https://huggingface.co/a", resolver=_private_resolver)
    assert exc_priv.value.code == "SSRF_BLOCKED"

    def _public_resolver(_host: str, _port: int, **_kw: Any) -> list[Any]:
        return [(2, 1, 6, "", ("18.67.65.10", 443))]

    url, host, ip = _validate_and_resolve_download_url("https://huggingface.co/a", resolver=_public_resolver)
    assert url == "https://huggingface.co/a"
    assert host == "huggingface.co"
    assert ip == "18.67.65.10"


def test_ensure_verify_activate_delete_lifecycle(tmp_path: Path) -> None:
    manifest, payloads = _make_test_manifest()
    calls: list[str] = []

    def fake_opener(url: str) -> io.BytesIO:
        calls.append(url)
        return io.BytesIO(payloads[url])

    mgr = LocalEmbeddingModelManager(
        tmp_path / "cache",
        manifests={manifest.model_id: manifest},
        opener=fake_opener,
    )

    st0 = mgr.get_status()
    assert st0["anyInstalled"] is False
    assert st0["models"][0]["installed"] is False
    assert st0["models"][0]["downloadState"] == "not_installed"

    model_dir = mgr.ensure_model(manifest.model_id)
    assert model_dir.is_dir()
    assert len(calls) == 3
    assert (model_dir / "manifest.json").is_file()

    manifest_json = json.loads((model_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest_json["onnx_file"] == "model_quantized.onnx"
    assert set(manifest_json["files"].keys()) == {
        "model_quantized.onnx",
        "model_quantized.onnx_data",
        "tokenizer.json",
    }

    # Second ensure_model is a no-op (zero downloads)
    mgr.ensure_model(manifest.model_id)
    assert len(calls) == 3

    ver = mgr.verify_model(manifest.model_id, check_hashes=True)
    assert ver.is_valid is True

    st1 = mgr.get_status()
    assert st1["anyInstalled"] is True
    assert st1["activeModelId"] == manifest.model_id
    assert st1["models"][0]["installed"] is True
    assert st1["models"][0]["isActive"] is True

    # Resolution picks installed managed model automatically
    resolved_dir, resolved_id = resolve_local_embedding_model_dir(env={}, manager=mgr)
    assert resolved_dir == str(model_dir)
    assert resolved_id == manifest.model_id

    # Delete removes directory and clears active selection
    assert mgr.delete_model(manifest.model_id) is True
    assert not model_dir.exists()
    assert mgr.get_active_model_id() is None
    assert mgr.delete_model(manifest.model_id) is False


def test_corrupt_download_rejected_and_leaves_no_partial_file(tmp_path: Path) -> None:
    manifest, payloads = _make_test_manifest()
    bad_payloads = dict(payloads)
    first_url = manifest.files[0].url
    bad_payloads[first_url] = b"X" * len(payloads[first_url])  # same length, wrong SHA-256

    mgr = LocalEmbeddingModelManager(
        tmp_path / "cache",
        manifests={manifest.model_id: manifest},
        opener=lambda u: io.BytesIO(bad_payloads[u]),
    )
    with pytest.raises(EmbeddingModelManagerError) as exc:
        mgr.ensure_model(manifest.model_id)
    assert exc.value.code == "MODEL_CORRUPT"
    assert not (tmp_path / "cache" / manifest.model_id / "model_quantized.onnx").exists()
    assert mgr.get_status()["models"][0]["downloadState"] == "failed"


def test_offline_mode_blocks_download_without_calling_opener(tmp_path: Path) -> None:
    manifest, _ = _make_test_manifest()
    called = False

    def fail_opener(_url: str) -> Any:
        nonlocal called
        called = True
        raise AssertionError("opener must not be called in offline mode")

    mgr = LocalEmbeddingModelManager(
        tmp_path / "cache",
        offline_mode=True,
        manifests={manifest.model_id: manifest},
        opener=fail_opener,
    )
    with pytest.raises(EmbeddingModelManagerError) as exc:
        mgr.ensure_model(manifest.model_id)
    assert exc.value.code == "OFFLINE_MODEL_MISSING"
    assert called is False


def test_path_traversal_model_id_rejected(tmp_path: Path) -> None:
    mgr = LocalEmbeddingModelManager(tmp_path / "cache")
    for bad in ("../escape", "a/b", "..", "", "bad\x00id"):
        with pytest.raises(EmbeddingModelManagerError) as exc:
            mgr.get_manifest(bad)
        assert exc.value.code == "PATH_TRAVERSAL"


def test_explicit_model_dir_takes_precedence_over_cache(tmp_path: Path) -> None:
    manifest, payloads = _make_test_manifest()
    mgr = LocalEmbeddingModelManager(
        tmp_path / "cache",
        manifests={manifest.model_id: manifest},
        opener=lambda u: io.BytesIO(payloads[u]),
    )
    mgr.ensure_model(manifest.model_id)

    custom_dir = str(tmp_path / "custom-explicit")
    rdir, _ = resolve_local_embedding_model_dir(
        env={"AIAGENT_MEMORY_EMBEDDING_MODEL_DIR": custom_dir},
        manager=mgr,
    )
    assert rdir == custom_dir


def test_ensure_model_manifest_passes_local_embedding_integrity_check(tmp_path: Path) -> None:
    from aiagent_gateways.local_embedding import (
        LocalEmbeddingConfig,
        resolve_local_model_spec,
        verify_local_model_integrity,
    )

    manifest, payloads = _make_test_manifest(model_id="harrier-test-q4")
    mgr = LocalEmbeddingModelManager(
        tmp_path / "cache",
        manifests={manifest.model_id: manifest},
        opener=lambda u: io.BytesIO(payloads[u]),
    )
    model_dir = mgr.ensure_model(manifest.model_id)
    cfg = LocalEmbeddingConfig(
        model_dir=str(model_dir),
        model_name=manifest.model_id,
    )
    spec = resolve_local_model_spec(cfg)
    assert spec.onnx_path.name == manifest.onnx_file
    assert spec.manifest_path == model_dir / "manifest.json"
    verify_local_model_integrity(spec)


def test_download_size_overflow_and_underflow_fail_closed(tmp_path: Path) -> None:
    manifest, payloads = _make_test_manifest()
    first_url = manifest.files[0].url

    overflow = dict(payloads)
    overflow[first_url] = payloads[first_url] + b"extra-bytes"
    mgr_over = LocalEmbeddingModelManager(
        tmp_path / "cache_over",
        manifests={manifest.model_id: manifest},
        opener=lambda u: io.BytesIO(overflow[u]),
    )
    with pytest.raises(EmbeddingModelManagerError) as exc_over:
        mgr_over.ensure_model(manifest.model_id)
    assert exc_over.value.code == "MODEL_CORRUPT"

    underflow = dict(payloads)
    underflow[first_url] = payloads[first_url][:-1]
    mgr_under = LocalEmbeddingModelManager(
        tmp_path / "cache_under",
        manifests={manifest.model_id: manifest},
        opener=lambda u: io.BytesIO(underflow[u]),
    )
    with pytest.raises(EmbeddingModelManagerError) as exc_under:
        mgr_under.ensure_model(manifest.model_id)
    assert exc_under.value.code == "MODEL_CORRUPT"
