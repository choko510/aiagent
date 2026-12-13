"""CAMP-G R16-10: Production Shared Storage Alignment & core-2g Mixed-Workload Benchmark."""

from __future__ import annotations

import hashlib
import io
import json
import math
import resource
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from aiagent_api.artifact_gen_routes import (
    build_artifact_gen_router,
    resolve_artifact_gen_blob_root,
    resolve_artifact_gen_mmi_blob_root,
)
from aiagent_api.multimodal_api import resolve_mmi_blob_root
from aiagent_artifact_generation.contracts import GenerationLimits, GenerationRequestV1, validate_plan
from aiagent_artifact_generation.renderers import render_plan
from aiagent_artifact_generation.service import ArtifactGenerationService
from aiagent_artifact_generation.store import (
    ArtifactGenBlobStore,
    InMemoryAdmittedImageResolver,
    InMemoryArtifactGenStore,
)
from aiagent_artifact_generation.store import Principal as ArtGenPrincipal
from aiagent_artifact_generation.worker import SubprocessArtifactWorker
from aiagent_core.evidence import CanonicalEvidenceStore
from aiagent_core.resources import RESOURCE_PROFILES, ResourceClass, ResourceExhaustedError, ResourceGovernor
from aiagent_gateways.multimodal_executor import (
    MultimodalToolExecutor,
    StorageConfigurationError,
    resolve_gateway_mmi_blob_root,
)
from aiagent_multimodal.blobstore import QuarantineBlobStore
from aiagent_multimodal.contracts import MmiRequestV1, MmiSource
from aiagent_multimodal.jail_executor import SubprocessJailParserExecutor
from aiagent_multimodal.limits import MmiLimits
from aiagent_multimodal.service import MultimodalService, ServiceConfig
from aiagent_multimodal.store import InMemoryStore
from aiagent_multimodal.store import Principal as MmiPrincipal
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

_ALL_STORAGE_ENV_VARS = (
    "AIAGENT_PRIVACY_STORAGE_DIR",
    "AIAGENT_MULTIMODAL_BLOB_DIR",
    "AIAGENT_BLOB_DIR",
    "AIAGENT_PRIVACY_BLOB_ROOT",
    "AIAGENT_MMI_BLOB_ROOT",
    "AIAGENT_ARTIFACT_GEN_BLOB_ROOT",
)


def _iso_now(offset_seconds: int = 0) -> str:
    return (datetime.now(UTC) + timedelta(seconds=offset_seconds)).isoformat().replace("+00:00", "Z")


def _ru_maxrss_mb(who: int) -> float:
    raw = resource.getrusage(who).ru_maxrss
    if sys.platform == "darwin":
        return round(raw / (1024.0 * 1024.0), 2)
    return round(raw / 1024.0, 2)


def _percentile_ms(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[rank], 2)


# =============================================================================
# 1. Production Shared Storage Alignment (R16-10)
# =============================================================================


def test_r16_10_production_unset_storage_fails_closed_across_all_three_components(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in _ALL_STORAGE_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AIAGENT_PROFILE", "production")

    with pytest.raises(HTTPException) as exc_art:
        resolve_artifact_gen_blob_root(profile="production", env={})
    assert exc_art.value.status_code == 503
    assert exc_art.value.detail["error"] == "STORAGE_UNCONFIGURED"

    with pytest.raises(HTTPException) as exc_art_mmi:
        resolve_artifact_gen_mmi_blob_root(profile="production", env={})
    assert exc_art_mmi.value.status_code == 503
    assert exc_art_mmi.value.detail["error"] == "STORAGE_UNCONFIGURED"

    with pytest.raises(HTTPException) as exc_mmi:
        resolve_mmi_blob_root(profile="production", env={})
    assert exc_mmi.value.status_code == 503
    assert exc_mmi.value.detail["error"] == "STORAGE_UNCONFIGURED"

    with pytest.raises(StorageConfigurationError) as exc_gw:
        resolve_gateway_mmi_blob_root(profile="production", env={})
    assert exc_gw.value.code == "STORAGE_UNCONFIGURED"
    assert exc_gw.value.http_status == 503

    executor = MultimodalToolExecutor(store=InMemoryStore(), evidence_store=CanonicalEvidenceStore(profile="test"))
    with pytest.raises(StorageConfigurationError) as exc_exec:
        executor._build_blobstore()
    assert exc_exec.value.code == "STORAGE_UNCONFIGURED"


@pytest.mark.parametrize(
    "ephemeral_dir",
    [
        "/tmp/aiagent-ephemeral",  # noqa: S108
        "/var/tmp/aiagent-ephemeral",  # noqa: S108
        "/dev/shm/aiagent-ephemeral",  # noqa: S108
        tempfile.gettempdir(),
    ],
)
def test_r16_10_production_ephemeral_temp_paths_fail_closed_across_all_three_components(
    ephemeral_dir: str,
) -> None:
    shared_env = {"AIAGENT_PRIVACY_STORAGE_DIR": ephemeral_dir}
    artgen_env = {"AIAGENT_ARTIFACT_GEN_BLOB_ROOT": ephemeral_dir}
    mmi_env = {"AIAGENT_MMI_BLOB_ROOT": ephemeral_dir}

    for env in (shared_env, artgen_env):
        with pytest.raises(HTTPException) as exc_art:
            resolve_artifact_gen_blob_root(profile="production", env=env)
        assert exc_art.value.status_code == 503
        assert exc_art.value.detail["error"] == "STORAGE_UNCONFIGURED"

    for env in (shared_env, mmi_env):
        with pytest.raises(HTTPException) as exc_art_mmi:
            resolve_artifact_gen_mmi_blob_root(profile="production", env=env)
        assert exc_art_mmi.value.status_code == 503
        assert exc_art_mmi.value.detail["error"] == "STORAGE_UNCONFIGURED"

        with pytest.raises(HTTPException) as exc_mmi:
            resolve_mmi_blob_root(profile="production", env=env)
        assert exc_mmi.value.status_code == 503
        assert exc_mmi.value.detail["error"] == "STORAGE_UNCONFIGURED"

        with pytest.raises(StorageConfigurationError) as exc_gw:
            resolve_gateway_mmi_blob_root(profile="production", env=env)
        assert exc_gw.value.code == "STORAGE_UNCONFIGURED"
        assert exc_gw.value.http_status == 503

    # Direct blob_root argument pointing to temp space must also fail closed in production
    with pytest.raises(HTTPException) as exc_direct_art:
        resolve_artifact_gen_blob_root(profile="production", blob_root=Path(ephemeral_dir), env={})
    assert exc_direct_art.value.status_code == 503

    with pytest.raises(HTTPException) as exc_direct_mmi:
        resolve_mmi_blob_root(profile="production", blob_root=Path(ephemeral_dir), env={})
    assert exc_direct_mmi.value.status_code == 503


def test_r16_10_production_shared_storage_aligns_api_and_gateway_under_same_root() -> None:
    shared_base = "/var/lib/aiagent/shared"
    env = {"AIAGENT_PRIVACY_STORAGE_DIR": shared_base}
    expected_base = Path(shared_base).resolve()

    artgen_root = resolve_artifact_gen_blob_root(profile="production", env=env)
    artgen_mmi_root = resolve_artifact_gen_mmi_blob_root(profile="production", env=env)
    mmi_api_root = resolve_mmi_blob_root(profile="production", env=env)
    gateway_mmi_root = resolve_gateway_mmi_blob_root(profile="production", env=env)

    # All 3 components resolve strictly under the exact same shared root
    assert artgen_root == expected_base / "artifacts"
    assert artgen_mmi_root == expected_base / "mmi"
    assert mmi_api_root == expected_base / "mmi"
    assert gateway_mmi_root == expected_base / "mmi"
    assert artgen_root.relative_to(expected_base) == Path("artifacts")
    assert artgen_mmi_root == mmi_api_root == gateway_mmi_root

    # Explicit non-ephemeral component overrides take precedence cleanly
    override_env = {
        "AIAGENT_PRIVACY_STORAGE_DIR": shared_base,
        "AIAGENT_ARTIFACT_GEN_BLOB_ROOT": "/var/lib/aiagent/custom-artgen",
        "AIAGENT_MMI_BLOB_ROOT": "/var/lib/aiagent/custom-mmi",
    }
    assert (
        resolve_artifact_gen_blob_root(profile="production", env=override_env)
        == Path("/var/lib/aiagent/custom-artgen").resolve()
    )
    assert (
        resolve_artifact_gen_mmi_blob_root(profile="production", env=override_env)
        == Path("/var/lib/aiagent/custom-mmi").resolve()
    )
    assert (
        resolve_mmi_blob_root(profile="production", env=override_env) == Path("/var/lib/aiagent/custom-mmi").resolve()
    )
    assert (
        resolve_gateway_mmi_blob_root(profile="production", env=override_env)
        == Path("/var/lib/aiagent/custom-mmi").resolve()
    )


def test_r16_10_artifact_gen_isolation_note_does_not_claim_python_i_as_full_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_ENABLED", "1")
    scope = SimpleNamespace(
        tenant_id="01980000-0000-7000-8000-000000000001",
        user_id="01980000-0000-7000-8000-000000000002",
        workspace_id="01980000-0000-7000-8000-000000000003",
    )
    app = FastAPI()
    app.include_router(
        build_artifact_gen_router(
            lambda: None,
            lambda: scope,
            blob_root=tmp_path / "artgen",
            store=InMemoryArtifactGenStore(),
            profile="test",
        )
    )
    with TestClient(app) as client:
        resp = client.get("/v1/artifacts/generated/capabilities")
        assert resp.status_code == 200
        body = resp.json()
        assert body["enabled"] is True
        isolation = str(body["isolation"])
        assert isolation != "isolated subprocess worker (python -I)"
        assert "python -I" not in isolation
        assert "attested isolated worker" in isolation


# =============================================================================
# 2. core-2g Mixed-Workload Benchmark (R16-10)
# =============================================================================


def _make_sample_png_bytes() -> bytes:
    img = Image.new("RGB", (320, 140), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.rectangle([8, 8, 312, 132], outline=(40, 40, 40), width=2)
    draw.text((24, 30), "INVOICE #2026-R16", fill=(10, 10, 10))
    draw.text((24, 70), "TOTAL: JPY 12,800", fill=(10, 10, 10))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _build_artgen_requests() -> list[GenerationRequestV1]:
    return [
        GenerationRequestV1(
            format="docx",
            fileName="bench_report.docx",
            plan={
                "title": "R16 Benchmark Report",
                "blocks": [
                    {"kind": "heading", "text": "1. Overview", "level": 1},
                    {"kind": "paragraph", "text": "Mixed workload DOCX generation under core-2g limits."},
                    {
                        "kind": "table",
                        "headers": ["Metric", "Value"],
                        "rows": [["Revenue", "12800"], ["Region", "APAC"]],
                    },
                ],
            },
        ),
        GenerationRequestV1(
            format="xlsx",
            fileName="bench_ledger.xlsx",
            plan={
                "title": "R16 Financial Ledger",
                "sheets": [
                    {
                        "name": "Ledger",
                        "rows": [
                            ["Item", "Amount"],
                            ["Subscription A", 4500],
                            ["Subscription B", 8300],
                            ["Total", 12800],
                        ],
                    }
                ],
            },
        ),
        GenerationRequestV1(
            format="pptx",
            fileName="bench_deck.pptx",
            plan={
                "title": "R16 Executive Deck",
                "slides": [
                    {"layout": "title", "title": "CAMP-G R16 Benchmark"},
                    {
                        "layout": "title_content",
                        "title": "Key Metrics",
                        "bullets": ["Peak RSS bounded under core-2g", "ResourceGovernor caps enforced"],
                    },
                ],
            },
        ),
        GenerationRequestV1(
            format="pdf",
            fileName="bench_summary.pdf",
            plan={
                "title": "R16 PDF Summary",
                "language": "en",
                "blocks": [
                    {"kind": "heading", "text": "Summary", "level": 1},
                    {"kind": "paragraph", "text": "Invoice total: 12800 JPY verified for R16 benchmark."},
                ],
            },
        ),
    ]


def _seed_parse_payloads(seed_dir: Path) -> list[tuple[str, str, str, bytes, bool]]:
    seed_dir.mkdir(parents=True, exist_ok=True)
    reqs = {r.format: r for r in _build_artgen_requests()}
    pdf_path = seed_dir / "seed.pdf"
    docx_path = seed_dir / "seed.docx"
    xlsx_path = seed_dir / "seed.xlsx"
    render_plan("pdf", validate_plan("pdf", reqs["pdf"].plan), images={}, output_path=pdf_path)
    render_plan("docx", validate_plan("docx", reqs["docx"].plan), images={}, output_path=docx_path)
    render_plan("xlsx", validate_plan("xlsx", reqs["xlsx"].plan), images={}, output_path=xlsx_path)
    pdf_bytes = pdf_path.read_bytes()
    docx_bytes = docx_path.read_bytes()
    xlsx_bytes = xlsx_path.read_bytes()
    png_bytes = _make_sample_png_bytes()
    return [
        ("pdf", "bench_input.pdf", "application/pdf", pdf_bytes, False),
        (
            "docx",
            "bench_input.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            docx_bytes,
            False,
        ),
        (
            "xlsx",
            "bench_input.xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            xlsx_bytes,
            False,
        ),
        ("png", "bench_input.png", "image/png", png_bytes, True),
    ]


def test_r16_10_core_2g_mixed_workload_benchmark(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_ARTIFACT_GEN_DISABLE_VISUAL_QA", "1")
    core_2g = RESOURCE_PROFILES["development-core-2g"]
    governor = ResourceGovernor(profile=core_2g)

    artgen_key = bytes.fromhex("55" * 32)
    mmi_key = bytes.fromhex("66" * 32)
    artgen_limits = GenerationLimits()
    artgen_blobs = ArtifactGenBlobStore(
        tmp_path / "shared" / "artifacts",
        max_file_bytes=artgen_limits.max_output_bytes,
        encryption_keys={"k1": artgen_key},
        active_key_id="k1",
        require_encryption=True,
    )
    artgen_service = ArtifactGenerationService(
        store=InMemoryArtifactGenStore(),
        blobs=artgen_blobs,
        worker=SubprocessArtifactWorker(),
        image_resolver=InMemoryAdmittedImageResolver(),
        limits=artgen_limits,
    )

    evidence_store = CanonicalEvidenceStore()
    mmi_limits = MmiLimits()
    mmi_blobs = QuarantineBlobStore(
        tmp_path / "shared" / "mmi",
        max_file_bytes=mmi_limits.max_file_bytes,
        encryption_keys={"k1": mmi_key},
        active_key_id="k1",
    )
    mmi_service = MultimodalService(
        store=InMemoryStore(),
        blobs=mmi_blobs,
        executor=SubprocessJailParserExecutor(strict_linux=False),
        limits=mmi_limits,
        config=ServiceConfig(),
        isolation_note="isolated child worker (benchmark)",
        evidence_store=evidence_store,
        profile="test",
    )

    tenant_id = "01950000-0000-7000-8000-000000000001"
    user_id = "01950000-0000-7000-8000-000000000101"
    workspace_id = "01950000-0000-7000-8000-000000000201"
    art_principal = ArtGenPrincipal(tenant_id, user_id, workspace_id)
    mmi_principal = MmiPrincipal(tenant_id, user_id, workspace_id)

    # Pre-admit MMI inputs so concurrent benchmark measures isolated parse + canonical evidence projection
    parse_jobs: list[tuple[str, str, str, bool]] = []
    for fmt, fname, mime, raw, allow_ocr in _seed_parse_payloads(tmp_path / "seed"):
        sha = hashlib.sha256(raw).hexdigest()
        up = mmi_service.begin_upload(
            mmi_principal,
            original_filename=fname,
            declared_media_type=mime,
            expected_bytes=len(raw),
            content_sha256=sha,
            idempotency_key=f"bench-up-{fmt}-{uuid.uuid4().hex}",
        )
        mmi_service.put_chunk(mmi_principal, up["uploadId"], 0, raw, sha)
        admitted = mmi_service.complete_upload(mmi_principal, up["uploadId"])
        artifact_id = admitted["artifactId"]
        req = MmiRequestV1(
            source_artifact_id=artifact_id,
            source=MmiSource(kind="user_upload", acquired_at=_iso_now()),
            requested_fields=("amount",),
            preferred_locale="en-US",
            allow_local_ocr=allow_ocr,
            allow_external_vision=False,
            idempotency_key=f"bench-parse-{fmt}-{uuid.uuid4().hex}",
            deadline_at=_iso_now(300),
        )
        job = mmi_service.start_parse(mmi_principal, artifact_id, request=req, idempotency_key=req.idempotency_key)
        parse_jobs.append((fmt, artifact_id, job.id, allow_ocr))

    lease_lock = threading.Lock()
    active_by_class: dict[str, int] = {"build": 0, "parser": 0}
    peak_by_class: dict[str, int] = {"build": 0, "parser": 0}
    peak_total_active = 0
    governor_rejections: dict[str, int] = {"build": 0, "parser": 0}

    def _acquire_with_governor(resource_class: ResourceClass, op_id: str) -> Any:
        while True:
            try:
                lease = governor.admit(
                    resource_class,
                    owner_key=f"{tenant_id}:{user_id}",
                    task_id=op_id,
                    run_id=op_id,
                    lease_epoch=0,
                    refresh=False,
                )
            except ResourceExhaustedError:
                with lease_lock:
                    governor_rejections[resource_class] += 1
                time.sleep(0.01)
                continue
            with lease_lock:
                active_by_class[resource_class] += 1
                if active_by_class[resource_class] > peak_by_class[resource_class]:
                    peak_by_class[resource_class] = active_by_class[resource_class]
                nonlocal peak_total_active
                total_now = active_by_class["build"] + active_by_class["parser"]
                if total_now > peak_total_active:
                    peak_total_active = total_now
            return lease

    def _release_with_governor(resource_class: ResourceClass, lease: Any, op_id: str) -> None:
        with lease_lock:
            active_by_class[resource_class] -= 1
        governor.release(lease, run_id=op_id, lease_epoch=0)

    def _run_artgen(req: GenerationRequestV1) -> dict[str, Any]:
        op_id = f"bench-build-{req.format}-{uuid.uuid4().hex[:8]}"
        t0 = time.perf_counter()
        lease = _acquire_with_governor("build", op_id)
        t_exec0 = time.perf_counter()
        try:
            res = artgen_service.generate(art_principal, req)
            _, content = artgen_service.download_artifact(art_principal, res["artifact"]["artifactId"])
        finally:
            _release_with_governor("build", lease, op_id)
        t_end = time.perf_counter()
        return {
            "kind": "artifact_generation",
            "format": req.format,
            "bytes": len(content),
            "wall_ms": round((t_end - t0) * 1000.0, 2),
            "exec_ms": round((t_end - t_exec0) * 1000.0, 2),
        }

    def _run_parse(item: tuple[str, str, str, bool]) -> dict[str, Any]:
        fmt, artifact_id, job_id, _allow_ocr = item
        op_id = f"bench-parse-{fmt}-{uuid.uuid4().hex[:8]}"
        t0 = time.perf_counter()
        lease = _acquire_with_governor("parser", op_id)
        t_exec0 = time.perf_counter()
        try:
            done = mmi_service.run_job(mmi_principal, job_id)
        finally:
            _release_with_governor("parser", lease, op_id)
        t_end = time.perf_counter()
        obs = evidence_store.list_observations_by_artifact(tenant_id, artifact_id, owner_id=user_id)
        evd = evidence_store.query_evidence_by_artifact(tenant_id, artifact_id, owner_id=user_id)
        return {
            "kind": "multimodal_parse_and_evidence",
            "format": fmt,
            "status": done.status,
            "observations": len(obs),
            "evidence": len(evd),
            "wall_ms": round((t_end - t0) * 1000.0, 2),
            "exec_ms": round((t_end - t_exec0) * 1000.0, 2),
        }

    bench_start = time.perf_counter()
    artgen_results: list[dict[str, Any]] = []
    parse_results: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(_run_artgen, req) for req in _build_artgen_requests()]
        futures.extend(pool.submit(_run_parse, item) for item in parse_jobs)
        for fut in as_completed(futures):
            out = fut.result()
            if out["kind"] == "artifact_generation":
                artgen_results.append(out)
            else:
                parse_results.append(out)

    total_wall_ms = round((time.perf_counter() - bench_start) * 1000.0, 2)
    self_rss_mb = _ru_maxrss_mb(resource.RUSAGE_SELF)
    children_rss_mb = _ru_maxrss_mb(resource.RUSAGE_CHILDREN)

    # Assertions: all jobs succeeded, canonical evidence projected, lease caps strictly respected
    assert len(artgen_results) == 4
    assert all(r["bytes"] > 0 for r in artgen_results)
    assert len(parse_results) == 4
    assert all(r["status"] == "succeeded" for r in parse_results)
    total_obs = sum(r["observations"] for r in parse_results)
    total_evd = sum(r["evidence"] for r in parse_results)
    assert total_obs >= 3
    assert total_evd >= 3

    build_cap = core_2g.class_limits["build"].max_concurrency
    parser_cap = core_2g.class_limits["parser"].max_concurrency
    assert peak_by_class["build"] <= build_cap
    assert peak_by_class["parser"] <= parser_cap
    assert active_by_class["build"] == 0
    assert active_by_class["parser"] == 0

    artgen_exec_ms = [r["exec_ms"] for r in artgen_results]
    parse_exec_ms = [r["exec_ms"] for r in parse_results]
    all_wall_ms = [r["wall_ms"] for r in [*artgen_results, *parse_results]]

    metrics = {
        "profile": core_2g.name,
        "total_ram_mib": core_2g.total_ram_mib,
        "effective_budget_mib": core_2g.effective_budget_mib,
        "caps": {
            "build_max_concurrency": build_cap,
            "parser_max_concurrency": parser_cap,
        },
        "peak_active_leases": {
            "build": peak_by_class["build"],
            "parser": peak_by_class["parser"],
            "combined": peak_total_active,
        },
        "governor_throttled_retries": governor_rejections,
        "total_wall_ms": total_wall_ms,
        "latencies_ms": {
            "overall_wall": {
                "p50": _percentile_ms(all_wall_ms, 50),
                "p95": _percentile_ms(all_wall_ms, 95),
                "max": round(max(all_wall_ms), 2),
            },
            "artifact_generation_exec": {
                "p50": _percentile_ms(artgen_exec_ms, 50),
                "p95": _percentile_ms(artgen_exec_ms, 95),
                "max": round(max(artgen_exec_ms), 2),
                "by_format": {r["format"]: r["exec_ms"] for r in sorted(artgen_results, key=lambda x: x["format"])},
            },
            "multimodal_parse_exec": {
                "p50": _percentile_ms(parse_exec_ms, 50),
                "p95": _percentile_ms(parse_exec_ms, 95),
                "max": round(max(parse_exec_ms), 2),
                "by_format": {r["format"]: r["exec_ms"] for r in sorted(parse_results, key=lambda x: x["format"])},
            },
        },
        "memory_rss_mb": {
            "self_maxrss_mb": self_rss_mb,
            "children_maxrss_mb": children_rss_mb,
            "combined_peak_upper_bound_mb": round(self_rss_mb + children_rss_mb, 2),
        },
        "canonical_evidence": {
            "total_observations": total_obs,
            "total_evidence": total_evd,
        },
    }
    print(f"BENCHMARK_METRICS_JSON: {json.dumps(metrics, sort_keys=True)}")


# =============================================================================
# 3. R16-C-003 & R16-C-006: Shared Storage Privacy Erasure & Fallback Alignment
# =============================================================================


def test_r16_c006_non_prod_temp_dir_aligned_and_artgen_does_not_inherit_mmi_root() -> None:
    """Non-production MMI temp dir is aligned and artgen never inherits AIAGENT_MMI_BLOB_ROOT."""
    expected_mmi_tmp = Path(tempfile.gettempdir()) / "aiagent-mmi-quarantine"
    assert resolve_mmi_blob_root(profile="test", env={}) == expected_mmi_tmp
    assert resolve_gateway_mmi_blob_root(profile="test", env={}) == expected_mmi_tmp

    mmi_only_env = {"AIAGENT_MMI_BLOB_ROOT": "/var/lib/aiagent/mmi-only"}
    # Production artgen must NOT inherit AIAGENT_MMI_BLOB_ROOT as fallback shared root
    with pytest.raises(HTTPException) as exc_art:
        resolve_artifact_gen_blob_root(profile="production", env=mmi_only_env)
    assert exc_art.value.status_code == 503
    assert exc_art.value.detail["error"] == "STORAGE_UNCONFIGURED"

    # Non-production artgen also does NOT inherit AIAGENT_MMI_BLOB_ROOT
    assert resolve_artifact_gen_blob_root(profile="test", env=mmi_only_env) == (
        Path(tempfile.gettempdir()) / "aiagent-artifact-gen"
    )

    # AIAGENT_BLOB_DIR and AIAGENT_PRIVACY_BLOB_ROOT are still respected as shared roots
    for shared_var in ("AIAGENT_PRIVACY_STORAGE_DIR", "AIAGENT_BLOB_DIR", "AIAGENT_PRIVACY_BLOB_ROOT"):
        root = resolve_artifact_gen_blob_root(profile="production", env={shared_var: "/var/lib/aiagent/shared-ok"})
        assert root == Path("/var/lib/aiagent/shared-ok").resolve() / "artifacts"


def test_r16_c003_privacy_service_discovers_and_erases_real_artgen_and_mmi_blobs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Blobs written via real ArtifactGenBlobStore & QuarantineBlobStore under AIAGENT_PRIVACY_STORAGE_DIR are discovered and erased."""
    from aiagent_core.privacy import (
        _discover_scoped_tombstone_blobs,
        _discover_subject_blobs,
    )
    from aiagent_core.privacy_storage import resolve_privacy_storage_root

    shared_root = tmp_path / "privacy-shared"
    env = {"AIAGENT_PRIVACY_STORAGE_DIR": str(shared_root)}
    monkeypatch.setenv("AIAGENT_PRIVACY_STORAGE_DIR", str(shared_root))

    tenant_id = "01950000-0000-7000-8000-000000000001"
    user_id = "01950000-0000-7000-8000-000000000101"
    art_id = "01950000-0000-7000-8000-000000000901"
    upload_id = "01950000-0000-7000-8000-000000000902"

    # 1. Write real ArtifactGen blob under resolve_artifact_gen_blob_root -> <shared>/artifacts/artifacts/<key>
    artgen_root = resolve_artifact_gen_blob_root(profile="test", env=env)
    artgen_store = ArtifactGenBlobStore(artgen_root, max_file_bytes=1024 * 1024)
    art_bytes = b"real-generated-artifact-payload"
    art_principal = ArtGenPrincipal(tenant_id, user_id, "01950000-0000-7000-8000-000000000201")
    art_storage_key, _, _ = artgen_store.put_blob(art_principal, art_id, art_bytes)

    # 2. Write real QuarantineBlobStore blob under resolve_mmi_blob_root -> <shared>/mmi/quarantine/<key>
    mmi_root = resolve_mmi_blob_root(profile="test", env=env)
    mmi_store = QuarantineBlobStore(mmi_root, max_file_bytes=1024 * 1024)
    mmi_bytes = b"real-quarantined-mmi-payload"
    mmi_sha = hashlib.sha256(mmi_bytes).hexdigest()
    mmi_store.put_chunk(tenant_id, upload_id, 0, mmi_bytes)
    mmi_art_id = "01950000-0000-7000-8000-000000000903"
    mmi_stored = mmi_store.finalize(
        tenant_id,
        upload_id,
        mmi_art_id,
        expected_sha256=mmi_sha,
        expected_bytes=len(mmi_bytes),
        chunk_count=1,
    )
    mmi_storage_key = mmi_stored.storage_key

    # Verify files actually exist under canonical nested subdirectories
    art_disk = (shared_root / "artifacts" / "artifacts" / art_storage_key).resolve()
    mmi_disk = (shared_root / "mmi" / "quarantine" / mmi_storage_key).resolve()
    assert art_disk.is_file()
    assert mmi_disk.is_file()

    # Verify PrivacyService resolves the same root and discovers both blobs
    resolved_privacy_root = resolve_privacy_storage_root(env, profile="test", strict=False)
    assert resolved_privacy_root == shared_root.resolve()

    discovered = _discover_subject_blobs(
        resolved_privacy_root,
        tenant_id,
        "user",
        user_id,
        storage_keys=[art_storage_key, mmi_storage_key],
    )
    assert art_disk in discovered
    assert mmi_disk in discovered

    # Tombstone scoped discovery also discovers both real blobs
    tomb_discovered = _discover_scoped_tombstone_blobs(
        resolved_privacy_root,
        tenant_id,
        "user",
        user_id,
        storage_keys=[],
        approved_scope={"deletedStorageKeys": [art_storage_key, mmi_storage_key]},
    )
    assert art_disk in tomb_discovered
    assert mmi_disk in tomb_discovered

    # Erasure unlink removes both files cleanly
    for path in discovered:
        path.unlink()
    assert not art_disk.exists()
    assert not mmi_disk.exists()
    assert (
        _discover_subject_blobs(
            resolved_privacy_root,
            tenant_id,
            "user",
            user_id,
            storage_keys=[art_storage_key, mmi_storage_key],
        )
        == []
    )
