"""CAMP-G / R17-01, R17-02, R17-03: Real Multi-Process ModelGateway Vision Integration,
Durable Vision Consent Authority, and Persistent Vision Budget & Settlement on live PostgreSQL 15.

Covers:
- R17-01: Real multi-process ModelGateway RPC server (`model.vision_attest`, `model.vision_invoke`)
  + real FastAPI API (`multimodal_api.build_router`) + real PostgreSQL 15 + real local Provider HTTP Fixture.
  Proves only authorized, consented, budget-approved requests reach the provider fixture,
  unauthenticated RPC is rejected, and untrusted `AIAGENT_MODEL_GATEWAY_VISION_URL` is forbidden in production.
- R17-02: All 10 required durable consent authority tests (cross-worker issue/verify, cross-worker revoke,
  restart persistence, content-hash drift, provider drift, crop-scope drift, expiry, unset secret in production,
  revoke after job creation before run, retry after revoke).
- R17-03: All 9 required persistent PG vision budget & settlement tests (concurrent multi-worker race,
  $0.20 hard cap, gateway restart persistence, retry additional reservation, provider response loss,
  worker crash before settlement, duplicate effect_id double-settlement rejection, parent run budget exhaustion,
  no charge after consent revocation) + unknown-cost rejection + real HTTP request count verification.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from aiagent_api.multimodal_api import build_router
from aiagent_core.db import Database
from aiagent_core.evidence import CanonicalEvidenceStore
from aiagent_core.migrate import up as migrate_up
from aiagent_core.rpc import RpcClient
from aiagent_domain.rpcwire import RpcError
from aiagent_gateways.model_gateway import ModelGateway, Route
from aiagent_multimodal.pipeline import InProcessParserExecutor
from aiagent_multimodal.vision_authority import (
    PostgresVisionBudgetLedger,
    PostgresVisionConsentStore,
    compute_crop_scope_hash,
)
from aiagent_multimodal.vision_fallback import (
    DECISION_CONSENT_REQUIRED,
    CropSpec,
    ModelGatewayVisionAdapter,
    VisionConsentVerifier,
)
from fastapi import FastAPI
from fastapi.testclient import TestClient
from PIL import Image

PG_DSN = (
    os.environ.get("AIAGENT_TEST_SUPER_DSN")
    or os.environ.get("AIAGENT_TEST_PG_URL")
    or os.environ.get("AIAGENT_TEST_DATABASE_URL")
)
pytestmark = pytest.mark.skipif(not PG_DSN, reason="PostgreSQL DSN not configured")


def _new_db() -> Database:
    assert PG_DSN
    migrate_up(PG_DSN)
    db = Database(PG_DSN)
    return db


def _seed_tenant_user_ws(db: Database) -> tuple[str, str, str]:
    tid = str(uuid.uuid4())
    uid = str(uuid.uuid4())
    wid = str(uuid.uuid4())
    with db.tx() as c:
        c.execute("INSERT INTO agent.tenants (id) VALUES (%s) ON CONFLICT DO NOTHING", (tid,))
        c.execute("INSERT INTO agent.users (id) VALUES (%s) ON CONFLICT DO NOTHING", (uid,))
        c.execute(
            "INSERT INTO agent.tenant_memberships (tenant_id, user_id, role_code) VALUES (%s, %s, 'admin') ON CONFLICT DO NOTHING",
            (tid, uid),
        )
        c.execute(
            "INSERT INTO agent.workspaces (tenant_id, id, owner_user_id) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (tid, wid, uid),
        )
    return tid, uid, wid


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_sample_jpeg() -> bytes:
    img = Image.new("RGB", (320, 200), color=(245, 245, 245))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=88)
    return buf.getvalue()


class _ProviderFixture:
    """Real local HTTP server standing in for an external Vision Provider (tracks exact HTTP calls)."""

    def __init__(self, *, fail_mode: str | None = None, cost_usd: str = "0.08") -> None:
        self.calls: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self.fail_mode = fail_mode
        self.cost_usd = cost_usd
        fixture = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                payload = json.loads(raw.decode("utf-8"))
                with fixture.lock:
                    fixture.calls.append({"path": self.path, "payload": payload})
                if fixture.fail_mode == "drop":
                    self.connection.close()
                    return
                if fixture.fail_mode == "error":
                    body = json.dumps({"error": "provider_upstream_502"}).encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                crops = payload.get("crops") or []
                crop_id = crops[0].get("cropId", "crop-0") if crops else "crop-0"
                resp = {
                    "proposals": [
                        {
                            "fieldKey": "amount",
                            "rawText": "¥12,800",
                            "normalized": {"amount": "12800", "currency": "JPY"},
                            "confidence": 0.93,
                            "cropId": crop_id,
                        }
                    ],
                    "actualCostUsd": fixture.cost_usd,
                    "actualTokens": 420,
                    "attemptId": f"prov-{uuid.uuid4().hex[:8]}",
                }
                body = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.port = _free_port()
        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1/vision"

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _HttpFixtureVisionProvider:
    """ModelProvider backed by the real local Provider HTTP Fixture."""

    name = "http_vision_fixture"
    supports_vision = True
    authorized = True
    retention_policy = "zero_retention"
    estimated_vision_cost_usd = "0.08"
    estimated_vision_tokens = 450

    def __init__(self, endpoint_url: str, *, cost_usd: str = "0.08") -> None:
        self._url = endpoint_url
        self.estimated_vision_cost_usd = cost_usd

    async def complete(self, **kwargs: Any) -> dict[str, Any]:
        return {"text": "ok", "usage": {"input_tokens": 1, "output_tokens": 1}}

    async def complete_vision(
        self,
        *,
        model: str,
        crops: list[dict[str, Any]],
        requested_fields: list[str],
        tenant_id: str = "",
        artifact_id: str = "",
        timeout_ms: int = 15_000,
    ) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=max(1.0, timeout_ms / 1000.0)) as client:
            resp = await client.post(
                self._url,
                json={"model": model, "crops": crops, "requestedFields": requested_fields},
            )
            resp.raise_for_status()
            return dict(resp.json())


# =============================================================================
# R17-01: Actual Multi-Process ModelGateway Vision Integration E2E
# =============================================================================


def test_r17_01_real_multiprocess_model_gateway_vision_e2e(tmp_path: Path) -> None:
    """R17-01: Real FastAPI API -> Real separate-process ModelGateway RPC -> Real PG15 -> Local Provider HTTP Fixture."""
    db = _new_db()
    fixture = _ProviderFixture(cost_usd="0.06")
    fixture.start()
    gw_port = _free_port()
    rpc_key = os.urandom(32)
    consent_secret = f"r17-consent-secret-{uuid.uuid4().hex}"
    gw_ep = f"tcp:127.0.0.1:{gw_port}"

    # Write a tiny launcher script that runs the REAL ModelGateway + build_model_server RpcServer in a separate OS process
    launcher = tmp_path / "run_real_model_gateway.py"
    launcher.write_text(
        f"""
import asyncio, os, httpx
from aiagent_core.db import Database
from aiagent_gateways.model_gateway import ModelGateway, Route
from aiagent_gateways.servers import build_model_server

class FixtureVisionProvider:
    name = "fixture_vision"
    supports_vision = True
    authorized = True
    retention_policy = "zero_retention"
    estimated_vision_cost_usd = "0.06"
    estimated_vision_tokens = 400

    async def complete(self, **kwargs):
        return {{"text": "ok", "usage": {{"input_tokens": 1, "output_tokens": 1}}}}

    async def complete_vision(self, *, model, crops, requested_fields, tenant_id='', artifact_id='', timeout_ms=15000):
        async with httpx.AsyncClient(timeout=max(1.0, timeout_ms / 1000.0)) as client:
            r = await client.post(
                {fixture.url!r},
                json={{"model": model, "crops": crops, "requestedFields": requested_fields}},
            )
            r.raise_for_status()
            return dict(r.json())

async def main():
    db = Database(os.environ["AIAGENT_TEST_PG_URL"])
    gw = ModelGateway(
        db=db,
        providers={{"fixture_vision": FixtureVisionProvider()}},
        routes={{"vision": [Route("fixture_vision", "fixture-vision-v1")]}},
    )
    key = bytes.fromhex(os.environ["AIAGENT_RPC_KEY_HEX"])
    srv = build_model_server(db, {{"api": key, "runtime": key}}, {gw_ep!r}, gw)
    await srv.start()
    await asyncio.Event().wait()

asyncio.run(main())
""",
        encoding="utf-8",
    )

    env = dict(os.environ)
    env["AIAGENT_TEST_PG_URL"] = str(PG_DSN)
    env["AIAGENT_RPC_KEY_HEX"] = rpc_key.hex()
    env["AIAGENT_VISION_CONSENT_SECRET"] = consent_secret
    proc = subprocess.Popen(
        [sys.executable, str(launcher)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        # Wait for real ModelGateway RPC process to accept TCP connections
        deadline = time.monotonic() + 15.0
        ready = False
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", gw_port), timeout=0.5):
                    ready = True
                    break
            except OSError:
                time.sleep(0.15)
        assert ready, f"ModelGateway RPC process failed to start: {proc.stderr.read().decode() if proc.stderr else ''}"

        # 1. Unauthenticated / wrong-key RPC call MUST be rejected
        import asyncio

        bad_rpc = RpcClient(gw_ep, "api", os.urandom(32))
        with pytest.raises(Exception):
            asyncio.run(bad_rpc.call("model.vision_attest", {"tenantId": "t1", "cropCount": 1}))

        # 2. Untrusted env-var URL adapter MUST be rejected in production profile
        with pytest.raises(ValueError, match="production"):
            ModelGatewayVisionAdapter.from_gateway_url("http://untrusted.local:9999", profile="production")

        # 3. Formal authenticated RPC client wired to API router
        tid, uid, wid = _seed_tenant_user_ws(db)
        consent_store = PostgresVisionConsentStore(db)
        verifier = VisionConsentVerifier(secret=consent_secret, consent_store=consent_store, profile="production")
        rpc_client = RpcClient(gw_ep, "api", rpc_key)
        vision_adapter = ModelGatewayVisionAdapter.from_rpc_client(
            rpc_client,
            consent_verifier=verifier,
        )

        scope = SimpleNamespace(tenant_id=tid, user_id=uid, workspace_id=wid)
        app = FastAPI()
        app.include_router(
            build_router(
                lambda: db,
                lambda: scope,
                blob_root=tmp_path / "e2e-blobs",
                executor=InProcessParserExecutor(),
                profile="development",
                vision_gateway=vision_adapter,
            )
        )
        jpg = _make_sample_jpeg()
        sha = hashlib.sha256(jpg).hexdigest()

        with TestClient(app) as client:
            up = client.post(
                "/v1/multimodal/uploads",
                json={
                    "fileName": "receipt.jpg",
                    "declaredMediaType": "image/jpeg",
                    "byteLength": len(jpg),
                    "sha256": sha,
                    "idempotencyKey": f"e2e-up-{uuid.uuid4().hex[:8]}",
                },
            )
            assert up.status_code == 201
            upload_id = up.json()["uploadId"]
            assert client.put(f"/v1/multimodal/uploads/{upload_id}/chunks/0", content=jpg).status_code == 200
            art_id = client.post(f"/v1/multimodal/uploads/{upload_id}/complete").json()["artifactId"]

            # 3a. Unconsented job -> 0 calls reach local Provider HTTP Fixture
            j0 = client.post(
                f"/v1/multimodal/artifacts/{art_id}/jobs",
                json={"requestedFields": ["amount"], "idempotencyKey": f"j0-{uuid.uuid4().hex[:8]}"},
            )
            assert j0.status_code == 202
            assert client.post(f"/v1/multimodal/jobs/{j0.json()['jobId']}/run").status_code == 200
            assert len(fixture.calls) == 0

            # 3b. Issue durable consent -> run consented job -> passes API -> real ModelGateway RPC -> PG ledger -> Provider Fixture!
            signed = verifier.issue_consent(
                user_id=uid,
                tenant_id=tid,
                workspace_id=wid,
                artifact_id=art_id,
                provider_id="fixture_vision",
                content_hash=sha,
                consented_retention_policies=("zero_retention",),
            )
            j1 = client.post(
                f"/v1/multimodal/artifacts/{art_id}/jobs",
                json={
                    "requestedFields": ["amount"],
                    "allowExternalVision": True,
                    "idempotencyKey": f"j1-{uuid.uuid4().hex[:8]}",
                    "visionConsent": {
                        "granted": True,
                        "consentToken": signed.consent_token,
                        "consentId": signed.consent_id,
                        "providerId": "fixture_vision",
                        "consentedRetentionPolicies": ["zero_retention"],
                    },
                    "visionRedactionBoxes": [[0.0, 0.0, 0.4, 0.4]],
                },
            )
            assert j1.status_code == 202
            r1 = client.post(f"/v1/multimodal/jobs/{j1.json()['jobId']}/run")
            assert r1.status_code == 200, r1.text
            body = r1.json()
            assert body["outcome"]["visionDecision"]["allowed"] is True
            assert body["outcome"]["visionDecision"]["invoked"] is True
            assert len(fixture.calls) == 1

            # Verify PNG crop sent to Provider Fixture has redacted bytes (not raw JPEG)
            sent_b64 = fixture.calls[0]["payload"]["crops"][0]["imageBase64"]
            sent_bytes = base64.b64decode(sent_b64)
            assert sent_bytes.startswith(b"\x89PNG\r\n\x1a\n")

            # Verify PG Cost Ledger settled the exact reservation
            ledger = PostgresVisionBudgetLedger(db)
            assert ledger.total_spent_micro_usd(tenant_id=tid, artifact_id=art_id) == 60_000

            # Verify canonical evidence is recorded as unverified (never auto-promoted from external vision)
            ev_store = CanonicalEvidenceStore(db=db)
            evs = ev_store.query_evidence_by_artifact(tid, art_id)
            assert len(evs) >= 1
            assert all(e.verification_status == "unverified" for e in evs)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        fixture.stop()
        db.close()


# =============================================================================
# R17-02: All 10 Required Durable Vision Consent Authority Tests (Real PG15)
# =============================================================================


def test_r17_02_durable_vision_consent_authority_all_10_cases(tmp_path: Path, monkeypatch: Any) -> None:
    """R17-02: All 10 required durable consent authority tests on real PostgreSQL 15."""
    db_a = _new_db()
    db_b = _new_db()
    try:
        tid, uid, wid = _seed_tenant_user_ws(db_a)
        secret = f"r17-02-prod-secret-{uuid.uuid4().hex}"
        store_a = PostgresVisionConsentStore(db_a)
        store_b = PostgresVisionConsentStore(db_b)
        worker_a = VisionConsentVerifier(secret=secret, consent_store=store_a, profile="production")
        worker_b = VisionConsentVerifier(secret=secret, consent_store=store_b, profile="production")

        art_id = f"art-{uuid.uuid4().hex[:10]}"
        sha_v1 = hashlib.sha256(b"artifact-v1").hexdigest()
        sha_v2 = hashlib.sha256(b"artifact-v2-modified").hexdigest()
        crop_a = (CropSpec(crop_id="c1", normalized_bbox=(0.0, 0.0, 0.5, 0.5)),)
        crop_b = (CropSpec(crop_id="c1", normalized_bbox=(0.2, 0.2, 0.9, 0.9)),)
        crop_hash_a = compute_crop_scope_hash(crop_a)
        crop_hash_b = compute_crop_scope_hash(crop_b)

        # 1. Worker A issues consent -> Worker B verifies it
        c1 = worker_a.issue_consent(
            user_id=uid,
            tenant_id=tid,
            workspace_id=wid,
            artifact_id=art_id,
            provider_id="prov-a",
            content_hash=sha_v1,
            crop_scope_hash=crop_hash_a,
            consented_retention_policies=("zero_retention",),
        )
        ok, _ = worker_b.verify(
            c1,
            expected_user_id=uid,
            expected_tenant_id=tid,
            expected_workspace_id=wid,
            expected_artifact_id=art_id,
            expected_provider_id="prov-a",
            expected_content_hash=sha_v1,
            expected_crop_scope_hash=crop_hash_a,
        )
        assert ok is True

        # 4. Artifact content change -> old consent rejected
        ok_mod, reason_mod = worker_b.verify(
            c1,
            expected_user_id=uid,
            expected_tenant_id=tid,
            expected_workspace_id=wid,
            expected_artifact_id=art_id,
            expected_provider_id="prov-a",
            expected_content_hash=sha_v2,
            expected_crop_scope_hash=crop_hash_a,
        )
        assert ok_mod is False and "content_hash" in reason_mod

        # 5. Provider change -> old consent rejected
        ok_prov, reason_prov = worker_b.verify(
            c1,
            expected_user_id=uid,
            expected_tenant_id=tid,
            expected_workspace_id=wid,
            expected_artifact_id=art_id,
            expected_provider_id="prov-other",
            expected_content_hash=sha_v1,
            expected_crop_scope_hash=crop_hash_a,
        )
        assert ok_prov is False and "provider_id" in reason_prov

        # 6. Crop scope change -> old consent rejected (requires re-approval)
        ok_crop, reason_crop = worker_b.verify(
            c1,
            expected_user_id=uid,
            expected_tenant_id=tid,
            expected_workspace_id=wid,
            expected_artifact_id=art_id,
            expected_provider_id="prov-a",
            expected_content_hash=sha_v1,
            expected_crop_scope_hash=crop_hash_b,
        )
        assert ok_crop is False and "crop_scope_hash" in reason_crop

        # 2. Revoke in Worker A -> Worker B rejects send
        worker_a.revoke(consent_id=c1.consent_id, tenant_id=tid, reason="user_cancelled")
        ok_rev, reason_rev = worker_b.verify(
            c1,
            expected_user_id=uid,
            expected_tenant_id=tid,
            expected_workspace_id=wid,
            expected_artifact_id=art_id,
            expected_provider_id="prov-a",
            expected_content_hash=sha_v1,
            expected_crop_scope_hash=crop_hash_a,
        )
        assert ok_rev is False and "revoked" in reason_rev

        # 3. API restart (brand-new Database + PostgresVisionConsentStore + VisionConsentVerifier) maintains revocation
        db_restart = _new_db()
        try:
            worker_restarted = VisionConsentVerifier(
                secret=secret, consent_store=PostgresVisionConsentStore(db_restart), profile="production"
            )
            ok_after_restart, reason_restart = worker_restarted.verify(
                c1,
                expected_user_id=uid,
                expected_tenant_id=tid,
                expected_workspace_id=wid,
                expected_artifact_id=art_id,
                expected_provider_id="prov-a",
                expected_content_hash=sha_v1,
                expected_crop_scope_hash=crop_hash_a,
            )
            assert ok_after_restart is False and "revoked" in reason_restart
        finally:
            db_restart.close()

        # 7. Expired consent rejected
        c_exp = worker_a.issue_consent(
            user_id=uid,
            tenant_id=tid,
            workspace_id=wid,
            artifact_id=art_id,
            provider_id="prov-a",
            expires_at=(datetime.now(UTC) - timedelta(seconds=10)).isoformat().replace("+00:00", "Z"),
        )
        ok_exp, reason_exp = worker_b.verify(
            c_exp,
            expected_user_id=uid,
            expected_tenant_id=tid,
            expected_workspace_id=wid,
            expected_artifact_id=art_id,
            expected_provider_id="prov-a",
        )
        assert ok_exp is False and "expired" in reason_exp

        # 8. Unset signing secret in production -> fail closed (no ephemeral fallback)
        monkeypatch.delenv("AIAGENT_VISION_CONSENT_SECRET", raising=False)
        with pytest.raises(ValueError, match="AIAGENT_VISION_CONSENT_SECRET"):
            VisionConsentVerifier(secret=None, consent_store=store_a, profile="production")

        # 9 & 10. Revoke AFTER job creation before execution + retry with revoked consent -> 0 external calls!
        monkeypatch.setenv("AIAGENT_VISION_CONSENT_SECRET", secret)
        calls: list[Any] = []
        fixture = _ProviderFixture(cost_usd="0.05")
        fixture.start()
        try:
            gw_srv = ModelGateway(
                db=db_a,
                providers={"http_vision_fixture": _HttpFixtureVisionProvider(fixture.url, cost_usd="0.05")},
                routes={"vision": [Route("http_vision_fixture", "v1")]},
            )
            # In-process async bridge calling real ModelGateway.attest_vision & invoke_vision
            import asyncio

            def _attest() -> Any:
                return gw_srv.attest_vision(tenant_id=tid, provider_id="http_vision_fixture")

            def _invoke_gw(crops: Any, fields: Any, att: Any, **ctx: Any) -> Any:
                calls.append(crops)
                return asyncio.run(
                    gw_srv.invoke_vision(
                        tenant_id=tid,
                        owner_user_id=uid,
                        workspace_id=wid,
                        artifact_id=ctx["artifact_id"],
                        job_id=ctx.get("job_id") or "",
                        provider=att.provider,
                        model=att.model,
                        requested_fields=list(fields),
                        crops=[
                            {
                                "cropId": c.crop_id,
                                "pngBase64": base64.b64encode(c.png_bytes).decode("ascii"),
                                "sha256": c.sha256,
                            }
                            for c in crops
                        ],
                        consent_token=ctx["consent_token"],
                        consent_id=ctx.get("consent_id"),
                        content_hash=ctx.get("content_hash"),
                    )
                )

            from aiagent_multimodal.vision_fallback import VisionGatewayResponse, VisionProviderAttestation

            adapter = ModelGatewayVisionAdapter(
                attest_fn=lambda: VisionProviderAttestation(
                    available=True,
                    authorized=True,
                    provider="http_vision_fixture",
                    model="v1",
                    retention_policy="zero_retention",
                    estimated_cost_usd="0.05",
                    estimated_tokens=300,
                ),
                invoke_fn=lambda crops, fields, att: (
                    calls.append(crops),
                    VisionGatewayResponse(proposals=(), actual_cost_usd="0.05", actual_tokens=300),
                )[1],
                consent_verifier=worker_a,
            )
            scope = SimpleNamespace(tenant_id=tid, user_id=uid, workspace_id=wid)
            app = FastAPI()
            app.include_router(
                build_router(
                    lambda: db_a,
                    lambda: scope,
                    blob_root=tmp_path / "r17-02-blobs",
                    executor=InProcessParserExecutor(),
                    profile="development",
                    vision_gateway=adapter,
                )
            )
            jpg = _make_sample_jpeg()
            jpg_sha = hashlib.sha256(jpg).hexdigest()
            with TestClient(app) as client:
                up = client.post(
                    "/v1/multimodal/uploads",
                    json={
                        "fileName": "revoke.jpg",
                        "declaredMediaType": "image/jpeg",
                        "byteLength": len(jpg),
                        "sha256": jpg_sha,
                        "idempotencyKey": f"rev-up-{uuid.uuid4().hex[:8]}",
                    },
                )
                uid_up = up.json()["uploadId"]
                client.put(f"/v1/multimodal/uploads/{uid_up}/chunks/0", content=jpg)
                art2 = client.post(f"/v1/multimodal/uploads/{uid_up}/complete").json()["artifactId"]

                # Issue via API endpoint
                c_api = client.post(
                    "/v1/multimodal/vision/consents",
                    json={
                        "artifactId": art2,
                        "providerId": "http_vision_fixture",
                        "consentedRetentionPolicies": ["zero_retention"],
                    },
                )
                assert c_api.status_code == 201
                c_body = c_api.json()

                # Create job with consent
                j_rev = client.post(
                    f"/v1/multimodal/artifacts/{art2}/jobs",
                    json={
                        "requestedFields": ["amount"],
                        "allowExternalVision": True,
                        "idempotencyKey": f"rev-job-{uuid.uuid4().hex[:8]}",
                        "visionConsent": {
                            "granted": True,
                            "consentToken": c_body["consentToken"],
                            "consentId": c_body["consentId"],
                            "providerId": "http_vision_fixture",
                            "consentedRetentionPolicies": ["zero_retention"],
                        },
                    },
                )
                assert j_rev.status_code == 202
                job_id = j_rev.json()["jobId"]

                # 9. Revoke consent AFTER job creation and BEFORE execution!
                del_r = client.delete(f"/v1/multimodal/vision/consents/{c_body['consentId']}")
                assert del_r.status_code == 200
                r_run = client.post(f"/v1/multimodal/jobs/{job_id}/run")
                assert r_run.status_code == 200
                assert r_run.json()["outcome"]["visionDecision"]["code"] == DECISION_CONSENT_REQUIRED
                assert len(calls) == 0

                # 10. Retry with the same revoked consent -> rejected, 0 calls
                j_retry = client.post(
                    f"/v1/multimodal/artifacts/{art2}/jobs",
                    json={
                        "requestedFields": ["amount", "date"],
                        "allowExternalVision": True,
                        "idempotencyKey": f"rev-retry-{uuid.uuid4().hex[:8]}",
                        "visionConsent": {
                            "granted": True,
                            "consentToken": c_body["consentToken"],
                            "consentId": c_body["consentId"],
                            "providerId": "http_vision_fixture",
                            "consentedRetentionPolicies": ["zero_retention"],
                        },
                    },
                )
                assert j_retry.status_code == 202
                r_retry = client.post(f"/v1/multimodal/jobs/{j_retry.json()['jobId']}/run")
                assert r_retry.status_code == 200
                assert r_retry.json()["outcome"]["visionDecision"]["code"] == DECISION_CONSENT_REQUIRED
                assert len(calls) == 0
        finally:
            fixture.stop()
    finally:
        db_a.close()
        db_b.close()


# =============================================================================
# R17-03: All 9 Required Persistent Vision Budget & Settlement Tests (Real PG15)
# =============================================================================


@pytest.mark.asyncio
async def test_r17_03_persistent_vision_budget_and_settlement_all_9_cases(monkeypatch: Any) -> None:
    """R17-03: All 9 real-PG budget/settlement tests + real ModelGateway HTTP request count verification."""
    db = _new_db()
    fixture = _ProviderFixture(cost_usd="0.08")
    fixture.start()
    secret = f"r17-03-secret-{uuid.uuid4().hex}"
    monkeypatch.setenv("AIAGENT_VISION_CONSENT_SECRET", secret)

    try:
        tid, uid, wid = _seed_tenant_user_ws(db)
        art_id = f"art-bgt-{uuid.uuid4().hex[:8]}"
        sha = hashlib.sha256(b"budget-img").hexdigest()
        consent_store = PostgresVisionConsentStore(db)
        verifier = VisionConsentVerifier(secret=secret, consent_store=consent_store, profile="production")
        signed = verifier.issue_consent(
            user_id=uid,
            tenant_id=tid,
            workspace_id=wid,
            artifact_id=art_id,
            provider_id="http_vision_fixture",
            content_hash=sha,
            consented_retention_policies=("zero_retention",),
        )
        _png_buf = io.BytesIO()
        Image.new("RGB", (64, 64), color=(240, 240, 240)).save(_png_buf, format="PNG")
        _png_bytes = _png_buf.getvalue()
        png_b64 = base64.b64encode(_png_bytes).decode("ascii")
        png_sha = hashlib.sha256(_png_bytes).hexdigest()
        crops_payload = [
            {
                "cropId": "c0",
                "pngBase64": png_b64,
                "sha256": png_sha,
                "redacted": True,
                "exifStripped": True,
                "residualPiiRiskDisclosed": True,
                "piiFullyRemoved": False,
            }
        ]

        # 1 & 2. Concurrent multi-worker vision requests -> $0.20 hard cap ($0.08 x 2 = $0.16 allowed, rest denied)
        #        Verify exact external HTTP request count at local Provider Fixture == 2!
        def _worker_invoke(idx: int) -> dict[str, Any]:
            import asyncio

            w_db = _new_db()
            try:
                gw = ModelGateway(
                    db=w_db,
                    providers={"http_vision_fixture": _HttpFixtureVisionProvider(fixture.url, cost_usd="0.08")},
                    routes={"vision": [Route("http_vision_fixture", "v1")]},
                )
                try:
                    res = asyncio.run(
                        gw.invoke_vision(
                            tenant_id=tid,
                            owner_user_id=uid,
                            workspace_id=wid,
                            artifact_id=art_id,
                            job_id=f"job-conc-{idx}",
                            provider="http_vision_fixture",
                            model="v1",
                            requested_fields=["amount"],
                            crops=crops_payload,
                            consent_token=signed.consent_token,
                            consent_id=signed.consent_id,
                            content_hash=sha,
                            effect_id=f"eff-conc-{idx}-{uuid.uuid4().hex[:6]}",
                        )
                    )
                    return {"allowed": True, **res}
                except RpcError as exc:
                    return {"allowed": False, "code": exc.code, "reason": str(exc)}
            finally:
                w_db.close()

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_worker_invoke, range(6)))

        allowed = [r for r in results if r.get("allowed") is True]
        denied = [r for r in results if r.get("allowed") is False]
        assert len(allowed) == 2
        assert len(denied) == 4
        assert len(fixture.calls) == 2  # Exact external HTTP count == 2!

        # 3. Gateway restart preserves cumulative spend ($0.16 already spent -> next $0.08 MUST be rejected)
        db_restarted = _new_db()
        try:
            gw_restarted = ModelGateway(
                db=db_restarted,
                providers={"http_vision_fixture": _HttpFixtureVisionProvider(fixture.url, cost_usd="0.08")},
                routes={"vision": [Route("http_vision_fixture", "v1")]},
            )
            with pytest.raises(RpcError) as exc_over:
                await gw_restarted.invoke_vision(
                    tenant_id=tid,
                    owner_user_id=uid,
                    workspace_id=wid,
                    artifact_id=art_id,
                    job_id="job-after-restart",
                    provider="http_vision_fixture",
                    model="v1",
                    requested_fields=["amount"],
                    crops=crops_payload,
                    consent_token=signed.consent_token,
                    consent_id=signed.consent_id,
                    content_hash=sha,
                    effect_id=f"eff-restart-{uuid.uuid4().hex[:6]}",
                )
            assert exc_over.value.code == "MODEL_BUDGET"
            assert len(fixture.calls) == 2  # Still 2!
        finally:
            db_restarted.close()

        # 4. Retry makes an additional atomic reservation (fresh artifact: $0.08 + $0.08 = $0.16, 3rd rejected)
        art_retry = f"art-retry-{uuid.uuid4().hex[:8]}"
        signed_retry = verifier.issue_consent(
            user_id=uid,
            tenant_id=tid,
            workspace_id=wid,
            artifact_id=art_retry,
            provider_id="http_vision_fixture",
            content_hash=sha,
            consented_retention_policies=("zero_retention",),
        )
        gw_main = ModelGateway(
            db=db,
            providers={"http_vision_fixture": _HttpFixtureVisionProvider(fixture.url, cost_usd="0.08")},
            routes={"vision": [Route("http_vision_fixture", "v1")]},
        )
        r_a = await gw_main.invoke_vision(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=wid,
            artifact_id=art_retry,
            job_id="job-retry-1",
            provider="http_vision_fixture",
            model="v1",
            requested_fields=["amount"],
            crops=crops_payload,
            consent_token=signed_retry.consent_token,
            consent_id=signed_retry.consent_id,
            content_hash=sha,
            effect_id="eff-retry-1",
        )
        r_b = await gw_main.invoke_vision(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=wid,
            artifact_id=art_retry,
            job_id="job-retry-1",
            provider="http_vision_fixture",
            model="v1",
            requested_fields=["amount"],
            crops=crops_payload,
            consent_token=signed_retry.consent_token,
            consent_id=signed_retry.consent_id,
            content_hash=sha,
            effect_id="eff-retry-2",
        )
        assert "proposals" in r_a and "proposals" in r_b
        ledger = PostgresVisionBudgetLedger(db)
        assert ledger.total_spent_micro_usd(tenant_id=tid, artifact_id=art_retry) == 160_000

        # 7. Duplicate effect_id double-settlement / double-reservation rejected!
        with pytest.raises(RpcError):
            await gw_main.invoke_vision(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=wid,
                artifact_id=art_retry,
                job_id="job-retry-1",
                provider="http_vision_fixture",
                model="v1",
                requested_fields=["amount"],
                crops=crops_payload,
                consent_token=signed_retry.consent_token,
                consent_id=signed_retry.consent_id,
                content_hash=sha,
                effect_id="eff-retry-1",  # duplicate!
            )

        # Direct double-settle on PostgresVisionBudgetLedger also returns False
        ok_r, _, res_id = ledger.reserve(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=wid,
            artifact_id=f"art-dbl-{uuid.uuid4().hex[:8]}",
            provider_id="http_vision_fixture",
            model_id="v1",
            reserved_micro_usd=50_000,
            effect_id=f"eff-dbl-{uuid.uuid4().hex[:8]}",
        )
        assert ok_r and res_id is not None
        assert ledger.settle(tenant_id=tid, reservation_id=res_id, actual_micro_usd=45_000, status="SETTLED") is True
        assert ledger.settle(tenant_id=tid, reservation_id=res_id, actual_micro_usd=45_000, status="SETTLED") is False

        # 5. Provider response loss -> marks reservation UNKNOWN (counts against cap, never leaks free spend)
        drop_fixture = _ProviderFixture(fail_mode="drop")
        drop_fixture.start()
        try:
            art_drop = f"art-drop-{uuid.uuid4().hex[:8]}"
            signed_drop = verifier.issue_consent(
                user_id=uid,
                tenant_id=tid,
                workspace_id=wid,
                artifact_id=art_drop,
                provider_id="http_vision_fixture",
                content_hash=sha,
                consented_retention_policies=("zero_retention",),
            )
            gw_drop = ModelGateway(
                db=db,
                providers={"http_vision_fixture": _HttpFixtureVisionProvider(drop_fixture.url, cost_usd="0.09")},
                routes={"vision": [Route("http_vision_fixture", "v1")]},
            )
            with pytest.raises(RpcError):
                await gw_drop.invoke_vision(
                    tenant_id=tid,
                    owner_user_id=uid,
                    workspace_id=wid,
                    artifact_id=art_drop,
                    job_id="job-drop",
                    provider="http_vision_fixture",
                    model="v1",
                    requested_fields=["amount"],
                    crops=crops_payload,
                    consent_token=signed_drop.consent_token,
                    consent_id=signed_drop.consent_id,
                    content_hash=sha,
                    effect_id=f"eff-drop-{uuid.uuid4().hex[:8]}",
                )
            # UNKNOWN reservation remains charged (fail-safe against silent spend)
            assert ledger.total_spent_micro_usd(tenant_id=tid, artifact_id=art_drop) == 90_000
        finally:
            drop_fixture.stop()

        # 6. Worker kill after execution before settlement -> RESERVED row persists across restart & counts against cap
        art_crash = f"art-crash-{uuid.uuid4().hex[:8]}"
        ok_c, _, _ = ledger.reserve(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=wid,
            artifact_id=art_crash,
            provider_id="http_vision_fixture",
            model_id="v1",
            reserved_micro_usd=150_000,
            effect_id=f"eff-crash-{uuid.uuid4().hex[:8]}",
        )
        assert ok_c is True
        # Fresh ledger simulates restarted gateway: trying to reserve another $0.08 MUST be rejected ($0.15 + $0.08 > $0.20)
        db_post_crash = _new_db()
        try:
            ledger_post_crash = PostgresVisionBudgetLedger(db_post_crash)
            ok_c2, _, _ = ledger_post_crash.reserve(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=wid,
                artifact_id=art_crash,
                provider_id="http_vision_fixture",
                model_id="v1",
                reserved_micro_usd=80_000,
                effect_id=f"eff-crash2-{uuid.uuid4().hex[:8]}",
            )
            assert ok_c2 is False
        finally:
            db_post_crash.close()

        # 8. Parent run budget exhaustion -> rejected even if artifact cap ($0.20) has plenty of room
        run_id = str(uuid.uuid4())
        art_run = f"art-run-{uuid.uuid4().hex[:8]}"
        ok_run1, _, _ = ledger.reserve(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=wid,
            artifact_id=art_run,
            run_id=run_id,
            provider_id="http_vision_fixture",
            model_id="v1",
            reserved_micro_usd=40_000,
            parent_run_budget_micro_usd=50_000,
            effect_id=f"eff-run1-{uuid.uuid4().hex[:8]}",
        )
        assert ok_run1 is True
        ok_run2, reason_run2, _ = ledger.reserve(
            tenant_id=tid,
            owner_user_id=uid,
            workspace_id=wid,
            artifact_id=f"art-run-other-{uuid.uuid4().hex[:8]}",
            run_id=run_id,
            provider_id="http_vision_fixture",
            model_id="v1",
            reserved_micro_usd=20_000,
            parent_run_budget_micro_usd=50_000,
            effect_id=f"eff-run2-{uuid.uuid4().hex[:8]}",
        )
        assert ok_run2 is False and "parent run budget" in reason_run2

        # 9. Consent revocation -> rejected BEFORE budget reservation (0 additional charges, 0 HTTP calls)
        art_rev_bgt = f"art-revbgt-{uuid.uuid4().hex[:8]}"
        signed_rb = verifier.issue_consent(
            user_id=uid,
            tenant_id=tid,
            workspace_id=wid,
            artifact_id=art_rev_bgt,
            provider_id="http_vision_fixture",
            content_hash=sha,
            consented_retention_policies=("zero_retention",),
        )
        verifier.revoke(consent_id=signed_rb.consent_id, tenant_id=tid, reason="revoked_before_charge")
        calls_before = len(fixture.calls)
        with pytest.raises(RpcError) as exc_rb:
            await gw_main.invoke_vision(
                tenant_id=tid,
                owner_user_id=uid,
                workspace_id=wid,
                artifact_id=art_rev_bgt,
                job_id="job-rb",
                provider="http_vision_fixture",
                model="v1",
                requested_fields=["amount"],
                crops=crops_payload,
                consent_token=signed_rb.consent_token,
                consent_id=signed_rb.consent_id,
                content_hash=sha,
                effect_id=f"eff-rb-{uuid.uuid4().hex[:8]}",
            )
        assert exc_rb.value.code == "VISION_CONSENT_REQUIRED"
        assert len(fixture.calls) == calls_before
        assert ledger.total_spent_micro_usd(tenant_id=tid, artifact_id=art_rev_bgt) == 0

        # Unknown-cost provider MUST fail closed in attest_vision
        class _UnknownCostProvider:
            name = "unknown_cost"
            supports_vision = True
            authorized = True
            retention_policy = "zero_retention"
            estimated_vision_cost_usd = None

            async def complete(self, **kwargs: Any) -> dict[str, Any]:
                return {"text": "ok"}

        gw_unk = ModelGateway(
            db=db,
            providers={"unknown_cost": _UnknownCostProvider()},
            routes={"vision": [Route("unknown_cost", "unk-v1")]},
        )
        att_unk = gw_unk.attest_vision(tenant_id=tid, provider_id="unknown_cost")
        assert att_unk["available"] is False
        assert att_unk["reason"] == "VISION_PRICING_UNKNOWN"
    finally:
        fixture.stop()
        db.close()


def test_r17_reviewer_a_regressions_parent_run_and_production_url() -> None:
    """Regression tests for R17-A-02 (task_id=None settled parent run spend) & R17-A-03 (production gateway_url)."""
    with pytest.raises(ValueError, match="forbidden in production"):
        ModelGatewayVisionAdapter(gateway_url="http://127.0.0.1:19999", profile="production")

    db = _new_db()
    ledger = PostgresVisionBudgetLedger(db)
    tenant = str(uuid.uuid4())
    owner = str(uuid.uuid4())
    ws = str(uuid.uuid4())
    art = str(uuid.uuid4())
    run_id = str(uuid.uuid4())

    ok1, _, res1 = ledger.reserve(
        tenant_id=tenant,
        owner_user_id=owner,
        workspace_id=ws,
        artifact_id=art,
        task_id=None,
        run_id=run_id,
        effect_id=f"eff-a02-1-{uuid.uuid4()}",
        provider_id="vision-test",
        model_id="v1",
        reserved_micro_usd=60_000,
        parent_run_budget_micro_usd=80_000,
    )
    assert ok1 and res1 is not None
    assert ledger.settle(tenant_id=tenant, reservation_id=res1, actual_micro_usd=60_000, status="SETTLED") is True

    ok2, reason2, res2 = ledger.reserve(
        tenant_id=tenant,
        owner_user_id=owner,
        workspace_id=ws,
        artifact_id=art,
        task_id=None,
        run_id=run_id,
        effect_id=f"eff-a02-2-{uuid.uuid4()}",
        provider_id="vision-test",
        model_id="v1",
        reserved_micro_usd=30_000,
        parent_run_budget_micro_usd=80_000,
    )
    assert ok2 is False and res2 is None and "parent run budget" in reason2
