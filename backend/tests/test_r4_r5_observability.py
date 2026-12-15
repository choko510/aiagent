"""Tests for CAMP-K R4 (OpenTelemetry tracing) & R5 (Prometheus metrics)."""

from __future__ import annotations

import http.server
import json
import socket
import threading
import time
from typing import Any

import pytest
from aiagent_core import metrics, telemetry
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def _clean_telemetry_and_metrics(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.delenv("AIAGENT_OTEL_ENABLED", raising=False)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    monkeypatch.delenv("AIAGENT_METRICS_TOKEN", raising=False)
    monkeypatch.delenv("AIAGENT_METRICS_TOKEN_FILE", raising=False)
    monkeypatch.delenv("AIAGENT_OTLP_ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("AIAGENT_EGRESS_CONFIG", raising=False)
    monkeypatch.delenv("AIAGENT_EGRESS_CONFIG_FILE", raising=False)
    telemetry.shutdown_telemetry(timeout_s=1.0)
    metrics.reset_default_registry()
    yield
    telemetry.shutdown_telemetry(timeout_s=1.0)


# ---------------------------------------------------------------------------
# R4: W3C Trace Context & API -> Outbox -> Relay -> Worker -> Gateway roundtrip
# ---------------------------------------------------------------------------


def test_w3c_traceparent_parse_inject_and_validation() -> None:
    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    ctx = telemetry.extract_trace_context({"Traceparent": tp, "TraceState": "vendor=1"})
    assert ctx is not None
    assert ctx.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert ctx.span_id == "00f067aa0ba902b7"
    assert ctx.trace_flags == 1
    assert ctx.trace_state == "vendor=1"
    assert ctx.is_remote is True
    assert ctx.to_traceparent() == tp

    # ASGI byte-tuple extraction
    asgi_ctx = telemetry.extract_trace_context([(b"TRACEPARENT", tp.encode("ascii"))])
    assert asgi_ctx is not None
    assert asgi_ctx.trace_id == ctx.trace_id

    # Injection into outbound headers
    out: dict[str, str] = {}
    telemetry.inject_trace_context(out, context=ctx)
    assert out["traceparent"] == tp
    assert out["tracestate"] == "vendor=1"

    # Invalid traceparent headers are rejected
    assert telemetry.parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01") is None
    assert telemetry.parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01") is None
    assert telemetry.parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01") is None
    assert telemetry.parse_traceparent("not-a-valid-header") is None
    assert telemetry.extract_trace_context({}) is None


def test_trace_roundtrip_api_outbox_relay_worker_gateway() -> None:
    incoming_trace_id = "abcdef0123456789abcdef0123456789"
    incoming_parent_span_id = "1111222233334444"
    incoming_tp = f"00-{incoming_trace_id}-{incoming_parent_span_id}-01"

    reg = metrics.register_core_metrics(metrics.MetricsRegistry())
    app = FastAPI()
    telemetry.install_observability(app, service_name="aiagent-api", registry=reg, mount_metrics=False)

    captured_outbox_payload: dict[str, Any] = {}

    @app.post("/v1/runs/{run_id}")
    async def create_run(run_id: str) -> dict[str, Any]:
        payload = telemetry.attach_trace_context({"run_id": run_id, "topic": "run"})
        captured_outbox_payload.update(payload)
        return {"ok": True}

    client = TestClient(app)
    resp = client.post(
        "/v1/runs/550e8400-e29b-41d4-a716-446655440000",
        headers={"traceparent": incoming_tp, "tracestate": "aiagent=prod"},
    )
    assert resp.status_code == 200
    resp_tp = resp.headers.get("traceparent")
    assert resp_tp is not None
    resp_ctx = telemetry.parse_traceparent(resp_tp)
    assert resp_ctx is not None
    assert resp_ctx.trace_id == incoming_trace_id
    assert resp_ctx.span_id != incoming_parent_span_id

    # Outbox payload carries the API span context
    assert telemetry.TRACE_PAYLOAD_KEY in captured_outbox_payload
    restored_for_relay = telemetry.restore_trace_context(captured_outbox_payload)
    assert restored_for_relay is not None
    assert restored_for_relay.trace_id == incoming_trace_id
    assert restored_for_relay.span_id == resp_ctx.span_id

    # Outbox Relay -> Worker -> Gateway all share the exact same trace_id
    with telemetry.with_restored_trace_context(captured_outbox_payload, "relay.publish", kind="PRODUCER") as relay_span:
        assert relay_span.context.trace_id == incoming_trace_id
        assert relay_span.parent_span_id == resp_ctx.span_id
        worker_payload = telemetry.attach_trace_context({"job": "execute_run"})

    with telemetry.with_restored_trace_context(worker_payload, "worker.execute", kind="CONSUMER") as worker_span:
        assert worker_span.context.trace_id == incoming_trace_id
        assert worker_span.parent_span_id == relay_span.context.span_id
        gateway_headers: dict[str, str] = {}
        with telemetry.start_span("gateway.llm.call", kind="CLIENT", tracer_name="aiagent.gateway") as gw_span:
            telemetry.inject_trace_context(gateway_headers)
            assert gw_span.context.trace_id == incoming_trace_id
            assert gw_span.parent_span_id == worker_span.context.span_id

    gw_ctx = telemetry.extract_trace_context(gateway_headers)
    assert gw_ctx is not None
    assert gw_ctx.trace_id == incoming_trace_id
    assert gw_ctx.span_id == gw_span.context.span_id


# ---------------------------------------------------------------------------
# R4: Span attribute secret/prompt/PII redaction
# ---------------------------------------------------------------------------


def test_redact_span_attributes_strips_secrets_prompts_and_pii() -> None:
    raw = {
        "http.request.method": "POST",
        "http.route": "/v1/runs/:id",
        "http.response.status_code": 200,
        "authorization": "Bearer super-secret-jwt-token-123456",
        "Authorization": "Bearer another-secret-token",
        "cookie": "session=abc123def456",
        "api_key": "sk-live-secret1234567890",
        "x-api-key": "top-secret-key",
        "client_secret": "shh-dont-tell",
        "token": "tok_secret_value",
        "prompt": "Tell me my private banking password",
        "system_prompt": "You are a secret system prompt",
        "request_body": '{"prompt": "hello"}',
        "user_email": "alice@example.com",
        "phone_number": "+1-555-0100",
        "ssn": "123-45-6789",
        # Safe key containing embedded secrets in its value must still be scrubbed
        "error.detail": "failed connecting to postgresql://admin:superpass@db:5432/app with sk-abc123456789 and alice@example.com",
    }

    cleaned = telemetry.redact_span_attributes(raw)
    assert cleaned["http.request.method"] == "POST"
    assert cleaned["http.route"] == "/v1/runs/:id"
    assert cleaned["http.response.status_code"] == 200

    for forbidden in (
        "authorization",
        "Authorization",
        "cookie",
        "api_key",
        "x-api-key",
        "client_secret",
        "token",
        "prompt",
        "system_prompt",
        "request_body",
        "user_email",
        "phone_number",
        "ssn",
    ):
        assert forbidden not in cleaned

    detail = cleaned["error.detail"]
    assert "superpass" not in detail
    assert "sk-abc123456789" not in detail
    assert "alice@example.com" not in detail
    assert "***" in detail

    # Verify Span.set_attribute and record_exception also enforce redaction
    with telemetry.start_span("test.op", attributes={"prompt": "secret prompt", "safe": "ok"}) as span:
        span.set_attribute("api_key", "sk-1234567890abcdef")
        span.set_attribute("note", "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig")
        assert "prompt" not in span.attributes
        assert "api_key" not in span.attributes
        assert span.attributes["safe"] == "ok"
        assert "eyJhbGciOiJIUzI1NiJ9" not in span.attributes["note"]


# ---------------------------------------------------------------------------
# R4: Default disabled OTLP + fail-open unreachable + local mock OTLP server
# ---------------------------------------------------------------------------


def test_otlp_disabled_by_default_and_when_endpoint_missing() -> None:
    rt = telemetry.configure_telemetry()
    assert rt.export_enabled is False
    assert rt.processor is None

    # Even if AIAGENT_OTEL_ENABLED=1, missing endpoint keeps export disabled
    rt2 = telemetry.configure_telemetry(enabled=True, endpoint="")
    assert rt2.export_enabled is False
    assert rt2.processor is None


def test_otlp_exporter_fail_open_and_non_blocking_on_unreachable_endpoint() -> None:
    # Reserve and immediately close a localhost port so connections are refused quickly.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()

    exporter = telemetry.OTLPHttpJsonExporter(
        f"http://127.0.0.1:{closed_port}",
        timeout_s=0.2,
    )
    rt = telemetry.configure_telemetry(
        service_name="aiagent-test",
        enabled=True,
        exporter=exporter,
        max_queue_size=4,
        batch_size=2,
        flush_interval_s=0.05,
    )
    assert rt.export_enabled is True
    assert rt.processor is not None

    t0 = time.perf_counter()
    for i in range(10):
        with telemetry.start_span(f"work.{i}", attributes={"iter": i}):
            pass
    elapsed = time.perf_counter() - t0
    # Caller path must remain fast and never raise even when collector is unreachable
    assert elapsed < 0.5

    telemetry.flush_telemetry(timeout_s=1.0)
    assert exporter.export_failures >= 1
    assert exporter.export_successes == 0


def test_otlp_exporter_sends_valid_json_to_mock_collector() -> None:
    received: list[dict[str, Any]] = []
    received_paths: list[str] = []
    received_content_types: list[str] = []
    done_evt = threading.Event()

    class _MockOTLPHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received_paths.append(self.path)
            received_content_types.append(self.headers.get("Content-Type", ""))
            received.append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"{}")
            done_evt.set()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), _MockOTLPHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        rt = telemetry.configure_telemetry(
            service_name="aiagent-api-test",
            enabled=True,
            endpoint=f"http://127.0.0.1:{port}",
            timeout_s=1.0,
            flush_interval_s=0.05,
        )
        assert rt.export_enabled is True

        with telemetry.start_span(
            "api.handle",
            kind="SERVER",
            attributes={"http.route": "/v1/health", "prompt": "NEVER_LEAK_THIS"},
        ) as parent:
            with telemetry.start_span("db.query", kind="CLIENT", attributes={"db.system": "postgresql"}) as child:
                pass

        assert telemetry.flush_telemetry(timeout_s=2.0) is True
        assert done_evt.wait(timeout=2.0) is True

        assert received_paths == ["/v1/traces"]
        assert received_content_types == ["application/json"]
        assert len(received) >= 1

        payload = received[0]
        raw_text = json.dumps(payload)
        assert "NEVER_LEAK_THIS" not in raw_text

        rs = payload["resourceSpans"][0]
        res_attrs = {a["key"]: a["value"] for a in rs["resource"]["attributes"]}
        assert res_attrs["service.name"] == {"stringValue": "aiagent-api-test"}

        spans = [s for ss in rs["scopeSpans"] for s in ss["spans"]]
        by_name = {s["name"]: s for s in spans}
        assert "api.handle" in by_name
        assert "db.query" in by_name
        assert by_name["api.handle"]["traceId"] == parent.context.trace_id
        assert by_name["db.query"]["traceId"] == parent.context.trace_id
        assert by_name["db.query"]["parentSpanId"] == parent.context.span_id
        assert by_name["db.query"]["spanId"] == child.context.span_id
    finally:
        telemetry.shutdown_telemetry(timeout_s=1.0)
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# R5: Prometheus format, cardinality guards, forbidden labels, and /metrics auth
# ---------------------------------------------------------------------------


def test_prometheus_format_and_core_metrics() -> None:
    reg = metrics.default_registry()
    metrics.record_http_request("GET", "/v1/runs/550e8400-e29b-41d4-a716-446655440000", 200, 0.042, registry=reg)
    metrics.record_worker_job("memory_extract", "succeeded", registry=reg)
    metrics.record_outbox_event("dispatched", registry=reg)
    metrics.record_gateway_call("openai", "ok", registry=reg)
    metrics.record_resource_admission("allow", registry=reg)
    metrics.record_cost_guard_decision("catalog", "allow", registry=reg)
    metrics.record_privacy_job("erasure", "completed", registry=reg)

    text = metrics.render_prometheus(reg)

    # All 9 core metrics present with HELP and TYPE
    expected_metrics = (
        ("aiagent_http_requests_total", "counter"),
        ("aiagent_http_request_duration_seconds", "histogram"),
        ("aiagent_worker_jobs_total", "counter"),
        ("aiagent_outbox_events_total", "counter"),
        ("aiagent_gateway_calls_total", "counter"),
        ("aiagent_resource_admissions_total", "counter"),
        ("aiagent_cost_guard_decisions_total", "counter"),
        ("aiagent_privacy_jobs_total", "counter"),
        ("aiagent_process_resident_memory_bytes", "gauge"),
    )
    for name, mtype in expected_metrics:
        assert f"# HELP {name} " in text
        assert f"# TYPE {name} {mtype}" in text

    # Route UUID was normalized to :id
    assert 'aiagent_http_requests_total{method="GET",route="/v1/runs/:id",status_class="2xx"} 1' in text
    assert "550e8400-e29b-41d4-a716-446655440000" not in text

    # Histogram buckets, +Inf, sum, count
    assert 'aiagent_http_request_duration_seconds_bucket{method="GET",route="/v1/runs/:id",le="0.05"} 1' in text
    assert 'aiagent_http_request_duration_seconds_bucket{method="GET",route="/v1/runs/:id",le="0.025"} 0' in text
    assert 'aiagent_http_request_duration_seconds_bucket{method="GET",route="/v1/runs/:id",le="+Inf"} 1' in text
    assert 'aiagent_http_request_duration_seconds_count{method="GET",route="/v1/runs/:id"} 1' in text

    # Live RSS gauge is positive
    rss_gauge = reg.get("aiagent_process_resident_memory_bytes")
    assert isinstance(rss_gauge, metrics.Gauge)
    assert rss_gauge.value() > 0


def test_cardinality_normalization_overflow_and_forbidden_labels() -> None:
    assert (
        metrics.normalize_route("/v1/runs/550e8400-e29b-41d4-a716-446655440000/events/12345")
        == "/v1/runs/:id/events/:id"
    )
    assert metrics.normalize_route("/v1/items/abcdef0123456789abcdef0123456789?token=secret") == "/v1/items/:id"
    assert metrics.normalize_route("/v1/jobs/run_9876543210abcdef") == "/v1/jobs/:id"
    assert metrics.normalize_route("/v1/runs/{run_id}") == "/v1/runs/{run_id}"

    # Forbidden label keys rejected at registration
    reg = metrics.MetricsRegistry()
    for bad_key in ("user_id", "tenant_id", "email", "token", "secret", "prompt", "body", "auth_token", "api_key"):
        with pytest.raises(ValueError, match="forbidden"):
            reg.counter(f"test_bad_{bad_key}", "bad", (bad_key,))

    # Series cap collapses overflow cleanly
    bounded = reg.counter("test_bounded_total", "bounded", ("kind",), max_series=2)
    bounded.labels(kind="a").inc()
    bounded.labels(kind="b").inc()
    bounded.labels(kind="c").inc()
    bounded.labels(kind="d").inc()
    rendered = reg.render_prometheus()
    assert 'test_bounded_total{kind="a"} 1' in rendered
    assert 'test_bounded_total{kind="b"} 1' in rendered
    assert 'test_bounded_total{kind="__overflow__"} 2' in rendered
    assert 'kind="c"' not in rendered


def test_metrics_endpoint_auth_protection_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Production with no auth_dependency and no token -> 403 fail closed
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    reg = metrics.register_core_metrics(metrics.MetricsRegistry())
    app_prod = FastAPI()
    telemetry.install_observability(app_prod, registry=reg, mount_metrics=True)
    client_prod = TestClient(app_prod)
    r_denied = client_prod.get("/metrics")
    assert r_denied.status_code == 403

    # 2. Production with AIAGENT_METRICS_TOKEN -> 401 without/wrong token, 200 with valid Bearer or X-Metrics-Token
    monkeypatch.setenv("AIAGENT_METRICS_TOKEN", "prod-scrape-token-xyz")
    assert client_prod.get("/metrics").status_code == 401
    assert client_prod.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401

    r_ok_bearer = client_prod.get("/metrics", headers={"Authorization": "Bearer prod-scrape-token-xyz"})
    assert r_ok_bearer.status_code == 200
    assert r_ok_bearer.headers["content-type"].startswith("text/plain; version=0.0.4")
    assert "aiagent_process_resident_memory_bytes" in r_ok_bearer.text

    r_ok_header = client_prod.get("/metrics", headers={"X-Metrics-Token": "prod-scrape-token-xyz"})
    assert r_ok_header.status_code == 200

    # 3. Explicit auth_dependency (e.g., admin auth) works in production
    monkeypatch.delenv("AIAGENT_METRICS_TOKEN", raising=False)

    async def require_admin(request: Request) -> None:
        if request.headers.get("X-Admin") != "yes":
            raise HTTPException(status_code=401, detail="admin required")

    app_dep = FastAPI()
    telemetry.install_observability(
        app_dep,
        registry=reg,
        mount_metrics=True,
        metrics_auth_dependency=require_admin,
    )
    client_dep = TestClient(app_dep)
    assert client_dep.get("/metrics").status_code == 401
    assert client_dep.get("/metrics", headers={"X-Admin": "yes"}).status_code == 200

    # 4. Development/test profile allows unauthenticated scrape when no token is configured
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    app_dev = FastAPI()
    telemetry.install_observability(app_dev, registry=reg, mount_metrics=True)
    client_dev = TestClient(app_dev)
    r_dev = client_dev.get("/metrics")
    assert r_dev.status_code == 200


def test_middleware_never_leaks_path_ids_into_metrics(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIAGENT_PROFILE", "test")
    reg = metrics.register_core_metrics(metrics.MetricsRegistry())
    app = FastAPI()
    telemetry.install_observability(app, registry=reg, mount_metrics=True)

    @app.get("/v1/agents/{agent_id}/runs/{run_id}")
    async def get_run(agent_id: str, run_id: str) -> dict[str, str]:
        return {"agent_id": agent_id, "run_id": run_id}

    client = TestClient(app)
    r1 = client.get("/v1/agents/42/runs/550e8400-e29b-41d4-a716-446655440000")
    assert r1.status_code == 200
    r2 = client.get("/v1/nonexistent/999999/550e8400-e29b-41d4-a716-446655440000")
    assert r2.status_code == 404

    body = client.get("/metrics").text
    assert 'route="/v1/agents/{agent_id}/runs/{run_id}",status_class="2xx"} 1' in body
    assert 'route="/v1/nonexistent/:id/:id",status_class="4xx"} 1' in body
    assert "550e8400-e29b-41d4-a716-446655440000" not in body
    # Inspect metric names, label sets, and comments (excluding numeric sample values such as
    # process RSS or float durations which may coincidentally contain the digits "999999").
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            assert "999999" not in stripped
            assert "550e8400-e29b-41d4-a716-446655440000" not in stripped
            continue
        series_selector = stripped.rsplit(" ", 1)[0]
        assert "999999" not in series_selector
        assert "550e8400-e29b-41d4-a716-446655440000" not in series_selector
        assert "/42/" not in series_selector


def test_metrics_registry_thread_safety_under_concurrency() -> None:
    reg = metrics.MetricsRegistry()
    counter = reg.counter("concurrent_ops_total", "Concurrent ops", ("kind",))
    hist = reg.histogram("concurrent_latency_seconds", "Concurrent latency", ("kind",), buckets=(0.01, 0.1, 1.0))

    errors: list[BaseException] = []

    def worker(idx: int) -> None:
        try:
            for i in range(100):
                counter.labels(kind="read").inc()
                hist.labels(kind="read").observe(0.005 if i % 2 == 0 else 0.05)
                if i % 25 == 0:
                    _ = reg.render_prometheus()
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    rendered = reg.render_prometheus()
    assert 'concurrent_ops_total{kind="read"} 800' in rendered
    assert 'concurrent_latency_seconds_count{kind="read"} 800' in rendered
    assert 'concurrent_latency_seconds_bucket{kind="read",le="0.01"} 400' in rendered
    assert 'concurrent_latency_seconds_bucket{kind="read",le="0.1"} 800' in rendered


def test_bounded_span_queue_drops_overflow_without_blocking() -> None:
    gate = threading.Event()

    class _SlowExporter:
        def export(self, spans: list[telemetry.CompletedSpan], service_name: str) -> bool:
            gate.wait(timeout=0.5)
            return True

    rt = telemetry.configure_telemetry(
        service_name="aiagent-overflow-test",
        enabled=True,
        exporter=_SlowExporter(),
        max_queue_size=3,
        batch_size=2,
        flush_interval_s=0.05,
    )
    assert rt.processor is not None

    t0 = time.perf_counter()
    for i in range(30):
        with telemetry.start_span(f"burst.{i}"):
            pass
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.25
    assert rt.processor.dropped_spans > 0

    gate.set()
    telemetry.shutdown_telemetry(timeout_s=1.0)


def test_metrics_token_file_auth_in_production(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    token_file = tmp_path / "metrics.token"
    token_file.write_text("file-mounted-secret-token\n", encoding="utf-8")
    monkeypatch.setenv("AIAGENT_PROFILE", "production")
    monkeypatch.setenv("AIAGENT_METRICS_TOKEN_FILE", str(token_file))

    reg = metrics.register_core_metrics(metrics.MetricsRegistry())
    app = FastAPI()
    telemetry.install_observability(app, registry=reg, mount_metrics=True)
    client = TestClient(app)

    assert client.get("/metrics").status_code == 401
    resp = client.get("/metrics", headers={"Authorization": "Bearer file-mounted-secret-token"})
    assert resp.status_code == 200
    assert "aiagent_process_resident_memory_bytes" in resp.text


def test_k1_rev_003_non_ascii_tracestate_does_not_500() -> None:
    import asyncio
    from collections.abc import MutableMapping

    sent: list[MutableMapping[str, Any]] = []

    async def inner(scope: MutableMapping[str, Any], receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def _send(msg: MutableMapping[str, Any]) -> None:
        sent.append(msg)

    async def _recv() -> MutableMapping[str, Any]:
        return {"type": "http.request", "body": b""}

    mw = telemetry.ObservabilityMiddleware(inner, service_name="test-api")
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/ping",
        "headers": [
            (b"traceparent", b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            (b"tracestate", b"vendor=h\xe9llo"),
        ],
    }
    asyncio.run(mw(scope, _recv, _send))
    assert any(m.get("status") == 200 for m in sent)


# ---------------------------------------------------------------------------
# R16-07: Egress Policy Conformance for OTLP Exporter
# ---------------------------------------------------------------------------


def test_otlp_egress_policy_conformance(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # 1. Loopback endpoints are allowed by default
    for ep in (
        "http://127.0.0.1:4318",
        "http://localhost:4318/v1/traces",
        "http://[::1]:4318",
    ):
        url, scheme, host, port, _path = telemetry.validate_otlp_endpoint(ep)
        assert url.endswith("/v1/traces")
        assert scheme == "http"
        assert port == 4318
        assert host in ("127.0.0.1", "localhost", "::1")

    # 2. Unallowlisted external host is rejected fail-closed with structured warning & metric
    caplog.clear()
    with caplog.at_level("WARNING", logger="aiagent.telemetry"):
        rt = telemetry.configure_telemetry(
            service_name="aiagent-egress-test",
            enabled=True,
            endpoint="https://unallowlisted.example.com:4318",
        )
    assert rt.export_enabled is False
    assert rt.processor is None
    prom = metrics.render_prometheus()
    assert 'aiagent_gateway_calls_total{gateway="otlp_exporter",status="egress_denied"} 1' in prom
    assert any("egress policy" in rec.getMessage() for rec in caplog.records)

    # 3. Embedded URL credentials are rejected fail-closed and never leaked in logs or metrics
    caplog.clear()
    with caplog.at_level("WARNING", logger="aiagent.telemetry"):
        rt_cred = telemetry.configure_telemetry(
            service_name="aiagent-egress-test",
            enabled=True,
            endpoint="http://user:sk-supersecretcred123456@127.0.0.1:4318",
        )
    assert rt_cred.export_enabled is False
    assert rt_cred.processor is None
    assert "sk-supersecretcred123456" not in caplog.text
    assert "sk-supersecretcred123456" not in metrics.render_prometheus()

    # 4. Explicitly allowlisted host via AIAGENT_OTLP_ALLOWED_HOSTS is permitted
    monkeypatch.setenv("AIAGENT_OTLP_ALLOWED_HOSTS", "collector.internal:4318")
    rt_allowed = telemetry.configure_telemetry(
        service_name="aiagent-egress-test",
        enabled=True,
        endpoint="https://collector.internal:4318",
    )
    assert rt_allowed.export_enabled is True
    assert rt_allowed.processor is not None
    telemetry.shutdown_telemetry(timeout_s=1.0)

    # 5. Explicitly allowlisted destination via AIAGENT_EGRESS_CONFIG is permitted
    monkeypatch.delenv("AIAGENT_OTLP_ALLOWED_HOSTS", raising=False)
    monkeypatch.setenv(
        "AIAGENT_EGRESS_CONFIG",
        json.dumps(
            {
                "destinations": {
                    "otlp": {
                        "scheme": "https",
                        "host": "otel.corp.example",
                        "port": 4318,
                        "methods": ["POST"],
                        "identities": ["model_gateway"],
                    }
                }
            }
        ),
    )
    rt_cfg = telemetry.configure_telemetry(
        service_name="aiagent-egress-test",
        enabled=True,
        endpoint="https://otel.corp.example:4318",
    )
    assert rt_cfg.export_enabled is True
    assert rt_cfg.processor is not None
    telemetry.shutdown_telemetry(timeout_s=1.0)


# ---------------------------------------------------------------------------
# R16-07: Real End-to-End Local OTLP Receiver + Real FastAPI /metrics Scrape
# ---------------------------------------------------------------------------


def test_r16_07_real_end_to_end_otlp_receiver_and_prometheus_scrape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify real OTLP HTTP batches & real /metrics scrape across API, OutboxRelay,
    RuntimeWorker, ModelGateway, ToolGateway, and Sentinel EgressProxy — with negative
    redaction checks for secrets, prompts, cookies, and auth tokens.
    """
    import asyncio
    from contextlib import contextmanager
    from types import SimpleNamespace

    from aiagent_core import control
    from aiagent_core.queue import Job
    from aiagent_core.relay import OutboxClaim, OutboxRelay
    from aiagent_core.resources import ResourceGovernor
    from aiagent_gateways.model_gateway import ModelGateway, SealedModelRequest
    from aiagent_gateways.router import Route, RouteRates
    from aiagent_gateways.tool_gateway import ToolGateway
    from aiagent_runtime.adapter import SegmentOutcome
    from aiagent_runtime.worker import RuntimeWorker
    from aiagent_sentinel.authority import EgressConfig
    from aiagent_sentinel.egress import EgressProxy

    monkeypatch.setenv("AIAGENT_PROFILE", "test")

    secret_api_key = "sk-live-secret-api-key-999888777"
    secret_bearer = "super-secret-auth-token-987654321"
    secret_cookie = "aiagent_session=secret-cookie-value-xyz987"
    secret_prompt = "TOP_SECRET_USER_PROMPT_DO_NOT_LEAK_EVER"

    # 1. Start a real local HTTP OTLP collector receiver on 127.0.0.1:0
    received_batches: list[dict[str, Any]] = []
    batch_lock = threading.Lock()

    class _LocalOTLPCollector(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            if self.path == "/v1/traces":
                with batch_lock:
                    received_batches.append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    otlp_server = http.server.HTTPServer(("127.0.0.1", 0), _LocalOTLPCollector)
    otlp_port = otlp_server.server_address[1]
    otlp_thread = threading.Thread(target=otlp_server.serve_forever, daemon=True)
    otlp_thread.start()

    try:
        reg = metrics.reset_default_registry()
        rt = telemetry.configure_telemetry(
            service_name="aiagent-e2e",
            enabled=True,
            endpoint=f"http://127.0.0.1:{otlp_port}",
            timeout_s=1.0,
            flush_interval_s=0.05,
        )
        assert rt.export_enabled is True

        incoming_trace_id = "0123456789abcdef0123456789abcdef"
        incoming_parent_id = "fedcba9876543210"
        incoming_tp = f"00-{incoming_trace_id}-{incoming_parent_id}-01"

        # 2. FastAPI app with ObservabilityMiddleware + /metrics endpoint
        app = FastAPI()
        telemetry.install_observability(
            app,
            service_name="aiagent-api",
            registry=reg,
            mount_metrics=True,
            configure=False,
        )
        captured_outbox_payload: dict[str, Any] = {}

        @app.post("/v1/tasks/{task_id}/runs")
        async def start_run(task_id: str, request: Request) -> dict[str, Any]:
            _ = await request.body()
            span = telemetry.get_current_span()
            if span is not None:
                # Attempt to inject forbidden keys — must be stripped by redaction!
                span.set_attributes(
                    {
                        "api_key": secret_api_key,
                        "authorization": f"Bearer {secret_bearer}",
                        "cookie": secret_cookie,
                        "prompt": secret_prompt,
                    }
                )
            payload = telemetry.attach_trace_context(
                {
                    "schemaVersion": "1.0",
                    "kind": "run.start",
                    "tenantId": "00000000-0000-7000-8000-000000000001",
                    "taskId": "00000000-0000-7000-8000-000000000003",
                    "runId": "00000000-0000-7000-8000-000000000002",
                    "expectedGoalRevision": "1",
                    "restoreIncarnation": "1",
                    "scheduleOccurrenceId": None,
                    "expiresAt": "2030-01-01T00:00:00.000Z",
                }
            )
            captured_outbox_payload.update(payload)
            return {"task_id": task_id, "accepted": True}

        client = TestClient(app)
        api_resp = client.post(
            "/v1/tasks/550e8400-e29b-41d4-a716-446655440000/runs",
            headers={
                "traceparent": incoming_tp,
                "Authorization": f"Bearer {secret_bearer}",
                "Cookie": secret_cookie,
                "X-Api-Key": secret_api_key,
            },
            json={"prompt": secret_prompt},
        )
        assert api_resp.status_code == 200
        assert telemetry.TRACE_PAYLOAD_KEY in captured_outbox_payload

        # 3. Real OutboxRelay.run_once() dispatches outbox claim with restored trace context
        class _StubOutboxDB:
            def one(self, sql: str, params: Any = None) -> dict[str, Any]:
                return {"restore_incarnation": 1}

            @contextmanager
            def tx(self) -> Any:
                yield SimpleNamespace(execute=lambda *a, **kw: SimpleNamespace(fetchall=lambda: [], rowcount=1))

            @contextmanager
            def conn(self) -> Any:
                yield SimpleNamespace(execute=lambda *a, **kw: SimpleNamespace(rowcount=1))

        relay = OutboxRelay(_StubOutboxDB(), owner="relay-e2e")  # type: ignore[arg-type]
        outbox_claim = OutboxClaim(
            tenant_id="00000000-0000-7000-8000-000000000001",
            id="00000000-0000-7000-8000-000000000009",
            topic="run",
            dedupe_key="outbox:e2e",
            relay_fence=1,
            payload=dict(captured_outbox_payload),
            incarnation=1,
        )
        enqueued_payloads: list[dict[str, Any]] = []
        monkeypatch.setattr(relay, "claim_batch", lambda: [outbox_claim])
        monkeypatch.setattr(
            relay,
            "publish",
            lambda m: enqueued_payloads.append(telemetry.attach_trace_context(m.payload)),
        )
        monkeypatch.setattr(relay, "mark", lambda m, **kw: True)
        assert relay.run_once() == 1
        assert len(enqueued_payloads) == 1

        # 4. Real RuntimeWorker.handle() -> ModelGateway.complete() + ToolGateway.submit() + Sentinel EgressProxy
        claim = control.Claim(
            tenant_id="00000000-0000-7000-8000-000000000001",
            owner_user_id="00000000-0000-7000-8000-000000000004",
            task_id="00000000-0000-7000-8000-000000000003",
            run_id="00000000-0000-7000-8000-000000000002",
            lease_epoch=1,
            goal_revision=1,
            worker_ref="worker-e2e",
            restore_incarnation=1,
        )

        class _StubCursor:
            def __init__(self, row: dict[str, Any] | None = None) -> None:
                self._row = row

            def fetchone(self) -> dict[str, Any] | None:
                return self._row

            def fetchall(self) -> list[dict[str, Any]]:
                return [self._row] if self._row is not None else []

        class _StubConn:
            def execute(self, *args: Any, **kwargs: Any) -> _StubCursor:
                sql = str(args[0]) if args else ""
                if "to_regclass" in sql:
                    return _StubCursor({"exists_ok": True, "priv_ok": True})
                if "spec_budget_micro_usd" in sql:
                    return _StubCursor({"max_cost_micro_usd": 100_000, "spec_budget_micro_usd": None})
                return _StubCursor()

        class _StubGatewayDB:
            @contextmanager
            def conn(self) -> Any:
                yield _StubConn()

            @contextmanager
            def tx(self, *args: Any, **kwargs: Any) -> Any:
                del args, kwargs
                yield _StubConn()

        mgw = ModelGateway(
            _StubGatewayDB(),  # type: ignore[arg-type]
            providers={},
            routes={},
            run_micro_usd_limit=100_000,
        )
        sealed_req = SealedModelRequest(
            claim=claim,
            stream="main",
            model="fake-model",
            system=secret_prompt,
            messages=[{"kind": "user", "content": secret_prompt, "tool_calls": []}],
            tools=[],
        )
        # Exercise real cost guard decision path (unknown model blocked -> allow on verified free)
        unknown_route = Route(provider="unknown_vendor", provider_model="unpriced-x")
        free_route = Route(provider="fake", provider_model="fake-model")
        mgw.route_rates["unknown_vendor:unpriced-x"] = RouteRates(input_micro_usd_per_1m=0, output_micro_usd_per_1m=0)
        assert mgw._cost_budget_denial(_StubConn(), sealed_req, free_route, 100) is None
        mgw.route_rates.clear()
        assert mgw._cost_budget_denial(_StubConn(), sealed_req, unknown_route, 100) == "COST_UNKNOWN_MODEL_BLOCKED"

        # Exercise real ModelGateway.complete() replay path (emits span + gateway metric)
        monkeypatch.setattr(control, "find_assistant", lambda *a, **kw: {"kind": "assistant", "content": "ok"})
        monkeypatch.setattr(mgw, "_resolve_mcp_specs", lambda *a, **kw: {})
        monkeypatch.setattr(mgw, "_admit", lambda *a, **kw: "attempt-1")

        # Exercise real ToolGateway.submit() replay path (emits span + gateway metric)
        tgw = ToolGateway(_StubGatewayDB(), executors={})  # type: ignore[arg-type]
        from aiagent_gateways.goal_authority import PersistentGoalPolicy

        tgw._test_goal_policy_resolver = lambda _c, _t, _a: PersistentGoalPolicy()
        monkeypatch.setattr(
            control,
            "find_proposal",
            lambda *a, **kw: ({"name": "web_search", "args": {"q": secret_prompt}}, "main"),
        )
        monkeypatch.setattr(
            control,
            "find_tool",
            lambda *a, **kw: {"content": json.dumps({"status": "OK", "result": {"hits": 1}})},
        )
        monkeypatch.setattr(tgw, "_delete_pending_mcp", lambda *a, **kw: None)

        # Exercise real Sentinel EgressProxy over real TCP loopback with W3C traceparent
        sentinel_receipts: list[tuple[Any, ...]] = []

        class _StubSentinel:
            def receipt(self, *args: Any) -> None:
                sentinel_receipts.append(args)

        egress_proxy = EgressProxy(_StubSentinel(), EgressConfig())  # type: ignore[arg-type]

        class _DriverRuntime:
            async def run_segment(self, c: control.Claim, profile: str, on_delta: Any = None) -> SegmentOutcome:
                await mgw.complete(sealed_req)
                await tgw.submit(c, "tc-1", "web_search", {"q": secret_prompt})
                # Real TCP request to Sentinel EgressProxy carrying active W3C traceparent
                egress_port = await egress_proxy.start("127.0.0.1", 0)
                try:
                    headers: dict[str, str] = {}
                    telemetry.inject_trace_context(headers)
                    tp_hdr = headers["traceparent"]
                    reader, writer = await asyncio.open_connection("127.0.0.1", egress_port)
                    req_bytes = (
                        f"GET http://blocked.example.com/secret?token={secret_bearer} HTTP/1.1\r\n"
                        f"Host: blocked.example.com\r\n"
                        f"traceparent: {tp_hdr}\r\n"
                        f"Cookie: {secret_cookie}\r\n"
                        f"Proxy-Authorization: Aiagent tool_gateway:{secret_api_key}\r\n\r\n"
                    ).encode("latin-1")
                    writer.write(req_bytes)
                    await writer.drain()
                    resp_data = await asyncio.wait_for(reader.read(4096), timeout=3.0)
                    assert b"403 Forbidden" in resp_data
                    writer.close()
                finally:
                    await egress_proxy.close()
                return SegmentOutcome("DONE")

        worker = RuntimeWorker(
            _StubGatewayDB(),  # type: ignore[arg-type]
            _DriverRuntime(),  # type: ignore[arg-type]
            worker_id="worker-e2e",
            governor=ResourceGovernor(),
        )
        monkeypatch.setattr(worker, "_stale_reason", lambda p: None)
        monkeypatch.setattr(worker, "_profile", lambda c: "default")
        monkeypatch.setattr(worker, "_finish", lambda c, o, last_attempt=False: "DONE")
        monkeypatch.setattr(worker.queue, "ack", lambda job, reason: None)
        monkeypatch.setattr(control, "claim_run", lambda *a, **kw: claim)
        monkeypatch.setattr(control, "mark_running", lambda *a, **kw: None)

        job = Job(
            id=1,
            queue="run",
            tenant_id=claim.tenant_id,
            dedupe_key="outbox:e2e",
            payload=enqueued_payloads[0],
            attempts=1,
            max_attempts=3,
            attempt_fence=1,
            worker="worker-e2e",
        )
        worker_result = asyncio.run(worker.handle(job))
        assert worker_result == "DONE"

        # 5. Flush OTLP exporter and inspect real received HTTP batches
        assert telemetry.flush_telemetry(timeout_s=3.0) is True
        with batch_lock:
            all_batches = list(received_batches)
        assert len(all_batches) >= 1

        all_spans: list[dict[str, Any]] = []
        for batch in all_batches:
            for rs in batch.get("resourceSpans", []):
                for ss in rs.get("scopeSpans", []):
                    all_spans.extend(ss.get("spans", []))

        span_names = {s["name"] for s in all_spans}
        expected_span_names = {
            "POST /v1/tasks/{task_id}/runs",
            "outbox.publish",
            "worker.handle_job",
            "worker.run_segment",
            "gateway.model.complete",
            "gateway.tool.execute",
            "sentinel.egress.check",
        }
        assert expected_span_names.issubset(span_names), f"Missing spans: {expected_span_names - span_names}"

        # Every emitted span across all 6 components shares the exact same W3C traceId!
        for sp in all_spans:
            if sp["name"] in expected_span_names:
                assert sp["traceId"] == incoming_trace_id, f"Span {sp['name']} broke trace linkage!"
                assert sp.get("parentSpanId"), f"Span {sp['name']} missing parentSpanId!"

        # 6. Scrape the real FastAPI /metrics endpoint and verify all core metrics incremented
        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert metrics_resp.headers["content-type"].startswith("text/plain; version=0.0.4")
        prom_text = metrics_resp.text

        assert (
            'aiagent_http_requests_total{method="POST",route="/v1/tasks/{task_id}/runs",status_class="2xx"} 1'
            in prom_text
        )
        assert (
            'aiagent_http_request_duration_seconds_count{method="POST",route="/v1/tasks/{task_id}/runs"} 1' in prom_text
        )
        assert 'aiagent_outbox_events_total{status="dispatched"} 1' in prom_text
        assert 'aiagent_worker_jobs_total{kind="run",status="done"} 1' in prom_text
        assert 'aiagent_resource_admissions_total{decision="allow"} 1' in prom_text
        assert 'aiagent_gateway_calls_total{gateway="model_gateway",status="replayed"} 1' in prom_text
        assert 'aiagent_gateway_calls_total{gateway="tool_gateway",status="ok"} 1' in prom_text
        assert 'aiagent_gateway_calls_total{gateway="sentinel_egress",status="denied"} 1' in prom_text
        assert 'aiagent_cost_guard_decisions_total{pricing_source="verified_free",decision="allow"} 1' in prom_text
        assert (
            'aiagent_cost_guard_decisions_total{pricing_source="unknown",decision="deny_unknown_model"} 1' in prom_text
        )
        assert "aiagent_process_resident_memory_bytes " in prom_text

        # 7. Negative leak tests: Secrets, Prompt, Cookie, and Auth Token NEVER appear in OTLP or /metrics
        otlp_serialized = json.dumps(all_batches)
        for sensitive in (
            secret_api_key,
            secret_bearer,
            secret_cookie,
            "secret-cookie-value-xyz987",
            secret_prompt,
        ):
            assert sensitive not in otlp_serialized, f"Sensitive value leaked into OTLP spans: {sensitive!r}"
            assert sensitive not in prom_text, f"Sensitive value leaked into /metrics: {sensitive!r}"
    finally:
        telemetry.shutdown_telemetry(timeout_s=1.0)
        otlp_server.shutdown()
        otlp_server.server_close()
