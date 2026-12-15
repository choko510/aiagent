use client_transport::{
    AuthCredentials, CreateLegalHoldRequest, DsarExportRequest, DsarExportResponse,
    ErasureConfirmRequest, ErasurePreviewRequest, ErasurePreviewResponse, LegalHoldSummary,
    LegalHoldsListResponse, PrivacyDataCategory, PrivacyInventoryResponse, PrivacyJobKind,
    PrivacyJobStatus, PrivacyJobSummary, PrivacyJobsListResponse, PrivacySubjectType,
    ProductClient, ProductClientConfig, ProductOrigin, ROUTE_PRIVACY_DSAR_EXPORT,
    ROUTE_PRIVACY_ERASURE_PREVIEW, ROUTE_PRIVACY_INVENTORY, ROUTE_PRIVACY_JOBS,
    ROUTE_PRIVACY_LEGAL_HOLDS, ROUTE_PRIVACY_RETENTION_POLICIES, RetentionPoliciesListResponse,
    RetentionPolicySummary, TransportError, UpdateRetentionPolicyRequest,
    route_privacy_erasure_confirm, route_privacy_job, route_privacy_legal_hold_release,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

fn spawn_test_server<F>(max_requests: usize, handler: F) -> (String, thread::JoinHandle<()>)
where
    F: Fn(&str, &str, &[(String, String)], &str) -> (u16, Vec<(String, String)>, Vec<u8>)
        + Send
        + Sync
        + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handler = Arc::new(handler);
    let handle = thread::spawn(move || {
        for _ in 0..max_requests {
            let (mut stream, _) = match listener.accept() {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                continue;
            }
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let path = parts.next().unwrap_or("/").to_string();
            let mut headers = Vec::new();
            let mut content_length: usize = 0;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let key = k.trim().to_string();
                    let val = v.trim().to_string();
                    if key.eq_ignore_ascii_case("content-length") {
                        content_length = val.parse().unwrap_or(0);
                    }
                    headers.push((key, val));
                }
            }
            let mut body_buf = vec![0u8; content_length];
            if content_length > 0 {
                let _ = reader.read_exact(&mut body_buf);
            }
            let body_str = String::from_utf8_lossy(&body_buf).to_string();
            let (status, resp_headers, resp_body) = handler(&method, &path, &headers, &body_str);
            let mut raw = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                resp_body.len()
            );
            for (k, v) in resp_headers {
                raw.push_str(&format!("{k}: {v}\r\n"));
            }
            raw.push_str("\r\n");
            let _ = stream.write_all(raw.as_bytes());
            let _ = stream.write_all(&resp_body);
            let _ = stream.flush();
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

#[test]
fn privacy_routes_match_v1_contract_and_reject_traversal() {
    assert_eq!(ROUTE_PRIVACY_INVENTORY, "/v1/privacy/inventory");
    assert_eq!(ROUTE_PRIVACY_JOBS, "/v1/privacy/jobs");
    assert_eq!(ROUTE_PRIVACY_DSAR_EXPORT, "/v1/privacy/dsar/export");
    assert_eq!(ROUTE_PRIVACY_ERASURE_PREVIEW, "/v1/privacy/erasure/preview");
    assert_eq!(ROUTE_PRIVACY_LEGAL_HOLDS, "/v1/privacy/legal-holds");
    assert_eq!(
        ROUTE_PRIVACY_RETENTION_POLICIES,
        "/v1/privacy/retention-policies"
    );

    let job_id = "01950000-0000-7000-8000-000000000101";
    assert_eq!(
        route_privacy_job(job_id).unwrap(),
        format!("/v1/privacy/jobs/{job_id}")
    );
    assert_eq!(
        route_privacy_erasure_confirm(job_id).unwrap(),
        format!("/v1/privacy/erasure/{job_id}/confirm")
    );
    assert_eq!(
        route_privacy_legal_hold_release("hold-1").unwrap(),
        "/v1/privacy/legal-holds/hold-1/release"
    );

    assert!(route_privacy_erasure_confirm("../admin").is_err());
    assert!(route_privacy_job("job/bad").is_err());
    assert!(route_privacy_legal_hold_release("").is_err());
}

#[test]
fn privacy_dtos_roundtrip_camel_and_snake_case_payloads() {
    let job_json = r#"{
        "id": "job-1",
        "kind": "erasure",
        "subject_type": "user",
        "subject_id": "usr-42",
        "status": "previewed",
        "preview_json": {"messages": 12},
        "receipt_json": {},
        "error_code": null,
        "created_at": "2026-12-12T01:00:00Z"
    }"#;
    let job: PrivacyJobSummary = serde_json::from_str(job_json).expect("parse job");
    assert_eq!(job.id, "job-1");
    assert_eq!(job.kind, PrivacyJobKind::Erasure);
    assert_eq!(job.subject_type, PrivacySubjectType::User);
    assert_eq!(job.status, PrivacyJobStatus::Previewed);
    let reencoded = serde_json::to_string(&job).expect("serialize job");
    let decoded: PrivacyJobSummary = serde_json::from_str(&reencoded).expect("roundtrip job");
    assert_eq!(decoded, job);

    let hold_json = r#"{
        "id": "hold-1",
        "subjectType": "workspace",
        "subjectId": "ws-9",
        "reason": "Regulatory preservation order",
        "placedAt": "2026-12-12T00:00:00Z",
        "releasedAt": null
    }"#;
    let hold: LegalHoldSummary = serde_json::from_str(hold_json).expect("parse hold");
    assert!(hold.is_active());
    assert_eq!(hold.subject_type, PrivacySubjectType::Workspace);

    let policy_json = r#"{
        "id": "pol-1",
        "data_category": "audit_logs",
        "retention_days": 365,
        "enabled": true,
        "updated_at": "2026-12-12T00:00:00Z"
    }"#;
    let policy: RetentionPolicySummary = serde_json::from_str(policy_json).expect("parse policy");
    assert_eq!(policy.data_category, PrivacyDataCategory::AuditLogs);
    assert_eq!(policy.retention_days, 365);
    assert!(policy.enabled);

    let dsar_json = r#"{
        "jobId": "dsar-77",
        "status": "completed",
        "subjectType": "user",
        "subjectId": "usr-42",
        "bundleSha256": "abcd1234",
        "downloadUrl": "/v1/privacy/jobs/dsar-77/download",
        "recordCounts": {"messages": 10, "memories": 3}
    }"#;
    let dsar: DsarExportResponse = serde_json::from_str(dsar_json).expect("parse dsar");
    assert_eq!(dsar.job_id, "dsar-77");
    assert_eq!(dsar.record_counts.get("messages"), Some(&10));
}

#[test]
fn erasure_preview_and_confirm_redact_confirm_token_in_debug() {
    let secret_token = "tok_secret_one_time_erasure_99887766";
    let preview = ErasurePreviewResponse {
        job_id: "job-erasure-1".to_owned(),
        status: PrivacyJobStatus::Previewed,
        subject_type: PrivacySubjectType::User,
        subject_id: "usr-1".to_owned(),
        confirm_token: Some(secret_token.to_owned()),
        blocked_by_legal_hold: false,
        blocking_hold_ids: vec![],
        active_legal_holds: vec![],
        estimated_counts: Default::default(),
        expires_at: Some("2026-12-12T02:00:00Z".to_owned()),
    };
    let preview_dbg = format!("{preview:?}");
    assert!(!preview_dbg.contains(secret_token));
    assert!(preview_dbg.contains("<REDACTED>"));

    let confirm = ErasureConfirmRequest {
        confirm_token: secret_token.to_owned(),
    };
    let confirm_dbg = format!("{confirm:?}");
    assert!(!confirm_dbg.contains(secret_token));
    assert!(confirm_dbg.contains("<REDACTED>"));
}

#[test]
fn product_client_executes_privacy_lifecycle_endpoints_and_fail_closes_invalid_writes() {
    let job_id = "01950000-0000-7000-8000-000000000202";
    let (base_url, handle) = spawn_test_server(9, move |method, path, headers, body| {
        let has_auth = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("authorization") && v == "Bearer aiag_privacy_tok"
        });
        assert!(has_auth, "missing bearer auth header on {method} {path}");

        match (method, path) {
            ("GET", "/v1/privacy/inventory") => (
                200,
                vec![],
                br#"{"subjectType":"tenant","categories":[{"dataCategory":"messages","recordCount":120,"retentionDays":90}],"activeLegalHoldCount":1}"#.to_vec(),
            ),
            ("GET", "/v1/privacy/jobs") => (
                200,
                vec![],
                format!(
                    r#"{{"jobs":[{{"id":"{job_id}","kind":"dsar_export","subjectType":"user","subjectId":"u-1","status":"completed"}}]}}"#
                )
                .into_bytes(),
            ),
            ("POST", "/v1/privacy/dsar/export") => {
                assert!(body.contains("\"subjectType\":\"user\""));
                (
                    200,
                    vec![],
                    br#"{"jobId":"dsar-1","status":"queued","subjectType":"user","subjectId":"u-1","recordCounts":{"messages":5}}"#.to_vec(),
                )
            }
            ("POST", "/v1/privacy/erasure/preview") => {
                assert!(body.contains("\"subjectId\":\"u-1\""));
                (
                    200,
                    vec![],
                    format!(
                        r#"{{"jobId":"{job_id}","status":"previewed","subjectType":"user","subjectId":"u-1","confirmToken":"one-time-tok","blockedByLegalHold":false,"blockingHoldIds":[],"estimatedCounts":{{"messages":5,"memories":2}}}}"#
                    )
                    .into_bytes(),
                )
            }
            ("POST", p) if p == format!("/v1/privacy/erasure/{job_id}/confirm") => {
                assert!(body.contains("\"confirmToken\":\"one-time-tok\""));
                (
                    200,
                    vec![],
                    format!(
                        r#"{{"jobId":"{job_id}","status":"completed","receipt":{{"deletedMessages":5}},"completedAt":"2026-12-12T01:30:00Z"}}"#
                    )
                    .into_bytes(),
                )
            }
            ("GET", "/v1/privacy/legal-holds") => (
                200,
                vec![],
                br#"{"legalHolds":[{"id":"hold-1","subjectType":"user","subjectId":"u-2","reason":"Litigation hold","releasedAt":null}]}"#.to_vec(),
            ),
            ("POST", "/v1/privacy/legal-holds") => {
                assert!(body.contains("\"reason\":\"Audit freeze\""));
                (
                    200,
                    vec![],
                    br#"{"id":"hold-2","subjectType":"workspace","subjectId":"ws-1","reason":"Audit freeze","releasedAt":null}"#.to_vec(),
                )
            }
            ("GET", "/v1/privacy/retention-policies") => (
                200,
                vec![],
                br#"{"policies":[{"dataCategory":"messages","retentionDays":90,"enabled":true}]}"#.to_vec(),
            ),
            ("PUT", "/v1/privacy/retention-policies") => {
                assert!(body.contains("\"retentionDays\":180"));
                (
                    200,
                    vec![],
                    br#"{"dataCategory":"messages","retentionDays":180,"enabled":true}"#.to_vec(),
                )
            }
            other => panic!("unexpected request: {other:?}"),
        }
    });

    let origin = ProductOrigin::parse_allowing_loopback_http(&base_url).expect("loopback origin");
    let config = ProductClientConfig::new(
        origin,
        AuthCredentials::bearer("aiag_privacy_tok".to_owned()).expect("bearer creds"),
    );
    let client = ProductClient::new(config).expect("create product client");

    let inv: PrivacyInventoryResponse = client.get_privacy_inventory().expect("inventory");
    assert_eq!(inv.active_legal_hold_count, 1);
    assert_eq!(inv.categories.len(), 1);

    let jobs: PrivacyJobsListResponse = client.list_privacy_jobs().expect("jobs");
    assert_eq!(jobs.jobs.len(), 1);

    let dsar = client
        .request_dsar_export(
            &DsarExportRequest {
                subject_type: PrivacySubjectType::User,
                subject_id: "u-1".to_owned(),
                categories: None,
            },
            Some("idem-dsar-1"),
        )
        .expect("dsar export");
    assert_eq!(dsar.job_id, "dsar-1");

    let preview = client
        .preview_privacy_erasure(
            &ErasurePreviewRequest {
                subject_type: PrivacySubjectType::User,
                subject_id: "u-1".to_owned(),
                categories: None,
                reason: Some("User requested erasure".to_owned()),
            },
            Some("idem-preview-1"),
        )
        .expect("erasure preview");
    assert_eq!(preview.status, PrivacyJobStatus::Previewed);
    assert!(!preview.blocked_by_legal_hold);

    // Fail-closed: empty confirm token is rejected before network I/O.
    let empty_err = client
        .confirm_privacy_erasure(
            job_id,
            &ErasureConfirmRequest {
                confirm_token: "   ".to_owned(),
            },
            None,
        )
        .unwrap_err();
    assert!(matches!(empty_err, TransportError::Protocol(_)));

    let confirmed = client
        .confirm_privacy_erasure(
            &preview.job_id,
            &ErasureConfirmRequest {
                confirm_token: preview.confirm_token.expect("confirm token"),
            },
            Some("idem-confirm-1"),
        )
        .expect("erasure confirm");
    assert_eq!(confirmed.status, PrivacyJobStatus::Completed);

    let holds: LegalHoldsListResponse = client.list_privacy_legal_holds().expect("legal holds");
    assert_eq!(holds.legal_holds.len(), 1);
    assert!(holds.legal_holds[0].is_active());

    let created_hold = client
        .create_privacy_legal_hold(
            &CreateLegalHoldRequest {
                subject_type: PrivacySubjectType::Workspace,
                subject_id: "ws-1".to_owned(),
                reason: "Audit freeze".to_owned(),
            },
            Some("idem-hold-1"),
        )
        .expect("create legal hold");
    assert_eq!(created_hold.id, "hold-2");

    let policies: RetentionPoliciesListResponse = client
        .list_privacy_retention_policies()
        .expect("retention policies");
    assert_eq!(policies.policies[0].retention_days, 90);

    // Fail-closed: out-of-range retention days rejected before network I/O.
    let bad_days_err = client
        .update_privacy_retention_policy(
            &UpdateRetentionPolicyRequest {
                data_category: PrivacyDataCategory::Messages,
                retention_days: 0,
                enabled: true,
            },
            None,
        )
        .unwrap_err();
    assert!(matches!(bad_days_err, TransportError::Protocol(_)));

    let updated = client
        .update_privacy_retention_policy(
            &UpdateRetentionPolicyRequest {
                data_category: PrivacyDataCategory::Messages,
                retention_days: 180,
                enabled: true,
            },
            Some("idem-ret-1"),
        )
        .expect("update retention policy");
    assert_eq!(updated.retention_days, 180);

    handle.join().expect("server thread");
}

#[test]
fn r16_async_dsar_partial_erasure_and_admin_endpoints_work_end_to_end() {
    use client_transport::{
        DsarCancelResponse, DsarDownloadResponse, ErasureConfirmResponse,
        ROUTE_PRIVACY_RETENTION_GC_RUN, ReleaseLegalHoldResponse, RunRetentionGcRequest,
        RunRetentionGcResponse, route_privacy_dsar_cancel, route_privacy_dsar_download,
        route_privacy_erasure_retry,
    };

    assert_eq!(
        ROUTE_PRIVACY_RETENTION_GC_RUN,
        "/v1/privacy/retention-gc/run"
    );
    assert_eq!(
        route_privacy_dsar_cancel("dsar-9").unwrap(),
        "/v1/privacy/dsar/dsar-9/cancel"
    );
    assert_eq!(
        route_privacy_dsar_download("dsar-9").unwrap(),
        "/v1/privacy/dsar/dsar-9/download"
    );
    assert_eq!(
        route_privacy_erasure_retry("erase-9").unwrap(),
        "/v1/privacy/erasure/erase-9/resume"
    );
    assert!(route_privacy_dsar_cancel("../bad").is_err());
    assert!(route_privacy_dsar_download("a/b").is_err());
    assert!(route_privacy_erasure_retry("").is_err());

    // Live FastAPI inventory alias ("inventory" instead of "categories")
    let inv_json = r#"{
        "tenantId": "t-1",
        "inventory": [
            {"dataCategory": "messages", "recordCount": 15, "retentionDays": 90}
        ]
    }"#;
    let inv: PrivacyInventoryResponse = serde_json::from_str(inv_json).expect("parse inventory");
    assert_eq!(inv.tenant_id.as_deref(), Some("t-1"));
    assert_eq!(inv.categories.len(), 1);
    assert_eq!(inv.categories[0].record_count, 15);

    // Partial / retryable erasure response
    let partial_json = r#"{
        "jobId": "erase-9",
        "status": "partial",
        "retryable": true,
        "failedStores": ["blob_storage"],
        "receipt": {"totalDeletedRows": 42}
    }"#;
    let partial: ErasureConfirmResponse =
        serde_json::from_str(partial_json).expect("parse partial erasure");
    assert_eq!(partial.status, PrivacyJobStatus::Partial);
    assert!(partial.retryable);
    assert_eq!(partial.failed_stores, vec!["blob_storage"]);

    // Loopback HTTP roundtrip for new R16 endpoints
    let (base_url, handle) = spawn_test_server(5, |method, path, _headers, _body| {
        match (method, path) {
        ("POST", "/v1/privacy/dsar/dsar-9/cancel") => (
            200,
            vec![],
            br#"{"jobId":"dsar-9","status":"cancelled","cancelledAt":"2026-12-12T05:00:00Z","message":"Cancelled by requester"}"#.to_vec(),
        ),
        ("GET", "/v1/privacy/dsar/dsar-9/download") => (
            200,
            vec![],
            br#"{"jobId":"dsar-9","bundleSha256":"abc123","downloadUrl":"/v1/privacy/dsar/dsar-9/download","contentType":"application/json","bytesSize":2048}"#.to_vec(),
        ),
        ("POST", "/v1/privacy/erasure/erase-9/resume") => (
            200,
            vec![],
            br#"{"jobId":"erase-9","status":"completed","retryable":false,"failedStores":[],"receipt":{"totalDeletedRows":42,"deletedBlobs":2}}"#.to_vec(),
        ),
        ("POST", "/v1/privacy/legal-holds/hold-7/release") => (
            200,
            vec![],
            br#"{"legalHold":{"id":"hold-7","subjectType":"user","subjectId":"u-7","reason":"Resolved","releasedAt":"2026-12-12T05:01:00Z"}}"#.to_vec(),
        ),
        ("POST", "/v1/privacy/retention-gc/run") => (
            200,
            vec![],
            br#"{"jobId":"gc-1","status":"completed","deletedCounts":{"messages":10},"totalDeletedRows":10,"deferred":false,"skippedLegalHold":false}"#.to_vec(),
        ),
        _ => (404, vec![], br#"{"error":"not_found"}"#.to_vec()),
    }
    });

    let origin = ProductOrigin::parse_allowing_loopback_http(&base_url).expect("loopback origin");
    let cfg =
        ProductClientConfig::new(origin, AuthCredentials::bearer("tok-test").expect("bearer"));
    let client = ProductClient::new(cfg).expect("client");

    let cancelled: DsarCancelResponse = client
        .cancel_dsar_export("dsar-9", Some("idem-cancel-1"))
        .expect("cancel dsar");
    assert_eq!(cancelled.status, PrivacyJobStatus::Cancelled);

    let dl: DsarDownloadResponse = client
        .download_dsar_export("dsar-9")
        .expect("download dsar");
    assert_eq!(dl.bundle_sha256.as_deref(), Some("abc123"));
    assert_eq!(dl.bytes_size, Some(2048));

    let retried: ErasureConfirmResponse = client
        .retry_privacy_erasure("erase-9", Some("idem-retry-1"))
        .expect("retry erasure");
    assert_eq!(retried.status, PrivacyJobStatus::Completed);
    assert!(!retried.retryable);

    let released: ReleaseLegalHoldResponse = client
        .release_privacy_legal_hold("hold-7", Some("idem-rel-1"))
        .expect("release hold");
    assert!(!released.legal_hold.is_active());

    let gc: RunRetentionGcResponse = client
        .run_privacy_retention_gc(
            &RunRetentionGcRequest {
                batch_limit: Some(500),
            },
            Some("idem-gc-1"),
        )
        .expect("run retention gc");
    assert_eq!(gc.status, Some(PrivacyJobStatus::Completed));
    assert_eq!(gc.total_deleted_rows, 10);

    // Traversal fail-closed check
    assert!(client.cancel_dsar_export("../x", None).is_err());
    assert!(client.download_dsar_export("bad/id").is_err());

    let _ = handle.join();
}
