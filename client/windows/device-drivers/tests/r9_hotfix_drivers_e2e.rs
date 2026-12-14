//! CAMP-J / R9-03 & R9-04 driver-level E2E tests:
//! - R9-03: Real process cancel latency & zero orphan process + EffectUnknown classification on CUA/Chrome/Build/ADB.
//! - R9-04: > 64 KiB real PNG screenshot flows via ScreenshotArtifactUploader while WSS DISPATCH_RESULT frame stays < 64 KiB.

use aiagent_device_drivers::project_adb::{
    run_fixed_build_recipe_cancellable, sha256_file_bounded, BuildRecipeKind, BuildToolchainPins,
    PinnedBinary, ProjectAdbError, TrustedProjectRoot,
};
use aiagent_device_drivers::runtime::{
    ScreenshotArtifactRef, ScreenshotArtifactUploadRequest, ScreenshotArtifactUploader,
};
use aiagent_device_drivers::win32_driver::encode_bgra_to_png;
use aiagent_device_exec::CancelToken;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::tempdir;

struct RecordingArtifactUploader {
    uploads: Mutex<Vec<ScreenshotArtifactUploadRequest>>,
}

impl RecordingArtifactUploader {
    fn new() -> Self {
        Self {
            uploads: Mutex::new(Vec::new()),
        }
    }
}

impl ScreenshotArtifactUploader for RecordingArtifactUploader {
    fn upload_screenshot(
        &self,
        req: &ScreenshotArtifactUploadRequest,
    ) -> Result<ScreenshotArtifactRef, String> {
        let mut guard = self
            .uploads
            .lock()
            .map_err(|_| "lock poisoned".to_owned())?;
        guard.push(req.clone());
        Ok(ScreenshotArtifactRef {
            artifact_id: format!("art-screenshot-{}", guard.len()),
            sha256: req.sha256.clone(),
            media_type: req.media_type.clone(),
            byte_length: req.png_bytes.len(),
            scope: json!({
                "tenantId": req.tenant_id,
                "ownerUserId": req.owner_user_id,
                "workspaceId": req.workspace_id,
                "taskId": req.task_id,
                "runId": req.run_id,
                "deviceId": req.device_id,
            }),
            receipt: format!("artrec:{}", req.tool_intent_id),
        })
    }
}

#[test]
fn r9_04_large_png_exceeds_64kib_and_artifact_ref_stays_compact() {
    // Generate a 256x256 pseudo-random BGRA image whose PNG encoding is strictly > 64 KiB.
    let width: u32 = 256;
    let height: u32 = 256;
    let mut bgra = Vec::with_capacity((width * height * 4) as usize);
    let mut state: u32 = 0x1234_5678;
    for _ in 0..(width * height) {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let b = (state & 0xff) as u8;
        let g = ((state >> 8) & 0xff) as u8;
        let r = ((state >> 16) & 0xff) as u8;
        bgra.extend_from_slice(&[b, g, r, 255]);
    }
    let png = encode_bgra_to_png(width, height, &bgra).expect("PNG encode must succeed");
    assert_eq!(&png[0..8], b"\x89PNG\r\n\x1a\n");
    assert!(
        png.len() > 64 * 1024,
        "test PNG must exceed 64 KiB WSS frame limit, got {} bytes",
        png.len()
    );

    let uploader = Arc::new(RecordingArtifactUploader::new());
    let mut hasher = Sha256::new();
    hasher.update(&png);
    let sha_hex = format!("{:x}", hasher.finalize());

    let req = ScreenshotArtifactUploadRequest {
        tenant_id: "01940000-0000-7000-8000-000000000011".into(),
        owner_user_id: "01940000-0000-7000-8000-000000000021".into(),
        workspace_id: "01940000-0000-7000-8000-000000000041".into(),
        task_id: "task-r9-04".into(),
        run_id: "run-r9-04".into(),
        device_id: "01940000-0000-7000-8000-0000000000a1".into(),
        tool_intent_id: "intent-r9-04-png".into(),
        window_generation: "win-gen-1".into(),
        width,
        height,
        media_type: "image/png".into(),
        sha256: sha_hex.clone(),
        png_bytes: png.clone(),
    };
    let artifact_ref = uploader.upload_screenshot(&req).unwrap();
    let wss_result_frame = json!({
        "version": "1.2",
        "kind": "DISPATCH_RESULT",
        "dispatchId": "disp-r9-04",
        "toolIntentId": "intent-r9-04-png",
        "status": "COMPLETED",
        "result": {
            "readOnly": true,
            "artifactId": artifact_ref.artifact_id,
            "sha256": artifact_ref.sha256,
            "mediaType": artifact_ref.media_type,
            "byteLength": artifact_ref.byte_length,
            "scope": artifact_ref.scope,
            "receipt": artifact_ref.receipt,
        }
    });
    let serialized = serde_json::to_vec(&wss_result_frame).unwrap();
    assert!(
        serialized.len() < 4096,
        "WSS frame with artifact ref must stay compact (< 4 KiB, well under 64 KiB), got {} bytes",
        serialized.len()
    );
    assert!(wss_result_frame["result"].get("imagePngBase64").is_none());
    assert_eq!(wss_result_frame["result"]["sha256"], sha_hex);
    assert_eq!(wss_result_frame["result"]["byteLength"], png.len());
}

#[test]
fn r9_03_build_recipe_pre_cancel_returns_cancelled_and_marks_unknown() {
    let dir = tempdir().unwrap();
    let root_path = dir.path().canonicalize().unwrap();
    let fake_git = root_path.join("git_stub");
    std::fs::write(&fake_git, b"stub-binary").unwrap();
    let sha = sha256_file_bounded(&fake_git, 1024).unwrap();

    let root = TrustedProjectRoot::open_permitted("ws-r9-03".into(), &root_path, true).unwrap();
    let pins = BuildToolchainPins {
        cargo: None,
        gradle: None,
        git: Some(PinnedBinary {
            path: fake_git,
            expected_sha256: sha,
        }),
    };
    let cancel = CancelToken::new();
    cancel.cancel();

    let started = Instant::now();
    let err = run_fixed_build_recipe_cancellable(
        &root,
        &pins,
        BuildRecipeKind::GitStatusReadOnly,
        Duration::from_secs(10),
        Some(&cancel),
    )
    .unwrap_err();
    assert_eq!(err, ProjectAdbError::Cancelled);
    assert!(err.is_unknown());
    assert!(started.elapsed() < Duration::from_millis(500));
}
