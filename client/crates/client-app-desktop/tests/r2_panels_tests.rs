use client_app_desktop::{activity_panel, artifact_panel, observe_panel, workspace_links};

use activity_panel::{
    ActivityFilter, ActivityPanelState, ApprovalLifecycleState, ApprovalPanelItem, RunPanelItem,
    WatchPanelItem, render_activity_panel,
};
use artifact_panel::{
    ArtifactDownloadError, ArtifactDownloadPolicy, ArtifactPanelItem, ArtifactPanelState,
    ArtifactProjection, project_artifact_safely, render_artifact_panel, validate_download_intent,
};
use client_theme::ProtectedShellInvariants;
use client_transport::{
    ActivityBadgeCounts, ActivityItemDto, ObserveFrameDecoder, ObserveFrameMeta,
    ObserveStatusMessage,
};
use egui::RawInput;
use observe_panel::{
    ImageDecodeLimits, ObserveFreshness, ObservePanelError, ObservePanelState,
    TakeoverTrustedUiState, render_observe_panel,
};
use std::path::PathBuf;
use workspace_links::{WorkspaceDestination, WorkspaceLinksState, render_workspace_links_panel};

fn headless_input() -> RawInput {
    RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 800.0),
        )),
        ..Default::default()
    }
}

fn minimal_jpeg_with_dims(_width: u16, _height: u16) -> Vec<u8> {
    // Real valid minimal 2x2 baseline JPEG for strict image-crate decoding.
    vec![
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43, 0x00, 0x10, 0x0B, 0x0C, 0x0E, 0x0C,
        0x0A, 0x10, 0x0E, 0x0D, 0x0E, 0x12, 0x11, 0x10, 0x13, 0x18, 0x28, 0x1A, 0x18, 0x16, 0x16,
        0x18, 0x31, 0x23, 0x25, 0x1D, 0x28, 0x3A, 0x33, 0x3D, 0x3C, 0x39, 0x33, 0x38, 0x37, 0x40,
        0x48, 0x5C, 0x4E, 0x40, 0x44, 0x57, 0x45, 0x37, 0x38, 0x50, 0x6D, 0x51, 0x57, 0x5F, 0x62,
        0x67, 0x68, 0x67, 0x3E, 0x4D, 0x71, 0x79, 0x70, 0x64, 0x78, 0x5C, 0x65, 0x67, 0x63, 0xFF,
        0xDB, 0x00, 0x43, 0x01, 0x11, 0x12, 0x12, 0x18, 0x15, 0x18, 0x2F, 0x1A, 0x1A, 0x2F, 0x63,
        0x42, 0x38, 0x42, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63,
        0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63,
        0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63,
        0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0xFF, 0xC0, 0x00, 0x11, 0x08, 0x00, 0x02,
        0x00, 0x02, 0x03, 0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01, 0xFF, 0xC4, 0x00,
        0x1F, 0x00, 0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
        0xFF, 0xC4, 0x00, 0xB5, 0x10, 0x00, 0x02, 0x01, 0x03, 0x03, 0x02, 0x04, 0x03, 0x05, 0x05,
        0x04, 0x04, 0x00, 0x00, 0x01, 0x7D, 0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21,
        0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08,
        0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A,
        0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x53, 0x54, 0x55, 0x56,
        0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x73, 0x74, 0x75,
        0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x92, 0x93,
        0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9,
        0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6,
        0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
        0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7,
        0xF8, 0xF9, 0xFA, 0xFF, 0xC4, 0x00, 0x1F, 0x01, 0x00, 0x03, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0xFF, 0xC4, 0x00, 0xB5, 0x11, 0x00, 0x02, 0x01, 0x02,
        0x04, 0x04, 0x03, 0x04, 0x07, 0x05, 0x04, 0x04, 0x00, 0x01, 0x02, 0x77, 0x00, 0x01, 0x02,
        0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71, 0x13, 0x22,
        0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xA1, 0xB1, 0xC1, 0x09, 0x23, 0x33, 0x52, 0xF0, 0x15,
        0x62, 0x72, 0xD1, 0x0A, 0x16, 0x24, 0x34, 0xE1, 0x25, 0xF1, 0x17, 0x18, 0x19, 0x1A, 0x26,
        0x27, 0x28, 0x29, 0x2A, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47,
        0x48, 0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66,
        0x67, 0x68, 0x69, 0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x82, 0x83, 0x84,
        0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A,
        0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
        0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4,
        0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA,
        0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFF, 0xDA, 0x00, 0x0C, 0x03, 0x01,
        0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3F, 0x00, 0xE6, 0xA8, 0xA2, 0x8A, 0xE9, 0x39, 0xCF,
        0xFF, 0xD9,
    ]
}

fn png_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn minimal_png_with_dims(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::from(*b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(17);
    ihdr.extend_from_slice(b"IHDR");
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    let crc = png_crc32(&ihdr);
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(&ihdr);
    out.extend_from_slice(&crc.to_be_bytes());
    // Minimal IDAT chunk (header-only zlib magic so png::Decoder::read_info succeeds before decode)
    let idat: &[u8] = &[b'I', b'D', b'A', b'T', 0x78, 0x9C];
    out.extend_from_slice(&2u32.to_be_bytes());
    out.extend_from_slice(idat);
    out.extend_from_slice(&png_crc32(idat).to_be_bytes());
    // Minimal IEND chunk
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"IEND");
    out.extend_from_slice(&png_crc32(b"IEND").to_be_bytes());
    out
}

fn sample_frame_meta(task_seq: u64, privacy_blocked: bool, rev_epoch: u64) -> ObserveFrameMeta {
    ObserveFrameMeta {
        frame_type: "frame".to_string(),
        session_id: "sess-1".to_string(),
        subscription_id: "sub-1".to_string(),
        tab_id: Some("tab-1".to_string()),
        frame_seq: task_seq,
        captured_at: Some("2026-12-07T00:00:00Z".to_string()),
        width: 320,
        height: 180,
        mime_type: "image/jpeg".to_string(),
        session_generation: 1,
        page_generation: task_seq,
        privacy_state: Some(if privacy_blocked {
            "PRIVACY_BLOCKED".to_string()
        } else {
            "CLEAR".to_string()
        }),
        privacy_blocked,
        revocation_epoch: Some(rev_epoch),
        safe_origin: Some("https://example.com".to_string()),
    }
}

#[test]
fn activity_panel_renders_outcome_unknown_expired_timed_out_fail_closed_and_locks_retry() {
    let ctx = egui::Context::default();
    let invariants = ProtectedShellInvariants::builtin_default();

    let state = ActivityPanelState {
        filter: ActivityFilter::All,
        badge_counts: ActivityBadgeCounts {
            pending_approvals: 1,
            running_runs: 1,
            active_watches: 1,
        },
        feed: vec![ActivityItemDto {
            id: "act-1".to_string(),
            kind: "approval".to_string(),
            task_id: Some("task-9".to_string()),
            run_id: Some("run-9".to_string()),
            watch_id: None,
            tool_key: Some("browser.checkout".to_string()),
            title: "Submit payment".to_string(),
            status: "OUTCOME_UNKNOWN".to_string(),
            reconciliation_required: true,
            unknown_effect_count: 1,
            stale: false,
            timed_out: false,
            space_id: None,
            channel_id: None,
            chat_id: None,
            thread_id: None,
            created_at: None,
            updated_at: None,
        }],
        watches: vec![WatchPanelItem {
            watch_id: "w-1".to_string(),
            title: "CI Monitor".to_string(),
            status: "ACTIVE".to_string(),
            interval_seconds: Some(60),
            updated_at: None,
        }],
        runs: vec![RunPanelItem {
            run_id: "run-9".to_string(),
            task_id: Some("task-9".to_string()),
            title: "Checkout Run".to_string(),
            state: "UNKNOWN".to_string(),
            reconciliation_required: true,
            unknown_effect_count: 1,
        }],
        approvals: vec![
            ApprovalPanelItem {
                approval_id: "appr-unknown".to_string(),
                task_id: Some("task-9".to_string()),
                tool_key: "browser.checkout".to_string(),
                title: "Submit payment".to_string(),
                summary: "Submit payment".to_string(),
                status: ApprovalLifecycleState::OutcomeUnknown,
                reconciliation_required: true,
                unknown_effect_count: 1,
                stale: false,
                timed_out: false,
                expires_at_ms: None,
                last_error: Some("network dropped during commit".to_string()),
            },
            ApprovalPanelItem {
                approval_id: "appr-expired".to_string(),
                task_id: Some("task-10".to_string()),
                tool_key: "shell.exec".to_string(),
                title: "Run migration".to_string(),
                summary: "Run migration".to_string(),
                status: ApprovalLifecycleState::Pending,
                reconciliation_required: false,
                unknown_effect_count: 0,
                stale: false,
                timed_out: false,
                expires_at_ms: Some(1_000),
                last_error: None,
            },
            ApprovalPanelItem {
                approval_id: "appr-timeout".to_string(),
                task_id: Some("task-11".to_string()),
                tool_key: "mail.send".to_string(),
                title: "Send report".to_string(),
                summary: "Send report".to_string(),
                status: ApprovalLifecycleState::TimedOut,
                reconciliation_required: false,
                unknown_effect_count: 0,
                stale: false,
                timed_out: true,
                expires_at_ms: None,
                last_error: Some("request timed out".to_string()),
            },
        ],
        now_ms: Some(2_000),
    };

    let mut telemetry = Default::default();
    let full = ctx.run_ui(headless_input(), |ui| {
        telemetry = render_activity_panel(ui, &state, &invariants);
    });
    assert!(!full.shapes.is_empty());
    full.drop_without_applying_deltas();

    assert!(state.has_retry_lock());
    assert!(telemetry.retry_lock_banner_shown);
    assert_eq!(telemetry.rendered_approval_count, 3);
    assert_eq!(telemetry.approve_buttons_enabled, 0);
    assert_eq!(telemetry.approve_buttons_locked, 3);
    assert!(telemetry.fail_closed_banner_count >= 4);
    assert_eq!(telemetry.rendered_watch_count, 1);
    assert_eq!(telemetry.rendered_run_count, 1);
    assert_eq!(telemetry.rendered_feed_count, 1);
}

#[test]
fn observe_panel_enforces_hard_off_and_wipes_texture_and_bytes_on_stale_privacy_minimized() {
    let ctx = egui::Context::default();
    let invariants = ProtectedShellInvariants::builtin_default();

    // 1. Default state must have production_hard_off = true and read_only = true
    let mut state = ObservePanelState::default();
    assert!(state.production_hard_off);
    assert!(state.is_read_only());
    state.bind_task_scope("task-42", 1);

    let meta1 = sample_frame_meta(1, false, 1);
    let jpeg1 = minimal_jpeg_with_dims(320, 180);
    let wire1 = ObserveFrameDecoder::encode_binary_frame(&meta1, &jpeg1).unwrap();

    // Rejected while production_hard_off == true
    let err = state
        .ingest_ws_binary_frame(&ctx, "task-42", &wire1)
        .unwrap_err();
    assert_eq!(err, ObservePanelError::ProductionHardOff);
    assert!(!state.has_texture());
    assert_eq!(state.frame_bytes_len(), 0);

    // Render with hard-off enabled
    let mut tel_hard_off = Default::default();
    let full0 = ctx.run_ui(headless_input(), |ui| {
        tel_hard_off = render_observe_panel(ui, &mut state, &invariants);
    });
    assert!(!full0.shapes.is_empty());
    assert!(tel_hard_off.hard_off_banner_shown);
    assert!(!tel_hard_off.texture_present);
    full0.drop_without_applying_deltas();

    // 2. Enable observation for task-42 and ingest valid JPEG frame
    state.production_hard_off = false;
    state
        .ingest_ws_binary_frame(&ctx, "task-42", &wire1)
        .unwrap();
    assert!(state.has_texture());
    assert!(state.has_color_image());
    assert_eq!(state.frame_bytes_len(), jpeg1.len());
    assert_eq!(state.freshness, ObserveFreshness::Live);

    // Task scope mismatch must be rejected
    let scope_err = state
        .ingest_ws_binary_frame(&ctx, "other-task", &wire1)
        .unwrap_err();
    assert_eq!(scope_err, ObservePanelError::TaskScopeMismatch);

    // 3. STALE -> immediate wipe of TextureHandle and bytes
    state.set_freshness(ObserveFreshness::Stale);
    assert!(!state.has_texture());
    assert!(!state.has_color_image());
    assert_eq!(state.frame_bytes_len(), 0);

    // Re-ingest live frame (seq 2), then PRIVACY_BLOCKED frame -> immediate wipe
    state.set_freshness(ObserveFreshness::Paused);
    let meta2 = sample_frame_meta(2, false, 1);
    let wire2 = ObserveFrameDecoder::encode_binary_frame(&meta2, &jpeg1).unwrap();
    state
        .ingest_ws_binary_frame(&ctx, "task-42", &wire2)
        .unwrap();
    assert!(state.has_texture());

    let meta_blocked = sample_frame_meta(3, true, 1);
    let wire_blocked = ObserveFrameDecoder::encode_binary_frame(&meta_blocked, &jpeg1).unwrap();
    let blocked_err = state
        .ingest_ws_binary_frame(&ctx, "task-42", &wire_blocked)
        .unwrap_err();
    assert!(matches!(blocked_err, ObservePanelError::Transport(_)));
    assert_eq!(state.freshness, ObserveFreshness::PrivacyBlocked);
    assert!(!state.has_texture());
    assert_eq!(state.frame_bytes_len(), 0);

    // 4. Re-ingest live frame (seq 4), then window minimized -> immediate wipe
    state.set_freshness(ObserveFreshness::Paused);
    let meta4 = sample_frame_meta(4, false, 1);
    let wire4 = ObserveFrameDecoder::encode_binary_frame(&meta4, &jpeg1).unwrap();
    state
        .ingest_ws_binary_frame(&ctx, "task-42", &wire4)
        .unwrap();
    assert!(state.has_texture());

    state.on_window_minimized(true);
    assert!(!state.has_texture());
    assert_eq!(state.frame_bytes_len(), 0);

    // 5. Restore window, re-ingest seq 5, then status REVOKED -> immediate wipe
    state.on_window_minimized(false);
    let meta5 = sample_frame_meta(5, false, 1);
    let wire5 = ObserveFrameDecoder::encode_binary_frame(&meta5, &jpeg1).unwrap();
    state
        .ingest_ws_binary_frame(&ctx, "task-42", &wire5)
        .unwrap();
    assert!(state.has_texture());

    state.on_status_message(&ObserveStatusMessage {
        message_type: "status".to_string(),
        session_id: "sess-1".to_string(),
        subscription_id: "sub-1".to_string(),
        state: "REVOKED".to_string(),
        reason: Some("session revoked".to_string()),
        tab_id: None,
        safe_origin: None,
        session_generation: 1,
        page_generation: 5,
        wipe_frame: true,
        timestamp: None,
    });
    assert!(!state.has_texture());
    assert_eq!(state.frame_bytes_len(), 0);

    // 6. Oversized image dimensions rejected before allocation
    state.set_freshness(ObserveFreshness::Paused);
    state.limits = ImageDecodeLimits {
        max_encoded_bytes: 1024 * 1024,
        max_width: 1920,
        max_height: 1080,
        max_pixels: 1920 * 1080,
    };
    let huge_png = minimal_png_with_dims(8192, 8192);
    let mut meta6 = sample_frame_meta(6, false, 1);
    meta6.mime_type = "image/png".to_string();
    let wire6 = ObserveFrameDecoder::encode_binary_frame(&meta6, &huge_png).unwrap();
    let dim_err = state
        .ingest_ws_binary_frame(&ctx, "task-42", &wire6)
        .unwrap_err();
    assert!(
        matches!(
            dim_err,
            ObservePanelError::InvalidImageDimensions {
                width: 8192,
                height: 8192
            }
        ),
        "unexpected error: {dim_err:?}"
    );

    // 7. Takeover trusted UI active wipes observation on render
    state.takeover = TakeoverTrustedUiState::Active {
        task_id: "task-42".to_string(),
        ticket_id: "tkt-1".to_string(),
        lease_id: "lease-1".to_string(),
        approval_id: "apr-1".to_string(),
        expires_at_ms: Some(99_999),
    };
    let mut tel_takeover = Default::default();
    let full1 = ctx.run_ui(headless_input(), |ui| {
        tel_takeover = render_observe_panel(ui, &mut state, &invariants);
    });
    assert!(!full1.shapes.is_empty());
    assert!(tel_takeover.takeover_banner_shown);
    assert!(!tel_takeover.texture_present);
    full1.drop_without_applying_deltas();
}

#[test]
fn artifact_panel_blocks_raw_html_execution_and_enforces_size_and_download_checks() {
    let ctx = egui::Context::default();
    let invariants = ProtectedShellInvariants::builtin_default();

    // 1. Raw HTML/JS must never be executed
    let raw_html = b"<html><body><script>alert('xss')</script><h1>Report</h1></body></html>";
    let html_proj = project_artifact_safely(
        "report.html",
        "text/html",
        raw_html,
        raw_html.len() as u64,
        1024 * 1024,
        None,
    );
    assert!(!html_proj.executes_raw_html_or_js());
    assert!(matches!(
        html_proj,
        ArtifactProjection::IsolatedHtmlNotice { .. }
    ));

    // 2. Oversized preview must return TooLarge
    let too_large = project_artifact_safely(
        "huge.txt",
        "text/plain",
        b"hello",
        20 * 1024 * 1024,
        10 * 1024 * 1024,
        None,
    );
    assert!(matches!(too_large, ArtifactProjection::TooLarge { .. }));

    // 3. Download policy checks: auth, size limit, user destination confirmation
    let html_item = ArtifactPanelItem {
        artifact_id: "art-html".to_string(),
        file_name: "report.html".to_string(),
        mime_type: "text/html".to_string(),
        byte_length: raw_html.len() as u64,
        sha256: Some("abc123".to_string()),
        projection: Some(html_proj),
    };

    let unauth_policy = ArtifactDownloadPolicy::default();
    assert!(matches!(
        validate_download_intent(&html_item, &unauth_policy, Some(PathBuf::from("out.html"))),
        Err(ArtifactDownloadError::Unauthorized(_))
    ));

    let small_limit_policy = ArtifactDownloadPolicy {
        max_download_bytes: 10,
        authorized: true,
        auth_denial_reason: None,
    };
    assert!(matches!(
        validate_download_intent(
            &html_item,
            &small_limit_policy,
            Some(PathBuf::from("out.html"))
        ),
        Err(ArtifactDownloadError::ExceedsMaxSize { .. })
    ));

    let valid_policy = ArtifactDownloadPolicy {
        max_download_bytes: 1024 * 1024,
        authorized: true,
        auth_denial_reason: None,
    };
    assert_eq!(
        validate_download_intent(&html_item, &valid_policy, None),
        Err(ArtifactDownloadError::DestinationConfirmationRequired)
    );
    let ok_intent = validate_download_intent(
        &html_item,
        &valid_policy,
        Some(PathBuf::from("C:/tmp/out.html")),
    )
    .unwrap();
    assert!(ok_intent.requires_user_save_dialog);

    // 4. Headless UI render check
    let state = ArtifactPanelState {
        artifacts: vec![html_item],
        selected_artifact_id: Some("art-html".to_string()),
        max_preview_bytes: 1024 * 1024,
        download_policy: valid_policy,
        pending_save_destination: Some(PathBuf::from("C:/tmp/out.html")),
        last_download_error: None,
        ..ArtifactPanelState::default()
    };
    let mut tel = Default::default();
    let full = ctx.run_ui(headless_input(), |ui| {
        tel = render_artifact_panel(ui, &state, &invariants);
    });
    assert!(!full.shapes.is_empty());
    assert!(tel.isolated_html_notice_shown);
    assert!(tel.download_button_enabled);
    assert_eq!(tel.rendered_artifact_count, 1);
    full.drop_without_applying_deltas();
}

#[test]
fn workspace_links_panel_renders_all_destinations_and_explicit_non_parity_exception() {
    let ctx = egui::Context::default();
    let invariants = ProtectedShellInvariants::builtin_default();

    let mut state = WorkspaceLinksState::default();
    state.set_trusted_server_url(Some("https://app.example.com"));
    state.active_destination = Some(WorkspaceDestination::Ntlint);

    let mut tel = Default::default();
    let full = ctx.run_ui(headless_input(), |ui| {
        tel = render_workspace_links_panel(ui, &state, &invariants);
    });
    assert!(!full.shapes.is_empty());
    assert_eq!(tel.rendered_destinations, 4);
    assert_eq!(tel.companion_notices_shown, 1);
    assert_eq!(
        state
            .rust_web_url("/?tab=console&sub=development")
            .as_deref(),
        Some("https://app.example.com/?tab=console&sub=development")
    );
    full.drop_without_applying_deltas();
}

#[test]
fn r2_panels_additional_contracts_and_lifecycle_transitions() {
    // ActivityPanelItem::from_activity_dto & ApprovalLifecycleState::from_status_str
    let dto = ActivityItemDto {
        id: "appr-dto-1".to_string(),
        kind: "approval".to_string(),
        task_id: Some("task-1".to_string()),
        run_id: None,
        watch_id: None,
        tool_key: Some("fs.write".to_string()),
        title: "Write config".to_string(),
        status: "PENDING".to_string(),
        reconciliation_required: false,
        unknown_effect_count: 0,
        stale: false,
        timed_out: false,
        space_id: None,
        channel_id: None,
        chat_id: None,
        thread_id: None,
        created_at: None,
        updated_at: None,
    };
    let item = ApprovalPanelItem::from_activity_dto(&dto).unwrap();
    assert_eq!(item.status, ApprovalLifecycleState::Pending);
    assert_eq!(
        ApprovalLifecycleState::from_status_str("OUTCOME_UNKNOWN", false, 0, false),
        ApprovalLifecycleState::OutcomeUnknown
    );

    // ObservePanelState visibility, backgrounding, revocation epoch, latest_meta
    let ctx = egui::Context::default();
    let mut obs = ObservePanelState::default();
    obs.production_hard_off = false;
    obs.bind_task_scope("task-99", 1);
    let meta = sample_frame_meta(1, false, 1);
    let jpeg = minimal_jpeg_with_dims(160, 120);
    let wire = ObserveFrameDecoder::encode_binary_frame(&meta, &jpeg).unwrap();
    obs.ingest_ws_binary_frame(&ctx, "task-99", &wire).unwrap();
    assert!(obs.latest_meta().is_some());

    obs.set_window_visibility(false);
    assert!(!obs.has_texture());
    assert_eq!(obs.frame_bytes_len(), 0);
    obs.set_window_visibility(true);

    let meta2 = sample_frame_meta(2, false, 1);
    let wire2 = ObserveFrameDecoder::encode_binary_frame(&meta2, &jpeg).unwrap();
    obs.ingest_ws_binary_frame(&ctx, "task-99", &wire2).unwrap();
    obs.on_app_backgrounded(true);
    assert!(!obs.has_texture());
    obs.on_app_backgrounded(false);

    let meta3 = sample_frame_meta(3, false, 1);
    let wire3 = ObserveFrameDecoder::encode_binary_frame(&meta3, &jpeg).unwrap();
    obs.ingest_ws_binary_frame(&ctx, "task-99", &wire3).unwrap();
    obs.on_revocation_epoch(2);
    assert_eq!(obs.freshness, ObserveFreshness::Revoked);
    assert!(!obs.has_texture());

    // WorkspaceDestination classic_web_exception_path & NativeStatusImplemented
    assert_eq!(
        WorkspaceDestination::Console.rust_web_path(),
        "/?tab=console&sub=tasks"
    );
    let mut ws = WorkspaceLinksState::default();
    ws.entries[0].parity_status = workspace_links::DestinationParityStatus::NativeStatusImplemented;
    let invariants = ProtectedShellInvariants::builtin_default();
    let full = ctx.run_ui(headless_input(), |ui| {
        let _ = render_workspace_links_panel(ui, &ws, &invariants);
    });
    full.drop_without_applying_deltas();
}
