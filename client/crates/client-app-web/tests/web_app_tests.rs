use client_app_web::browser_adapter::{
    AttachmentPickPolicy, BrowserAdapterError, BrowserCapabilities, BrowserImeAdapter,
    BrowserObserveAdapter, BrowserSseAction, BrowserSseAdapter, BrowserSupportDecision,
    DeepLinkTarget, FetchCredentialsMode, HttpMethod, ObjectUrlRegistry, PickedFileCandidate,
    STATIC_RECOVERY_PATH, build_same_origin_fetch_plan, evaluate_browser_support, parse_deep_link,
    prepare_clipboard_text, prepare_safe_download, validate_picked_files,
};
use client_app_web::browser_executor::{
    apply_activity_response, apply_approval_outcome_unknown, apply_auth_session_response,
    apply_channels_response, apply_chat_sse_event, apply_chats_response,
    apply_messages_page_response, apply_spaces_response, apply_studio_state_response,
    build_approval_decision_request, build_artifact_download_plan,
    build_attachment_upload_chunk_plan, build_attachment_upload_complete_request,
    build_attachment_upload_init_request, build_auth_session_get, build_auth_session_login,
    build_auth_session_logout, build_cancel_task_request, build_create_channel_request,
    build_create_chat_request, build_create_space_request, build_delete_chat_request,
    build_list_activity_request, build_list_channels_request, build_list_chats_request,
    build_list_messages_request, build_list_spaces_request, build_patch_chat_request,
    build_post_message_request, build_studio_state_request, split_attachment_chunks,
};
use client_app_web::cui_t18_guard::{
    CuiT18Policy, CuiT18Violation, MAX_BOOTSTRAP_GLUE_LINES, WasmSourceKind,
};
use client_app_web::dom_patch::DomPatchRegion;
use client_app_web::{
    ResponsiveViewport, WebAppController, WebThemePreset, classify_responsive_layout,
    render_markdown_to_safe_html,
};
use client_core::{
    Action, ActivityItem, ActivityItemKind, ApprovalItem, ApprovalStatus, ArtifactItem, AuthStatus,
    Capabilities, ChannelSummary, ObserveFreshness, PersonalChatSummary, PrimarySection,
    RightPanel, SpaceSummary,
};
use client_transport::{
    ActivityBadgeCounts as WireBadgeCounts, ActivityItemDto, ActivityResponseDto,
    ApprovalDecisionRequest, AuthSessionDto, ChannelDto, CreateChannelRequest,
    CreatePersonalChatRequest, CreateSpaceRequest, MessageDto, MessagePageDto, MessagePageInfoDto,
    MessagePageQuery, PersonalChatDto, SendMessageRequest, SpaceDto, SseFrame, SseParser,
    StudioPolicyDto, StudioReleaseDto, StudioStateDto, UpdatePersonalChatRequest, sha256_hex,
};
use client_view_model::{
    IME_PROCESS_KEY_CODE, LayoutFormFactor, SpaceRailOrientation, TRUSTED_SHELL_MIN_HEIGHT_PX,
    TRUSTED_SHELL_Z_INDEX,
};

fn build_valid_observe_binary_frame(
    session_id: &str,
    subscription_id: &str,
    frame_seq: u64,
    privacy_blocked: bool,
    payload: &[u8],
) -> Vec<u8> {
    let meta = serde_json::json!({
        "type": "frame",
        "sessionId": session_id,
        "subscriptionId": subscription_id,
        "tabId": "tab-1",
        "frameSeq": frame_seq,
        "capturedAt": "2026-12-08T12:00:00Z",
        "width": 1280,
        "height": 720,
        "mimeType": "image/jpeg",
        "sessionGeneration": 1,
        "pageGeneration": 1,
        "privacyBlocked": privacy_blocked,
        "safeOrigin": "https://example.com"
    });
    let meta_bytes = serde_json::to_vec(&meta).expect("serialize meta");
    let mut frame = Vec::with_capacity(4 + meta_bytes.len() + payload.len());
    frame.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(&meta_bytes);
    frame.extend_from_slice(payload);
    frame
}

fn populate_authenticated_test_workspace(ctrl: &mut WebAppController) {
    ctrl.set_authenticated_session(
        "alice",
        "acc-1",
        "ws-prod",
        Capabilities {
            can_send_messages: true,
            can_approve: true,
            can_manage_studio: true,
            can_observe_browser: true,
            can_takeover_browser: true,
            can_manage_devices: true,
            can_use_marketplace: true,
            can_use_ntlint: true,
            wasm_guest_enabled: true, // must be sanitized to false (CUI-T18)
        },
        Some("csrf-token-123"),
    );
    ctrl.state.navigation.spaces = vec![SpaceSummary {
        space_id: "dev".to_owned(),
        name: "Engineering".to_owned(),
        default_channel_id: Some("general".to_owned()),
        pinned: true,
        archived: false,
    }];
    ctrl.state.navigation.channels_by_space.insert(
        "dev".to_owned(),
        vec![ChannelSummary {
            channel_id: "general".to_owned(),
            space_id: "dev".to_owned(),
            name: "general".to_owned(),
            topic: None,
            unread_count: 0,
            pinned: true,
            archived: false,
        }],
    );
    ctrl.state.navigation.personal_chats = vec![PersonalChatSummary {
        chat_id: "chat-rust-wasm".to_owned(),
        channel_id: "ch-chat-rust-wasm".to_owned(),
        title: "Rust/WASM DOM architecture review".to_owned(),
        pinned: true,
        archived: false,
        updated_at: "2026-12-08T12:00:00Z".to_owned(),
    }];
    ctrl.state.activity.feed = vec![ActivityItem {
        id: "act-1".to_owned(),
        kind: ActivityItemKind::Run,
        title: "Verify Spaces V8 release bundle".to_owned(),
        status: "running".to_owned(),
        created_at: "2026-12-08T12:15:00Z".to_owned(),
        task_id: Some("task-101".to_owned()),
        channel_id: Some("general".to_owned()),
    }];
    ctrl.state.activity.artifacts.insert(
        "art-1".to_owned(),
        ArtifactItem {
            artifact_id: "art-1".to_owned(),
            file_name: "release-report.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            byte_length: 1024,
            download_state: client_core::ArtifactDownloadState::Idle,
            preview_state: client_core::ArtifactPreviewState::NotLoaded,
        },
    );
}

#[test]
fn production_startup_has_zero_sample_data_and_shows_explicit_login_view() {
    let mut ctrl = WebAppController::new();

    // Production startup MUST have zero sample data and Unauthenticated status
    assert_eq!(ctrl.state.session.status, AuthStatus::Unauthenticated);
    assert!(!ctrl.state.session.is_authenticated());
    assert!(ctrl.state.navigation.spaces.is_empty());
    assert!(ctrl.state.navigation.channels_by_space.is_empty());
    assert!(ctrl.state.navigation.personal_chats.is_empty());
    assert!(ctrl.state.chat.messages.is_empty());
    assert!(ctrl.state.activity.feed.is_empty());
    assert!(ctrl.state.activity.artifacts.is_empty());
    assert!(ctrl.active_workspace_label.is_empty());
    assert!(!ctrl.state.studio.wasm_enabled);
    assert!(ctrl.state.browser_observe.production_hard_off);

    // Explicit login view #v8-login-view visible, shell hidden
    let html = ctrl.render_app_shell_html();
    assert!(html.contains("id=\"v8-login-view\""));
    assert!(html.contains("id=\"v8-login-form\""));
    assert!(html.contains("id=\"v8-login-token\""));
    assert!(html.contains("data-auth-state=\"unauthenticated\""));
    assert!(html.contains("id=\"v8-shell-view\" class=\"v8-shell-view\" hidden"));
    ctrl.cui_t18
        .audit_strict_csp_html(&html)
        .expect("unauthenticated login HTML must satisfy strict CSP");

    // Login transitions to authenticated shell; logout purges all scoped state back to login
    populate_authenticated_test_workspace(&mut ctrl);
    let authed_html = ctrl.render_app_shell_html();
    assert!(authed_html.contains("data-auth-state=\"authenticated\""));
    assert!(
        authed_html.contains(
            "id=\"v8-login-view\" class=\"v8-login-view\" aria-label=\"ログイン\" hidden"
        )
    );
    ctrl.cui_t18
        .audit_strict_csp_html(&authed_html)
        .expect("authenticated shell HTML must satisfy strict CSP");

    let _ = ctrl.dispatch(Action::LogoutAndPurge { reason: None });
    assert_eq!(ctrl.state.session.status, AuthStatus::Unauthenticated);
    assert!(ctrl.state.navigation.spaces.is_empty());
    assert!(ctrl.state.navigation.personal_chats.is_empty());
    assert!(ctrl.state.chat.messages.is_empty());
    assert!(ctrl.state.activity.feed.is_empty());
    assert!(ctrl.state.activity.artifacts.is_empty());
}

#[test]
fn incremental_dom_patch_preserves_composer_focus_ime_and_binds_listeners_once() {
    let mut ctrl = WebAppController::new();

    // Skeleton mount + single delegated listener registration
    let skeleton = ctrl.render_initial_skeleton_html();
    ctrl.cui_t18
        .audit_strict_csp_html(&skeleton)
        .expect("skeleton HTML must pass strict CSP (zero inline style/script/on*)");
    assert!(skeleton.contains("id=\"v8-composer\""));
    assert!(skeleton.contains("id=\"v8-input\""));
    assert!(skeleton.contains("id=\"v8-space-list\""));
    assert!(skeleton.contains("id=\"v8-channel-list\""));
    assert!(skeleton.contains("id=\"v8-message-list\""));
    assert!(skeleton.contains("id=\"v8-status-bar\""));
    assert!(skeleton.contains("id=\"v8-activity-list\""));

    ctrl.dom_patches.mark_skeleton_mounted();
    assert!(ctrl.event_registry.bind_once());
    // Calling bind_once repeatedly never re-registers listeners
    assert!(!ctrl.event_registry.bind_once());
    assert!(!ctrl.event_registry.bind_once());
    assert_eq!(ctrl.event_registry.bind_invocations(), 1);
    assert_eq!(ctrl.event_registry.closure_forget_count(), 0);
    assert_eq!(ctrl.dom_patches.total_root_rebuilds(), 1);

    // First patch populates initial regions
    let initial_patch = ctrl.compute_incremental_patch();
    assert!(!initial_patch.is_empty());

    // No-op re-evaluation emits zero diffs
    let noop_patch = ctrl.compute_incremental_patch();
    assert!(noop_patch.is_empty());

    // Begin Japanese IME composition in composer
    ctrl.ime.on_composition_start();
    ctrl.ime.on_composition_update("へんかんちゅう");
    assert!(ctrl.ime.guard.is_composing);

    // Update activity feed -> ONLY ActivityList changes; SpaceList, MessageList, composer untouched
    ctrl.state.activity.feed.push(ActivityItem {
        id: "act-live-1".to_owned(),
        kind: ActivityItemKind::Run,
        title: "Live background task".to_owned(),
        status: "running".to_owned(),
        created_at: "2026-12-08T15:00:00Z".to_owned(),
        task_id: Some("task-live-1".to_owned()),
        channel_id: None,
    });
    let diff = ctrl.compute_incremental_patch();
    assert!(diff.touches_region(DomPatchRegion::ActivityList));
    assert!(!diff.touches_region(DomPatchRegion::SpaceList));
    assert!(!diff.touches_region(DomPatchRegion::ChannelList));
    assert!(!diff.touches_region(DomPatchRegion::MessageList));
    // Verify no patch targets composer/input and IME state remains intact
    for (region, _) in &diff.changed_regions {
        assert_ne!(region.element_id(), "v8-composer");
        assert_ne!(region.element_id(), "v8-input");
    }
    assert!(ctrl.ime.guard.is_composing);
    assert_eq!(ctrl.ime.preedit_text, "へんかんちゅう");
    assert_eq!(ctrl.dom_patches.total_root_rebuilds(), 1);
    assert_eq!(ctrl.event_registry.bind_invocations(), 1);
}

#[test]
fn v8_dom_projection_covers_all_sections_trusted_shell_and_aria() {
    let mut ctrl = WebAppController::new();
    populate_authenticated_test_workspace(&mut ctrl);

    assert!(!ctrl.state.session.capabilities.wasm_guest_enabled);
    assert!(!ctrl.state.studio.wasm_enabled);

    // Home + Trusted Shell + LeftVertical Rail + History overlay
    let home_html = ctrl.render_app_shell_html();
    assert!(home_html.contains("role=\"banner\""));
    assert!(home_html.contains(&format!("data-z-index=\"{TRUSTED_SHELL_Z_INDEX}\"")));
    assert!(home_html.contains(&format!(
        "data-min-height=\"{}\"",
        TRUSTED_SHELL_MIN_HEIGHT_PX as u32
    )));
    assert!(!home_html.contains("id=\"btn-emergency-stop\""));
    assert!(home_html.contains("data-orientation=\"left-vertical\""));
    assert!(home_html.contains("id=\"v8-history-overlay\""));
    assert!(home_html.contains("role=\"log\" aria-live=\"polite\""));
    ctrl.cui_t18
        .audit_strict_csp_html(&home_html)
        .expect("home DOM must pass strict CSP & CUI-T18 audit");

    // History flyout toggle
    let _ = ctrl.dispatch(Action::HistoryTapToggle);
    assert!(ctrl.state.navigation.history_overlay.is_open);
    let history_html = ctrl.render_history_overlay_html();
    assert!(history_html.contains("aria-hidden=\"false\""));
    assert!(history_html.contains("Rust/WASM DOM architecture review"));

    // Spaces + Channels + Artifacts right panel
    let _ = ctrl.dispatch(Action::SelectSpace {
        space_id: "dev".to_owned(),
    });
    let _ = ctrl.dispatch(Action::OpenRightPanel {
        panel: RightPanel::Artifacts {
            scope_kind: "channel".to_owned(),
            scope_id: "general".to_owned(),
        },
    });
    let space_html = ctrl.render_app_shell_html();
    assert!(space_html.contains("id=\"v8-title\"") && space_html.contains("general"));
    assert!(space_html.contains("release-report.txt"));
    assert!(space_html.contains("role=\"tablist\""));
    assert!(space_html.contains("role=\"tabpanel\""));
    ctrl.cui_t18
        .audit_strict_csp_html(&space_html)
        .expect("space DOM must pass strict CSP & CUI-T18 audit");

    // Activity
    let _ = ctrl.dispatch(Action::OpenSection {
        section: PrimarySection::Activity,
    });
    let activity_html = ctrl.render_app_shell_html();
    assert!(activity_html.contains("id=\"v8-activity\""));
    assert!(activity_html.contains("Verify Spaces V8 release bundle"));

    // Studio (Tier 1 only, wasm_enabled = false)
    let _ = ctrl.dispatch(Action::OpenSection {
        section: PrimarySection::Studio,
    });
    let studio_html = ctrl.render_app_shell_html();
    assert!(studio_html.contains("id=\"v8-studio\""));
    assert!(studio_html.contains("data-wasm-enabled=\"false\""));

    // Workspace Console
    let _ = ctrl.dispatch(Action::OpenSection {
        section: PrimarySection::Console,
    });
    let workspace_html = ctrl.render_app_shell_html();
    assert!(workspace_html.contains("id=\"v8-workspace\""));
    assert!(workspace_html.contains("ws-prod"));

    // Observe right panel
    let _ = ctrl.dispatch(Action::OpenRightPanel {
        panel: RightPanel::BrowserObserve {
            session_id: "obs-1".to_owned(),
            task_id: "task-1".to_owned(),
        },
    });
    let obs_html = ctrl.render_right_panel_html();
    assert!(obs_html.contains("id=\"v8-observe-panel\""));
    assert!(obs_html.contains("data-status=\"HARD_OFF\""));
}

#[test]
fn virtualized_10k_messages_renders_bounded_slice_and_updates_on_scroll() {
    let mut ctrl = WebAppController::new();
    populate_authenticated_test_workspace(&mut ctrl);
    let _ = ctrl.dispatch(Action::SelectSpace {
        space_id: "dev".to_owned(),
    });
    ctrl.seed_synthetic_10k_messages("general");
    assert_eq!(ctrl.state.chat.messages.len(), 10_000);

    let top_window = ctrl.compute_feed_window(0.0, 720.0, 760.0, 3);
    assert_eq!(top_window.start_index, 0);
    assert!(top_window.end_index < 60, "visible slice must stay small");
    assert!(top_window.bottom_spacer > 100_000.0);

    let top_html = ctrl.render_feed_slice_html(0.0, 720.0, 760.0, 3);
    let rendered_articles_top = top_html.matches("<article class=\"v8-msg\"").count();
    assert_eq!(
        rendered_articles_top,
        top_window.end_index - top_window.start_index
    );
    assert!(rendered_articles_top < 60);
    ctrl.cui_t18
        .audit_strict_csp_html(&top_html)
        .expect("virtualized feed HTML must pass strict CSP (no inline style)");

    let mid_scroll = top_window.total_height * 0.5;
    let mid_window = ctrl.compute_feed_window(mid_scroll, 720.0, 760.0, 3);
    assert!(mid_window.start_index > 4_000);
    assert!(mid_window.end_index < 6_000);
    assert!(mid_window.top_spacer > 100_000.0);
    assert!(mid_window.bottom_spacer > 100_000.0);

    let mid_html = ctrl.render_feed_slice_html(mid_scroll, 720.0, 760.0, 3);
    let rendered_articles_mid = mid_html.matches("<article class=\"v8-msg\"").count();
    assert!(rendered_articles_mid > 0 && rendered_articles_mid < 60);
    ctrl.cui_t18
        .audit_strict_csp_html(&mid_html)
        .expect("virtualized feed HTML must be strict-CSP & injection-free");
}

#[test]
fn theme_switching_supports_dark_light_and_warm_light_with_css_vars() {
    let mut ctrl = WebAppController::new();
    assert_eq!(ctrl.theme_preset, WebThemePreset::Dark);
    let dark_css = ctrl.theme_css_root_block();
    assert!(dark_css.contains("color-scheme: dark;"));
    assert!(dark_css.contains("#25262c"));

    ctrl.set_theme(WebThemePreset::Light);
    let light_css = ctrl.theme_css_root_block();
    assert!(light_css.contains("color-scheme: light;"));
    assert!(light_css.contains("#fafafa"));

    ctrl.set_theme(WebThemePreset::WarmLight);
    let warm_css = ctrl.theme_css_root_block();
    assert!(warm_css.contains("color-scheme: light;"));
    assert!(warm_css.contains("#fbf8f3"));
    assert_eq!(ctrl.state.active_theme.id, "builtin.warm-light");

    assert_eq!(ctrl.cycle_theme(), WebThemePreset::Dark);
    assert_eq!(
        WebThemePreset::from_id("warm-light"),
        Some(WebThemePreset::WarmLight)
    );
}

#[test]
fn japanese_ime_composition_and_safari_grace_window_guard_enter_submit() {
    let mut ime = BrowserImeAdapter::default();

    ime.on_composition_start();
    ime.on_composition_update("にほんご");
    assert_eq!(ime.preedit_text, "にほんご");
    assert!(!ime.should_submit_on_enter(false, 13, false, 1_000));
    assert!(!ime.should_submit_on_enter(true, 13, false, 1_000));

    ime.on_composition_end("日本語", 1_000);
    assert!(!ime.should_submit_on_enter(false, 13, false, 1_020));
    assert!(!ime.should_submit_on_enter(false, 13, false, 1_050));

    assert!(!ime.should_submit_on_enter(false, IME_PROCESS_KEY_CODE, false, 2_000));
    assert!(!ime.should_submit_on_enter(false, 13, true, 2_000));
    assert!(ime.should_submit_on_enter(false, 13, false, 1_051));

    let mut ctrl = WebAppController::new();
    populate_authenticated_test_workspace(&mut ctrl);
    let _ = ctrl.dispatch(Action::SelectSpace {
        space_id: "dev".to_owned(),
    });
    ctrl.ime.on_composition_start();
    assert!(!ctrl.handle_composer_enter("こんにちは", true, 13, false, 5_000));
    ctrl.ime.on_composition_end("こんにちは", 5_000);
    assert!(!ctrl.handle_composer_enter("こんにちは", false, 13, false, 5_030));
    assert!(ctrl.handle_composer_enter("こんにちは", false, 13, false, 5_100));
    assert_eq!(ctrl.state.chat.messages.len(), 1);
    assert_eq!(ctrl.state.chat.messages[0].content, "こんにちは");
}

#[test]
fn cui_t18_negative_tests_reject_dynamic_wasm_eval_inline_style_and_script_injection() {
    let trusted_bytes = b"\0asm\x01\x00\x00\x00";
    let expected_hash = sha256_hex(trusted_bytes);
    let policy = CuiT18Policy::default().with_expected_sha256(&expected_hash);

    policy
        .verify_wasm_load(
            &WasmSourceKind::StaticTrustedUrl {
                path: "/app/pkg/client_app_web_bg.wasm".to_owned(),
            },
            Some(&expected_hash),
        )
        .expect("static trusted app WASM must be allowed");

    let err = policy
        .reject_runtime_guest_wasm_bytes(trusted_bytes)
        .expect_err("dynamic guest WASM bytes must be rejected");
    assert!(matches!(
        err,
        CuiT18Violation::DynamicGuestWasmForbidden { .. }
    ));

    let err = policy
        .verify_wasm_load(
            &WasmSourceKind::RuntimeGeneratedBytes { byte_len: 1024 },
            None,
        )
        .expect_err("runtime WASM source must be rejected");
    assert!(matches!(
        err,
        CuiT18Violation::DynamicGuestWasmForbidden { .. }
    ));

    let err = policy
        .verify_wasm_load(
            &WasmSourceKind::DynamicObjectUrl {
                url: "blob:https://app.example.com/1234".to_owned(),
            },
            None,
        )
        .expect_err("blob WASM URL must be rejected");
    assert!(matches!(
        err,
        CuiT18Violation::DynamicGuestWasmForbidden { .. }
    ));

    let err = policy
        .verify_wasm_load(
            &WasmSourceKind::StaticTrustedUrl {
                path: "https://evil.example.com/guest.wasm".to_owned(),
            },
            Some(&expected_hash),
        )
        .expect_err("remote WASM URL must be rejected");
    assert!(matches!(err, CuiT18Violation::UntrustedWasmSource { .. }));

    let err = policy
        .verify_wasm_load(
            &WasmSourceKind::StaticTrustedUrl {
                path: "/app/pkg/client_app_web_bg.wasm".to_owned(),
            },
            Some("deadbeef"),
        )
        .expect_err("digest mismatch must be rejected");
    assert!(matches!(err, CuiT18Violation::WasmDigestMismatch { .. }));

    for bad_js in [
        "const x = eval('1+1');",
        "const f = new Function('return 1');",
        "WebAssembly.compile(bytes);",
        "WebAssembly.instantiate(bytes);",
        "setTimeout('alert(1)', 10);",
        "import('data:text/javascript,alert(1)');",
    ] {
        let err = policy
            .audit_js_glue_source(bad_js, Some(MAX_BOOTSTRAP_GLUE_LINES))
            .expect_err("forbidden JS dynamic evaluation must be rejected");
        assert!(matches!(
            err,
            CuiT18Violation::DynamicCodeEvaluationForbidden { .. }
        ));
    }

    assert!(matches!(
        policy.audit_dom_fragment("<div><script>alert(1)</script></div>"),
        Err(CuiT18Violation::ScriptInjectionDetected { .. })
    ));
    assert!(matches!(
        policy.audit_dom_fragment("<a href=\"javascript:alert(1)\">click</a>"),
        Err(CuiT18Violation::ScriptInjectionDetected { .. })
    ));
    assert!(matches!(
        policy.audit_dom_fragment("<img src=\"x\" onerror=\"alert(1)\" />"),
        Err(CuiT18Violation::InlineEventHandlerDetected { .. })
    ));
    assert!(matches!(
        policy.audit_strict_csp_html("<div style=\"color:red\">bad</div>"),
        Err(CuiT18Violation::InlineStyleAttributeDetected)
    ));

    let safe_md = render_markdown_to_safe_html(
        "[click](javascript:alert(1)) <script>alert(2)</script> **bold**",
    );
    policy
        .audit_strict_csp_html(&safe_md)
        .expect("rendered markdown must pass strict CSP");
    assert!(safe_md.contains("<strong>bold</strong>"));

    let bad_caps = Capabilities {
        wasm_guest_enabled: true,
        ..Capabilities::none()
    };
    assert!(matches!(
        policy.verify_capabilities(&bad_caps),
        Err(CuiT18Violation::CapabilityEscalationAttempt { .. })
    ));
    assert!(matches!(
        policy.verify_studio_package_kind("mcp-html"),
        Err(CuiT18Violation::UntrustedPackageKind { .. })
    ));
    assert!(matches!(
        policy.verify_studio_package_kind("wasm"),
        Err(CuiT18Violation::UntrustedPackageKind { .. })
    ));
    policy
        .verify_studio_package_kind("client-theme")
        .expect("Tier 1 client-theme must be allowed");

    let bootstrap_src = include_str!("../web-shell/bootstrap.mjs");
    assert!(
        bootstrap_src.lines().count() <= MAX_BOOTSTRAP_GLUE_LINES,
        "bootstrap.mjs must be <= 120 lines"
    );
    policy
        .audit_js_glue_source(bootstrap_src, Some(MAX_BOOTSTRAP_GLUE_LINES))
        .expect("web-shell/bootstrap.mjs must pass CUI-T18 audit");
}

#[test]
fn browser_capability_fallback_routes_unsupported_browsers_to_static_recovery() {
    let full = BrowserCapabilities::modern_supported();
    assert_eq!(
        evaluate_browser_support(&full),
        BrowserSupportDecision::Supported
    );

    let no_wasm = BrowserCapabilities {
        web_assembly: false,
        ..full
    };
    assert_eq!(
        evaluate_browser_support(&no_wasm),
        BrowserSupportDecision::FallbackToStaticRecovery {
            missing_features: vec!["WebAssembly".to_owned()],
            fallback_path: STATIC_RECOVERY_PATH.to_owned(),
        }
    );

    let legacy = BrowserCapabilities {
        web_assembly: false,
        es_modules: false,
        readable_stream: false,
        fetch_api: false,
        web_socket: false,
    };
    match evaluate_browser_support(&legacy) {
        BrowserSupportDecision::FallbackToStaticRecovery {
            missing_features,
            fallback_path,
        } => {
            assert_eq!(fallback_path, "/recovery");
            assert_eq!(missing_features.len(), 4);
        }
        BrowserSupportDecision::Supported => panic!("legacy browser must fall back to /"),
    }
}

#[test]
fn responsive_breakpoints_360_390_768_844_1440_enforce_left_vertical_rail() {
    let l360 = classify_responsive_layout(
        ResponsiveViewport {
            width_px: 360,
            height_px: 800,
        },
        true,
        true,
    );
    assert_eq!(l360.form_factor, LayoutFormFactor::Mobile);
    assert_eq!(
        l360.space_rail_orientation,
        SpaceRailOrientation::LeftVertical
    );
    assert!(l360.channel_drawer_mode);
    assert!(!l360.show_inline_channel_sidebar);
    assert!(l360.mobile_nav.channel_drawer_open);
    assert!(l360.right_panel_sheet_mode);

    let l390 = classify_responsive_layout(
        ResponsiveViewport {
            width_px: 390,
            height_px: 844,
        },
        false,
        false,
    );
    assert_eq!(l390.form_factor, LayoutFormFactor::Mobile);
    assert_eq!(
        l390.space_rail_orientation,
        SpaceRailOrientation::LeftVertical
    );
    assert!(l390.channel_drawer_mode);
    assert!(!l390.mobile_nav.channel_drawer_open);

    let l768 = classify_responsive_layout(
        ResponsiveViewport {
            width_px: 768,
            height_px: 1024,
        },
        true,
        false,
    );
    assert_eq!(l768.form_factor, LayoutFormFactor::Tablet);
    assert_eq!(
        l768.space_rail_orientation,
        SpaceRailOrientation::LeftVertical
    );
    assert!(l768.channel_drawer_mode);
    assert!(!l768.show_inline_channel_sidebar);

    let l844 = classify_responsive_layout(
        ResponsiveViewport {
            width_px: 844,
            height_px: 390,
        },
        false,
        true,
    );
    assert_eq!(l844.form_factor, LayoutFormFactor::Tablet);
    assert_eq!(
        l844.space_rail_orientation,
        SpaceRailOrientation::LeftVertical
    );
    assert!(l844.right_panel_sheet_mode);

    let l1440 = classify_responsive_layout(
        ResponsiveViewport {
            width_px: 1440,
            height_px: 900,
        },
        false,
        true,
    );
    assert_eq!(l1440.form_factor, LayoutFormFactor::Desktop);
    assert_eq!(
        l1440.space_rail_orientation,
        SpaceRailOrientation::LeftVertical
    );
    assert!(l1440.show_inline_channel_sidebar);
    assert!(!l1440.channel_drawer_mode);
    assert!(!l1440.right_panel_sheet_mode);
}

#[test]
fn observe_fail_closed_hard_off_wss_policy_and_immediate_wipe() {
    let mut ctrl = WebAppController::new();
    let caps = Capabilities {
        can_observe_browser: true,
        ..Capabilities::none()
    };

    assert!(ctrl.state.browser_observe.production_hard_off);
    assert_eq!(
        BrowserObserveAdapter::build_connect_plan(
            "wss://app.example.com/v1/observe/ws",
            "ticket-abc123",
            &ctrl.state.browser_observe,
            &caps,
        )
        .unwrap_err(),
        BrowserAdapterError::ObserveHardOff
    );

    ctrl.state.browser_observe.production_hard_off = false;
    ctrl.state.browser_observe.bind_scope(
        "task-1".to_owned(),
        "sess-1".to_owned(),
        "sub-1".to_owned(),
        1,
    );

    assert!(matches!(
        BrowserObserveAdapter::build_connect_plan(
            "ws://app.example.com/v1/observe/ws",
            "ticket-abc123",
            &ctrl.state.browser_observe,
            &caps,
        ),
        Err(BrowserAdapterError::ObserveProtocol(_))
    ));
    assert!(matches!(
        BrowserObserveAdapter::build_connect_plan(
            "wss://app.example.com/v1/observe/ws?ticket=secret",
            "ticket-abc123",
            &ctrl.state.browser_observe,
            &caps,
        ),
        Err(BrowserAdapterError::ObserveProtocol(_))
    ));

    let plan = BrowserObserveAdapter::build_connect_plan(
        "wss://app.example.com/v1/observe/ws",
        "ticket-abc123",
        &ctrl.state.browser_observe,
        &caps,
    )
    .expect("valid wss observe plan");
    assert!(
        plan.subprotocol
            .header_value()
            .contains("aiagent-observe-v1")
    );
    assert!(format!("{plan:?}").contains("<REDACTED>"));

    let raw = build_valid_observe_binary_frame(
        "sess-1",
        "sub-1",
        1,
        false,
        &[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9],
    );
    BrowserObserveAdapter::decode_and_ingest_binary_frame(
        &mut ctrl.state.browser_observe,
        "task-1",
        1,
        &raw,
    )
    .expect("ingest valid frame");
    assert!(ctrl.state.browser_observe.has_frame());

    ctrl.handle_visibility_change(false);
    assert!(!ctrl.state.browser_observe.has_frame());
    assert!(ctrl.state.browser_observe.frame_bytes().is_empty());

    ctrl.handle_visibility_change(true);
    for status in ["STALE", "PRIVACY_BLOCKED", "REVOKED"] {
        let raw_next = build_valid_observe_binary_frame(
            "sess-1",
            "sub-1",
            2,
            false,
            &[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0xff, 0xd9],
        );
        ctrl.state
            .browser_observe
            .set_freshness(ObserveFreshness::Live);
        BrowserObserveAdapter::decode_and_ingest_binary_frame(
            &mut ctrl.state.browser_observe,
            "task-1",
            1,
            &raw_next,
        )
        .expect("re-ingest frame");
        assert!(ctrl.state.browser_observe.has_frame());

        let freshness = ctrl.handle_observe_status(status);
        assert!(freshness.requires_immediate_wipe());
        assert!(!ctrl.state.browser_observe.has_frame());
        assert!(ctrl.state.browser_observe.frame_bytes().is_empty());
    }
}

#[test]
fn same_origin_csrf_and_sse_last_event_id_410_full_resync() {
    let origin = "https://spaces.example.com";

    let get_plan = build_same_origin_fetch_plan(origin, "/v1/ui/spaces", HttpMethod::Get, None)
        .expect("same-origin GET allowed");
    assert_eq!(get_plan.credentials, FetchCredentialsMode::SameOrigin);
    assert_eq!(get_plan.url, "https://spaces.example.com/v1/ui/spaces");
    assert!(!get_plan.headers.contains_key("X-CSRF-Token"));

    assert_eq!(
        build_same_origin_fetch_plan(origin, "/v1/ui/messages", HttpMethod::Post, None)
            .unwrap_err(),
        BrowserAdapterError::MissingCsrfToken
    );
    let post_plan = build_same_origin_fetch_plan(
        origin,
        "/v1/ui/messages",
        HttpMethod::Post,
        Some("csrf-secret-xyz"),
    )
    .expect("same-origin POST with CSRF allowed");
    assert_eq!(
        post_plan.headers.get("X-CSRF-Token").map(String::as_str),
        Some("csrf-secret-xyz")
    );

    assert!(matches!(
        build_same_origin_fetch_plan(
            origin,
            "https://evil.example.com/v1/ui/messages",
            HttpMethod::Post,
            Some("csrf"),
        ),
        Err(BrowserAdapterError::CrossOriginForbidden { .. })
    ));
    assert!(matches!(
        build_same_origin_fetch_plan(origin, "//evil.example.com/api", HttpMethod::Get, None),
        Err(BrowserAdapterError::CrossOriginForbidden { .. })
    ));

    let mut sse = BrowserSseAdapter::default();
    let frame = SseFrame {
        id: Some("evt-42".to_owned()),
        event: Some("run.state".to_owned()),
        data: r#"{"runId":"run-1","state":"running"}"#.to_owned(),
        retry_ms: None,
    };
    let _ = sse.on_frame(&frame, 10_000).expect("parse SSE frame");
    let stream_plan = sse
        .build_stream_request(origin, "general")
        .expect("build SSE stream request");
    assert_eq!(
        stream_plan.headers.get("Last-Event-ID").map(String::as_str),
        Some("evt-42")
    );

    assert_eq!(
        sse.on_http_status(410, 7),
        BrowserSseAction::FullResyncRequired
    );
    assert!(sse.state.last_event_id().is_none());
}

#[test]
fn live_api_request_builders_and_dto_reducers_cover_all_endpoints() {
    let origin = "https://spaces.example.com";
    let csrf = Some("csrf-live-999");

    // Auth session GET/POST/DELETE
    assert_eq!(
        build_auth_session_get(origin).unwrap().plan.url,
        "https://spaces.example.com/v1/auth/session"
    );
    let login_req = build_auth_session_login(origin, "tok-abc", Some(3600), None).unwrap();
    assert_eq!(login_req.plan.method, HttpMethod::Post);
    assert!(login_req.body_json.as_deref().unwrap().contains("tok-abc"));
    assert_eq!(
        build_auth_session_logout(origin, None).unwrap_err(),
        BrowserAdapterError::MissingCsrfToken
    );
    assert_eq!(
        build_auth_session_logout(origin, csrf).unwrap().plan.method,
        HttpMethod::Delete
    );

    // Chats / Spaces / Channels / Messages / Activity / Studio / Cancel / 3-step Upload / Artifact
    assert_eq!(
        build_list_chats_request(origin).unwrap().plan.url,
        "https://spaces.example.com/v1/ui/chats"
    );
    assert_eq!(
        build_create_chat_request(
            origin,
            csrf,
            &CreatePersonalChatRequest {
                title: "Design".to_owned(),
                ..Default::default()
            }
        )
        .unwrap()
        .plan
        .method,
        HttpMethod::Post
    );
    assert_eq!(
        build_patch_chat_request(
            origin,
            csrf,
            "c1",
            &UpdatePersonalChatRequest {
                title: Some("Renamed".to_owned()),
                ..Default::default()
            }
        )
        .unwrap()
        .plan
        .method,
        HttpMethod::Patch
    );
    assert_eq!(
        build_delete_chat_request(origin, csrf, "c1")
            .unwrap()
            .plan
            .method,
        HttpMethod::Delete
    );
    assert_eq!(
        build_list_spaces_request(origin).unwrap().plan.url,
        "https://spaces.example.com/v1/ui/spaces"
    );
    assert_eq!(
        build_create_space_request(
            origin,
            csrf,
            &CreateSpaceRequest {
                name: "Platform".to_owned(),
                ..Default::default()
            }
        )
        .unwrap()
        .plan
        .method,
        HttpMethod::Post
    );
    assert_eq!(
        build_list_channels_request(origin, "sp-1")
            .unwrap()
            .plan
            .url,
        "https://spaces.example.com/v1/ui/spaces/sp-1/channels"
    );
    assert_eq!(
        build_create_channel_request(
            origin,
            csrf,
            "sp-1",
            &CreateChannelRequest {
                name: "ops".to_owned(),
                ..Default::default()
            }
        )
        .unwrap()
        .plan
        .method,
        HttpMethod::Post
    );
    let msg_list = build_list_messages_request(
        origin,
        "ch-1",
        &MessagePageQuery {
            before: Some("cur-10".to_owned()),
            after: None,
            limit: Some(50),
        },
    )
    .unwrap();
    assert!(msg_list.plan.url.contains("before=cur-10"));
    let msg_post = build_post_message_request(
        origin,
        csrf,
        "ch-1",
        "idem-msg-1",
        &SendMessageRequest {
            content: "hello".to_owned(),
            dispatch_task: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        msg_post
            .plan
            .headers
            .get("Idempotency-Key")
            .map(String::as_str),
        Some("idem-msg-1")
    );
    assert!(
        build_list_activity_request(origin, "all", 25)
            .unwrap()
            .plan
            .url
            .contains("/v1/ui/activity")
    );
    assert!(
        build_studio_state_request(origin)
            .unwrap()
            .plan
            .url
            .ends_with("/v1/ui/studio/state")
    );
    assert!(
        build_cancel_task_request(origin, csrf, "task-9", "idem-cancel-9")
            .unwrap()
            .plan
            .url
            .ends_with("/v1/tasks/task-9/cancel")
    );

    // 3-step attachment upload & artifact download
    let bytes = vec![b'A'; 4096];
    let init = build_attachment_upload_init_request(
        origin,
        csrf,
        "notes.txt",
        "text/plain",
        &bytes,
        "idem-up-1",
    )
    .unwrap();
    assert!(init.plan.url.ends_with("/v1/multimodal/uploads"));
    let chunks = split_attachment_chunks(&bytes, Some(1024));
    assert_eq!(chunks.len(), 4);
    let chunk_plan =
        build_attachment_upload_chunk_plan(origin, csrf, "up-1", 0, chunks[0]).unwrap();
    assert!(
        chunk_plan
            .url
            .ends_with("/v1/multimodal/uploads/up-1/chunks/0")
    );
    assert!(chunk_plan.headers.contains_key("X-Chunk-SHA256"));
    let complete = build_attachment_upload_complete_request(origin, csrf, "up-1").unwrap();
    assert!(
        complete
            .plan
            .url
            .ends_with("/v1/multimodal/uploads/up-1/complete")
    );
    let dl = build_artifact_download_plan(origin, "art-7").unwrap();
    assert!(dl.url.ends_with("/v1/artifacts/generated/art-7/download"));

    // DTO reducers + session_epoch fencing
    let mut ctrl = WebAppController::new();
    let authed = apply_auth_session_response(
        &mut ctrl,
        &AuthSessionDto {
            schema_version: Some("1".to_owned()),
            authenticated: true,
            auth_mode: Some("session_cookie".to_owned()),
            tenant_id: Some("t-1".to_owned()),
            user_id: Some("bob".to_owned()),
            workspace_id: Some("ws-live".to_owned()),
            csrf_token: Some("csrf-live-999".to_owned()),
            expires_at: None,
            role_code: None,
            is_admin: None,
            must_change_password: None,
        },
    );
    assert!(authed);
    let epoch = ctrl.state.session.scope.session_epoch;

    assert!(apply_chats_response(
        &mut ctrl,
        epoch,
        &[PersonalChatDto {
            id: "chat-1".to_owned(),
            kind: None,
            title: "Live Chat".to_owned(),
            icon: None,
            accent: None,
            description: String::new(),
            pinned: false,
            archived: false,
            revision: 1,
            default_channel_id: Some("ch-chat-1".to_owned()),
            cross_chat_recall_scope: None,
            created_at: None,
            updated_at: Some("2026-12-08T15:00:00Z".to_owned()),
        }],
    ));
    assert!(apply_spaces_response(
        &mut ctrl,
        epoch,
        &[SpaceDto {
            id: "sp-live".to_owned(),
            kind: None,
            name: "Live Space".to_owned(),
            icon: None,
            accent: None,
            description: String::new(),
            pinned: true,
            archived: false,
            revision: 1,
            default_channel_id: Some("ch-main".to_owned()),
            channel_count: 1,
            cross_chat_recall_scope: None,
            created_at: None,
            updated_at: None,
        }],
    ));
    assert!(apply_channels_response(
        &mut ctrl,
        epoch,
        "sp-live",
        &[ChannelDto {
            id: "ch-main".to_owned(),
            space_id: "sp-live".to_owned(),
            kind: "text".to_owned(),
            name: "main".to_owned(),
            description: String::new(),
            origin_channel_id: None,
            origin_message_id: None,
            is_default: true,
            pinned: true,
            archived: false,
            revision: 1,
            created_at: None,
            updated_at: None,
        }],
    ));
    let _ = ctrl.dispatch(Action::SelectChannel {
        space_id: "sp-live".to_owned(),
        channel_id: "ch-main".to_owned(),
    });
    assert!(apply_messages_page_response(
        &mut ctrl,
        epoch,
        "ch-main",
        &MessagePageDto {
            schema_version: Some("1".to_owned()),
            items: vec![MessageDto {
                id: "m-1".to_owned(),
                space_id: "sp-live".to_owned(),
                channel_id: "ch-main".to_owned(),
                thread_id: None,
                role: "assistant".to_owned(),
                content: "Live response".to_owned(),
                task_id: None,
                run_id: None,
                reply_to_message_id: None,
                delivery_status: None,
                artifact_ids: Vec::new(),
                referenced_channel_ids: Vec::new(),
                referenced_message_ids: Vec::new(),
                ui_surface: None,
                proposal_id: None,
                idempotency_key: None,
                created_at: Some("2026-12-08T15:01:00Z".to_owned()),
            }],
            active_runs: Vec::new(),
            page_info: MessagePageInfoDto {
                limit: 50,
                has_more_older: true,
                next_before_cursor: Some("cur-0".to_owned()),
                ..Default::default()
            },
        },
        false,
    ));
    assert!(apply_activity_response(
        &mut ctrl,
        epoch,
        &ActivityResponseDto {
            schema_version: Some("1".to_owned()),
            filter: "all".to_owned(),
            badge_counts: WireBadgeCounts {
                pending_approvals: 1,
                running_runs: 2,
                active_watches: 0,
            },
            items: vec![ActivityItemDto {
                id: "a-1".to_owned(),
                kind: "run".to_owned(),
                task_id: Some("task-1".to_owned()),
                run_id: Some("run-1".to_owned()),
                watch_id: None,
                tool_key: None,
                title: "Build".to_owned(),
                status: "running".to_owned(),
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
            }],
        },
    ));
    assert!(apply_studio_state_response(
        &mut ctrl,
        epoch,
        &StudioStateDto {
            schema_version: Some("1".to_owned()),
            active_theme_release: Some(StudioReleaseDto {
                id: "rel-1".to_owned(),
                draft_id: None,
                package_kind: "client-theme".to_owned(),
                extension_id: "ext-theme".to_owned(),
                version: "1.0.0".to_owned(),
                title: "Custom".to_owned(),
                status: "active".to_owned(),
                artifact: serde_json::json!({}),
                artifact_sha256: Some("abc123".to_owned()),
                requested_capabilities: Vec::new(),
                approved_capabilities: Vec::new(),
                is_lkg: true,
                crash_count: 0,
                quarantine_reason: None,
                revocation_epoch: 3,
            }),
            active_widget_releases: Vec::new(),
            lkg_theme_release: None,
            revocation_epoch: 3,
            quarantine_events: Vec::new(),
            policy: StudioPolicyDto {
                wasm_enabled: true, // MUST remain hard-off (false) by CUI-T18
                tier2_disabled_reason: None,
            },
        },
    ));
    assert!(!ctrl.state.studio.wasm_enabled);
    assert_eq!(ctrl.state.navigation.spaces.len(), 1);
    assert_eq!(ctrl.state.chat.messages.len(), 1);

    // Stale session_epoch is rejected
    assert!(!apply_spaces_response(&mut ctrl, epoch + 99, &[]));
    assert_eq!(ctrl.state.navigation.spaces.len(), 1);
}

#[test]
fn sse_streaming_delta_run_state_and_final_update_chat_realtime() {
    let mut ctrl = WebAppController::new();
    populate_authenticated_test_workspace(&mut ctrl);
    let epoch = ctrl.state.session.scope.session_epoch;
    let mut parser = SseParser::default();

    let raw_stream = concat!(
        "id: evt-1\nevent: message.delta\ndata: {\"runId\":\"run-7\",\"delta\":\"Hello \"}\n\n",
        "id: evt-2\nevent: message.delta\ndata: {\"runId\":\"run-7\",\"delta\":\"Spaces V8!\"}\n\n",
        "id: evt-3\nevent: run.state\ndata: {\"runId\":\"run-7\",\"state\":\"completed\"}\n\n",
        "id: evt-4\nevent: message.final\ndata: {\"message\":{\"id\":\"msg-final-7\",\"spaceId\":\"dev\",\"channelId\":\"general\",\"role\":\"assistant\",\"content\":\"Hello Spaces V8!\",\"runId\":\"run-7\"}}\n\n"
    );

    let frames = parser
        .push_bytes(raw_stream.as_bytes())
        .expect("parse SSE chunks");
    assert_eq!(frames.len(), 4);

    for (idx, frame) in frames.iter().enumerate() {
        let evt = ctrl
            .sse
            .on_frame(frame, 1_000 + idx as u64)
            .expect("decode SSE frame");
        assert!(apply_chat_sse_event(&mut ctrl, epoch, "general", evt));
    }

    assert_eq!(ctrl.sse.state.last_event_id(), Some("evt-4"));
    // Streaming placeholder replaced by final message
    assert_eq!(ctrl.state.chat.messages.len(), 1);
    assert_eq!(ctrl.state.chat.messages[0].id, "msg-final-7");
    assert_eq!(ctrl.state.chat.messages[0].content, "Hello Spaces V8!");
}

#[test]
fn approval_outcome_unknown_locks_resubmission_and_disables_buttons() {
    let mut ctrl = WebAppController::new();
    populate_authenticated_test_workspace(&mut ctrl);
    let epoch = ctrl.state.session.scope.session_epoch;

    ctrl.state.activity.upsert_approval(ApprovalItem {
        approval_id: "appr-42".to_owned(),
        task_id: "task-42".to_owned(),
        summary: "Execute shell command".to_owned(),
        request_sha256: "sha256-42".to_owned(),
        record_version: 1,
        goal_revision: 1,
        expires_at_ms: None,
        status: ApprovalStatus::Pending,
        idempotency_key: None,
        last_error: None,
    });

    // Submit approval decision -> transitions to Submitting
    let effects = ctrl.dispatch(Action::SubmitApprovalDecision {
        approval_id: "appr-42".to_owned(),
        logical_op_id: "op-appr-42".to_owned(),
        approved: true,
        now_ms: 10_000,
    });
    assert_eq!(effects.len(), 1);

    // Build wire request with Idempotency-Key
    let req = build_approval_decision_request(
        "https://spaces.example.com",
        Some("csrf-token-123"),
        "appr-42",
        &ApprovalDecisionRequest {
            schema_version: "1".to_owned(),
            decision: "approve".to_owned(),
            request_sha256: "sha256-42".to_owned(),
            record_version: 1,
            goal_revision: 1,
            idempotency_key: "idem-appr-42".to_owned(),
            reason: None,
        },
    )
    .expect("approval request built");
    assert_eq!(
        req.plan.headers.get("Idempotency-Key").map(String::as_str),
        Some("idem-appr-42")
    );

    // Network timeout -> OutcomeUnknown -> resubmission locked
    apply_approval_outcome_unknown(
        &mut ctrl,
        epoch,
        "appr-42",
        "op-appr-42",
        "network timeout",
        15_000,
    );
    let ap = ctrl.state.activity.approvals.get("appr-42").unwrap();
    assert_eq!(ap.status, ApprovalStatus::UnknownRequiresReconcile);
    assert!(!ap.is_actionable(15_001));

    // Attempt to re-submit must emit zero PostApprovalDecision effects
    let retry_effects = ctrl.dispatch(Action::SubmitApprovalDecision {
        approval_id: "appr-42".to_owned(),
        logical_op_id: "op-appr-42-retry".to_owned(),
        approved: true,
        now_ms: 15_002,
    });
    assert!(
        !retry_effects
            .iter()
            .any(|e| matches!(e, client_core::Effect::PostApprovalDecision { .. })),
        "OutcomeUnknown must lock approval resubmission"
    );

    // UI renders disabled approval buttons
    let _ = ctrl.dispatch(Action::OpenRightPanel {
        panel: RightPanel::RunsApprovals,
    });
    let panel_html = ctrl.render_right_panel_html();
    assert!(panel_html.contains("disabled"));
}

#[test]
fn file_picker_limits_clipboard_safe_download_and_deep_links() {
    let policy = AttachmentPickPolicy::default();
    let ok_files = validate_picked_files(
        &[PickedFileCandidate {
            file_name: "../../report.pdf".to_owned(),
            mime_type: "application/pdf".to_owned(),
            byte_len: 4096,
        }],
        &policy,
    )
    .expect("valid file");
    assert_eq!(ok_files[0].sanitized_name, "report.pdf");

    assert!(matches!(
        validate_picked_files(
            &[PickedFileCandidate {
                file_name: "huge.bin".to_owned(),
                mime_type: "application/octet-stream".to_owned(),
                byte_len: policy.max_file_bytes + 1,
            }],
            &policy,
        ),
        Err(BrowserAdapterError::FileTooLarge { .. })
    ));

    for (name, mime, bytes) in [
        ("page.html", "text/html", b"<h1>hi</h1>".as_slice()),
        (
            "icon.svg",
            "image/svg+xml",
            b"<svg onload=alert(1)>".as_slice(),
        ),
        ("evil.js", "application/javascript", b"alert(1)".as_slice()),
        (
            "disguised.txt",
            "text/plain",
            b"<!DOCTYPE html><script>x()</script>".as_slice(),
        ),
        (
            "mod.bin",
            "application/octet-stream",
            b"\0asm\x01\x00\x00\x00".as_slice(),
        ),
    ] {
        assert!(
            matches!(
                prepare_safe_download(name, mime, bytes),
                Err(BrowserAdapterError::UnsafeDownloadBlocked { .. })
            ),
            "expected unsafe download to be blocked for {name}"
        );
    }

    let safe_dl = prepare_safe_download("summary.txt", "text/plain", b"Hello Spaces V8")
        .expect("plain text download allowed");
    assert_eq!(safe_dl.safe_mime_type, "text/plain");
    assert!(safe_dl.content_disposition.starts_with("attachment;"));

    let mut urls = ObjectUrlRegistry::default();
    urls.register("blob:https://spaces.example.com/abc".to_owned());
    assert_eq!(urls.drain_for_revoke().len(), 1);
    assert!(urls.is_empty());

    let clip = prepare_clipboard_text("Bearer secret-token-123", true).expect("clipboard ok");
    assert!(!clip.contains("secret-token-123"));

    assert_eq!(
        parse_deep_link("#space/dev/releases").expect("space+channel link"),
        DeepLinkTarget::Space {
            space_id: "dev".to_owned(),
            channel_id: Some("releases".to_owned()),
        }
    );
    assert_eq!(
        parse_deep_link("#chat/chat-rust-wasm").expect("chat link"),
        DeepLinkTarget::Chat {
            chat_id: "chat-rust-wasm".to_owned(),
        }
    );
    assert!(parse_deep_link("#space/../etc/passwd").is_err());
    assert!(parse_deep_link("#space/<script>").is_err());
}

#[test]
fn c05_all_15_effects_are_explicitly_classified_and_ui_forms_exist() {
    use client_app_web::WebAppController;
    use client_app_web::browser_executor::{
        ArtifactListEntryDto, ArtifactListResponseDto, ModelCatalogEntryDto,
        ModelCatalogResponseDto, apply_artifacts_response, apply_models_response,
        build_list_artifacts_request, build_list_models_request, classify_effect_handler,
    };
    use client_core::{Capabilities, Effect};

    let all_effects = vec![
        Effect::CancelAllInFlightRequests {
            reason: "logout".to_owned(),
        },
        Effect::CloseSseStream,
        Effect::CloseBrowserObserveSocket,
        Effect::PurgeSecretStore,
        Effect::PurgeKvPrefix {
            prefix: "v8:".to_owned(),
        },
        Effect::RevokeObjectUrls {
            urls: vec!["blob:test".to_owned()],
        },
        Effect::FetchChannelMessages {
            session_epoch: 1,
            channel_id: "ch-1".to_owned(),
            thread_id: None,
            before: None,
            after: None,
        },
        Effect::CreatePersonalChatAndPostMessage {
            session_epoch: 1,
            chat_id: "chat-1".to_owned(),
            channel_id: "ch-1".to_owned(),
            content: "hi".to_owned(),
            model: Some("fake-gateway".to_owned()),
            artifact_ids: vec![],
            idempotency_key: "k1".to_owned(),
            logical_op_id: "op1".to_owned(),
        },
        Effect::PostMessage {
            session_epoch: 1,
            channel_id: "ch-1".to_owned(),
            thread_id: None,
            content: "hi".to_owned(),
            model: Some("fake-gateway".to_owned()),
            artifact_ids: vec![],
            idempotency_key: "k2".to_owned(),
            logical_op_id: "op2".to_owned(),
        },
        Effect::ConnectSseStream {
            session_epoch: 1,
            channel_id: "ch-1".to_owned(),
            last_event_id: None,
        },
        Effect::ReloadFullSnapshot {
            session_epoch: 1,
            reason: "resync".to_owned(),
        },
        Effect::PostApprovalDecision {
            session_epoch: 1,
            approval_id: "ap-1".to_owned(),
            decision: "approve".to_owned(),
            request_sha256: "abc".to_owned(),
            record_version: 1,
            goal_revision: 1,
            idempotency_key: "k3".to_owned(),
            logical_op_id: "op3".to_owned(),
        },
        Effect::PersistStudioRelease {
            session_epoch: 1,
            draft_id: "rel-1".to_owned(),
            artifact_sha256: "sha".to_owned(),
        },
        Effect::RollbackStudioToLkg {
            session_epoch: 1,
            release_id: None,
        },
        Effect::EmitNotice {
            message: "ok".to_owned(),
        },
    ];
    assert_eq!(all_effects.len(), 15);
    let names: std::collections::BTreeSet<&str> =
        all_effects.iter().map(classify_effect_handler).collect();
    assert_eq!(names.len(), 15);

    let mut ctrl = WebAppController::new();
    let skeleton = ctrl.render_initial_skeleton_html();
    for required_id in [
        "id=\"btn-new-chat\"",
        "id=\"v8-new-space-form\"",
        "id=\"v8-new-channel-form\"",
        "id=\"v8-model-select\"",
        "id=\"v8-file-input\"",
        "id=\"btn-logout\"",
    ] {
        assert!(
            skeleton.contains(required_id),
            "skeleton missing required control {required_id}"
        );
    }

    ctrl.set_authenticated_session("op", "u1", "ws1", Capabilities::default(), Some("csrf-1"));
    let epoch = ctrl.state.session.scope.session_epoch;
    let m_req = build_list_models_request("https://app.example.test").unwrap();
    assert!(m_req.plan.url.ends_with("/v1/models"));
    assert!(apply_models_response(
        &mut ctrl,
        epoch,
        &ModelCatalogResponseDto {
            gateway_connected: Some(true),
            models: vec![
                ModelCatalogEntryDto {
                    model: "fake-gateway".to_owned(),
                    enabled: true,
                    selectable: true,
                },
                ModelCatalogEntryDto {
                    model: "fake-gateway-fast".to_owned(),
                    enabled: true,
                    selectable: true,
                },
            ],
        },
    ));
    assert_eq!(ctrl.available_models.len(), 2);
    assert_eq!(
        ctrl.state.chat.selected_model.as_deref(),
        Some("fake-gateway")
    );

    let a_req = build_list_artifacts_request("https://app.example.test", 20).unwrap();
    assert!(a_req.plan.url.contains("/v1/ui/artifacts?limit=20"));
    assert!(apply_artifacts_response(
        &mut ctrl,
        epoch,
        &ArtifactListResponseDto {
            items: vec![ArtifactListEntryDto {
                artifact_id: "art-1".to_owned(),
                file_name: Some("report.txt".to_owned()),
                mime_type: Some("text/plain".to_owned()),
                media_type: None,
                byte_length: Some(42),
            }],
        },
    ));
    assert!(ctrl.state.activity.artifacts.contains_key("art-1"));
}

#[test]
fn r8_backend_approval_payload_reconcile_and_channel_sse_isolation() {
    use client_app_web::browser_executor::{
        TaskApprovalDto, TaskDetailDto, apply_chat_sse_event, apply_task_approvals_response,
        build_backend_approval_decision_request,
    };
    use client_transport::ChatSseEvent;

    let req = build_backend_approval_decision_request(
        "https://app.example.com",
        Some("csrf-r8"),
        "appr-1",
        "approve",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        3,
        "idem-r8-1",
    )
    .expect("valid backend approval decision request");
    assert_eq!(
        req.plan.url,
        "https://app.example.com/v1/approvals/appr-1/decision"
    );
    let body: serde_json::Value =
        serde_json::from_str(req.body_json.as_deref().unwrap()).expect("json body");
    assert_eq!(body["schemaVersion"], "1.0");
    assert_eq!(body["decision"], "APPROVED");
    assert_eq!(body["expectedRecordVersion"], "3");

    let mut ctrl = WebAppController::new();
    ctrl.set_authenticated_session(
        "user-a",
        "acc-a",
        "ws-a",
        Capabilities::none(),
        Some("csrf-a"),
    );
    let epoch = ctrl.state.session.scope.session_epoch;
    ctrl.state.chat.channel_id = Some("ch-active".to_owned());

    // Hydrate approval from GET /v1/tasks/{id}
    let detail = TaskDetailDto {
        approvals: vec![TaskApprovalDto {
            id: "appr-1".to_owned(),
            tool: "shell.exec".to_owned(),
            summary: "Run migration".to_owned(),
            request_sha256: "a".repeat(64),
            decision: "PENDING".to_owned(),
            record_version: serde_json::json!("2"),
            goal_revision: serde_json::json!("1"),
            expired: false,
            action_available: true,
            decided_by: None,
            disclosure: None,
        }],
    };
    assert!(apply_task_approvals_response(
        &mut ctrl, epoch, "task-1", &detail
    ));
    assert_eq!(ctrl.state.activity.approvals["appr-1"].record_version, 2);
    assert_eq!(
        ctrl.state.activity.approvals["appr-1"].status,
        ApprovalStatus::Pending
    );

    // Mid-stream channel switch isolation: SSE event for another channel must be dropped.
    let stale_evt = ChatSseEvent::MessageDelta {
        run_id: "run-other".to_owned(),
        task_id: None,
        reply_to_message_id: None,
        chunk_id: Some("c1".to_owned()),
        cursor: Some("cur-1".to_owned()),
        seq: Some(1),
        delta: "leak".to_owned(),
    };
    assert!(!apply_chat_sse_event(
        &mut ctrl, epoch, "ch-other", stale_evt
    ));
    assert!(ctrl.state.chat.messages.is_empty());

    // Purge clears all ephemeral UI state and drains ObjectURLs
    ctrl.object_urls
        .register("blob:https://app.example.com/1".to_owned());
    ctrl.selected_artifact_id = Some("art-1".to_owned());
    ctrl.studio_last_proposal = Some("prop".to_owned());
    let revoked = ctrl.purge_ephemeral_ui_state();
    assert_eq!(revoked.len(), 1);
    assert!(ctrl.selected_artifact_id.is_none());
    assert!(ctrl.studio_last_proposal.is_none());
    assert!(ctrl.studio_releases.is_empty());
    assert_eq!(ctrl.object_urls.len(), 0);
}

#[test]
fn f2_02_web_thread_management_end_to_end_and_scope_isolation() {
    use client_app_web::browser_executor::{
        apply_thread_created_response, apply_thread_messages_response, apply_thread_reply_sent,
        apply_threads_response, build_create_thread_request, build_list_thread_messages_request,
        build_list_threads_request, build_post_thread_message_request, return_to_parent_channel,
        select_thread,
    };
    use client_core::{Action, Capabilities, RightPanel};
    use client_transport::{
        CreateThreadRequest, MessageDto, MessagePageDto, MessagePageQuery, SendMessageRequest,
        SendMessageResponse, ThreadDto,
    };

    let mut ctrl = WebAppController::new();
    ctrl.set_authenticated_session(
        "alice",
        "acct-1",
        "ws-1",
        Capabilities::default(),
        Some("csrf-thread-1"),
    );
    let epoch = ctrl.state.session.scope.session_epoch;
    ctrl.state.chat.channel_id = Some("ch-1".to_owned());

    // Canonical route checks
    let list_req = build_list_threads_request("https://app.example", "ch-1").unwrap();
    assert_eq!(
        list_req.plan.url,
        "https://app.example/v1/ui/channels/ch-1/threads"
    );

    let create_req = build_create_thread_request(
        "https://app.example",
        Some("csrf-thread-1"),
        "ch-1",
        &CreateThreadRequest {
            title: "Design Discussion".to_owned(),
            root_message_id: Some("msg-1".to_owned()),
        },
    )
    .unwrap();
    assert_eq!(
        create_req.plan.url,
        "https://app.example/v1/ui/channels/ch-1/threads"
    );
    assert!(
        create_req
            .body_json
            .as_deref()
            .unwrap()
            .contains("originMessageId")
    );

    // List threads applies only threads matching active channel (scope isolation)
    let ok = apply_threads_response(
        &mut ctrl,
        epoch,
        "ch-1",
        &[
            ThreadDto {
                id: "th-1".to_owned(),
                channel_id: "ch-1".to_owned(),
                title: "Existing Thread".to_owned(),
                root_message_id: None,
                archived: false,
                created_at: None,
                updated_at: None,
            },
            ThreadDto {
                id: "th-other".to_owned(),
                channel_id: "ch-2".to_owned(),
                title: "Other Channel Leak".to_owned(),
                root_message_id: None,
                archived: false,
                created_at: None,
                updated_at: None,
            },
        ],
    );
    assert!(ok);
    assert_eq!(ctrl.state.navigation.threads_by_channel["ch-1"].len(), 1);
    ctrl.thread_unread_counts.insert("th-1".to_owned(), 3);

    // Create thread selects it and opens RightPanel::Thread
    let created = ThreadDto {
        id: "th-2".to_owned(),
        channel_id: "ch-1".to_owned(),
        title: "Design Discussion".to_owned(),
        root_message_id: Some("msg-1".to_owned()),
        archived: false,
        created_at: None,
        updated_at: None,
    };
    assert!(apply_thread_created_response(
        &mut ctrl, epoch, "ch-1", &created
    ));
    assert_eq!(ctrl.active_thread_id.as_deref(), Some("th-2"));
    assert_eq!(ctrl.state.chat.thread_id.as_deref(), Some("th-2"));

    // Select th-1 clears unread badge
    select_thread(&mut ctrl, "th-1");
    assert!(!ctrl.thread_unread_counts.contains_key("th-1"));
    assert!(matches!(
        ctrl.state.navigation.right_panel,
        RightPanel::Thread { ref thread_id } if thread_id == "th-1"
    ));

    // History reload + reply
    let hist_req = build_list_thread_messages_request(
        "https://app.example",
        "th-1",
        &MessagePageQuery {
            before: None,
            after: None,
            limit: Some(50),
        },
    )
    .unwrap();
    assert_eq!(
        hist_req.plan.url,
        "https://app.example/v1/ui/threads/th-1/messages?limit=50"
    );
    let page = MessagePageDto {
        items: vec![MessageDto {
            id: "tm-1".to_owned(),
            space_id: "sp-1".to_owned(),
            channel_id: "ch-1".to_owned(),
            thread_id: Some("th-1".to_owned()),
            role: "user".to_owned(),
            content: "Initial thread post".to_owned(),
            task_id: None,
            run_id: None,
            reply_to_message_id: None,
            delivery_status: None,
            artifact_ids: Vec::new(),
            referenced_channel_ids: Vec::new(),
            referenced_message_ids: Vec::new(),
            ui_surface: None,
            proposal_id: None,
            idempotency_key: None,
            created_at: Some("2026-12-09T00:00:00Z".to_owned()),
        }],
        schema_version: Some("1.0".to_owned()),
        active_runs: Vec::new(),
        page_info: Default::default(),
    };
    assert!(apply_thread_messages_response(
        &mut ctrl, epoch, "th-1", &page
    ));
    assert_eq!(ctrl.thread_messages.len(), 1);

    let reply_req = build_post_thread_message_request(
        "https://app.example",
        Some("csrf-thread-1"),
        "th-1",
        &SendMessageRequest {
            content: "Thread reply".to_owned(),
            model: None,
            artifact_ids: Vec::new(),
            idempotency_key: Some("idem-th-1".to_owned()),
            dispatch_task: Some(true),
            reply_to_message_id: None,
            referenced_channel_ids: Vec::new(),
            referenced_message_ids: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(
        reply_req.plan.url,
        "https://app.example/v1/ui/threads/th-1/messages"
    );
    assert_eq!(
        reply_req
            .plan
            .headers
            .get("Idempotency-Key")
            .map(String::as_str),
        Some("idem-th-1")
    );
    let sent = SendMessageResponse {
        message: MessageDto {
            id: "tm-2".to_owned(),
            space_id: "sp-1".to_owned(),
            channel_id: "ch-1".to_owned(),
            thread_id: Some("th-1".to_owned()),
            role: "user".to_owned(),
            content: "Thread reply".to_owned(),
            task_id: None,
            run_id: None,
            reply_to_message_id: None,
            delivery_status: None,
            artifact_ids: Vec::new(),
            referenced_channel_ids: Vec::new(),
            referenced_message_ids: Vec::new(),
            ui_surface: None,
            proposal_id: None,
            idempotency_key: Some("idem-th-1".to_owned()),
            created_at: Some("2026-12-09T00:01:00Z".to_owned()),
        },
        schema_version: Some("1.0".to_owned()),
        replayed: false,
        task_dispatch_error: None,
    };
    assert!(apply_thread_reply_sent(&mut ctrl, epoch, "th-1", &sent));
    assert_eq!(ctrl.thread_messages.len(), 2);

    // Rendered UI contains thread list, reply form, return-to-channel, and reload history
    let html = ctrl.render_right_panel_html();
    assert!(html.contains("data-return-parent-channel"));
    assert!(html.contains("data-reload-thread-history=\"th-1\""));
    assert!(html.contains("v8-thread-reply-form"));
    assert!(html.contains("Thread reply"));

    // Return to parent channel clears thread scope
    return_to_parent_channel(&mut ctrl);
    assert!(ctrl.active_thread_id.is_none());
    assert!(ctrl.state.chat.thread_id.is_none());
    assert!(ctrl.thread_messages.is_empty());

    // Logout purges everything
    let _ = ctrl.dispatch(Action::LogoutAndPurge { reason: None });
    let _ = ctrl.purge_ephemeral_ui_state();
    assert!(ctrl.state.navigation.threads_by_channel.is_empty());
}

#[test]
fn f2_03_web_note_management_crud_conflict_403_and_scope() {
    use client_app_web::browser_executor::{
        apply_note_deleted_response, apply_note_http_error, apply_note_upserted_response,
        apply_notes_response, build_create_note_request, build_delete_note_request,
        build_list_notes_request, build_update_note_request,
    };
    use client_core::{Action, Capabilities, RightPanel};
    use client_transport::{CreateNoteRequest, NoteDto, UpdateNoteRequest};

    let mut ctrl = WebAppController::new();
    ctrl.set_authenticated_session(
        "alice",
        "acct-1",
        "ws-1",
        Capabilities::default(),
        Some("csrf-note-1"),
    );
    let epoch = ctrl.state.session.scope.session_epoch;
    ctrl.state.chat.channel_id = Some("ch-1".to_owned());

    // Canonical request builders
    let list_req = build_list_notes_request("https://app.example", "channel", "ch-1").unwrap();
    assert_eq!(
        list_req.plan.url,
        "https://app.example/v1/ui/notes?scopeKind=channel&scopeId=ch-1"
    );
    let create_req = build_create_note_request(
        "https://app.example",
        Some("csrf-note-1"),
        &CreateNoteRequest {
            scope_kind: "channel".to_owned(),
            scope_id: "ch-1".to_owned(),
            title: "Architecture Note".to_owned(),
            body: "Initial body".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(create_req.plan.url, "https://app.example/v1/ui/notes");

    // List + Create + Update + Conflict (409) + Permission Denied (403) + Two-Step Delete
    let note1 = NoteDto {
        id: "n-1".to_owned(),
        scope_kind: "channel".to_owned(),
        scope_id: "ch-1".to_owned(),
        title: "Architecture Note".to_owned(),
        body: "Initial body".to_owned(),
        revision: 1,
        created_at: None,
        updated_at: Some("2026-12-09T00:00:00Z".to_owned()),
    };
    assert!(apply_notes_response(
        &mut ctrl,
        epoch,
        "channel",
        "ch-1",
        &[note1]
    ));
    let _ = ctrl.dispatch(Action::OpenRightPanel {
        panel: RightPanel::Notes {
            scope_kind: "channel".to_owned(),
            scope_id: "ch-1".to_owned(),
        },
    });
    ctrl.selected_note_id = Some("n-1".to_owned());

    let upd_req = build_update_note_request(
        "https://app.example",
        Some("csrf-note-1"),
        "n-1",
        &UpdateNoteRequest {
            title: Some("Updated Note".to_owned()),
            body: Some("Updated body".to_owned()),
            expected_revision: Some(1),
        },
    )
    .unwrap();
    assert_eq!(upd_req.plan.url, "https://app.example/v1/ui/notes/n-1");
    assert!(
        upd_req
            .body_json
            .as_deref()
            .unwrap()
            .contains("expectedRevision")
    );

    // 409 conflict displays conflict banner with reload
    assert!(apply_note_http_error(
        &mut ctrl,
        epoch,
        409,
        "stale revision"
    ));
    let html_conflict = ctrl.render_right_panel_html();
    assert!(html_conflict.contains("data-note-conflict=\"1\""));
    assert!(html_conflict.contains("data-reload-notes=\"1\""));

    // 403 permission denial displays error banner
    assert!(apply_note_http_error(&mut ctrl, epoch, 403, "forbidden"));
    let html_403 = ctrl.render_right_panel_html();
    assert!(html_403.contains("Permission denied (403)"));

    // Successful update clears conflict/error and bumps revision
    let note1_v2 = NoteDto {
        id: "n-1".to_owned(),
        scope_kind: "channel".to_owned(),
        scope_id: "ch-1".to_owned(),
        title: "Updated Note".to_owned(),
        body: "Updated body".to_owned(),
        revision: 2,
        created_at: None,
        updated_at: Some("2026-12-09T00:02:00Z".to_owned()),
    };
    assert!(apply_note_upserted_response(&mut ctrl, epoch, &note1_v2));
    assert_eq!(ctrl.note_revisions.get("n-1"), Some(&2));
    assert!(ctrl.note_conflict_message.is_none());
    assert!(ctrl.note_error.is_none());

    // Two-step delete confirmation renders Confirm Delete before DELETE request
    ctrl.confirm_delete_note_id = Some("n-1".to_owned());
    let html_confirm = ctrl.render_right_panel_html();
    assert!(html_confirm.contains("data-confirm-delete-note=\"n-1\""));
    let del_req =
        build_delete_note_request("https://app.example", Some("csrf-note-1"), "n-1").unwrap();
    assert_eq!(del_req.plan.url, "https://app.example/v1/ui/notes/n-1");
    assert!(apply_note_deleted_response(&mut ctrl, epoch, "n-1"));
    assert!(ctrl.state.navigation.notes.is_empty());
    assert!(ctrl.confirm_delete_note_id.is_none());
}

#[test]
fn f2_04_web_watch_management_crud_pause_resume_delete_and_activity_linkage() {
    use client_app_web::browser_executor::{
        apply_watch_http_error, apply_watches_response, build_control_watch_request,
        build_create_watch_request, build_delete_watch_request, build_list_watches_request,
        parse_watches_list_value,
    };
    use client_core::{Action, Capabilities, RightPanel};
    use client_transport::CreateWatchRequest;

    let mut ctrl = WebAppController::new();
    ctrl.set_authenticated_session(
        "alice",
        "acct-1",
        "ws-1",
        Capabilities::default(),
        Some("csrf-watch-1"),
    );
    let epoch = ctrl.state.session.scope.session_epoch;

    let list_req = build_list_watches_request("https://app.example").unwrap();
    assert_eq!(list_req.plan.url, "https://app.example/v1/watches");

    let create_req = build_create_watch_request(
        "https://app.example",
        Some("csrf-watch-1"),
        &CreateWatchRequest {
            title: "CI Health".to_owned(),
            prompt: "Monitor build failures".to_owned(),
            interval_seconds: Some(3600),
            channel_id: Some("ch-1".to_owned()),
        },
    )
    .unwrap();
    assert_eq!(create_req.plan.url, "https://app.example/v1/watches");

    let pause_req = build_control_watch_request(
        "https://app.example",
        Some("csrf-watch-1"),
        "w-1",
        "pause",
        Some("idem-w-pause"),
    )
    .unwrap();
    assert_eq!(
        pause_req.plan.url,
        "https://app.example/v1/watches/w-1/pause"
    );

    let resume_req = build_control_watch_request(
        "https://app.example",
        Some("csrf-watch-1"),
        "w-1",
        "resume",
        Some("idem-w-resume"),
    )
    .unwrap();
    assert_eq!(
        resume_req.plan.url,
        "https://app.example/v1/watches/w-1/resume"
    );

    let del_req =
        build_delete_watch_request("https://app.example", Some("csrf-watch-1"), "w-1").unwrap();
    assert_eq!(del_req.plan.url, "https://app.example/v1/watches/w-1");

    // Parse backend list payload (supports watchId alias) and link to Activity badge count
    let raw = serde_json::json!({
        "items": [
            { "watchId": "w-1", "title": "CI Health", "status": "active", "intervalSeconds": 3600 },
            { "id": "w-2", "title": "Cost Guard", "status": "paused", "intervalSeconds": 7200 }
        ]
    });
    let watches = parse_watches_list_value(&raw);
    assert_eq!(watches.len(), 2);
    assert!(apply_watches_response(&mut ctrl, epoch, watches));
    assert_eq!(ctrl.state.activity.badge_counts.active_watches, 1);

    let _ = ctrl.dispatch(Action::OpenRightPanel {
        panel: RightPanel::RunsApprovals,
    });
    let html = ctrl.render_right_panel_html();
    // Distinct Watches section (not conflated with Task/Run)
    assert!(html.contains("data-watches-section=\"1\""));
    assert!(html.contains("data-watch-action=\"pause\" data-watch-id=\"w-1\""));
    assert!(html.contains("data-watch-action=\"resume\" data-watch-id=\"w-2\""));
    assert!(html.contains("data-delete-watch=\"w-1\""));

    // 403 error display
    assert!(apply_watch_http_error(&mut ctrl, epoch, 403, "forbidden"));
    assert!(
        ctrl.render_right_panel_html()
            .contains("Watch permission denied (403)")
    );
}

// ============================================================================
// R11-Final Objective 1 (P1): Prevent Idempotency Lock Bypass Regression Tests
// ============================================================================

fn authed_controller(tenant: &str, account: &str, workspace: &str) -> WebAppController {
    let mut ctrl = WebAppController::new();
    let dto = AuthSessionDto {
        schema_version: Some("1.0".to_owned()),
        authenticated: true,
        auth_mode: Some("cookie".to_owned()),
        user_id: Some(account.to_owned()),
        tenant_id: Some(tenant.to_owned()),
        workspace_id: Some(workspace.to_owned()),
        csrf_token: Some("secret-csrf-token-must-never-persist".to_owned()),
        expires_at: None,
        role_code: None,
        is_admin: None,
        must_change_password: None,
    };
    assert!(apply_auth_session_response(&mut ctrl, &dto));
    ctrl
}

#[test]
fn r11_idem_backend_commit_response_lost_blocks_bypass_across_navigation_and_reconnect() {
    use client_app_web::browser_executor::{
        WorkspaceIdempotencySettlement, begin_workspace_idempotent_op,
        build_workspace_action_logical_id, settle_workspace_idempotent_op,
        workspace_operation_kind,
    };
    use client_core::IdempotencyError;

    let mut ctrl = authed_controller("tenant-a", "user-1", "ws-1");
    let (logical_id, payload) = build_workspace_action_logical_id(
        "skill_revoke",
        "inst-42",
        None,
        Some(r#"{"reason":"compromised"}"#),
    );
    assert!(!logical_id.contains("req_gen"));

    // 1. Begin operation -> InFlight (Pending)
    let handle = begin_workspace_idempotent_op(
        &mut ctrl,
        &logical_id,
        workspace_operation_kind("skill_revoke"),
        payload.as_bytes(),
        1_000,
    )
    .expect("first begin must succeed");

    // 2. Double-click while InFlight -> blocked with AlreadyInFlight
    let dup = begin_workspace_idempotent_op(
        &mut ctrl,
        &logical_id,
        workspace_operation_kind("skill_revoke"),
        payload.as_bytes(),
        1_010,
    );
    assert_eq!(
        dup,
        Err(IdempotencyError::AlreadyInFlight {
            logical_op_id: handle.scoped_op.clone(),
            idempotency_key: handle.key.clone(),
        })
    );

    // 3. Backend commits, but response is lost (network drop -> OutcomeUnknown)
    settle_workspace_idempotent_op(
        &mut ctrl,
        &handle,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "network drop after dispatch".to_owned(),
        },
        1_500,
    );

    // 4. Screen navigation bumps active_request_generation multiple times -> MUST NOT bypass lock!
    ctrl.state.workspace.bump_request_generation();
    ctrl.state.workspace.bump_request_generation();
    let after_nav = begin_workspace_idempotent_op(
        &mut ctrl,
        &logical_id,
        workspace_operation_kind("skill_revoke"),
        payload.as_bytes(),
        2_000,
    );
    assert_eq!(
        after_nav,
        Err(IdempotencyError::LockedUnknown {
            logical_op_id: handle.scoped_op.clone(),
            idempotency_key: handle.key.clone(),
        })
    );

    // 5. Reconnect / re-auth bumps session_epoch -> MUST NOT bypass lock!
    let prev_epoch = ctrl.state.session.scope.session_epoch;
    let reauth_dto = AuthSessionDto {
        schema_version: Some("1.0".to_owned()),
        authenticated: true,
        auth_mode: Some("cookie".to_owned()),
        user_id: Some("user-1".to_owned()),
        tenant_id: Some("tenant-a".to_owned()),
        workspace_id: Some("ws-1".to_owned()),
        csrf_token: Some("new-secret-csrf-token".to_owned()),
        expires_at: None,
        role_code: None,
        is_admin: None,
        must_change_password: None,
    };
    assert!(apply_auth_session_response(&mut ctrl, &reauth_dto));
    ctrl.state.session.scope.session_epoch = prev_epoch.saturating_add(1);
    assert!(ctrl.state.session.scope.session_epoch > prev_epoch);

    let after_reconnect = begin_workspace_idempotent_op(
        &mut ctrl,
        &logical_id,
        workspace_operation_kind("skill_revoke"),
        payload.as_bytes(),
        2_500,
    );
    assert_eq!(
        after_reconnect,
        Err(IdempotencyError::LockedUnknown {
            logical_op_id: handle.scoped_op.clone(),
            idempotency_key: handle.key.clone(),
        })
    );
}

#[test]
fn r11_idem_reload_and_multitab_restore_unresolved_snapshots_without_secrets() {
    use client_app_web::browser_executor::{
        WorkspaceIdempotencySettlement, begin_workspace_idempotent_op,
        build_confirmed_intent_logical_id, build_form_submit_logical_id,
        merge_and_encode_unresolved_snapshots, restore_unresolved_snapshots_from_json,
        settle_workspace_idempotent_op, workspace_operation_kind,
    };
    use client_core::IdempotencyError;

    // Tab A starts two operations:
    // - op1 stays InFlight (Pending) when page reloads / Tab B opens
    // - op2 transitions to ProtocolErrorAfterPossibleCommit (HTTP 200 truncated body)
    let mut tab_a = authed_controller("tenant-a", "user-1", "ws-1");
    let op1_payload = br#"{"secretPassword":"super-secret-value-123","target":"provider-1"}"#;
    let op1_sha = client_transport::sha256_hex(op1_payload);
    let op1_id = build_form_submit_logical_id("mcp_credentials", "/v1/mcp/credentials", &op1_sha);
    let h1 = begin_workspace_idempotent_op(
        &mut tab_a,
        &op1_id,
        workspace_operation_kind("mcp_credentials"),
        op1_payload,
        10_000,
    )
    .expect("op1 begin");

    let op2_payload = br#"{"intent":"device_estop","deviceId":"dev-9"}"#;
    let op2_sha = client_transport::sha256_hex(op2_payload);
    let op2_id = build_confirmed_intent_logical_id("device_estop:dev-9:abc", &op2_sha);
    let h2 = begin_workspace_idempotent_op(
        &mut tab_a,
        &op2_id,
        workspace_operation_kind("device_estop"),
        op2_payload,
        10_100,
    )
    .expect("op2 begin");
    settle_workspace_idempotent_op(
        &mut tab_a,
        &h2,
        &WorkspaceIdempotencySettlement::ProtocolErrorAfterPossibleCommit {
            http_status: 200,
            reason: "truncated JSON body".to_owned(),
        },
        10_200,
    );

    // Persist secret-free snapshots to simulated localStorage
    let persisted_json = merge_and_encode_unresolved_snapshots(None, &tab_a, None)
        .expect("merge must succeed")
        .expect("must produce non-empty unresolved JSON");

    // ZERO SECRETS persisted check: no CSRF token, no raw password, no raw payload
    assert!(!persisted_json.contains("secret-csrf-token"));
    assert!(!persisted_json.contains("super-secret-value-123"));
    assert!(!persisted_json.contains("secretPassword"));
    assert!(persisted_json.contains(&h1.key));
    assert!(persisted_json.contains(&h2.key));

    // Simulate Page Reload (brand-new WebAppController) -> restore_unresolved_snapshots_from_json
    let mut reloaded = authed_controller("tenant-a", "user-1", "ws-1");
    let restored_count =
        restore_unresolved_snapshots_from_json(&mut reloaded, &persisted_json, 20_000)
            .expect("restore must succeed");
    assert_eq!(restored_count, 2);

    // Previously Pending op1 is conservatively downgraded to LockedUnknown after reload
    assert_eq!(
        begin_workspace_idempotent_op(
            &mut reloaded,
            &op1_id,
            workspace_operation_kind("mcp_credentials"),
            op1_payload,
            20_100,
        ),
        Err(IdempotencyError::LockedUnknown {
            logical_op_id: h1.scoped_op.clone(),
            idempotency_key: h1.key.clone(),
        })
    );

    // Previously ProtocolErrorAfterPossibleCommit op2 remains ProtocolErrorLocked after reload
    assert_eq!(
        begin_workspace_idempotent_op(
            &mut reloaded,
            &op2_id,
            workspace_operation_kind("device_estop"),
            op2_payload,
            20_200,
        ),
        Err(IdempotencyError::ProtocolErrorLocked {
            logical_op_id: h2.scoped_op.clone(),
            idempotency_key: h2.key.clone(),
            http_status: 200,
        })
    );

    // Simulate Multi-Tab (Tab B opens concurrently while Tab A has op1 in-flight)
    let mut tab_b = authed_controller("tenant-a", "user-1", "ws-1");
    assert_eq!(
        restore_unresolved_snapshots_from_json(&mut tab_b, &persisted_json, 10_300)
            .expect("restore must succeed"),
        2
    );
    assert!(matches!(
        begin_workspace_idempotent_op(
            &mut tab_b,
            &op1_id,
            workspace_operation_kind("mcp_credentials"),
            op1_payload,
            10_350,
        ),
        Err(IdempotencyError::LockedUnknown { .. })
    ));

    // When Tab A settles op1 as Succeeded, merged storage drops op1 while keeping op2
    settle_workspace_idempotent_op(
        &mut tab_a,
        &h1,
        &WorkspaceIdempotencySettlement::Succeeded,
        10_500,
    );
    let after_settle_json =
        merge_and_encode_unresolved_snapshots(Some(&persisted_json), &tab_a, Some(&h1.scoped_op))
            .expect("merge must succeed")
            .expect("op2 still unresolved");
    assert!(!after_settle_json.contains(&h1.key));
    assert!(after_settle_json.contains(&h2.key));
}

#[test]
fn r11_idem_allows_legitimate_new_operations_different_payload_and_post_settled_repeats() {
    use client_app_web::browser_executor::{
        WorkspaceIdempotencySettlement, begin_workspace_idempotent_op,
        build_create_task_logical_id, build_workspace_action_logical_id,
        settle_workspace_idempotent_http_error, settle_workspace_idempotent_op,
        workspace_operation_kind,
    };

    let mut ctrl = authed_controller("tenant-a", "user-1", "ws-1");

    // 1. Op A enters UnknownNeedsReconciliation
    let (id_a, payload_a) =
        build_workspace_action_logical_id("skill_enable", "inst-1", None, Some(r#"{"v":1}"#));
    let h_a = begin_workspace_idempotent_op(
        &mut ctrl,
        &id_a,
        workspace_operation_kind("skill_enable"),
        payload_a.as_bytes(),
        1_000,
    )
    .expect("op A begin");
    settle_workspace_idempotent_op(
        &mut ctrl,
        &h_a,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "timeout".to_owned(),
        },
        1_100,
    );

    // 2. Different payload (Op B) is NOT blocked even while Op A is Unknown
    let (id_b, payload_b) =
        build_workspace_action_logical_id("skill_enable", "inst-1", None, Some(r#"{"v":2}"#));
    assert_ne!(id_a, id_b);
    let h_b = begin_workspace_idempotent_op(
        &mut ctrl,
        &id_b,
        workspace_operation_kind("skill_enable"),
        payload_b.as_bytes(),
        1_200,
    )
    .expect("different payload must not be blocked");

    // 3. Retryable HTTP 503 on Op B -> retry reuses the EXACT SAME idempotency_key
    settle_workspace_idempotent_http_error(&mut ctrl, &h_b, 503, "service unavailable", 1_300);
    let h_b_retry = begin_workspace_idempotent_op(
        &mut ctrl,
        &id_b,
        workspace_operation_kind("skill_enable"),
        payload_b.as_bytes(),
        1_400,
    )
    .expect("retry after 503 must succeed");
    assert_eq!(h_b_retry.key, h_b.key);

    // 4. After confirmed Succeeded, a legitimate repeat of the same task creation gets a fresh generation
    let body = br#"{"schemaVersion":"1.0","goal":"daily report"}"#;
    let body_sha = client_transport::sha256_hex(body);
    let task_id = build_create_task_logical_id(&body_sha);
    let h_t1 = begin_workspace_idempotent_op(
        &mut ctrl,
        &task_id,
        client_core::OperationKind::TaskCreate,
        body,
        2_000,
    )
    .expect("task 1 begin");
    settle_workspace_idempotent_op(
        &mut ctrl,
        &h_t1,
        &WorkspaceIdempotencySettlement::Succeeded,
        2_100,
    );

    let h_t2 = begin_workspace_idempotent_op(
        &mut ctrl,
        &task_id,
        client_core::OperationKind::TaskCreate,
        body,
        2_200,
    )
    .expect("new operation after settled Succeeded must be allowed");
    assert_ne!(h_t1.scoped_op, h_t2.scoped_op);
    assert_ne!(h_t1.key, h_t2.key);
}

#[test]
fn p1_01_reload_preserves_completed_gen_and_blocks_attempt_1_lock_without_falling_back_to_attempt_0()
 {
    use client_app_web::browser_executor::{
        WorkspaceIdempotencySettlement, begin_workspace_idempotent_op,
        build_workspace_action_logical_id, merge_and_encode_unresolved_snapshots,
        settle_workspace_idempotent_op, sync_unresolved_snapshots_from_storage_json,
        workspace_operation_kind,
    };
    use client_core::IdempotencyError;

    let mut ctrl = authed_controller("tenant-a", "user-1", "ws-1");
    let (base_id, payload) =
        build_workspace_action_logical_id("skill_enable", "inst-99", None, Some(r#"{"v":1}"#));

    // Attempt 0 succeeds -> completed_gen[base_id] becomes 1
    let h0 = begin_workspace_idempotent_op(
        &mut ctrl,
        &base_id,
        workspace_operation_kind("skill_enable"),
        payload.as_bytes(),
        1_000,
    )
    .expect("attempt 0 begin");
    assert!(h0.scoped_op.ends_with(":attempt=0"));
    settle_workspace_idempotent_op(
        &mut ctrl,
        &h0,
        &WorkspaceIdempotencySettlement::Succeeded,
        1_100,
    );
    assert_eq!(ctrl.state.idempotency.current_generation(&base_id), 1);

    // Attempt 1 starts and disconnects while in-flight -> persisted as unresolved
    let h1 = begin_workspace_idempotent_op(
        &mut ctrl,
        &base_id,
        workspace_operation_kind("skill_enable"),
        payload.as_bytes(),
        1_200,
    )
    .expect("attempt 1 begin");
    assert!(h1.scoped_op.ends_with(":attempt=1"));
    assert_ne!(h0.key, h1.key);

    let persisted = merge_and_encode_unresolved_snapshots(None, &ctrl, None)
        .expect("merge must succeed")
        .expect("must persist attempt 1 + completed_gen");

    // Simulate page reload into a fresh WebAppController
    let mut reloaded = authed_controller("tenant-a", "user-1", "ws-1");
    let restored =
        sync_unresolved_snapshots_from_storage_json(&mut reloaded, Some(&persisted), 2_000)
            .expect("sync must succeed");
    assert_eq!(restored, 1);
    assert!(reloaded.state.idempotency.current_generation(&base_id) >= 1);

    // Retrying the same action MUST be blocked fail-closed by attempt=1 lock (never attempt=0!)
    let err = begin_workspace_idempotent_op(
        &mut reloaded,
        &base_id,
        workspace_operation_kind("skill_enable"),
        payload.as_bytes(),
        2_100,
    )
    .expect_err("retry after reload must be blocked by attempt=1 lock");
    assert_eq!(
        err,
        IdempotencyError::LockedUnknown {
            logical_op_id: h1.scoped_op.clone(),
            idempotency_key: h1.key.clone(),
        }
    );
}

#[test]
fn p1_01_reload_with_no_unresolved_ops_still_restores_completed_gen_to_attempt_1() {
    use client_app_web::browser_executor::{
        WorkspaceIdempotencySettlement, begin_workspace_idempotent_op,
        build_workspace_action_logical_id, merge_and_encode_unresolved_snapshots,
        settle_workspace_idempotent_op, sync_unresolved_snapshots_from_storage_json,
        workspace_operation_kind,
    };

    let mut ctrl = authed_controller("tenant-a", "user-1", "ws-1");
    let (base_id, payload) =
        build_workspace_action_logical_id("skill_disable", "inst-55", None, Some(r#"{"v":1}"#));

    let h0 = begin_workspace_idempotent_op(
        &mut ctrl,
        &base_id,
        workspace_operation_kind("skill_disable"),
        payload.as_bytes(),
        1_000,
    )
    .expect("attempt 0 begin");
    settle_workspace_idempotent_op(
        &mut ctrl,
        &h0,
        &WorkspaceIdempotencySettlement::Succeeded,
        1_100,
    );
    assert_eq!(ctrl.state.idempotency.unresolved_count(), 0);

    // Persist after settlement (zero unresolved ops, but completed_gen[base_id] = 1)
    let persisted = merge_and_encode_unresolved_snapshots(None, &ctrl, Some(&h0.scoped_op))
        .expect("merge must succeed")
        .expect("must persist completed_gen even with zero unresolved ops");

    let mut reloaded = authed_controller("tenant-a", "user-1", "ws-1");
    let restored =
        sync_unresolved_snapshots_from_storage_json(&mut reloaded, Some(&persisted), 2_000)
            .expect("sync must succeed");
    assert_eq!(restored, 0);
    assert_eq!(reloaded.state.idempotency.current_generation(&base_id), 1);

    let h1 = begin_workspace_idempotent_op(
        &mut reloaded,
        &base_id,
        workspace_operation_kind("skill_disable"),
        payload.as_bytes(),
        2_100,
    )
    .expect("attempt 1 begin after reload");
    assert!(
        h1.scoped_op.ends_with(":attempt=1"),
        "expected :attempt=1, got {}",
        h1.scoped_op
    );
    assert_ne!(h0.key, h1.key);
}

#[test]
fn p1_02_capacity_256_blocks_new_mutations_fail_closed_without_evicting_unresolved() {
    use client_app_web::browser_executor::{
        MAX_PERSISTED_UNRESOLVED_SNAPSHOTS, begin_workspace_idempotent_op,
        decode_unresolved_snapshots_json, merge_and_encode_unresolved_snapshots,
        workspace_operation_kind,
    };
    use client_core::IdempotencyError;

    let mut ctrl = authed_controller("tenant-a", "user-1", "ws-1");
    for i in 0..MAX_PERSISTED_UNRESOLVED_SNAPSHOTS {
        let base_id = format!("ws:op:{i:04}");
        let payload = format!("payload-{i}");
        begin_workspace_idempotent_op(
            &mut ctrl,
            &base_id,
            workspace_operation_kind("create_task"),
            payload.as_bytes(),
            10_000 + i as u64,
        )
        .expect("up to 256 unresolved ops permitted");
    }
    assert_eq!(
        ctrl.state.idempotency.unresolved_count(),
        MAX_PERSISTED_UNRESOLVED_SNAPSHOTS
    );

    // 257th new mutation MUST fail closed without evicting any existing unresolved op
    let err = begin_workspace_idempotent_op(
        &mut ctrl,
        "ws:op:overflow",
        workspace_operation_kind("create_task"),
        b"overflow",
        20_000,
    )
    .expect_err("257th unresolved op must fail closed");
    assert_eq!(
        err,
        IdempotencyError::UnresolvedCapacityExceeded {
            count: MAX_PERSISTED_UNRESOLVED_SNAPSHOTS,
            limit: MAX_PERSISTED_UNRESOLVED_SNAPSHOTS,
        }
    );
    assert_eq!(
        ctrl.state.idempotency.unresolved_count(),
        MAX_PERSISTED_UNRESOLVED_SNAPSHOTS
    );

    // All 256 unresolved entries survive encode/decode with zero eviction
    let encoded = merge_and_encode_unresolved_snapshots(None, &ctrl, None)
        .expect("merge must succeed")
        .expect("must produce JSON");
    let decoded = decode_unresolved_snapshots_json(&encoded).expect("decode must succeed");
    assert_eq!(decoded.len(), MAX_PERSISTED_UNRESOLVED_SNAPSHOTS);
}

#[test]
fn p1_02_corrupt_json_and_storage_fault_block_new_mutations_until_cleared() {
    use client_app_web::browser_executor::{
        begin_workspace_idempotent_op, decode_unresolved_snapshots_json,
        sync_unresolved_snapshots_from_storage_json, workspace_operation_kind,
    };
    use client_core::{IdempotencyError, logout_and_purge};

    assert!(decode_unresolved_snapshots_json("{not-valid-json").is_err());

    let mut ctrl = authed_controller("tenant-a", "user-1", "ws-1");
    let sync_err =
        sync_unresolved_snapshots_from_storage_json(&mut ctrl, Some("{corrupt-json"), 1_000)
            .expect_err("corrupt JSON must fail closed");
    assert!(sync_err.contains("corrupt"));
    assert!(ctrl.state.idempotency.storage_fault().is_some());

    // Any new mutation must be blocked fail-closed while storage_fault is active
    let err = begin_workspace_idempotent_op(
        &mut ctrl,
        "ws:op:blocked",
        workspace_operation_kind("create_task"),
        b"payload",
        1_100,
    )
    .expect_err("mutations must be blocked while storage_fault is active");
    assert!(matches!(err, IdempotencyError::StorageFault { .. }));

    // Logout clears storage_fault
    let _ = logout_and_purge(&mut ctrl.state, None);
    assert!(ctrl.state.idempotency.storage_fault().is_none());
}

#[test]
fn p1_02_missing_storage_record_never_unlocks_in_memory_unresolved_lock_and_explicit_settlement_clears_it()
 {
    use client_app_web::browser_executor::{
        WorkspaceIdempotencySettlement, begin_workspace_idempotent_op,
        settle_workspace_idempotent_op, sync_unresolved_snapshots_from_storage_json,
        workspace_operation_kind,
    };
    use client_core::IdempotencyError;

    let mut ctrl = authed_controller("tenant-a", "user-1", "ws-1");
    let h = begin_workspace_idempotent_op(
        &mut ctrl,
        "ws:op:persist-lock",
        workspace_operation_kind("device_estop"),
        b"dev-1",
        1_000,
    )
    .expect("begin op");
    settle_workspace_idempotent_op(
        &mut ctrl,
        &h,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "network drop".to_owned(),
        },
        1_100,
    );

    // Syncing with absent storage (None) or empty storage ("[]") MUST NOT unlock the in-memory lock
    assert_eq!(
        sync_unresolved_snapshots_from_storage_json(&mut ctrl, None, 1_200).expect("sync None"),
        0
    );
    assert_eq!(
        sync_unresolved_snapshots_from_storage_json(&mut ctrl, Some("[]"), 1_300)
            .expect("sync empty"),
        0
    );
    assert!(matches!(
        begin_workspace_idempotent_op(
            &mut ctrl,
            "ws:op:persist-lock",
            workspace_operation_kind("device_estop"),
            b"dev-1",
            1_400,
        ),
        Err(IdempotencyError::LockedUnknown { .. })
    ));

    // Explicit reconciliation/settlement clears the lock
    ctrl.state
        .idempotency
        .reconcile(&h.scoped_op, true, 1_500)
        .expect("explicit server receipt reconciliation must settle Unknown lock");
    let _ = ctrl
        .state
        .idempotency
        .allocate_generation(&h.base_id, 1_500);
    let h_next = begin_workspace_idempotent_op(
        &mut ctrl,
        "ws:op:persist-lock",
        workspace_operation_kind("device_estop"),
        b"dev-1",
        1_600,
    )
    .expect("next generation allowed after explicit settlement");
    assert!(h_next.scoped_op.ends_with(":attempt=1"));
}

#[test]
fn r3_chat_submit_draft_repeated_message_generation_and_fail_closed_lock() {
    use client_app_web::browser_executor::{
        merge_and_encode_unresolved_snapshots, settle_chat_message_succeeded_in_controller,
        sync_unresolved_snapshots_from_storage_json,
    };
    use client_core::Effect;

    let mut ctrl = authed_controller("tenant-a", "user-1", "ws-1");
    ctrl.state
        .navigation
        .transition_home_to_chat("chat-repeat".to_owned(), "ch-repeat".to_owned());
    ctrl.state.chat.channel_id = Some("ch-repeat".to_owned());

    // 1. First send of "ok" succeeds with :attempt=0
    let (submitted1, effects1) =
        ctrl.handle_composer_enter_with_effects("ok", false, 13, false, 1_000);
    assert!(submitted1, "first send must succeed");
    let op_id_0 = match effects1.as_slice() {
        [Effect::PostMessage { logical_op_id, .. }] => logical_op_id.clone(),
        other => panic!("expected single PostMessage effect, got {other:?}"),
    };
    assert!(
        op_id_0.ends_with(":attempt=0"),
        "expected :attempt=0, got {op_id_0}"
    );
    assert_eq!(ctrl.state.chat.messages.len(), 1);

    // 2. While :attempt=0 is still Pending, a 2nd send of "ok" is blocked fail-closed with a visible notice
    let (submitted_pending, effects_pending) =
        ctrl.handle_composer_enter_with_effects("ok", false, 13, false, 1_050);
    assert!(
        !submitted_pending,
        "second send while Pending must be blocked"
    );
    assert!(
        matches!(effects_pending.as_slice(), [Effect::EmitNotice { .. }]),
        "expected EmitNotice when blocked while Pending, got {effects_pending:?}"
    );
    assert!(
        ctrl.last_notice.is_some(),
        "visible notice must be recorded on controller"
    );
    assert_eq!(ctrl.state.chat.messages.len(), 1);

    // 3. Settle :attempt=0 as Succeeded -> advances completed_gen to 1
    assert!(settle_chat_message_succeeded_in_controller(
        &mut ctrl, &op_id_0, 1_100
    ));
    let persisted = merge_and_encode_unresolved_snapshots(None, &ctrl, Some(&op_id_0))
        .expect("encode persisted state")
        .expect("completed_gen must be persisted");

    // 4. Sending "ok" again now uses :attempt=1 and succeeds cleanly!
    let (submitted2, effects2) =
        ctrl.handle_composer_enter_with_effects("ok", false, 13, false, 1_200);
    assert!(submitted2, "second send after first succeeded must succeed");
    let op_id_1 = match effects2.as_slice() {
        [Effect::PostMessage { logical_op_id, .. }] => logical_op_id.clone(),
        other => panic!("expected single PostMessage effect, got {other:?}"),
    };
    assert!(
        op_id_1.ends_with(":attempt=1"),
        "expected :attempt=1, got {op_id_1}"
    );
    assert_eq!(ctrl.state.chat.messages.len(), 2);

    // 5. Mark :attempt=1 Unknown -> 3rd send of "ok" is blocked fail-closed with a visible UNKNOWN notice
    ctrl.state
        .idempotency
        .mark_unknown(&op_id_1, "network drop".to_owned(), 1_250)
        .expect("mark_unknown");
    ctrl.last_notice = None;
    let (submitted_unknown, effects_unknown) =
        ctrl.handle_composer_enter_with_effects("ok", false, 13, false, 1_300);
    assert!(!submitted_unknown, "send while Unknown must be blocked");
    assert!(
        matches!(effects_unknown.as_slice(), [Effect::EmitNotice { .. }]),
        "expected EmitNotice when blocked while Unknown, got {effects_unknown:?}"
    );
    assert!(
        ctrl.last_notice
            .as_deref()
            .is_some_and(|m| m.contains("UNKNOWN")),
        "notice must explain UNKNOWN lock: {:?}",
        ctrl.last_notice
    );
    assert_eq!(ctrl.state.chat.messages.len(), 2);

    // 6. After reload, synced completed_gen ensures next send starts at :attempt=1 and corrupt JSON blocks pre-mutation
    let mut reloaded = authed_controller("tenant-a", "user-1", "ws-1");
    reloaded
        .state
        .navigation
        .transition_home_to_chat("chat-repeat".to_owned(), "ch-repeat".to_owned());
    reloaded.state.chat.channel_id = Some("ch-repeat".to_owned());
    let _ = sync_unresolved_snapshots_from_storage_json(&mut reloaded, Some(&persisted), 1_400)
        .expect("sync completed_gen");
    let (submitted_reloaded, effects_reloaded) =
        reloaded.handle_composer_enter_with_effects("ok", false, 13, false, 1_500);
    assert!(submitted_reloaded);
    match effects_reloaded.as_slice() {
        [Effect::PostMessage { logical_op_id, .. }] => {
            assert!(
                logical_op_id.ends_with(":attempt=1"),
                "reloaded send must use :attempt=1, got {logical_op_id}"
            );
        }
        other => panic!("expected PostMessage, got {other:?}"),
    }

    // Corrupt JSON storage fault blocks before mutating draft_text or pushing optimistic message
    let mut faulted = authed_controller("tenant-a", "user-1", "ws-1");
    faulted
        .state
        .navigation
        .transition_home_to_chat("chat-repeat".to_owned(), "ch-repeat".to_owned());
    faulted.state.chat.channel_id = Some("ch-repeat".to_owned());
    faulted.state.chat.draft_text = "keep-me".to_owned();
    assert!(
        sync_unresolved_snapshots_from_storage_json(&mut faulted, Some("{corrupt"), 1_600).is_err()
    );
    let (submitted_fault, effects_fault) =
        faulted.handle_composer_enter_with_effects("new-msg", false, 13, false, 1_650);
    assert!(!submitted_fault);
    assert!(matches!(
        effects_fault.as_slice(),
        [Effect::EmitNotice { .. }]
    ));
    assert_eq!(faulted.state.chat.draft_text, "keep-me");
    assert!(faulted.state.chat.messages.is_empty());
}

#[test]
fn r3_web_sse_needs_authoritative_snapshot_and_settle_not_found_no_gen_bump() {
    use client_app_web::browser_executor::{
        WorkspaceIdempotencyHandle, WorkspaceIdempotencySettlement,
        apply_chat_sse_event_with_stream_epoch, settle_workspace_idempotent_op,
    };
    use client_transport::SseFrame;
    use client_transport::sse_client::ChatSseEvent;

    // 1. apply_chat_sse_event_with_stream_epoch propagates NeedsAuthoritativeSnapshot after >256 evictions
    let mut ctrl = authed_controller("tenant-a", "user-1", "ws-1");
    ctrl.state.chat.channel_id = Some("ch-sse".to_owned());
    let session_epoch = ctrl.state.session.scope.session_epoch;
    let stream_epoch = ctrl.state.chat.stream_epoch;

    for i in 1..=270u64 {
        let mins = (i / 60) % 60;
        let secs = i % 60;
        let cur = format!("2026-12-09T00:{mins:02}:{secs:02}.000000+00:00|att-{i:04}|{i}");
        let frame = SseFrame {
            event: Some("run.state".to_owned()),
            id: Some(cur),
            data: format!(r#"{{"runId":"evict-run-{i}","state":"COMPLETED"}}"#),
            retry_ms: None,
        };
        let ev = ChatSseEvent::from_frame(&frame).expect("parse terminal run.state");
        let res = apply_chat_sse_event_with_stream_epoch(
            &mut ctrl,
            session_epoch,
            stream_epoch,
            "ch-sse",
            ev,
        );
        assert!(res.changed);
        assert!(!res.needs_authoritative_snapshot);
    }

    let cursorless_frame = SseFrame {
        event: Some("run.state".to_owned()),
        id: None,
        data: r#"{"runId":"brand-new-run","state":"RUNNING"}"#.to_owned(),
        retry_ms: None,
    };
    let ev_cursorless = ChatSseEvent::from_frame(&cursorless_frame).expect("parse cursorless");
    let res = apply_chat_sse_event_with_stream_epoch(
        &mut ctrl,
        session_epoch,
        stream_epoch,
        "ch-sse",
        ev_cursorless,
    );
    assert!(
        res.needs_authoritative_snapshot,
        "cursor-less RUNNING run after >256 evictions must signal needs_authoritative_snapshot"
    );

    // 2. settle_workspace_idempotent_op must NOT bump completed_gen when mark_succeeded returns NotFound
    let phantom = WorkspaceIdempotencyHandle {
        base_id: "ws:phantom:op".to_owned(),
        scoped_op: "ws:phantom:op:attempt=0".to_owned(),
        key: "idem-phantom-00000000000000000000000000000000".to_owned(),
    };
    assert_eq!(
        ctrl.state.idempotency.current_generation("ws:phantom:op"),
        0
    );
    settle_workspace_idempotent_op(
        &mut ctrl,
        &phantom,
        &WorkspaceIdempotencySettlement::Succeeded,
        2_000,
    );
    assert_eq!(
        ctrl.state.idempotency.current_generation("ws:phantom:op"),
        0,
        "NotFound settlement must never allocate_generation"
    );
}

#[test]
fn hotfix1_emergency_stop_independent_under_storage_fault_and_256_cap_and_confirms_only_on_backend()
{
    use client_app_web::browser_executor::{
        DeviceEmergencyStopOutcome, apply_device_emergency_stop_results,
        begin_workspace_idempotent_op, build_device_emergency_stop_request,
        parse_device_emergency_stop_confirmed, prepare_device_emergency_stop,
        sync_unresolved_snapshots_from_storage_json, workspace_operation_kind,
    };
    use client_app_web::workspace::console::render_console_tab_html;
    use client_core::{
        ConsoleSubTab, EmergencyStopStatus, IdempotencyError, MAX_UNRESOLVED_OPERATIONS,
    };

    // Unauthenticated controller cannot trigger emergency stop.
    let mut unauth = WebAppController::new();
    assert!(prepare_device_emergency_stop(&mut unauth).is_err());

    // 1. Corrupt-JSON storage_fault blocks normal mutations, but emergency stop succeeds independently!
    let mut ctrl = authed_controller("tenant-a", "user-1", "ws-1");
    assert!(
        sync_unresolved_snapshots_from_storage_json(&mut ctrl, Some("{corrupt"), 1_000).is_err()
    );
    assert!(ctrl.state.idempotency.storage_fault().is_some());
    assert!(matches!(
        begin_workspace_idempotent_op(
            &mut ctrl,
            "ws:normal:op",
            workspace_operation_kind("task_pause"),
            b"task-1",
            1_010,
        ),
        Err(IdempotencyError::StorageFault { .. })
    ));

    let (epoch, csrf) =
        prepare_device_emergency_stop(&mut ctrl).expect("estop must bypass storage_fault");
    assert_eq!(
        ctrl.state.workspace.safe_start.emergency_stop_status,
        EmergencyStopStatus::Requesting
    );
    assert!(
        !ctrl.state.workspace.safe_start.emergency_stopped,
        "emergency_stopped must NEVER be true before backend confirmation"
    );
    ctrl.state.workspace.active_console_sub_tab = ConsoleSubTab::Device;
    let html_req = render_console_tab_html(&ctrl.state.workspace);
    assert!(html_req.contains("id=\"v8-device-estop-status\""));
    assert!(html_req.contains("data-estop-status=\"requesting\""));
    assert!(html_req.contains("要求中"));

    // Request builder: POST /v1/devices/{id}/emergency-stop, CSRF present, NO Idempotency-Key, body "{}"
    let req =
        build_device_emergency_stop_request("https://app.example.com", "dev-1", csrf.as_deref())
            .expect("build estop request");
    assert_eq!(
        req.plan.url,
        "https://app.example.com/v1/devices/dev-1/emergency-stop"
    );
    assert_eq!(req.body_json.as_deref(), Some("{}"));
    assert!(
        !req.plan
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("idempotency-key")),
        "emergency stop must NOT send Idempotency-Key"
    );
    assert!(
        build_device_emergency_stop_request("https://app.example.com", "../bad", csrf.as_deref())
            .is_err()
    );

    // Response parser: ONLY device.emergencyStopped == true counts as confirmed
    assert!(parse_device_emergency_stop_confirmed(
        &serde_json::json!({ "device": { "id": "dev-1", "emergencyStopped": true } })
    ));
    assert!(!parse_device_emergency_stop_confirmed(
        &serde_json::json!({ "device": { "id": "dev-1", "emergencyStopped": false } })
    ));
    assert!(!parse_device_emergency_stop_confirmed(
        &serde_json::json!({ "ok": true })
    ));

    // Unknown (network disconnect) keeps emergency_stopped == false
    assert!(apply_device_emergency_stop_results(
        &mut ctrl,
        epoch,
        DeviceEmergencyStopOutcome::Unknown {
            confirmed_count: 0,
            unknown_count: 1,
            reason: "network disconnected".to_owned(),
        },
    ));
    assert!(!ctrl.state.workspace.safe_start.emergency_stopped);
    assert_eq!(
        ctrl.state.workspace.safe_start.emergency_stop_status,
        EmergencyStopStatus::Unknown
    );
    let html_unk = render_console_tab_html(&ctrl.state.workspace);
    assert!(html_unk.contains("data-estop-status=\"unknown\""));
    assert!(html_unk.contains("結果不明"));

    // Failed keeps emergency_stopped == false
    assert!(apply_device_emergency_stop_results(
        &mut ctrl,
        epoch,
        DeviceEmergencyStopOutcome::Failed {
            confirmed_count: 0,
            failed_count: 1,
            reason: "HTTP 500".to_owned(),
        },
    ));
    assert!(!ctrl.state.workspace.safe_start.emergency_stopped);
    assert_eq!(
        ctrl.state.workspace.safe_start.emergency_stop_status,
        EmergencyStopStatus::Failed
    );
    let html_fail = render_console_tab_html(&ctrl.state.workspace);
    assert!(html_fail.contains("data-estop-status=\"failed\""));
    assert!(html_fail.contains("停止失敗"));

    // Confirmed sets emergency_stopped == true ONLY when confirmed_count > 0
    assert!(apply_device_emergency_stop_results(
        &mut ctrl,
        epoch,
        DeviceEmergencyStopOutcome::Confirmed { confirmed_count: 2 },
    ));
    assert!(ctrl.state.workspace.safe_start.emergency_stopped);
    assert_eq!(
        ctrl.state.workspace.safe_start.emergency_stop_status,
        EmergencyStopStatus::Confirmed
    );
    let html_ok = render_console_tab_html(&ctrl.state.workspace);
    assert!(html_ok.contains("data-estop-status=\"confirmed\""));
    assert!(html_ok.contains("停止確認済み"));

    // Stale session_epoch is rejected without mutating state
    assert!(!apply_device_emergency_stop_results(
        &mut ctrl,
        epoch + 99,
        DeviceEmergencyStopOutcome::Failed {
            confirmed_count: 0,
            failed_count: 1,
            reason: "stale".to_owned(),
        },
    ));
    assert!(ctrl.state.workspace.safe_start.emergency_stopped);
    assert_eq!(
        ctrl.state.workspace.safe_start.emergency_stop_status,
        EmergencyStopStatus::Confirmed
    );

    // 2. Under MAX_UNRESOLVED_OPERATIONS (256) cap, normal mutations fail-closed while estop works!
    let mut capped = authed_controller("tenant-a", "user-1", "ws-1");
    for i in 0..MAX_UNRESOLVED_OPERATIONS {
        let base = format!("ws:cap:op-{i}");
        begin_workspace_idempotent_op(
            &mut capped,
            &base,
            workspace_operation_kind("task_pause"),
            base.as_bytes(),
            2_000 + i as u64,
        )
        .expect("fill unresolved cap");
    }
    assert!(matches!(
        begin_workspace_idempotent_op(
            &mut capped,
            "ws:cap:overflow",
            workspace_operation_kind("task_pause"),
            b"overflow",
            5_000,
        ),
        Err(IdempotencyError::UnresolvedCapacityExceeded { .. })
    ));
    let (cap_epoch, _) =
        prepare_device_emergency_stop(&mut capped).expect("estop must bypass 256 unresolved cap");
    assert_eq!(
        capped.state.workspace.safe_start.emergency_stop_status,
        EmergencyStopStatus::Requesting
    );
    assert!(!capped.state.workspace.safe_start.emergency_stopped);
    assert!(apply_device_emergency_stop_results(
        &mut capped,
        cap_epoch,
        DeviceEmergencyStopOutcome::Confirmed { confirmed_count: 1 },
    ));
    assert!(capped.state.workspace.safe_start.emergency_stopped);
}

#[test]
fn hotfix2_completed_gen_bounded_persistence_expiry_multitab_and_unresolved_protection() {
    use client_app_web::browser_executor::{
        MAX_PERSISTED_COMPLETED_GEN_ENTRIES, WorkspaceIdempotencySettlement,
        begin_workspace_idempotent_op, decode_persisted_idempotency_state_json,
        merge_and_encode_unresolved_snapshots_at, settle_workspace_idempotent_op,
        sync_unresolved_snapshots_from_storage_json, workspace_operation_kind,
    };
    use client_core::IdempotencyError;
    use client_core::idempotency::{
        CHAT_MESSAGE_SUCCEEDED_RETENTION_MS, DEFAULT_SUCCEEDED_RETENTION_MS,
    };

    let t0 = 10_000_000u64;
    let mut tab_a = authed_controller("tenant-a", "user-1", "ws-1");

    // 1. Record one non-chat op, one chat op, and one unresolved op (attempt=1)
    let h_non_chat = begin_workspace_idempotent_op(
        &mut tab_a,
        "ws:action:non_chat",
        workspace_operation_kind("task_pause"),
        b"nc",
        t0,
    )
    .unwrap();
    settle_workspace_idempotent_op(
        &mut tab_a,
        &h_non_chat,
        &WorkspaceIdempotencySettlement::Succeeded,
        t0,
    );

    let _ = tab_a
        .state
        .idempotency
        .allocate_generation("web-msg-ch1-hello", t0);

    // Unresolved op at attempt=1 whose completed_gen timestamp is t0 (very old!)
    let h_unres0 = begin_workspace_idempotent_op(
        &mut tab_a,
        "ws:action:locked_op",
        workspace_operation_kind("task_pause"),
        b"lk",
        t0,
    )
    .unwrap();
    settle_workspace_idempotent_op(
        &mut tab_a,
        &h_unres0,
        &WorkspaceIdempotencySettlement::Succeeded,
        t0,
    );
    let h_unres1 = begin_workspace_idempotent_op(
        &mut tab_a,
        "ws:action:locked_op",
        workspace_operation_kind("task_pause"),
        b"lk",
        t0 + 1,
    )
    .unwrap();
    settle_workspace_idempotent_op(
        &mut tab_a,
        &h_unres1,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "drop".to_owned(),
        },
        t0 + 2,
    );

    let persisted_t0 = merge_and_encode_unresolved_snapshots_at(None, &tab_a, None, t0 + 10)
        .expect("encode")
        .expect("non-empty");

    // 2. Reload at t0 + 25h: non-chat (24h) is pruned, chat (30d) is retained, unresolved op & its completed_gen are NEVER pruned!
    let t_25h = t0 + DEFAULT_SUCCEEDED_RETENTION_MS + 3_600_000;
    let mut reloaded_25h = authed_controller("tenant-a", "user-1", "ws-1");
    let restored =
        sync_unresolved_snapshots_from_storage_json(&mut reloaded_25h, Some(&persisted_t0), t_25h)
            .expect("sync at 25h");
    assert_eq!(restored, 1);
    assert_eq!(
        reloaded_25h
            .state
            .idempotency
            .current_generation("ws:action:non_chat"),
        0,
        "expired non-chat completedGen must be pruned at 25h"
    );
    assert_eq!(
        reloaded_25h
            .state
            .idempotency
            .current_generation("web-msg-ch1-hello"),
        1,
        "chat completedGen must be retained at 25h (30d retention)"
    );
    assert_eq!(
        reloaded_25h
            .state
            .idempotency
            .current_generation("ws:action:locked_op"),
        1,
        "unresolved op completedGen must NEVER be pruned"
    );
    assert!(matches!(
        begin_workspace_idempotent_op(
            &mut reloaded_25h,
            "ws:action:locked_op",
            workspace_operation_kind("task_pause"),
            b"lk",
            t_25h + 1,
        ),
        Err(IdempotencyError::LockedUnknown { .. })
    ));

    // Persist again at 25h -> original timestamp of web-msg-ch1-hello must NOT be reset!
    let persisted_25h =
        merge_and_encode_unresolved_snapshots_at(Some(&persisted_t0), &reloaded_25h, None, t_25h)
            .expect("encode 25h")
            .expect("non-empty");

    // 3. Reload at t0 + 30d + 1ms: chat is now pruned (expiry clock was not reset by 25h reload!),
    //    while unresolved op's completedGen is STILL preserved.
    let t_30d = t0 + CHAT_MESSAGE_SUCCEEDED_RETENTION_MS + 1;
    let mut reloaded_30d = authed_controller("tenant-a", "user-1", "ws-1");
    let _ =
        sync_unresolved_snapshots_from_storage_json(&mut reloaded_30d, Some(&persisted_25h), t_30d)
            .expect("sync at 30d");
    assert_eq!(
        reloaded_30d
            .state
            .idempotency
            .current_generation("web-msg-ch1-hello"),
        0,
        "chat completedGen must expire at 30d without reload resetting its clock"
    );
    assert_eq!(
        reloaded_30d
            .state
            .idempotency
            .current_generation("ws:action:locked_op"),
        1
    );

    // 4. Long-running usage (>512 entries) + multi-tab merge: capped to 512, oldest non-unresolved evicted,
    //    unresolved entry NEVER evicted, no generation rollback across tabs.
    let mut tab_b = authed_controller("tenant-a", "user-1", "ws-1");
    for i in 0..(MAX_PERSISTED_COMPLETED_GEN_ENTRIES + 40) {
        let base = format!("ws:bulk:{i:04}");
        let _ = tab_b
            .state
            .idempotency
            .allocate_generation(&base, t_25h + 100 + i as u64);
    }
    // Tab B bumps an entry to gen=5 while existing storage has gen=2 -> monotonic max(5, 2) = 5.
    let _ = tab_b
        .state
        .idempotency
        .ensure_generation_at_least("ws:bulk:0550", 5, t_25h + 9_999);

    let merged_json = merge_and_encode_unresolved_snapshots_at(
        Some(&persisted_25h),
        &tab_b,
        None,
        t_25h + 10_000,
    )
    .expect("merge >512")
    .expect("non-empty");
    let decoded = decode_persisted_idempotency_state_json(&merged_json).expect("decode merged");
    assert_eq!(decoded.version, 3);
    let scope_fp = client_app_web::browser_executor::workspace_logical_scope(&tab_b).fingerprint();
    let scoped = decoded
        .scoped_completed_gen
        .get(&scope_fp)
        .expect("v3 scoped_completed_gen for active scope");
    assert_eq!(scoped.entries.len(), MAX_PERSISTED_COMPLETED_GEN_ENTRIES);
    assert!(
        scoped.generation_floor >= 1,
        "evicted non-expired entries must raise scoped generation_floor"
    );
    assert_eq!(decoded.unresolved.len(), 1);
    assert_eq!(
        scoped.entries.get("ws:action:locked_op").copied(),
        Some(1),
        "unresolved op's completedGen must survive >512 capacity eviction"
    );
    assert_eq!(scoped.entries.get("ws:bulk:0550").copied(), Some(5));
}

#[test]
fn hotfix3_authoritative_reconciliation_and_logout_relogin_account_isolation() {
    use client_app_web::browser_executor::{
        TaskApprovalDto, TaskDetailDto, WorkspaceIdempotencySettlement,
        apply_messages_page_response, apply_task_approvals_response, begin_workspace_idempotent_op,
        merge_and_encode_unresolved_snapshots_at, reconcile_unresolved_from_messages_page,
        reconcile_unresolved_from_task_approvals, settle_workspace_idempotent_op,
        sync_unresolved_snapshots_from_storage_json,
    };
    use client_core::{
        Action, ApprovalItem, ApprovalStatus, Effect, OperationKind, OperationOutcome,
    };
    use client_transport::MessagePageDto;

    // 1. Chat SendMessage unknown lock -> reconciled via GET /v1/ui/channels/{id}/messages (idempotencyKey)
    let mut ctrl = authed_controller("tenant-a", "acct-1", "ws-1");
    ctrl.state
        .navigation
        .transition_home_to_chat("chat-1".to_owned(), "ch-1".to_owned());
    ctrl.state.chat.channel_id = Some("ch-1".to_owned());
    let epoch = ctrl.state.session.scope.session_epoch;

    let (submitted, effects) =
        ctrl.handle_composer_enter_with_effects("hello world", false, 13, false, 1_000);
    assert!(submitted);
    let (msg_op_id, msg_idem_key) = match effects.as_slice() {
        [
            Effect::PostMessage {
                logical_op_id,
                idempotency_key,
                ..
            },
        ] => (logical_op_id.clone(), idempotency_key.clone()),
        other => panic!("expected PostMessage, got {other:?}"),
    };
    ctrl.state
        .idempotency
        .mark_unknown_needs_reconciliation(&msg_op_id, "network drop".to_owned(), 1_100)
        .unwrap();
    assert!(ctrl.state.idempotency.is_locked_unknown(&msg_op_id));

    // Persist before logout/401 (storage is NOT cleared on logout/401!)
    let persisted = merge_and_encode_unresolved_snapshots_at(None, &ctrl, None, 1_100)
        .expect("encode")
        .expect("non-empty");

    // Simulate logout / 401 -> in-memory state purged
    let _ = ctrl.dispatch(Action::LogoutAndPurge {
        reason: Some("401".to_owned()),
    });
    assert_eq!(ctrl.state.idempotency.unresolved_count(), 0);

    // Unauthenticated session MUST restore 0 unresolved ops
    assert_eq!(
        sync_unresolved_snapshots_from_storage_json(&mut ctrl, Some(&persisted), 1_200)
            .expect("sync unauth"),
        0
    );
    assert_eq!(ctrl.state.idempotency.unresolved_count(), 0);

    // Different-account login MUST NOT see acct-1's unresolved lock
    let mut acct2 = authed_controller("tenant-a", "acct-2", "ws-1");
    assert_eq!(
        sync_unresolved_snapshots_from_storage_json(&mut acct2, Some(&persisted), 1_300)
            .expect("sync acct-2"),
        0
    );
    assert_eq!(acct2.state.idempotency.unresolved_count(), 0);

    // Same-account re-login MUST restore acct-1's unresolved lock!
    let mut relogin = authed_controller("tenant-a", "acct-1", "ws-1");
    relogin
        .state
        .navigation
        .transition_home_to_chat("chat-1".to_owned(), "ch-1".to_owned());
    relogin.state.chat.channel_id = Some("ch-1".to_owned());
    let relogin_epoch = relogin.state.session.scope.session_epoch;
    assert_eq!(
        sync_unresolved_snapshots_from_storage_json(&mut relogin, Some(&persisted), 1_400)
            .expect("sync acct-1 relogin"),
        1
    );
    assert!(relogin.state.idempotency.is_locked_unknown(&msg_op_id));

    // Reconcile via authoritative messages page carrying idempotencyKey
    let page: MessagePageDto = serde_json::from_value(serde_json::json!({
        "items": [{
            "id": "srv-msg-99",
            "spaceId": "space-1",
            "channelId": "ch-1",
            "role": "user",
            "content": "hello world",
            "createdAt": "2026-12-10T00:00:00Z",
            "idempotencyKey": msg_idem_key,
        }],
        "activeRuns": [],
        "pageInfo": {}
    }))
    .expect("construct MessagePageDto");
    let settled_msgs = reconcile_unresolved_from_messages_page(&mut relogin, &page.items, 1_500);
    assert_eq!(settled_msgs, vec![msg_op_id.clone()]);
    assert!(!relogin.state.idempotency.is_locked_unknown(&msg_op_id));
    assert_eq!(
        relogin.state.idempotency.get(&msg_op_id).unwrap().outcome,
        OperationOutcome::Succeeded {
            receipt_ref: Some("srv-msg-99".to_owned())
        }
    );
    assert!(apply_messages_page_response(
        &mut relogin,
        relogin_epoch,
        "ch-1",
        &page,
        false
    ));

    // After authoritative reconciliation, sending the same text again is unlocked at :attempt=1!
    let (submitted_next, effects_next) =
        relogin.handle_composer_enter_with_effects("hello world", false, 13, false, 1_600);
    assert!(submitted_next);
    match effects_next.as_slice() {
        [Effect::PostMessage { logical_op_id, .. }] => {
            assert!(logical_op_id.ends_with(":attempt=1"));
        }
        other => panic!("expected PostMessage attempt=1, got {other:?}"),
    }

    // 2. ApprovalDecision unknown locks -> reconciled via GET /v1/tasks/{id} approvals
    let mut appr_ctrl = authed_controller("tenant-a", "acct-1", "ws-1");
    let appr_epoch = appr_ctrl.state.session.scope.session_epoch;
    for (aid, status) in [
        ("ap-approved", ApprovalStatus::Pending),
        ("ap-expired", ApprovalStatus::Pending),
        ("ap-still-pending", ApprovalStatus::Pending),
    ] {
        appr_ctrl.state.activity.approvals.insert(
            aid.to_owned(),
            ApprovalItem {
                approval_id: aid.to_owned(),
                task_id: "task-77".to_owned(),
                summary: aid.to_owned(),
                request_sha256: "b".repeat(64),
                record_version: 1,
                goal_revision: 1,
                expires_at_ms: Some(9_999_999),
                status,
                idempotency_key: None,
                last_error: None,
            },
        );
        let _ = appr_ctrl.dispatch(Action::SubmitApprovalDecision {
            approval_id: aid.to_owned(),
            logical_op_id: format!("appr-{aid}"),
            approved: true,
            now_ms: 2_000,
        });
        let _ = client_app_web::browser_executor::record_approval_expectation(
            &mut appr_ctrl,
            &format!("appr-{aid}"),
            client_core::ApprovalDecisionExpectation {
                approval_id: aid.to_owned(),
                requested_decision: "APPROVED".to_owned(),
                expected_record_version: 1,
                request_sha256: "b".repeat(64),
                actor_user_id: "acct-1".to_owned(),
            },
        );
        appr_ctrl
            .state
            .idempotency
            .mark_unknown_needs_reconciliation(&format!("appr-{aid}"), "timeout".to_owned(), 2_010)
            .unwrap();
    }
    // Also test workspace :attempt=0 scoped ApprovalDecision
    let h_ws_appr = begin_workspace_idempotent_op(
        &mut appr_ctrl,
        "ws:action:task_approval_decide:ap-approved:sha123",
        OperationKind::ApprovalDecision,
        b"approve",
        2_020,
    )
    .unwrap();
    let _ = client_app_web::browser_executor::record_approval_expectation(
        &mut appr_ctrl,
        &h_ws_appr.scoped_op,
        client_core::ApprovalDecisionExpectation {
            approval_id: "ap-approved".to_owned(),
            requested_decision: "APPROVED".to_owned(),
            expected_record_version: 1,
            request_sha256: "b".repeat(64),
            actor_user_id: "acct-1".to_owned(),
        },
    );
    settle_workspace_idempotent_op(
        &mut appr_ctrl,
        &h_ws_appr,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "drop".to_owned(),
        },
        2_030,
    );

    let detail = TaskDetailDto {
        approvals: vec![
            TaskApprovalDto {
                id: "ap-approved".to_owned(),
                decision: "APPROVED".to_owned(),
                request_sha256: "b".repeat(64),
                record_version: serde_json::json!(2),
                expired: false,
                decided_by: Some("acct-1".to_owned()),
                ..Default::default()
            },
            TaskApprovalDto {
                id: "ap-expired".to_owned(),
                decision: "PENDING".to_owned(),
                expired: true,
                ..Default::default()
            },
            TaskApprovalDto {
                id: "ap-still-pending".to_owned(),
                decision: "PENDING".to_owned(),
                expired: false,
                ..Default::default()
            },
        ],
    };

    let settled_apprs =
        reconcile_unresolved_from_task_approvals(&mut appr_ctrl, &detail.approvals, 2_100);
    assert!(settled_apprs.contains(&"appr-ap-approved".to_owned()));
    assert!(settled_apprs.contains(&"appr-ap-expired".to_owned()));
    assert!(settled_apprs.contains(&h_ws_appr.scoped_op));
    assert!(!settled_apprs.contains(&"appr-ap-still-pending".to_owned()));

    assert!(matches!(
        appr_ctrl
            .state
            .idempotency
            .get("appr-ap-approved")
            .unwrap()
            .outcome,
        OperationOutcome::Succeeded { .. }
    ));
    assert!(matches!(
        appr_ctrl
            .state
            .idempotency
            .get("appr-ap-expired")
            .unwrap()
            .outcome,
        OperationOutcome::FailedDefinitive { .. }
    ));
    assert!(
        appr_ctrl
            .state
            .idempotency
            .is_locked_unknown("appr-ap-still-pending"),
        "PENDING approval MUST remain locked"
    );
    assert_eq!(
        appr_ctrl
            .state
            .idempotency
            .current_generation("ws:action:task_approval_decide:ap-approved:sha123"),
        1
    );
    assert!(apply_task_approvals_response(
        &mut appr_ctrl,
        appr_epoch,
        "task-77",
        &detail
    ));
    let _ = epoch;
}

// ============================================================================
// R11-Final Regression Test Suites (Pillars 1–4)
// ============================================================================

#[test]
fn r11_final_suite1_account_isolated_persistence_and_v2_to_v3_migration() {
    use client_app_web::browser_executor::{
        WorkspaceIdempotencySettlement, begin_workspace_idempotent_op,
        decode_persisted_idempotency_state_json, merge_and_encode_unresolved_snapshots_at,
        settle_workspace_idempotent_op, sync_unresolved_snapshots_from_storage_json,
        workspace_logical_scope,
    };
    use client_core::OperationKind;

    let t0 = 5_000_000u64;
    let base_id = "ws:action:skill_enable:sk-shared:deadbeef";
    let payload = b"{\"enable\":true}";

    // Account A creates an unresolved op and advances completed_gen on another op.
    let mut ctrl_a = authed_controller("tenant-1", "user-a", "ws-1");
    let scope_a_fp = workspace_logical_scope(&ctrl_a).fingerprint();
    let ha = begin_workspace_idempotent_op(
        &mut ctrl_a,
        base_id,
        OperationKind::SkillLifecycle,
        payload,
        t0,
    )
    .expect("user-a begin");
    settle_workspace_idempotent_op(
        &mut ctrl_a,
        &ha,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "timeout-a".to_owned(),
        },
        t0 + 10,
    );
    let _ = ctrl_a
        .state
        .idempotency
        .allocate_generation("ws:shared:gen", t0 + 15);
    let _ = ctrl_a
        .state
        .idempotency
        .allocate_generation("ws:shared:gen", t0 + 16);
    assert_eq!(
        ctrl_a.state.idempotency.current_generation("ws:shared:gen"),
        2
    );

    let storage_1 = merge_and_encode_unresolved_snapshots_at(None, &ctrl_a, None, t0 + 20)
        .expect("persist a")
        .expect("non-empty");

    // Account B logs in with the EXACT SAME base_id and payload -> gets its own scoped entry.
    let mut ctrl_b = authed_controller("tenant-1", "user-b", "ws-1");
    let scope_b_fp = workspace_logical_scope(&ctrl_b).fingerprint();
    assert_ne!(scope_a_fp, scope_b_fp);

    let restored_b =
        sync_unresolved_snapshots_from_storage_json(&mut ctrl_b, Some(&storage_1), t0 + 30)
            .expect("sync b");
    assert_eq!(
        restored_b, 0,
        "user-b must NEVER restore user-a unresolved locks"
    );
    assert_eq!(
        ctrl_b.state.idempotency.current_generation("ws:shared:gen"),
        0,
        "user-b must NEVER inherit user-a completedGen"
    );

    let hb = begin_workspace_idempotent_op(
        &mut ctrl_b,
        base_id,
        OperationKind::SkillLifecycle,
        payload,
        t0 + 40,
    )
    .expect("user-b begin same logical_op_id");
    assert_eq!(
        ha.scoped_op, hb.scoped_op,
        "identical logical_op_id across accounts"
    );
    assert_ne!(
        ha.key, hb.key,
        "idempotency keys must differ by scope_fingerprint"
    );
    settle_workspace_idempotent_op(
        &mut ctrl_b,
        &hb,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "timeout-b".to_owned(),
        },
        t0 + 50,
    );
    let _ = ctrl_b
        .state
        .idempotency
        .allocate_generation("ws:shared:gen", t0 + 55);

    // Multi-tab / alternating persist: BOTH (scope_a, op) and (scope_b, op) MUST coexist!
    let storage_2 =
        merge_and_encode_unresolved_snapshots_at(Some(&storage_1), &ctrl_b, None, t0 + 60)
            .expect("persist b")
            .expect("non-empty");
    let decoded_2 = decode_persisted_idempotency_state_json(&storage_2).expect("decode v3");
    assert_eq!(decoded_2.version, 3);
    assert_eq!(
        decoded_2.unresolved.len(),
        2,
        "composite key (scope_fingerprint, logical_op_id) must keep both accounts' locks"
    );
    assert_eq!(
        decoded_2.scoped_completed_gen[&scope_a_fp]
            .entries
            .get("ws:shared:gen")
            .copied(),
        Some(2)
    );
    assert_eq!(
        decoded_2.scoped_completed_gen[&scope_b_fp]
            .entries
            .get("ws:shared:gen")
            .copied(),
        Some(1)
    );

    // Account A settles its op -> MUST remove ONLY (scope_a, op) and NEVER touch Account B!
    let mut ctrl_a_relogin = authed_controller("tenant-1", "user-a", "ws-1");
    let restored_a =
        sync_unresolved_snapshots_from_storage_json(&mut ctrl_a_relogin, Some(&storage_2), t0 + 70)
            .expect("sync a relogin");
    assert_eq!(restored_a, 1);
    assert!(
        ctrl_a_relogin
            .state
            .idempotency
            .is_locked_unknown(&ha.scoped_op)
    );
    ctrl_a_relogin
        .state
        .idempotency
        .reconcile_outcome(
            &ha.scoped_op,
            client_core::ReconciliationResult::ConfirmedSucceeded {
                receipt_ref: Some("rcpt-a".to_owned()),
            },
            t0 + 80,
        )
        .unwrap();
    let storage_3 = merge_and_encode_unresolved_snapshots_at(
        Some(&storage_2),
        &ctrl_a_relogin,
        Some(&ha.scoped_op),
        t0 + 90,
    )
    .expect("persist settled a")
    .expect("non-empty");
    let decoded_3 =
        decode_persisted_idempotency_state_json(&storage_3).expect("decode after settle a");
    assert_eq!(decoded_3.unresolved.len(), 1);
    assert_eq!(decoded_3.unresolved[0].scope_fingerprint, scope_b_fp);
    assert_eq!(decoded_3.unresolved[0].logical_op_id, hb.scoped_op);
    assert_eq!(
        decoded_3.scoped_completed_gen[&scope_b_fp]
            .entries
            .get("ws:shared:gen")
            .copied(),
        Some(1)
    );

    // Account B reloads and still sees its own unresolved lock intact.
    let mut ctrl_b_relogin = authed_controller("tenant-1", "user-b", "ws-1");
    let restored_b2 = sync_unresolved_snapshots_from_storage_json(
        &mut ctrl_b_relogin,
        Some(&storage_3),
        t0 + 100,
    )
    .expect("sync b relogin");
    assert_eq!(restored_b2, 1);
    assert!(
        ctrl_b_relogin
            .state
            .idempotency
            .is_locked_unknown(&hb.scoped_op)
    );
    assert_eq!(
        ctrl_b_relogin
            .state
            .workspace
            .safe_start
            .reconciliation_status,
        client_core::ReconciliationUiStatus::UnknownLocked
    );

    // Safe v2 -> v3 migration: legacy unscoped completedGen imports into active scope without wiping others.
    let legacy_v2 = serde_json::json!({
        "version": 2,
        "unresolved": [],
        "completedGen": { "ws:legacy:op": 4 },
        "completedGenUpdatedAtMs": { "ws:legacy:op": t0 + 50 }
    })
    .to_string();
    let mut ctrl_mig = authed_controller("tenant-1", "user-mig", "ws-1");
    let _ = sync_unresolved_snapshots_from_storage_json(&mut ctrl_mig, Some(&legacy_v2), t0 + 110)
        .expect("migrate v2");
    assert_eq!(
        ctrl_mig
            .state
            .idempotency
            .current_generation("ws:legacy:op"),
        4
    );
    let encoded_v3 =
        merge_and_encode_unresolved_snapshots_at(Some(&legacy_v2), &ctrl_mig, None, t0 + 120)
            .expect("encode v3")
            .expect("non-empty");
    let decoded_v3 =
        decode_persisted_idempotency_state_json(&encoded_v3).expect("decode migrated v3");
    assert_eq!(decoded_v3.version, 3);
    assert!(decoded_v3.completed_gen.is_empty());
    let mig_fp = workspace_logical_scope(&ctrl_mig).fingerprint();
    assert_eq!(
        decoded_v3.scoped_completed_gen[&mig_fp]
            .entries
            .get("ws:legacy:op")
            .copied(),
        Some(4)
    );
}

#[test]
fn r11_final_suite2_beyond_512_and_2048_zero_rollback_across_reload_and_multitab() {
    use client_app_web::browser_executor::{
        MAX_PERSISTED_COMPLETED_GEN_ENTRIES, WorkspaceIdempotencySettlement,
        begin_workspace_idempotent_op, decode_persisted_idempotency_state_json,
        merge_and_encode_unresolved_snapshots_at, settle_workspace_idempotent_op,
        sync_unresolved_snapshots_from_storage_json, workspace_logical_scope,
    };
    use client_core::OperationKind;
    use std::collections::BTreeSet;

    let t0 = 20_000_000u64;
    let mut tab_a = authed_controller("tenant-1", "user-heavy", "ws-1");
    let scope_fp = workspace_logical_scope(&tab_a).fingerprint();
    let mut all_keys = BTreeSet::new();

    // Run 600 operations in Tab A (> 512)
    for i in 0..600u64 {
        let base = format!("ws:heavy:{i:04}");
        let h = begin_workspace_idempotent_op(
            &mut tab_a,
            &base,
            OperationKind::ArtifactControl,
            b"payload",
            t0 + i,
        )
        .expect("begin tab_a");
        assert!(all_keys.insert(h.key.clone()), "key collision at i={i}");
        settle_workspace_idempotent_op(
            &mut tab_a,
            &h,
            &WorkspaceIdempotencySettlement::Succeeded,
            t0 + i,
        );
    }

    let persisted_a = merge_and_encode_unresolved_snapshots_at(None, &tab_a, None, t0 + 700)
        .expect("persist a")
        .expect("non-empty");
    let decoded_a = decode_persisted_idempotency_state_json(&persisted_a).expect("decode a");
    let scoped_a = &decoded_a.scoped_completed_gen[&scope_fp];
    assert!(scoped_a.entries.len() <= MAX_PERSISTED_COMPLETED_GEN_ENTRIES);
    assert!(scoped_a.generation_floor >= 1);

    // Reload into Tab B and run up to 2,100 total distinct operations (> 2048)
    let mut tab_b = authed_controller("tenant-1", "user-heavy", "ws-1");
    let _ = sync_unresolved_snapshots_from_storage_json(&mut tab_b, Some(&persisted_a), t0 + 750)
        .expect("sync tab_b");
    assert_eq!(
        tab_b.state.idempotency.generation_floor().0,
        scoped_a.generation_floor
    );

    for i in 600..2_100u64 {
        let base = format!("ws:heavy:{i:04}");
        let h = begin_workspace_idempotent_op(
            &mut tab_b,
            &base,
            OperationKind::ArtifactControl,
            b"payload",
            t0 + 1_000 + i,
        )
        .expect("begin tab_b");
        assert!(all_keys.insert(h.key.clone()), "key collision at i={i}");
        settle_workspace_idempotent_op(
            &mut tab_b,
            &h,
            &WorkspaceIdempotencySettlement::Succeeded,
            t0 + 1_000 + i,
        );
    }

    let persisted_b =
        merge_and_encode_unresolved_snapshots_at(Some(&persisted_a), &tab_b, None, t0 + 5_000)
            .expect("persist b")
            .expect("non-empty");
    let decoded_b = decode_persisted_idempotency_state_json(&persisted_b).expect("decode b");
    let scoped_b = &decoded_b.scoped_completed_gen[&scope_fp];
    assert!(scoped_b.entries.len() <= MAX_PERSISTED_COMPLETED_GEN_ENTRIES);
    assert!(scoped_b.generation_floor >= scoped_a.generation_floor);

    // Reload into Tab C and re-run ws:heavy:0000 -> MUST NOT roll back or reuse any previous key!
    let mut tab_c = authed_controller("tenant-1", "user-heavy", "ws-1");
    let _ = sync_unresolved_snapshots_from_storage_json(&mut tab_c, Some(&persisted_b), t0 + 6_000)
        .expect("sync tab_c");
    assert!(
        tab_c.state.idempotency.current_generation("ws:heavy:0000") >= scoped_b.generation_floor
    );
    let h_again = begin_workspace_idempotent_op(
        &mut tab_c,
        "ws:heavy:0000",
        OperationKind::ArtifactControl,
        b"payload",
        t0 + 6_100,
    )
    .expect("re-run evicted op");
    assert!(
        all_keys.insert(h_again.key),
        "re-running evicted op after 2100 ops & reload MUST NEVER reuse an earlier idempotency key!"
    );
}

#[test]
fn r11_final_suite3_receipt_reconciliation_families_ui_and_estop_independence() {
    use client_app_web::browser_executor::{
        ReceiptLookupDto, WorkspaceIdempotencySettlement, apply_receipt_reconciliation,
        begin_workspace_idempotent_op, build_receipt_lookup_request, prepare_device_emergency_stop,
        receipt_operation_name_for_snapshot, settle_workspace_idempotent_op,
    };
    use client_app_web::workspace::console::render_console_tab_html;
    use client_core::{OperationKind, ReconciliationUiStatus};

    let mut ctrl = authed_controller("tenant-1", "user-1", "ws-1");
    let t0 = 30_000_000u64;

    // 1. Verify every Mutation family maps cleanly (and non-reconcilable families fail closed to None).
    let family_cases: [(&str, OperationKind, Option<&str>); 15] = [
        (
            "web-msg-ch1-abc",
            OperationKind::SendMessage,
            Some("chat.send_message"),
        ),
        (
            "console-task:1",
            OperationKind::TaskCreate,
            Some("task.submit"),
        ),
        (
            "appr-42",
            OperationKind::ApprovalDecision,
            Some("approval.decision"),
        ),
        (
            "skill:enable:s1",
            OperationKind::SkillLifecycle,
            Some("skill.lifecycle"),
        ),
        (
            "mkt:install:m1",
            OperationKind::McpLifecycle,
            Some("marketplace.job"),
        ),
        // R12-Final P2: direct MCP registry ops do NOT write to marketplace_jobs -> fail closed None!
        ("mcp:install:m1", OperationKind::McpLifecycle, None),
        (
            "ws:v2cap:ext.demo:chat.send:abc",
            OperationKind::CustomizationV2Capability,
            Some("ui.v2.capability"),
        ),
        ("connector:sync:c1", OperationKind::ConnectorControl, None),
        (
            "mmi-upload:u1",
            OperationKind::UploadInit,
            Some("multimodal.upload"),
        ),
        ("mmi:job:j1", OperationKind::MultimodalControl, None),
        (
            "artifact:gen:a1",
            OperationKind::ArtifactControl,
            Some("artifact.job"),
        ),
        (
            "space-proposal:sp1",
            OperationKind::StudioLifecycle,
            Some("space.proposal"),
        ),
        (
            "ws:studio_generate:g1",
            OperationKind::StudioLifecycle,
            None,
        ),
        ("ws:studio_release:r1", OperationKind::StudioLifecycle, None),
        ("notify:send:n1", OperationKind::NotificationControl, None),
    ];

    for (idx, (base, kind, expected_op_name)) in family_cases.into_iter().enumerate() {
        let h =
            begin_workspace_idempotent_op(&mut ctrl, base, kind, b"p", t0 + idx as u64).unwrap();
        settle_workspace_idempotent_op(
            &mut ctrl,
            &h,
            &WorkspaceIdempotencySettlement::Unknown {
                reason: "drop".to_owned(),
            },
            t0 + idx as u64,
        );
        let snap = ctrl
            .state
            .idempotency
            .unresolved_snapshots()
            .into_iter()
            .find(|s| s.logical_op_id == h.scoped_op)
            .unwrap();
        assert_eq!(receipt_operation_name_for_snapshot(&snap), expected_op_name);
        let req_opt = build_receipt_lookup_request("https://app.example.com", &snap).unwrap();
        if expected_op_name == Some("approval.decision")
            || expected_op_name == Some("ui.v2.capability")
        {
            // approval.decision without approval_expectation.approval_id and ui.v2.capability without
            // v2_capability_expectation.extension_id MUST fail closed to None.
            assert!(
                req_opt.is_none(),
                "{expected_op_name:?} without expectation metadata must fail closed to None"
            );
        } else if let Some(op_name) = expected_op_name {
            let req = req_opt.expect("reconcilable family must build GET receipt request");
            assert!(req.plan.url.contains("/v1/idempotency/receipts/"));
            assert!(req.plan.url.contains(&format!("operationName={op_name}")));
        } else {
            assert!(req_opt.is_none(), "unreconcilable family must return None");
        }
    }

    // 2. COMMITTED unlocks safely & advances generation
    let h_commit = begin_workspace_idempotent_op(
        &mut ctrl,
        "skill:commit-test",
        OperationKind::SkillLifecycle,
        b"x",
        t0 + 100,
    )
    .unwrap();
    settle_workspace_idempotent_op(
        &mut ctrl,
        &h_commit,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "drop".to_owned(),
        },
        t0 + 101,
    );
    let st_commit = apply_receipt_reconciliation(
        &mut ctrl,
        &h_commit.scoped_op,
        &ReceiptLookupDto {
            status: "COMMITTED".to_owned(),
            operation_name: "skill.lifecycle".to_owned(),
            operation_key: h_commit.key.clone(),
            resource_id: Some("sk-99".to_owned()),
            authoritative_proof: true,
            ..Default::default()
        },
        t0 + 110,
    );
    assert_eq!(st_commit, ReconciliationUiStatus::ConfirmedCommitted);
    assert!(
        !ctrl
            .state
            .idempotency
            .is_locked_unknown(&h_commit.scoped_op)
    );
    assert_eq!(
        ctrl.state
            .idempotency
            .current_generation("skill:commit-test"),
        1
    );

    // 3. IN_PROGRESS keeps locked (NEVER unlocks, NEVER advances generation)
    let h_prog = begin_workspace_idempotent_op(
        &mut ctrl,
        "artifact:in-prog",
        OperationKind::ArtifactControl,
        b"x",
        t0 + 120,
    )
    .unwrap();
    settle_workspace_idempotent_op(
        &mut ctrl,
        &h_prog,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "drop".to_owned(),
        },
        t0 + 121,
    );
    let st_prog = apply_receipt_reconciliation(
        &mut ctrl,
        &h_prog.scoped_op,
        &ReceiptLookupDto {
            status: "IN_PROGRESS".to_owned(),
            operation_name: "artifact.job".to_owned(),
            operation_key: h_prog.key.clone(),
            ..Default::default()
        },
        t0 + 130,
    );
    assert_eq!(st_prog, ReconciliationUiStatus::InProgress);
    assert!(ctrl.state.idempotency.is_locked_unknown(&h_prog.scoped_op));
    assert_eq!(
        ctrl.state
            .idempotency
            .current_generation("artifact:in-prog"),
        0
    );

    // 4. NOT_FOUND and EXPIRED keep locked as Unreconcilable (NEVER treated as not-executed!)
    for (label, status) in [
        ("artifact:not-found", "NOT_FOUND"),
        ("artifact:expired", "EXPIRED"),
    ] {
        let h = begin_workspace_idempotent_op(
            &mut ctrl,
            label,
            OperationKind::ArtifactControl,
            b"x",
            t0 + 140,
        )
        .unwrap();
        settle_workspace_idempotent_op(
            &mut ctrl,
            &h,
            &WorkspaceIdempotencySettlement::Unknown {
                reason: "drop".to_owned(),
            },
            t0 + 141,
        );
        let st = apply_receipt_reconciliation(
            &mut ctrl,
            &h.scoped_op,
            &ReceiptLookupDto {
                status: status.to_owned(),
                operation_name: "artifact.job".to_owned(),
                operation_key: h.key.clone(),
                absence_proves_not_executed: false,
                ..Default::default()
            },
            t0 + 150,
        );
        assert_eq!(st, ReconciliationUiStatus::Unreconcilable);
        assert!(
            ctrl.state.idempotency.is_locked_unknown(&h.scoped_op),
            "{status} MUST keep operation locked"
        );
        assert_eq!(ctrl.state.idempotency.current_generation(label), 0);
    }

    // 5. Console UI renders #v8-reconcile-unresolved-btn and #v8-reconciliation-status badge
    let html = render_console_tab_html(&ctrl.state.workspace);
    assert!(html.contains("id=\"v8-reconcile-unresolved-btn\""));
    assert!(html.contains("id=\"v8-reconciliation-status\""));
    assert!(html.contains("data-reconcile-status=\"unreconcilable\""));

    // 6. Device emergency stop independent path remains unaffected even with locked ops & storage_fault
    ctrl.state.idempotency.set_storage_fault("simulated fault");
    assert!(prepare_device_emergency_stop(&mut ctrl).is_ok());
}

#[test]
fn r11_final_suite4_strict_approval_reconciliation() {
    use client_app_web::browser_executor::{
        ReceiptApprovalDto, ReceiptLookupDto, TaskApprovalDto, WorkspaceIdempotencySettlement,
        apply_receipt_reconciliation, begin_workspace_idempotent_op,
        reconcile_unresolved_from_task_approvals, record_approval_expectation,
        settle_workspace_idempotent_op,
    };
    use client_core::{
        ApprovalDecisionExpectation, OperationKind, OperationOutcome, ReconciliationUiStatus,
    };

    let t0 = 40_000_000u64;
    let sha_ok = "a".repeat(64);
    let sha_bad = "f".repeat(64);

    let make_unknown_approval = |ctrl: &mut WebAppController,
                                 base: &str,
                                 exp: Option<ApprovalDecisionExpectation>,
                                 ts: u64|
     -> String {
        let h = begin_workspace_idempotent_op(
            ctrl,
            base,
            OperationKind::ApprovalDecision,
            base.as_bytes(),
            ts,
        )
        .unwrap();
        if let Some(e) = exp {
            assert!(record_approval_expectation(ctrl, &h.scoped_op, e));
        }
        settle_workspace_idempotent_op(
            ctrl,
            &h,
            &WorkspaceIdempotencySettlement::Unknown {
                reason: "timeout".to_owned(),
            },
            ts + 1,
        );
        h.scoped_op
    };

    let mut ctrl = authed_controller("tenant-1", "actor-a", "ws-1");

    // 1. Exact match (decision + actor + version + digest) -> ConfirmedSucceeded
    let op_match = make_unknown_approval(
        &mut ctrl,
        "approval:ap-match",
        Some(ApprovalDecisionExpectation {
            approval_id: "ap-match".to_owned(),
            requested_decision: "APPROVED".to_owned(),
            expected_record_version: 3,
            request_sha256: sha_ok.clone(),
            actor_user_id: "actor-a".to_owned(),
        }),
        t0,
    );
    // 2. Mismatched decision (requested APPROVED, server REJECTED) -> APPROVAL_DECISION_CONFLICT
    let op_bad_dec = make_unknown_approval(
        &mut ctrl,
        "approval:ap-bad-dec",
        Some(ApprovalDecisionExpectation {
            approval_id: "ap-bad-dec".to_owned(),
            requested_decision: "APPROVED".to_owned(),
            expected_record_version: 1,
            request_sha256: sha_ok.clone(),
            actor_user_id: "actor-a".to_owned(),
        }),
        t0 + 10,
    );
    // 3. Different decided_by actor -> APPROVAL_DECISION_CONFLICT
    let op_bad_actor = make_unknown_approval(
        &mut ctrl,
        "approval:ap-bad-actor",
        Some(ApprovalDecisionExpectation {
            approval_id: "ap-bad-actor".to_owned(),
            requested_decision: "APPROVED".to_owned(),
            expected_record_version: 1,
            request_sha256: sha_ok.clone(),
            actor_user_id: "actor-a".to_owned(),
        }),
        t0 + 20,
    );
    // 4. Mismatched request_sha256 -> APPROVAL_DECISION_CONFLICT
    let op_bad_sha = make_unknown_approval(
        &mut ctrl,
        "approval:ap-bad-sha",
        Some(ApprovalDecisionExpectation {
            approval_id: "ap-bad-sha".to_owned(),
            requested_decision: "APPROVED".to_owned(),
            expected_record_version: 1,
            request_sha256: sha_ok.clone(),
            actor_user_id: "actor-a".to_owned(),
        }),
        t0 + 30,
    );
    // 5. Mismatched record_version -> APPROVAL_DECISION_CONFLICT
    let op_bad_ver = make_unknown_approval(
        &mut ctrl,
        "approval:ap-bad-ver",
        Some(ApprovalDecisionExpectation {
            approval_id: "ap-bad-ver".to_owned(),
            requested_decision: "APPROVED".to_owned(),
            expected_record_version: 1,
            request_sha256: sha_ok.clone(),
            actor_user_id: "actor-a".to_owned(),
        }),
        t0 + 40,
    );
    // 6. EXPIRED -> APPROVAL_EXPIRED
    let op_exp = make_unknown_approval(
        &mut ctrl,
        "approval:ap-exp",
        Some(ApprovalDecisionExpectation {
            approval_id: "ap-exp".to_owned(),
            requested_decision: "APPROVED".to_owned(),
            expected_record_version: 1,
            request_sha256: sha_ok.clone(),
            actor_user_id: "actor-a".to_owned(),
        }),
        t0 + 50,
    );
    // 7. REVOKED -> APPROVAL_REVOKED
    let op_rev = make_unknown_approval(
        &mut ctrl,
        "approval:ap-rev",
        Some(ApprovalDecisionExpectation {
            approval_id: "ap-rev".to_owned(),
            requested_decision: "APPROVED".to_owned(),
            expected_record_version: 1,
            request_sha256: sha_ok.clone(),
            actor_user_id: "actor-a".to_owned(),
        }),
        t0 + 60,
    );
    // 8. PENDING -> stays locked
    let op_pend = make_unknown_approval(
        &mut ctrl,
        "approval:ap-pend",
        Some(ApprovalDecisionExpectation {
            approval_id: "ap-pend".to_owned(),
            requested_decision: "APPROVED".to_owned(),
            expected_record_version: 1,
            request_sha256: sha_ok.clone(),
            actor_user_id: "actor-a".to_owned(),
        }),
        t0 + 70,
    );
    // 9. Legacy snapshot with NO expectation -> stays conservatively locked!
    let op_legacy = make_unknown_approval(&mut ctrl, "approval:ap-legacy", None, t0 + 80);

    let approvals = vec![
        TaskApprovalDto {
            id: "ap-match".to_owned(),
            decision: "APPROVED".to_owned(),
            request_sha256: sha_ok.clone(),
            record_version: serde_json::json!(4),
            decided_by: Some("actor-a".to_owned()),
            ..Default::default()
        },
        TaskApprovalDto {
            id: "ap-bad-dec".to_owned(),
            decision: "REJECTED".to_owned(),
            request_sha256: sha_ok.clone(),
            record_version: serde_json::json!(2),
            decided_by: Some("actor-a".to_owned()),
            ..Default::default()
        },
        TaskApprovalDto {
            id: "ap-bad-actor".to_owned(),
            decision: "APPROVED".to_owned(),
            request_sha256: sha_ok.clone(),
            record_version: serde_json::json!(2),
            decided_by: Some("actor-other".to_owned()),
            ..Default::default()
        },
        TaskApprovalDto {
            id: "ap-bad-sha".to_owned(),
            decision: "APPROVED".to_owned(),
            request_sha256: sha_bad,
            record_version: serde_json::json!(2),
            decided_by: Some("actor-a".to_owned()),
            ..Default::default()
        },
        TaskApprovalDto {
            id: "ap-bad-ver".to_owned(),
            decision: "APPROVED".to_owned(),
            request_sha256: sha_ok.clone(),
            record_version: serde_json::json!(9),
            decided_by: Some("actor-a".to_owned()),
            ..Default::default()
        },
        TaskApprovalDto {
            id: "ap-exp".to_owned(),
            decision: "EXPIRED".to_owned(),
            expired: true,
            ..Default::default()
        },
        TaskApprovalDto {
            id: "ap-rev".to_owned(),
            decision: "REVOKED".to_owned(),
            ..Default::default()
        },
        TaskApprovalDto {
            id: "ap-pend".to_owned(),
            decision: "PENDING".to_owned(),
            ..Default::default()
        },
        TaskApprovalDto {
            id: "ap-legacy".to_owned(),
            decision: "APPROVED".to_owned(),
            request_sha256: sha_ok.clone(),
            record_version: serde_json::json!(2),
            decided_by: Some("actor-a".to_owned()),
            ..Default::default()
        },
    ];

    let _ = reconcile_unresolved_from_task_approvals(&mut ctrl, &approvals, t0 + 200);

    assert!(matches!(
        ctrl.state.idempotency.get(&op_match).unwrap().outcome,
        OperationOutcome::Succeeded { .. }
    ));
    for (label, op) in [
        ("bad_dec", &op_bad_dec),
        ("bad_actor", &op_bad_actor),
        ("bad_sha", &op_bad_sha),
        ("bad_ver", &op_bad_ver),
    ] {
        match &ctrl.state.idempotency.get(op).unwrap().outcome {
            OperationOutcome::FailedDefinitive { error_code, .. } => {
                assert_eq!(
                    error_code.as_deref(),
                    Some("APPROVAL_DECISION_CONFLICT"),
                    "{label} must fail with APPROVAL_DECISION_CONFLICT"
                );
            }
            other => panic!("{label} expected FailedDefinitive conflict, got {other:?}"),
        }
    }
    match &ctrl.state.idempotency.get(&op_exp).unwrap().outcome {
        OperationOutcome::FailedDefinitive { error_code, .. } => {
            assert_eq!(error_code.as_deref(), Some("APPROVAL_EXPIRED"));
        }
        other => panic!("expected APPROVAL_EXPIRED, got {other:?}"),
    }
    match &ctrl.state.idempotency.get(&op_rev).unwrap().outcome {
        OperationOutcome::FailedDefinitive { error_code, .. } => {
            assert_eq!(error_code.as_deref(), Some("APPROVAL_REVOKED"));
        }
        other => panic!("expected APPROVAL_REVOKED, got {other:?}"),
    }
    assert!(ctrl.state.idempotency.is_locked_unknown(&op_pend));
    assert!(
        ctrl.state.idempotency.is_locked_unknown(&op_legacy),
        "legacy snapshot without ApprovalDecisionExpectation must stay locked"
    );

    // Also verify apply_receipt_reconciliation delegates approval.decision strictly!
    let op_rcpt_conflict = make_unknown_approval(
        &mut ctrl,
        "approval:ap-rcpt-conflict",
        Some(ApprovalDecisionExpectation {
            approval_id: "ap-rcpt-conflict".to_owned(),
            requested_decision: "APPROVED".to_owned(),
            expected_record_version: 2,
            request_sha256: sha_ok,
            actor_user_id: "actor-a".to_owned(),
        }),
        t0 + 300,
    );
    let st_conflict = apply_receipt_reconciliation(
        &mut ctrl,
        &op_rcpt_conflict,
        &ReceiptLookupDto {
            status: "COMMITTED".to_owned(),
            operation_name: "approval.decision".to_owned(),
            operation_key: "ap-rcpt-conflict".to_owned(),
            authoritative_proof: true,
            approval: Some(ReceiptApprovalDto {
                id: "ap-rcpt-conflict".to_owned(),
                decision: "REJECTED".to_owned(),
                request_sha256: "a".repeat(64),
                record_version: serde_json::json!(3),
                expired: false,
                decided_by: Some("actor-a".to_owned()),
            }),
            ..Default::default()
        },
        t0 + 310,
    );
    assert_eq!(st_conflict, ReconciliationUiStatus::Unreconcilable);
    match &ctrl
        .state
        .idempotency
        .get(&op_rcpt_conflict)
        .unwrap()
        .outcome
    {
        OperationOutcome::FailedDefinitive { error_code, .. } => {
            assert_eq!(error_code.as_deref(), Some("APPROVAL_DECISION_CONFLICT"));
        }
        other => panic!("receipt conflict expected APPROVAL_DECISION_CONFLICT, got {other:?}"),
    }
}

#[test]
fn r11_final_round2_approval_lookup_uses_uuid_http409_not_succeeded_and_incomplete_expectation_locked()
 {
    use client_app_web::browser_executor::{
        ReceiptApprovalDto, ReceiptLookupDto, WorkspaceIdempotencySettlement,
        apply_receipt_reconciliation, begin_workspace_idempotent_op, build_receipt_lookup_request,
        settle_workspace_idempotent_op,
    };
    use client_core::{
        ApprovalDecisionExpectation, OperationKind, OperationOutcome, ReconciliationUiStatus,
    };

    let mut ctrl = authed_controller("tenant-r2", "user-r2", "ws-r2");
    let t0 = 40_000_000u64;
    let approval_uuid = "11111111-2222-4333-8444-555555555555";

    // Finding #1: approval.decision MUST use approval_id UUID as {operation_key} (not idem-apr-...)
    // and accept matching approval DTO (both with ap.id populated and resource_id fallback).
    let h_ap = begin_workspace_idempotent_op(
        &mut ctrl,
        "approval:r2-1",
        OperationKind::ApprovalDecision,
        b"approve",
        t0,
    )
    .unwrap();
    let exp = ApprovalDecisionExpectation {
        approval_id: approval_uuid.to_owned(),
        requested_decision: "APPROVED".to_owned(),
        request_sha256: "sha-r2-ok".to_owned(),
        expected_record_version: 3,
        actor_user_id: "user-r2".to_owned(),
    };
    ctrl.state
        .idempotency
        .set_approval_expectation(&h_ap.scoped_op, exp);
    settle_workspace_idempotent_op(
        &mut ctrl,
        &h_ap,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "drop".to_owned(),
        },
        t0 + 1,
    );
    let snap = ctrl
        .state
        .idempotency
        .unresolved_snapshots()
        .into_iter()
        .find(|s| s.logical_op_id == h_ap.scoped_op)
        .unwrap();
    let req = build_receipt_lookup_request("https://app.example.com", &snap)
        .unwrap()
        .expect("approval.decision with approval_expectation must build receipt request");
    assert!(
        req.plan.url.contains(&format!(
            "/v1/idempotency/receipts/{approval_uuid}?operationName=approval.decision"
        )),
        "approval lookup must use approval UUID, got: {}",
        req.plan.url
    );
    let st_ok = apply_receipt_reconciliation(
        &mut ctrl,
        &h_ap.scoped_op,
        &ReceiptLookupDto {
            status: "COMMITTED".to_owned(),
            operation_name: "approval.decision".to_owned(),
            operation_key: approval_uuid.to_owned(),
            http_status: Some(200),
            resource_id: Some(approval_uuid.to_owned()),
            authoritative_proof: true,
            approval: Some(ReceiptApprovalDto {
                id: approval_uuid.to_owned(),
                decision: "APPROVED".to_owned(),
                request_sha256: "sha-r2-ok".to_owned(),
                record_version: serde_json::json!(4),
                expired: false,
                decided_by: Some("user-r2".to_owned()),
            }),
            ..Default::default()
        },
        t0 + 2,
    );
    assert_eq!(st_ok, ReconciliationUiStatus::ConfirmedCommitted);
    assert!(matches!(
        ctrl.state.idempotency.get(&h_ap.scoped_op).unwrap().outcome,
        OperationOutcome::Succeeded { .. }
    ));

    // Finding #2: COMMITTED receipt with httpStatus=409 MUST reconcile as FailedDefinitive, NOT Succeeded.
    let h_fail = begin_workspace_idempotent_op(
        &mut ctrl,
        "artifact:r2-failed-job",
        OperationKind::ArtifactControl,
        b"gen",
        t0 + 10,
    )
    .unwrap();
    settle_workspace_idempotent_op(
        &mut ctrl,
        &h_fail,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "drop".to_owned(),
        },
        t0 + 11,
    );
    let gen_before = ctrl
        .state
        .idempotency
        .current_generation("artifact:r2-failed-job");
    let st_409 = apply_receipt_reconciliation(
        &mut ctrl,
        &h_fail.scoped_op,
        &ReceiptLookupDto {
            status: "COMMITTED".to_owned(),
            operation_name: "artifact.job".to_owned(),
            operation_key: h_fail.key.clone(),
            http_status: Some(409),
            resource_id: Some("job-failed-1".to_owned()),
            authoritative_proof: true,
            ..Default::default()
        },
        t0 + 12,
    );
    assert_eq!(st_409, ReconciliationUiStatus::Unreconcilable);
    assert!(
        matches!(
            ctrl.state
                .idempotency
                .get(&h_fail.scoped_op)
                .unwrap()
                .outcome,
            OperationOutcome::FailedDefinitive {
                http_status: Some(409),
                ..
            }
        ),
        "COMMITTED with httpStatus=409 must settle to FailedDefinitive"
    );
    assert_eq!(
        ctrl.state
            .idempotency
            .current_generation("artifact:r2-failed-job"),
        gen_before,
        "Failed terminal receipt must NOT advance completed generation as a success"
    );

    // Finding #4: Partially populated ApprovalDecisionExpectation (empty sha / version=0 / empty actor)
    // MUST stay conservatively UnknownLocked (never fail open).
    let partial_cases = [
        ApprovalDecisionExpectation {
            approval_id: approval_uuid.to_owned(),
            requested_decision: "APPROVED".to_owned(),
            request_sha256: String::new(),
            expected_record_version: 3,
            actor_user_id: "user-r2".to_owned(),
        },
        ApprovalDecisionExpectation {
            approval_id: approval_uuid.to_owned(),
            requested_decision: "APPROVED".to_owned(),
            request_sha256: "sha-r2-ok".to_owned(),
            expected_record_version: 0,
            actor_user_id: "user-r2".to_owned(),
        },
        ApprovalDecisionExpectation {
            approval_id: approval_uuid.to_owned(),
            requested_decision: "APPROVED".to_owned(),
            request_sha256: "sha-r2-ok".to_owned(),
            expected_record_version: 3,
            actor_user_id: String::new(),
        },
    ];
    for (i, partial_exp) in partial_cases.into_iter().enumerate() {
        let base = format!("approval:r2-partial-{i}");
        let h_p = begin_workspace_idempotent_op(
            &mut ctrl,
            &base,
            OperationKind::ApprovalDecision,
            b"approve",
            t0 + 20 + i as u64,
        )
        .unwrap();
        ctrl.state
            .idempotency
            .set_approval_expectation(&h_p.scoped_op, partial_exp);
        settle_workspace_idempotent_op(
            &mut ctrl,
            &h_p,
            &WorkspaceIdempotencySettlement::Unknown {
                reason: "drop".to_owned(),
            },
            t0 + 21 + i as u64,
        );
        let st = apply_receipt_reconciliation(
            &mut ctrl,
            &h_p.scoped_op,
            &ReceiptLookupDto {
                status: "COMMITTED".to_owned(),
                operation_name: "approval.decision".to_owned(),
                operation_key: approval_uuid.to_owned(),
                http_status: Some(200),
                resource_id: Some(approval_uuid.to_owned()),
                authoritative_proof: true,
                approval: Some(ReceiptApprovalDto {
                    id: approval_uuid.to_owned(),
                    decision: "APPROVED".to_owned(),
                    request_sha256: "sha-r2-ok".to_owned(),
                    record_version: serde_json::json!(4),
                    expired: false,
                    decided_by: Some("user-r2".to_owned()),
                }),
                ..Default::default()
            },
            t0 + 22 + i as u64,
        );
        assert_eq!(
            st,
            ReconciliationUiStatus::UnknownLocked,
            "partial expectation #{i} must stay conservatively locked"
        );
        assert!(
            ctrl.state
                .idempotency
                .get(&h_p.scoped_op)
                .unwrap()
                .outcome
                .is_unresolved()
        );
    }
}

#[test]
fn r12_final_v2_capability_unified_idempotency_strict_receipt_and_v2_v3_isolation() {
    use client_app_web::browser_executor::{
        ReceiptLookupDto, ReceiptScopeDto, WorkspaceIdempotencySettlement,
        apply_receipt_reconciliation, begin_v2_capability_idempotent_op,
        build_receipt_lookup_request, decode_persisted_idempotency_state_json,
        is_readonly_v2_capability, merge_and_encode_unresolved_snapshots_at,
        settle_workspace_idempotent_op, sync_unresolved_snapshots_from_storage_json,
        workspace_logical_scope,
    };
    use client_app_web::customization_v2_ui::render_v2_unresolved_capability_recovery_html;
    use client_core::{IdempotencyError, OperationKind, OperationOutcome, ReconciliationUiStatus};

    assert!(is_readonly_v2_capability("context.usage.read"));
    assert!(is_readonly_v2_capability("usage.summary.read"));
    assert!(is_readonly_v2_capability("agent.task.read"));
    assert!(!is_readonly_v2_capability("chat.message.translate"));

    let mut ctrl = authed_controller("tenant-r12", "user-r12", "ws-r12");
    let t0 = 50_000_000u64;
    let payload = serde_json::json!({"chatId": "c1", "text": "hello"});
    let release_sha = "f".repeat(64);

    // 1. Begin side-effect capability -> deterministic idem-v2c-* key + V2CapabilityExpectation
    let (h1, exp1) = begin_v2_capability_idempotent_op(
        &mut ctrl,
        "ext.translator",
        "chat.message.translate",
        &release_sha,
        3,
        &payload,
        t0,
    )
    .expect("begin v2 cap");
    assert!(h1.key.starts_with("idem-v2c-"));
    assert!(
        h1.base_id
            .starts_with("ws:v2cap:ext.translator:chat.message.translate:")
    );
    assert_eq!(exp1.operation_id, h1.key);

    // Blind double-click while Pending MUST fail closed!
    let dup = begin_v2_capability_idempotent_op(
        &mut ctrl,
        "ext.translator",
        "chat.message.translate",
        &release_sha,
        3,
        &payload,
        t0 + 1,
    );
    assert!(matches!(dup, Err(IdempotencyError::AlreadyInFlight { .. })));

    // 2. 409 confirmation challenge settles as FailedRetryable -> retry preserves EXACT SAME key!
    settle_workspace_idempotent_op(
        &mut ctrl,
        &h1,
        &WorkspaceIdempotencySettlement::FailedRetryable {
            http_status: Some(409),
            reason: "user confirmation required".to_owned(),
        },
        t0 + 2,
    );
    let (h1_retry, _) = begin_v2_capability_idempotent_op(
        &mut ctrl,
        "ext.translator",
        "chat.message.translate",
        &release_sha,
        3,
        &payload,
        t0 + 3,
    )
    .expect("retry after 409 confirmation");
    assert_eq!(
        h1_retry.key, h1.key,
        "confirmed retry MUST reuse exact same idem-v2c key"
    );

    // 3. Network drop -> Unknown lock persisted to v3 JSON with V2CapabilityExpectation!
    settle_workspace_idempotent_op(
        &mut ctrl,
        &h1_retry,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "network timeout".to_owned(),
        },
        t0 + 4,
    );
    // Blind retry on Unknown MUST fail closed (never issue fresh key)!
    let blocked_unknown = begin_v2_capability_idempotent_op(
        &mut ctrl,
        "ext.translator",
        "chat.message.translate",
        &release_sha,
        3,
        &payload,
        t0 + 5,
    );
    assert!(matches!(
        blocked_unknown,
        Err(IdempotencyError::LockedUnknown { .. })
    ));

    let v3_json = merge_and_encode_unresolved_snapshots_at(None, &ctrl, None, t0 + 6)
        .expect("encode v3")
        .expect("non-empty");

    // Restore into fresh controller after reload
    let mut ctrl_reloaded = authed_controller("tenant-r12", "user-r12", "ws-r12");
    let restored =
        sync_unresolved_snapshots_from_storage_json(&mut ctrl_reloaded, Some(&v3_json), t0 + 10)
            .expect("restore v3");
    assert_eq!(restored, 1);

    let snap = ctrl_reloaded
        .state
        .idempotency
        .unresolved_snapshots()
        .into_iter()
        .find(|s| s.logical_op_id == h1_retry.scoped_op)
        .expect("restored v2 snapshot");
    assert_eq!(snap.kind, OperationKind::CustomizationV2Capability);
    assert_eq!(snap.v2_capability_expectation.as_ref(), Some(&exp1));

    // Product recovery UI renders CUI-T18-safe button with data-v2-reconcile-capability-receipt
    let recovery_html = render_v2_unresolved_capability_recovery_html(std::slice::from_ref(&snap));
    assert!(recovery_html.contains(r#"data-v2-reconcile-capability-receipt="true""#));
    assert!(recovery_html.contains(&format!(r#"data-operation-key="{}""#, h1_retry.key)));
    assert!(recovery_html.contains(r#"data-extension-id="ext.translator""#));
    assert!(
        ctrl_reloaded
            .cui_t18
            .audit_dom_fragment(&recovery_html)
            .is_ok()
    );

    // build_receipt_lookup_request emits ?operationName=ui.v2.capability&extensionId=ext.translator
    let lookup_req = build_receipt_lookup_request("https://app.example.com", &snap)
        .expect("build lookup")
        .expect("v2 cap lookup present");
    assert_eq!(
        lookup_req.plan.url,
        format!(
            "https://app.example.com/v1/idempotency/receipts/{}?operationName=ui.v2.capability&extensionId=ext.translator",
            h1_retry.key
        )
    );

    // 4. Strict fail-closed receipt verification: ANY mismatch or authoritativeProof=false stays UnknownLocked!
    let base_valid_receipt = ReceiptLookupDto {
        status: "COMMITTED".to_owned(),
        outcome_classification: Some("COMMITTED_SUCCESS".to_owned()),
        operation_name: "ui.v2.capability".to_owned(),
        operation_key: h1_retry.key.clone(),
        extension_id: Some("ext.translator".to_owned()),
        capability_id: Some("chat.message.translate".to_owned()),
        operation_id: Some(h1_retry.key.clone()),
        payload_sha256: Some(exp1.payload_sha256.clone()),
        artifact_sha256: Some(release_sha.clone()),
        scope: Some(ReceiptScopeDto {
            tenant_id: "tenant-r12".to_owned(),
            user_id: "user-r12".to_owned(),
            workspace_id: "ws-r12".to_owned(),
        }),
        http_status: Some(200),
        resource_id: Some("res-v2-1".to_owned()),
        authoritative_proof: true,
        absence_proves_not_executed: false,
        ..Default::default()
    };

    let bad_receipts = [
        ReceiptLookupDto {
            authoritative_proof: false,
            ..base_valid_receipt.clone()
        },
        ReceiptLookupDto {
            operation_key: "idem-v2c-wrong".to_owned(),
            ..base_valid_receipt.clone()
        },
        ReceiptLookupDto {
            operation_name: "skill.lifecycle".to_owned(),
            ..base_valid_receipt.clone()
        },
        ReceiptLookupDto {
            extension_id: Some("ext.other".to_owned()),
            ..base_valid_receipt.clone()
        },
        ReceiptLookupDto {
            capability_id: Some("other.cap".to_owned()),
            ..base_valid_receipt.clone()
        },
        ReceiptLookupDto {
            operation_id: Some("wrong-op".to_owned()),
            ..base_valid_receipt.clone()
        },
        ReceiptLookupDto {
            payload_sha256: Some("0".repeat(64)),
            ..base_valid_receipt.clone()
        },
        ReceiptLookupDto {
            artifact_sha256: Some("1".repeat(64)),
            ..base_valid_receipt.clone()
        },
        ReceiptLookupDto {
            scope: Some(ReceiptScopeDto {
                tenant_id: "tenant-other".to_owned(),
                user_id: "user-r12".to_owned(),
                workspace_id: "ws-r12".to_owned(),
            }),
            ..base_valid_receipt.clone()
        },
        ReceiptLookupDto {
            status: "OUTCOME_UNKNOWN".to_owned(),
            ..base_valid_receipt.clone()
        },
        ReceiptLookupDto {
            outcome_classification: Some("OUTCOME_UNKNOWN".to_owned()),
            ..base_valid_receipt.clone()
        },
    ];
    for (idx, bad) in bad_receipts.iter().enumerate() {
        let st = apply_receipt_reconciliation(
            &mut ctrl_reloaded,
            &h1_retry.scoped_op,
            bad,
            t0 + 20 + idx as u64,
        );
        assert_eq!(
            st,
            ReconciliationUiStatus::UnknownLocked,
            "bad receipt #{idx} must stay UnknownLocked"
        );
        assert!(
            ctrl_reloaded
                .state
                .idempotency
                .is_locked_unknown(&h1_retry.scoped_op)
        );
    }

    // Valid COMMITTED + COMMITTED_SUCCESS unlocks safely & advances generation
    let st_ok = apply_receipt_reconciliation(
        &mut ctrl_reloaded,
        &h1_retry.scoped_op,
        &base_valid_receipt,
        t0 + 50,
    );
    assert_eq!(st_ok, ReconciliationUiStatus::ConfirmedCommitted);
    assert!(
        !ctrl_reloaded
            .state
            .idempotency
            .is_locked_unknown(&h1_retry.scoped_op)
    );
    assert!(
        ctrl_reloaded
            .customization_v2
            .last_capability_receipt
            .is_some()
    );
    assert_eq!(
        ctrl_reloaded
            .state
            .idempotency
            .current_generation(&h1_retry.base_id),
        1
    );

    // 5. COMMITTED_FAILURE and RECONCILED_NOT_EXECUTED settle as FailedDefinitive (NEVER Succeeded!)
    for (i, (status, cls)) in [
        ("COMMITTED", Some("COMMITTED_FAILURE")),
        ("RECONCILED_NOT_EXECUTED", None),
    ]
    .into_iter()
    .enumerate()
    {
        let p = serde_json::json!({"case": i});
        let (hf, expf) = begin_v2_capability_idempotent_op(
            &mut ctrl_reloaded,
            "ext.translator",
            "chat.message.translate",
            &release_sha,
            3,
            &p,
            t0 + 100 + i as u64,
        )
        .unwrap();
        settle_workspace_idempotent_op(
            &mut ctrl_reloaded,
            &hf,
            &WorkspaceIdempotencySettlement::Unknown {
                reason: "drop".to_owned(),
            },
            t0 + 101 + i as u64,
        );
        let gen_before = ctrl_reloaded
            .state
            .idempotency
            .current_generation(&hf.base_id);
        let st = apply_receipt_reconciliation(
            &mut ctrl_reloaded,
            &hf.scoped_op,
            &ReceiptLookupDto {
                status: status.to_owned(),
                outcome_classification: cls.map(str::to_owned),
                operation_key: hf.key.clone(),
                operation_id: Some(hf.key.clone()),
                payload_sha256: Some(expf.payload_sha256.clone()),
                http_status: Some(422),
                ..base_valid_receipt.clone()
            },
            t0 + 102 + i as u64,
        );
        assert_eq!(st, ReconciliationUiStatus::Unreconcilable);
        assert!(matches!(
            ctrl_reloaded
                .state
                .idempotency
                .get(&hf.scoped_op)
                .unwrap()
                .outcome,
            OperationOutcome::FailedDefinitive { .. }
        ));
        assert_eq!(
            ctrl_reloaded
                .state
                .idempotency
                .current_generation(&hf.base_id),
            gen_before
        );
    }

    // 5b. R12-Final review hardening: RECONCILED_NOT_EXECUTED without authoritativeProof or
    // strict V2 identity/scope match, and COMMITTED missing outcomeClassification, MUST stay UnknownLocked.
    let (h_hard, exp_hard) = begin_v2_capability_idempotent_op(
        &mut ctrl_reloaded,
        "ext.compactor",
        "context.compact.run",
        &release_sha,
        1,
        &serde_json::json!({"mode": "strict-hardening"}),
        t0 + 150,
    )
    .expect("begin hardening op");
    settle_workspace_idempotent_op(
        &mut ctrl_reloaded,
        &h_hard,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "drop".to_owned(),
        },
        t0 + 151,
    );
    let hard_base = ReceiptLookupDto {
        operation_key: h_hard.key.clone(),
        operation_id: Some(h_hard.key.clone()),
        payload_sha256: Some(exp_hard.payload_sha256.clone()),
        ..base_valid_receipt.clone()
    };
    let hard_tamper_cases = vec![
        ReceiptLookupDto {
            status: "RECONCILED_NOT_EXECUTED".to_owned(),
            authoritative_proof: false,
            ..hard_base.clone()
        },
        ReceiptLookupDto {
            status: "RECONCILED_NOT_EXECUTED".to_owned(),
            extension_id: None,
            ..hard_base.clone()
        },
        ReceiptLookupDto {
            status: "RECONCILED_NOT_EXECUTED".to_owned(),
            capability_id: Some("chat.messages.send".to_owned()),
            ..hard_base.clone()
        },
        ReceiptLookupDto {
            status: "RECONCILED_NOT_EXECUTED".to_owned(),
            payload_sha256: Some(
                "0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
            ),
            ..hard_base.clone()
        },
        ReceiptLookupDto {
            status: "RECONCILED_NOT_EXECUTED".to_owned(),
            scope: None,
            ..hard_base.clone()
        },
        ReceiptLookupDto {
            status: "COMMITTED".to_owned(),
            outcome_classification: None,
            http_status: None,
            ..hard_base.clone()
        },
    ];
    for case in &hard_tamper_cases {
        let st =
            apply_receipt_reconciliation(&mut ctrl_reloaded, &h_hard.scoped_op, case, t0 + 152);
        assert_eq!(
            st,
            ReconciliationUiStatus::UnknownLocked,
            "hardening tamper receipt must fail closed: {case:?}"
        );
        assert!(matches!(
            ctrl_reloaded
                .state
                .idempotency
                .get(&h_hard.scoped_op)
                .unwrap()
                .outcome,
            OperationOutcome::UnknownNeedsReconciliation { .. }
        ));
    }

    // 6. v2 -> v3 Migration Account Isolation: Account A's legacy v2 state MUST NOT leak into Account B!
    let mut ctrl_a = authed_controller("tenant-a", "user-a", "ws-a");
    let scope_a = workspace_logical_scope(&ctrl_a).fingerprint();
    let ha = begin_v2_capability_idempotent_op(
        &mut ctrl_a,
        "ext.a",
        "cap.a",
        &release_sha,
        1,
        &serde_json::json!({"a": 1}),
        t0 + 200,
    )
    .unwrap()
    .0;
    settle_workspace_idempotent_op(
        &mut ctrl_a,
        &ha,
        &WorkspaceIdempotencySettlement::Unknown {
            reason: "drop".to_owned(),
        },
        t0 + 201,
    );
    let snap_a = ctrl_a.state.idempotency.unresolved_snapshots();
    let legacy_v2_a = serde_json::json!({
        "version": 2,
        "unresolved": snap_a,
        "completedGen": { "ws:acct-a:only": 7 },
        "completedGenUpdatedAtMs": { "ws:acct-a:only": t0 + 150 }
    })
    .to_string();

    let mut ctrl_b = authed_controller("tenant-b", "user-b", "ws-b");
    let scope_b = workspace_logical_scope(&ctrl_b).fingerprint();
    let _ = sync_unresolved_snapshots_from_storage_json(&mut ctrl_b, Some(&legacy_v2_a), t0 + 210)
        .expect("sync b");
    assert_eq!(
        ctrl_b
            .state
            .idempotency
            .current_generation("ws:acct-a:only"),
        0,
        "Account A legacy v2 completedGen MUST NOT leak into Account B!"
    );
    let migrated_json =
        merge_and_encode_unresolved_snapshots_at(Some(&legacy_v2_a), &ctrl_b, None, t0 + 220)
            .expect("migrate")
            .expect("non-empty");
    let decoded_mig = decode_persisted_idempotency_state_json(&migrated_json).expect("decode");
    assert_eq!(decoded_mig.version, 3);
    assert!(decoded_mig.completed_gen.is_empty());
    assert_eq!(
        decoded_mig
            .scoped_completed_gen
            .get(&scope_a)
            .and_then(|s| s.entries.get("ws:acct-a:only"))
            .copied(),
        Some(7)
    );
    assert!(!decoded_mig.scoped_completed_gen.contains_key(&scope_b));
}

#[test]
fn r12_hotfix_v2_capability_409_classification_2xx_validation_and_session_fencing() {
    use client_app_web::browser_executor::{
        apply_v2_capability_execute_response_fenced, begin_v2_capability_idempotent_op,
        decode_persisted_idempotency_state_json, merge_and_encode_unresolved_snapshots_at,
    };
    use client_core::{OperationOutcome, ReconciliationUiStatus};

    let t0 = 1_770_000_000_000u64;
    let release_sha = "a".repeat(64);
    let payload = serde_json::json!({"chatId": "chat-hf1"});

    // 1. HTTP 409 IDEMPOTENCY_IN_PROGRESS & IDEMPOTENCY_OUTCOME_UNKNOWN MUST preserve persistent lock
    for (idx, code) in [
        "IDEMPOTENCY_IN_PROGRESS",
        "IDEMPOTENCY_OUTCOME_UNKNOWN",
        "STALE_EXECUTION_LEASE",
        "UNKNOWN_FUTURE_409_CODE",
    ]
    .iter()
    .enumerate()
    {
        let mut ctrl = authed_controller("tenant-hf", "user-hf", "ws-hf");
        let epoch = ctrl.state.session.scope.session_epoch;
        let cap_payload = serde_json::json!({"chatId": format!("chat-409-{idx}")});
        let (handle, _exp) = begin_v2_capability_idempotent_op(
            &mut ctrl,
            "ext.context-meter",
            "context.compact.run",
            &release_sha,
            1,
            &cap_payload,
            t0 + idx as u64 * 10,
        )
        .expect("begin op");

        let body_409 = serde_json::json!({
            "detail": {
                "error": code,
                "idempotencyKey": handle.key
            }
        })
        .to_string();

        let res = apply_v2_capability_execute_response_fenced(
            &mut ctrl,
            epoch,
            Some(&handle),
            "ext.context-meter",
            "context.compact.run",
            &handle.key,
            true,
            &cap_payload,
            None,
            409,
            &body_409,
            t0 + idx as u64 * 10 + 1,
        )
        .expect("epoch matched");
        assert!(
            res.is_none(),
            "HTTP 409 {code} MUST NOT prune unresolved persistence lock"
        );
        let op = ctrl
            .state
            .idempotency
            .get(&handle.scoped_op)
            .expect("tracked op must remain");
        assert!(
            matches!(
                op.outcome,
                OperationOutcome::UnknownNeedsReconciliation { .. }
            ),
            "HTTP 409 {code} must transition to UnknownNeedsReconciliation, got {:?}",
            op.outcome
        );
        assert_eq!(
            ctrl.state.workspace.safe_start.reconciliation_status,
            ReconciliationUiStatus::UnknownLocked
        );
        // Persisted storage MUST retain the unresolved lock
        let encoded = merge_and_encode_unresolved_snapshots_at(
            None,
            &ctrl,
            res.as_deref(),
            t0 + idx as u64 * 10 + 2,
        )
        .expect("encode")
        .expect("non-empty unresolved storage");
        let decoded = decode_persisted_idempotency_state_json(&encoded).expect("decode");
        assert_eq!(decoded.unresolved.len(), 1);
        assert_eq!(decoded.unresolved[0].idempotency_key, handle.key);

        // Blind retry MUST remain blocked
        assert!(
            begin_v2_capability_idempotent_op(
                &mut ctrl,
                "ext.context-meter",
                "context.compact.run",
                &release_sha,
                1,
                &cap_payload,
                t0 + idx as u64 * 10 + 3,
            )
            .is_err(),
            "HTTP 409 {code} must keep operation locked against blind retry"
        );
    }

    // 2. HTTP 409 IDEMPOTENCY_KEY_CONFLICT -> FailedDefinitive (terminal, not Unknown)
    {
        let mut ctrl = authed_controller("tenant-hf", "user-hf", "ws-hf");
        let epoch = ctrl.state.session.scope.session_epoch;
        let (handle, _exp) = begin_v2_capability_idempotent_op(
            &mut ctrl,
            "ext.context-meter",
            "context.compact.run",
            &release_sha,
            1,
            &payload,
            t0 + 100,
        )
        .expect("begin op");
        let body_409 = serde_json::json!({
            "detail": { "error": "IDEMPOTENCY_KEY_CONFLICT" }
        })
        .to_string();
        let res = apply_v2_capability_execute_response_fenced(
            &mut ctrl,
            epoch,
            Some(&handle),
            "ext.context-meter",
            "context.compact.run",
            &handle.key,
            true,
            &payload,
            None,
            409,
            &body_409,
            t0 + 101,
        )
        .expect("epoch matched");
        assert_eq!(res.as_deref(), Some(handle.scoped_op.as_str()));
        let op = ctrl.state.idempotency.get(&handle.scoped_op).unwrap();
        assert!(matches!(
            op.outcome,
            OperationOutcome::FailedDefinitive {
                http_status: Some(409),
                ..
            }
        ));
    }

    // 3. HTTP 2xx strict validation: invalid schema / ok=false / wrong extensionId / wrong capabilityId / wrong or missing operationId MUST NOT settle Succeeded!
    let bad_2xx_cases: Vec<(&str, serde_json::Value)> = vec![
        ("empty_object", serde_json::json!({})),
        (
            "ok_false",
            serde_json::json!({
                "ok": false,
                "extensionId": "ext.context-meter",
                "capabilityId": "context.compact.run",
                "operationId": "PLACEHOLDER",
                "result": {"compacted": true}
            }),
        ),
        (
            "status_failed",
            serde_json::json!({
                "status": "failed",
                "extensionId": "ext.context-meter",
                "capabilityId": "context.compact.run",
                "operationId": "PLACEHOLDER",
                "result": {"compacted": true}
            }),
        ),
        (
            "non_empty_error",
            serde_json::json!({
                "ok": true,
                "error": "partial_failure",
                "extensionId": "ext.context-meter",
                "capabilityId": "context.compact.run",
                "operationId": "PLACEHOLDER",
                "result": {"compacted": true}
            }),
        ),
        (
            "missing_result_object",
            serde_json::json!({
                "ok": true,
                "extensionId": "ext.context-meter",
                "capabilityId": "context.compact.run",
                "operationId": "PLACEHOLDER",
                "result": "not-an-object"
            }),
        ),
        (
            "wrong_extension_id",
            serde_json::json!({
                "ok": true,
                "extensionId": "ext.other",
                "capabilityId": "context.compact.run",
                "operationId": "PLACEHOLDER",
                "result": {"compacted": true}
            }),
        ),
        (
            "wrong_capability_id",
            serde_json::json!({
                "ok": true,
                "extensionId": "ext.context-meter",
                "capabilityId": "chat.messages.send",
                "operationId": "PLACEHOLDER",
                "result": {"compacted": true}
            }),
        ),
        (
            "missing_operation_id",
            serde_json::json!({
                "ok": true,
                "extensionId": "ext.context-meter",
                "capabilityId": "context.compact.run",
                "result": {"compacted": true}
            }),
        ),
        (
            "wrong_operation_id",
            serde_json::json!({
                "ok": true,
                "extensionId": "ext.context-meter",
                "capabilityId": "context.compact.run",
                "operationId": "different-op-id",
                "result": {"compacted": true}
            }),
        ),
    ];

    for (idx, (label, mut body)) in bad_2xx_cases.into_iter().enumerate() {
        let mut ctrl = authed_controller("tenant-hf", "user-hf", "ws-hf");
        let epoch = ctrl.state.session.scope.session_epoch;
        let cap_payload = serde_json::json!({"chatId": format!("chat-2xx-bad-{idx}")});
        let (handle, _exp) = begin_v2_capability_idempotent_op(
            &mut ctrl,
            "ext.context-meter",
            "context.compact.run",
            &release_sha,
            1,
            &cap_payload,
            t0 + 200 + idx as u64 * 10,
        )
        .expect("begin op");
        if body.get("operationId").and_then(|v| v.as_str()) == Some("PLACEHOLDER") {
            body["operationId"] = serde_json::Value::String(handle.key.clone());
        }
        let res = apply_v2_capability_execute_response_fenced(
            &mut ctrl,
            epoch,
            Some(&handle),
            "ext.context-meter",
            "context.compact.run",
            &handle.key,
            true,
            &cap_payload,
            None,
            200,
            &body.to_string(),
            t0 + 201 + idx as u64 * 10,
        )
        .expect("epoch matched");
        assert!(
            res.is_none(),
            "Bad 2xx case '{label}' MUST preserve unresolved persistence lock"
        );
        let op = ctrl.state.idempotency.get(&handle.scoped_op).unwrap();
        assert!(
            matches!(
                op.outcome,
                OperationOutcome::ProtocolErrorAfterPossibleCommit {
                    http_status: 200,
                    ..
                }
            ),
            "Bad 2xx case '{label}' must settle to ProtocolErrorAfterPossibleCommit, got {:?}",
            op.outcome
        );
        assert_eq!(
            ctrl.state.workspace.safe_start.reconciliation_status,
            ReconciliationUiStatus::UnknownLocked
        );
    }

    // 4. Valid HTTP 200 canonical envelope settles cleanly to Succeeded
    {
        let mut ctrl = authed_controller("tenant-hf", "user-hf", "ws-hf");
        let epoch = ctrl.state.session.scope.session_epoch;
        let (handle, _exp) = begin_v2_capability_idempotent_op(
            &mut ctrl,
            "ext.context-meter",
            "context.compact.run",
            &release_sha,
            1,
            &payload,
            t0 + 500,
        )
        .expect("begin op");
        let good_200 = serde_json::json!({
            "ok": true,
            "extensionId": "ext.context-meter",
            "capabilityId": "context.compact.run",
            "operationId": handle.key,
            "revocationEpoch": 1,
            "result": {"compacted": true, "taskId": "task-123"}
        })
        .to_string();
        let res = apply_v2_capability_execute_response_fenced(
            &mut ctrl,
            epoch,
            Some(&handle),
            "ext.context-meter",
            "context.compact.run",
            &handle.key,
            true,
            &payload,
            None,
            200,
            &good_200,
            t0 + 501,
        )
        .expect("epoch matched");
        assert_eq!(res.as_deref(), Some(handle.scoped_op.as_str()));
        let op = ctrl.state.idempotency.get(&handle.scoped_op).unwrap();
        assert!(matches!(op.outcome, OperationOutcome::Succeeded { .. }));
    }

    // 5. Session fencing: stale epoch response MUST NOT mutate idempotency or UI state
    {
        let mut ctrl = authed_controller("tenant-hf", "user-hf", "ws-hf");
        let stale_epoch = ctrl.state.session.scope.session_epoch;
        let (handle, _exp) = begin_v2_capability_idempotent_op(
            &mut ctrl,
            "ext.context-meter",
            "context.compact.run",
            &release_sha,
            1,
            &payload,
            t0 + 600,
        )
        .expect("begin op");
        // Advance session epoch (simulating logout/re-login or account switch)
        ctrl.state.session.scope.session_epoch = stale_epoch + 1;
        let good_200 = serde_json::json!({
            "ok": true,
            "extensionId": "ext.context-meter",
            "capabilityId": "context.compact.run",
            "operationId": handle.key,
            "result": {"compacted": true}
        })
        .to_string();
        let res = apply_v2_capability_execute_response_fenced(
            &mut ctrl,
            stale_epoch,
            Some(&handle),
            "ext.context-meter",
            "context.compact.run",
            &handle.key,
            true,
            &payload,
            None,
            200,
            &good_200,
            t0 + 601,
        );
        assert_eq!(res, Err("stale_session_epoch"));
        // Operation outcome must remain untouched (still InFlight, NOT Succeeded)
        let op = ctrl.state.idempotency.get(&handle.scoped_op).unwrap();
        assert!(matches!(op.outcome, OperationOutcome::Pending));
    }
}

#[test]
fn x_connector_v2_rust_client_http_roundtrip_contracts() {
    use client_app_web::workspace::console::{
        apply_console_subtab_payload, render_connectors_subtab,
    };
    use client_app_web::workspace_contracts::{
        build_x_disconnect_request, build_x_handoff_abort_request,
        build_x_handoff_complete_request, build_x_handoff_start_request,
        build_x_monitor_create_request, build_x_provider_toggle_request,
        parse_x_handoff_start_response,
    };
    use client_core::product_workspace::{ConsoleSubTab, ProductWorkspaceState};
    use client_transport::routes::{
        ROUTE_X_CONNECTOR_DISCONNECT, ROUTE_X_CONNECTOR_HANDOFF_ABORT,
        ROUTE_X_CONNECTOR_HANDOFF_COMPLETE, ROUTE_X_CONNECTOR_HANDOFF_START,
        ROUTE_X_CONNECTOR_MONITORS, ROUTE_X_CONNECTOR_STATUS, route_browser_takeover,
        route_x_monitor_action, route_x_provider_toggle,
    };
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    // Helper: send a real HTTP/1.1 request over TCP and return (status_code, response_body).
    fn send_http(
        addr: &str,
        method: &str,
        path: &str,
        body: Option<&str>,
        auth: Option<&str>,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect to HTTP server");
        let payload = body.unwrap_or("");
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        if let Some(tok) = auth {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        if body.is_some() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(payload);
        stream
            .write_all(req.as_bytes())
            .expect("write HTTP request");
        let mut resp = String::new();
        stream
            .read_to_string(&mut resp)
            .expect("read HTTP response");
        let (head, resp_body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
        let code: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, resp_body.to_owned())
    }

    // If X_LIVE_API_ADDR is set (by real PG15 FastAPI E2E harness), exercise the real product API!
    // Otherwise spawn an in-process contract HTTP server verifying exact method, path, and JSON schema.
    let live_addr = std::env::var("X_LIVE_API_ADDR")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let live_token = std::env::var("X_LIVE_API_TOKEN").ok();

    let (addr, server_handle) = if let Some(a) = live_addr {
        (a, None)
    } else {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let bound = listener.local_addr().unwrap().to_string();
        let handle = std::thread::spawn(move || {
            for _ in 0..9 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first_line = raw.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let req_body = raw.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("");

                let (status, json_body) = match (method, path) {
                    ("GET", p) if p == ROUTE_X_CONNECTOR_STATUS => (
                        "200 OK",
                        r#"{"ui_contract_version":"x-connector-ui-v2","providers":[{"provider_id":"twifork","registered":true,"available":true,"enabled":true,"connection":{"state":"disconnected","credential_version":0,"session_mode":"shared_serialized"},"permission":{"status":"active","read_allowed":true,"write_allowed":false,"policy_revision":1,"allowed_hosts":["x.com","api.x.com"]}},{"provider_id":"official_x_api","registered":true,"available":true,"enabled":true,"connection":{"state":"disconnected"},"permission":{"status":"not_required","read_allowed":true,"write_allowed":false}}],"monitors":[]}"#.to_owned(),
                    ),
                    ("POST", p) if p == route_x_provider_toggle("twifork") => {
                        let v: serde_json::Value = serde_json::from_str(req_body).unwrap();
                        assert!(v.get("enabled").and_then(|b| b.as_bool()).is_some());
                        ("200 OK", r#"{"provider_id":"twifork","enabled":true,"version":2}"#.to_owned())
                    }
                    ("POST", p) if p == ROUTE_X_CONNECTOR_HANDOFF_START => {
                        let v: serde_json::Value = serde_json::from_str(req_body).unwrap();
                        assert_eq!(v["provider_id"], "twifork");
                        assert_eq!(v["user_consent_attested"], true);
                        ("200 OK", r#"{"handoff_id":"xh_rust_1","provider_id":"twifork","browser_session_id":"bs_rust_1","state":"waiting_user_login","expires_at":"2026-12-11T00:00:00Z","takeover_start_route":"/v1/browser/sessions/bs_rust_1/takeover/start","login_url":"https://x.com/i/flow/login","manual_cookie_paste_allowed":false}"#.to_owned())
                    }
                    ("POST", p) if p == route_browser_takeover("bs_rust_1", "start") => {
                        ("200 OK", r#"{"session_id":"bs_rust_1","takeover_active":true}"#.to_owned())
                    }
                    ("POST", p) if p == ROUTE_X_CONNECTOR_HANDOFF_ABORT => {
                        let v: serde_json::Value = serde_json::from_str(req_body).unwrap();
                        assert_eq!(v["handoff_id"], "xh_rust_1");
                        assert_eq!(v["browser_session_id"], "bs_rust_1");
                        ("200 OK", r#"{"handoff_id":"xh_rust_1","aborted":true}"#.to_owned())
                    }
                    ("POST", p) if p == ROUTE_X_CONNECTOR_HANDOFF_COMPLETE => {
                        let v: serde_json::Value = serde_json::from_str(req_body).unwrap();
                        assert_eq!(v["handoff_id"], "xh_rust_1");
                        assert_eq!(v["browser_session_id"], "bs_rust_1");
                        ("200 OK", r#"{"provider_id":"twifork","state":"connected_read_only","connected_account_id":"90019999","connected_username":"rust_e2e_user"}"#.to_owned())
                    }
                    ("POST", p) if p == ROUTE_X_CONNECTOR_MONITORS => {
                        let v: serde_json::Value = serde_json::from_str(req_body).unwrap();
                        assert_eq!(v["transport"], "x_twifork_poll");
                        assert_eq!(v["user_consent_attested"], true);
                        ("200 OK", r#"{"subscription_id":"sub_rust_1","transport":"x_twifork_poll","monitor_kind":"keyword_watch","query":"rust-e2e","status":"active","interval_s":60.0}"#.to_owned())
                    }
                    ("POST", p) if p == route_x_monitor_action("sub_rust_1", "stop") => {
                        ("200 OK", r#"{"subscription_id":"sub_rust_1","stopped":true}"#.to_owned())
                    }
                    ("POST", p) if p == ROUTE_X_CONNECTOR_DISCONNECT => {
                        ("200 OK", r#"{"provider_id":"twifork","state":"revoked"}"#.to_owned())
                    }
                    _ => ("404 Not Found", r#"{"detail":"unexpected route"}"#.to_owned()),
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                    json_body.len()
                );
                let _ = sock.write_all(reply.as_bytes());
            }
        });
        (bound, Some(handle))
    };

    let auth_ref = live_token.as_deref();
    let (code, status_raw) = send_http(&addr, "GET", ROUTE_X_CONNECTOR_STATUS, None, auth_ref);
    assert_eq!(code, 200, "GET /status failed: {status_raw}");
    let mut ws = ProductWorkspaceState::default();
    apply_console_subtab_payload(&mut ws, ConsoleSubTab::Connectors, &status_raw);
    assert!(!ws.x_providers.is_empty());

    let toggle_body = build_x_provider_toggle_request(true).to_string();
    let (code, t_raw) = send_http(
        &addr,
        "POST",
        &route_x_provider_toggle("twifork"),
        Some(&toggle_body),
        auth_ref,
    );
    assert_eq!(code, 200, "POST /toggle failed: {t_raw}");

    let start_body = build_x_handoff_start_request("twifork", true, "chat", true, false)
        .unwrap()
        .to_string();
    let (code, start_raw) = send_http(
        &addr,
        "POST",
        ROUTE_X_CONNECTOR_HANDOFF_START,
        Some(&start_body),
        auth_ref,
    );
    assert_eq!(code, 200, "POST /handoff/start failed: {start_raw}");
    let h = parse_x_handoff_start_response(&start_raw).expect("parse handoff start");
    let bsid = h
        .browser_session_id
        .clone()
        .expect("managed browser_session_id required");
    ws.x_active_handoff = Some(h.clone());
    ws.selected_browser_session_id = Some(bsid.clone());

    let rendered = render_connectors_subtab(&ws);
    assert!(rendered.contains("data-ws-action=\"x_handoff_open_takeover\""));
    assert!(!rendered.contains("target=\"_blank\""));

    if server_handle.is_some() {
        let (code, tk_raw) = send_http(
            &addr,
            "POST",
            &route_browser_takeover(&bsid, "start"),
            Some("{}"),
            auth_ref,
        );
        assert_eq!(code, 200, "POST takeover/start failed: {tk_raw}");

        let abort_body = build_x_handoff_abort_request(&h.handoff_id, "twifork", Some(&bsid))
            .unwrap()
            .to_string();
        let (code, ab_raw) = send_http(
            &addr,
            "POST",
            ROUTE_X_CONNECTOR_HANDOFF_ABORT,
            Some(&abort_body),
            auth_ref,
        );
        assert_eq!(code, 200, "POST /handoff/abort failed: {ab_raw}");

        let complete_body =
            build_x_handoff_complete_request(&h.handoff_id, Some(&bsid), "twifork", false)
                .unwrap()
                .to_string();
        let (code, cm_raw) = send_http(
            &addr,
            "POST",
            ROUTE_X_CONNECTOR_HANDOFF_COMPLETE,
            Some(&complete_body),
            auth_ref,
        );
        assert_eq!(code, 200, "POST /handoff/complete failed: {cm_raw}");
    } else {
        // Live FastAPI mode: test abort with JSON body on the first handoff!
        let abort_body = build_x_handoff_abort_request(&h.handoff_id, "twifork", Some(&bsid))
            .unwrap()
            .to_string();
        let (code, ab_raw) = send_http(
            &addr,
            "POST",
            ROUTE_X_CONNECTOR_HANDOFF_ABORT,
            Some(&abort_body),
            auth_ref,
        );
        assert_eq!(code, 200, "Live POST /handoff/abort failed: {ab_raw}");
    }

    let mon_body =
        build_x_monitor_create_request("x_twifork_poll", "keyword_watch", "rust-e2e", 60.0, true)
            .unwrap()
            .to_string();
    let (code, m_raw) = send_http(
        &addr,
        "POST",
        ROUTE_X_CONNECTOR_MONITORS,
        Some(&mon_body),
        auth_ref,
    );
    assert_eq!(code, 200, "POST /monitors failed: {m_raw}");
    let m_json: serde_json::Value = serde_json::from_str(&m_raw).unwrap();
    let sub_id = m_json["subscription_id"].as_str().expect("subscription_id");

    let (code, s_raw) = send_http(
        &addr,
        "POST",
        &route_x_monitor_action(sub_id, "stop"),
        Some("{}"),
        auth_ref,
    );
    assert_eq!(code, 200, "POST /monitors/stop failed: {s_raw}");

    let dis_body = build_x_disconnect_request(Some("twifork"))
        .unwrap()
        .to_string();
    let (code, d_raw) = send_http(
        &addr,
        "POST",
        ROUTE_X_CONNECTOR_DISCONNECT,
        Some(&dis_body),
        auth_ref,
    );
    assert_eq!(code, 200, "POST /disconnect failed: {d_raw}");

    if let Some(handle) = server_handle {
        let _ = handle.join();
    }
}
