use client_view_model::autonomy::PersistentGoalControlVm;
use client_view_model::privacy::ERASURE_CONFIRMATION_PHRASE;
use client_view_model::{
    ArtifactHandoffVm, AutonomyJourneyVm, ConnectorOAuthState, ConnectorQuotaVm,
    DevCycleEvidenceVm, ExecutionTargetKind, FeedbackCorrectionVm, IntegrationsJourneyVm,
    MemoryApprovalVm, NotificationDigestVm, TelegramLinkVm, WatchChangeDiffVm,
    WorkspaceActionError, WorkspaceActionState, WorkspaceHubAction, WorkspaceHubInput,
    WorkspaceHubSection, WorkspaceHubViewModel, WorkspaceLocale, WorkspacePlatform,
    WorkspaceWatchVm, is_forbidden_internal_or_admin_route,
};

fn sample_input(section: WorkspaceHubSection) -> WorkspaceHubInput {
    WorkspaceHubInput {
        active_section: section,
        autonomy: AutonomyJourneyVm {
            goals: vec![PersistentGoalControlVm {
                goal_id: "goal-1".to_string(),
                objective: "Monitor release blockers".to_string(),
                ..PersistentGoalControlVm::default()
            }],
            watches: vec![WorkspaceWatchVm {
                watch_id: "watch-1".to_string(),
                title: "Upstream API status".to_string(),
                status: "ACTIVE".to_string(),
                interval_seconds: Some(300),
                last_checked_at: Some("2026-12-15T04:00:00Z".to_string()),
                unread_diff_count: 2,
            }],
            change_diffs: vec![WatchChangeDiffVm {
                diff_id: "diff-1".to_string(),
                watch_id: "watch-1".to_string(),
                summary: "Latency threshold crossed".to_string(),
                changed_fields: vec!["p95_ms".to_string()],
                severity: "warning".to_string(),
                detected_at: Some("2026-12-15T04:05:00Z".to_string()),
            }],
            digest: NotificationDigestVm {
                channel: "telegram".to_string(),
                unread_count: 3,
                digest_schedule: "daily 09:00 JST".to_string(),
                quiet_hours_active: false,
                latest_digest_summary: Some("3 updates ready".to_string()),
                pending_deliveries: 1,
            },
        },
        feedback_corrections: vec![FeedbackCorrectionVm {
            feedback_id: "fb-1".to_string(),
            target_run_id: "run-99".to_string(),
            correction_summary: "Use JPY for Osaka receipts".to_string(),
            status: "recorded".to_string(),
            submitted_at: Some("2026-12-15T03:00:00Z".to_string()),
        }],
        memory_approvals: vec![MemoryApprovalVm {
            consent_id: "mc-1".to_string(),
            memory_key: "workspace.billing.currency".to_string(),
            scope: "workspace".to_string(),
            proposed_summary: "Prefer JPY".to_string(),
            status: "PENDING".to_string(),
            requires_explicit_approval: true,
        }],
        privacy: None,
        integrations: IntegrationsJourneyVm {
            telegram: TelegramLinkVm {
                linked: false,
                bot_username: Some("@serein_bot".to_string()),
                chat_label: None,
                status: "not_linked".to_string(),
                pending_code_expires_at: None,
            },
            connectors: vec![ConnectorQuotaVm {
                connector_id: "conn-gh".to_string(),
                provider: "github".to_string(),
                display_name: "GitHub".to_string(),
                oauth_state: ConnectorOAuthState::Expired,
                quota_used: 4800,
                quota_limit: Some(5000),
                quota_reset_at: Some("2026-12-15T05:00:00Z".to_string()),
                degraded_reason: Some("OAuth token expired".to_string()),
            }],
        },
        dev_cycles: vec![DevCycleEvidenceVm {
            project_id: "proj-1".to_string(),
            cycle_id: "cyc-42".to_string(),
            status: "verified".to_string(),
            test_summary: "48 passed / 0 failed".to_string(),
            review_summary: "approved (0 blockers)".to_string(),
            performance_summary: "p95 42ms".to_string(),
            ntlint_summary: "0 errors".to_string(),
            scip_summary: "100% indexed".to_string(),
            evidence_complete: true,
            blocking_issues: Vec::new(),
        }],
        remote_devices_input: Default::default(),
        preferred_execution_target: Some(ExecutionTargetKind::LocalWindowsDevice),
        execution_approval_status: Some("approval_required".to_string()),
        handoff_artifacts: vec![ArtifactHandoffVm {
            artifact_id: "art-7".to_string(),
            file_name: "release-report.png".to_string(),
            mime_type: "image/png".to_string(),
            byte_length: 24_576,
            preview_kind: "image".to_string(),
            handoff_target: Some("channel:release".to_string()),
            handoff_status: "ready".to_string(),
            requires_confirmation: true,
        }],
        action_state: WorkspaceActionState::Idle,
    }
}

#[test]
fn projects_all_four_platforms_with_explicit_constraints_and_ja_en_localization() {
    for platform in WorkspacePlatform::all() {
        for locale in [WorkspaceLocale::Ja, WorkspaceLocale::En] {
            let vm = WorkspaceHubViewModel::project(
                sample_input(WorkspaceHubSection::DevelopmentExecution),
                platform,
                locale,
            );
            assert_eq!(vm.section_tabs.len(), 4);
            assert!(!vm.platform_constraint_banner.is_empty());
            assert!(!vm.accessible_summary.is_empty());
            assert_eq!(
                vm.development_execution
                    .device_execution
                    .local_execution_allowed,
                platform.supports_local_device_execution()
            );

            if platform == WorkspacePlatform::DesktopWindows {
                assert_eq!(
                    vm.development_execution.device_execution.execution_target,
                    ExecutionTargetKind::LocalWindowsDevice
                );
            } else {
                // Fail-closed: Web, Android, iOS never allow LocalWindowsDevice
                assert_ne!(
                    vm.development_execution.device_execution.execution_target,
                    ExecutionTargetKind::LocalWindowsDevice
                );
            }

            let html = vm.render_accessible_html();
            assert!(html.contains("role=\"tablist\""));
            assert!(html.contains("data-testid=\"workspace-platform-constraint\""));
            assert!(html.contains("ntlint=0 errors"));
            assert!(html.contains("scip=100% indexed"));
            assert!(!html.contains("<script"));
        }
    }
}

#[test]
fn enforces_zero_fake_success_platform_constraints_and_no_internal_admin_routes() {
    assert!(is_forbidden_internal_or_admin_route("/internal/metrics"));
    assert!(is_forbidden_internal_or_admin_route("/v1/admin/users"));
    assert!(is_forbidden_internal_or_admin_route("/debug/pprof"));
    assert!(!is_forbidden_internal_or_admin_route(
        "/v1/watches/w1/pause"
    ));

    // Web/Android/iOS must reject LocalWindowsDevice execution fail-closed
    for non_desktop in [
        WorkspacePlatform::Web,
        WorkspacePlatform::Android,
        WorkspacePlatform::Ios,
    ] {
        let err = WorkspaceHubAction::ExecuteApprovedTask {
            target: ExecutionTargetKind::LocalWindowsDevice,
            device_id: Some("dev-1".to_string()),
            task_summary: "Run local check".to_string(),
        }
        .canonical_public_route(non_desktop)
        .unwrap_err();
        assert!(matches!(
            err,
            WorkspaceActionError::PlatformConstraintViolation { .. }
        ));
    }

    // Privacy erasure requires exact confirmation phrase
    let err = WorkspaceHubAction::RequestPrivacyErasure {
        confirmation_phrase: "wrong".to_string(),
    }
    .canonical_public_route(WorkspacePlatform::Web)
    .unwrap_err();
    assert!(matches!(
        err,
        WorkspaceActionError::ConfirmationRequired { .. }
    ));

    let ok_erasure = WorkspaceHubAction::RequestPrivacyErasure {
        confirmation_phrase: ERASURE_CONFIRMATION_PHRASE.to_string(),
    }
    .canonical_public_route(WorkspacePlatform::Web)
    .expect("exact phrase must succeed");
    assert_eq!(ok_erasure.path, "/v1/privacy/erasure/preview");
    assert!(!is_forbidden_internal_or_admin_route(&ok_erasure.path));

    // Zero fake success lifecycle
    let mut vm = WorkspaceHubViewModel::project(
        sample_input(WorkspaceHubSection::Autonomy),
        WorkspacePlatform::Android,
        WorkspaceLocale::Ja,
    );
    let route = vm
        .prepare_action(&WorkspaceHubAction::PauseWatch {
            watch_id: "watch-1".to_string(),
        })
        .expect("pause watch route");
    assert_eq!(route.path, "/v1/watches/watch-1/pause");
    assert!(matches!(
        vm.action_state,
        WorkspaceActionState::PendingServerConfirmation { .. }
    ));

    vm.apply_server_outcome(504, "gateway timeout");
    assert!(matches!(
        vm.action_state,
        WorkspaceActionState::OutcomeUnknown { .. }
    ));
    let html_unknown = vm.render_accessible_html();
    assert!(html_unknown.contains("再試行ロック"));

    vm.apply_server_outcome(200, "Watch paused");
    assert_eq!(
        vm.action_state,
        WorkspaceActionState::Confirmed {
            summary: "Watch paused".to_string()
        }
    );
}

#[test]
fn b_aud_06_desktop_non_windows_rejects_local_device_execution() {
    assert!(!WorkspacePlatform::DesktopNonWindows.supports_local_device_execution());
    let vm = WorkspaceHubViewModel::project(
        sample_input(WorkspaceHubSection::DevelopmentExecution),
        WorkspacePlatform::DesktopNonWindows,
        WorkspaceLocale::En,
    );
    assert!(
        !vm.development_execution
            .device_execution
            .local_execution_allowed
    );
    assert_ne!(
        vm.development_execution.device_execution.execution_target,
        ExecutionTargetKind::LocalWindowsDevice
    );
    let err = WorkspaceHubAction::ExecuteApprovedTask {
        target: ExecutionTargetKind::LocalWindowsDevice,
        device_id: Some("dev-1".to_string()),
        task_summary: "Local check".to_string(),
    }
    .canonical_public_route(WorkspacePlatform::DesktopNonWindows)
    .unwrap_err();
    assert!(matches!(
        err,
        WorkspaceActionError::PlatformConstraintViolation { .. }
    ));
}

#[test]
fn b_aud_07_feedback_correction_payload_matches_backend_feedback_record_in() {
    let spec = WorkspaceHubAction::SubmitFeedbackCorrection {
        target_run_id: "run-42".to_string(),
        correction_summary: "Always format dates as YYYY-MM-DD".to_string(),
    }
    .canonical_public_route(WorkspacePlatform::Web)
    .expect("feedback route");
    assert_eq!(spec.method, "POST");
    assert_eq!(spec.path, "/v1/feedback-learning");
    let body: serde_json::Value =
        serde_json::from_str(spec.body_json.as_deref().expect("body_json")).expect("valid json");
    assert_eq!(body["key"], "run_correction.run-42");
    assert_eq!(body["intent"], "correction");
    assert_eq!(body["scope"], "task");
    assert_eq!(body["scope_id"], "run-42");
    assert_eq!(
        body["value"]["correctionSummary"],
        "Always format dates as YYYY-MM-DD"
    );
}

#[test]
fn b_aud_02_and_08_accessible_html_emits_aria_linkage_locale_toggle_and_all_domain_actions() {
    for section in WorkspaceHubSection::all() {
        let vm = WorkspaceHubViewModel::project(
            sample_input(section),
            WorkspacePlatform::Web,
            WorkspaceLocale::Ja,
        );
        let html = vm.render_accessible_html();
        let sec = section.as_str();
        assert!(html.contains(&format!("id=\"v8-hub-tab-{sec}\"")));
        assert!(html.contains(&format!("aria-controls=\"v8-hub-panel-{sec}\"")));
        assert!(html.contains(&format!("id=\"v8-hub-panel-{sec}\"")));
        assert!(html.contains(&format!("aria-labelledby=\"v8-hub-tab-{sec}\"")));
        assert!(html.contains("data-workspace-hub-locale=\"ja\""));
        assert!(html.contains("data-workspace-hub-locale=\"en\""));
        assert!(!html.contains("<script"));
    }

    let autonomy_html = WorkspaceHubViewModel::project(
        sample_input(WorkspaceHubSection::Autonomy),
        WorkspacePlatform::Web,
        WorkspaceLocale::En,
    )
    .render_accessible_html();
    assert!(autonomy_html.contains("data-workspace-hub-action=\"pause_goal\""));
    assert!(autonomy_html.contains("data-workspace-hub-action=\"cancel_goal\""));
    assert!(autonomy_html.contains("data-workspace-hub-action=\"pause_watch\""));
    assert!(autonomy_html.contains("data-workspace-hub-action=\"ack_notification_digest\""));

    let mem_html = WorkspaceHubViewModel::project(
        sample_input(WorkspaceHubSection::MemoryPrivacy),
        WorkspacePlatform::Web,
        WorkspaceLocale::En,
    )
    .render_accessible_html();
    assert!(mem_html.contains("data-workspace-hub-action=\"submit_feedback_correction\""));
    assert!(mem_html.contains("data-workspace-hub-action=\"approve_memory_consent\""));
    assert!(mem_html.contains("data-workspace-hub-action=\"reject_memory_consent\""));
    assert!(mem_html.contains("data-workspace-hub-action=\"request_dsar_export\""));
    assert!(mem_html.contains("data-workspace-hub-action=\"request_privacy_erasure\""));

    let int_html = WorkspaceHubViewModel::project(
        sample_input(WorkspaceHubSection::Integrations),
        WorkspacePlatform::Web,
        WorkspaceLocale::En,
    )
    .render_accessible_html();
    assert!(int_html.contains("data-workspace-hub-action=\"start_telegram_link\""));
    assert!(int_html.contains("data-workspace-hub-action=\"reconnect_connector\""));

    let dev_html = WorkspaceHubViewModel::project(
        sample_input(WorkspaceHubSection::DevelopmentExecution),
        WorkspacePlatform::Web,
        WorkspaceLocale::En,
    )
    .render_accessible_html();
    assert!(dev_html.contains("data-workspace-hub-action=\"run_dev_cycle\""));
    assert!(dev_html.contains("data-workspace-hub-action=\"execute_approved_task\""));
    assert!(dev_html.contains("data-workspace-hub-action=\"handoff_artifact\""));
}
