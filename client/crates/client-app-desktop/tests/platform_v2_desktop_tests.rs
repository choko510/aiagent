use client_app_desktop::shell::{
    DesktopPlatformV2ShellState, DesktopPlatformV2ShellTelemetry, render_desktop_platform_v2_shell,
};
use client_app_desktop::studio_panel::{
    DesktopStudioV2Controller, StudioPackageKind, StudioV2Phase,
};
use client_theme::{BisectOutcome, EffectiveColorScheme, ProbeResult, ThemeLayerPatchV2};

const SAMPLE_CUSTOM_EXT_JSON: &str = r#"{
  "schemaVersion": 2,
  "extensionId": "ext.focus-timer",
  "publisher": "desktop-test",
  "version": "1.0.0",
  "tier": 1,
  "catalogId": "aiagent.rich.v2",
  "platforms": ["desktop", "web", "android", "ios"],
  "contributions": [
    {
      "id": "timer_widget",
      "slot": "chat.header.widgets",
      "surfaceId": "surf_timer",
      "priority": 50
    }
  ],
  "surfaces": [
    {
      "schemaVersion": 2,
      "catalog": "aiagent.rich.v2",
      "surfaceId": "surf_timer",
      "revision": 1,
      "root": "root_metric",
      "title": "Focus Timer",
      "fallbackText": "Focus timer widget",
      "nodes": [
        {
          "id": "root_metric",
          "kind": "Metric",
          "props": { "label": "Focus", "value": "25:00" }
        }
      ],
      "actions": []
    }
  ],
  "capabilities": ["storage.kv.get"],
  "fallback": { "mode": "hide" },
  "license": "Apache-2.0",
  "provenance": { "source": "builtin", "displayName": "Focus Timer" }
}"#;

#[test]
fn studio_package_kind_client_theme_uses_hyphenated_contract_r09_p1_10() {
    assert_eq!(StudioPackageKind::ClientTheme.as_str(), "client-theme");
}

#[test]
fn desktop_shell_renders_all_6_reference_extensions_simultaneously_with_theme_v2() {
    let mut shell_state =
        DesktopPlatformV2ShellState::with_reference_extensions(EffectiveColorScheme::Dark);

    assert!(
        !shell_state.composition_plan.has_blocked,
        "all 6 reference extensions must compose with 0 BLOCKED diagnostics"
    );
    assert_eq!(shell_state.composition_plan.active_extension_ids.len(), 6);

    let ctx = egui::Context::default();
    let mut telemetry = DesktopPlatformV2ShellTelemetry::default();
    let mut full = ctx.run_ui(egui::RawInput::default(), |ui| {
        telemetry = {
            let egui_ctx = ui.ctx().clone();
            render_desktop_platform_v2_shell(&egui_ctx, ui, &mut shell_state)
        };
    });
    full.textures_delta.clear();

    assert!(!telemetry.safe_mode_active);
    assert_eq!(
        telemetry.rendered_extension_ids.len(),
        6,
        "all 6 reference extensions must render simultaneously on Desktop, got {:?}",
        telemetry.rendered_extension_ids
    );
    assert!(telemetry.total_rendered_nodes >= 12);

    // Entering Safe Mode suspends all extensions while keeping Protected Shell active
    shell_state.enter_safe_mode("watchdog threshold");
    let mut safe_tel = DesktopPlatformV2ShellTelemetry::default();
    let mut full = ctx.run_ui(egui::RawInput::default(), |ui| {
        safe_tel = {
            let egui_ctx = ui.ctx().clone();
            render_desktop_platform_v2_shell(&egui_ctx, ui, &mut shell_state)
        };
    });
    full.textures_delta.clear();
    assert!(safe_tel.safe_mode_active);
    assert!(safe_tel.rendered_extension_ids.is_empty());
}

#[test]
fn studio_v2_lifecycle_generate_patch_preview_diagnostics_approve_and_rollback() {
    let mut ctrl = DesktopStudioV2Controller::new_with_reference_extensions();
    assert_eq!(ctrl.composition_plan.active_extension_ids.len(), 6);

    // 1. Generate draft
    assert!(
        ctrl.generate_draft("Create focus timer", SAMPLE_CUSTOM_EXT_JSON),
        "validation errors: {:?}",
        ctrl.draft.as_ref().map(|d| &d.validation_errors)
    );
    assert_eq!(
        ctrl.draft.as_ref().unwrap().phase,
        StudioV2Phase::DraftGenerated
    );

    // 2. Patch draft
    let patched = SAMPLE_CUSTOM_EXT_JSON.replace("25:00", "50:00");
    assert!(ctrl.patch_draft(patched));
    assert_eq!(ctrl.draft.as_ref().unwrap().phase, StudioV2Phase::Patched);

    // 3. Preview & diagnostics
    let diags = ctrl.preview_draft_diagnostics();
    assert_eq!(
        ctrl.draft.as_ref().unwrap().phase,
        StudioV2Phase::Previewing
    );
    assert!(
        !diags
            .iter()
            .any(|d| d.severity == client_core::DiagnosticSeverity::Blocked)
    );

    // 4. Digest mismatch fails closed
    assert!(ctrl.approve_draft("0000_wrong_digest").is_err());

    // 5. Approve with matching digest activates 7th extension
    let digest = ctrl.draft.as_ref().unwrap().artifact_sha256.clone();
    let approved_id = ctrl.approve_draft(&digest).expect("approval must succeed");
    assert_eq!(approved_id, "ext.focus-timer");
    assert_eq!(ctrl.composition_plan.active_extension_ids.len(), 7);

    // 6. Disable an extension, then rollback to LKG restores it
    assert!(ctrl.set_extension_enabled("ext.cost-tracker", false));
    assert_eq!(ctrl.composition_plan.active_extension_ids.len(), 6);
    assert!(ctrl.rollback_to_lkg());
    assert_eq!(ctrl.composition_plan.active_extension_ids.len(), 7);

    // 7. Theme v2 override + headless egui render of Studio 2.0 panel
    ctrl.apply_theme_override(
        &ThemeLayerPatchV2 {
            accent: Some("#388BFD".to_string()),
            ..Default::default()
        },
        EffectiveColorScheme::Dark,
    );
    let ctx = egui::Context::default();
    let mut panel_nodes = 0;
    let mut full = ctx.run_ui(egui::RawInput::default(), |ui| {
        let tel = ctrl.render(ui);
        panel_nodes = tel.preview_rendered_nodes;
    });
    full.textures_delta.clear();
    assert!(panel_nodes >= 1);
}

#[test]
fn studio_v2_bisect_isolates_faulty_extension() {
    let mut ctrl = DesktopStudioV2Controller::new_with_reference_extensions();
    let outcome = ctrl.run_bisect(|subset| {
        if subset.iter().any(|id| id == "ext.message-translator") {
            ProbeResult::Fail
        } else {
            ProbeResult::Pass
        }
    });

    match outcome {
        BisectOutcome::Isolated { culprit_id, .. } => {
            assert_eq!(culprit_id, "ext.message-translator");
        }
        other => panic!("expected Isolated culprit, got {other:?}"),
    }
}

#[test]
fn desktop_safe_mode_resets_theme_v2_to_builtin_defaults_and_tier_labels_are_0_and_1() {
    use client_app_desktop::shell::DesktopPlatformV2ShellState;
    use client_app_desktop::studio_panel::StudioPackageKind;
    use client_theme::{EffectiveColorScheme, SemanticTokensV2, ThemeLayerPatchV2};

    assert_eq!(
        StudioPackageKind::ClientTheme.label(),
        "Client Theme (Tier 0)"
    );
    assert_eq!(StudioPackageKind::UiWidget.label(), "UI Widget (Tier 1)");

    let mut shell =
        DesktopPlatformV2ShellState::with_reference_extensions(EffectiveColorScheme::Dark);
    let patch = ThemeLayerPatchV2 {
        accent: Some("#7C3AED".to_string()),
        ..Default::default()
    };
    shell.apply_theme_patch(Some(&patch), None, EffectiveColorScheme::Dark);
    assert_eq!(shell.theme_v2.tokens.accent, "#7C3AED");

    shell.enter_safe_mode("crash watchdog");
    assert!(shell.safe_start.in_safe_mode);
    assert_eq!(
        shell.theme_v2.tokens.accent,
        SemanticTokensV2::builtin_dark().accent
    );
}

#[test]
fn desktop_studio_v2_cas_patch_enforces_base_digest_and_live_app_state_wires_v2() {
    use client_app_desktop::cli::CliConfig;
    use client_app_desktop::fonts::LoadedFontInfo;
    use client_app_desktop::state::{CenterView, DesktopAppState};
    use client_app_desktop::studio_panel::DesktopStudioV2Controller;

    let mut ctrl = DesktopStudioV2Controller::new_with_reference_extensions();
    assert!(ctrl.generate_draft("Create meter", client_core::EXT_CONTEXT_METER_JSON));
    let base_sha = ctrl.draft.as_ref().unwrap().artifact_sha256.clone();

    // Stale CAS digest must fail closed
    assert!(
        ctrl.patch_draft_cas("0".repeat(64).as_str(), client_core::EXT_COST_TRACKER_JSON)
            .is_err()
    );
    // Matching CAS digest succeeds
    assert!(
        ctrl.patch_draft_cas(&base_sha, client_core::EXT_COST_TRACKER_JSON)
            .is_ok()
    );

    // Live DesktopAppState owns and renders platform_v2_shell and studio_v2 in CenterView::Studio
    let ctx = egui::Context::default();
    let cli = CliConfig::default();
    let mut app = DesktopAppState::new(&cli, &ctx, LoadedFontInfo::default());
    app.center_view = CenterView::Studio;
    assert_eq!(app.platform_v2_shell.candidates.len(), 6);
    assert_eq!(app.studio_v2.candidates.len(), 6);
    let mut full_out = ctx.run_ui(egui::RawInput::default(), |ui| {
        app.render_ui(ui);
    });
    full_out.textures_delta.clear();
}

#[test]
fn desktop_p2_2_rollback_blocks_revoked_tombstone_and_quarantined_lkg() {
    let mut ctrl = DesktopStudioV2Controller::new_with_reference_extensions();
    let lkg = ctrl.safe_start.lkg_ring.first().cloned().expect("lkg");
    // Revoke snapshot via tombstone ledger -> rollback must fail closed
    ctrl.tombstones
        .revoked_release_sha256s
        .insert(lkg.snapshot_sha256.clone());
    assert!(
        !ctrl.rollback_to_lkg(),
        "P2-2: rollback must be blocked when LKG snapshot is revoked by tombstone ledger"
    );

    // Clear tombstone, quarantine an active extension in LKG -> rollback must fail closed
    ctrl.tombstones.revoked_release_sha256s.clear();
    let first_ext = lkg
        .active_extensions
        .keys()
        .next()
        .cloned()
        .expect("active ext");
    ctrl.quarantined_extensions.insert(first_ext);
    assert!(
        !ctrl.rollback_to_lkg(),
        "P2-2: rollback must be blocked when LKG contains a quarantined extension"
    );
}

#[test]
fn desktop_p2_3_run_bisect_uses_filtered_enabled_slice_and_single_source_sync() {
    let mut ctrl = DesktopStudioV2Controller::new_with_reference_extensions();
    // Disable the last candidate so unfiltered len != filtered len
    let last_id = ctrl
        .candidates
        .last()
        .unwrap()
        .manifest
        .extension_id
        .clone();
    assert!(ctrl.set_extension_enabled(&last_id, false));
    let faulty = ctrl
        .candidates
        .iter()
        .rev()
        .find(|c| c.enabled)
        .unwrap()
        .manifest
        .extension_id
        .clone();
    let outcome = ctrl.run_bisect(|subset| {
        if subset.contains(&faulty) {
            ProbeResult::Fail
        } else {
            ProbeResult::Pass
        }
    });
    assert!(matches!(outcome, BisectOutcome::Isolated { culprit_id, .. } if culprit_id == faulty));

    // Single source of truth sync between studio_v2 and platform_v2_shell
    let mut shell = DesktopPlatformV2ShellState::default();
    shell.sync_from_controller(&ctrl);
    assert_eq!(shell.candidates.len(), ctrl.candidates.len());
    assert_eq!(
        shell.candidates.iter().filter(|c| c.enabled).count(),
        ctrl.candidates.iter().filter(|c| c.enabled).count()
    );
    assert_eq!(shell.active_slot_order.len(), 16);
}

#[test]
fn desktop_r10_05_host_mutations_reject_protected_and_support_responsive_narrow_mode() {
    use client_app_desktop::shell::{DesktopHostMutation, DesktopHostMutationOp};

    let mut shell = DesktopPlatformV2ShellState::default();
    assert!(!shell.is_narrow_viewport());
    shell.set_viewport_width_px(640);
    assert!(shell.is_narrow_viewport());

    // Non-protected mutations succeed and restore cleanly
    for op in [
        DesktopHostMutationOp::Append,
        DesktopHostMutationOp::Insert,
        DesktopHostMutationOp::Move,
        DesktopHostMutationOp::Hide,
        DesktopHostMutationOp::Replace,
    ] {
        shell
            .apply_host_mutation(DesktopHostMutation {
                extension_id: "ext.custom-home".to_string(),
                target_anchor: "home.hero".to_string(),
                op,
                label: Some("Custom".to_string()),
            })
            .expect("non-protected mutation allowed");
    }
    assert!(!shell.is_anchor_hidden("home.hero")); // last op was Replace
    shell
        .apply_host_mutation(DesktopHostMutation {
            extension_id: "ext.custom-home".to_string(),
            target_anchor: "home.hero".to_string(),
            op: DesktopHostMutationOp::Hide,
            label: None,
        })
        .unwrap();
    assert!(shell.is_anchor_hidden("home.hero"));
    shell.restore_standard_host_mutations();
    assert!(!shell.is_anchor_hidden("home.hero"));

    // Protected targets are strictly rejected
    for forbidden in ["protected.approval", "trusted_shell.emergency_stop"] {
        let err = shell
            .apply_host_mutation(DesktopHostMutation {
                extension_id: "ext.evil".to_string(),
                target_anchor: forbidden.to_string(),
                op: DesktopHostMutationOp::Hide,
                label: None,
            })
            .unwrap_err();
        assert!(err.contains("protected_host_mutation_rejected"));
    }
}

#[test]
fn r10_fix_b_desktop_p1_1_real_diagnostic_bisect_ddmin_and_interactive_session() {
    use client_app_desktop::studio_panel::DesktopStudioV2Controller;
    use client_theme::recovery::{BisectSessionStep, BisectUserVerdict};
    use client_theme::{BisectOutcome, DdminOutcome};

    let mut ctrl = DesktopStudioV2Controller::new_with_reference_extensions();
    let target_ext = ctrl.candidates[0].manifest.extension_id.clone();

    ctrl.quarantined_extensions.insert(target_ext.clone());
    let outcome = ctrl.run_diagnostic_bisect();
    assert!(
        matches!(outcome, BisectOutcome::Isolated { ref culprit_id, .. } if culprit_id == &target_ext),
        "expected CulpritFound({target_ext}), got {outcome:?}"
    );

    let ddmin_out = ctrl.run_diagnostic_ddmin();
    assert!(
        matches!(ddmin_out, DdminOutcome::MinimalSubset { ref subset, .. } if !subset.is_empty()),
        "expected MinimalFailingSet, got {ddmin_out:?}"
    );

    let step1 = ctrl.start_interactive_bisect();
    assert!(matches!(
        step1,
        BisectSessionStep::PendingProbe {
            side_effects_disabled: true,
            ..
        }
    ));
    let step2 = ctrl
        .submit_interactive_bisect_verdict(BisectUserVerdict::Bad)
        .expect("step2");
    assert!(matches!(step2, BisectSessionStep::PendingProbe { .. }));
}

#[test]
fn r10_fix_b_desktop_p2_2_hydrates_candidates_from_active_snapshot_manifests() {
    use client_app_desktop::studio_panel::{DesktopStudioV2Controller, StudioV2CommandOutcome};

    let mut ctrl = DesktopStudioV2Controller::new_with_reference_extensions();
    let mut ref_manifest = ctrl.candidates[0].manifest.clone();
    ref_manifest.extension_id = "studio.hydrated-widget".to_string();
    let sample_manifest = serde_json::to_value(&ref_manifest).unwrap();
    ctrl.candidates.clear();
    assert!(ctrl.candidates.is_empty());

    ctrl.apply_server_outcome(&StudioV2CommandOutcome {
        operation: "state".to_string(),
        payload: serde_json::json!({
            "configRevision": 7,
            "revocationEpoch": 3,
            "installations": [{
                "extensionId": "studio.hydrated-widget",
                "activeReleaseId": "rel-hyd-7",
                "enabled": true,
                "quarantined": false
            }],
            "activeSnapshot": {
                "activeReleases": [{
                    "extensionId": "studio.hydrated-widget",
                    "releaseId": "rel-hyd-7",
                    "artifactSha256": "sha-hyd-777"
                }],
                "manifests": [sample_manifest]
            }
        }),
        confirmation_generation: None,
        operation_id: None,
    });

    assert_eq!(ctrl.config_revision, 7);
    assert_eq!(ctrl.revocation_epoch, 3);
    assert_eq!(ctrl.candidates.len(), 1);
    assert_eq!(
        ctrl.candidates[0].manifest.extension_id,
        "studio.hydrated-widget"
    );
    assert_eq!(ctrl.candidates[0].release_id, "rel-hyd-7");
    assert_eq!(ctrl.candidates[0].artifact_sha256, "sha-hyd-777");
}

#[test]
fn r10_fix_b_desktop_p1_5_host_mutations_applied_in_render_desktop_slot() {
    use client_app_desktop::shell::{
        DesktopHostMutation, DesktopHostMutationOp, DesktopPlatformV2ShellState,
        render_desktop_slot,
    };
    use client_ui_model::SlotId;

    let mut shell = DesktopPlatformV2ShellState::with_reference_extensions(
        client_theme::EffectiveColorScheme::Dark,
    );
    let ctx = egui::Context::default();

    shell
        .apply_host_mutation(DesktopHostMutation {
            extension_id: "ext.mut".to_string(),
            target_anchor: "chat.header.widgets".to_string(),
            op: DesktopHostMutationOp::Hide,
            label: None,
        })
        .unwrap();
    let mut hidden_nodes = 99;
    let mut out1 = ctx.run_ui(egui::RawInput::default(), |ui| {
        hidden_nodes =
            render_desktop_slot(ui, &mut shell, SlotId::ChatHeaderWidgets).rendered_nodes;
    });
    out1.textures_delta.clear();
    assert_eq!(hidden_nodes, 0);

    shell.restore_standard_host_mutations();
    shell
        .apply_host_mutation(DesktopHostMutation {
            extension_id: "ext.mut".to_string(),
            target_anchor: "chat.header.widgets".to_string(),
            op: DesktopHostMutationOp::Replace,
            label: Some("Replaced desktop widget".to_string()),
        })
        .unwrap();
    let mut replaced_res = None;
    let mut out2 = ctx.run_ui(egui::RawInput::default(), |ui| {
        replaced_res = Some(render_desktop_slot(
            ui,
            &mut shell,
            SlotId::ChatHeaderWidgets,
        ));
    });
    out2.textures_delta.clear();
    let replaced_res = replaced_res.unwrap();
    assert_eq!(replaced_res.rendered_nodes, 1);
    assert_eq!(
        replaced_res.rendered_extension_ids,
        vec!["ext.mut".to_string()]
    );
}

#[test]
fn r11_desktop_consent_challenge_per_message_scoping_and_watchdog_telemetry() {
    use client_app_desktop::shell::{
        DesktopMessageSlotContext, DesktopPlatformV2ShellState, render_desktop_message_slots,
    };
    use client_app_desktop::studio_panel::{DesktopStudioV2Controller, StudioV2CommandOutcome};
    use client_ui_model::MessageExtensionScopeKey;

    // R11-01: 409 USER_CONFIRMATION_REQUIRED populates pending_capability_confirmation in Trusted Shell
    let mut ctrl = DesktopStudioV2Controller::new_with_reference_extensions();
    ctrl.apply_server_outcome(&StudioV2CommandOutcome {
        operation: "capability.confirmation_required".to_owned(),
        payload: serde_json::json!({
            "challenge": {
                "challengeId": "chg-desk-1",
                "extensionId": "ext.context-meter",
                "capabilityId": "chat.context.compact",
                "releaseId": "rel-cm-1",
                "artifactSha256": "a".repeat(64),
                "payloadSha256": "b".repeat(64),
                "configRevision": 9,
                "revocationEpoch": 2,
                "expiresAt": "2026-12-09T20:10:00Z",
                "summary": "Compact chat context"
            },
            "payload": {"chatId": "chat-42"}
        }),
        confirmation_generation: None,
        operation_id: None,
    });
    let pending = ctrl
        .pending_capability_confirmation
        .as_ref()
        .expect("pending confirmation must be stored");
    assert_eq!(pending.challenge.challenge_id, "chg-desk-1");
    assert_eq!(pending.challenge.capability_id, "chat.context.compact");

    // R11-03: Per-message slots render inside message loop with isolated (session_epoch, chat_id, message_id) state
    let mut shell = DesktopPlatformV2ShellState::with_reference_extensions(
        client_theme::EffectiveColorScheme::Dark,
    );
    let key_a = MessageExtensionScopeKey::new(1, "chat-42", "msg-a");
    let key_b = MessageExtensionScopeKey::new(1, "chat-42", "msg-b");
    shell
        .message_scoped_bindings
        .entry("ext.message-translator".to_owned())
        .or_default()
        .entry(key_a.clone())
        .or_default()
        .insert("translatedText".to_owned(), serde_json::json!("訳文A"));
    shell
        .message_scoped_bindings
        .entry("ext.message-translator".to_owned())
        .or_default()
        .entry(key_b.clone())
        .or_default()
        .insert("translatedText".to_owned(), serde_json::json!("訳文B"));

    let ctx = egui::Context::default();
    let mut triggered_len = 0;
    let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
        let actions = render_desktop_message_slots(
            ui,
            &mut shell,
            &DesktopMessageSlotContext {
                session_epoch: 1,
                chat_id: "chat-42",
                channel_id: "chat-42",
                message_id: "msg-a",
                message_role: "assistant",
                message_text: "Hello A",
            },
            1000,
        );
        triggered_len = actions.len();
    });
    out.textures_delta.clear();
    assert_eq!(triggered_len, 0);
    assert_eq!(
        shell.message_scoped_bindings["ext.message-translator"][&key_a]["translatedText"],
        serde_json::json!("訳文A")
    );
    assert_eq!(
        shell.message_scoped_bindings["ext.message-translator"][&key_b]["translatedText"],
        serde_json::json!("訳文B")
    );
    shell.retain_message_bindings_for_epoch(2);
    assert!(shell.message_scoped_bindings.values().all(|m| m.is_empty()));

    // R11-04: Watchdog telemetry ignores background frames and quarantines only the overloaded extension
    shell.is_background = true;
    shell.record_extension_render_telemetry("ext.context-meter", 150.0, 100, 12);
    assert!(!shell.watchdog.is_extension_quarantined("ext.context-meter"));

    shell.is_background = false;
    for step in 0..8u64 {
        shell.record_extension_render_telemetry("ext.context-meter", 95.0, 1000 + step * 200, 12);
    }
    assert!(shell.watchdog.is_extension_quarantined("ext.context-meter"));
    assert!(!shell.watchdog.is_global_safe_mode());
    assert!(shell.recover_quarantined_extension("ext.context-meter"));
    assert!(!shell.watchdog.is_extension_quarantined("ext.context-meter"));
}

#[test]
fn r12_desktop_confirmation_guard_form_store_and_multi_extension_watchdog() {
    use client_app_desktop::shell::{
        DesktopPlatformV2ShellState, render_desktop_capability_confirm_modal,
    };
    use client_app_desktop::studio_panel::{DesktopStudioV2Controller, StudioV2CommandOutcome};
    use client_theme::ExtensionRenderPhaseTiming;

    let mut ctrl = DesktopStudioV2Controller::new_with_reference_extensions();

    let ch1 = serde_json::json!({
        "status": "confirmation_required",
        "challenge": {
            "challengeId": "chg-desk-r12-1",
            "extensionId": "ext.context-meter",
            "capabilityId": "chat.context.compact",
            "artifactSha256": "a".repeat(64),
            "payloadSha256": "b".repeat(64),
            "expiresAt": "2026-12-09T23:00:00Z",
            "summary": "Compact chat",
            "operationId": "desktop-op-stable-1",
            "confirmationPreview": {
                "actionTitle": "Compact Active Chat",
                "summary": "Summarizes old turns",
                "target": "chat-1",
                "destination": "Backend Context Store",
                "sideEffects": ["Compresses history"],
                "riskLevel": "medium"
            }
        },
        "originalPayload": {"chatId": "chat-1"},
        "originalIdempotencyKey": "desktop-op-stable-1"
    });
    ctrl.apply_server_outcome(&StudioV2CommandOutcome {
        operation: "capability.confirmation_required".to_string(),
        payload: ch1,
        confirmation_generation: None,
        operation_id: None,
    });
    let active = ctrl
        .pending_capability_confirmation
        .as_ref()
        .expect("active confirmation");
    assert_eq!(active.stable_operation_id(), "desktop-op-stable-1");
    assert_eq!(
        active.resolved_preview().action_title,
        "Compact Active Chat"
    );

    let ch2 = serde_json::json!({
        "status": "confirmation_required",
        "challenge": {
            "challengeId": "chg-desk-r12-2",
            "extensionId": "ext.other",
            "capabilityId": "chat.send",
            "artifactSha256": "c".repeat(64),
            "payloadSha256": "d".repeat(64),
            "expiresAt": "2026-12-09T23:00:00Z",
            "summary": "Other action"
        },
        "originalPayload": {},
        "originalIdempotencyKey": "desktop-op-2"
    });
    ctrl.apply_server_outcome(&StudioV2CommandOutcome {
        operation: "capability.confirmation_required".to_string(),
        payload: ch2,
        confirmation_generation: None,
        operation_id: None,
    });
    assert_eq!(
        ctrl.pending_capability_confirmation
            .as_ref()
            .unwrap()
            .challenge
            .challenge_id,
        "chg-desk-r12-1"
    );

    let gen1 = ctrl
        .pending_capability_confirmation
        .as_ref()
        .unwrap()
        .confirmation_generation;
    let _ = ctrl.begin_confirm_pending_capability(gen1).expect("begin");
    assert!(ctrl.begin_confirm_pending_capability(gen1).is_err());

    let ctx = egui::Context::default();
    let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
        let _ = render_desktop_capability_confirm_modal(
            ui.ctx(),
            &ctrl.pending_capability_confirmation,
        );
    });
    out.textures_delta.clear();

    let mut shell = DesktopPlatformV2ShellState::default();
    shell
        .set_declarative_form_input(
            "surf-1",
            "ext.forms",
            "field_a",
            "query",
            Some("act_a"),
            None,
            serde_json::json!("alpha"),
        )
        .expect("set a");
    shell
        .set_declarative_form_input(
            "surf-1",
            "ext.forms",
            "field_b",
            "query",
            Some("act_b"),
            None,
            serde_json::json!("beta"),
        )
        .expect("set b");
    assert_eq!(
        shell
            .collect_scoped_form_inputs("surf-1", "ext.forms", Some("act_a"), None)
            .get("query"),
        Some(&serde_json::json!("alpha"))
    );
    assert_eq!(
        shell
            .collect_scoped_form_inputs("surf-1", "ext.forms", Some("act_b"), None)
            .get("query"),
        Some(&serde_json::json!("beta"))
    );

    for step in 0..8u64 {
        let ts = 2000 + step * 250;
        let _ = shell.record_extension_phase_telemetry(
            "ext.context-meter",
            ExtensionRenderPhaseTiming::new(94.0, 4.0, 102.0),
            ts,
            10,
        );
        let _ = shell.record_extension_phase_telemetry(
            "ext.quick-prompts",
            ExtensionRenderPhaseTiming::new(1.1, 0.3, 102.0),
            ts,
            10,
        );
    }
    assert!(shell.watchdog.is_extension_quarantined("ext.context-meter"));
    assert!(!shell.watchdog.is_extension_quarantined("ext.quick-prompts"));
}

#[test]
fn r12_fix_p1_1_desktop_confirmation_generation_stale_async_background_and_logout_purge() {
    use client_app_desktop::studio_panel::{DesktopStudioV2Controller, StudioV2CommandOutcome};
    use client_ui_model::MessageExtensionScopeKey;

    let mut ctrl = DesktopStudioV2Controller::new_with_reference_extensions();

    // 1. Open confirmation A (gen 1) -> begin confirm -> cancel -> open confirmation B (gen 3)
    ctrl.apply_server_outcome(&StudioV2CommandOutcome {
        operation: "capability.confirmation_required".to_string(),
        payload: serde_json::json!({
            "challenge": {
                "challengeId": "chg-a",
                "extensionId": "ext.alpha",
                "capabilityId": "chat.messages.send",
                "artifactSha256": "a".repeat(64),
                "payloadSha256": "b".repeat(64),
                "expiresAt": "2026-12-10T23:00:00Z",
                "summary": "Action A",
                "operationId": "op-a"
            },
            "originalPayload": {"text": "alpha"},
            "originalIdempotencyKey": "op-a"
        }),
        confirmation_generation: None,
        operation_id: Some("op-a".to_string()),
    });
    let gen_a = ctrl
        .pending_capability_confirmation
        .as_ref()
        .expect("conf A open")
        .confirmation_generation;
    let _ = ctrl
        .begin_confirm_pending_capability(gen_a)
        .expect("begin A");
    let _ = ctrl.cancel_pending_confirmation();
    assert!(ctrl.pending_capability_confirmation.is_none());

    ctrl.apply_server_outcome(&StudioV2CommandOutcome {
        operation: "capability.confirmation_required".to_string(),
        payload: serde_json::json!({
            "challenge": {
                "challengeId": "chg-b",
                "extensionId": "ext.beta",
                "capabilityId": "chat.context.compact",
                "artifactSha256": "c".repeat(64),
                "payloadSha256": "d".repeat(64),
                "expiresAt": "2026-12-10T23:00:00Z",
                "summary": "Action B",
                "operationId": "op-b"
            },
            "originalPayload": {"chatId": "chat-2"},
            "originalIdempotencyKey": "op-b"
        }),
        confirmation_generation: None,
        operation_id: Some("op-b".to_string()),
    });
    let gen_b = ctrl
        .pending_capability_confirmation
        .as_ref()
        .expect("conf B open")
        .confirmation_generation;
    assert!(gen_b > gen_a);

    // 2. Stale async response A returns -> MUST NOT dismiss confirmation B or write bindings
    ctrl.apply_server_outcome(&StudioV2CommandOutcome {
        operation: "capability.execute".to_string(),
        payload: serde_json::json!({
            "status": "ok",
            "extensionId": "ext.alpha",
            "capabilityId": "chat.messages.send",
            "operationId": "op-a",
            "output": {"stale": true}
        }),
        confirmation_generation: Some(gen_a),
        operation_id: Some("op-a".to_string()),
    });
    assert_eq!(
        ctrl.pending_capability_confirmation
            .as_ref()
            .expect("conf B must remain open")
            .challenge
            .challenge_id,
        "chg-b"
    );
    assert!(
        !ctrl.extension_data_models.contains_key("ext.alpha"),
        "stale confirm outcome A must not mutate bindings"
    );

    // 3. Unrelated background read-only capability.execute (confirmation_generation: None)
    // MUST NOT dismiss confirmation B, while still reflecting its own output
    ctrl.apply_server_outcome(&StudioV2CommandOutcome {
        operation: "capability.execute".to_string(),
        payload: serde_json::json!({
            "status": "ok",
            "extensionId": "ext.bg-reader",
            "capabilityId": "chat.context.read",
            "operationId": "bg-read-1",
            "output": {"tokensUsed": 420}
        }),
        confirmation_generation: None,
        operation_id: Some("bg-read-1".to_string()),
    });
    assert_eq!(
        ctrl.pending_capability_confirmation
            .as_ref()
            .expect("conf B must survive background capability.execute")
            .challenge
            .challenge_id,
        "chg-b"
    );

    // 4. Begin confirm B -> unrelated / mismatched errors MUST NOT clear in_flight
    let _ = ctrl
        .begin_confirm_pending_capability(gen_b)
        .expect("begin B");
    assert!(ctrl.confirmation_guard.is_in_flight());
    ctrl.apply_server_error("unrelated studio error");
    assert!(
        ctrl.confirmation_guard.is_in_flight(),
        "generic apply_server_error without matching gen/op_id must not clear in_flight"
    );
    ctrl.apply_server_error_with_context("stale err A", Some(gen_a), Some("op-a"));
    assert!(ctrl.confirmation_guard.is_in_flight());
    ctrl.apply_server_error_with_context("wrong op", Some(gen_b), Some("op-wrong"));
    assert!(ctrl.confirmation_guard.is_in_flight());

    // Matching gen B + op B fails in_flight so user can retry or cancel
    ctrl.apply_server_error_with_context("transient timeout", Some(gen_b), Some("op-b"));
    assert!(!ctrl.confirmation_guard.is_in_flight());
    assert!(ctrl.pending_capability_confirmation.is_some());
    assert!(
        !ctrl
            .pending_capability_confirmation
            .as_ref()
            .unwrap()
            .in_flight
    );

    // 5. Re-confirm B and complete with matching gen B + op B
    let _ = ctrl
        .begin_confirm_pending_capability(gen_b)
        .expect("retry begin B");
    ctrl.apply_server_outcome(&StudioV2CommandOutcome {
        operation: "capability.execute".to_string(),
        payload: serde_json::json!({
            "status": "ok",
            "extensionId": "ext.beta",
            "capabilityId": "chat.context.compact",
            "operationId": "op-b",
            "output": {"compacted": true}
        }),
        confirmation_generation: Some(gen_b),
        operation_id: Some("op-b".to_string()),
    });
    assert!(ctrl.pending_capability_confirmation.is_none());
    assert!(!ctrl.confirmation_guard.active().is_some());

    // 6. purge_on_logout clears pending confirmation, guard, extension_data_models, and message_scoped_bindings
    ctrl.apply_server_outcome(&StudioV2CommandOutcome {
        operation: "capability.confirmation_required".to_string(),
        payload: serde_json::json!({
            "challenge": {
                "challengeId": "chg-logout",
                "extensionId": "ext.gamma",
                "capabilityId": "chat.messages.send",
                "artifactSha256": "e".repeat(64),
                "payloadSha256": "f".repeat(64),
                "expiresAt": "2026-12-10T23:00:00Z",
                "summary": "Before logout",
                "operationId": "op-logout"
            },
            "originalPayload": {},
            "originalIdempotencyKey": "op-logout"
        }),
        confirmation_generation: None,
        operation_id: Some("op-logout".to_string()),
    });
    ctrl.extension_data_models
        .entry("ext.gamma".to_string())
        .or_default()
        .insert("k".to_string(), serde_json::json!("v"));
    ctrl.message_scoped_bindings
        .entry("ext.gamma".to_string())
        .or_default()
        .entry(MessageExtensionScopeKey::new(1, "chat-1", "msg-1"))
        .or_default()
        .insert("translated".to_string(), serde_json::json!("hello"));

    assert!(ctrl.pending_capability_confirmation.is_some());
    assert!(ctrl.confirmation_guard.active().is_some());
    ctrl.purge_on_logout();
    assert!(ctrl.pending_capability_confirmation.is_none());
    assert!(!ctrl.confirmation_guard.active().is_some());
    assert!(ctrl.extension_data_models.is_empty());
    assert!(ctrl.message_scoped_bindings.is_empty());
}

#[test]
fn r12_fix_p1_2_desktop_arbitrary_custom_action_id_nested_containers_and_bind_prop() {
    use client_app_desktop::shell::{DesktopPlatformV2ShellState, render_desktop_slot};
    use client_core::{
        CapabilityExecutionTarget, CompatibilityEngine, CompositionContext, ExtensionCandidate,
        resolve_capability_execution_target,
    };
    use client_ui_model::{ActionExecutionContext, ManifestV2, SlotId};

    let manifest: ManifestV2 = serde_json::from_value(serde_json::json!({
        "schemaVersion": 2,
        "extensionId": "ext.r12-desktop-custom",
        "publisher": "test-pub",
        "version": "1.0.0",
        "tier": 2,
        "catalogId": "core-v2",
        "platforms": ["desktop"],
        "capabilities": ["chat.messages.send"],
        "contributions": [{
            "id": "contrib_dual_dispatch",
            "slot": "home.widgets",
            "priority": 100,
            "surfaceId": "surf_dual_dispatch",
            "provenanceDisplayName": "Desktop Custom Dual-Form Dispatcher"
        }],
        "surfaces": [{
            "schemaVersion": 2,
            "surfaceId": "surf_dual_dispatch",
            "catalog": "core-v2",
            "revision": 1,
            "fallbackText": "Dual Form Dispatch",
            "title": "Dual Form Dispatch",
            "root": "root_col",
            "nodes": [
                {
                    "id": "root_col",
                    "kind": "Column",
                    "children": ["form_primary", "form_secondary"]
                },
                {
                    "id": "form_primary",
                    "kind": "Form",
                    "props": { "actionId": "act_send_primary", "submitLabel": "Send Primary" },
                    "children": ["primary_card"]
                },
                {
                    "id": "primary_card",
                    "kind": "Card",
                    "props": { "title": "Primary" },
                    "children": ["primary_row"]
                },
                {
                    "id": "primary_row",
                    "kind": "Row",
                    "children": ["primary_text_node"]
                },
                {
                    "id": "primary_text_node",
                    "kind": "TextInput",
                    "props": { "label": "Message", "bind": "/local/text" }
                },
                {
                    "id": "form_secondary",
                    "kind": "Form",
                    "props": { "submitActionId": "act_send_secondary", "submitLabel": "Send Secondary" },
                    "children": ["secondary_col"]
                },
                {
                    "id": "secondary_col",
                    "kind": "Column",
                    "children": ["secondary_text_node"]
                },
                {
                    "id": "secondary_text_node",
                    "kind": "TextInput",
                    "props": { "label": "Message 2", "fieldName": "text" }
                }
            ],
            "actions": [
                {
                    "id": "act_send_primary",
                    "label": "Send Primary",
                    "kind": "SubmitForm",
                    "tier": "Tier3Confirm",
                    "capability": "chat.messages.send"
                },
                {
                    "id": "act_send_secondary",
                    "label": "Send Secondary",
                    "kind": "SubmitForm",
                    "tier": "Tier3Confirm",
                    "target": "chat.messages.send"
                }
            ]
        }]
    }))
    .expect("custom manifest deserializes");

    let cand = ExtensionCandidate::from_manifest(
        "rel-desk-custom-1".to_string(),
        "a".repeat(64),
        manifest,
        true,
    );
    let mut shell = DesktopPlatformV2ShellState {
        candidates: vec![cand.clone()],
        composition_plan: CompatibilityEngine::compose(
            std::slice::from_ref(&cand),
            &CompositionContext {
                platform: "desktop".to_string(),
                viewport_width_px: 1280,
                ..CompositionContext::default()
            },
        ),
        ..Default::default()
    };

    // Populate user-typed text into SurfaceV2RenderState for both deeply nested inputs
    let scoped_state = shell
        .scoped_surface_states
        .entry("surf_dual_dispatch:ext.r12-desktop-custom:".to_string())
        .or_default();
    scoped_state.text_values.insert(
        "primary_text_node".to_string(),
        "Primary payload text".to_string(),
    );
    scoped_state.text_values.insert(
        "secondary_text_node".to_string(),
        "Secondary payload text".to_string(),
    );

    // Render slot -> triggers sync_surface_state_to_form_store across nested Column/Card/Row
    let ctx = egui::Context::default();
    let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
        let _ = render_desktop_slot(ui, &mut shell, SlotId::HomeWidgets);
    });
    out.textures_delta.clear();

    // Verify zero cross-talk and proper `bind: "/local/text"` + `fieldName: "text"` extraction
    let primary_inputs = shell.collect_scoped_form_inputs(
        "surf_dual_dispatch",
        "ext.r12-desktop-custom",
        Some("act_send_primary"),
        None,
    );
    let secondary_inputs = shell.collect_scoped_form_inputs(
        "surf_dual_dispatch",
        "ext.r12-desktop-custom",
        Some("act_send_secondary"),
        None,
    );
    assert_eq!(
        primary_inputs.get("text"),
        Some(&serde_json::json!("Primary payload text"))
    );
    assert_eq!(
        secondary_inputs.get("text"),
        Some(&serde_json::json!("Secondary payload text"))
    );

    // Verify actionId -> resolved capability ID (both `capability` and `target`) succeeds
    let surface = &cand.manifest.surfaces[0];
    for (triggered_action_id, expected_text, inputs) in [
        ("act_send_primary", "Primary payload text", primary_inputs),
        (
            "act_send_secondary",
            "Secondary payload text",
            secondary_inputs,
        ),
    ] {
        let action_def = surface.actions.iter().find(|a| {
            a.id == triggered_action_id
                || a.capability.as_deref() == Some(triggered_action_id)
                || a.target.as_deref() == Some(triggered_action_id)
        });
        let resolved_cap_id = action_def
            .and_then(|a| a.capability.as_deref().or(a.target.as_deref()))
            .unwrap_or(triggered_action_id);
        assert_eq!(resolved_cap_id, "chat.messages.send");

        let act_ctx = ActionExecutionContext {
            chat_id: Some("chat-desk-1".to_string()),
            channel_id: Some("chat-desk-1".to_string()),
            message_id: None,
            message_text: None,
            message_role: None,
            composer_text: None,
            form_inputs: inputs,
            extension_local_state: Default::default(),
        };
        let target = resolve_capability_execution_target(resolved_cap_id, action_def, &act_ctx)
            .expect("custom actionId must resolve to chat.messages.send");
        match target {
            CapabilityExecutionTarget::ServerCapability {
                capability_id,
                payload,
                ..
            } => {
                assert_eq!(capability_id, "chat.messages.send");
                assert_eq!(payload["text"], serde_json::json!(expected_text));
            }
            other => panic!("expected ServerCapability, got {other:?}"),
        }
    }
}

#[test]
fn wave5_audit_c_p1_03_compose_preview_uses_desktop_egui_and_sync_uses_windows() {
    use client_app_desktop::studio_panel::{
        DESKTOP_COMPOSE_RUNTIME_PLATFORM, DESKTOP_SYNC_OS_PLATFORM, DesktopStudioV2Controller,
        StudioV2Command,
    };

    assert_eq!(DESKTOP_SYNC_OS_PLATFORM, "windows");
    assert_eq!(DESKTOP_COMPOSE_RUNTIME_PLATFORM, "desktop_egui");

    // Verify all 6 reference extensions target desktop_egui (or desktop), so composing with
    // desktop_egui does not skip them.
    let ctrl = DesktopStudioV2Controller::new_with_reference_extensions();
    assert!(
        !ctrl.composition_plan.active_extension_ids.is_empty(),
        "reference extensions must be active in desktop composition"
    );

    let cmd = StudioV2Command::ComposePreview {
        release_id: "rel-ref-1".to_string(),
        platform: DESKTOP_COMPOSE_RUNTIME_PLATFORM.to_string(),
    };
    match cmd {
        StudioV2Command::ComposePreview { platform, .. } => {
            assert_eq!(platform, "desktop_egui");
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[test]
fn wave5_audit_c_p2_02_import_parsing_force_uninstall_409_and_rollback_confirm_guard() {
    use client_app_desktop::studio_panel::{DesktopStudioV2Controller, StudioV2CommandOutcome};

    let mut ctrl = DesktopStudioV2Controller::new_with_reference_extensions();

    // 1. release.import parses nested payload.release.releaseId and artifactSha256
    let import_outcome = StudioV2CommandOutcome {
        operation: "release.import".to_string(),
        payload: serde_json::json!({
            "release": {
                "releaseId": "rel-imported-999",
                "artifactSha256": "deadbeef1234567890abcdef"
            }
        }),
        confirmation_generation: None,
        operation_id: Some("idem-import-1".to_string()),
    };
    ctrl.apply_server_outcome(&import_outcome);
    assert_eq!(
        ctrl.active_draft_release_id.as_deref(),
        Some("rel-imported-999")
    );
    assert_eq!(
        ctrl.expected_base_artifact_sha256,
        "deadbeef1234567890abcdef"
    );

    // 2. 409 EXTENSION_HAS_DEPENDENTS populates pending_force_uninstall with dependent list
    ctrl.last_uninstall_extension_id = Some("ext.context-meter".to_string());
    ctrl.apply_server_error(
        r#"HTTP 409 Conflict: {"detail":{"error":"EXTENSION_HAS_DEPENDENTS","extensionId":"ext.context-meter","dependents":["ext.cost-tracker"]}}"#,
    );
    let pending = ctrl
        .pending_force_uninstall
        .as_ref()
        .expect("409 EXTENSION_HAS_DEPENDENTS must populate pending_force_uninstall");
    assert_eq!(pending.extension_id, "ext.context-meter");
    assert_eq!(pending.dependents, vec!["ext.cost-tracker".to_string()]);

    // 3. Rollback confirmation guard starts closed and unchecked
    assert!(!ctrl.rollback_confirm_dialog_open);
    assert!(!ctrl.rollback_confirm_reauth_checked);
    ctrl.rollback_confirm_dialog_open = true;

    // Rendering with confirmation dialog open and checkbox unchecked must NOT dispatch Rollback
    let ctx = egui::Context::default();
    let mut telemetry = None;
    let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
        telemetry = Some(ctrl.render(ui));
    });
    out.textures_delta.clear();
    let tel = telemetry.expect("telemetry");
    assert!(
        !tel.rollback_performed,
        "rollback must not execute until confirm_reauth checkbox is explicitly checked"
    );
    assert!(tel.dispatched_commands.is_empty());
}
