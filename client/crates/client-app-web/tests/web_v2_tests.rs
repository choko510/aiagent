//! Web Platform 2.0 tests: CUI-T18 guard (v2 declarative allow + Guest WASM/script/inline-style block),
//! CSP-safe CSSOM Theme v2 applicator, 6 reference extensions rendering simultaneously across 16 slots,
//! Studio 2.0 / Extension Manager / Safe Mode / Bisect HTML output, and `/v1/ui/v2/*` DTO serialization.

use client_app_web::WebAppController;
use client_app_web::cui_t18_guard::{CuiT18Policy, CuiT18Violation, WasmSourceKind};
use client_app_web::customization_v2_ui::{
    ExtensionManagerWebState, SafeModeBisectWebState, StudioV2WebState, WebCustomizationV2Runtime,
    apply_theme_v2_cssom, is_safe_cssom_property, render_extension_manager_html,
    render_safe_mode_bisect_html, render_studio_v2_html,
};
use client_core::{
    Capabilities, CompatibilityDiagnostic, ConflictCategory, DiagnosticSeverity,
    all_reference_extensions,
};
use client_theme::{SemanticTokensV2, ThemeLayerPatchV2, resolve_theme_v2};
use client_transport::client_ui_model::SlotId;
use client_transport::{
    ActivateV2Request, CapabilityExecuteV2Request, ComposeV2Request, DeviceSyncV2Request,
    ExtensionInstallationDto, ExtensionStoragePutRequest, ImportExtensionV2Request,
    MarketplacePackageV2Dto, PromoteLkgV2Request, ROUTE_UI_V2_CAPABILITIES_EXECUTE,
    ROUTE_UI_V2_COMPOSE, ROUTE_UI_V2_IMPORT, ROUTE_UI_V2_MARKETPLACE_PACKAGES,
    ROUTE_UI_V2_PROMOTE_LKG, ROUTE_UI_V2_ROLLBACK, ROUTE_UI_V2_STATE, ROUTE_UI_V2_STUDIO_GENERATE,
    ROUTE_UI_V2_STUDIO_PATCH, ReleaseApproveV2Request, ReleaseReasonV2Request, RollbackV2Request,
    StudioV2GenerateRequest, StudioV2PatchRequest, WorkspaceConfigHeadDto,
    route_ui_v2_extension_storage_key, route_ui_v2_release_approve, route_ui_v2_release_disable,
    route_ui_v2_release_export, route_ui_v2_release_quarantine, route_ui_v2_release_revoke,
    route_ui_v2_sync_device,
};
use serde_json::json;
use std::collections::BTreeMap;

#[test]
fn cui_t18_guard_allows_v2_declarative_and_blocks_wasm_script_eval_inline_style() {
    let policy = CuiT18Policy::default();

    // Declarative v2 package kinds & manifests allowed
    assert!(policy.verify_studio_package_kind("client-theme").is_ok());
    assert!(policy.verify_studio_package_kind("client-ui").is_ok());
    assert!(policy.verify_studio_package_kind("manifest-v2").is_ok());
    assert!(matches!(
        policy.verify_studio_package_kind("wasm-guest"),
        Err(CuiT18Violation::UntrustedPackageKind { .. })
    ));

    for manifest in all_reference_extensions() {
        assert!(policy.verify_declarative_manifest_v2(&manifest).is_ok());
    }

    // Tier 2 (Guest WASM) rejected fail-closed
    let mut tier2 = all_reference_extensions().remove(0);
    tier2.tier = 2;
    assert!(matches!(
        policy.verify_declarative_manifest_v2(&tier2),
        Err(CuiT18Violation::DynamicGuestWasmForbidden { .. })
    ));

    // wasm_guest_enabled capability flag rejected fail-closed
    let caps = Capabilities {
        wasm_guest_enabled: true,
        ..Default::default()
    };
    assert!(matches!(
        policy.verify_capabilities(&caps),
        Err(CuiT18Violation::CapabilityEscalationAttempt { .. })
    ));

    // Runtime guest WASM bytes rejected
    assert!(matches!(
        policy.verify_wasm_load(
            &WasmSourceKind::RuntimeGeneratedBytes { byte_len: 128 },
            None
        ),
        Err(CuiT18Violation::DynamicGuestWasmForbidden { .. })
    ));

    // eval / <script> / <iframe> / javascript: / inline style= / on*= rejected
    assert!(policy.audit_js_glue_source("eval('1+1')", None).is_err());
    assert!(
        policy
            .audit_strict_csp_html("<script>alert(1)</script>")
            .is_err()
    );
    assert!(
        policy
            .audit_strict_csp_html("<iframe src='x'></iframe>")
            .is_err()
    );
    assert!(
        policy
            .audit_strict_csp_html("<a href='javascript:void(0)'>x</a>")
            .is_err()
    );
    assert!(
        policy
            .audit_strict_csp_html("<div style=\"color:red\">x</div>")
            .is_err()
    );
    assert!(
        policy
            .audit_strict_csp_html("<button onclick=\"x()\">x</button>")
            .is_err()
    );
}

#[test]
fn cssom_theme_v2_applicator_is_csp_safe_and_updates_tokens() {
    let mut active_props: BTreeMap<String, String> = BTreeMap::new();
    let (dark, _) = resolve_theme_v2(&SemanticTokensV2::builtin_dark(), None, None, None, true);
    let diff1 = apply_theme_v2_cssom(&mut active_props, &dark);
    assert!(!diff1.set_properties.is_empty());
    assert!(active_props.contains_key("--aiagent-background"));
    assert!(active_props.contains_key("--aiagent-foreground"));
    assert!(active_props.keys().all(|k| k.starts_with("--aiagent-")));

    // Second apply with a valid accent patch only diffs changed properties
    let patch = ThemeLayerPatchV2 {
        accent: Some("#7C3AED".to_string()),
        ..Default::default()
    };
    let (patched, _) = resolve_theme_v2(
        &SemanticTokensV2::builtin_dark(),
        Some(&patch),
        None,
        None,
        true,
    );
    let diff2 = apply_theme_v2_cssom(&mut active_props, &patched);
    assert!(diff2.set_properties.contains_key("--aiagent-accent"));
    assert_eq!(
        active_props.get("--aiagent-accent").map(String::as_str),
        Some("#7C3AED")
    );

    // Reject unsafe CSSOM injection attempts
    assert!(!is_safe_cssom_property("--other-var", "#fff"));
    assert!(!is_safe_cssom_property(
        "--aiagent-bg",
        "url(https://evil.test/x)"
    ));
    assert!(!is_safe_cssom_property(
        "--aiagent-bg",
        "#fff; background: red"
    ));
    assert!(!is_safe_cssom_property(
        "--aiagent-bg",
        "javascript:alert(1)"
    ));
}

#[test]
fn web_dom_renders_all_16_slots_and_6_reference_extensions_under_strict_csp() {
    let mut ctrl = WebAppController::new();
    assert_eq!(ctrl.customization_v2.candidates.len(), 0);

    let plan = ctrl
        .customization_v2
        .load_reference_extensions(&ctrl.cui_t18)
        .expect("6 reference extensions must pass CUI-T18");
    assert!(!plan.has_blocked);
    assert!(plan.can_auto_activate);
    assert_eq!(plan.active_extension_ids.len(), 6);

    let html = ctrl.customization_v2.render_slots_html();
    // Strictly passes CUI-T18 + strict CSP (zero style=, zero on*=, zero <script>)
    assert!(
        ctrl.cui_t18.audit_strict_csp_html(&html).is_ok(),
        "rendered HTML violated strict CSP: {html}"
    );

    // All 16 stable slots present in DOM
    for slot in SlotId::ALL {
        let marker = format!(r#"data-slot="{}""#, slot.as_str());
        assert!(html.contains(&marker), "missing slot marker {marker}");
    }

    // All 6 reference extensions + mandatory provenance badges + 44px touch targets present
    for ext_id in [
        "ext.context-meter",
        "ext.cost-tracker",
        "ext.message-translator",
        "ext.quick-prompts",
        "ext.agent-progress",
        "ext.custom-home",
    ] {
        assert!(html.contains(ext_id), "missing rendered extension {ext_id}");
    }
    assert!(html.contains("[Extension: Context Meter]"));
    assert!(html.contains("[Extension: Custom Home]"));
    assert!(html.contains("v2-touch-44"));
}

#[test]
fn studio_v2_extension_manager_and_safe_mode_bisect_html_pass_strict_csp() {
    let policy = CuiT18Policy::default();

    // 1. Studio 2.0 HTML (with CAS patch, diff, diagnostics, and digest-bound approve)
    let studio_state = StudioV2WebState {
        prompt: "Add a compact context meter <script>alert(1)</script>".to_string(),
        base_release_id: Some("rel-base-1".to_string()),
        expected_base_artifact_sha256: Some("a".repeat(64)),
        candidate_extension_id: Some("ext.context-meter".to_string()),
        candidate_artifact_sha256: Some("b".repeat(64)),
        diff_lines: vec!["+ slot: chat.header.widgets".to_string()],
        diagnostics: vec![CompatibilityDiagnostic {
            severity: DiagnosticSeverity::Warning,
            category: ConflictCategory::CpuRamRenderNetBudget,
            code: "ACTIVE_EXTENSIONS_SOFT_CAP_EXCEEDED".to_string(),
            message: "25 active extensions".to_string(),
            extensions: vec!["ext.context-meter".to_string()],
            slot: None,
            suggested_resolution: None,
        }],
        preview_html: WebCustomizationV2Runtime::new_empty().render_slots_html(),
        ..Default::default()
    };
    let studio_html = render_studio_v2_html(&studio_state);
    assert!(policy.audit_strict_csp_html(&studio_html).is_ok());
    assert!(studio_html.contains("CAS Patch"));
    assert!(studio_html.contains("Approve Digest"));
    assert!(studio_html.contains(&"b".repeat(64)));

    // 2. Extension Manager / Marketplace / Sync / Rollback HTML
    let mgr_state = ExtensionManagerWebState {
        head: Some(WorkspaceConfigHeadDto {
            config_revision: 4,
            revocation_epoch: 2,
            active_snapshot_id: Some("snap-4".to_string()),
            lkg_snapshot_id: Some("snap-3".to_string()),
            host_policy_version: "2.0".to_string(),
            updated_at: None,
        }),
        installations: vec![ExtensionInstallationDto {
            extension_id: "ext.context-meter".to_string(),
            package_kind: "client-ui".to_string(),
            active_release_id: Some("rel-1".to_string()),
            lkg_release_id: Some("rel-1".to_string()),
            previous_release_id: None,
            enabled: true,
            pinned_version: Some("1.0.0".to_string()),
            auto_update_policy: "manual".to_string(),
            install_source: "studio".to_string(),
            quarantined: false,
            quarantine_reason: None,
            crash_count: 0,
            revision: 4,
        }],
        marketplace_packages: vec![MarketplacePackageV2Dto {
            id: "pkg-1".to_string(),
            extension_id: "ext.cost-tracker".to_string(),
            version: "1.0.0".to_string(),
            package_kind: "client-ui".to_string(),
            visibility: "curated".to_string(),
            publisher: "aiagent-reference".to_string(),
            license: "Apache-2.0".to_string(),
            artifact_sha256: "c".repeat(64),
            manifest: json!({}),
            published_at: None,
        }],
        applied_snapshot_sha256: Some("d".repeat(64)),
        ..Default::default()
    };
    let mgr_html = render_extension_manager_html(&mgr_state);
    assert!(policy.audit_strict_csp_html(&mgr_html).is_ok());
    assert!(mgr_html.contains("Revision 4"));
    assert!(mgr_html.contains("Promote LKG"));
    assert!(mgr_html.contains("Rollback"));
    assert!(mgr_html.contains("ext.cost-tracker"));

    // 3. Safe Mode & Extension Bisect HTML
    let safe_state = SafeModeBisectWebState {
        safe_mode_active: true,
        consecutive_failures: 3,
        reason: Some("3 consecutive startup failures".to_string()),
        bisect_active: true,
        bisect_testing_extensions: vec!["ext.alpha".to_string(), "ext.beta".to_string()],
        bisect_culprit: Some("ext.beta".to_string()),
    };
    let safe_html = render_safe_mode_bisect_html(&safe_state);
    assert!(policy.audit_strict_csp_html(&safe_html).is_ok());
    assert!(safe_html.contains(r#"data-protected-shell="true""#));
    assert!(safe_html.contains("Restore Standard UI"));
    assert!(safe_html.contains("Extension Bisect Active"));
    assert!(safe_html.contains("Culprit isolated: <strong>ext.beta</strong>"));
}

#[test]
fn studio_v2_preview_html_blocks_script_event_handler_and_inline_style() {
    let policy = CuiT18Policy::default();
    let payloads = [
        "<script>alert(1)</script>",
        r#"<button onclick="steal()">Click</button>"#,
        r#"<div style="position:fixed;inset:0">Overlay</div>"#,
    ];
    for payload in payloads {
        let state = StudioV2WebState {
            prompt: "Malicious preview test".to_string(),
            preview_html: payload.to_string(),
            ..Default::default()
        };
        let html = render_studio_v2_html(&state);
        assert!(
            html.contains("v2-preview-blocked"),
            "expected blocked preview notice for payload: {payload}"
        );
        assert!(
            !html.contains(payload),
            "raw unsafe payload leaked into Studio HTML: {payload}"
        );
        assert!(
            policy.audit_strict_csp_html(&html).is_ok(),
            "Studio HTML with blocked preview must remain strict-CSP clean"
        );
    }
}

#[test]
fn live_web_app_controller_mounts_v2_slots_panel_and_dispatches_actions() {
    let mut ctrl = WebAppController::new();
    let policy = CuiT18Policy::default();
    ctrl.customization_v2
        .load_reference_extensions(&policy)
        .expect("reference extensions pass CUI-T18");

    let shell_html = ctrl.render_app_shell_html();
    assert!(shell_html.contains(r#"data-product-anchor="chat.header.widgets""#));
    assert!(shell_html.contains("ext.context-meter"));

    let studio_html = ctrl.render_studio_body_html();
    assert!(studio_html.contains(r#"id="v8-customization-v2-panel""#));
    assert!(studio_html.contains("Customization Studio 2.0"));

    // Dispatch Studio generate -> CAS patch -> approve
    let gen_res = ctrl
        .handle_v2_studio_action("generate", Some("Add compact cost badge"), None)
        .expect("generate succeeds");
    assert!(gen_res.starts_with("generated:"));
    let sha = ctrl
        .customization_v2
        .studio
        .candidate_artifact_sha256
        .clone()
        .unwrap();
    let approve_res = ctrl
        .handle_v2_studio_action("approve", None, Some(&sha))
        .expect("approve with matching digest succeeds");
    assert!(approve_res.starts_with("approved:"));

    // Manager disable/enable
    assert!(
        ctrl.handle_v2_manager_action("disable", Some("ext.cost-tracker"))
            .is_ok()
    );
    assert!(
        ctrl.handle_v2_manager_action("enable", Some("ext.cost-tracker"))
            .is_ok()
    );

    // Safe Mode enter/exit and Bisect start/bad/reset
    assert!(ctrl.handle_v2_safe_mode_action("enter").is_ok());
    assert!(ctrl.customization_v2.safe_mode.safe_mode_active);
    assert!(ctrl.handle_v2_safe_mode_action("exit").is_ok());
    assert!(!ctrl.customization_v2.safe_mode.safe_mode_active);

    assert!(ctrl.handle_v2_bisect_action("start").is_ok());
    assert!(ctrl.customization_v2.safe_mode.bisect_active);
    assert!(ctrl.handle_v2_bisect_action("bad").is_ok());
    assert!(ctrl.handle_v2_bisect_action("reset").is_ok());
    assert!(!ctrl.customization_v2.safe_mode.bisect_active);
}

#[test]
fn transport_v2_routes_and_dtos_serialize_cleanly() {
    use client_transport::customization_v2::{
        ROUTE_UI_V2_COMPOSE_PREVIEW, ROUTE_UI_V2_DEVICES_SYNC, route_ui_v2_extension_disable,
        route_ui_v2_extension_quarantine, route_ui_v2_release_activate,
    };

    assert_eq!(ROUTE_UI_V2_STATE, "/v1/ui/v2/state");
    assert_eq!(ROUTE_UI_V2_COMPOSE, "/v1/ui/v2/compose/preview");
    assert_eq!(ROUTE_UI_V2_COMPOSE_PREVIEW, "/v1/ui/v2/compose/preview");
    assert_eq!(
        route_ui_v2_release_activate("r1"),
        "/v1/ui/v2/releases/r1/activate"
    );
    assert_eq!(ROUTE_UI_V2_PROMOTE_LKG, "/v1/ui/v2/lkg/promote");
    assert_eq!(ROUTE_UI_V2_ROLLBACK, "/v1/ui/v2/rollback");
    assert_eq!(ROUTE_UI_V2_STUDIO_GENERATE, "/v1/ui/v2/studio/generate");
    assert_eq!(ROUTE_UI_V2_STUDIO_PATCH, "/v1/ui/v2/studio/patch");
    assert_eq!(ROUTE_UI_V2_IMPORT, "/v1/ui/v2/releases/import");
    assert_eq!(ROUTE_UI_V2_DEVICES_SYNC, "/v1/ui/v2/devices/sync");
    assert_eq!(
        ROUTE_UI_V2_MARKETPLACE_PACKAGES,
        "/v1/ui/v2/marketplace/packages"
    );
    assert_eq!(
        ROUTE_UI_V2_CAPABILITIES_EXECUTE,
        "/v1/ui/v2/capabilities/execute"
    );

    assert_eq!(
        route_ui_v2_release_approve("r1"),
        "/v1/ui/v2/releases/r1/approve"
    );
    assert_eq!(
        route_ui_v2_extension_disable("ext.cost-tracker"),
        "/v1/ui/v2/extensions/ext.cost-tracker/disable"
    );
    assert_eq!(
        route_ui_v2_release_disable("ext.cost-tracker"),
        "/v1/ui/v2/extensions/ext.cost-tracker/disable"
    );
    assert_eq!(
        route_ui_v2_extension_quarantine("ext.cost-tracker"),
        "/v1/ui/v2/extensions/ext.cost-tracker/quarantine"
    );
    assert_eq!(
        route_ui_v2_release_quarantine("ext.cost-tracker"),
        "/v1/ui/v2/extensions/ext.cost-tracker/quarantine"
    );
    assert_eq!(
        route_ui_v2_release_revoke("r1"),
        "/v1/ui/v2/releases/r1/revoke"
    );
    assert_eq!(
        route_ui_v2_release_export("r1"),
        "/v1/ui/v2/releases/r1/export"
    );
    assert_eq!(route_ui_v2_sync_device("dev-1"), "/v1/ui/v2/devices/sync");
    assert_eq!(
        route_ui_v2_extension_storage_key("ext.quick-prompts", "prefs"),
        "/v1/ui/v2/kv/ext.quick-prompts/prefs"
    );

    // Round-trip key request DTOs aligned with backend ui_customization_v2_routes.py
    let compose_json = serde_json::to_string(&ComposeV2Request {
        platform: "web".to_string(),
        viewport_width_px: Some(1280),
        release_ids: vec!["rel-1".to_string()],
        exclusive_owners: BTreeMap::new(),
    })
    .unwrap();
    assert!(compose_json.contains("releaseIds"));
    assert!(compose_json.contains("exclusiveOwners"));

    let activate_json = serde_json::to_string(&ActivateV2Request {
        expected_artifact_sha256: "a".repeat(64),
        expected_config_revision: Some(1),
        exclusive_owners: BTreeMap::new(),
        platform: Some("web".to_string()),
    })
    .unwrap();
    assert!(activate_json.contains("expectedArtifactSha256"));
    assert!(activate_json.contains("expectedConfigRevision"));

    let _ = serde_json::to_string(&PromoteLkgV2Request {
        expected_config_revision: Some(2),
    })
    .unwrap();
    let rollback_json = serde_json::to_string(&RollbackV2Request {
        confirm_reauth: true,
        target_revision: Some(1),
        expected_config_revision: Some(2),
    })
    .unwrap();
    assert!(rollback_json.contains("targetRevision"));
    assert!(rollback_json.contains("confirmReauth"));

    let _ = serde_json::to_string(&StudioV2GenerateRequest {
        package_kind: "client-ui".to_string(),
        prompt: "Build cost tracker".to_string(),
        extension_id: Some("ext.cost-tracker".to_string()),
        version: Some("1.0.0".to_string()),
        title: Some("Cost Tracker".to_string()),
        target_slot: Some("chat.header.widgets".to_string()),
        requested_capabilities: Some(vec!["usage.summary.read".to_string()]),
    })
    .unwrap();
    let _ = serde_json::to_string(&StudioV2PatchRequest {
        base_release_id: "rel-1".to_string(),
        expected_base_artifact_sha256: "b".repeat(64),
        prompt: "Add compact toggle".to_string(),
        version: Some("1.1.0".to_string()),
        title: None,
        add_capabilities: None,
    })
    .unwrap();
    let _ = serde_json::to_string(&ReleaseApproveV2Request {
        expected_artifact_sha256: "b".repeat(64),
        approved_capabilities: vec!["context.usage.read".to_string()],
    })
    .unwrap();
    let _ = serde_json::to_string(&ReleaseReasonV2Request {
        expected_config_revision: Some(2),
        reason: "quarantine".to_string(),
    })
    .unwrap();
    let _ = serde_json::to_string(&ImportExtensionV2Request {
        package_kind: "client-ui".to_string(),
        manifest: json!({"schemaVersion": 2}),
        schema_version: 2,
        extension_id: None,
        version: None,
        artifact_sha256: String::new(),
    })
    .unwrap();
    let sync_json = serde_json::to_string(&DeviceSyncV2Request {
        device_id: "dev-1".to_string(),
        platform: "web".to_string(),
        applied_config_revision: 2,
        applied_revocation_epoch: 1,
        applied_snapshot_id: Some("snap-2".to_string()),
        safe_mode_active: false,
        device_overrides: BTreeMap::new(),
    })
    .unwrap();
    assert!(sync_json.contains("deviceId"));

    let _ = serde_json::to_string(&ExtensionStoragePutRequest {
        value: json!({"compact": true}),
        expected_revision: Some(0),
    })
    .unwrap();
    let cap_json = serde_json::to_string(&CapabilityExecuteV2Request {
        extension_id: "ext.context-meter".to_string(),
        release_sha256: "c".repeat(64),
        capability_id: "context.usage.read".to_string(),
        payload: json!({"scope": "active_chat"}),
        confirmation_token: Some("cfm-tok-123".to_string()),
        artifact_sha256: Some("c".repeat(64)),
        config_revision: Some(2),
        revocation_epoch: Some(1),
        idempotency_key: Some("idem-1".to_string()),
        approval_binding_sha256: None,
    })
    .unwrap();
    assert!(cap_json.contains("capabilityId"));
    assert!(cap_json.contains("confirmationToken"));
    assert!(!cap_json.contains("userConfirmed"));
}

#[test]
fn rendered_html_v2_action_attributes_match_runtime_dispatchers_100_percent() {
    use client_app_web::WebAppController;
    use client_transport::customization_v2::{
        ExtensionInstallationDto, MarketplacePackageV2Dto, WorkspaceConfigHeadDto,
    };

    let mut ctrl = WebAppController::new();
    ctrl.customization_v2.manager.head = Some(WorkspaceConfigHeadDto {
        config_revision: 3,
        revocation_epoch: 1,
        active_snapshot_id: Some("snap-3".to_string()),
        lkg_snapshot_id: Some("snap-2".to_string()),
        host_policy_version: "2.0.0".to_string(),
        updated_at: Some("2026-12-10T00:00:00Z".to_string()),
    });
    let inst: ExtensionInstallationDto = serde_json::from_value(serde_json::json!({
        "extensionId": "ext.cost-tracker",
        "packageKind": "ui-extension",
        "enabled": true,
        "quarantined": false, "autoUpdatePolicy": "manual", "installSource": "marketplace", "revision": 3, "installedAt": "2026-12-10T00:00:00Z", "updatedAt": "2026-12-10T00:00:00Z"
    }))
    .expect("valid ExtensionInstallationDto");
    ctrl.customization_v2.manager.installations.push(inst);

    let pkg: MarketplacePackageV2Dto = serde_json::from_value(serde_json::json!({
        "id": "pkg-1",
        "extensionId": "ext.quick-prompts",
        "version": "1.0.0",
        "packageKind": "ui-extension",
        "visibility": "public",
        "publisher": "official",
        "artifactSha256": "a".repeat(64), "license": "MIT", "manifest": {}
    }))
    .expect("valid MarketplacePackageV2Dto");
    ctrl.customization_v2.manager.marketplace_packages.push(pkg);

    ctrl.customization_v2.safe_mode.safe_mode_active = true;
    ctrl.customization_v2.safe_mode.bisect_active = true;
    ctrl.customization_v2.safe_mode.bisect_testing_extensions = vec![
        "ext.cost-tracker".to_string(),
        "ext.quick-prompts".to_string(),
    ];

    let html = ctrl.customization_v2.render_full_panel_html();

    fn extract_attr_values(html: &str, attr_prefix: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = html;
        while let Some(idx) = rest.find(attr_prefix) {
            let after = &rest[idx + attr_prefix.len()..];
            if let Some(end) = after.find('"') {
                out.push(after[..end].to_string());
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
        out
    }

    let mgr_actions = extract_attr_values(&html, "data-v2-mgr-action=\"");
    assert!(!mgr_actions.is_empty());
    for act in &mgr_actions {
        let res = ctrl.handle_v2_manager_action(act, Some("ext.cost-tracker"));
        assert!(res.is_ok(), "data-v2-mgr-action={act} failed: {res:?}");
    }

    let safe_actions = extract_attr_values(&html, "data-v2-safe-action=\"");
    assert!(!safe_actions.is_empty());
    for act in &safe_actions {
        let res = ctrl.handle_v2_safe_mode_action(act);
        assert!(res.is_ok(), "data-v2-safe-action={act} failed: {res:?}");
    }

    let bisect_actions = extract_attr_values(&html, "data-v2-bisect-action=\"");
    assert!(!bisect_actions.is_empty());
    for act in &bisect_actions {
        ctrl.customization_v2.safe_mode.bisect_active = true;
        ctrl.customization_v2.safe_mode.bisect_testing_extensions = vec![
            "ext.cost-tracker".to_string(),
            "ext.quick-prompts".to_string(),
        ];
        let res = ctrl.handle_v2_bisect_action(act);
        assert!(res.is_ok(), "data-v2-bisect-action={act} failed: {res:?}");
    }
}

#[test]
fn r10_05_all_16_slots_mounted_at_real_product_anchors_and_ime_safe() {
    use client_app_web::WebAppController;
    use client_app_web::customization_v2_ui::{WebHostMutation, WebHostMutationOp};
    use client_transport::client_ui_model::SlotId;

    let mut ctrl = WebAppController::new();
    let skeleton = ctrl.render_initial_skeleton_html();
    let shell = ctrl.render_app_shell_html();

    for slot in SlotId::ALL {
        let anchor = format!(r#"data-product-anchor="{}""#, slot.as_str());
        assert!(
            skeleton.contains(&anchor),
            "skeleton missing product anchor for slot {}",
            slot.as_str()
        );
        assert!(
            shell.contains(&anchor),
            "render_app_shell_html missing product anchor for slot {}",
            slot.as_str()
        );
    }

    // Protected host mutations are strictly rejected; non-protected mutations succeed and restore
    assert!(
        ctrl.customization_v2
            .apply_host_mutation(WebHostMutation {
                extension_id: "ext.bad".to_string(),
                target_id: "protected.emergency_stop".to_string(),
                op: WebHostMutationOp::Hide,
                payload_label: None,
            })
            .is_err()
    );
    assert!(
        ctrl.customization_v2
            .apply_host_mutation(WebHostMutation {
                extension_id: "ext.bad".to_string(),
                target_id: "trusted_shell.approval_badge".to_string(),
                op: WebHostMutationOp::Replace,
                payload_label: None,
            })
            .is_err()
    );
    for op in [
        WebHostMutationOp::Append,
        WebHostMutationOp::Insert,
        WebHostMutationOp::Move,
        WebHostMutationOp::Hide,
        WebHostMutationOp::Replace,
    ] {
        assert!(
            ctrl.customization_v2
                .apply_host_mutation(WebHostMutation {
                    extension_id: "ext.custom".to_string(),
                    target_id: "chat.header.widgets".to_string(),
                    op,
                    payload_label: Some("Widget".to_string()),
                })
                .is_ok()
        );
    }
    assert_eq!(ctrl.customization_v2.host_mutations.len(), 5);
    ctrl.customization_v2.restore_standard_host_mutations();
    assert!(ctrl.customization_v2.host_mutations.is_empty());

    // Responsive narrow/wide adaptation
    ctrl.set_viewport(412, 915);
    assert!(ctrl.customization_v2.is_narrow_viewport());
    ctrl.set_viewport(1440, 900);
    assert!(!ctrl.customization_v2.is_narrow_viewport());
}

#[test]
fn r10_02_server_reconciliation_pending_and_fail_closed() {
    use client_app_web::customization_v2_ui::{WebCustomizationV2Runtime, render_studio_v2_html};

    let mut rt = WebCustomizationV2Runtime::new_empty();
    rt.begin_pending("Generating Studio 2.0 draft");
    let pending_html = render_studio_v2_html(&rt.studio);
    assert!(pending_html.contains(r#"data-pending="true""#));
    assert!(pending_html.contains("Pending: Generating Studio 2.0 draft"));

    // Fail-closed: error clears pending without fabricating a release
    rt.fail_pending("HTTP 500 backend unavailable");
    assert!(rt.studio.pending_operation.is_none());
    assert!(rt.studio.candidate_release_id.is_none());
    let err_html = render_studio_v2_html(&rt.studio);
    assert!(err_html.contains("HTTP 500 backend unavailable"));

    // Reconcile authoritative server responses
    let gen_json = serde_json::json!({
        "release": {
            "id": "rel-pg-001",
            "extensionId": "ext.context-meter",
            "artifactSha256": "a".repeat(64)
        }
    });
    let rel_id = rt.reconcile_v2_generate_json(&gen_json, false).unwrap();
    assert_eq!(rel_id, "rel-pg-001");
    assert_eq!(
        rt.studio.candidate_release_id.as_deref(),
        Some("rel-pg-001")
    );

    let approve_json = serde_json::json!({
        "release": { "id": "rel-pg-001", "status": "approved" }
    });
    assert!(rt.reconcile_v2_approve_json(&approve_json).is_ok());
    assert_eq!(rt.studio.approved_release_id.as_deref(), Some("rel-pg-001"));

    let state_json = serde_json::json!({
        "head": {
            "configRevision": 3,
            "revocationEpoch": 1,
            "hostPolicyVersion": "2.0"
        },
        "installations": [
            {
                "extensionId": "ext.context-meter",
                "packageKind": "ui_extension",
                "enabled": true,
                "quarantined": false,
                "activeReleaseId": "rel-pg-001"
            }
        ]
    });
    assert!(rt.reconcile_v2_state_json(&state_json).is_ok());
    assert_eq!(rt.manager.head.as_ref().unwrap().config_revision, 3);
    assert_eq!(rt.manager.installations.len(), 1);
    let panel_html = rt.render_full_panel_html();
    assert!(panel_html.contains(r#"data-config-revision="3""#));
    assert!(panel_html.contains(r#"data-v2-studio-action="activate""#));
    assert!(panel_html.contains(r#"data-v2-mgr-action="quarantine""#));
}

#[test]
fn r10_fix_b_web_p1_2_p1_3_per_extension_digest_and_v2_action_attrs() {
    use client_app_web::customization_v2_ui::{WebCustomizationV2Runtime, render_surface_v2_html};
    use client_transport::client_ui_model::SurfaceV2;

    let surf: SurfaceV2 = serde_json::from_value(serde_json::json!({
        "schemaVersion": 2,
        "revision": 1,
        "fallbackText": "Action Panel",
        "actions": [],
        "catalog": "aiagent-std-v2",
        "surfaceId": "act-panel",
        "title": "Action Panel",
        "root": "btn1",
        "nodes": [{
            "id": "btn1",
            "kind": "Button",
            "props": {
                "label": "Run Tool",
                "actionId": "workspace.run_tool"
            }
        }]
    }))
    .unwrap();
    let html = render_surface_v2_html(&surf, "ext.alpha", "Alpha Tool");
    assert!(html.contains(r#"data-action="workspace.run_tool""#));
    assert!(html.contains(r#"data-v2-ext-action="workspace.run_tool""#));
    assert!(html.contains(r#"data-ext-id="ext.alpha""#));
    assert!(html.contains(r#"data-v2-ext="ext.alpha""#));

    let mut rt = WebCustomizationV2Runtime::new_empty();
    // Set an unrelated Studio draft digest to ensure it is NEVER leaked to ext.alpha
    rt.studio.candidate_artifact_sha256 = Some("draft-unrelated-sha".to_string());
    let state_json = serde_json::json!({
        "configRevision": 4,
        "revocationEpoch": 2,
        "hostPolicyVersion": "2.0",
        "installations": [
            {
                "extensionId": "ext.alpha",
                "packageKind": "client-ui",
                "activeReleaseId": "rel-alpha-1",
                "enabled": false,
                "quarantined": false
            }
        ],
        "activeSnapshot": {
            "snapshotSha256": "snap-4",
            "activeReleases": [
                {
                    "extensionId": "ext.alpha",
                    "releaseId": "rel-alpha-1",
                    "artifactSha256": "sha-alpha-verified-123"
                }
            ]
        }
    });
    rt.reconcile_v2_state_json(&state_json).unwrap();
    assert_eq!(
        rt.resolve_extension_artifact_sha256("ext.alpha", Some("rel-alpha-1"))
            .as_deref(),
        Some("sha-alpha-verified-123")
    );
    assert_eq!(
        rt.resolve_extension_artifact_sha256("ext.unknown", None),
        None
    );
}

#[test]
fn r10_fix_b_web_p1_5_host_mutations_applied_during_slot_rendering() {
    use client_app_web::cui_t18_guard::CuiT18Policy;
    use client_app_web::customization_v2_ui::{
        WebCustomizationV2Runtime, WebHostMutation, WebHostMutationOp,
    };
    use client_transport::client_ui_model::SlotId;

    let mut rt = WebCustomizationV2Runtime::new_empty();
    rt.load_reference_extensions(&CuiT18Policy::default())
        .unwrap();

    rt.apply_host_mutation(WebHostMutation {
        extension_id: "ext.layout".to_string(),
        target_id: "chat.header.widgets".to_string(),
        op: WebHostMutationOp::Hide,
        payload_label: None,
    })
    .unwrap();
    let hidden_html = rt.render_slot_for_anchor(SlotId::ChatHeaderWidgets);
    assert!(hidden_html.contains(r#"data-host-mutated="hide""#));
    assert!(hidden_html.contains(" hidden "));

    rt.restore_standard_host_mutations();
    rt.apply_host_mutation(WebHostMutation {
        extension_id: "ext.layout".to_string(),
        target_id: "chat.header.widgets".to_string(),
        op: WebHostMutationOp::Replace,
        payload_label: Some("Custom Header <safe>".to_string()),
    })
    .unwrap();
    let replaced_html = rt.render_slot_for_anchor(SlotId::ChatHeaderWidgets);
    assert!(replaced_html.contains(r#"data-host-mutated="replace""#));
    assert!(replaced_html.contains("Custom Header &lt;safe&gt;"));

    rt.restore_standard_host_mutations();
    rt.apply_host_mutation(WebHostMutation {
        extension_id: "ext.a".to_string(),
        target_id: "chat.header.widgets".to_string(),
        op: WebHostMutationOp::Insert,
        payload_label: Some("Top Badge".to_string()),
    })
    .unwrap();
    rt.apply_host_mutation(WebHostMutation {
        extension_id: "ext.b".to_string(),
        target_id: "chat.header.widgets".to_string(),
        op: WebHostMutationOp::Append,
        payload_label: Some("Bottom Badge".to_string()),
    })
    .unwrap();
    let mut_html = rt.render_slot_for_anchor(SlotId::ChatHeaderWidgets);
    let ins_pos = mut_html.find("Top Badge").expect("insert badge missing");
    let app_pos = mut_html.find("Bottom Badge").expect("append badge missing");
    assert!(ins_pos < app_pos);

    assert!(
        rt.apply_host_mutation(WebHostMutation {
            extension_id: "ext.evil".to_string(),
            target_id: "protected.emergency_stop".to_string(),
            op: WebHostMutationOp::Hide,
            payload_label: None,
        })
        .is_err()
    );
}

#[test]
fn r11_01_trusted_shell_confirm_modal_parses_409_challenge_and_passes_strict_csp() {
    use client_app_web::customization_v2_ui::parse_confirmation_challenge;
    use client_app_web::dom_patch::DomPatchRegion;
    use client_transport::{
        CapabilityConfirmRequest, ROUTE_UI_V2_CAPABILITIES_CONFIRM,
        build_confirm_capability_request,
    };

    let mut ctrl = WebAppController::new();
    let skeleton = ctrl.render_initial_skeleton_html();
    assert!(skeleton.contains(r#"id="v8-v2-confirm-modal""#));
    assert!(skeleton.contains(r#"data-testid="v2-trusted-confirm-modal""#));

    // FastAPI 409 detail.error shape
    let fastapi_409 = serde_json::json!({
        "detail": {
            "error": "USER_CONFIRMATION_REQUIRED",
            "confirmationChallenge": {
                "challengeId": "chal-001",
                "extensionId": "ext.context-meter",
                "capabilityId": "context.compact.run",
                "releaseId": "rel-cm-1",
                "artifactSha256": "a".repeat(64),
                "payloadSha256": "b".repeat(64),
                "configRevision": 3,
                "revocationEpoch": 1,
                "expiresAt": "2026-12-10T15:00:00Z",
                "summary": "Confirm execution of context.compact.run for ext.context-meter"
            }
        }
    })
    .to_string();

    let chal = parse_confirmation_challenge(409, &fastapi_409)
        .expect("must parse FastAPI 409 USER_CONFIRMATION_REQUIRED challenge");
    assert_eq!(chal.challenge_id, "chal-001");
    assert_eq!(chal.capability_id, "context.compact.run");

    // Verify confirm HTTP request builder
    let confirm_req = CapabilityConfirmRequest::from(&chal);
    let http_req =
        build_confirm_capability_request(&confirm_req, Some("csrf-xyz"), Some("idem-001"))
            .expect("confirm request builds cleanly");
    assert_eq!(http_req.path, ROUTE_UI_V2_CAPABILITIES_CONFIRM);
    assert_eq!(
        http_req.headers.get("X-CSRF-Token").map(String::as_str),
        Some("csrf-xyz")
    );

    // Store pending confirmation and verify DOM snapshot + strict CSP
    ctrl.customization_v2.set_pending_confirmation(
        chal,
        serde_json::json!({"chatId": "ch-1", "strategy": "auto"}),
        1,
        None,
    );
    let snap = ctrl.build_dom_snapshot();
    assert!(snap.attrs.v2_confirm_modal_open);
    let modal_html = snap
        .regions
        .get(&DomPatchRegion::V2ConfirmModal)
        .expect("V2ConfirmModal region present");
    assert!(modal_html.contains("data-v2-confirm-approve"));
    assert!(modal_html.contains("data-v2-confirm-cancel"));
    assert!(modal_html.contains("ext.context-meter"));
    assert!(modal_html.contains("context.compact.run"));
    assert!(modal_html.contains(&"b".repeat(64)));
    assert!(ctrl.cui_t18.audit_strict_csp_html(modal_html).is_ok());

    // Cancel clears modal cleanly
    ctrl.customization_v2.cancel_pending_confirmation();
    let snap2 = ctrl.build_dom_snapshot();
    assert!(!snap2.attrs.v2_confirm_modal_open);
    assert!(
        snap2
            .regions
            .get(&DomPatchRegion::V2ConfirmModal)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn r11_02_typed_payload_local_ui_composer_insert_and_isolated_binding_reflection() {
    use client_core::{CapabilityExecutionTarget, LocalUiActionEffect};

    let mut ctrl = WebAppController::new();
    ctrl.customization_v2
        .load_reference_extensions(&ctrl.cui_t18)
        .expect("reference extensions load");
    ctrl.state.chat.channel_id = Some("ch-live-1".to_string());

    // 1. Quick Prompts `act_insert` -> LocalUiAction(InsertComposerText), zero server call!
    let ctx_qp = ctrl.build_action_execution_context("ext.quick-prompts", None, BTreeMap::new());
    let target = ctrl
        .customization_v2
        .resolve_action_for_extension("ext.quick-prompts", "act_insert", &ctx_qp)
        .expect("act_insert resolves");
    match target {
        CapabilityExecutionTarget::LocalUiAction(
            effect @ LocalUiActionEffect::InsertComposerText { .. },
        ) => {
            let draft = ctrl.execute_local_ui_effect(effect);
            assert_eq!(draft, "Summarize thread");
            assert_eq!(ctrl.state.chat.draft_text, "Summarize thread");
        }
        other => panic!("expected LocalUiAction(InsertComposerText), got {other:?}"),
    }

    // 2. Context Meter `act_compact` -> ServerCapability with typed payload (NOT empty {})
    let ctx_cm = ctrl.build_action_execution_context("ext.context-meter", None, BTreeMap::new());
    let target_cm = ctrl
        .customization_v2
        .resolve_action_for_extension("ext.context-meter", "act_compact", &ctx_cm)
        .expect("act_compact resolves");
    match target_cm {
        CapabilityExecutionTarget::ServerCapability {
            capability_id,
            payload,
            requires_confirmation,
        } => {
            assert_eq!(capability_id, "context.compact.run");
            assert!(requires_confirmation);
            assert_eq!(payload["chatId"], "ch-live-1");
            assert_eq!(payload["strategy"], "auto");
        }
        other => panic!("expected ServerCapability, got {other:?}"),
    }

    // 3. Cost Tracker `usage.summary.read` -> normalized backend window ("day") + binding reflection
    let ctx_cost = ctrl.build_action_execution_context("ext.cost-tracker", None, BTreeMap::new());
    let target_cost = ctrl
        .customization_v2
        .resolve_action_for_extension("ext.cost-tracker", "usage.summary.read", &ctx_cost)
        .expect("usage.summary.read resolves");
    match target_cost {
        CapabilityExecutionTarget::ServerCapability {
            capability_id,
            payload,
            requires_confirmation,
        } => {
            assert_eq!(capability_id, "usage.summary.read");
            assert!(!requires_confirmation);
            assert_eq!(payload["window"], "day");
        }
        other => panic!("expected ServerCapability, got {other:?}"),
    }

    // Reflect real server result into ext.cost-tracker ONLY (zero cross-extension bleed)
    ctrl.customization_v2
        .apply_capability_result(
            "ext.cost-tracker",
            "usage.summary.read",
            &serde_json::json!({
                "totalCostUsd": 0.425,
                "currency": "USD",
                "totalTokens": 12345
            }),
            None,
        )
        .expect("apply cost result");
    let hdr_html = ctrl
        .customization_v2
        .render_slot_for_anchor(SlotId::ChatHeaderWidgets);
    assert!(
        hdr_html.contains("$0.4250"),
        "updated cost missing in {hdr_html}"
    );
    assert!(hdr_html.contains("12345 tokens"));
    assert!(
        !ctrl
            .customization_v2
            .extension_data_models
            .contains_key("ext.context-meter")
    );
}

#[test]
fn r11_03_per_message_contextual_slots_isolate_messages_and_prune_stale_epochs() {
    use client_core::{ChatMessage, DeliveryStatus, MessageRole};
    use client_transport::client_ui_model::MessageExtensionScopeKey;

    let mut ctrl = WebAppController::new();
    ctrl.customization_v2
        .load_reference_extensions(&ctrl.cui_t18)
        .expect("reference extensions load");
    ctrl.state.session.scope.session_epoch = 2;
    ctrl.state.chat.channel_id = Some("ch-trans-1".to_string());
    ctrl.state.chat.messages = vec![
        ChatMessage {
            id: "msg-a".to_string(),
            channel_id: "ch-trans-1".to_string(),
            thread_id: None,
            role: MessageRole::User,
            content: "こんにちは世界".to_string(),
            created_at: "2026-12-10T10:00:00Z".to_string(),
            updated_at: None,
            reply_to_message_id: None,
            run_id: None,
            delivery_status: DeliveryStatus::Sent,
            artifact_ids: vec![],
            ui_surface: None,
            pinned: false,
        },
        ChatMessage {
            id: "msg-b".to_string(),
            channel_id: "ch-trans-1".to_string(),
            thread_id: None,
            role: MessageRole::Assistant,
            content: "お疲れ様です".to_string(),
            created_at: "2026-12-10T10:01:00Z".to_string(),
            updated_at: None,
            reply_to_message_id: None,
            run_id: None,
            delivery_status: DeliveryStatus::Sent,
            artifact_ids: vec![],
            ui_surface: None,
            pinned: false,
        },
    ];

    // Translate ONLY msg-a
    let scope_a = MessageExtensionScopeKey::new(2, "ch-trans-1", "msg-a");
    ctrl.customization_v2
        .apply_capability_result(
            "ext.message-translator",
            "chat.message.translate",
            &serde_json::json!({
                "translatedText": "Hello World",
                "targetLanguage": "en",
                "messageId": "msg-a"
            }),
            Some(&scope_a),
        )
        .expect("apply translation for msg-a");

    let feed_html = ctrl.render_feed_slice_html(0.0, 800.0, 800.0, 4);
    assert!(ctrl.cui_t18.audit_strict_csp_html(&feed_html).is_ok());

    // Split by article boundaries to verify strict per-message isolation
    let articles: Vec<&str> = feed_html.split("<article ").skip(1).collect();
    assert_eq!(articles.len(), 2);
    assert!(articles[0].contains(r#"data-message-id="msg-a""#));
    assert!(articles[0].contains(r#"data-msg-slot="chat.message.actions""#));
    assert!(articles[0].contains(r#"data-msg-slot="chat.message.footer""#));
    assert!(articles[0].contains("Hello World"));

    assert!(articles[1].contains(r#"data-message-id="msg-b""#));
    assert!(articles[1].contains(r#"data-msg-slot="chat.message.actions""#));
    assert!(
        !articles[1].contains("Hello World"),
        "msg-a translation leaked into msg-b!"
    );

    // Pruning on session epoch change removes stale bindings
    ctrl.customization_v2
        .prune_stale_message_bindings(3, Some("ch-trans-1"), &["msg-a", "msg-b"]);
    assert!(ctrl.customization_v2.message_scoped_bindings.is_empty());
}

#[test]
fn r11_04_watchdog_single_extension_quarantine_recovery_and_background_exclusion() {
    use client_theme::{TelemetryContextFlags, TelemetrySampleOutcome};

    let mut ctrl = WebAppController::new();
    ctrl.customization_v2
        .load_reference_extensions(&ctrl.cui_t18)
        .expect("reference extensions load");

    // 1. Background tab samples MUST NEVER blame or quarantine an extension
    let bg_flags = TelemetryContextFlags {
        is_background: true,
        is_low_power: false,
        is_os_stall: false,
    };
    for step in 0..5u64 {
        let out = ctrl.customization_v2.record_extension_render_sample(
            "ext.context-meter",
            1000 + step * 200,
            250.0,
            1000,
            5000,
            bg_flags,
        );
        assert_eq!(out, TelemetrySampleOutcome::SkippedNonForegroundOrStall);
    }
    assert!(
        !ctrl
            .customization_v2
            .watchdog
            .is_extension_quarantined("ext.context-meter")
    );

    // 2. Foreground overload quarantines ONLY ext.context-meter, leaving ext.cost-tracker healthy
    //    and global Safe Mode FALSE
    let fg_flags = TelemetryContextFlags::foreground();
    let _ = ctrl.customization_v2.record_extension_render_sample(
        "ext.context-meter",
        3000,
        45.0,
        600,
        2500,
        fg_flags,
    );
    let _ = ctrl.customization_v2.record_extension_render_sample(
        "ext.context-meter",
        3200,
        45.0,
        600,
        2500,
        fg_flags,
    );
    assert!(
        ctrl.customization_v2
            .watchdog
            .is_extension_quarantined("ext.context-meter")
    );
    assert!(
        !ctrl
            .customization_v2
            .watchdog
            .is_extension_quarantined("ext.cost-tracker")
    );
    assert!(!ctrl.customization_v2.watchdog.is_global_safe_mode());
    assert!(!ctrl.customization_v2.safe_mode.safe_mode_active);

    // Rendered slot skips quarantined ext.context-meter (shows recover button) while ext.cost-tracker still renders
    let slot_html = ctrl
        .customization_v2
        .render_slot_for_anchor(SlotId::ChatHeaderWidgets);
    assert!(slot_html.contains(r#"data-v2-watchdog-recover="ext.context-meter""#));
    assert!(slot_html.contains("surf_cost_tracker"));
    assert!(!slot_html.contains("surf_context_meter"));
    assert!(ctrl.cui_t18.audit_strict_csp_html(&slot_html).is_ok());

    // 3. Explicit recovery re-enables ext.context-meter cleanly
    assert!(
        ctrl.customization_v2
            .recover_quarantined_extension("ext.context-meter")
    );
    assert!(
        !ctrl
            .customization_v2
            .watchdog
            .is_extension_quarantined("ext.context-meter")
    );
    let recovered_html = ctrl
        .customization_v2
        .render_slot_for_anchor(SlotId::ChatHeaderWidgets);
    assert!(recovered_html.contains("surf_context_meter"));
}

// =============================================================================
// R12 Tests: Trusted Consent Concurrency, Declarative Forms, Stable Op Identity,
// and Accurate Per-Extension Watchdog Phase Telemetry
// =============================================================================

#[test]
fn r12_01_human_readable_confirm_modal_preview_and_concurrency_guards() {
    use client_app_web::customization_v2_ui::parse_confirmation_challenge;
    use client_core::ConfirmationGuardError;

    let mut ctrl = WebAppController::new();
    let payload_sha = "c".repeat(64);
    let artifact_sha = "d".repeat(64);
    let challenge_json = serde_json::json!({
        "detail": {
            "error": "CONFIRMATION_REQUIRED",
            "confirmationChallenge": {
                "challengeId": "chal-r12-001",
                "extensionId": "ext.custom-triage",
                "capabilityId": "agent.task.create",
                "artifactSha256": artifact_sha,
                "payloadSha256": payload_sha,
                "configRevision": 12,
                "revocationEpoch": 2,
                "expiresAt": "2026-12-10T16:30:00Z",
                "summary": "Create high-priority triage task",
                "operationId": "v2-op-r12-triage-001",
                "authSessionBinding": "sess-bind-001",
                "confirmationPreview": {
                    "actionTitle": "Create Agent Task",
                    "summary": "Extension 'ext.custom-triage' will create a new agent task titled \"Investigate latency\".",
                    "target": "Investigate latency",
                    "destination": "Workspace task queue (chat ch-r12)",
                    "sideEffects": [
                        "Creates a persisted agent task in the active workspace.",
                        "May start background execution and consume model quota."
                    ],
                    "riskLevel": "high",
                    "structuredFields": [
                        {"label": "Title", "value": "Investigate latency"},
                        {"label": "Priority", "value": "urgent"},
                        {"label": "Auto Notify", "value": "Yes"},
                        {"label": "Budget Cap", "value": "75"}
                    ],
                    "capabilityId": "agent.task.create",
                    "extensionId": "ext.custom-triage",
                    "payloadSha256": payload_sha
                }
            }
        }
    })
    .to_string();

    let chal = parse_confirmation_challenge(409, &challenge_json)
        .expect("must parse R12 409 CONFIRMATION_REQUIRED challenge with confirmationPreview");
    let gen1 = ctrl
        .customization_v2
        .open_pending_confirmation(
            chal.clone(),
            serde_json::json!({"title": "Investigate latency", "priority": "urgent"}),
            1,
            None,
            Some("v2-op-r12-triage-001".to_string()),
        )
        .expect("opening first confirmation succeeds");
    assert_eq!(gen1, 1);

    // 1. Human-readable modal HTML contains preview fields & secondary reference metadata (strict CSP)
    let modal_html = ctrl.customization_v2.render_confirm_modal_html();
    assert!(modal_html.contains(r#"data-confirm-field="actionTitle">Create Agent Task"#));
    assert!(modal_html.contains(r#"data-confirm-field="riskLevel""#));
    assert!(modal_html.contains("Risk: high"));
    assert!(modal_html.contains(r#"data-confirm-field="target">Investigate latency"#));
    assert!(
        modal_html
            .contains(r#"data-confirm-field="destination">Workspace task queue (chat ch-r12)"#)
    );
    assert!(modal_html.contains(r#"data-confirm-field="sideEffects""#));
    assert!(modal_html.contains("Creates a persisted agent task in the active workspace."));
    assert!(modal_html.contains(r#"data-confirm-field="structuredFields""#));
    assert!(modal_html.contains("Budget Cap"));
    assert!(modal_html.contains(r#"<details class="v2-confirm-reference-meta""#));
    assert!(modal_html.contains("v2-op-r12-triage-001"));
    assert!(modal_html.contains(&payload_sha));
    assert!(modal_html.contains(r#"data-confirmation-generation="1""#));
    assert!(ctrl.cui_t18.audit_strict_csp_html(&modal_html).is_ok());

    // 2. While dialog is open, another action CANNOT silently overwrite it
    let overwrite_err = ctrl
        .customization_v2
        .open_pending_confirmation(
            chal.clone(),
            serde_json::json!({"title": "Malicious overwrite"}),
            1,
            None,
            Some("v2-op-overwrite".to_string()),
        )
        .expect_err("second action must not overwrite active confirmation");
    assert_eq!(
        overwrite_err,
        ConfirmationGuardError::AlreadyPending {
            active_generation: 1
        }
    );
    assert!(
        ctrl.customization_v2
            .render_confirm_modal_html()
            .contains("Investigate latency")
    );

    // 3. Double-confirm while in-flight is blocked
    let _ = ctrl
        .customization_v2
        .begin_confirm_pending(gen1)
        .expect("first confirm enters in-flight");
    let double_err = ctrl
        .customization_v2
        .begin_confirm_pending(gen1)
        .expect_err("second confirm while in-flight must be blocked");
    assert_eq!(
        double_err,
        ConfirmationGuardError::ConfirmAlreadyInFlight {
            active_generation: 1
        }
    );

    // 4. Cancel advances monotonic generation; stale async response from gen1 is rejected
    ctrl.customization_v2.cancel_pending_confirmation();
    assert!(!ctrl.customization_v2.has_pending_confirmation());
    assert!(
        ctrl.customization_v2
            .complete_pending_confirmation(gen1)
            .is_err()
    );

    // 5. Fallback preview works when server omits confirmationPreview
    let mut chal_no_preview = chal;
    chal_no_preview.confirmation_preview = None;
    let gen3 = ctrl
        .customization_v2
        .open_pending_confirmation(
            chal_no_preview,
            serde_json::json!({"title": "Fallback Task", "chatId": "ch-fb"}),
            1,
            None,
            Some("v2-op-fb".to_string()),
        )
        .expect("fallback confirmation opens");
    assert!(gen3 > gen1);
    let fb_html = ctrl.customization_v2.render_confirm_modal_html();
    assert!(fb_html.contains("Create Agent Task"));
    assert!(fb_html.contains("Fallback Task"));
    assert!(fb_html.contains("Side Effects"));
    assert!(
        ctrl.customization_v2
            .fail_pending_confirmation(gen1, "stale error")
            == Err(ConfirmationGuardError::StaleGeneration {
                expected: gen3,
                got: gen1,
            })
    );

    // 6. Logout purges active pending confirmation
    let _ = ctrl.purge_ephemeral_ui_state();
    assert!(!ctrl.customization_v2.has_pending_confirmation());
    assert!(ctrl.customization_v2.render_confirm_modal_html().is_empty());
}

#[test]
fn r12_02_arbitrary_declarative_form_controls_and_zero_action_crosstalk() {
    use client_core::{
        CapabilityExecutionTarget, CompatibilityEngine, CompositionContext, ExtensionCandidate,
    };
    use client_transport::client_ui_model::{ManifestV2, SlotId};

    let mut ctrl = WebAppController::new();
    ctrl.state.chat.channel_id = Some("ch-form-r12".to_string());

    // Arbitrary custom extension (NOT one of the 6 reference extensions) with TWO forms targeting
    // the SAME capability (`agent.task.create`) on the same surface.
    let manifest: ManifestV2 = serde_json::from_value(serde_json::json!({
        "schemaVersion": 2,
        "extensionId": "ext.custom-intake-desk",
        "publisher": "test-pub",
        "version": "1.0.0",
        "tier": 2,
        "catalogId": "core-v2",
        "platforms": ["web"],
        "capabilities": ["agent.task.create"],
        "contributions": [
            {
                "id": "contrib_intake",
                "slot": "home.widgets",
                "priority": 10,
                "surfaceId": "surf_intake",
                "provenanceDisplayName": "Custom Intake Desk"
            }
        ],
        "surfaces": [
            {
                "schemaVersion": 2,
                "surfaceId": "surf_intake",
                "catalog": "core-v2",
                "revision": 1,
                "fallbackText": "Intake Forms",
                "title": "Intake Forms",
                "root": "root_col",
                "nodes": [
                    {
                        "id": "root_col",
                        "kind": "Column",
                        "children": ["form_alpha", "form_beta"]
                    },
                    {
                        "id": "form_alpha",
                        "kind": "Form",
                        "props": {"actionId": "act_alpha", "submitLabel": "Submit Alpha"},
                        "children": [
                            "alpha_title",
                            "alpha_notes",
                            "alpha_priority",
                            "alpha_urgent",
                            "alpha_budget"
                        ]
                    },
                    {
                        "id": "alpha_title",
                        "kind": "TextInput",
                        "props": {"label": "Title", "name": "title", "placeholder": "Task title"}
                    },
                    {
                        "id": "alpha_notes",
                        "kind": "TextInput",
                        "props": {"label": "Description", "name": "description", "multiline": true, "rows": 3}
                    },
                    {
                        "id": "alpha_priority",
                        "kind": "Select",
                        "props": {
                            "label": "Priority",
                            "name": "priority",
                            "options": [
                                {"value": "low", "label": "Low"},
                                {"value": "high", "label": "High"}
                            ]
                        }
                    },
                    {
                        "id": "alpha_urgent",
                        "kind": "Toggle",
                        "props": {"label": "Escalate", "name": "escalate", "checked": false}
                    },
                    {
                        "id": "alpha_budget",
                        "kind": "Slider",
                        "props": {"label": "Score", "name": "score", "min": 0, "max": 100, "value": 25}
                    },
                    {
                        "id": "form_beta",
                        "kind": "Form",
                        "props": {"actionId": "act_beta", "submitLabel": "Submit Beta"},
                        "children": ["beta_title"]
                    },
                    {
                        "id": "beta_title",
                        "kind": "TextInput",
                        "props": {"label": "Beta Title", "name": "title"}
                    }
                ],
                "actions": [
                    {
                        "id": "act_alpha",
                        "label": "Submit Alpha",
                        "kind": "SubmitForm",
                        "tier": "Tier3Confirm",
                        "capability": "agent.task.create"
                    },
                    {
                        "id": "act_beta",
                        "label": "Submit Beta",
                        "kind": "SubmitForm",
                        "tier": "Tier3Confirm",
                        "capability": "agent.task.create"
                    }
                ]
            }
        ]
    }))
    .expect("arbitrary custom manifest deserializes");

    let cand = ExtensionCandidate {
        release_id: "rel-intake-1".to_string(),
        artifact_sha256: "e".repeat(64),
        manifest,
        enabled: true,
        storage_write_namespaces: vec![],
        raw_slot_targets: vec![],
        declared_fg_hex: None,
        declared_bg_hex: None,
        obscures_host_chrome: false,
        fixed_width_px: None,
        min_touch_target_px: None,
        hover_only_without_touch: false,
        mandatory_platform_compat: false,
    };
    let ctx = CompositionContext {
        platform: "web".to_string(),
        ..Default::default()
    };
    ctrl.customization_v2.composition_plan =
        CompatibilityEngine::compose(std::slice::from_ref(&cand), &ctx);
    ctrl.customization_v2.candidates = vec![cand];

    // 1. Rendered HTML contains all R12-02 scoped data-v2-* attributes & strict CSP
    let html = ctrl
        .customization_v2
        .render_slot_for_anchor(SlotId::HomeWidgets);
    assert!(html.contains(r#"data-v2-surface-id="surf_intake""#));
    assert!(html.contains(r#"data-v2-extension-id="ext.custom-intake-desk""#));
    assert!(html.contains(r#"data-v2-node-id="alpha_title""#));
    assert!(html.contains(r#"data-v2-field-name="title""#));
    assert!(html.contains(r#"data-v2-action-id="act_alpha""#));
    assert!(html.contains(r#"data-v2-action-id="act_beta""#));
    assert!(html.contains("<textarea"));
    assert!(html.contains("<select"));
    assert!(html.contains(r#"type="checkbox""#));
    assert!(html.contains(r#"type="range""#));
    assert!(ctrl.cui_t18.audit_strict_csp_html(&html).is_ok());

    // 2. Populate both actions' inputs in DeclarativeFormStore (typed String, bool, number)
    ctrl.customization_v2
        .set_declarative_form_input(
            "surf_intake",
            "ext.custom-intake-desk",
            "alpha_title",
            "title",
            None,
            Some("act_alpha"),
            serde_json::json!("Alpha Incident"),
        )
        .unwrap();
    ctrl.customization_v2
        .set_declarative_form_input(
            "surf_intake",
            "ext.custom-intake-desk",
            "alpha_notes",
            "description",
            None,
            Some("act_alpha"),
            serde_json::json!("Check database pool"),
        )
        .unwrap();
    ctrl.customization_v2
        .set_declarative_form_input(
            "surf_intake",
            "ext.custom-intake-desk",
            "alpha_priority",
            "priority",
            None,
            Some("act_alpha"),
            serde_json::json!("high"),
        )
        .unwrap();
    ctrl.customization_v2
        .set_declarative_form_input(
            "surf_intake",
            "ext.custom-intake-desk",
            "alpha_urgent",
            "escalate",
            None,
            Some("act_alpha"),
            serde_json::json!(true),
        )
        .unwrap();
    ctrl.customization_v2
        .set_declarative_form_input(
            "surf_intake",
            "ext.custom-intake-desk",
            "alpha_budget",
            "score",
            None,
            Some("act_alpha"),
            serde_json::json!(88),
        )
        .unwrap();
    ctrl.customization_v2
        .set_declarative_form_input(
            "surf_intake",
            "ext.custom-intake-desk",
            "beta_title",
            "title",
            None,
            Some("act_beta"),
            serde_json::json!("Beta Separate Task"),
        )
        .unwrap();

    // 3. Collect and resolve act_alpha -> zero cross-talk from act_beta!
    let alpha_inputs = ctrl.customization_v2.collect_declarative_form_inputs(
        "surf_intake",
        "ext.custom-intake-desk",
        Some("act_alpha"),
        None,
    );
    let alpha_ctx =
        ctrl.build_action_execution_context("ext.custom-intake-desk", None, alpha_inputs);
    let alpha_target = ctrl
        .customization_v2
        .resolve_action_for_extension("ext.custom-intake-desk", "act_alpha", &alpha_ctx)
        .expect("act_alpha resolves");
    match alpha_target {
        CapabilityExecutionTarget::ServerCapability {
            capability_id,
            payload,
            ..
        } => {
            assert_eq!(capability_id, "agent.task.create");
            assert_eq!(payload["title"], "Alpha Incident");
            assert_eq!(payload["description"], "Check database pool");
            assert_eq!(payload["priority"], "high");
            assert_eq!(payload["escalate"], true);
            assert_eq!(payload["score"], 88);
        }
        other => panic!("expected ServerCapability, got {other:?}"),
    }

    // 4. Collect and resolve act_beta -> strictly isolated from act_alpha!
    let beta_inputs = ctrl.customization_v2.collect_declarative_form_inputs(
        "surf_intake",
        "ext.custom-intake-desk",
        Some("act_beta"),
        None,
    );
    let beta_ctx = ctrl.build_action_execution_context("ext.custom-intake-desk", None, beta_inputs);
    let beta_target = ctrl
        .customization_v2
        .resolve_action_for_extension("ext.custom-intake-desk", "act_beta", &beta_ctx)
        .expect("act_beta resolves");
    match beta_target {
        CapabilityExecutionTarget::ServerCapability { payload, .. } => {
            assert_eq!(payload["title"], "Beta Separate Task");
            assert!(payload.get("priority").is_none());
            assert!(payload.get("escalate").is_none());
            assert!(payload.get("score").is_none());
        }
        other => panic!("expected ServerCapability, got {other:?}"),
    }
}

#[test]
fn r12_03_stable_operation_identity_separated_from_confirmation_token_and_receipt() {
    use client_core::CapabilityOperationIdentity;
    use client_transport::{
        build_capability_receipt_request, route_capability_idempotency_receipt,
    };

    let op = CapabilityOperationIdentity::new("v2-op-stable-key-001").expect("valid operation_id");
    assert_eq!(op.operation_id, "v2-op-stable-key-001");
    assert!(op.confirmation_token.is_none());

    // Reject conflating confirmationToken with operationId / Idempotency-Key
    assert!(op.with_confirmation_token("v2-op-stable-key-001").is_err());

    // First confirmation token & re-issued token preserve identical operation_id
    let confirmed1 = op
        .with_confirmation_token("cfm-tok-first-001")
        .expect("distinct confirmation token accepted");
    let confirmed2 = confirmed1
        .with_confirmation_token("cfm-tok-reissued-002")
        .expect("reissued confirmation token accepted");
    assert_eq!(confirmed1.operation_id, "v2-op-stable-key-001");
    assert_eq!(confirmed2.operation_id, "v2-op-stable-key-001");
    assert_eq!(
        confirmed2.confirmation_token.as_deref(),
        Some("cfm-tok-reissued-002")
    );
    assert!(confirmed2.validate_distinct().is_ok());

    // Receipt route & request builder use the stable operation_id + required extension_id
    let receipt_path =
        route_capability_idempotency_receipt(&confirmed2.operation_id, "ext.context-meter")
            .expect("receipt path builds");
    assert_eq!(
        receipt_path,
        "/v1/idempotency/receipts/v2-op-stable-key-001?operationName=ui.v2.capability&extensionId=ext.context-meter"
    );
    let receipt_req =
        build_capability_receipt_request(&confirmed2.operation_id, "ext.context-meter")
            .expect("receipt request builds");
    assert_eq!(receipt_req.method, "GET");
    assert_eq!(receipt_req.path, receipt_path);
    assert!(route_capability_idempotency_receipt(&confirmed2.operation_id, "").is_err());
    assert!(build_capability_receipt_request(&confirmed2.operation_id, "bad&ext=1").is_err());
}

#[test]
fn r12_05_per_extension_phase_timing_isolates_only_heavy_extension() {
    use client_theme::{ExtensionRenderPhaseTiming, TelemetryContextFlags, TelemetrySampleOutcome};

    let mut ctrl = WebAppController::new();
    ctrl.customization_v2
        .load_reference_extensions(&ctrl.cui_t18)
        .expect("reference extensions load");
    ctrl.customization_v2.watchdog.app_visible = true;

    let fg = TelemetryContextFlags {
        is_background: false,
        is_low_power: false,
        is_os_stall: false,
    };
    let bg = TelemetryContextFlags {
        is_background: true,
        is_low_power: false,
        is_os_stall: false,
    };

    // 1. Background tab skips blame even on heavy timing
    let bg_outcome = ctrl.customization_v2.record_extension_phase_sample(
        "ext.context-meter",
        1_000,
        ExtensionRenderPhaseTiming::new(150.0, 20.0, 175.0),
        10,
        5,
        bg,
    );
    assert_eq!(
        bg_outcome,
        TelemetrySampleOutcome::SkippedNonForegroundOrStall
    );
    assert!(
        !ctrl
            .customization_v2
            .watchdog
            .is_extension_quarantined("ext.context-meter")
    );

    // 2. Shared frame stall (frame_ms = 120ms): heavy extension spends 95ms+15ms while healthy
    // extension in the SAME slot spends 0.6ms+0.2ms -> ONLY heavy extension is quarantined!
    for step in 1..=6u64 {
        let ts = 2_000 + step * 500;
        let _ = ctrl.customization_v2.record_extension_phase_sample(
            "ext.context-meter",
            ts,
            ExtensionRenderPhaseTiming::new(95.0, 15.0, 120.0),
            12,
            4,
            fg,
        );
        let _ = ctrl.customization_v2.record_extension_phase_sample(
            "ext.cost-tracker",
            ts,
            ExtensionRenderPhaseTiming::new(0.6, 0.2, 120.0),
            6,
            2,
            fg,
        );
    }

    assert!(
        ctrl.customization_v2
            .watchdog
            .is_extension_quarantined("ext.context-meter"),
        "heavy extension must be quarantined"
    );
    assert!(
        !ctrl
            .customization_v2
            .watchdog
            .is_extension_quarantined("ext.cost-tracker"),
        "healthy extension sharing the same slow frame must NEVER be quarantined"
    );
    let slot_html = ctrl
        .customization_v2
        .render_slot_for_anchor(SlotId::ChatHeaderWidgets);
    assert!(slot_html.contains(r#"data-v2-watchdog-recover="ext.context-meter""#));
    assert!(slot_html.contains("surf_cost_tracker"));
}

#[test]
fn r12_fix_p1_3_web_message_scoped_controls_emit_scope_key_and_isolate_across_rerender_and_epoch() {
    use client_core::{CompatibilityEngine, CompositionContext, ExtensionCandidate};
    use client_transport::client_ui_model::{ManifestV2, SlotId};

    let mut ctrl = WebAppController::default();
    let manifest: ManifestV2 = serde_json::from_value(serde_json::json!({
        "schemaVersion": 2,
        "extensionId": "ext.msg-annotator",
        "publisher": "test-pub",
        "version": "1.0.0",
        "tier": 2,
        "catalogId": "core-v2",
        "platforms": ["web"],
        "capabilities": ["chat.messages.send"],
        "contributions": [{
            "id": "contrib_msg_note",
            "slot": "chat.message.footer",
            "priority": 100,
            "surfaceId": "surf_msg_note",
            "provenanceDisplayName": "Message Annotator"
        }],
        "surfaces": [{
            "schemaVersion": 2,
            "surfaceId": "surf_msg_note",
            "catalog": "core-v2",
            "revision": 1,
            "fallbackText": "Message Note",
            "title": "Message Note",
            "root": "note_form",
            "nodes": [
                {
                    "id": "note_form",
                    "kind": "Form",
                    "props": { "actionId": "act_save_note", "submitLabel": "Save Note" },
                    "children": ["note_input", "note_btn"]
                },
                {
                    "id": "note_input",
                    "kind": "TextInput",
                    "props": { "label": "Note", "name": "text", "value": "default-note" }
                },
                {
                    "id": "note_btn",
                    "kind": "Button",
                    "props": { "label": "Quick Save", "actionId": "act_save_note" }
                }
            ],
            "actions": [{
                "id": "act_save_note",
                "label": "Save Note",
                "kind": "SubmitForm",
                "tier": "Tier3Confirm",
                "capability": "chat.messages.send"
            }]
        }]
    }))
    .expect("message-scoped manifest deserializes");

    let cand = ExtensionCandidate::from_manifest(
        "rel-msg-note-1".to_string(),
        "b".repeat(64),
        manifest,
        true,
    );
    let ctx = CompositionContext {
        platform: "web".to_string(),
        ..Default::default()
    };
    ctrl.customization_v2.composition_plan =
        CompatibilityEngine::compose(std::slice::from_ref(&cand), &ctx);
    ctrl.customization_v2.candidates = vec![cand];

    // 1. Rendered HTML emits data-v2-scope-key directly on <form>, <input>, and <button>
    let html_alpha = ctrl.customization_v2.render_message_slot_html(
        SlotId::ChatMessageFooter,
        1,
        "chat-alpha",
        "msg-1",
        "assistant",
    );
    assert!(
        html_alpha.contains(r#"<form class="cui-form""#)
            && html_alpha.contains(r#"data-v2-scope-key="1:chat-alpha:msg-1""#),
        "message-scoped controls/forms must emit data-v2-scope-key directly: {html_alpha}"
    );
    let input_pos = html_alpha.find("<input ").expect("input rendered");
    let input_end = html_alpha[input_pos..].find("/>").expect("input closed") + input_pos;
    let input_tag = &html_alpha[input_pos..input_end];
    assert!(
        input_tag.contains(r#"data-v2-scope-key="1:chat-alpha:msg-1""#),
        "input tag must carry data-v2-scope-key directly: {input_tag}"
    );

    // 2. Store distinct values for the SAME message_id in two different chats
    ctrl.customization_v2
        .set_declarative_form_input(
            "surf_msg_note",
            "ext.msg-annotator",
            "note_input",
            "text",
            Some("1:chat-alpha:msg-1"),
            Some("act_save_note"),
            serde_json::json!("Alpha secret note"),
        )
        .unwrap();
    ctrl.customization_v2
        .set_declarative_form_input(
            "surf_msg_note",
            "ext.msg-annotator",
            "note_input",
            "text",
            Some("1:chat-beta:msg-1"),
            Some("act_save_note"),
            serde_json::json!("Beta isolated note"),
        )
        .unwrap();

    // 3. Re-render both chats -> each persists its own value with zero cross-talk
    let rerender_alpha = ctrl.customization_v2.render_message_slot_html(
        SlotId::ChatMessageFooter,
        1,
        "chat-alpha",
        "msg-1",
        "assistant",
    );
    let rerender_beta = ctrl.customization_v2.render_message_slot_html(
        SlotId::ChatMessageFooter,
        1,
        "chat-beta",
        "msg-1",
        "assistant",
    );
    assert!(rerender_alpha.contains("Alpha secret note"));
    assert!(!rerender_alpha.contains("Beta isolated note"));
    assert!(rerender_beta.contains("Beta isolated note"));
    assert!(!rerender_beta.contains("Alpha secret note"));

    // 4. retain_session_epoch(1) preserves epoch-1 entries; retain_session_epoch(2) evicts them
    ctrl.customization_v2.form_store.retain_session_epoch(1);
    assert_eq!(
        ctrl.customization_v2.form_store.get_field(
            "surf_msg_note",
            "ext.msg-annotator",
            "note_input",
            Some("1:chat-alpha:msg-1"),
        ),
        Some(&serde_json::json!("Alpha secret note"))
    );
    ctrl.customization_v2.form_store.retain_session_epoch(2);
    assert!(
        ctrl.customization_v2
            .form_store
            .get_field(
                "surf_msg_note",
                "ext.msg-annotator",
                "note_input",
                Some("1:chat-alpha:msg-1"),
            )
            .is_none()
    );
}

#[test]
fn r12_fix_p2_1_web_passive_session_invalidation_and_epoch_rotation_purge_v2_state() {
    use client_app_web::browser_executor::apply_auth_session_response;
    use client_core::Capabilities;
    use client_transport::AuthSessionDto;
    use client_transport::customization_v2::CapabilityConfirmChallenge;

    let mut ctrl = WebAppController::default();
    ctrl.set_authenticated_session(
        "user-1",
        "acct-1",
        "ws-1",
        Capabilities::default(),
        Some("csrf-1"),
    );

    let seed_v2_state = |ctrl: &mut WebAppController| {
        let challenge: CapabilityConfirmChallenge = serde_json::from_value(serde_json::json!({
            "challengeId": "chg-web-p2-1",
            "extensionId": "ext.demo",
            "capabilityId": "chat.messages.send",
            "releaseId": "rel-1",
            "artifactSha256": "a".repeat(64),
            "payloadSha256": "b".repeat(64),
            "configRevision": 1,
            "revocationEpoch": 1,
            "expiresAt": "2026-12-10T23:00:00Z",
            "summary": "Send message",
            "operationId": "op-web-1"
        }))
        .expect("challenge deserializes");
        ctrl.customization_v2
            .open_pending_confirmation(
                challenge,
                serde_json::json!({"text": "hi"}),
                ctrl.state.session.scope.session_epoch,
                None,
                Some("op-web-1".to_string()),
            )
            .expect("open pending confirmation");
        ctrl.customization_v2
            .set_declarative_form_input(
                "surf_1",
                "ext.demo",
                "node_1",
                "text",
                None,
                Some("act_1"),
                serde_json::json!("unsent secret draft"),
            )
            .unwrap();
    };

    // 1. Passive session invalidation via apply_auth_session_response(!authenticated)
    seed_v2_state(&mut ctrl);
    assert!(ctrl.customization_v2.has_pending_confirmation());
    assert!(!ctrl.customization_v2.form_store.is_empty());

    let unauth_dto = AuthSessionDto {
        schema_version: None,
        authenticated: false,
        user_id: None,
        tenant_id: None,
        workspace_id: None,
        csrf_token: None,
        auth_mode: None,
        expires_at: None,
        role_code: None,
        is_admin: None,
        must_change_password: None,
    };
    let still_authed = apply_auth_session_response(&mut ctrl, &unauth_dto);
    assert!(!still_authed);
    assert!(!ctrl.customization_v2.has_pending_confirmation());
    assert!(ctrl.customization_v2.form_store.is_empty());

    // 2. Session rotation via set_authenticated_session (rotates session_epoch)
    ctrl.set_authenticated_session(
        "user-1",
        "acct-1",
        "ws-1",
        Capabilities::default(),
        Some("csrf-1"),
    );
    seed_v2_state(&mut ctrl);
    let epoch_before = ctrl.state.session.scope.session_epoch;
    ctrl.set_authenticated_session(
        "user-2",
        "acct-2",
        "ws-2",
        Capabilities::default(),
        Some("csrf-2"),
    );
    assert_ne!(ctrl.state.session.scope.session_epoch, epoch_before);
    assert!(!ctrl.customization_v2.has_pending_confirmation());
    assert!(ctrl.customization_v2.form_store.is_empty());
}

#[test]
fn r12_fix_p2_2_web_slot_mutations_still_record_phase_telemetry() {
    use client_app_web::customization_v2_ui::{WebHostMutation, WebHostMutationOp};
    use client_theme::TelemetryContextFlags;
    use client_transport::client_ui_model::SlotId;

    let mut ctrl = WebAppController::default();
    ctrl.customization_v2
        .apply_host_mutation(WebHostMutation {
            extension_id: "ext.context-meter".to_string(),
            target_id: SlotId::ChatHeaderWidgets.as_str().to_string(),
            op: WebHostMutationOp::Append,
            payload_label: Some("Appended Telemetry Banner".to_string()),
        })
        .expect("append mutation applied");

    let before = ctrl.customization_v2.telemetry_sampler.total_recorded;
    let fg = TelemetryContextFlags {
        is_background: false,
        is_low_power: false,
        is_os_stall: false,
    };
    let html = ctrl.customization_v2.render_slot_for_anchor_instrumented(
        SlotId::ChatHeaderWidgets,
        5_000,
        fg,
    );
    assert!(html.contains("Appended Telemetry Banner"));
    assert!(
        ctrl.customization_v2.telemetry_sampler.total_recorded > before,
        "render_slot_for_anchor_instrumented must record phase telemetry even when has_slot_mutations is true"
    );
}

#[test]
fn wave5_audit_c_p2_01_missing_surface_banner_has_escaped_diagnostics_and_csp_recovery_actions() {
    use client_app_web::customization_v2_ui::render_missing_surface_banner_html;

    let html = render_missing_surface_banner_html(
        "ext.broken<script>",
        "Broken <img onerror=alert(1)>",
        Some("surf.missing\"quote"),
        Some("chat.header.widgets"),
        Some("rel-42"),
        Some("Surface missing <script>alert(1)</script>"),
    );

    // Must contain escaped diagnostics (slot, release, reason)
    assert!(html.contains("chat.header.widgets"));
    assert!(html.contains("rel-42"));
    assert!(html.contains("data-v2-slot-id=\"chat.header.widgets\""));
    assert!(html.contains("data-v2-release-id=\"rel-42\""));
    assert!(html.contains("&lt;script&gt;"));

    // Must include all 4 CSP-compliant data-v2-action recovery buttons
    assert!(html.contains(r#"data-v2-action="disable""#));
    assert!(html.contains(r#"data-v2-action="quarantine""#));
    assert!(html.contains(r#"data-v2-action="safe-mode""#));
    assert!(html.contains(r#"data-v2-action="rollback""#));

    // Must strictly obey CSP: no raw <script>, no inline on*= handlers, no inline style=
    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("onclick="));
    assert!(!lower.contains("<img"));
    assert!(html.contains("&lt;img onerror=alert(1)&gt;"));
    assert!(!lower.contains("style="));
}

#[test]
fn wave5_audit_c_p0_02_web_builds_all_previously_missing_v2_endpoints() {
    use client_app_web::browser_executor::build_v2_canonical_action_request;

    let origin = "https://app.example.test";
    let csrf = Some("csrf-tok-123");

    type ActionCase<'a> = (
        &'a str,
        &'a str,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
    );
    let cases: &[ActionCase<'_>] = &[
        (
            "uninstall",
            "/v1/ui/v2/extensions/ext.demo/uninstall",
            Some("ext.demo"),
            None,
            None,
        ),
        (
            "marketplace-list",
            "/v1/ui/v2/marketplace/packages",
            None,
            None,
            None,
        ),
        (
            "marketplace-publish",
            "/v1/ui/v2/marketplace/publish",
            None,
            None,
            None,
        ),
        (
            "kv-list",
            "/v1/ui/v2/kv/ext.demo",
            Some("ext.demo"),
            None,
            None,
        ),
        (
            "kv-get",
            "/v1/ui/v2/kv/ext.demo/theme_pref",
            Some("ext.demo"),
            None,
            Some("theme_pref"),
        ),
        (
            "kv-put",
            "/v1/ui/v2/kv/ext.demo/theme_pref",
            Some("ext.demo"),
            None,
            Some("theme_pref"),
        ),
        (
            "kv-delete",
            "/v1/ui/v2/kv/ext.demo/theme_pref",
            Some("ext.demo"),
            None,
            Some("theme_pref"),
        ),
        (
            "release-export",
            "/v1/ui/v2/releases/rel-1/export",
            None,
            Some("rel-1"),
            None,
        ),
        (
            "release-import",
            "/v1/ui/v2/releases/import",
            None,
            None,
            None,
        ),
        (
            "compose-preview",
            "/v1/ui/v2/compose/preview",
            None,
            None,
            None,
        ),
        (
            "capabilities-reconcile",
            "/v1/ui/v2/capabilities/reconcile",
            None,
            None,
            None,
        ),
        (
            "reference-extensions",
            "/v1/ui/v2/reference-extensions",
            None,
            None,
            None,
        ),
        ("releases-list", "/v1/ui/v2/releases", None, None, None),
        ("releases-create", "/v1/ui/v2/releases", None, None, None),
    ];

    for (action, expected_path, ext_id, rel_id, key) in cases {
        let req = build_v2_canonical_action_request(
            origin,
            csrf,
            action,
            *ext_id,
            *rel_id,
            *key,
            Some("{}".to_owned()),
            Some("idem-web-1"),
        )
        .unwrap_or_else(|e| panic!("action {action} failed: {e}"));
        assert!(
            req.plan.url.ends_with(expected_path),
            "action {action}: expected URL ending with {expected_path}, got {}",
            req.plan.url
        );
    }
}
