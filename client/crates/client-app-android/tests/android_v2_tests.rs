//! Android Platform 2.0 Customization, Protected CSS Invariant (R09 P1-02 & P1-10),
//! Bridge Contract, Reference Extensions, and Safe Mode tests.

use client_app_android::AndroidAppSession;
use client_app_android::bridge_contract::{
    BridgeActionPrivilege, lookup_action_contract, validate_customization_v2_bridge_json,
    validate_webview_bridge_json,
};
use client_app_android::render::{
    android_reference_extensions_state, render_android_customization_v2_html,
    render_android_theme_v2_cssom_json, render_skeleton_with_customization_v2,
};
use std::path::PathBuf;

#[test]
fn android_mobile_css_enforces_r09_p1_02_and_p1_10_protected_trusted_shell_bar() {
    let css_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../android/app/src/main/assets/mobile.css");
    let css = std::fs::read_to_string(&css_path).expect("read Android mobile.css");

    // Extract the `.trusted-shell-bar { ... }` block
    let start = css
        .find(".trusted-shell-bar {")
        .expect("mobile.css must define .trusted-shell-bar");
    let rest = &css[start..];
    let end = rest
        .find('}')
        .expect("closing brace for .trusted-shell-bar");
    let block = &rest[..=end];

    assert!(
        block.contains("--aiagent-protected-bg"),
        ".trusted-shell-bar must use immutable --aiagent-protected-bg: {block}"
    );
    assert!(
        block.contains("--aiagent-protected-fg"),
        ".trusted-shell-bar must use immutable --aiagent-protected-fg: {block}"
    );
    assert!(
        !block.contains("--v8-color-surface"),
        ".trusted-shell-bar must NEVER use --v8-color-surface (R09 P1-02): {block}"
    );

    // Theme v2 --aiagent-* custom properties are wired cleanly
    assert!(css.contains("--aiagent-background"));
    assert!(css.contains("--aiagent-foreground"));
    assert!(css.contains("--aiagent-surface"));
    assert!(css.contains("--aiagent-accent"));
    assert!(css.contains(".protected-recovery-bar"));
}

#[test]
fn android_renders_all_6_reference_extensions_theme_v2_and_safe_mode() {
    let session = AndroidAppSession::new();
    let mut v2_state = android_reference_extensions_state();

    let cssom_json = render_android_theme_v2_cssom_json(&v2_state);
    let cssom: serde_json::Value = serde_json::from_str(&cssom_json).expect("valid cssom json");
    assert_eq!(cssom["properties"]["--aiagent-min-touch-target"], "48px");
    assert_eq!(cssom["properties"]["--aiagent-protected-bg"], "#0B0F19");
    assert_eq!(cssom["properties"]["--aiagent-protected-fg"], "#FFFFFF");

    let full_html = render_skeleton_with_customization_v2(&session, &v2_state);
    assert!(
        !full_html.contains("id=\"rust-theme-v2-tokens\""),
        "inline <style id=rust-theme-v2-tokens> is forbidden (P1-3)"
    );
    assert!(
        full_html.contains("data-theme-v2-cssom="),
        "Theme v2 tokens must be delivered via CSSOM JSON attribute"
    );
    assert!(full_html.contains("id=\"v8-customization-v2-host\""));
    assert!(full_html.contains("data-platform=\"android\""));
    assert!(full_html.contains("id=\"v8-safe-mode-bar\""));
    assert!(full_html.contains("id=\"v8-studio-v2-sheet\""));
    assert!(full_html.contains("id=\"v8-extension-manager\""));

    for ext_id in [
        "ext.context-meter",
        "ext.cost-tracker",
        "ext.message-translator",
        "ext.quick-prompts",
        "ext.agent-progress",
        "ext.custom-home",
    ] {
        assert!(
            full_html.contains(&format!("data-extension-id=\"{ext_id}\"")),
            "Android skeleton missing reference extension {ext_id}"
        );
    }

    // Enter Safe Mode: extensions suppressed, recovery bar remains reachable
    v2_state.enter_safe_mode("Android crash recovery");
    let safe_html = render_android_customization_v2_html(&v2_state);
    assert!(safe_html.contains("data-safe-mode=\"true\""));
    assert!(safe_html.contains("Android crash recovery"));
    assert!(safe_html.contains("id=\"v8-slots-suppressed\""));
    assert!(safe_html.contains("data-action=\"restore_lkg_config\""));
}

#[test]
fn android_bridge_contract_registers_v2_actions_as_native_only_and_validates_payloads() {
    for action in [
        "apply_customization_v2",
        "render_extensions_v2",
        "enter_safe_mode_v2",
        "exit_safe_mode_v2",
        "studio_v2_generate",
        "studio_v2_patch",
        "studio_v2_rollback",
    ] {
        let contract = lookup_action_contract(action).expect("v2 bridge contract must exist");
        assert_eq!(contract.privilege, BridgeActionPrivilege::NativeOnly);

        // Must be denied if invoked directly from untrusted WebView JS
        let web_err =
            validate_webview_bridge_json(&format!(r#"{{"type":"{action}"}}"#)).unwrap_err();
        assert!(web_err.contains("privileged_action_denied_from_webview"));
    }

    // Valid native v2 payload passes strict validation
    let valid = r#"{"loadReferenceExtensions":true,"configRevision":7,"reducedMotion":true}"#;
    let parsed = validate_customization_v2_bridge_json(valid).expect("valid v2 payload");
    assert_eq!(parsed.config_revision, Some(7));
    assert_eq!(parsed.load_reference_extensions, Some(true));

    // Duplicate JSON keys rejected
    let dup = r#"{"configRevision":1,"configRevision":2}"#;
    assert!(validate_customization_v2_bridge_json(dup).is_err());

    // Protected slot rejected
    let spoof = r#"{"contributions":[{"extensionId":"ext.bad","displayName":"Bad","contributionId":"c1","slot":"trusted_shell.auth","title":"Auth","summary":"Spoof","requiresConfirmation":false,"priority":1,"enabled":true}]}"#;
    let err = validate_customization_v2_bridge_json(spoof).unwrap_err();
    assert!(err.contains("protected_slot_rejected"));
}

#[test]
fn android_live_session_wires_customization_v2_actions_and_skeleton_render() {
    use client_app_android::{
        create_session, destroy_session, dispatch_json, render_extensions_v2_html,
        render_skeleton_html,
    };

    let handle = create_session();
    // Apply reference extensions via native dispatch_json
    let apply_cmd = serde_json::json!({
        "type": "apply_customization_v2",
        "payload_json": serde_json::json!({
            "loadReferenceExtensions": true,
            "configRevision": 4
        }).to_string()
    })
    .to_string();
    let apply_resp: serde_json::Value =
        serde_json::from_str(&dispatch_json(handle, &apply_cmd)).expect("valid json");
    assert_eq!(apply_resp["ok"], true);

    // Live render_skeleton_html must mount customization_v2 with zero inline <style id="rust-theme-v2-tokens">
    let skel = render_skeleton_html(handle);
    assert!(skel.contains("data-theme-v2-cssom="));
    assert!(!skel.contains(r#"id="rust-theme-v2-tokens""#));
    assert!(skel.contains("ext.context-meter"));
    assert!(skel.contains("cui-surface cui-v2"));

    // Dispatch remaining 6 v2 commands
    for cmd in [
        r#"{"type":"render_extensions_v2"}"#,
        r#"{"type":"studio_v2_generate","prompt":"Add cost badge"}"#,
        r#"{"type":"studio_v2_patch","base_release_id":"rel-1","prompt":"Make compact"}"#,
        r#"{"type":"enter_safe_mode_v2","reason":"watchdog"}"#,
        r#"{"type":"exit_safe_mode_v2"}"#,
        r#"{"type":"studio_v2_rollback"}"#,
    ] {
        let resp: serde_json::Value =
            serde_json::from_str(&dispatch_json(handle, cmd)).expect("valid json");
        assert_eq!(resp["ok"], true, "command failed: {cmd} -> {resp}");
    }

    let ext_html = render_extensions_v2_html(handle);
    assert!(ext_html.contains("ext.cost-tracker"));
    destroy_session(handle);
}

#[test]
fn r10_04_android_html_applies_theme_v2_cssom_and_mounts_all_16_mobile_slot_anchors() {
    let html_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../android/app/src/main/assets/spaces_v8_mobile.html");
    let html_asset = std::fs::read_to_string(&html_path).expect("read spaces_v8_mobile.html");

    // Automatic Theme v2 CSSOM applicator + protected token block (Reviewer B P2-2)
    assert!(html_asset.contains("window.aiagentApplyThemeV2Cssom"));
    assert!(html_asset.contains("applyInitialThemeV2Cssom"));
    assert!(html_asset.contains("--aiagent-protected-"));
    // Delegated v2 event routing to AndroidBridge.postCommand
    assert!(html_asset.contains("window.AndroidBridge"));
    assert!(html_asset.contains("bridge.postCommand"));
    assert!(html_asset.contains("data-v2-action"));
    assert!(html_asset.contains("data-v2-form"));

    // All 16 stable ADR-044 slots mounted at their real mobile UI anchors
    let session = AndroidAppSession::new();
    let v2_state = android_reference_extensions_state();
    let full_html = render_skeleton_with_customization_v2(&session, &v2_state);
    for slot in client_app_android::render::ALL_16_STABLE_SLOTS {
        assert!(
            full_html.contains(&format!("data-slot-anchor=\"{slot}\"")),
            "Android skeleton missing mounted mobile slot anchor: {slot}"
        );
    }
    for anchor in [
        "data-anchor=\"chat-header\"",
        "data-anchor=\"navigation-drawer\"",
        "data-anchor=\"workspace-main\"",
        "data-anchor=\"message-feed\"",
        "data-anchor=\"composer-bar\"",
        "data-anchor=\"bottom-navigation\"",
    ] {
        assert!(
            full_html.contains(anchor),
            "Android skeleton missing product anchor: {anchor}"
        );
    }
}

#[test]
fn r10_04_android_v2_commands_queue_real_http_requests_and_reconcile_only_on_2xx() {
    use client_app_android::{
        AndroidCommand, AndroidV2TransportResponse, create_session, deliver_v2_response_json,
        destroy_session, dispatch_json, poll_v2_requests_json,
    };

    // 1. Direct session test: enter safe mode, dispatch rollback -> MUST stay in safe mode until 2xx
    let mut session = AndroidAppSession::new();
    session.customization_v2 = android_reference_extensions_state();
    session.customization_v2.enter_safe_mode("crash-loop");
    assert!(session.customization_v2.safe_mode.active);

    let rb_resp = session.execute_command(AndroidCommand::StudioV2Rollback);
    assert!(rb_resp.ok);
    // Fail-closed: safe_mode MUST NOT be cleared locally before server 2xx!
    assert!(
        session.customization_v2.safe_mode.active,
        "StudioV2Rollback must not fake local success before server 2xx"
    );

    let reqs = session.poll_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/v1/ui/v2/rollback");

    // Non-2xx response must fail closed and keep safe_mode = true
    let err = session
        .deliver_response(AndroidV2TransportResponse {
            request_id: reqs[0].request_id.clone(),
            status: 500,
            body_json: r#"{"error":"internal"}"#.to_owned(),
        })
        .unwrap_err();
    assert!(err.contains("server_http_error:500"));
    assert!(session.customization_v2.safe_mode.active);

    // Retry rollback and deliver 200 OK -> now reconciles authoritatively
    let _ = session.execute_command(AndroidCommand::StudioV2Rollback);
    let reqs2 = session.poll_requests();
    session
        .deliver_response(AndroidV2TransportResponse {
            request_id: reqs2[0].request_id.clone(),
            status: 200,
            body_json: r#"{"release_id":"rel-lkg-9","config_revision":9}"#.to_owned(),
        })
        .expect("200 OK rollback must reconcile");
    assert!(!session.customization_v2.safe_mode.active);
    assert_eq!(session.customization_v2.config_revision, 9);

    // 2. Full FFI JSON roundtrip across all 10 /v1/ui/v2/* operations
    let handle = create_session();
    let ops = [
        (
            r#"{"type":"studio_v2_generate","prompt":"Add cost badge"}"#,
            "POST",
            "/v1/ui/v2/studio/generate",
            r#"{"draft_id":"draft-1","config_revision":2}"#,
        ),
        (
            r#"{"type":"studio_v2_patch","base_release_id":"rel-1","prompt":"Compact"}"#,
            "POST",
            "/v1/ui/v2/studio/patch",
            r#"{"release_id":"rel-2","config_revision":3}"#,
        ),
        (
            r#"{"type":"studio_v2_approve","draft_id":"draft-1"}"#,
            "POST",
            "/v1/ui/v2/releases/draft-1/approve",
            r#"{"draft_id":"draft-1","config_revision":4}"#,
        ),
        (
            r#"{"type":"studio_v2_activate","release_id":"rel-2"}"#,
            "POST",
            "/v1/ui/v2/releases/rel-2/activate",
            r#"{"release_id":"rel-2","loadReferenceExtensions":true,"config_revision":5}"#,
        ),
        (
            r#"{"type":"extension_v2_toggle","extension_id":"ext.cost-tracker","enabled":false}"#,
            "POST",
            "/v1/ui/v2/extensions/ext.cost-tracker/disable",
            r#"{"extension_id":"ext.cost-tracker","enabled":false,"config_revision":6}"#,
        ),
        (
            r#"{"type":"extension_v2_revoke","extension_id":"ext.custom-home"}"#,
            "POST",
            "/v1/ui/v2/releases/rel-ext-custom-home/revoke",
            r#"{"extension_id":"ext.custom-home","config_revision":7}"#,
        ),
        (
            r#"{"type":"sync_v2","since_revision":7}"#,
            "POST",
            "/v1/ui/v2/devices/sync",
            r#"{"config_revision":8}"#,
        ),
        (
            r#"{"type":"lkg_v2_promote","release_id":"rel-2"}"#,
            "POST",
            "/v1/ui/v2/lkg/promote",
            r#"{"release_id":"rel-2","config_revision":9}"#,
        ),
        (
            r#"{"type":"capability_v2_execute","extension_id":"ext.context-meter","capability":"read_context","payload_json":"{}"}"#,
            "POST",
            "/v1/ui/v2/capabilities/execute",
            r#"{"capability":"read_context","config_revision":10}"#,
        ),
        (
            r#"{"type":"studio_v2_rollback"}"#,
            "POST",
            "/v1/ui/v2/rollback",
            r#"{"release_id":"rel-2","config_revision":11}"#,
        ),
    ];

    for (cmd_json, expected_method, expected_path, server_body) in ops {
        let disp: serde_json::Value =
            serde_json::from_str(&dispatch_json(handle, cmd_json)).expect("dispatch json");
        assert_eq!(disp["ok"], true, "dispatch failed for {cmd_json}: {disp}");

        let polled: Vec<serde_json::Value> =
            serde_json::from_str(&poll_v2_requests_json(handle)).expect("polled json");
        assert_eq!(polled.len(), 1, "expected 1 queued request for {cmd_json}");
        assert_eq!(polled[0]["method"], expected_method);
        assert_eq!(polled[0]["path"], expected_path);

        let req_id = polled[0]["requestId"].as_str().expect("requestId");
        let deliv_json = serde_json::json!({
            "requestId": req_id,
            "status": 200,
            "bodyJson": server_body,
        })
        .to_string();
        let deliv: serde_json::Value =
            serde_json::from_str(&deliver_v2_response_json(handle, &deliv_json))
                .expect("deliver json");
        assert_eq!(
            deliv["ok"], true,
            "deliver failed for {expected_path}: {deliv}"
        );
    }

    destroy_session(handle);
}

#[test]
fn r10_remediation_android_jni_kotlin_drain_and_canonical_v2_wire_contracts() {
    use client_app_android::{
        create_session, deliver_v2_response_json, destroy_session, dispatch_json,
        poll_v2_requests_json, record_render_telemetry_json, render_extensions_v2_html,
    };

    // P0-1: Verify JNI exports + Kotlin RustBridge & MainActivity HTTP drain loop
    let jni_rs = include_str!("../src/jni_bridge.rs");
    assert!(jni_rs.contains("Java_com_aiagent_spaces_RustBridge_nativePollV2Requests"));
    assert!(jni_rs.contains("Java_com_aiagent_spaces_RustBridge_nativeDeliverV2Response"));

    let rust_bridge_kt =
        include_str!("../../../android/app/src/main/java/com/aiagent/spaces/RustBridge.kt");
    assert!(rust_bridge_kt.contains("external fun nativePollV2Requests(handle: Long): String"));
    assert!(rust_bridge_kt.contains(
        "external fun nativeDeliverV2Response(handle: Long, responseJson: String): String"
    ));

    let main_activity_kt =
        include_str!("../../../android/app/src/main/java/com/aiagent/spaces/MainActivity.kt");
    assert!(main_activity_kt.contains("drainV2RequestsAsync"));
    assert!(main_activity_kt.contains("RustBridge.nativePollV2Requests"));
    assert!(main_activity_kt.contains("RustBridge.nativeDeliverV2Response"));
    assert!(main_activity_kt.contains("X-CSRF-Token"));
    assert!(main_activity_kt.contains("Idempotency-Key"));

    // P1-2: spaces_v8_mobile.html sends draft_id on v2 click
    let mobile_html = include_str!("../../../android/app/src/main/assets/spaces_v8_mobile.html");
    assert!(mobile_html.contains("draft_id:"));

    let handle = create_session();

    // P0-3: Canonical nested {"release": {"releaseId", "artifactSha256", "permissions"}} reconciliation
    let gen_disp: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        r#"{"type":"studio_v2_generate","prompt":"Build compact header"}"#,
    ))
    .unwrap();
    assert_eq!(gen_disp["ok"], true);
    let polled: Vec<serde_json::Value> =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    assert_eq!(polled.len(), 1);
    let canonical_gen_resp = serde_json::json!({
        "requestId": polled[0]["requestId"],
        "status": 200,
        "bodyJson": serde_json::json!({
            "configRevision": 12,
            "revocationEpoch": 4,
            "release": {
                "releaseId": "rel-uuid-1234",
                "extensionId": "ext.context-meter",
                "artifactSha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "permissions": ["ui.read", "chat.context"]
            }
        }).to_string()
    })
    .to_string();
    let deliv: serde_json::Value =
        serde_json::from_str(&deliver_v2_response_json(handle, &canonical_gen_resp)).unwrap();
    assert_eq!(deliv["ok"], true);
    assert_eq!(deliv["configRevision"], 12);

    // P1-2: studio_v2_approve accepts release_id alias and forwards reconciled artifactSha256 + permissions
    let appr_disp: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        r#"{"type":"studio_v2_approve","release_id":"rel-uuid-1234"}"#,
    ))
    .unwrap();
    assert_eq!(appr_disp["ok"], true);
    let polled: Vec<serde_json::Value> =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    assert_eq!(
        polled[0]["path"],
        "/v1/ui/v2/releases/rel-uuid-1234/approve"
    );
    let appr_body: serde_json::Value =
        serde_json::from_str(polled[0]["bodyJson"].as_str().unwrap()).unwrap();
    assert_eq!(
        appr_body["expectedArtifactSha256"],
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(
        appr_body["approvedCapabilities"],
        serde_json::json!(["ui.read", "chat.context"])
    );

    // P1-2: lkg_v2_promote succeeds without release_id
    let lkg_disp: serde_json::Value =
        serde_json::from_str(&dispatch_json(handle, r#"{"type":"lkg_v2_promote"}"#)).unwrap();
    assert_eq!(lkg_disp["ok"], true);
    let polled: Vec<serde_json::Value> =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    assert_eq!(polled[0]["path"], "/v1/ui/v2/lkg/promote");
    let lkg_body: serde_json::Value =
        serde_json::from_str(polled[0]["bodyJson"].as_str().unwrap()).unwrap();
    assert_eq!(lkg_body["expectedConfigRevision"], 12);

    // P0-4: Missing active_release_id returns clear error instead of using extension_id as release UUID
    let bad_toggle: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        r#"{"type":"extension_v2_toggle","extension_id":"ext.unknown","enabled":true}"#,
    ))
    .unwrap();
    assert_eq!(bad_toggle["ok"], false);
    assert!(
        bad_toggle["error"]
            .as_str()
            .unwrap()
            .contains("extension_active_release_id_missing")
    );
    let bad_revoke: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        r#"{"type":"extension_v2_revoke","extension_id":"ext.unknown"}"#,
    ))
    .unwrap();
    assert_eq!(bad_revoke["ok"], false);
    assert!(
        bad_revoke["error"]
            .as_str()
            .unwrap()
            .contains("extension_active_release_id_missing")
    );

    // Load reference extensions (which carry active_release_id + artifact_sha256) and test toggle(enabled=true)
    let apply_cmd = serde_json::json!({
        "type": "apply_customization_v2",
        "payload_json": serde_json::json!({"loadReferenceExtensions": true}).to_string()
    })
    .to_string();
    let _ = dispatch_json(handle, &apply_cmd);

    let toggle_on: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        r#"{"type":"extension_v2_toggle","extension_id":"ext.cost-tracker","enabled":true}"#,
    ))
    .unwrap();
    assert_eq!(toggle_on["ok"], true);
    let polled: Vec<serde_json::Value> =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    assert_eq!(
        polled[0]["path"],
        "/v1/ui/v2/releases/rel-ext-cost-tracker/activate"
    );
    let toggle_body: serde_json::Value =
        serde_json::from_str(polled[0]["bodyJson"].as_str().unwrap()).unwrap();
    assert!(
        !toggle_body["expectedArtifactSha256"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );

    // R11-01: Canonical POST /v1/ui/v2/capabilities/execute without hardcoded userConfirmed bypass
    let cap_disp: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        r#"{"type":"capability_v2_execute","extension_id":"ext.context-meter","capability":"context.usage.read","payload_json":"{\"limit\":5}"}"#,
    ))
    .unwrap();
    assert_eq!(cap_disp["ok"], true);
    let polled: Vec<serde_json::Value> =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    assert_eq!(polled[0]["path"], "/v1/ui/v2/capabilities/execute");
    let cap_body: serde_json::Value =
        serde_json::from_str(polled[0]["bodyJson"].as_str().unwrap()).unwrap();
    assert_eq!(cap_body["extensionId"], "ext.context-meter");
    assert_eq!(cap_body["capabilityId"], "context.usage.read");
    assert!(!cap_body["releaseSha256"].as_str().unwrap_or("").is_empty());
    assert_eq!(cap_body["revocationEpoch"], 4);
    assert_eq!(cap_body["payload"]["limit"], 5);
    assert!(cap_body.get("userConfirmed").is_none());
    assert!(cap_body.get("confirmationToken").is_none());
    assert!(
        cap_body["idempotencyKey"]
            .as_str()
            .unwrap_or("")
            .starts_with("android-cap-")
    );

    // R11-01: HTTP 409 USER_CONFIRMATION_REQUIRED -> Trusted Shell confirm -> retry with confirmationToken
    let challenge_resp = serde_json::json!({
        "error": "USER_CONFIRMATION_REQUIRED",
        "confirmationChallenge": {
            "challengeId": "chg-and-1",
            "extensionId": "ext.context-meter",
            "capabilityId": "chat.context.compact",
            "releaseId": "rel-cm-1",
            "artifactSha256": "a".repeat(64),
            "payloadSha256": "b".repeat(64),
            "configRevision": 12,
            "revocationEpoch": 4,
            "expiresAt": "2026-12-09T20:00:00Z",
            "summary": "Compact chat context"
        }
    })
    .to_string();
    let deliver_409_payload = serde_json::json!({
        "requestId": polled[0]["requestId"],
        "status": 409,
        "bodyJson": challenge_resp,
    })
    .to_string();
    let deliver_409: serde_json::Value =
        serde_json::from_str(&deliver_v2_response_json(handle, &deliver_409_payload)).unwrap();
    assert_eq!(deliver_409["ok"], true);
    let modal_html = render_extensions_v2_html(handle);
    assert!(modal_html.contains("data-capability-confirm-modal=\"true\""));
    assert!(modal_html.contains("chg-and-1"));

    // User clicks Confirm in Trusted Shell modal
    let confirm_disp: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        r#"{"type":"confirm_capability_v2","challenge_id":"chg-and-1"}"#,
    ))
    .unwrap();
    assert_eq!(confirm_disp["ok"], true);
    let confirm_reqs: Vec<serde_json::Value> =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    assert_eq!(confirm_reqs[0]["path"], "/v1/ui/v2/capabilities/confirm");

    // Server returns confirmationToken -> Rust auto-retries /v1/ui/v2/capabilities/execute with confirmationToken
    let confirm_ok = serde_json::json!({
        "confirmationToken": "tok-and-999",
        "challengeId": "chg-and-1",
        "expiresAt": "2026-12-09T20:05:00Z"
    })
    .to_string();
    let confirm_ok_payload = serde_json::json!({
        "requestId": confirm_reqs[0]["requestId"],
        "status": 200,
        "bodyJson": confirm_ok,
    })
    .to_string();
    let _ = deliver_v2_response_json(handle, &confirm_ok_payload);
    let retry_reqs: Vec<serde_json::Value> =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    assert_eq!(retry_reqs[0]["path"], "/v1/ui/v2/capabilities/execute");
    let retry_body: serde_json::Value =
        serde_json::from_str(retry_reqs[0]["bodyJson"].as_str().unwrap()).unwrap();
    assert_eq!(retry_body["confirmationToken"], "tok-and-999");
    assert!(retry_body.get("userConfirmed").is_none());

    // R11-02: Local UI action (chat.composer.insert) updates composer draft locally without HTTP
    let local_disp: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        r#"{"type":"capability_v2_execute","extension_id":"ext.prompt-snippets","capability":"chat.composer.insert","payload_json":"{\"text\":\"Summarize this PR\"}"}"#,
    ))
    .unwrap();
    assert_eq!(local_disp["ok"], true);
    let no_http: Vec<serde_json::Value> =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    assert!(
        no_http.is_empty(),
        "local UI capability must not queue HTTP"
    );

    // R11-04: Watchdog telemetry throttles, ignores background frames, and quarantines foreground overload
    let bg_res: serde_json::Value = serde_json::from_str(&record_render_telemetry_json(
        handle,
        "ext.context-meter",
        120.0,
        1000,
        true,
        false,
        false,
    ))
    .unwrap();
    assert_eq!(bg_res["ok"], true);
    assert_eq!(bg_res["quarantined"], false);
    assert_eq!(bg_res["safeMode"], false);

    let mut quarantined = false;
    for step in 0..8u64 {
        let fg_res: serde_json::Value = serde_json::from_str(&record_render_telemetry_json(
            handle,
            "ext.context-meter",
            95.0,
            2000 + step * 200,
            false,
            false,
            false,
        ))
        .unwrap();
        assert_eq!(fg_res["safeMode"], false);
        if fg_res["quarantined"] == true {
            quarantined = true;
            break;
        }
    }
    assert!(
        quarantined,
        "foreground overload must quarantine single extension"
    );

    destroy_session(handle);
}

#[test]
fn r12_android_consent_guard_declarative_forms_stable_op_id_and_multi_ext_watchdog() {
    use client_app_android::{
        create_session, deliver_v2_response_json, destroy_session, dispatch_json,
        poll_v2_requests_json, record_render_phase_telemetry_json,
    };

    let handle = create_session();
    assert!(handle > 0);

    let set_resp: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        &serde_json::json!({
            "type": "set_declarative_form_input_v2",
            "surface_id": "surf-translate",
            "extension_id": "ext.message-translator",
            "node_id": "lang_select",
            "field_name": "targetLang",
            "action_id": "translate_btn",
            "message_id": "msg-42",
            "value_json": "\"ja\""
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(set_resp["ok"], true);

    let exec_resp: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        &serde_json::json!({
            "type": "capability_v2_execute",
            "extension_id": "ext.message-translator",
            "capability": "chat.message.translate",
            "payload_json": r#"{"surfaceId":"surf-translate","actionId":"translate_btn","messageId":"msg-42","messageText":"Hello"}"#
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(exec_resp["ok"], true);

    let reqs: serde_json::Value = serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    let req0 = &reqs[0];
    let req_id = req0["requestId"].as_str().unwrap();
    let body0: serde_json::Value =
        serde_json::from_str(req0["bodyJson"].as_str().unwrap()).unwrap();
    assert_eq!(body0["payload"]["targetLang"], "ja");
    let initial_op_id = body0["idempotencyKey"].as_str().unwrap().to_owned();
    assert!(!initial_op_id.is_empty());
    assert_eq!(req0["idempotencyKey"], initial_op_id);

    let ch_body = serde_json::json!({
        "error": "USER_CONFIRMATION_REQUIRED",
        "confirmationChallenge": {
            "challengeId": "chg-and-r12-1",
            "extensionId": "ext.message-translator",
            "capabilityId": "chat.message.translate",
            "artifactSha256": "a".repeat(64),
            "payloadSha256": "b".repeat(64),
            "expiresAt": "2026-12-09T23:00:00Z",
            "summary": "Translate message",
            "operationId": initial_op_id,
            "confirmationPreview": {
                "actionTitle": "Translate Message to Japanese",
                "summary": "Sends message msg-42 to translation service",
                "target": "msg-42",
                "destination": "Translation API",
                "sideEffects": ["Sends message text for translation"],
                "riskLevel": "low"
            }
        }
    });
    let deliv: serde_json::Value = serde_json::from_str(&deliver_v2_response_json(
        handle,
        &serde_json::json!({
            "requestId": req_id,
            "status": 409,
            "bodyJson": ch_body.to_string()
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(deliv["ok"], true);

    let conf1: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        &serde_json::json!({
            "type": "confirm_capability_v2",
            "challenge_id": "chg-and-r12-1"
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(conf1["ok"], true);
    let conf2: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        &serde_json::json!({
            "type": "confirm_capability_v2",
            "challenge_id": "chg-and-r12-1"
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(conf2["ok"], false);

    let reqs_c: serde_json::Value = serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    let conf_req_id = reqs_c[0]["requestId"].as_str().unwrap();
    assert_eq!(reqs_c[0]["idempotencyKey"], initial_op_id);
    let _ = deliver_v2_response_json(
        handle,
        &serde_json::json!({
            "requestId": conf_req_id,
            "status": 200,
            "bodyJson": serde_json::json!({
                "confirmationToken": "tok-and-single-use",
                "operationId": initial_op_id
            }).to_string()
        })
        .to_string(),
    );
    let reqs_retry: serde_json::Value =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    let retry_body: serde_json::Value =
        serde_json::from_str(reqs_retry[0]["bodyJson"].as_str().unwrap()).unwrap();
    assert_eq!(retry_body["idempotencyKey"], initial_op_id);
    assert_eq!(reqs_retry[0]["idempotencyKey"], initial_op_id);
    assert_eq!(retry_body["confirmationToken"], "tok-and-single-use");

    let rcpt_cmd: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        &serde_json::json!({
            "type": "fetch_capability_receipt_v2",
            "operation_key": initial_op_id,
            "extension_id": "ext.android-cap"
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(rcpt_cmd["ok"], true);
    let rcpt_reqs: serde_json::Value =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    assert_eq!(
        rcpt_reqs[0]["path"],
        format!(
            "/v1/idempotency/receipts/{initial_op_id}?operationName=ui.v2.capability&extensionId=ext.android-cap"
        )
    );

    for step in 0..8u64 {
        let ts = 3000 + step * 250;
        let _ = record_render_phase_telemetry_json(
            handle,
            "ext.heavy",
            96.0,
            4.0,
            108.0,
            ts,
            false,
            false,
            false,
        );
        let _ = record_render_phase_telemetry_json(
            handle,
            "ext.healthy",
            1.2,
            0.3,
            108.0,
            ts,
            false,
            false,
            false,
        );
    }
    let heavy_status: serde_json::Value =
        serde_json::from_str(&record_render_phase_telemetry_json(
            handle,
            "ext.heavy",
            96.0,
            4.0,
            108.0,
            6000,
            false,
            false,
            false,
        ))
        .unwrap();
    let healthy_status: serde_json::Value =
        serde_json::from_str(&record_render_phase_telemetry_json(
            handle,
            "ext.healthy",
            1.2,
            0.3,
            108.0,
            6000,
            false,
            false,
            false,
        ))
        .unwrap();
    assert_eq!(heavy_status["quarantined"], true);
    assert_eq!(healthy_status["quarantined"], false);

    destroy_session(handle);
}

#[test]
fn r12_android_origin_switch_clears_customization_v2_and_receipt_validates_key() {
    use client_app_android::{
        create_session, deliver_v2_response_json, destroy_session, dispatch_json,
        login_with_token_json, poll_v2_requests_json, render_skeleton_html,
    };

    let handle = create_session();
    assert!(handle > 0);

    // P2-1 & R12-Final: FetchCapabilityReceiptV2 must fail closed on bad keys OR missing/bad extension_id.
    for (bad_key, bad_ext) in [
        ("", "ext.demo"),
        ("   ", "ext.demo"),
        ("../other?x=1", "ext.demo"),
        ("op/../../admin", "ext.demo"),
        ("op?foo=1", "ext.demo"),
        ("op#frag", "ext.demo"),
        ("idem-v2c-valid", ""),
        ("idem-v2c-valid", "   "),
        ("idem-v2c-valid", "ext&inject=1"),
    ] {
        let resp: serde_json::Value = serde_json::from_str(&dispatch_json(
            handle,
            &serde_json::json!({
                "type": "fetch_capability_receipt_v2",
                "operation_key": bad_key,
                "extension_id": bad_ext
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(
            resp["ok"], false,
            "bad receipt pair ('{bad_key}', '{bad_ext}') must be rejected"
        );
    }
    let queued_after_bad: serde_json::Value =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    assert_eq!(queued_after_bad.as_array().unwrap().len(), 0);

    // R12-Final: valid FetchCapabilityReceiptV2 enqueues GET with extensionId & verifies receipt strictly.
    let ok_rcpt_dispatch: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        &serde_json::json!({
            "type": "fetch_capability_receipt_v2",
            "operation_key": "idem-v2c-android-1",
            "extension_id": "ext.android-demo"
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(ok_rcpt_dispatch["ok"], true);
    let queued_rcpt: serde_json::Value =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    let rcpt_req = queued_rcpt.as_array().unwrap().last().unwrap();
    assert_eq!(rcpt_req["method"], "GET");
    assert_eq!(
        rcpt_req["path"],
        "/v1/idempotency/receipts/idem-v2c-android-1?operationName=ui.v2.capability&extensionId=ext.android-demo"
    );
    let rcpt_req_id = rcpt_req["requestId"].as_str().unwrap().to_owned();
    // Mismatched extensionId in receipt MUST fail closed!
    let bad_rcpt_deliver: serde_json::Value = serde_json::from_str(&deliver_v2_response_json(
        handle,
        &serde_json::json!({
            "requestId": rcpt_req_id,
            "status": 200,
            "bodyJson": serde_json::json!({
                "status": "COMMITTED",
                "outcomeClassification": "COMMITTED_SUCCESS",
                "operationName": "ui.v2.capability",
                "operationKey": "idem-v2c-android-1",
                "extensionId": "ext.wrong",
                "authoritativeProof": true
            })
            .to_string()
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(bad_rcpt_deliver["ok"], false);

    // Re-dispatch and deliver valid verified receipt -> succeeds!
    let _ = dispatch_json(
        handle,
        &serde_json::json!({
            "type": "fetch_capability_receipt_v2",
            "operation_key": "idem-v2c-android-1",
            "extension_id": "ext.android-demo"
        })
        .to_string(),
    );
    let queued_rcpt2: serde_json::Value =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    let rcpt_req2 = queued_rcpt2.as_array().unwrap().last().unwrap();
    let ok_rcpt_deliver: serde_json::Value = serde_json::from_str(&deliver_v2_response_json(
        handle,
        &serde_json::json!({
            "requestId": rcpt_req2["requestId"].as_str().unwrap(),
            "status": 200,
            "bodyJson": serde_json::json!({
                "status": "COMMITTED",
                "outcomeClassification": "COMMITTED_SUCCESS",
                "operationName": "ui.v2.capability",
                "operationKey": "idem-v2c-android-1",
                "extensionId": "ext.android-demo",
                "httpStatus": 200,
                "authoritativeProof": true
            })
            .to_string()
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(ok_rcpt_deliver["ok"], true);

    // P1-3: Origin switch must clear pending confirmation modals and declarative form inputs.
    let _ = login_with_token_json(handle, "https://origin-a.example.com", "tok-a");
    let set_resp: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        &serde_json::json!({
            "type": "set_declarative_form_input_v2",
            "surface_id": "surf-origin-a",
            "extension_id": "ext.origin-test",
            "node_id": "lang_select",
            "field_name": "targetLang",
            "action_id": "save_btn",
            "message_id": "msg-origin-a",
            "value_json": "\"fr\""
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(set_resp["ok"], true);

    let exec_resp: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        &serde_json::json!({
            "type": "capability_v2_execute",
            "extension_id": "ext.origin-test",
            "capability": "chat.message.translate",
            "payload_json": r#"{"surfaceId":"surf-origin-a","actionId":"save_btn","messageId":"msg-origin-a","messageText":"Hi"}"#
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(exec_resp["ok"], true);
    let reqs: serde_json::Value = serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    let req_id = reqs[0]["requestId"].as_str().unwrap();
    let body_before: serde_json::Value =
        serde_json::from_str(reqs[0]["bodyJson"].as_str().unwrap()).unwrap();
    assert_eq!(body_before["payload"]["targetLang"], "fr");

    let ch_body = serde_json::json!({
        "error": "USER_CONFIRMATION_REQUIRED",
        "confirmationChallenge": {
            "challengeId": "chg-origin-a-1",
            "extensionId": "ext.origin-test",
            "capabilityId": "chat.message.translate",
            "artifactSha256": "a".repeat(64),
            "payloadSha256": "b".repeat(64),
            "expiresAt": "2026-12-10T23:00:00Z",
            "summary": "Origin A action"
        }
    });
    let deliv: serde_json::Value = serde_json::from_str(&deliver_v2_response_json(
        handle,
        &serde_json::json!({
            "requestId": req_id,
            "status": 409,
            "bodyJson": ch_body.to_string()
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(deliv["ok"], true);
    let html_before = render_skeleton_html(handle);
    assert!(
        html_before.contains("chg-origin-a-1"),
        "pending confirmation modal should render before origin switch"
    );

    // Switch backend origin from Origin A -> Origin B.
    let _ = login_with_token_json(handle, "https://origin-b.example.com", "tok-b");

    // Confirmation modal and pending confirmation guard must be cleared.
    let html_after = render_skeleton_html(handle);
    assert!(
        !html_after.contains("chg-origin-a-1"),
        "origin switch must clear pending confirmation modal from rendered HTML"
    );
    let stale_confirm: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        &serde_json::json!({
            "type": "confirm_capability_v2",
            "challenge_id": "chg-origin-a-1"
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(
        stale_confirm["ok"], false,
        "stale challenge from Origin A must fail closed after origin switch"
    );

    // Declarative form inputs from Origin A must be cleared (without targetLang in payload_json,
    // Origin B must not inherit Origin A's "fr" form input).
    let exec_after: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        &serde_json::json!({
            "type": "capability_v2_execute",
            "extension_id": "ext.origin-test",
            "capability": "chat.message.translate",
            "payload_json": r#"{"surfaceId":"surf-origin-a","actionId":"save_btn","messageId":"msg-origin-a","messageText":"Hi"}"#
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(exec_after["ok"], true);
    let reqs_after: serde_json::Value =
        serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
    let body_after: serde_json::Value =
        serde_json::from_str(reqs_after[0]["bodyJson"].as_str().unwrap()).unwrap();
    assert_ne!(
        body_after["payload"]["targetLang"], "fr",
        "declarative form inputs from Origin A must not leak into Origin B"
    );

    destroy_session(handle);
}

#[test]
fn wave5_audit_c_p0_01_and_p0_02_android_all_v2_actions_allowlisted_dispatched_and_reconciled() {
    use client_app_android::bridge_contract::BRIDGE_ACTION_CONTRACTS;
    use client_app_android::{
        create_session, deliver_v2_response_json, destroy_session, dispatch_json,
        poll_v2_requests_json,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    // 1. Verify all 11 C-P0-01 + 7 C-P0-02 actions are present in BRIDGE_ACTION_CONTRACTS
    let required_actions = [
        "extension_v2_quarantine",
        "extension_v2_recover",
        "extension_v2_uninstall",
        "marketplace_v2_list",
        "marketplace_v2_search",
        "marketplace_v2_install",
        "release_v2_export",
        "release_v2_import",
        "kv_v2_list",
        "kv_v2_delete",
        "kv_v2_purge",
        "compose_v2_preview",
        "marketplace_v2_publish",
        "kv_v2_put",
        "capability_v2_reconcile",
        "reference_v2_list",
        "release_v2_list",
        "release_v2_create",
    ];
    for act in required_actions {
        assert!(
            BRIDGE_ACTION_CONTRACTS.iter().any(|c| c.action_type == act),
            "Android bridge_contract missing allowlisted action: {act}"
        );
    }

    // 2. Start a local mock HTTP server capturing every /v1/ui/v2/* request
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let addr = listener.local_addr().unwrap();
    let seen_requests: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_requests);
    let server_handle = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = [0u8; 8192];
            let n = s.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let first_line = req_text.lines().next().unwrap_or_default();
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or_default().to_owned();
            let path = parts.next().unwrap_or_default().to_owned();
            if path == "/__shutdown" {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
                break;
            }
            seen_clone
                .lock()
                .unwrap()
                .push((method.clone(), path.clone()));

            let resp_body = if path.starts_with("/v1/ui/v2/marketplace/packages") && method == "GET"
            {
                serde_json::json!({
                    "packages": [{
                        "packageId": "pkg-quick-1",
                        "extensionId": "ext.quick-prompts",
                        "displayName": "Quick Prompts",
                        "version": "1.0.0",
                        "summary": "Reusable prompts",
                        "tier": 1,
                        "publisher": "workspace",
                        "signed": true,
                        "installed": false,
                        "releaseId": "rel-qp-1"
                    }]
                })
                .to_string()
            } else if path.contains("/uninstall") {
                serde_json::json!({
                    "uninstalled": "ext.quick-prompts",
                    "revocationEpoch": 9,
                    "configRevision": 12
                })
                .to_string()
            } else if path.starts_with("/v1/ui/v2/kv/") && method == "GET" {
                serde_json::json!({
                    "entries": [{
                        "extensionId": "ext.quick-prompts",
                        "storageKey": "saved_prompts",
                        "value": ["a", "b"]
                    }]
                })
                .to_string()
            } else if path == "/v1/ui/v2/releases/import" {
                serde_json::json!({
                    "release": {
                        "releaseId": "rel-imported-android",
                        "artifactSha256": "abc123def456"
                    }
                })
                .to_string()
            } else {
                serde_json::json!({
                    "ok": true,
                    "extensionId": "ext.quick-prompts",
                    "packageId": "pkg-quick-1"
                })
                .to_string()
            };
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = s.write_all(http.as_bytes());
        }
    });

    // Helper: send a queued AndroidV2TransportRequest to our local TCP mock server
    let send_to_mock = |req: &serde_json::Value| -> serde_json::Value {
        let mut stream = std::net::TcpStream::connect(addr).expect("connect mock");
        let method = req["method"].as_str().unwrap();
        let path = req["path"].as_str().unwrap();
        let body = req["bodyJson"].as_str().unwrap_or("");
        let wire = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(wire.as_bytes()).unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let body_part = raw.split("\r\n\r\n").nth(1).unwrap_or("{}").to_owned();
        serde_json::json!({
            "requestId": req["requestId"].as_str().unwrap(),
            "status": 200,
            "bodyJson": body_part
        })
    };

    let handle = create_session();
    // Seed an extension with active_release_id so recover/quarantine/uninstall can resolve it
    let seed_payload = serde_json::json!({
        "loadReferenceExtensions": true,
        "configRevision": 4
    });
    let seed_resp: serde_json::Value = serde_json::from_str(&dispatch_json(
        handle,
        &serde_json::json!({
            "type": "apply_customization_v2",
            "payload_json": seed_payload.to_string()
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(seed_resp["ok"], true, "seed failed: {seed_resp}");

    let commands = vec![
        serde_json::json!({"type": "marketplace_v2_list"}),
        serde_json::json!({"type": "marketplace_v2_search", "query": "Quick"}),
        serde_json::json!({"type": "marketplace_v2_install", "package_id": "pkg-quick-1"}),
        serde_json::json!({"type": "extension_v2_quarantine", "extension_id": "ext.quick-prompts", "reason": "audit"}),
        serde_json::json!({"type": "extension_v2_recover", "extension_id": "ext.quick-prompts"}),
        serde_json::json!({"type": "release_v2_export", "release_id": "rel-qp-1"}),
        serde_json::json!({"type": "release_v2_import", "bundle_json": "{}"}),
        serde_json::json!({"type": "kv_v2_list", "extension_id": "ext.quick-prompts"}),
        serde_json::json!({"type": "kv_v2_put", "extension_id": "ext.quick-prompts", "key": "k1", "value_json": "\"v1\""}),
        serde_json::json!({"type": "kv_v2_delete", "extension_id": "ext.quick-prompts", "key": "saved_prompts"}),
        serde_json::json!({"type": "kv_v2_purge", "extension_id": "ext.quick-prompts"}),
        serde_json::json!({"type": "compose_v2_preview", "release_ids": ["rel-qp-1"]}),
        serde_json::json!({"type": "marketplace_v2_publish", "release_id": "rel-qp-1"}),
        serde_json::json!({"type": "capability_v2_reconcile", "extension_id": "ext.quick-prompts"}),
        serde_json::json!({"type": "reference_v2_list"}),
        serde_json::json!({"type": "release_v2_list"}),
        serde_json::json!({"type": "release_v2_create", "payload_json": "{}"}),
        serde_json::json!({"type": "extension_v2_uninstall", "extension_id": "ext.quick-prompts", "purge_storage": true, "force": false}),
    ];

    for cmd in commands {
        let disp: serde_json::Value =
            serde_json::from_str(&dispatch_json(handle, &cmd.to_string())).unwrap();
        assert_eq!(disp["ok"], true, "dispatch failed for {cmd}: {disp}");
        let reqs: serde_json::Value = serde_json::from_str(&poll_v2_requests_json(handle)).unwrap();
        let arr = reqs.as_array().expect("reqs array");
        assert!(!arr.is_empty(), "expected queued HTTP request for {cmd}");
        for req in arr {
            let resp = send_to_mock(req);
            let deliv: serde_json::Value =
                serde_json::from_str(&deliver_v2_response_json(handle, &resp.to_string())).unwrap();
            assert_eq!(deliv["ok"], true, "deliver failed for {cmd}: {deliv}");
        }
    }

    // Shutdown mock server
    if let Ok(mut s) = std::net::TcpStream::connect(addr) {
        let _ = s.write_all(b"GET /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    }
    let _ = server_handle.join();

    // Verify canonical /v1/ui/v2/* routes were actually hit on the mock HTTP server
    let recorded = seen_requests.lock().unwrap();
    let has_route = |m: &str, needle: &str| {
        recorded
            .iter()
            .any(|(rm, rp)| rm == m && rp.contains(needle))
    };
    assert!(has_route("GET", "/v1/ui/v2/marketplace/packages"));
    assert!(has_route(
        "POST",
        "/v1/ui/v2/marketplace/packages/pkg-quick-1/install"
    ));
    assert!(has_route(
        "POST",
        "/v1/ui/v2/extensions/ext.quick-prompts/quarantine"
    ));
    assert!(has_route("POST", "/v1/ui/v2/releases/") && has_route("POST", "/activate"));
    assert!(has_route("GET", "/v1/ui/v2/releases/rel-qp-1/export"));
    assert!(has_route("POST", "/v1/ui/v2/releases/import"));
    assert!(has_route("GET", "/v1/ui/v2/kv/ext.quick-prompts"));
    assert!(has_route("PUT", "/v1/ui/v2/kv/ext.quick-prompts/k1"));
    assert!(has_route(
        "DELETE",
        "/v1/ui/v2/kv/ext.quick-prompts/saved_prompts"
    ));
    assert!(has_route("POST", "/v1/ui/v2/compose/preview"));
    assert!(has_route("POST", "/v1/ui/v2/marketplace/publish"));
    assert!(has_route("POST", "/v1/ui/v2/capabilities/reconcile"));
    assert!(has_route("GET", "/v1/ui/v2/reference-extensions"));
    assert!(has_route("GET", "/v1/ui/v2/releases"));
    assert!(has_route("POST", "/v1/ui/v2/releases"));
    assert!(has_route(
        "POST",
        "/v1/ui/v2/extensions/ext.quick-prompts/uninstall"
    ));

    destroy_session(handle);
}
