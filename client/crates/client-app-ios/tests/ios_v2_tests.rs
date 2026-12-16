//! iOS C-FFI & WKWebView Platform 2.0 Customization, Theme v2 CSSOM, 6 Reference Extensions,
//! CUI-T18 Escaping, and Safe Mode Recovery tests.

use client_app_ios::ffi::{
    aiagent_ios_apply_customization_v2_json, aiagent_ios_create_session,
    aiagent_ios_destroy_session, aiagent_ios_enter_safe_mode, aiagent_ios_free_string,
    aiagent_ios_render_extensions_html, aiagent_ios_render_shell_html,
};
use client_app_ios::session::IosSession;
use client_app_ios::shell_html::{
    ALL_16_STABLE_SLOTS, ios_reference_extensions_state, render_ios_shell_css,
    render_ios_shell_html_with_customization_v2, render_ios_shell_js,
};
use client_app_ios::worker::IosTransportResponse;
use std::ffi::{CStr, CString, c_char};
use std::ptr;

unsafe fn take_c_string(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "expected non-null C string pointer");
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("valid UTF-8 C string")
        .to_owned();
    unsafe { aiagent_ios_free_string(ptr) };
    s
}

#[test]
fn ios_ffi_applies_customization_v2_renders_6_reference_extensions_and_enters_safe_mode() {
    let base_url = CString::new("https://spaces.example.com").unwrap();
    let session = unsafe { aiagent_ios_create_session(base_url.as_ptr()) };
    assert!(!session.is_null());

    // 1. Apply Theme v2 + load all 6 reference extensions + open Studio 2.0
    let payload = CString::new(
        serde_json::json!({
            "themePatch": {
                "background": "#0E131F",
                "foreground": "#F8FAFC",
                "accent": "#2563EB",
                "accentForeground": "#FFFFFF"
            },
            "loadReferenceExtensions": true,
            "studioOpen": true,
            "studioPrompt": "日本語のカスタムテーマ <script>alert(1)</script>",
            "fontScale": 1.15,
            "reducedMotion": true,
            "configRevision": 4
        })
        .to_string(),
    )
    .unwrap();

    let apply_raw = unsafe {
        take_c_string(aiagent_ios_apply_customization_v2_json(
            session,
            payload.as_ptr(),
        ))
    };
    let apply_json: serde_json::Value =
        serde_json::from_str(&apply_raw).expect("valid apply response JSON");
    assert_eq!(apply_json["ok"], true);
    assert_eq!(apply_json["summary"]["configRevision"], 4);
    assert_eq!(apply_json["summary"]["totalExtensions"], 6);
    assert_eq!(
        apply_json["cssom"]["properties"]["--aiagent-background"],
        "#0E131F"
    );
    assert_eq!(
        apply_json["cssom"]["properties"]["--aiagent-min-touch-target"],
        "44px"
    );
    assert_eq!(
        apply_json["cssom"]["properties"]["--aiagent-protected-bg"],
        "#0B0F19"
    );
    assert_eq!(
        apply_json["cssom"]["properties"]["--aiagent-protected-fg"],
        "#FFFFFF"
    );
    assert_eq!(
        apply_json["cssom"]["properties"]["--aiagent-motion-duration"],
        "0ms"
    );

    // 2. Render extensions HTML via C-FFI
    let html = unsafe { take_c_string(aiagent_ios_render_extensions_html(session)) };
    assert!(html.contains("data-platform=\"ios\""));
    assert!(html.contains("id=\"v8-safe-mode-bar\""));
    assert!(html.contains("id=\"v8-studio-v2-sheet\""));
    assert!(html.contains("data-ime-safe=\"true\""));
    // Strict CUI-T18 escaping of Studio prompt
    assert!(!html.contains("<script>"));
    assert!(html.contains("日本語のカスタムテーマ &lt;script&gt;alert(1)&lt;/script&gt;"));

    for (ext_id, display_name) in [
        ("ext.context-meter", "Context Meter"),
        ("ext.cost-tracker", "Cost Tracker"),
        ("ext.message-translator", "Message Translator"),
        ("ext.quick-prompts", "Quick Prompts"),
        ("ext.agent-progress", "Agent Progress"),
        ("ext.custom-home", "Custom Home"),
    ] {
        assert!(
            html.contains(&format!("data-extension-id=\"{ext_id}\"")),
            "iOS FFI HTML missing {ext_id}"
        );
        assert!(
            html.contains(&format!("[Extension: {display_name}]")),
            "iOS FFI HTML missing provenance for {display_name}"
        );
    }

    // 3. Enter Safe Mode via C-FFI
    let reason = CString::new("iOS WKWebView watchdog recovery").unwrap();
    let safe_raw = unsafe { take_c_string(aiagent_ios_enter_safe_mode(session, reason.as_ptr())) };
    let safe_json: serde_json::Value =
        serde_json::from_str(&safe_raw).expect("valid safe mode response JSON");
    assert_eq!(safe_json["ok"], true);
    assert_eq!(safe_json["safeMode"], true);
    assert_eq!(safe_json["reason"], "iOS WKWebView watchdog recovery");

    let safe_html = unsafe { take_c_string(aiagent_ios_render_extensions_html(session)) };
    assert!(safe_html.contains("data-safe-mode=\"true\""));
    assert!(safe_html.contains("id=\"v8-slots-suppressed\""));
    assert!(safe_html.contains("iOS WKWebView watchdog recovery"));

    // 4. Destroy session and confirm subsequent calls fail closed cleanly
    unsafe { aiagent_ios_destroy_session(session) };
    let after_destroy = unsafe { take_c_string(aiagent_ios_render_extensions_html(session)) };
    let err_json: serde_json::Value = serde_json::from_str(&after_destroy).unwrap();
    assert_eq!(err_json["ok"], false);
}

#[test]
fn ios_ffi_rejects_null_handles_and_protected_slot_payloads() {
    let null_err =
        unsafe { take_c_string(aiagent_ios_enter_safe_mode(ptr::null_mut(), ptr::null())) };
    let parsed: serde_json::Value = serde_json::from_str(&null_err).unwrap();
    assert_eq!(parsed["ok"], false);

    let base_url = CString::new("https://spaces.example.com").unwrap();
    let session = unsafe { aiagent_ios_create_session(base_url.as_ptr()) };
    let bad_payload = CString::new(
        r#"{"contributions":[{"extensionId":"ext.evil","displayName":"Evil","contributionId":"c1","slot":"protected.approval","title":"Approve","summary":"Spoof","requiresConfirmation":false,"priority":10,"enabled":true}]}"#,
    )
    .unwrap();
    let resp = unsafe {
        take_c_string(aiagent_ios_apply_customization_v2_json(
            session,
            bad_payload.as_ptr(),
        ))
    };
    let resp_json: serde_json::Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(resp_json["ok"], false);
    assert!(
        resp_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("protected_slot_rejected")
    );
    unsafe { aiagent_ios_destroy_session(session) };
}

#[test]
fn ios_shell_html_wires_protected_header_tokens_and_theme_v2_cssom_applicator() {
    let session = IosSession::new("https://spaces.example.com").expect("valid iOS session");
    let v2_state = ios_reference_extensions_state();
    let doc = render_ios_shell_html_with_customization_v2(&session, &v2_state);

    let css = render_ios_shell_css(&session);
    let js = render_ios_shell_js();
    // Hardened CSP: zero 'unsafe-inline', zero inline <style>, zero inline <script>, zero onsubmit=
    assert!(doc.contains("style-src aiagent-app:; script-src aiagent-app:;"));
    assert!(!doc.contains("'unsafe-inline'"));
    assert!(!doc.contains("<style"));
    assert!(!doc.contains("onsubmit="));
    assert!(doc.contains(r#"<link rel="stylesheet" href="aiagent-app://shell/app.css" />"#));
    assert!(doc.contains(r#"<script src="aiagent-app://shell/app.js" defer></script>"#));
    // Protected header uses immutable --aiagent-protected-bg / --aiagent-protected-fg
    assert!(css.contains("background: var(--aiagent-protected-bg, #0B0F19);"));
    assert!(css.contains("color: var(--aiagent-protected-fg, #FFFFFF);"));
    // CSP-safe CSSOM applicator present and refuses --aiagent-protected-* overrides
    assert!(js.contains("window.aiagentApplyThemeV2Cssom"));
    assert!(js.contains("--aiagent-protected-"));
    assert!(js.contains("data-v2-action"));
    assert!(js.contains("data-v2-form"));
    // Mounted extensions & theme v2 tokens present
    assert!(
        !doc.contains("id=\"rust-theme-v2-tokens\""),
        "initial mount must not inject inline <style id=rust-theme-v2-tokens>"
    );
    assert!(
        doc.contains("data-theme-v2-cssom="),
        "initial Theme v2 tokens must be delivered via CSSOM data attribute"
    );
    assert!(doc.contains("id=\"v8-customization-v2-host\""));
    assert!(doc.contains("ext.context-meter"));
    assert!(doc.contains("ext.custom-home"));
}

#[test]
fn ios_live_render_shell_html_mounts_customization_v2_and_header_declares_ffi() {
    let base_url = CString::new("https://spaces.example.com").unwrap();
    let session = unsafe { aiagent_ios_create_session(base_url.as_ptr()) };
    assert!(!session.is_null());

    let payload = CString::new(
        serde_json::json!({
            "loadReferenceExtensions": true,
            "configRevision": 7
        })
        .to_string(),
    )
    .unwrap();
    let _ = unsafe {
        take_c_string(aiagent_ios_apply_customization_v2_json(
            session,
            payload.as_ptr(),
        ))
    };

    let shell_html = unsafe { take_c_string(aiagent_ios_render_shell_html(session)) };
    assert!(!shell_html.contains("id=\"rust-theme-v2-tokens\""));
    assert!(shell_html.contains("data-theme-v2-cssom="));
    assert!(shell_html.contains("ext.context-meter"));
    assert!(shell_html.contains("ext.custom-home"));

    let reason = CString::new("Header parity check").unwrap();
    let _ = unsafe { take_c_string(aiagent_ios_enter_safe_mode(session, reason.as_ptr())) };
    let safe_shell_html = unsafe { take_c_string(aiagent_ios_render_shell_html(session)) };
    assert!(safe_shell_html.contains("data-safe-mode=\"true\""));
    assert!(safe_shell_html.contains("id=\"v8-slots-suppressed\""));

    unsafe { aiagent_ios_destroy_session(session) };

    let header = include_str!("../include/client_app_ios.h");
    assert!(header.contains("aiagent_ios_apply_customization_v2_json"));
    assert!(header.contains("aiagent_ios_render_extensions_html"));
    assert!(header.contains("aiagent_ios_enter_safe_mode"));
}

#[test]
fn r10_04_ios_mounts_all_16_mobile_slot_anchors_and_hardens_swift_scheme_and_webview() {
    let session = IosSession::new("https://spaces.example.com").expect("valid iOS session");
    let v2_state = ios_reference_extensions_state();
    let doc = render_ios_shell_html_with_customization_v2(&session, &v2_state);

    for slot in ALL_16_STABLE_SLOTS {
        assert!(
            doc.contains(&format!("data-slot-anchor=\"{slot}\"")),
            "iOS shell HTML missing mounted mobile slot anchor: {slot}"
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
        assert!(doc.contains(anchor), "iOS shell missing anchor {anchor}");
    }

    let header = include_str!("../include/client_app_ios.h");
    assert!(header.contains("aiagent_ios_render_shell_css"));
    assert!(header.contains("aiagent_ios_render_shell_js"));

    let scheme_swift = include_str!("../../../ios/AiAgentSpaces/LocalSchemeHandler.swift");
    assert!(scheme_swift.contains("/app.css"));
    assert!(scheme_swift.contains("/app.js"));
    assert!(scheme_swift.contains("text/css"));
    assert!(scheme_swift.contains("application/javascript"));

    let webview_swift = include_str!("../../../ios/AiAgentSpaces/SpacesWebView.swift");
    for act in [
        "studio_v2_generate",
        "studio_v2_patch",
        "studio_v2_approve",
        "studio_v2_activate",
        "studio_v2_rollback",
        "extension_v2_toggle",
        "extension_v2_revoke",
        "sync_v2",
        "lkg_v2_promote",
        "capability_v2_execute",
    ] {
        assert!(
            webview_swift.contains(act),
            "SpacesWebView.swift missing allowlisted v2 action {act}"
        );
    }
}

#[test]
fn r10_04_ios_v2_actions_queue_real_urlsession_http_requests_and_reconcile_strictly_on_2xx() {
    use client_app_ios::ffi::{
        aiagent_ios_dispatch_json, aiagent_ios_poll_events_json,
        aiagent_ios_poll_transport_requests_json, aiagent_ios_submit_transport_response_json,
    };

    let base_url = CString::new("https://spaces.example.com").unwrap();
    let handle = unsafe { aiagent_ios_create_session(base_url.as_ptr()) };
    assert!(!handle.is_null());

    // Enter Safe Mode first
    let reason = CString::new("ios-crash-loop").unwrap();
    let _ = unsafe { take_c_string(aiagent_ios_enter_safe_mode(handle, reason.as_ptr())) };

    // Dispatch studio_v2_rollback: MUST queue POST /v1/ui/v2/recovery/rollback and NOT exit Safe Mode locally!
    let rb_cmd = CString::new(r#"{"type":"studio_v2_rollback"}"#).unwrap();
    let rb_disp = unsafe { take_c_string(aiagent_ios_dispatch_json(handle, rb_cmd.as_ptr())) };
    let rb_disp_json: serde_json::Value = serde_json::from_str(&rb_disp).unwrap();
    assert_eq!(rb_disp_json["ok"], true);

    let html_before = unsafe { take_c_string(aiagent_ios_render_extensions_html(handle)) };
    assert!(
        html_before.contains("data-safe-mode=\"true\""),
        "iOS studio_v2_rollback must NOT clear Safe Mode before real 2xx server response"
    );

    // Poll transport requests (the exact JSON consumed by IosTransportAdapter.swift URLSession)
    let polled_raw = unsafe { take_c_string(aiagent_ios_poll_transport_requests_json(handle)) };
    let polled: serde_json::Value = serde_json::from_str(&polled_raw).unwrap();
    let reqs = polled["requests"].as_array().expect("requests array");
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0]["method"], "POST");
    assert_eq!(
        reqs[0]["url"],
        "https://spaces.example.com/v1/ui/v2/rollback"
    );

    // Deliver 500 Internal Server Error -> MUST fail closed and keep safe_mode = true
    let fail_resp = CString::new(
        serde_json::json!({
            "request_id": reqs[0]["request_id"],
            "generation": reqs[0]["generation"],
            "session_epoch": reqs[0]["session_epoch"],
            "identity": reqs[0]["identity"],
            "status": 403,
            "headers": {},
            "body": r#"{"error":"boom"}"#,
            "network_error": null
        })
        .to_string(),
    )
    .unwrap();
    let _ = unsafe {
        take_c_string(aiagent_ios_submit_transport_response_json(
            handle,
            fail_resp.as_ptr(),
        ))
    };
    let _ = unsafe { take_c_string(aiagent_ios_poll_events_json(handle)) };
    let html_after_500 = unsafe { take_c_string(aiagent_ios_render_extensions_html(handle)) };
    assert!(
        html_after_500.contains("data-safe-mode=\"true\""),
        "HTTP 403 rollback response must fail closed and keep Safe Mode active"
    );

    // Now test all 10 /v1/ui/v2/* endpoints end-to-end with 200 OK reconciliation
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

    for (cmd_str, expected_method, expected_path, body_str) in ops {
        let cmd_c = CString::new(cmd_str).unwrap();
        let disp = unsafe { take_c_string(aiagent_ios_dispatch_json(handle, cmd_c.as_ptr())) };
        let disp_json: serde_json::Value = serde_json::from_str(&disp).unwrap();
        assert_eq!(
            disp_json["ok"], true,
            "dispatch failed: {cmd_str} -> {disp}"
        );

        let p_raw = unsafe { take_c_string(aiagent_ios_poll_transport_requests_json(handle)) };
        let p_json: serde_json::Value = serde_json::from_str(&p_raw).unwrap();
        let list = p_json["requests"].as_array().unwrap();
        assert_eq!(list.len(), 1, "expected 1 request for {cmd_str}");
        assert_eq!(list[0]["method"], expected_method);
        assert_eq!(
            list[0]["url"],
            format!("https://spaces.example.com{expected_path}")
        );

        let ok_resp = CString::new(
            serde_json::json!({
                "request_id": list[0]["request_id"],
                "generation": list[0]["generation"],
                "session_epoch": list[0]["session_epoch"],
                "identity": list[0]["identity"],
                "status": 200,
                "headers": {},
                "body": body_str,
                "network_error": null
            })
            .to_string(),
        )
        .unwrap();
        let _ = unsafe {
            take_c_string(aiagent_ios_submit_transport_response_json(
                handle,
                ok_resp.as_ptr(),
            ))
        };
        let ev_raw = unsafe { take_c_string(aiagent_ios_poll_events_json(handle)) };
        let ev_json: serde_json::Value = serde_json::from_str(&ev_raw).unwrap();
        assert!(
            ev_json.to_string().contains("customization_v2_reconciled"),
            "expected reconciliation event for {expected_path}: {ev_raw}"
        );
    }

    // After 200 OK rollback, Safe Mode is now cleared
    let html_after_200 = unsafe { take_c_string(aiagent_ios_render_extensions_html(handle)) };
    assert!(html_after_200.contains("data-safe-mode=\"false\""));

    unsafe { aiagent_ios_destroy_session(handle) };
}

#[test]
fn r10_remediation_ios_scheme_csp_and_canonical_v2_wire_contracts() {
    use client_app_ios::ffi::{
        aiagent_ios_dispatch_json, aiagent_ios_poll_events_json,
        aiagent_ios_poll_transport_requests_json, aiagent_ios_submit_transport_response_json,
    };

    // P2-3: LocalSchemeHandler.swift serves HTTPURLResponse with explicit Content-Security-Policy header
    let scheme_swift = include_str!("../../../ios/AiAgentSpaces/LocalSchemeHandler.swift");
    assert!(scheme_swift.contains("HTTPURLResponse("));
    assert!(scheme_swift.contains("Content-Security-Policy"));
    assert!(scheme_swift.contains("frame-ancestors 'none'"));

    let base_url = CString::new("https://spaces.example.com").unwrap();
    let handle = unsafe { aiagent_ios_create_session(base_url.as_ptr()) };
    assert!(!handle.is_null());

    // P0-3: Canonical nested {"release": {"releaseId", "artifactSha256", "permissions"}} reconciliation
    let gen_cmd =
        CString::new(r#"{"type":"studio_v2_generate","prompt":"Compact header"}"#).unwrap();
    let gen_disp: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, gen_cmd.as_ptr()))
    })
    .unwrap();
    assert_eq!(gen_disp["ok"], true);
    let polled: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_poll_transport_requests_json(handle))
    })
    .unwrap();
    let req = &polled["requests"][0];
    let ok_resp = CString::new(
        serde_json::json!({
            "request_id": req["request_id"],
            "generation": req["generation"],
            "session_epoch": req["session_epoch"],
            "identity": req["identity"],
            "status": 200,
            "headers": {},
            "body": serde_json::json!({
                "configRevision": 15,
                "revocationEpoch": 6,
                "release": {
                    "releaseId": "rel-ios-999",
                    "extensionId": "ext.context-meter",
                    "artifactSha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "permissions": ["ui.read", "chat.context"]
                }
            }).to_string(),
            "network_error": null
        })
        .to_string(),
    )
    .unwrap();
    let _ = unsafe {
        take_c_string(aiagent_ios_submit_transport_response_json(
            handle,
            ok_resp.as_ptr(),
        ))
    };
    let _ = unsafe { take_c_string(aiagent_ios_poll_events_json(handle)) };

    // P1-2: studio_v2_approve accepts release_id alias and forwards reconciled artifactSha256 + permissions
    let appr_cmd =
        CString::new(r#"{"type":"studio_v2_approve","release_id":"rel-ios-999"}"#).unwrap();
    let appr_disp: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, appr_cmd.as_ptr()))
    })
    .unwrap();
    assert_eq!(appr_disp["ok"], true);
    let polled: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_poll_transport_requests_json(handle))
    })
    .unwrap();
    let req = &polled["requests"][0];
    assert_eq!(
        req["url"],
        "https://spaces.example.com/v1/ui/v2/releases/rel-ios-999/approve"
    );
    let appr_body: serde_json::Value = serde_json::from_str(req["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        appr_body["expectedArtifactSha256"],
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
    assert_eq!(
        appr_body["approvedCapabilities"],
        serde_json::json!(["ui.read", "chat.context"])
    );

    // P1-2: lkg_v2_promote succeeds without release_id
    let lkg_cmd = CString::new(r#"{"type":"lkg_v2_promote"}"#).unwrap();
    let lkg_disp: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, lkg_cmd.as_ptr()))
    })
    .unwrap();
    assert_eq!(lkg_disp["ok"], true);
    let polled: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_poll_transport_requests_json(handle))
    })
    .unwrap();
    let req = &polled["requests"][0];
    assert_eq!(
        req["url"],
        "https://spaces.example.com/v1/ui/v2/lkg/promote"
    );
    let lkg_body: serde_json::Value = serde_json::from_str(req["body"].as_str().unwrap()).unwrap();
    assert_eq!(lkg_body["expectedConfigRevision"], 15);

    // P0-4: Missing active_release_id returns clear error
    let bad_toggle_cmd = CString::new(
        r#"{"type":"extension_v2_toggle","extension_id":"ext.unknown","enabled":true}"#,
    )
    .unwrap();
    let bad_toggle: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, bad_toggle_cmd.as_ptr()))
    })
    .unwrap();
    assert_eq!(bad_toggle["ok"], false);
    assert!(
        bad_toggle["error"]
            .as_str()
            .unwrap()
            .contains("extension_active_release_id_missing")
    );

    // Load reference extensions and verify toggle(enabled=true) + P0-2 canonical capability execute
    let load_payload = CString::new(r#"{"loadReferenceExtensions":true}"#).unwrap();
    let _ = unsafe {
        take_c_string(aiagent_ios_apply_customization_v2_json(
            handle,
            load_payload.as_ptr(),
        ))
    };

    let toggle_on_cmd = CString::new(
        r#"{"type":"extension_v2_toggle","extension_id":"ext.cost-tracker","enabled":true}"#,
    )
    .unwrap();
    let toggle_on: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, toggle_on_cmd.as_ptr()))
    })
    .unwrap();
    assert_eq!(toggle_on["ok"], true);
    let polled: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_poll_transport_requests_json(handle))
    })
    .unwrap();
    let req = &polled["requests"][0];
    assert_eq!(
        req["url"],
        "https://spaces.example.com/v1/ui/v2/releases/rel-ext-cost-tracker/activate"
    );
    let toggle_body: serde_json::Value =
        serde_json::from_str(req["body"].as_str().unwrap()).unwrap();
    assert!(
        !toggle_body["expectedArtifactSha256"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );

    // R11-01: Canonical POST /v1/ui/v2/capabilities/execute without hardcoded userConfirmed bypass
    let cap_cmd = CString::new(
        r#"{"type":"capability_v2_execute","extension_id":"ext.context-meter","capability":"context.usage.read","payload_json":"{\"limit\":3}"}"#,
    )
    .unwrap();
    let cap_disp: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, cap_cmd.as_ptr()))
    })
    .unwrap();
    assert_eq!(cap_disp["ok"], true);
    let polled: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_poll_transport_requests_json(handle))
    })
    .unwrap();
    let req = &polled["requests"][0];
    assert_eq!(
        req["url"],
        "https://spaces.example.com/v1/ui/v2/capabilities/execute"
    );
    let cap_body: serde_json::Value = serde_json::from_str(req["body"].as_str().unwrap()).unwrap();
    assert_eq!(cap_body["extensionId"], "ext.context-meter");
    assert_eq!(cap_body["capabilityId"], "context.usage.read");
    assert!(!cap_body["releaseSha256"].as_str().unwrap_or("").is_empty());
    assert_eq!(cap_body["revocationEpoch"], 6);
    assert_eq!(cap_body["payload"]["limit"], 3);
    assert!(cap_body.get("userConfirmed").is_none());
    assert!(cap_body.get("confirmationToken").is_none());
    assert!(
        cap_body["idempotencyKey"]
            .as_str()
            .unwrap_or("")
            .starts_with("ios-cap-")
    );

    // R11-01: HTTP 409 USER_CONFIRMATION_REQUIRED -> Trusted Shell confirm -> retry with confirmationToken
    let challenge_json = serde_json::json!({
        "error": "USER_CONFIRMATION_REQUIRED",
        "confirmationChallenge": {
            "challengeId": "chg-ios-1",
            "extensionId": "ext.context-meter",
            "capabilityId": "chat.context.compact",
            "releaseId": "rel-ios-1",
            "artifactSha256": "a".repeat(64),
            "payloadSha256": "b".repeat(64),
            "configRevision": 14,
            "revocationEpoch": 6,
            "expiresAt": "2026-12-09T20:00:00Z",
            "summary": "Compact active conversation context"
        }
    })
    .to_string();
    let resp_409 = serde_json::json!({
        "request_id": req["request_id"],
        "generation": req["generation"],
        "session_epoch": req["session_epoch"],
        "identity": req["identity"],
        "status": 409,
        "headers": {},
        "body": challenge_json,
        "network_error": serde_json::Value::Null
    })
    .to_string();
    let resp_409_c = CString::new(resp_409).unwrap();
    let _ = unsafe {
        take_c_string(aiagent_ios_submit_transport_response_json(
            handle,
            resp_409_c.as_ptr(),
        ))
    };
    let _ = unsafe { take_c_string(aiagent_ios_poll_events_json(handle)) };
    let ext_html = unsafe { take_c_string(aiagent_ios_render_extensions_html(handle)) };
    assert!(ext_html.contains("data-capability-confirm-modal=\"true\""));
    assert!(ext_html.contains("chg-ios-1"));

    // User clicks Confirm in Trusted Shell modal
    let confirm_cmd =
        CString::new(r#"{"type":"confirm_capability_v2","challenge_id":"chg-ios-1"}"#).unwrap();
    let confirm_disp: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, confirm_cmd.as_ptr()))
    })
    .unwrap();
    assert_eq!(confirm_disp["ok"], true);
    let polled_confirm: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_poll_transport_requests_json(handle))
    })
    .unwrap();
    let confirm_req = &polled_confirm["requests"][0];
    assert_eq!(
        confirm_req["url"],
        "https://spaces.example.com/v1/ui/v2/capabilities/confirm"
    );

    // Server issues single-use confirmationToken -> Rust auto-retries execute with confirmationToken
    let confirm_ok_resp = serde_json::json!({
        "request_id": confirm_req["request_id"],
        "generation": confirm_req["generation"],
        "session_epoch": confirm_req["session_epoch"],
        "identity": confirm_req["identity"],
        "status": 200,
        "headers": {},
        "body": serde_json::json!({
            "confirmationToken": "tok-ios-777",
            "challengeId": "chg-ios-1",
            "expiresAt": "2026-12-09T20:05:00Z"
        }).to_string(),
        "network_error": serde_json::Value::Null
    })
    .to_string();
    let confirm_ok_c = CString::new(confirm_ok_resp).unwrap();
    let _ = unsafe {
        take_c_string(aiagent_ios_submit_transport_response_json(
            handle,
            confirm_ok_c.as_ptr(),
        ))
    };
    let _ = unsafe { take_c_string(aiagent_ios_poll_events_json(handle)) };
    let polled_retry: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_poll_transport_requests_json(handle))
    })
    .unwrap();
    let retry_req = &polled_retry["requests"][0];
    assert_eq!(
        retry_req["url"],
        "https://spaces.example.com/v1/ui/v2/capabilities/execute"
    );
    let retry_body: serde_json::Value =
        serde_json::from_str(retry_req["body"].as_str().unwrap()).unwrap();
    assert_eq!(retry_body["confirmationToken"], "tok-ios-777");
    assert!(retry_body.get("userConfirmed").is_none());

    // R11-02: Local UI action (chat.composer.insert) updates composer draft locally without HTTP
    let local_cmd = CString::new(
        r#"{"type":"capability_v2_execute","extension_id":"ext.prompt-snippets","capability":"chat.composer.insert","payload_json":"{\"text\":\"Draft summary\"}"}"#,
    )
    .unwrap();
    let local_disp: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, local_cmd.as_ptr()))
    })
    .unwrap();
    assert_eq!(local_disp["ok"], true);
    let polled_empty: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_poll_transport_requests_json(handle))
    })
    .unwrap();
    assert!(
        polled_empty["requests"].as_array().unwrap().is_empty(),
        "local UI action must not queue server HTTP"
    );

    // R11-04: Watchdog telemetry C-FFI excludes background frames and quarantines foreground overload
    let ext_id_c = CString::new("ext.context-meter").unwrap();
    let bg_tel: serde_json::Value = serde_json::from_str(&unsafe {
        take_c_string(client_app_ios::aiagent_ios_record_render_telemetry(
            handle,
            ext_id_c.as_ptr(),
            120.0,
            true,
            false,
            false,
            1000,
        ))
    })
    .unwrap();
    assert_eq!(bg_tel["ok"], true);
    assert_eq!(bg_tel["quarantined"], false);
    assert_eq!(bg_tel["safeMode"], false);

    let mut quarantined = false;
    for step in 0..8u64 {
        let fg_tel: serde_json::Value = serde_json::from_str(&unsafe {
            take_c_string(client_app_ios::aiagent_ios_record_render_telemetry(
                handle,
                ext_id_c.as_ptr(),
                95.0,
                false,
                false,
                false,
                2000 + step * 200,
            ))
        })
        .unwrap();
        assert_eq!(fg_tel["safeMode"], false);
        if fg_tel["quarantined"] == true {
            quarantined = true;
            break;
        }
    }
    assert!(
        quarantined,
        "foreground overload must quarantine single extension"
    );

    unsafe { aiagent_ios_destroy_session(handle) };
}

#[test]
fn r12_ios_consent_guard_declarative_forms_stable_op_id_and_multi_ext_watchdog() {
    use client_app_ios::shell_html::render_ios_shell_js;
    use client_app_ios::{
        IosAction, IosSession, aiagent_ios_create_session, aiagent_ios_destroy_session,
        aiagent_ios_free_string, aiagent_ios_record_render_phase_telemetry,
    };
    use std::ffi::{CStr, CString};

    let js = render_ios_shell_js();
    assert!(js.contains("set_declarative_form_input_v2"));
    assert!(js.contains("data-v2-surface-id"));
    assert!(js.contains("data-v2-node-id"));
    assert!(js.contains("data-v2-action-id"));
    assert!(js.contains("data-v2-message-id"));

    let mut session = IosSession::new("https://spaces.example.com").unwrap();
    let r_set = session.dispatch_json(
        &serde_json::to_string(&IosAction::SetDeclarativeFormInputV2 {
            surface_id: "surf-translate".to_owned(),
            extension_id: "ext.message-translator".to_owned(),
            node_id: "lang_select".to_owned(),
            field_name: "targetLang".to_owned(),
            action_id: Some("translate_btn".to_owned()),
            message_id: Some("msg-1".to_owned()),
            value_json: "\"ja\"".to_owned(),
        })
        .unwrap(),
    );
    assert!(r_set.ok);

    let r_exec = session.dispatch_json(
        &serde_json::to_string(&IosAction::CapabilityV2Execute {
            extension_id: "ext.message-translator".to_owned(),
            capability: "chat.message.translate".to_owned(),
            payload_json:
                r#"{"surfaceId":"surf-translate","actionId":"translate_btn","messageText":"Hi"}"#
                    .to_owned(),
            message_id: Some("msg-1".to_owned()),
        })
        .unwrap(),
    );
    assert!(r_exec.ok);
    let poll1 = session.poll_transport_requests();
    let req1 = poll1.requests.last().expect("queued execute");
    let body1: serde_json::Value = serde_json::from_str(req1.body.as_deref().unwrap()).unwrap();
    assert_eq!(body1["payload"]["targetLang"], "ja");
    let initial_op_id = body1["idempotencyKey"].as_str().unwrap().to_owned();
    assert!(initial_op_id.starts_with("ios-cap-op-"));
    assert_eq!(
        req1.headers.get("Idempotency-Key").map(String::as_str),
        Some(initial_op_id.as_str()),
        "initial capability execute must emit HTTP Idempotency-Key header"
    );

    let ch_body = serde_json::json!({
        "error": "USER_CONFIRMATION_REQUIRED",
        "confirmationChallenge": {
            "challengeId": "chg-ios-r12-1",
            "extensionId": "ext.message-translator",
            "capabilityId": "chat.message.translate",
            "artifactSha256": "a".repeat(64),
            "payloadSha256": "b".repeat(64),
            "expiresAt": "2026-12-09T23:00:00Z",
            "summary": "Translate message",
            "operationId": initial_op_id,
            "confirmationPreview": {
                "actionTitle": "Translate Message",
                "summary": "Translates msg-1 to Japanese",
                "target": "msg-1",
                "destination": "Translation API",
                "sideEffects": ["Sends message text"],
                "riskLevel": "low"
            }
        }
    });
    let _ = session.submit_transport_response(IosTransportResponse {
        identity: Some(req1.identity.clone()),
        generation: req1.generation,
        session_epoch: Some(req1.session_epoch),
        request_id: req1.request_id.clone(),
        status: 409,
        headers: Default::default(),
        body: Some(ch_body.to_string()),
        error: None,
    });
    let _ = session.poll_events();
    assert!(session.customization_v2.pending_confirmation.is_some());

    let c1 = session.dispatch_json(
        &serde_json::to_string(&IosAction::ConfirmCapabilityV2 {
            challenge_id: "chg-ios-r12-1".to_owned(),
        })
        .unwrap(),
    );
    assert!(c1.ok);
    let c2 = session.dispatch_json(
        &serde_json::to_string(&IosAction::ConfirmCapabilityV2 {
            challenge_id: "chg-ios-r12-1".to_owned(),
        })
        .unwrap(),
    );
    assert!(!c2.ok, "double-confirm must be rejected");

    let poll_c = session.poll_transport_requests();
    let req_c = poll_c.requests.last().expect("queued confirm");
    assert_eq!(
        req_c.headers.get("Idempotency-Key").map(String::as_str),
        Some(initial_op_id.as_str()),
        "capability confirm must emit HTTP Idempotency-Key header"
    );
    let _ = session.submit_transport_response(IosTransportResponse {
        identity: Some(req_c.identity.clone()),
        generation: req_c.generation,
        session_epoch: Some(req_c.session_epoch),
        request_id: req_c.request_id.clone(),
        status: 200,
        headers: Default::default(),
        body: Some(
            serde_json::json!({
                "confirmationToken": "tok-ios-single-use",
                "operationId": initial_op_id
            })
            .to_string(),
        ),
        error: None,
    });
    let _ = session.poll_events();

    let poll_retry = session.poll_transport_requests();
    let req_retry = poll_retry.requests.last().expect("queued retry execute");
    let retry_body: serde_json::Value =
        serde_json::from_str(req_retry.body.as_deref().unwrap()).unwrap();
    assert_eq!(retry_body["idempotencyKey"], initial_op_id);
    assert_eq!(
        req_retry.headers.get("Idempotency-Key").map(String::as_str),
        Some(initial_op_id.as_str()),
        "confirmed capability retry must preserve HTTP Idempotency-Key header"
    );
    assert_eq!(retry_body["confirmationToken"], "tok-ios-single-use");

    let r_rcpt = session.dispatch_json(
        &serde_json::to_string(&IosAction::FetchCapabilityReceiptV2 {
            operation_key: initial_op_id.clone(),
            extension_id: "ext.ios-cap".to_owned(),
        })
        .unwrap(),
    );
    assert!(r_rcpt.ok);
    let poll_rcpt = session.poll_transport_requests();
    let req_rcpt = poll_rcpt.requests.last().expect("queued receipt");
    assert_eq!(req_rcpt.method, "GET");
    assert!(req_rcpt.url.ends_with(&format!(
        "/v1/idempotency/receipts/{initial_op_id}?operationName=ui.v2.capability&extensionId=ext.ios-cap"
    )));
    // Mismatched authoritativeProof=false MUST fail closed on delivery.
    let _ = session.submit_transport_response(IosTransportResponse {
        identity: Some(req_rcpt.identity.clone()),
        generation: req_rcpt.generation,
        session_epoch: Some(req_rcpt.session_epoch),
        request_id: req_rcpt.request_id.clone(),
        status: 200,
        headers: Default::default(),
        body: Some(
            serde_json::json!({
                "status": "COMMITTED",
                "outcomeClassification": "COMMITTED_SUCCESS",
                "operationName": "ui.v2.capability",
                "operationKey": initial_op_id,
                "extensionId": "ext.ios-cap",
                "authoritativeProof": false
            })
            .to_string(),
        ),
        error: None,
    });
    let _ = session.poll_events();
    assert!(
        session
            .customization_v2
            .studio
            .status_message
            .contains("rejected (fail-closed)"),
        "authoritativeProof=false receipt must be rejected fail-closed, got: {}",
        session.customization_v2.studio.status_message
    );

    // Valid receipt with authoritativeProof=true & matching extensionId settles cleanly.
    let r_rcpt2 = session.dispatch_json(
        &serde_json::to_string(&IosAction::FetchCapabilityReceiptV2 {
            operation_key: initial_op_id.clone(),
            extension_id: "ext.ios-cap".to_owned(),
        })
        .unwrap(),
    );
    assert!(r_rcpt2.ok);
    let poll_rcpt2 = session.poll_transport_requests();
    let req_rcpt2 = poll_rcpt2.requests.last().expect("queued receipt 2");
    let _ = session.submit_transport_response(IosTransportResponse {
        identity: Some(req_rcpt2.identity.clone()),
        generation: req_rcpt2.generation,
        session_epoch: Some(req_rcpt2.session_epoch),
        request_id: req_rcpt2.request_id.clone(),
        status: 200,
        headers: Default::default(),
        body: Some(
            serde_json::json!({
                "status": "COMMITTED",
                "outcomeClassification": "COMMITTED_SUCCESS",
                "operationName": "ui.v2.capability",
                "operationKey": initial_op_id,
                "extensionId": "ext.ios-cap",
                "httpStatus": 200,
                "authoritativeProof": true
            })
            .to_string(),
        ),
        error: None,
    });
    let _ = session.poll_events();
    assert!(
        session
            .customization_v2
            .studio
            .status_message
            .contains("COMMITTED_SUCCESS"),
        "verified receipt must settle as COMMITTED_SUCCESS, got: {}",
        session.customization_v2.studio.status_message
    );

    let origin = CString::new("https://spaces.example.com").unwrap();
    let ptr = unsafe { aiagent_ios_create_session(origin.as_ptr()) };
    assert!(!ptr.is_null());
    let heavy = CString::new("ext.heavy").unwrap();
    let healthy = CString::new("ext.healthy").unwrap();
    for step in 0..8u64 {
        let ts = 2000 + step * 250;
        let p1 = unsafe {
            aiagent_ios_record_render_phase_telemetry(
                ptr,
                heavy.as_ptr(),
                95.0,
                4.0,
                105.0,
                false,
                false,
                false,
                ts,
            )
        };
        unsafe { aiagent_ios_free_string(p1) };
        let p2 = unsafe {
            aiagent_ios_record_render_phase_telemetry(
                ptr,
                healthy.as_ptr(),
                1.0,
                0.2,
                105.0,
                false,
                false,
                false,
                ts,
            )
        };
        unsafe { aiagent_ios_free_string(p2) };
    }
    let heavy_out_ptr = unsafe {
        aiagent_ios_record_render_phase_telemetry(
            ptr,
            heavy.as_ptr(),
            95.0,
            4.0,
            105.0,
            false,
            false,
            false,
            6000,
        )
    };
    let heavy_json: serde_json::Value =
        serde_json::from_str(unsafe { CStr::from_ptr(heavy_out_ptr) }.to_str().unwrap()).unwrap();
    unsafe { aiagent_ios_free_string(heavy_out_ptr) };

    let healthy_out_ptr = unsafe {
        aiagent_ios_record_render_phase_telemetry(
            ptr,
            healthy.as_ptr(),
            1.0,
            0.2,
            105.0,
            false,
            false,
            false,
            6000,
        )
    };
    let healthy_json: serde_json::Value =
        serde_json::from_str(unsafe { CStr::from_ptr(healthy_out_ptr) }.to_str().unwrap()).unwrap();
    unsafe { aiagent_ios_free_string(healthy_out_ptr) };

    assert_eq!(heavy_json["extensionId"], "ext.heavy");
    assert!(heavy_json["safeMode"].is_boolean());
    assert!(heavy_json.get("extension_id").is_none());
    assert!(heavy_json.get("safe_mode").is_none());
    assert_eq!(heavy_json["quarantined"], true);
    assert_eq!(healthy_json["extensionId"], "ext.healthy");
    assert_eq!(healthy_json["quarantined"], false);
    unsafe { aiagent_ios_destroy_session(ptr) };
}

#[test]
fn r12_ios_receipt_validation_and_logout_purges_capability_state() {
    use client_app_ios::IosAction;
    let mut session = IosSession::new("https://spaces.example.com").unwrap();

    // P2-1 & R12-Final: FetchCapabilityReceiptV2 must fail closed on bad keys OR missing/bad extension_id.
    for (bad_key, bad_ext) in [
        ("", "ext.ios-demo"),
        ("   ", "ext.ios-demo"),
        ("../other?x=1", "ext.ios-demo"),
        ("op/../../admin", "ext.ios-demo"),
        ("op?foo=1", "ext.ios-demo"),
        ("op#frag", "ext.ios-demo"),
        ("idem-v2c-ios-1", ""),
        ("idem-v2c-ios-1", "   "),
        ("idem-v2c-ios-1", "ext?bad=1"),
    ] {
        let resp = session.dispatch_json(
            &serde_json::to_string(&IosAction::FetchCapabilityReceiptV2 {
                operation_key: bad_key.to_owned(),
                extension_id: bad_ext.to_owned(),
            })
            .unwrap(),
        );
        assert!(
            !resp.ok,
            "bad receipt pair ('{bad_key}', '{bad_ext}') must be rejected"
        );
    }
    let poll_bad = session.poll_transport_requests();
    assert!(
        poll_bad.requests.is_empty(),
        "rejected receipt keys must not enqueue transport requests"
    );

    // P2-3: LogoutAndPurge must clear residual last_capability_request / last_capability_operation_id.
    let exec_resp = session.dispatch_json(
        &serde_json::to_string(&IosAction::CapabilityV2Execute {
            extension_id: "ext.logout-test".to_owned(),
            capability: "chat.message.translate".to_owned(),
            payload_json: r#"{"messageText":"Confidential"}"#.to_owned(),
            message_id: Some("msg-secret".to_owned()),
        })
        .unwrap(),
    );
    assert!(exec_resp.ok);
    let poll_exec = session.poll_transport_requests();
    let req_exec = poll_exec.requests.last().expect("queued execute");
    let body_exec: serde_json::Value =
        serde_json::from_str(req_exec.body.as_deref().unwrap()).unwrap();
    let prev_op_id = body_exec["idempotencyKey"].as_str().unwrap().to_owned();
    assert_eq!(
        req_exec.headers.get("Idempotency-Key").map(String::as_str),
        Some(prev_op_id.as_str())
    );

    let logout_resp = session.dispatch_json(
        &serde_json::to_string(&IosAction::LogoutAndPurge {
            reason: Some("test_logout".to_owned()),
        })
        .unwrap(),
    );
    assert!(logout_resp.ok);
    assert!(session.customization_v2.pending_confirmation.is_none());

    // Submitting a stale 409 challenge from before logout must be ignored and must not resurrect state.
    let stale_ch = serde_json::json!({
        "error": "USER_CONFIRMATION_REQUIRED",
        "confirmationChallenge": {
            "challengeId": "chg-stale-after-logout",
            "extensionId": "ext.logout-test",
            "capabilityId": "chat.message.translate",
            "artifactSha256": "a".repeat(64),
            "payloadSha256": "b".repeat(64),
            "expiresAt": "2026-12-10T23:00:00Z",
            "summary": "Stale challenge"
        }
    });
    let _ = session.submit_transport_response(IosTransportResponse {
        identity: Some(req_exec.identity.clone()),
        generation: req_exec.generation,
        session_epoch: Some(req_exec.session_epoch),
        request_id: req_exec.request_id.clone(),
        status: 409,
        headers: Default::default(),
        body: Some(stale_ch.to_string()),
        error: None,
    });
    let _ = session.poll_events();
    assert!(
        session.customization_v2.pending_confirmation.is_none(),
        "stale challenge after LogoutAndPurge must not populate pending_confirmation"
    );
}

#[test]
fn wave5_audit_c_p0_01_and_p0_02_ios_all_v2_actions_allowlisted_dispatched_and_reconciled() {
    use client_app_ios::session::IosAction;
    // 1. Verify all 11 C-P0-01 + 7 C-P0-02 actions are present in SpacesWebView.swift allowlist
    let swift_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../ios/AiAgentSpaces/SpacesWebView.swift");
    let swift_src = std::fs::read_to_string(&swift_path).expect("read SpacesWebView.swift");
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
            swift_src.contains(&format!(r#""{act}""#)),
            "SpacesWebView.swift missing allowlisted action: {act}"
        );
    }

    // 2. Boot an authenticated iOS session and dispatch every action through IosSession
    let mut session = IosSession::new("https://spaces.example.test").expect("valid iOS session");
    session.customization_v2.extensions.push(
        client_mobile_shell::customization_v2::MobileExtensionManagerEntry {
            extension_id: "ext.quick-prompts".to_owned(),
            display_name: "Quick Prompts".to_owned(),
            version: "1.0.0".to_owned(),
            enabled: true,
            quarantined: false,
            slots: vec![],
            capabilities: vec![],
            active_release_id: Some("rel-qp-1".to_owned()),
            artifact_sha256: Some("deadbeef".to_owned()),
        },
    );

    let actions: Vec<(IosAction, &str, &str, serde_json::Value)> = vec![
        (
            IosAction::MarketplaceV2List { visibility: None },
            "GET",
            "/v1/ui/v2/marketplace/packages",
            serde_json::json!({
                "packages": [{
                    "packageId": "pkg-quick-1",
                    "extensionId": "ext.quick-prompts",
                    "displayName": "Quick Prompts",
                    "version": "1.0.0",
                    "tier": 1,
                    "publisher": "workspace",
                    "signed": true,
                    "installed": false,
                    "releaseId": "rel-qp-1"
                }]
            }),
        ),
        (
            IosAction::MarketplaceV2Search {
                query: "Quick".to_owned(),
            },
            "GET",
            "/v1/ui/v2/marketplace/packages",
            serde_json::json!({
                "packages": [{
                    "packageId": "pkg-quick-1",
                    "extensionId": "ext.quick-prompts",
                    "displayName": "Quick Prompts",
                    "version": "1.0.0",
                    "tier": 1,
                    "publisher": "workspace",
                    "signed": true,
                    "installed": false,
                    "releaseId": "rel-qp-1"
                }]
            }),
        ),
        (
            IosAction::MarketplaceV2Install {
                package_id: "pkg-quick-1".to_owned(),
            },
            "POST",
            "/v1/ui/v2/marketplace/packages/pkg-quick-1/install",
            serde_json::json!({"packageId": "pkg-quick-1", "extensionId": "ext.quick-prompts"}),
        ),
        (
            IosAction::ExtensionV2Quarantine {
                extension_id: "ext.quick-prompts".to_owned(),
                reason: Some("audit".to_owned()),
            },
            "POST",
            "/v1/ui/v2/extensions/ext.quick-prompts/quarantine",
            serde_json::json!({"extensionId": "ext.quick-prompts"}),
        ),
        (
            IosAction::ExtensionV2Recover {
                extension_id: "ext.quick-prompts".to_owned(),
            },
            "POST",
            "/v1/ui/v2/releases/rel-qp-1/activate",
            serde_json::json!({"extensionId": "ext.quick-prompts"}),
        ),
        (
            IosAction::ReleaseV2Export {
                release_id: "rel-qp-1".to_owned(),
            },
            "GET",
            "/v1/ui/v2/releases/rel-qp-1/export",
            serde_json::json!({"extensionId": "ext.quick-prompts", "version": "1.0.0"}),
        ),
        (
            IosAction::ReleaseV2Import {
                bundle_json: "{}".to_owned(),
            },
            "POST",
            "/v1/ui/v2/releases/import",
            serde_json::json!({"release": {"releaseId": "rel-imported-ios", "artifactSha256": "cafe1234"}}),
        ),
        (
            IosAction::KvV2List {
                extension_id: "ext.quick-prompts".to_owned(),
            },
            "GET",
            "/v1/ui/v2/kv/ext.quick-prompts",
            serde_json::json!({"extensionId": "ext.quick-prompts", "entries": [{"storageKey": "k1", "value": "v1"}]}),
        ),
        (
            IosAction::KvV2Put {
                extension_id: "ext.quick-prompts".to_owned(),
                key: "k1".to_owned(),
                value_json: "\"v2\"".to_owned(),
            },
            "PUT",
            "/v1/ui/v2/kv/ext.quick-prompts/k1",
            serde_json::json!({"extensionId": "ext.quick-prompts", "key": "k1"}),
        ),
        (
            IosAction::KvV2Delete {
                extension_id: "ext.quick-prompts".to_owned(),
                key: "k1".to_owned(),
            },
            "DELETE",
            "/v1/ui/v2/kv/ext.quick-prompts/k1",
            serde_json::json!({"extensionId": "ext.quick-prompts", "key": "k1"}),
        ),
        (
            IosAction::KvV2Purge {
                extension_id: "ext.quick-prompts".to_owned(),
            },
            "GET",
            "/v1/ui/v2/kv/ext.quick-prompts",
            serde_json::json!({"extensionId": "ext.quick-prompts"}),
        ),
        (
            IosAction::ComposeV2Preview {
                release_ids: vec!["rel-qp-1".to_owned()],
            },
            "POST",
            "/v1/ui/v2/compose/preview",
            serde_json::json!({"hasBlocked": false}),
        ),
        (
            IosAction::MarketplaceV2Publish {
                release_id: "rel-qp-1".to_owned(),
                visibility: None,
                license: None,
            },
            "POST",
            "/v1/ui/v2/marketplace/publish",
            serde_json::json!({"id": "pkg-pub-1"}),
        ),
        (
            IosAction::CapabilityV2Reconcile {
                extension_id: "ext.quick-prompts".to_owned(),
                operation_id: Some("op-1".to_owned()),
            },
            "POST",
            "/v1/ui/v2/capabilities/reconcile",
            serde_json::json!({"reconciled": true}),
        ),
        (
            IosAction::ReferenceV2List,
            "GET",
            "/v1/ui/v2/reference-extensions",
            serde_json::json!({"extensions": []}),
        ),
        (
            IosAction::ReleaseV2List { extension_id: None },
            "GET",
            "/v1/ui/v2/releases",
            serde_json::json!({"releases": []}),
        ),
        (
            IosAction::ReleaseV2Create {
                payload_json: "{}".to_owned(),
            },
            "POST",
            "/v1/ui/v2/releases",
            serde_json::json!({"release": {"releaseId": "rel-new-1"}}),
        ),
        (
            IosAction::ExtensionV2Uninstall {
                extension_id: "ext.quick-prompts".to_owned(),
                purge_storage: Some(true),
                force: Some(false),
            },
            "POST",
            "/v1/ui/v2/extensions/ext.quick-prompts/uninstall",
            serde_json::json!({"uninstalled": "ext.quick-prompts", "revocationEpoch": 7}),
        ),
    ];

    for (action, expected_method, expected_path, resp_json) in actions {
        let disp = session.dispatch_json(&serde_json::to_string(&action).unwrap());
        assert!(
            disp.ok,
            "iOS dispatch failed for {expected_path}: {:?}",
            disp.error
        );
        let reqs = session.poll_transport_requests();
        let req = reqs
            .requests
            .iter()
            .find(|r| r.method == expected_method && r.url.contains(expected_path))
            .unwrap_or_else(|| {
                panic!(
                    "expected iOS transport request {expected_method} {expected_path}, got: {:?}",
                    reqs.requests
                        .iter()
                        .map(|r| (&r.method, &r.url))
                        .collect::<Vec<_>>()
                )
            });
        let _ = session.submit_transport_response(IosTransportResponse {
            identity: Some(req.identity.clone()),
            generation: req.generation,
            session_epoch: Some(req.session_epoch),
            request_id: req.request_id.clone(),
            status: 200,
            headers: Default::default(),
            body: Some(resp_json.to_string()),
            error: None,
        });
        let _ = session.poll_events();
    }

    assert_eq!(session.customization_v2.revocation_epoch, 7);
    assert!(session.customization_v2.extensions.is_empty());
    assert!(session.customization_v2.extension_kv_entries.is_empty());
    assert_eq!(session.customization_v2.marketplace_packages.len(), 1);
    assert!(!session.customization_v2.marketplace_packages[0].installed);
}
