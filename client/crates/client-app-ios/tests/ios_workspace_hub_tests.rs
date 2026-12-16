use client_app_ios::{
    IosDispatchResponse, IosPollEventsResponse, aiagent_ios_create_session,
    aiagent_ios_destroy_session, aiagent_ios_dispatch_json, aiagent_ios_free_string,
    aiagent_ios_poll_dom_patch_json, aiagent_ios_poll_events_json,
    aiagent_ios_poll_transport_requests_json, aiagent_ios_render_shell_css,
    aiagent_ios_submit_transport_response_json, aiagent_ios_verify_session,
};
use std::ffi::{CStr, CString};

unsafe fn take_c_string(ptr: *mut std::ffi::c_char) -> String {
    assert!(!ptr.is_null(), "expected non-null C string from FFI");
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI string must be valid UTF-8")
        .to_owned();
    unsafe { aiagent_ios_free_string(ptr) };
    s
}

#[test]
fn b_aud_03_ios_ffi_workspace_hub_select_section_dom_patch_dispatch_http_and_state_update() {
    let url = CString::new("https://spaces.aiagent.example").unwrap();
    let handle = unsafe { aiagent_ios_create_session(url.as_ptr()) };
    assert!(!handle.is_null());

    // 1. Verify CSS contains B-AUD-08 Workspace Hub responsive / tap-target rules
    let css = unsafe { take_c_string(aiagent_ios_render_shell_css(handle)) };
    assert!(css.contains(".v8-workspace-hub-parity"));
    assert!(css.contains(".v8-hub-tablist"));
    assert!(css.contains(".v8-hub-constraint-banner"));
    assert!(css.contains(":focus-visible"));

    // 2. Authenticate session via FFI transport queue
    let bearer = CString::new("ios-test-token").unwrap();
    let verify_raw = unsafe {
        take_c_string(aiagent_ios_verify_session(
            handle,
            bearer.as_ptr(),
            std::ptr::null(),
        ))
    };
    let verify_val: serde_json::Value = serde_json::from_str(&verify_raw).unwrap();
    assert_eq!(verify_val["ok"], true);

    let reqs_raw = unsafe { take_c_string(aiagent_ios_poll_transport_requests_json(handle)) };
    let reqs: serde_json::Value = serde_json::from_str(&reqs_raw).unwrap();
    let auth_req = reqs["requests"]
        .as_array()
        .unwrap()
        .first()
        .expect("auth request queued");
    let auth_resp_json = serde_json::json!({
        "request_id": auth_req["request_id"],
        "generation": auth_req["generation"],
        "session_epoch": auth_req["session_epoch"],
        "identity": auth_req["identity"],
        "status": 200,
        "headers": {},
        "body": r#"{"authenticated":true,"authMode":"bearer","tenantId":"t-1","userId":"ios-op","workspaceId":"ws-1","csrfToken":"csrf-1","revocationEpoch":1}"#,
        "error": null
    })
    .to_string();
    let auth_resp_c = CString::new(auth_resp_json).unwrap();
    let _ = unsafe {
        take_c_string(aiagent_ios_submit_transport_response_json(
            handle,
            auth_resp_c.as_ptr(),
        ))
    };
    let _ = unsafe { take_c_string(aiagent_ios_poll_events_json(handle)) };

    // Drain initial DOM patch baseline
    let _ = unsafe { take_c_string(aiagent_ios_poll_dom_patch_json(handle)) };

    // 3. Dispatch workspace_hub_select_section -> integrations + locale -> en
    let sel_cmd =
        CString::new(r#"{"type":"workspace_hub_select_section","section":"integrations"}"#)
            .unwrap();
    let sel_resp: IosDispatchResponse = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, sel_cmd.as_ptr()))
    })
    .unwrap();
    assert!(
        sel_resp.ok,
        "select_section should succeed: {:?}",
        sel_resp.error
    );

    let loc_cmd = CString::new(r#"{"type":"workspace_hub_set_locale","locale":"en"}"#).unwrap();
    let loc_resp: IosDispatchResponse = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, loc_cmd.as_ptr()))
    })
    .unwrap();
    assert!(loc_resp.ok);

    // 4. Verify incremental DOM patch reflects data-platform="ios", integrations section, and English locale
    let patch_raw = unsafe { take_c_string(aiagent_ios_poll_dom_patch_json(handle)) };
    let patch_val: serde_json::Value = serde_json::from_str(&patch_raw).unwrap();
    let patch_content: String = patch_val["patch"]["changedRegions"]
        .as_array()
        .or_else(|| patch_val["changedRegions"].as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r["content"].as_str())
                .collect::<Vec<_>>()
                .join(
                    "
",
                )
        })
        .unwrap_or_default();
    assert!(
        patch_content.contains("data-platform=\"ios\""),
        "expected data-platform=ios in patch_content, got: {patch_raw}"
    );
    assert!(patch_content.contains("data-active-section=\"integrations\""));
    assert!(patch_content.contains("data-workspace-hub-action=\"start_telegram_link\""));

    // 5. Dispatch workspace_hub_dispatch -> StartTelegramLink -> verify HTTP request queued with Idempotency-Key
    let act_cmd = CString::new(
        r#"{"type":"workspace_hub_dispatch","action":{"action":"start_telegram_link"}}"#,
    )
    .unwrap();
    let act_resp: IosDispatchResponse = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, act_cmd.as_ptr()))
    })
    .unwrap();
    assert!(
        act_resp.ok,
        "workspace_hub_dispatch should succeed: {:?}",
        act_resp.error
    );

    let reqs2_raw = unsafe { take_c_string(aiagent_ios_poll_transport_requests_json(handle)) };
    let reqs2: serde_json::Value = serde_json::from_str(&reqs2_raw).unwrap();
    let hub_req = reqs2["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            r["url"]
                .as_str()
                .unwrap_or("")
                .contains("/v1/channels/telegram/pairing/challenge")
        })
        .expect("expected /v1/channels/telegram/pairing/challenge HTTP request");
    assert_eq!(hub_req["method"], "POST");
    assert!(
        hub_req["headers"]["Idempotency-Key"]
            .as_str()
            .is_some_and(|k| k.starts_with("ios-hub-"))
    );

    // 6. Deliver mock HTTP 200 response -> verify UI DOM patch updates to confirmed
    let hub_resp_json = serde_json::json!({
        "request_id": hub_req["request_id"],
        "generation": hub_req["generation"],
        "session_epoch": hub_req["session_epoch"],
        "identity": hub_req["identity"],
        "status": 200,
        "headers": {},
        "body": r#"{"code":"LINK-999","expires_at":"2026-12-16T07:00:00Z"}"#,
        "error": null
    })
    .to_string();
    let hub_resp_c = CString::new(hub_resp_json).unwrap();
    let _ = unsafe {
        take_c_string(aiagent_ios_submit_transport_response_json(
            handle,
            hub_resp_c.as_ptr(),
        ))
    };
    let polled: IosPollEventsResponse =
        serde_json::from_str(&unsafe { take_c_string(aiagent_ios_poll_events_json(handle)) })
            .unwrap();
    assert!(
        polled
            .events
            .iter()
            .any(|e| e.kind == "parity_http_response")
    );

    let patch_after = unsafe { take_c_string(aiagent_ios_poll_dom_patch_json(handle)) };
    assert!(
        patch_after.contains("LINK-999")
            || patch_after.contains("Confirmed")
            || patch_after.contains("v8-hub-status")
    );

    // 7. Fail-closed: iOS must reject ExecuteApprovedTask targeting LocalWindowsDevice
    let local_cmd = CString::new(
        r#"{"type":"workspace_hub_dispatch","action":{"action":"execute_approved_task","target":"local_windows_device","deviceId":"dev-1","taskSummary":"run"}}"#,
    )
    .unwrap();
    let local_resp: IosDispatchResponse = serde_json::from_str(&unsafe {
        take_c_string(aiagent_ios_dispatch_json(handle, local_cmd.as_ptr()))
    })
    .unwrap();
    assert!(
        !local_resp.ok,
        "iOS must reject LocalWindowsDevice execution"
    );

    unsafe { aiagent_ios_destroy_session(handle) };
}
