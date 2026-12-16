#[cfg(feature = "allow-loopback-http")]
use client_app_android::poll_events_json;
use client_app_android::{
    AndroidDispatchResponse, create_session, destroy_session, dispatch_webview_json,
    render_patch_json,
};
use std::path::PathBuf;

#[test]
fn b_aud_03_android_webview_select_section_dom_patch_and_css_tap_targets() {
    let handle = create_session();
    assert!(handle > 0);

    // Drain initial DOM patch baseline
    let _ = render_patch_json(handle);

    // 1. Switch section to integrations and locale to en via WebView-safe bridge
    let sel_resp: AndroidDispatchResponse = serde_json::from_str(&dispatch_webview_json(
        handle,
        r#"{"type":"workspace_hub_select_section","section":"integrations"}"#,
    ))
    .unwrap();
    assert!(sel_resp.ok, "select_section failed: {:?}", sel_resp.error);

    let loc_resp: AndroidDispatchResponse = serde_json::from_str(&dispatch_webview_json(
        handle,
        r#"{"type":"workspace_hub_set_locale","locale":"en"}"#,
    ))
    .unwrap();
    assert!(loc_resp.ok, "set_locale failed: {:?}", loc_resp.error);

    // 2. Verify incremental DOM patch contains Android platform, integrations section, and action button
    let patch_raw = render_patch_json(handle);
    let patch_val: serde_json::Value = serde_json::from_str(&patch_raw).unwrap();
    let content: String = patch_val["changedRegions"]
        .as_array()
        .or_else(|| patch_val["changed_regions"].as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r["content"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    assert!(
        content.contains("data-platform=\"android\""),
        "expected android platform in patch: {patch_raw}"
    );
    assert!(content.contains("data-active-section=\"integrations\""));
    assert!(content.contains("data-workspace-hub-action=\"start_telegram_link\""));

    // 3. Verify mobile.css contains >=48px touch targets & :focus-visible (B-AUD-08)
    let css_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../android/app/src/main/assets/mobile.css");
    let css = std::fs::read_to_string(&css_path).expect("mobile.css must exist");
    assert!(css.contains(".v8-workspace-hub-parity"));
    assert!(css.contains("min-height: 48px"));
    assert!(css.contains(":focus-visible"));

    destroy_session(handle);
}

#[cfg(feature = "allow-loopback-http")]
#[test]
fn b_aud_03_android_workspace_hub_dispatch_real_mock_http_and_local_windows_rejected() {
    use client_app_android::login_with_token_json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let seen_paths: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen_paths);

    let server = thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = req.lines().next().unwrap_or("");
            let path = first_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string();
            let has_idem = req.to_ascii_lowercase().contains("idempotency-key:");
            seen_bg.lock().unwrap().push((path.clone(), has_idem));

            let (status_line, body) = if path.starts_with("/v1/auth/session") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"authenticated":true,"authMode":"bearer","tenantId":"t-1","userId":"android-op","workspaceId":"ws-1","csrfToken":"csrf-1","revocationEpoch":1}"#,
                )
            } else if path.starts_with("/v1/channels/telegram/pairing/challenge") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"code":"AND-LINK-77","expires_at":"2026-12-16T07:00:00Z"}"#,
                )
            } else {
                ("HTTP/1.1 200 OK", r#"{"items":[]}"#)
            };
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            if path.starts_with("/v1/channels/telegram/pairing/challenge") {
                break;
            }
        }
    });

    let handle = create_session();
    let origin = format!("http://{addr}");
    let login_raw = login_with_token_json(handle, &origin, "android-test-token");
    assert!(login_raw.contains("\"ok\":true"), "login_raw={login_raw}");

    // Wait for auth session verification event
    let mut authed = false;
    for _ in 0..40 {
        let ev = poll_events_json(handle);
        if ev.contains("authenticated") || ev.contains("auth_verified") || ev.contains("session") {
            authed = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        authed,
        "Android session did not authenticate against loopback mock"
    );

    // Drain DOM patch baseline
    let _ = render_patch_json(handle);

    // Dispatch StartTelegramLink -> real HTTP POST with Idempotency-Key
    let disp: AndroidDispatchResponse = serde_json::from_str(&dispatch_webview_json(
        handle,
        r#"{"type":"workspace_hub_dispatch","action":{"action":"start_telegram_link"}}"#,
    ))
    .unwrap();
    assert!(disp.ok, "dispatch failed: {:?}", disp.error);

    let mut got_hub_resp = false;
    for _ in 0..40 {
        let ev = poll_events_json(handle);
        if ev.contains("workspace_hub_response") {
            got_hub_resp = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        got_hub_resp,
        "expected workspace_hub_response event from worker"
    );

    let recorded = seen_paths.lock().unwrap().clone();
    assert!(
        recorded
            .iter()
            .any(|(p, idem)| p == "/v1/channels/telegram/pairing/challenge" && *idem),
        "expected POST /v1/channels/telegram/pairing/challenge with Idempotency-Key, saw: {recorded:?}"
    );

    let patch_after = render_patch_json(handle);
    assert!(
        patch_after.contains("AND-LINK-77") || patch_after.contains("v8-hub-status"),
        "expected confirmed server outcome in Android DOM patch: {patch_after}"
    );

    // Fail-closed: Android must reject ExecuteApprovedTask targeting LocalWindowsDevice
    let local_err: serde_json::Value = serde_json::from_str(&dispatch_webview_json(
        handle,
        r#"{"type":"workspace_hub_dispatch","action":{"action":"execute_approved_task","target":"local_windows_device","deviceId":"dev-1","taskSummary":"run"}}"#,
    ))
    .unwrap();
    assert_eq!(
        local_err["ok"], false,
        "Android must reject LocalWindowsDevice execution: {local_err}"
    );

    destroy_session(handle);
    let _ = server.join();
}
