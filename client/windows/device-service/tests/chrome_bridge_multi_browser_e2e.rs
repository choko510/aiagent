//! End-to-end integration tests for multi-browser / multi-profile Windows Native Messaging
//! routing (`aiagent-chrome-host` + `ChromeNativeHost`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use aiagent_device_drivers::chrome_driver::{
    encode_native_message, read_native_message, ChromeBrowserKind, ChromeNativeHost,
    ChromeNativePolicy, ChromeTabBinding, ChromeTypedOp, DEFAULT_CHROME_EXTENSION_ID,
    NATIVE_MESSAGING_HOST_NAME,
};
use aiagent_device_drivers::project_adb::PinnedBinary;
use aiagent_device_service::chrome_bridge_host::list_live_chrome_sessions;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn chrome_host_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aiagent-chrome-host"))
}

fn sha256_hex(path: &PathBuf) -> String {
    let bytes = std::fs::read(path).expect("read binary");
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Spawn a short-lived child process and wait for it to exit so we get a real dead PID.
fn obtain_dead_pid() -> u32 {
    let mut child = Command::new(chrome_host_bin())
        .arg("--help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn short-lived helper for dead pid");
    let pid = child.id();
    let _ = child.wait();
    pid
}

struct MockBrowserSession {
    child: Child,
    stdin: std::sync::Arc<std::sync::Mutex<Option<std::process::ChildStdin>>>,
    rx_requests: mpsc::Receiver<Value>,
    rx_control: mpsc::Receiver<Value>,
}

impl MockBrowserSession {
    fn send_msg(&self, msg: &Value) {
        let framed = encode_native_message(msg).expect("encode native msg");
        if let Ok(mut guard) = self.stdin.lock() {
            if let Some(s) = guard.as_mut() {
                let _ = s.write_all(&framed);
                let _ = s.flush();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn(
        bridge_dir: &Path,
        browser: &str,
        extension_id: &str,
        profile_id: &str,
        profile_label: &str,
        tab_id: &str,
        origin: &str,
        doc_gen: &str,
    ) -> Self {
        let mut child = Command::new(chrome_host_bin())
            .arg("--native-host")
            .arg(format!("--bridge-dir={}", bridge_dir.display()))
            .arg(format!("chrome-extension://{extension_id}/"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn aiagent-chrome-host");

        let stdin = std::sync::Arc::new(std::sync::Mutex::new(Some(
            child.stdin.take().expect("stdin"),
        )));
        let mut stdout = child.stdout.take().expect("stdout");

        let (tx_requests, rx_requests) = mpsc::channel::<Value>();
        let (tx_control, rx_control) = mpsc::channel::<Value>();

        // Reader thread: reads messages from host stdout and auto-answers op_request
        let stdin_for_reader = std::sync::Arc::clone(&stdin);
        let browser_owned = browser.to_owned();
        let profile_owned = profile_id.to_owned();
        std::thread::spawn(move || {
            while let Ok(msg) = read_native_message(&mut stdout) {
                if msg.get("kind").and_then(Value::as_str) == Some("op_request") {
                    let req_id = msg
                        .get("requestId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let op = msg
                        .get("op")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let _ = tx_requests.send(msg.clone());
                    let resp = json!({
                        "kind": "op_response",
                        "requestId": req_id,
                        "ok": true,
                        "op": op,
                        "handledByBrowser": browser_owned,
                        "handledByProfile": profile_owned,
                        "echoTabId": msg.get("tabId").cloned().unwrap_or(Value::Null),
                    });
                    if let Ok(framed) = encode_native_message(&resp) {
                        if let Ok(mut guard) = stdin_for_reader.lock() {
                            if let Some(s) = guard.as_mut() {
                                let _ = s.write_all(&framed);
                                let _ = s.flush();
                            }
                        }
                    }
                } else {
                    let _ = tx_control.send(msg);
                }
            }
        });

        let sess = Self {
            child,
            stdin,
            rx_requests,
            rx_control,
        };

        // Send initial extension_hello with granted tab
        sess.send_msg(&json!({
            "kind": "extension_hello",
            "extensionId": extension_id,
            "browser": browser,
            "profileId": profile_id,
            "profileLabel": profile_label,
            "allowedTabs": [{
                "tabId": tab_id,
                "origin": origin,
                "documentGeneration": doc_gen,
                "title": format!("{profile_label} Tab"),
                "url": format!("{origin}/app")
            }]
        }));

        sess
    }

    fn shutdown(mut self) {
        if let Ok(mut guard) = self.stdin.lock() {
            guard.take();
        }
        let _ = self.child.wait();
    }
}

#[test]
fn routes_concurrent_chrome_profiles_and_edge_without_collision_or_leakage() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bridge_dir = tmp.path().join("chrome-bridges");
    std::fs::create_dir_all(&bridge_dir).unwrap();

    // Seed a stale dead-PID lease file using a real exited child PID to verify automatic cleanup
    let dead_pid = obtain_dead_pid();
    std::fs::write(
        bridge_dir.join("stale-dead-session.json"),
        serde_json::to_vec(&json!({
            "instanceId": "stale-dead-session",
            "pid": dead_pid,
            "browser": "chrome",
            "extensionId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "profileId": "dead-prof",
            "endpoint": bridge_dir.join("stale-dead-session.sock").to_string_lossy(),
            "allowedTabs": [],
            "startedAtMs": 1,
            "updatedAtMs": 1
        }))
        .unwrap(),
    )
    .unwrap();

    let ext_chrome = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let ext_edge = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let chrome_work = MockBrowserSession::spawn(
        &bridge_dir,
        "chrome",
        ext_chrome,
        "chrome-work",
        "Chrome (Work)",
        "101",
        "https://jira.example.com",
        "gen-w1",
    );
    let chrome_personal = MockBrowserSession::spawn(
        &bridge_dir,
        "chrome",
        ext_chrome,
        "chrome-personal",
        "Chrome (Personal)",
        "202",
        "https://docs.example.com",
        "gen-p1",
    );
    let edge_default = MockBrowserSession::spawn(
        &bridge_dir,
        "edge",
        ext_edge,
        "edge-default",
        "Edge (Default)",
        "303",
        "https://portal.example.com",
        "gen-e1",
    );

    // Wait until all 3 live sessions have registered their leases
    let deadline = Instant::now() + Duration::from_secs(5);
    let sessions = loop {
        let s = list_live_chrome_sessions(&bridge_dir).unwrap();
        if s.len() == 3 && s.iter().all(|x| !x.profile_id.starts_with("pending-")) {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for 3 browser sessions; saw: {s:?}"
        );
        std::thread::sleep(Duration::from_millis(40));
    };

    assert!(!bridge_dir.join("stale-dead-session.json").exists());
    assert!(sessions
        .iter()
        .any(|s| s.browser == ChromeBrowserKind::Edge && s.profile_id == "edge-default"));
    assert!(sessions
        .iter()
        .any(|s| s.browser == ChromeBrowserKind::Chrome && s.profile_id == "chrome-work"));
    assert!(sessions
        .iter()
        .any(|s| s.browser == ChromeBrowserKind::Chrome && s.profile_id == "chrome-personal"));

    // Configure ChromeNativeHost pointing at the real compiled aiagent-chrome-host binary
    let bin = chrome_host_bin();
    let pin = PinnedBinary {
        path: bin.clone(),
        expected_sha256: sha256_hex(&bin),
    };
    let host = ChromeNativeHost::with_bridge_dir(pin, bridge_dir.clone());

    let binding_chrome_work = ChromeTabBinding {
        extension_id: ext_chrome.into(),
        origin: "https://jira.example.com".into(),
        profile_id: "chrome-work".into(),
        tab_id: "101".into(),
        document_generation: "gen-w1".into(),
    };
    let binding_chrome_personal = ChromeTabBinding {
        extension_id: ext_chrome.into(),
        origin: "https://docs.example.com".into(),
        profile_id: "chrome-personal".into(),
        tab_id: "202".into(),
        document_generation: "gen-p1".into(),
    };
    let binding_edge = ChromeTabBinding {
        extension_id: ext_edge.into(),
        origin: "https://portal.example.com".into(),
        profile_id: "edge-default".into(),
        tab_id: "303".into(),
        document_generation: "gen-e1".into(),
    };

    let mut policy = ChromeNativePolicy::default();
    policy.allow_extension_id(ext_chrome).unwrap();
    policy.allow_extension_id(ext_edge).unwrap();
    policy.allow_origin("https://jira.example.com").unwrap();
    policy.allow_origin("https://docs.example.com").unwrap();
    policy.allow_origin("https://portal.example.com").unwrap();
    policy.allow_tab(binding_chrome_work.clone()).unwrap();
    policy.allow_tab(binding_chrome_personal.clone()).unwrap();
    policy.allow_tab(binding_edge.clone()).unwrap();

    // 1. Snapshot against Chrome Work
    let resp_work = host
        .invoke_typed(
            &policy,
            &binding_chrome_work,
            &ChromeTypedOp::Snapshot {
                max_elements: Some(40),
                include_text: Some(true),
            },
            Duration::from_secs(5),
        )
        .unwrap();
    assert_eq!(resp_work["ok"], Value::Bool(true));
    assert_eq!(resp_work["handledByBrowser"], "chrome");
    assert_eq!(resp_work["handledByProfile"], "chrome-work");
    assert_eq!(resp_work["echoTabId"], "101");

    // 2. SelectOption against Edge Default
    let resp_edge = host
        .invoke_typed(
            &policy,
            &binding_edge,
            &ChromeTypedOp::SelectOption {
                selector: "#region".into(),
                value: Some("jp-west".into()),
                label: None,
            },
            Duration::from_secs(5),
        )
        .unwrap();
    assert_eq!(resp_edge["ok"], Value::Bool(true));
    assert_eq!(resp_edge["handledByBrowser"], "edge");
    assert_eq!(resp_edge["handledByProfile"], "edge-default");
    assert_eq!(resp_edge["echoTabId"], "303");

    // 3. Type against Chrome Personal
    let resp_personal = host
        .invoke_typed(
            &policy,
            &binding_chrome_personal,
            &ChromeTypedOp::Type {
                selector: "#note".into(),
                text: "hello multi-browser".into(),
                clear_first: true,
            },
            Duration::from_secs(5),
        )
        .unwrap();
    assert_eq!(resp_personal["ok"], Value::Bool(true));
    assert_eq!(resp_personal["handledByBrowser"], "chrome");
    assert_eq!(resp_personal["handledByProfile"], "chrome-personal");
    assert_eq!(resp_personal["echoTabId"], "202");

    // Verify strict isolation: each mock browser received ONLY its own 1 request
    assert!(chrome_work
        .rx_requests
        .recv_timeout(Duration::from_secs(1))
        .is_ok());
    assert!(chrome_work.rx_requests.try_recv().is_err());

    assert!(edge_default
        .rx_requests
        .recv_timeout(Duration::from_secs(1))
        .is_ok());
    assert!(edge_default.rx_requests.try_recv().is_err());

    assert!(chrome_personal
        .rx_requests
        .recv_timeout(Duration::from_secs(1))
        .is_ok());
    assert!(chrome_personal.rx_requests.try_recv().is_err());

    // 4a. Duplicate extension_hello is rejected (prevents mid-session identity hijack)
    // Drain initial host_hello control messages first
    while chrome_work.rx_control.try_recv().is_ok() {}
    chrome_work.send_msg(&json!({
        "kind": "extension_hello",
        "extensionId": ext_chrome,
        "browser": "chrome",
        "profileId": "hijacked-profile",
        "allowedTabs": []
    }));
    let dup_reply = chrome_work
        .rx_control
        .recv_timeout(Duration::from_secs(2))
        .expect("duplicate hello ack");
    assert_eq!(dup_reply["ok"], Value::Bool(false));
    assert_eq!(dup_reply["errorCode"], "CHROME_DUPLICATE_EXTENSION_HELLO");

    // 4b. profile_label_update updates lease label cleanly without re-sending hello
    chrome_work.send_msg(&json!({
        "kind": "profile_label_update",
        "profileLabel": "Chrome (Work Updated)"
    }));
    let label_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let current = list_live_chrome_sessions(&bridge_dir).unwrap();
        let work_sess = current
            .iter()
            .find(|s| s.profile_id == "chrome-work")
            .unwrap();
        if work_sess.profile_label == "Chrome (Work Updated)" {
            break;
        }
        assert!(Instant::now() < label_deadline, "profile label not updated");
        std::thread::sleep(Duration::from_millis(30));
    }

    // 4c. Test emergency user_cancel on Edge clears its allowedTabs and blocks subsequent ops
    edge_default.send_msg(&json!({ "kind": "user_cancel" }));
    let cancel_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let current = list_live_chrome_sessions(&bridge_dir).unwrap();
        let edge_sess = current
            .iter()
            .find(|s| s.profile_id == "edge-default")
            .unwrap();
        if edge_sess.allowed_tabs.is_empty() {
            break;
        }
        assert!(Instant::now() < cancel_deadline, "edge tabs not cleared");
        std::thread::sleep(Duration::from_millis(30));
    }

    let canceled_resp = host
        .invoke_typed(
            &policy,
            &binding_edge,
            &ChromeTypedOp::GetPageState,
            Duration::from_secs(3),
        )
        .expect("invoke returns structured denial");
    assert_eq!(canceled_resp["ok"], Value::Bool(false));
    assert_eq!(canceled_resp["errorCode"], "CHROME_TAB_NOT_GRANTED");

    // 5. Verify --list-sessions CLI output
    let list_out = Command::new(&bin)
        .arg("--list-sessions")
        .arg(format!("--bridge-dir={}", bridge_dir.display()))
        .output()
        .expect("run --list-sessions");
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["ok"], Value::Bool(true));
    assert_eq!(list_json["sessions"].as_array().unwrap().len(), 3);

    // 6. Verify --write-manifest CLI output
    let manifest_out_path = tmp.path().join("native_manifest.json");
    let manifest_status = Command::new(&bin)
        .args([
            "--write-manifest",
            "--extension-id",
            ext_chrome,
            "--extension-id",
            ext_edge,
            "--output",
        ])
        .arg(&manifest_out_path)
        .status()
        .expect("run --write-manifest");
    assert!(manifest_status.success());
    let manifest_val: Value =
        serde_json::from_slice(&std::fs::read(&manifest_out_path).unwrap()).unwrap();
    assert_eq!(manifest_val["name"], NATIVE_MESSAGING_HOST_NAME);
    assert_eq!(manifest_val["type"], "stdio");
    assert_eq!(manifest_val["allowed_origins"].as_array().unwrap().len(), 2);

    // 6b. Verify --write-manifest with no --extension-id defaults to pre-pinned DEFAULT_CHROME_EXTENSION_ID
    let default_manifest_path = tmp.path().join("native_manifest_default.json");
    let default_manifest_status = Command::new(&bin)
        .args(["--write-manifest", "--output"])
        .arg(&default_manifest_path)
        .status()
        .expect("run --write-manifest default");
    assert!(default_manifest_status.success());
    let default_manifest_val: Value =
        serde_json::from_slice(&std::fs::read(&default_manifest_path).unwrap()).unwrap();
    assert_eq!(
        default_manifest_val["allowed_origins"],
        json!([format!("chrome-extension://{DEFAULT_CHROME_EXTENSION_ID}/")])
    );

    // Clean shutdown removes leases
    chrome_work.shutdown();
    chrome_personal.shutdown();
    edge_default.shutdown();

    assert!(
        list_live_chrome_sessions(&bridge_dir).unwrap().is_empty(),
        "all lease files must be removed on clean shutdown"
    );
}

#[test]
fn rejects_extension_id_spoofing_against_cli_origin() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bridge_dir = tmp.path().join("chrome-bridges");
    std::fs::create_dir_all(&bridge_dir).unwrap();

    let cli_ext = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let spoofed_ext = "cccccccccccccccccccccccccccccccc";

    let mut child = Command::new(chrome_host_bin())
        .arg("--native-host")
        .arg(format!("--bridge-dir={}", bridge_dir.display()))
        .arg(format!("chrome-extension://{cli_ext}/"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn aiagent-chrome-host");

    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = child.stdout.take().expect("stdout");

    // Attempt to spoof a different extensionId in extension_hello
    let spoof = encode_native_message(&json!({
        "kind": "extension_hello",
        "extensionId": spoofed_ext,
        "browser": "chrome",
        "profileId": "spoof-prof",
        "allowedTabs": []
    }))
    .unwrap();
    stdin.write_all(&spoof).unwrap();
    stdin.flush().unwrap();

    let resp = read_native_message(&mut stdout).expect("mismatch reply");
    assert_eq!(resp["ok"], Value::Bool(false));
    assert_eq!(resp["errorCode"], "CHROME_EXTENSION_ID_MISMATCH");

    drop(stdin);
    let _ = child.wait();
    assert!(list_live_chrome_sessions(&bridge_dir).unwrap().is_empty());
}
