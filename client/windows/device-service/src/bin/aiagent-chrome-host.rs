//! `aiagent-chrome-host` — Dual-mode Native Messaging Host & Multi-Browser Bridge Invoker.
//!
//! 1. **Invoker mode** (spawned by `aiagent-device.exe` / `ChromeNativeHost`):
//!    - Explicitly activated via `--invoke` (or when the first framed stdin message has
//!      `"op"` without `"kind"` and neither `--native-host` nor `--parent-window=` is set).
//!    - Routes strictly by `(extensionId, profileId)` to the matching live browser host,
//!      writes the scrubbed 4-byte LE response to stdout, and exits `0`.
//! 2. **Browser Native Messaging Host mode** (spawned by Chrome, Edge, or Brave):
//!    - Default when launched by a browser (`--native-host`, `--parent-window=...`, or
//!      extension control frame).
//!    - Creates an isolated per-instance IPC endpoint + atomic lease in the bridge dir,
//!      enabling Chrome, Edge, Brave, and multiple profiles to run concurrently.
//! 3. **Utility CLI**:
//!    - `--list-sessions [--bridge-dir <path>]`
//!    - `--write-manifest --extension-id <id> [--extension-id <id2>...] [--host-path <path>] --output <path>`

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use aiagent_device_drivers::chrome_driver::{
    encode_native_message, read_native_message, DEFAULT_CHROME_EXTENSION_ID,
};
use aiagent_device_service::chrome_bridge_host::{
    build_native_messaging_manifest, default_chrome_bridge_dir, detect_parent_browser_kind,
    invoke_via_bridge, list_live_chrome_sessions, parse_extension_id_from_arg,
    run_native_messaging_host_loop, ChromeBridgeError,
};
use serde_json::{json, Value};

fn write_framed_stdout(val: &Value) -> io::Result<()> {
    let framed = encode_native_message(val).map_err(|e| io::Error::other(e.to_string()))?;
    let mut out = io::stdout().lock();
    out.write_all(&framed)?;
    out.flush()
}

fn run_invoker(bridge_dir: &Path, req: &Value) -> ExitCode {
    match invoke_via_bridge(bridge_dir, req, Duration::from_secs(9)) {
        Ok(resp) => {
            if write_framed_stdout(&resp).is_err() {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Err(ChromeBridgeError::SessionNotFound {
            extension_id,
            profile_id,
            available,
        }) => {
            let summary: Vec<Value> = available
                .iter()
                .map(|s| {
                    json!({
                        "browser": s.browser.as_str(),
                        "extensionId": s.extension_id,
                        "profileId": s.profile_id,
                        "profileLabel": s.profile_label,
                        "tabCount": s.allowed_tabs.len(),
                    })
                })
                .collect();
            let _ = write_framed_stdout(&json!({
                "ok": false,
                "errorCode": "CHROME_BRIDGE_SESSION_NOT_FOUND",
                "error": format!(
                    "No live browser session matched extensionId={extension_id} profileId={profile_id}"
                ),
                "availableSessions": summary,
            }));
            ExitCode::SUCCESS
        }
        Err(err) => {
            let _ = write_framed_stdout(&json!({
                "ok": false,
                "errorCode": "CHROME_BRIDGE_INVOKE_FAILED",
                "error": err.to_string(),
            }));
            ExitCode::SUCCESS
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Utility subcommand: --list-sessions
    if args.iter().any(|a| a == "--list-sessions") {
        let bridge_dir = parse_flag_value(&args, "--bridge-dir")
            .map(PathBuf::from)
            .or_else(|| default_chrome_bridge_dir().ok());
        let Some(dir) = bridge_dir else {
            eprintln!("ERROR: unable to resolve chrome bridge directory");
            return ExitCode::from(2);
        };
        match list_live_chrome_sessions(&dir) {
            Ok(sessions) => {
                let out = json!({
                    "ok": true,
                    "bridgeDir": dir.to_string_lossy(),
                    "sessions": sessions,
                });
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("ERROR: {err}");
                return ExitCode::from(1);
            }
        }
    }

    // Utility subcommand: --write-manifest
    if args.iter().any(|a| a == "--write-manifest") {
        let mut ext_ids = parse_repeated_flag(&args, "--extension-id");
        if ext_ids.is_empty() {
            ext_ids.push(DEFAULT_CHROME_EXTENSION_ID.to_owned());
        }
        let output = match parse_flag_value(&args, "--output") {
            Some(p) => PathBuf::from(p),
            None => {
                eprintln!("ERROR: --output <path> is required with --write-manifest");
                return ExitCode::from(2);
            }
        };
        let host_path = parse_flag_value(&args, "--host-path")
            .map(PathBuf::from)
            .or_else(|| std::env::current_exe().ok())
            .unwrap_or_else(|| PathBuf::from("aiagent-chrome-host.exe"));
        match build_native_messaging_manifest(&host_path, &ext_ids) {
            Ok(manifest) => {
                if let Some(parent) = output.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                match serde_json::to_vec_pretty(&manifest)
                    .map_err(io::Error::other)
                    .and_then(|bytes| std::fs::write(&output, bytes))
                {
                    Ok(()) => return ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("ERROR: failed to write manifest: {err}");
                        return ExitCode::from(1);
                    }
                }
            }
            Err(err) => {
                eprintln!("ERROR: {err}");
                return ExitCode::from(2);
            }
        }
    }

    let bridge_dir = match parse_flag_value(&args, "--bridge-dir")
        .map(PathBuf::from)
        .map(Ok)
        .unwrap_or_else(default_chrome_bridge_dir)
    {
        Ok(d) => d,
        Err(err) => {
            let _ = write_framed_stdout(&json!({
                "ok": false,
                "errorCode": "CHROME_BRIDGE_DIR_ERROR",
                "error": err.to_string(),
            }));
            return ExitCode::from(1);
        }
    };

    let force_invoke = args.iter().any(|a| a == "--invoke");
    let force_host = !force_invoke
        && args
            .iter()
            .any(|a| a == "--native-host" || a.starts_with("--parent-window="));
    let initial_ext_id = args
        .iter()
        .find_map(|a| parse_extension_id_from_arg(a))
        .unwrap_or_default();
    let detected_browser = detect_parent_browser_kind();

    if force_host {
        let stdin = io::stdin();
        let stdout = io::stdout();
        return match run_native_messaging_host_loop(
            bridge_dir,
            initial_ext_id,
            detected_browser,
            None,
            stdin,
            stdout,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::from(1)
            }
        };
    }

    let mut stdin = io::stdin();
    let first_msg = match read_native_message(&mut stdin) {
        Ok(msg) => msg,
        Err(err) => {
            let _ = write_framed_stdout(&json!({
                "ok": false,
                "errorCode": err.to_string(),
                "error": "failed to read initial Native Messaging frame",
            }));
            return ExitCode::from(1);
        }
    };

    let is_invoker_request = force_invoke
        || (first_msg.get("op").and_then(Value::as_str).is_some()
            && first_msg.get("kind").is_none());

    if is_invoker_request {
        run_invoker(&bridge_dir, &first_msg)
    } else {
        let stdout = io::stdout();
        match run_native_messaging_host_loop(
            bridge_dir,
            initial_ext_id,
            detected_browser,
            Some(first_msg),
            stdin,
            stdout,
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("ERROR: {err}");
                ExitCode::from(1)
            }
        }
    }
}

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            return iter.next().cloned();
        }
        if let Some(rest) = arg.strip_prefix(&format!("{flag}=")) {
            return Some(rest.to_owned());
        }
    }
    None
}

fn parse_repeated_flag(args: &[String], flag: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            if let Some(v) = iter.next() {
                values.push(v.clone());
            }
        } else if let Some(rest) = arg.strip_prefix(&format!("{flag}=")) {
            values.push(rest.to_owned());
        }
    }
    values
}
