//! Direct Rust-side Codex CLI credential inspection and transfer for Windows Tauri (v0.4).
//!
//! Security invariants:
//! - Pure Rust path resolution and validation (zero Windows-only crates, unit-testable on Linux & Windows).
//! - Respects `CODEX_HOME`, falls back strictly to `%USERPROFILE%\.codex\auth.json`;
//!   NEVER scans WSL, other user profiles, or the whole disk.
//! - Rejects symlinks (on both parent directory and file) via `std::fs::symlink_metadata`.
//! - Rejects files larger than 256 KiB.
//! - Accepts ChatGPT login format ONLY; rejects API-key, mixed, unknown, and OS-credential-store-only formats.
//! - NEVER returns or logs secret token contents in `CodexInspectResult` or transfer outcomes.
//! - Transfers directly from Rust to `<upstream>/v1/cli-connections/imports/<ticket_id>` via
//!   verified rustls TLS with redirects disabled, NEVER passing secrets through WebView and
//!   NEVER deleting the local PC file.

use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Hard ceiling for `auth.json` file size (256 KiB).
pub const MAX_CODEX_AUTH_FILE_BYTES: u64 = 256 * 1024;

/// Guidance message returned when Codex is configured to store credentials in the OS keyring/store.
pub const OS_CREDENTIAL_STORE_GUIDANCE: &str = "OS認証情報ストアに保存されているため直接読み込めません。サーバー側のデバイス認証（codex login --device-auth）をご利用ください。";

/// Sanitized inspection result returned to the UI. NEVER contains tokens or secret payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CodexInspectResult {
    Ready {
        path_display: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        account_hint: Option<String>,
    },
    NotFound,
    SymlinkRejected,
    FileTooLarge {
        max_bytes: u64,
    },
    InvalidJson,
    UnsupportedApiKeyFormat,
    UnsupportedMixedFormat,
    UnsupportedUnknownFormat,
    UnsupportedOsCredentialStore {
        guidance: String,
    },
    ReadError {
        reason: String,
    },
}

/// Sanitized outcome of a direct Rust-to-server Codex auth transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodexTransferOutcome {
    pub transferred: bool,
    pub upstream_status: u16,
}

/// Error returned when direct transfer cannot proceed. Never includes secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodexTransferError {
    pub code: String,
    pub message: String,
}

/// Resolves the Codex `auth.json` path strictly from `CODEX_HOME` or `%USERPROFILE%\.codex\auth.json`.
/// Never scans WSL, other users, or the filesystem.
#[must_use]
pub fn resolve_codex_auth_path(
    codex_home_env: Option<&str>,
    userprofile_env: Option<&str>,
) -> Option<PathBuf> {
    if let Some(home) = codex_home_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(home).join("auth.json"));
    }
    if let Some(profile) = userprofile_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(profile).join(".codex").join("auth.json"));
    }
    None
}

fn config_indicates_os_credential_store(auth_path: &Path) -> bool {
    let Some(parent) = auth_path.parent() else {
        return false;
    };
    let config_path = parent.join("config.toml");
    let Ok(meta) = std::fs::symlink_metadata(&config_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 64 * 1024 {
        return false;
    }
    let Ok(raw) = std::fs::read_to_string(&config_path) else {
        return false;
    };
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if let Some((key, val)) = trimmed.split_once('=')
            && key.trim() == "cli_auth_credentials_store"
        {
            let cleaned = val
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            if matches!(
                cleaned.as_str(),
                "keyring" | "auto" | "wincred" | "keychain" | "os" | "credential_store"
            ) {
                return true;
            }
        }
    }
    false
}

fn non_empty_str(val: Option<&Value>) -> bool {
    val.and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

/// Validates a Codex `auth.json` file on disk without ever exposing its secret contents.
#[must_use]
pub fn inspect_codex_auth_file(path: &Path) -> CodexInspectResult {
    // Reject symlinked parent directory
    if let Some(parent) = path.parent()
        && let Ok(parent_meta) = std::fs::symlink_metadata(parent)
        && parent_meta.file_type().is_symlink()
    {
        return CodexInspectResult::SymlinkRejected;
    }

    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if config_indicates_os_credential_store(path) {
                return CodexInspectResult::UnsupportedOsCredentialStore {
                    guidance: OS_CREDENTIAL_STORE_GUIDANCE.to_owned(),
                };
            }
            return CodexInspectResult::NotFound;
        }
        Err(err) => {
            return CodexInspectResult::ReadError {
                reason: err.kind().to_string(),
            };
        }
    };

    if meta.file_type().is_symlink() {
        return CodexInspectResult::SymlinkRejected;
    }
    if !meta.file_type().is_file() {
        return CodexInspectResult::ReadError {
            reason: "not a regular file".to_owned(),
        };
    }
    if meta.len() > MAX_CODEX_AUTH_FILE_BYTES {
        return CodexInspectResult::FileTooLarge {
            max_bytes: MAX_CODEX_AUTH_FILE_BYTES,
        };
    }

    let raw = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return CodexInspectResult::ReadError {
                reason: err.kind().to_string(),
            };
        }
    };

    let parsed: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(_) => return CodexInspectResult::InvalidJson,
    };
    let Some(obj) = parsed.as_object() else {
        return CodexInspectResult::InvalidJson;
    };

    let has_api_key = non_empty_str(obj.get("OPENAI_API_KEY"))
        || non_empty_str(obj.get("openai_api_key"))
        || non_empty_str(obj.get("api_key"))
        || non_empty_str(obj.get("apiKey"));

    let tokens_obj = obj.get("tokens").and_then(Value::as_object);
    let has_chatgpt_tokens = tokens_obj.is_some_and(|t| {
        non_empty_str(t.get("access_token"))
            || non_empty_str(t.get("refresh_token"))
            || non_empty_str(t.get("id_token"))
    });

    let auth_mode = obj
        .get("auth_mode")
        .or_else(|| obj.get("authMode"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());

    if has_api_key && has_chatgpt_tokens {
        return CodexInspectResult::UnsupportedMixedFormat;
    }
    if has_api_key || matches!(auth_mode.as_deref(), Some("api_key" | "apikey")) {
        return CodexInspectResult::UnsupportedApiKeyFormat;
    }

    if has_chatgpt_tokens {
        if let Some(ref mode) = auth_mode
            && mode != "chatgpt"
        {
            return CodexInspectResult::UnsupportedUnknownFormat;
        }
        // Only non-secret hint metadata (never tokens)
        let account_hint = obj
            .get("account_email")
            .or_else(|| obj.get("email"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        return CodexInspectResult::Ready {
            path_display: path.display().to_string(),
            account_hint,
        };
    }

    if config_indicates_os_credential_store(path) {
        return CodexInspectResult::UnsupportedOsCredentialStore {
            guidance: OS_CREDENTIAL_STORE_GUIDANCE.to_owned(),
        };
    }

    CodexInspectResult::UnsupportedUnknownFormat
}

/// Validates a transfer ticket ID segment to prevent path traversal or query injection.
pub fn validate_ticket_id(ticket_id: &str) -> Result<&str, CodexTransferError> {
    let trimmed = ticket_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(CodexTransferError {
            code: "invalid_ticket_id".to_owned(),
            message: "インポートチケット ID が不正です。".to_owned(),
        });
    }
    Ok(trimmed)
}

/// Reads the validated Codex `auth.json` file directly in Rust and sends it via
/// `PUT <upstream_origin>/v1/cli-connections/imports/<ticket_id>` over verified TLS
/// with redirects disabled. NEVER deletes the local file and NEVER returns or logs secrets.
pub async fn transfer_codex_auth_direct(
    http: &reqwest::Client,
    upstream_origin: &str,
    ticket_id: &str,
    caller_headers: &[(String, String)],
    auth_path: &Path,
) -> Result<CodexTransferOutcome, CodexTransferError> {
    let valid_ticket = validate_ticket_id(ticket_id)?;

    match inspect_codex_auth_file(auth_path) {
        CodexInspectResult::Ready { .. } => {}
        other => {
            return Err(CodexTransferError {
                code: "inspect_failed".to_owned(),
                message: format!("認証ファイルの検証に失敗しました: {other:?}"),
            });
        }
    }

    let raw_bytes = std::fs::read(auth_path).map_err(|err| CodexTransferError {
        code: "read_failed".to_owned(),
        message: format!("認証ファイルの読み込みに失敗しました: {}", err.kind()),
    })?;
    if raw_bytes.len() as u64 > MAX_CODEX_AUTH_FILE_BYTES {
        return Err(CodexTransferError {
            code: "file_too_large".to_owned(),
            message: "認証ファイルサイズが上限 (256 KiB) を超えています。".to_owned(),
        });
    }

    let base = upstream_origin.trim().trim_end_matches('/');
    let target_url = format!("{base}/v1/cli-connections/imports/{valid_ticket}");
    let mut req = http
        .put(&target_url)
        .header("content-type", "application/json")
        .body(raw_bytes);

    // Forward only safe session authentication headers from the caller
    for (k, v) in caller_headers {
        if k.eq_ignore_ascii_case("cookie")
            || k.eq_ignore_ascii_case("authorization")
            || k.eq_ignore_ascii_case("x-csrf-token")
        {
            req = req.header(k.as_str(), v.as_str());
        }
    }

    let resp = req.send().await.map_err(|_| CodexTransferError {
        code: "upstream_network_error".to_owned(),
        message: "サーバーへの転送に失敗しました（TLS またはネットワークエラー）。".to_owned(),
    })?;

    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(CodexTransferError {
            code: format!("upstream_http_{status}"),
            message: format!("サーバーが転送を拒否しました (HTTP {status})。"),
        });
    }

    Ok(CodexTransferOutcome {
        transferred: true,
        upstream_status: status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn unique_temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aiagent_codex_import_test_{name}_{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn path_resolution_respects_codex_home_and_falls_back_to_userprofile() {
        let p1 = resolve_codex_auth_path(Some("/custom/codex"), Some("C:\\Users\\alice"));
        assert_eq!(p1, Some(PathBuf::from("/custom/codex").join("auth.json")));

        let p2 = resolve_codex_auth_path(Some("   "), Some("/home/alice"));
        assert_eq!(
            p2,
            Some(
                PathBuf::from("/home/alice")
                    .join(".codex")
                    .join("auth.json")
            )
        );

        let p3 = resolve_codex_auth_path(None, None);
        assert_eq!(p3, None);
    }

    #[test]
    fn accepts_chatgpt_login_format_and_never_exposes_secret_in_result() {
        let dir = unique_temp_dir("chatgpt_ok");
        let auth = dir.join("auth.json");
        fs::write(
            &auth,
            r#"{
                "auth_mode": "chatgpt",
                "account_email": "user@example.com",
                "tokens": {
                    "access_token": "eyJhbGciOiJSUzI1NiJ9.SUPER_SECRET_ACCESS",
                    "refresh_token": "rt_SUPER_SECRET_REFRESH"
                }
            }"#,
        )
        .unwrap();

        let res = inspect_codex_auth_file(&auth);
        assert!(matches!(
            res,
            CodexInspectResult::Ready {
                account_hint: Some(ref hint),
                ..
            } if hint == "user@example.com"
        ));
        let serialized = serde_json::to_string(&res).unwrap();
        assert!(!serialized.contains("SUPER_SECRET_ACCESS"));
        assert!(!serialized.contains("SUPER_SECRET_REFRESH"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_api_key_mixed_unknown_and_oversized_files() {
        let dir = unique_temp_dir("rejects");

        // API key format
        let api_only = dir.join("api.json");
        fs::write(&api_only, r#"{"OPENAI_API_KEY": "sk-proj-secret"}"#).unwrap();
        assert_eq!(
            inspect_codex_auth_file(&api_only),
            CodexInspectResult::UnsupportedApiKeyFormat
        );

        // Mixed format
        let mixed = dir.join("mixed.json");
        fs::write(
            &mixed,
            r#"{"OPENAI_API_KEY": "sk-proj-secret", "tokens": {"access_token": "tok"}}"#,
        )
        .unwrap();
        assert_eq!(
            inspect_codex_auth_file(&mixed),
            CodexInspectResult::UnsupportedMixedFormat
        );

        // Unknown format
        let unknown = dir.join("unknown.json");
        fs::write(&unknown, r#"{"foo": "bar"}"#).unwrap();
        assert_eq!(
            inspect_codex_auth_file(&unknown),
            CodexInspectResult::UnsupportedUnknownFormat
        );

        // Oversized (> 256 KiB)
        let big = dir.join("big.json");
        let padding = "a".repeat((MAX_CODEX_AUTH_FILE_BYTES as usize) + 1024);
        fs::write(
            &big,
            format!(r#"{{"tokens":{{"access_token":"{padding}"}}}}"#),
        )
        .unwrap();
        assert_eq!(
            inspect_codex_auth_file(&big),
            CodexInspectResult::FileTooLarge {
                max_bytes: MAX_CODEX_AUTH_FILE_BYTES
            }
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_os_credential_store_and_returns_device_auth_guidance() {
        let dir = unique_temp_dir("os_store");
        fs::write(
            dir.join("config.toml"),
            "cli_auth_credentials_store = \"keyring\"\n",
        )
        .unwrap();
        let auth = dir.join("auth.json");
        let res = inspect_codex_auth_file(&auth);
        assert!(matches!(
            res,
            CodexInspectResult::UnsupportedOsCredentialStore { ref guidance }
            if guidance.contains("device-auth")
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_for_file_and_parent_directory() {
        use std::os::unix::fs::symlink;

        let dir = unique_temp_dir("symlinks");
        let real_file = dir.join("real.json");
        fs::write(&real_file, r#"{"tokens":{"access_token":"tok"}}"#).unwrap();

        let link_file = dir.join("auth.json");
        symlink(&real_file, &link_file).unwrap();
        assert_eq!(
            inspect_codex_auth_file(&link_file),
            CodexInspectResult::SymlinkRejected
        );

        let real_subdir = dir.join("real_sub");
        fs::create_dir_all(&real_subdir).unwrap();
        fs::write(
            real_subdir.join("auth.json"),
            r#"{"tokens":{"access_token":"tok"}}"#,
        )
        .unwrap();
        let link_dir = dir.join("link_sub");
        symlink(&real_subdir, &link_dir).unwrap();
        assert_eq!(
            inspect_codex_auth_file(&link_dir.join("auth.json")),
            CodexInspectResult::SymlinkRejected
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
