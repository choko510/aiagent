//! Chrome / Edge / Brave Native Messaging local adapter.
//!
//! Restricted to explicitly allowlisted extension IDs and origin/tab/profile/generation
//! tuples, typed read/observe/interact operations only, 4-byte LE Native Messaging framing
//! (`<= 64 KiB`), and strict rejection of cookies, saved passwords, arbitrary JS,
//! raw CDP commands, or raw proxies.

use crate::job_object::ChildJobGuard;
use crate::project_adb::PinnedBinary;
use aiagent_device_exec::CancelToken;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

pub const NATIVE_MESSAGING_HOST_NAME: &str = "dev.choko510.aiagent.chrome_bridge";
pub const DEFAULT_CHROME_EXTENSION_ID: &str = "inippngcnpjkcoceneolaammajgjidkb";
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 64 * 1024;
pub const MAX_SNAPSHOT_ELEMENTS: u16 = 200;
pub const DEFAULT_SNAPSHOT_ELEMENTS: u16 = 80;
pub const MAX_QUERY_ELEMENTS: u16 = 100;
pub const DEFAULT_QUERY_ELEMENTS: u16 = 25;
pub const MIN_WAIT_TIMEOUT_MS: u32 = 100;
pub const MAX_WAIT_TIMEOUT_MS: u32 = 7_000;
pub const DEFAULT_WAIT_TIMEOUT_MS: u32 = 3_000;
pub const MAX_SELECTOR_LEN: usize = 512;
pub const MAX_SCROLL_DELTA: i32 = 50_000;

pub const ALLOWED_PRESS_KEYS: &[&str] = &[
    "Enter",
    "Tab",
    "Escape",
    "Space",
    "Backspace",
    "Delete",
    "Home",
    "End",
    "PageUp",
    "PageDown",
    "ArrowUp",
    "ArrowDown",
    "ArrowLeft",
    "ArrowRight",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ChromeBrowserKind {
    Chrome,
    Edge,
    Brave,
    Chromium,
    #[default]
    Unknown,
}

impl ChromeBrowserKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Edge => "edge",
            Self::Brave => "brave",
            Self::Chromium => "chromium",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_exe_name(exe: &str) -> Self {
        let lower = exe
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(exe)
            .trim()
            .to_ascii_lowercase();
        match lower.as_str() {
            "chrome.exe" | "chrome" | "google-chrome" => Self::Chrome,
            "msedge.exe" | "msedge" | "microsoft-edge" => Self::Edge,
            "brave.exe" | "brave" | "brave-browser" => Self::Brave,
            "chromium.exe" | "chromium" | "vivaldi.exe" | "opera.exe" => Self::Chromium,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChromeBridgeTab {
    pub tab_id: String,
    pub origin: String,
    pub document_generation: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChromeBridgeSession {
    pub instance_id: String,
    pub pid: u32,
    pub browser: ChromeBrowserKind,
    pub extension_id: String,
    pub profile_id: String,
    #[serde(default)]
    pub profile_label: String,
    pub endpoint: String,
    #[serde(default)]
    pub allowed_tabs: Vec<ChromeBridgeTab>,
    pub started_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChromeDriverError {
    ExtensionNotAllowlisted,
    OriginOrTabNotPermitted,
    UserCancelled,
    ForbiddenCapability(&'static str),
    InvalidOperation(&'static str),
    MessageTooLarge,
    InvalidFrame,
    Cancelled(&'static str),
    EffectUnknown(&'static str),
    HostError(String),
}

impl ChromeDriverError {
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Cancelled(_) | Self::EffectUnknown(_))
    }
}

impl std::fmt::Display for ChromeDriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExtensionNotAllowlisted => write!(f, "CHROME_EXTENSION_NOT_ALLOWLISTED"),
            Self::OriginOrTabNotPermitted => write!(f, "CHROME_ORIGIN_OR_TAB_NOT_PERMITTED"),
            Self::UserCancelled => write!(f, "CHROME_USER_CANCELLED"),
            Self::ForbiddenCapability(c) => write!(f, "CHROME_FORBIDDEN_CAPABILITY: {c}"),
            Self::InvalidOperation(c) => write!(f, "CHROME_INVALID_OPERATION: {c}"),
            Self::MessageTooLarge => write!(f, "CHROME_NATIVE_MSG_TOO_LARGE"),
            Self::InvalidFrame => write!(f, "CHROME_NATIVE_MSG_INVALID_FRAME"),
            Self::Cancelled(c) | Self::EffectUnknown(c) => write!(f, "{c}"),
            Self::HostError(m) => write!(f, "CHROME_HOST_ERROR: {m}"),
        }
    }
}

impl std::error::Error for ChromeDriverError {}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChromeTabBinding {
    pub extension_id: String,
    pub origin: String,
    pub profile_id: String,
    pub tab_id: String,
    pub document_generation: String,
}

#[derive(Clone, Debug, Default)]
pub struct ChromeNativePolicy {
    pub allowed_extension_ids: HashSet<String>,
    pub allowed_origins: HashSet<String>,
    pub allowed_tabs: HashSet<ChromeTabBinding>,
    pub user_cancelled: bool,
}

impl ChromeNativePolicy {
    pub fn allow_extension_id(&mut self, ext_id: &str) -> Result<(), ChromeDriverError> {
        if !valid_chrome_extension_id(ext_id) {
            return Err(ChromeDriverError::ExtensionNotAllowlisted);
        }
        self.allowed_extension_ids.insert(ext_id.to_owned());
        Ok(())
    }

    pub fn allow_origin(&mut self, origin: &str) -> Result<(), ChromeDriverError> {
        if !valid_http_origin(origin) {
            return Err(ChromeDriverError::OriginOrTabNotPermitted);
        }
        self.allowed_origins.insert(origin.to_owned());
        Ok(())
    }

    pub fn allow_tab(&mut self, binding: ChromeTabBinding) -> Result<(), ChromeDriverError> {
        if !valid_chrome_extension_id(&binding.extension_id)
            || !self.allowed_extension_ids.contains(&binding.extension_id)
        {
            return Err(ChromeDriverError::ExtensionNotAllowlisted);
        }
        if !valid_http_origin(&binding.origin)
            || !self.allowed_origins.contains(&binding.origin)
            || binding.profile_id.is_empty()
            || binding.tab_id.is_empty()
            || binding.document_generation.is_empty()
        {
            return Err(ChromeDriverError::OriginOrTabNotPermitted);
        }
        self.allowed_tabs.insert(binding);
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ChromeTypedOp {
    Read {
        selector: String,
    },
    Snapshot {
        #[serde(default, rename = "maxElements")]
        max_elements: Option<u16>,
        #[serde(default, rename = "includeText")]
        include_text: Option<bool>,
    },
    QueryElements {
        selector: String,
        #[serde(default)]
        limit: Option<u16>,
    },
    GetPageState,
    WaitForSelector {
        selector: String,
        #[serde(default, rename = "timeoutMs")]
        timeout_ms: Option<u32>,
        #[serde(default)]
        visible: Option<bool>,
    },
    Click {
        selector: String,
    },
    Type {
        selector: String,
        text: String,
        #[serde(default, rename = "clearFirst")]
        clear_first: bool,
    },
    SelectOption {
        selector: String,
        #[serde(default)]
        value: Option<String>,
        #[serde(default)]
        label: Option<String>,
    },
    Scroll {
        #[serde(default)]
        selector: Option<String>,
        #[serde(default, rename = "deltaX")]
        delta_x: i32,
        #[serde(default, rename = "deltaY")]
        delta_y: i32,
    },
    PressKey {
        #[serde(default)]
        selector: Option<String>,
        key: String,
    },
    Navigate {
        url: String,
    },
}

impl ChromeTypedOp {
    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::Read { .. }
                | Self::Snapshot { .. }
                | Self::QueryElements { .. }
                | Self::GetPageState
                | Self::WaitForSelector { .. }
        )
    }

    pub fn op_name(&self) -> &'static str {
        match self {
            Self::Read { .. } => "read",
            Self::Snapshot { .. } => "snapshot",
            Self::QueryElements { .. } => "query_elements",
            Self::GetPageState => "get_page_state",
            Self::WaitForSelector { .. } => "wait_for_selector",
            Self::Click { .. } => "click",
            Self::Type { .. } => "type",
            Self::SelectOption { .. } => "select_option",
            Self::Scroll { .. } => "scroll",
            Self::PressKey { .. } => "press_key",
            Self::Navigate { .. } => "navigate",
        }
    }
}

pub fn valid_chrome_extension_id(ext_id: &str) -> bool {
    ext_id.len() == 32 && ext_id.bytes().all(|b| matches!(b, b'a'..=b'p'))
}

pub fn valid_http_origin(origin: &str) -> bool {
    if origin.is_empty() || origin.len() > 256 || origin.chars().any(char::is_whitespace) {
        return false;
    }
    let Ok(url) = url::Url::parse(origin) else {
        return false;
    };
    matches!(url.scheme(), "https" | "http")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.origin().ascii_serialization() == origin
}

fn validate_selector(selector: &str) -> Result<(), ChromeDriverError> {
    let trimmed = selector.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SELECTOR_LEN {
        return Err(ChromeDriverError::InvalidOperation("INVALID_SELECTOR"));
    }
    Ok(())
}

/// Strictly fences `Navigate` to the exact `binding.origin` of the permitted tab,
/// preventing cross-origin escapes even when other origins exist in `policy.allowed_origins`.
fn validate_navigation_url(
    raw_url: &str,
    binding: &ChromeTabBinding,
) -> Result<String, ChromeDriverError> {
    if raw_url.is_empty() || raw_url.len() > 2048 || raw_url.chars().any(char::is_control) {
        return Err(ChromeDriverError::InvalidOperation("INVALID_NAVIGATE_URL"));
    }
    let parsed = url::Url::parse(raw_url)
        .map_err(|_| ChromeDriverError::InvalidOperation("INVALID_NAVIGATE_URL"))?;
    if !matches!(parsed.scheme(), "https" | "http")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(ChromeDriverError::InvalidOperation(
            "DISALLOWED_NAVIGATE_SCHEME_OR_CREDENTIALS",
        ));
    }
    let origin = parsed.origin().ascii_serialization();
    if origin != binding.origin {
        return Err(ChromeDriverError::OriginOrTabNotPermitted);
    }
    Ok(parsed.to_string())
}

const FORBIDDEN_MARKERS: &[&str] = &[
    "document.cookie",
    "chrome.cookies",
    "storagestate",
    "localstorage",
    "sessionstorage",
    "password",
    "savedpassword",
    "runtime.evaluate",
    "page.addscripttoevaluate",
    "debugger.",
    "network.getcookies",
    "executescript",
    "javascript:",
    "eval(",
    "function(",
    "raw_cdp",
    "cdp_proxy",
];

/// Response-value markers exclude generic English prose words (`password`, `function(`)
/// so normal web pages (e.g., "Forgot password?") do not break read/snapshot responses,
/// while still scrubbing dangerous capability/cookie/storage/CDP payloads and blocking
/// `password` in JSON field names.
const FORBIDDEN_RESPONSE_VALUE_MARKERS: &[&str] = &[
    "document.cookie",
    "chrome.cookies",
    "storagestate",
    "localstorage",
    "sessionstorage",
    "savedpassword",
    "runtime.evaluate",
    "page.addscripttoevaluate",
    "debugger.",
    "network.getcookies",
    "executescript",
    "javascript:",
    "eval(",
    "raw_cdp",
    "cdp_proxy",
];

fn contains_marker(text: &str, markers: &[&'static str]) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    markers
        .iter()
        .copied()
        .find(|marker| lower.contains(marker))
}

pub fn validate_value_safe(val: &Value) -> Result<(), ChromeDriverError> {
    match val {
        Value::String(s) => {
            if contains_marker(s, FORBIDDEN_MARKERS).is_some() {
                return Err(ChromeDriverError::ForbiddenCapability(
                    "COOKIES_PASSWORDS_JS_OR_CDP_FORBIDDEN",
                ));
            }
        }
        Value::Array(arr) => {
            for v in arr {
                validate_value_safe(v)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if contains_marker(k, FORBIDDEN_MARKERS).is_some() {
                    return Err(ChromeDriverError::ForbiddenCapability(
                        "FORBIDDEN_FIELD_IN_CHROME_PAYLOAD",
                    ));
                }
                validate_value_safe(v)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Validates extension responses: forbids all dangerous markers in object keys (including
/// `password`), and forbids cookie/storage/JS/CDP markers in string values while permitting
/// benign page prose like `"Forgot password?"` (password input values are structurally
/// redacted by `content.js`).
pub fn validate_response_value_safe(val: &Value) -> Result<(), ChromeDriverError> {
    match val {
        Value::String(s) => {
            if contains_marker(s, FORBIDDEN_RESPONSE_VALUE_MARKERS).is_some() {
                return Err(ChromeDriverError::ForbiddenCapability(
                    "COOKIES_PASSWORDS_JS_OR_CDP_FORBIDDEN",
                ));
            }
        }
        Value::Array(arr) => {
            for v in arr {
                validate_response_value_safe(v)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if contains_marker(k, FORBIDDEN_MARKERS).is_some() {
                    return Err(ChromeDriverError::ForbiddenCapability(
                        "FORBIDDEN_FIELD_IN_CHROME_PAYLOAD",
                    ));
                }
                validate_response_value_safe(v)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn build_native_request(
    policy: &ChromeNativePolicy,
    binding: &ChromeTabBinding,
    op: &ChromeTypedOp,
) -> Result<Value, ChromeDriverError> {
    if policy.user_cancelled {
        return Err(ChromeDriverError::UserCancelled);
    }
    if !policy.allowed_extension_ids.contains(&binding.extension_id) {
        return Err(ChromeDriverError::ExtensionNotAllowlisted);
    }
    if !policy.allowed_origins.contains(&binding.origin) || !policy.allowed_tabs.contains(binding) {
        return Err(ChromeDriverError::OriginOrTabNotPermitted);
    }
    let payload = match op {
        ChromeTypedOp::Read { selector } => {
            validate_selector(selector)?;
            json!({
                "version": "1.0",
                "op": "read",
                "extensionId": binding.extension_id,
                "origin": binding.origin,
                "profileId": binding.profile_id,
                "tabId": binding.tab_id,
                "documentGeneration": binding.document_generation,
                "selector": selector,
            })
        }
        ChromeTypedOp::Snapshot {
            max_elements,
            include_text,
        } => {
            let max_el = max_elements.unwrap_or(DEFAULT_SNAPSHOT_ELEMENTS);
            if max_el == 0 || max_el > MAX_SNAPSHOT_ELEMENTS {
                return Err(ChromeDriverError::InvalidOperation(
                    "SNAPSHOT_MAX_ELEMENTS_OUT_OF_RANGE",
                ));
            }
            json!({
                "version": "1.0",
                "op": "snapshot",
                "extensionId": binding.extension_id,
                "origin": binding.origin,
                "profileId": binding.profile_id,
                "tabId": binding.tab_id,
                "documentGeneration": binding.document_generation,
                "maxElements": max_el,
                "includeText": include_text.unwrap_or(true),
            })
        }
        ChromeTypedOp::QueryElements { selector, limit } => {
            validate_selector(selector)?;
            let max_items = limit.unwrap_or(DEFAULT_QUERY_ELEMENTS);
            if max_items == 0 || max_items > MAX_QUERY_ELEMENTS {
                return Err(ChromeDriverError::InvalidOperation(
                    "QUERY_LIMIT_OUT_OF_RANGE",
                ));
            }
            json!({
                "version": "1.0",
                "op": "query_elements",
                "extensionId": binding.extension_id,
                "origin": binding.origin,
                "profileId": binding.profile_id,
                "tabId": binding.tab_id,
                "documentGeneration": binding.document_generation,
                "selector": selector,
                "limit": max_items,
            })
        }
        ChromeTypedOp::GetPageState => json!({
            "version": "1.0",
            "op": "get_page_state",
            "extensionId": binding.extension_id,
            "origin": binding.origin,
            "profileId": binding.profile_id,
            "tabId": binding.tab_id,
            "documentGeneration": binding.document_generation,
        }),
        ChromeTypedOp::WaitForSelector {
            selector,
            timeout_ms,
            visible,
        } => {
            validate_selector(selector)?;
            let wait_ms = timeout_ms.unwrap_or(DEFAULT_WAIT_TIMEOUT_MS);
            if !(MIN_WAIT_TIMEOUT_MS..=MAX_WAIT_TIMEOUT_MS).contains(&wait_ms) {
                return Err(ChromeDriverError::InvalidOperation(
                    "WAIT_TIMEOUT_OUT_OF_RANGE",
                ));
            }
            json!({
                "version": "1.0",
                "op": "wait_for_selector",
                "extensionId": binding.extension_id,
                "origin": binding.origin,
                "profileId": binding.profile_id,
                "tabId": binding.tab_id,
                "documentGeneration": binding.document_generation,
                "selector": selector,
                "timeoutMs": wait_ms,
                "visible": visible.unwrap_or(true),
            })
        }
        ChromeTypedOp::Click { selector } => {
            validate_selector(selector)?;
            json!({
                "version": "1.0",
                "op": "click",
                "extensionId": binding.extension_id,
                "origin": binding.origin,
                "profileId": binding.profile_id,
                "tabId": binding.tab_id,
                "documentGeneration": binding.document_generation,
                "selector": selector,
            })
        }
        ChromeTypedOp::Type {
            selector,
            text,
            clear_first,
        } => {
            validate_selector(selector)?;
            let mut obj = json!({
                "version": "1.0",
                "op": "type",
                "extensionId": binding.extension_id,
                "origin": binding.origin,
                "profileId": binding.profile_id,
                "tabId": binding.tab_id,
                "documentGeneration": binding.document_generation,
                "selector": selector,
                "text": text,
            });
            if *clear_first {
                obj["clearFirst"] = Value::Bool(true);
            }
            obj
        }
        ChromeTypedOp::SelectOption {
            selector,
            value,
            label,
        } => {
            validate_selector(selector)?;
            if value.is_none() && label.as_deref().is_none_or(str::is_empty) {
                return Err(ChromeDriverError::InvalidOperation(
                    "SELECT_OPTION_VALUE_OR_LABEL_REQUIRED",
                ));
            }
            json!({
                "version": "1.0",
                "op": "select_option",
                "extensionId": binding.extension_id,
                "origin": binding.origin,
                "profileId": binding.profile_id,
                "tabId": binding.tab_id,
                "documentGeneration": binding.document_generation,
                "selector": selector,
                "value": value,
                "label": label,
            })
        }
        ChromeTypedOp::Scroll {
            selector,
            delta_x,
            delta_y,
        } => {
            if let Some(sel) = selector.as_deref() {
                validate_selector(sel)?;
            }
            if delta_x.unsigned_abs() > MAX_SCROLL_DELTA as u32
                || delta_y.unsigned_abs() > MAX_SCROLL_DELTA as u32
            {
                return Err(ChromeDriverError::InvalidOperation(
                    "SCROLL_DELTA_OUT_OF_RANGE",
                ));
            }
            json!({
                "version": "1.0",
                "op": "scroll",
                "extensionId": binding.extension_id,
                "origin": binding.origin,
                "profileId": binding.profile_id,
                "tabId": binding.tab_id,
                "documentGeneration": binding.document_generation,
                "selector": selector,
                "deltaX": delta_x,
                "deltaY": delta_y,
            })
        }
        ChromeTypedOp::PressKey { selector, key } => {
            if let Some(sel) = selector.as_deref() {
                validate_selector(sel)?;
            }
            if !ALLOWED_PRESS_KEYS.contains(&key.as_str()) {
                return Err(ChromeDriverError::InvalidOperation(
                    "PRESS_KEY_NOT_ALLOWLISTED",
                ));
            }
            json!({
                "version": "1.0",
                "op": "press_key",
                "extensionId": binding.extension_id,
                "origin": binding.origin,
                "profileId": binding.profile_id,
                "tabId": binding.tab_id,
                "documentGeneration": binding.document_generation,
                "selector": selector,
                "key": key,
            })
        }
        ChromeTypedOp::Navigate { url } => {
            if contains_marker(url, FORBIDDEN_MARKERS).is_some() {
                return Err(ChromeDriverError::ForbiddenCapability(
                    "COOKIES_PASSWORDS_JS_OR_CDP_FORBIDDEN",
                ));
            }
            let normalized = validate_navigation_url(url, binding)?;
            json!({
                "version": "1.0",
                "op": "navigate",
                "extensionId": binding.extension_id,
                "origin": binding.origin,
                "profileId": binding.profile_id,
                "tabId": binding.tab_id,
                "documentGeneration": binding.document_generation,
                "url": normalized,
            })
        }
    };
    validate_value_safe(&payload)?;
    Ok(payload)
}

pub fn encode_native_message(payload: &Value) -> Result<Vec<u8>, ChromeDriverError> {
    let body = serde_json::to_vec(payload).map_err(|_| ChromeDriverError::InvalidFrame)?;
    if body.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(ChromeDriverError::MessageTooLarge);
    }
    let len = u32::try_from(body.len()).map_err(|_| ChromeDriverError::MessageTooLarge)?;
    let mut framed = Vec::with_capacity(4 + body.len());
    framed.extend_from_slice(&len.to_le_bytes());
    framed.extend_from_slice(&body);
    Ok(framed)
}

pub fn read_native_message<R: Read>(reader: &mut R) -> Result<Value, ChromeDriverError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|_| ChromeDriverError::InvalidFrame)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(ChromeDriverError::MessageTooLarge);
    }
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .map_err(|_| ChromeDriverError::InvalidFrame)?;
    let val: Value = serde_json::from_slice(&body).map_err(|_| ChromeDriverError::InvalidFrame)?;
    validate_response_value_safe(&val)?;
    Ok(val)
}

pub struct ChromeNativeHost {
    pin: PinnedBinary,
    bridge_dir: Option<PathBuf>,
}

impl ChromeNativeHost {
    pub fn new(pin: PinnedBinary) -> Self {
        Self {
            pin,
            bridge_dir: None,
        }
    }

    pub fn with_bridge_dir(pin: PinnedBinary, bridge_dir: PathBuf) -> Self {
        Self {
            pin,
            bridge_dir: Some(bridge_dir),
        }
    }

    pub fn invoke_typed(
        &self,
        policy: &ChromeNativePolicy,
        binding: &ChromeTabBinding,
        op: &ChromeTypedOp,
        timeout: Duration,
    ) -> Result<Value, ChromeDriverError> {
        self.invoke_typed_cancellable(policy, binding, op, timeout, None)
    }

    pub fn invoke_typed_cancellable(
        &self,
        policy: &ChromeNativePolicy,
        binding: &ChromeTabBinding,
        op: &ChromeTypedOp,
        timeout: Duration,
        cancel: Option<&CancelToken>,
    ) -> Result<Value, ChromeDriverError> {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(ChromeDriverError::Cancelled("CHROME_CANCELLED_PRE_SEND"));
        }
        let is_write = !op.is_read_only();
        let req = build_native_request(policy, binding, op)?;
        let framed = encode_native_message(&req)?;
        let bin = self
            .pin
            .verify()
            .map_err(|e| ChromeDriverError::HostError(e.to_string()))?;

        let mut cmd = Command::new(bin);
        cmd.arg(format!("chrome-extension://{}/", binding.extension_id))
            .arg("--invoke")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", sys_root);
        }
        #[cfg(unix)]
        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
            cmd.env("XDG_RUNTIME_DIR", xdg);
        }
        if let Some(dir) = &self.bridge_dir {
            cmd.env("AIAGENT_CHROME_BRIDGE_DIR", dir);
        }
        let child = cmd
            .spawn()
            .map_err(|e| ChromeDriverError::HostError(e.to_string()))?;
        let mut guard =
            ChildJobGuard::bind(child).map_err(|e| ChromeDriverError::HostError(e.to_string()))?;

        let (mut stdin, mut stdout) = {
            let ch = guard
                .child_mut()
                .ok_or_else(|| ChromeDriverError::HostError("child missing".into()))?;
            (
                ch.stdin
                    .take()
                    .ok_or_else(|| ChromeDriverError::HostError("stdin missing".into()))?,
                ch.stdout
                    .take()
                    .ok_or_else(|| ChromeDriverError::HostError("stdout missing".into()))?,
            )
        };
        stdin
            .write_all(&framed)
            .and_then(|()| stdin.flush())
            .map_err(|e| {
                if is_write {
                    ChromeDriverError::EffectUnknown("CHROME_WRITE_LOST_ACK")
                } else {
                    ChromeDriverError::HostError(e.to_string())
                }
            })?;
        drop(stdin);

        // RSK-06: Drain bounded stdout concurrently with wait_bounded(timeout) so a host
        // writing more than the OS pipe buffer (up to MAX_NATIVE_MESSAGE_BYTES) cannot
        // deadlock waiting on the parent to read before exiting.
        let reader = std::thread::spawn(move || read_native_message(&mut stdout));
        let wait_res = guard
            .wait_bounded_cancellable(timeout, cancel)
            .map_err(|e| match e.code {
                "CHILD_CANCELLED" => {
                    if is_write {
                        ChromeDriverError::EffectUnknown("CHROME_WRITE_CANCELLED_IN_FLIGHT")
                    } else {
                        ChromeDriverError::Cancelled("CHROME_CANCELLED_IN_FLIGHT")
                    }
                }
                "CHILD_TIMEOUT" => {
                    if is_write {
                        ChromeDriverError::EffectUnknown("CHROME_WRITE_TIMEOUT_IN_FLIGHT")
                    } else {
                        ChromeDriverError::HostError(e.to_string())
                    }
                }
                _ => ChromeDriverError::HostError(e.to_string()),
            });
        let read_res = reader.join().map_err(|_| {
            if is_write {
                ChromeDriverError::EffectUnknown("CHROME_WRITE_LOST_ACK")
            } else {
                ChromeDriverError::HostError("stdout reader thread panicked".into())
            }
        })?;
        wait_res?;
        match read_res {
            Ok(val) => Ok(val),
            Err(_) if is_write => Err(ChromeDriverError::EffectUnknown("CHROME_WRITE_LOST_ACK")),
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_policy_and_binding() -> (ChromeNativePolicy, ChromeTabBinding) {
        let ext = "abcdefghijklmnopabcdefghijklmnop".to_string();
        let binding = ChromeTabBinding {
            extension_id: ext.clone(),
            origin: "https://app.example.com".into(),
            profile_id: "profile-1".into(),
            tab_id: "tab-42".into(),
            document_generation: "doc-gen-7".into(),
        };
        let mut policy = ChromeNativePolicy::default();
        policy.allow_extension_id(&ext).unwrap();
        policy.allow_origin("https://app.example.com").unwrap();
        policy.allow_tab(binding.clone()).unwrap();
        (policy, binding)
    }

    #[test]
    fn enforces_extension_origin_tab_and_forbids_cookies_passwords_js_cdp() {
        let (mut policy, binding) = sample_policy_and_binding();
        assert!(build_native_request(
            &policy,
            &binding,
            &ChromeTypedOp::Read {
                selector: "#status".into(),
            }
        )
        .is_ok());

        let mut other_ext = binding.clone();
        other_ext.extension_id = "pppppppppppppppppppppppppppppppp".into();
        assert_eq!(
            build_native_request(
                &policy,
                &other_ext,
                &ChromeTypedOp::Click {
                    selector: "#btn".into(),
                }
            ),
            Err(ChromeDriverError::ExtensionNotAllowlisted)
        );

        let mut other_origin = binding.clone();
        other_origin.origin = "https://evil.example.com".into();
        assert_eq!(
            build_native_request(
                &policy,
                &other_origin,
                &ChromeTypedOp::Click {
                    selector: "#btn".into(),
                }
            ),
            Err(ChromeDriverError::OriginOrTabNotPermitted)
        );

        for forbidden_payload in [
            ChromeTypedOp::Type {
                selector: "#in".into(),
                text: "document.cookie".into(),
                clear_first: false,
            },
            ChromeTypedOp::Read {
                selector: "Runtime.evaluate('1+1')".into(),
            },
            ChromeTypedOp::Click {
                selector: "javascript:alert(1)".into(),
            },
            ChromeTypedOp::Read {
                selector: "savedPassword".into(),
            },
            ChromeTypedOp::Navigate {
                url: "javascript:alert(1)".into(),
            },
        ] {
            assert!(matches!(
                build_native_request(&policy, &binding, &forbidden_payload),
                Err(ChromeDriverError::ForbiddenCapability(_))
            ));
        }

        policy.user_cancelled = true;
        assert_eq!(
            build_native_request(
                &policy,
                &binding,
                &ChromeTypedOp::Read {
                    selector: "#status".into(),
                }
            ),
            Err(ChromeDriverError::UserCancelled)
        );
    }

    #[test]
    fn extended_typed_ops_enforce_bounds_read_only_and_origin_fencing() {
        let (mut policy, binding) = sample_policy_and_binding();
        // Add a second allowed origin to verify Navigate still fences strictly to binding.origin.
        policy.allow_origin("https://admin.example.com").unwrap();

        // Read-only classification
        assert!(ChromeTypedOp::Snapshot {
            max_elements: None,
            include_text: None,
        }
        .is_read_only());
        assert!(ChromeTypedOp::QueryElements {
            selector: "button".into(),
            limit: Some(10),
        }
        .is_read_only());
        assert!(ChromeTypedOp::GetPageState.is_read_only());
        assert!(ChromeTypedOp::WaitForSelector {
            selector: "#ready".into(),
            timeout_ms: Some(1500),
            visible: Some(true),
        }
        .is_read_only());

        // Write classification
        assert!(!ChromeTypedOp::SelectOption {
            selector: "#country".into(),
            value: Some("JP".into()),
            label: None,
        }
        .is_read_only());
        assert!(!ChromeTypedOp::Scroll {
            selector: None,
            delta_x: 0,
            delta_y: 400,
        }
        .is_read_only());
        assert!(!ChromeTypedOp::PressKey {
            selector: Some("#search".into()),
            key: "Enter".into(),
        }
        .is_read_only());
        assert!(!ChromeTypedOp::Navigate {
            url: "https://app.example.com/settings".into(),
        }
        .is_read_only());

        // Valid requests succeed
        let snap = build_native_request(
            &policy,
            &binding,
            &ChromeTypedOp::Snapshot {
                max_elements: Some(50),
                include_text: Some(true),
            },
        )
        .unwrap();
        assert_eq!(snap["op"], "snapshot");
        assert_eq!(snap["maxElements"], 50);

        let nav = build_native_request(
            &policy,
            &binding,
            &ChromeTypedOp::Navigate {
                url: "https://app.example.com/dashboard?tab=1".into(),
            },
        )
        .unwrap();
        assert_eq!(nav["op"], "navigate");

        // Cross-origin navigate to another policy-allowed origin MUST be rejected
        assert_eq!(
            build_native_request(
                &policy,
                &binding,
                &ChromeTypedOp::Navigate {
                    url: "https://admin.example.com/users".into(),
                },
            ),
            Err(ChromeDriverError::OriginOrTabNotPermitted)
        );

        // Scroll i32::MIN must not panic or bypass bounds check
        assert_eq!(
            build_native_request(
                &policy,
                &binding,
                &ChromeTypedOp::Scroll {
                    selector: None,
                    delta_x: i32::MIN,
                    delta_y: 0,
                },
            ),
            Err(ChromeDriverError::InvalidOperation(
                "SCROLL_DELTA_OUT_OF_RANGE"
            ))
        );

        // Bounds & allowlist rejections
        assert_eq!(
            build_native_request(
                &policy,
                &binding,
                &ChromeTypedOp::Snapshot {
                    max_elements: Some(MAX_SNAPSHOT_ELEMENTS + 1),
                    include_text: None,
                },
            ),
            Err(ChromeDriverError::InvalidOperation(
                "SNAPSHOT_MAX_ELEMENTS_OUT_OF_RANGE"
            ))
        );
        assert_eq!(
            build_native_request(
                &policy,
                &binding,
                &ChromeTypedOp::WaitForSelector {
                    selector: "#x".into(),
                    timeout_ms: Some(MAX_WAIT_TIMEOUT_MS + 1),
                    visible: None,
                },
            ),
            Err(ChromeDriverError::InvalidOperation(
                "WAIT_TIMEOUT_OUT_OF_RANGE"
            ))
        );
        assert_eq!(
            build_native_request(
                &policy,
                &binding,
                &ChromeTypedOp::PressKey {
                    selector: None,
                    key: "Control+W".into(),
                },
            ),
            Err(ChromeDriverError::InvalidOperation(
                "PRESS_KEY_NOT_ALLOWLISTED"
            ))
        );
        assert_eq!(
            build_native_request(
                &policy,
                &binding,
                &ChromeTypedOp::SelectOption {
                    selector: "#sel".into(),
                    value: None,
                    label: None,
                },
            ),
            Err(ChromeDriverError::InvalidOperation(
                "SELECT_OPTION_VALUE_OR_LABEL_REQUIRED"
            ))
        );
    }

    #[test]
    fn response_validation_allows_benign_prose_but_blocks_sensitive_fields_and_apis() {
        let benign = json!({
            "ok": true,
            "data": { "text": "Forgot password? Click here to reset." }
        });
        assert!(validate_response_value_safe(&benign).is_ok());

        let leak_key = json!({
            "ok": true,
            "password": "secret"
        });
        assert!(matches!(
            validate_response_value_safe(&leak_key),
            Err(ChromeDriverError::ForbiddenCapability(_))
        ));

        let leak_cookie = json!({
            "ok": true,
            "data": "document.cookie=abc"
        });
        assert!(matches!(
            validate_response_value_safe(&leak_cookie),
            Err(ChromeDriverError::ForbiddenCapability(_))
        ));
    }

    #[test]
    fn detects_browser_kinds_from_exe_names() {
        assert_eq!(
            ChromeBrowserKind::from_exe_name(
                r"C:\Program Files\Google\Chrome\Application\chrome.exe"
            ),
            ChromeBrowserKind::Chrome
        );
        assert_eq!(
            ChromeBrowserKind::from_exe_name(
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
            ),
            ChromeBrowserKind::Edge
        );
        assert_eq!(
            ChromeBrowserKind::from_exe_name("brave.exe"),
            ChromeBrowserKind::Brave
        );
        assert_eq!(
            ChromeBrowserKind::from_exe_name("vivaldi.exe"),
            ChromeBrowserKind::Chromium
        );
        assert_eq!(
            ChromeBrowserKind::from_exe_name("notepad.exe"),
            ChromeBrowserKind::Unknown
        );
    }

    #[test]
    fn native_messaging_framing_roundtrip_and_limit() {
        let (policy, binding) = sample_policy_and_binding();
        let req = build_native_request(
            &policy,
            &binding,
            &ChromeTypedOp::Click {
                selector: "#submit".into(),
            },
        )
        .unwrap();
        let framed = encode_native_message(&req).unwrap();
        let mut cursor = Cursor::new(framed);
        let decoded = read_native_message(&mut cursor).unwrap();
        assert_eq!(decoded, req);

        // Oversized header must be rejected.
        let bad_len = ((MAX_NATIVE_MESSAGE_BYTES as u32) + 1).to_le_bytes();
        let mut bad_cursor = Cursor::new(bad_len);
        assert_eq!(
            read_native_message(&mut bad_cursor),
            Err(ChromeDriverError::MessageTooLarge)
        );
    }

    #[cfg(unix)]
    #[test]
    fn invoke_typed_reads_large_response_concurrently_without_pipe_deadlock() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("aiagent-chrome-rsk06-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script_path = dir.join("fake_native_host.sh");
        // Emit a ~60 KiB valid native-messaging framed JSON response (exceeds typical pipe chunks
        // and exercises concurrent stdout draining before child exit).
        let script = r#"#!/bin/sh
cat >/dev/null
python3 - << 'PYEOF'
import json, struct, sys
body = json.dumps({"ok": True, "payload": "x" * 58000}).encode("utf-8")
sys.stdout.buffer.write(struct.pack("<I", len(body)) + body)
sys.stdout.buffer.flush()
PYEOF
"#;
        std::fs::write(&script_path, script).unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let digest = hex_digest_bytes(&Sha256::digest(std::fs::read(&script_path).unwrap()));
        let pin = PinnedBinary {
            path: script_path.clone(),
            expected_sha256: digest,
        };
        let host = ChromeNativeHost::new(pin);
        let (policy, binding) = sample_policy_and_binding();
        let resp = host
            .invoke_typed(
                &policy,
                &binding,
                &ChromeTypedOp::Read {
                    selector: "#large".into(),
                },
                Duration::from_secs(5),
            )
            .unwrap();
        assert_eq!(resp["ok"], Value::Bool(true));
        assert_eq!(resp["payload"].as_str().unwrap().len(), 58000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn hex_digest_bytes(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}
