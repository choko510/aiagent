//! Scoped Win32 real driver (`#[cfg(windows)]`) + safe non-Windows stub.
//!
//! Enforces strict window allowlisting, blocks password/credential/UAC/protected/browser
//! windows, forbids default full-screen always-on capture, and gates capture/OCR/save/send
//! behind separate explicit user consents and canonical payload digests.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use zeroize::Zeroizing;

use aiagent_device_core::protocol::hex_digest;

const MAX_ROI_DIM_PX: u32 = 4096;
const MAX_ROI_BYTES: usize = 4096 * 4096 * 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl WindowRect {
    pub fn width(self) -> i32 {
        self.right.saturating_sub(self.left)
    }

    pub fn height(self) -> i32 {
        self.bottom.saturating_sub(self.top)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoiRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl RoiRect {
    pub fn validate_for_window(self, rect: WindowRect) -> Result<(), Win32DriverError> {
        if self.width == 0
            || self.height == 0
            || self.width > MAX_ROI_DIM_PX
            || self.height > MAX_ROI_DIM_PX
        {
            return Err(Win32DriverError::InvalidRoi("ROI_DIMENSIONS_OUT_OF_RANGE"));
        }
        let win_w = rect.width();
        let win_h = rect.height();
        if win_w <= 0 || win_h <= 0 {
            return Err(Win32DriverError::InvalidRoi(
                "WINDOW_NOT_VISIBLE_OR_ZERO_SIZE",
            ));
        }
        let end_x = self
            .x
            .checked_add(self.width)
            .ok_or(Win32DriverError::InvalidRoi("ROI_OVERFLOW"))?;
        let end_y = self
            .y
            .checked_add(self.height)
            .ok_or(Win32DriverError::InvalidRoi("ROI_OVERFLOW"))?;
        if end_x > win_w as u32 || end_y > win_h as u32 {
            return Err(Win32DriverError::InvalidRoi("ROI_EXCEEDS_WINDOW_BOUNDS"));
        }
        let byte_len = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or(Win32DriverError::InvalidRoi("ROI_BYTE_OVERFLOW"))?;
        if byte_len > MAX_ROI_BYTES {
            return Err(Win32DriverError::InvalidRoi("ROI_TOO_LARGE"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowSensitivity {
    Permitted,
    BlockedPasswordInput,
    BlockedCredentialDialog,
    BlockedUacSecureDesktop,
    BlockedProtectedContent,
    BlockedBrowserBoundary,
    BlockedUnpermittedTarget,
    BlockedNonInteractiveSession,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowInfo {
    pub hwnd: u64,
    pub pid: u32,
    pub tid: u32,
    pub process_name: String,
    pub executable_path: Option<String>,
    pub title: String,
    pub class_name: String,
    pub rect: WindowRect,
    pub dpi: u32,
    pub monitor_id: String,
    pub is_foreground: bool,
    pub is_visible: bool,
    pub is_minimized: bool,
    pub display_affinity: u32,
    pub process_start_time_100ns: u64,
    pub window_generation: String,
    pub sensitivity: WindowSensitivity,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopInputConsent {
    pub allow_input: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DesktopInputAction {
    Click { x: i32, y: i32 },
    TypeText { text: String },
    KeyPress { key: String },
}

impl DesktopInputAction {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Click { .. } => "click",
            Self::TypeText { .. } => "type_text",
            Self::KeyPress { .. } => "key_press",
        }
    }

    pub fn validate(&self) -> Result<(), Win32DriverError> {
        match self {
            Self::Click { x, y } => {
                if *x < 0 || *y < 0 || *x > 32768 || *y > 32768 {
                    return Err(Win32DriverError::InvalidRoi(
                        "INPUT_COORDINATES_OUT_OF_RANGE",
                    ));
                }
                Ok(())
            }
            Self::TypeText { text } => {
                if text.is_empty() || text.len() > 256 || text.chars().any(|c| c.is_control()) {
                    return Err(Win32DriverError::InvalidRoi("INPUT_TEXT_INVALID"));
                }
                Ok(())
            }
            Self::KeyPress { key } => {
                let ok = matches!(
                    key.as_str(),
                    "Enter"
                        | "Tab"
                        | "Escape"
                        | "Backspace"
                        | "Space"
                        | "ArrowUp"
                        | "ArrowDown"
                        | "ArrowLeft"
                        | "ArrowRight"
                );
                if !ok {
                    return Err(Win32DriverError::InvalidRoi("INPUT_KEY_NOT_ALLOWLISTED"));
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopInputReceipt {
    pub window_generation: String,
    pub action_kind: String,
    pub foreground_verified: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureConsent {
    pub allow_enumerate: bool,
    pub allow_capture_roi: bool,
    pub allow_ocr: bool,
    pub allow_save: bool,
    pub allow_cloud_send: bool,
    pub expected_consent_payload_sha256: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Win32PermittedTargets {
    pub allowed_process_names: HashSet<String>,
    pub allowed_window_generations: HashSet<String>,
}

impl Win32PermittedTargets {
    pub fn allow_process(&mut self, process_exe_name: &str) -> Result<(), Win32DriverError> {
        let norm = normalize_exe_name(process_exe_name);
        if norm.is_empty() || is_browser_process(&norm) || is_sensitive_process(&norm) {
            return Err(Win32DriverError::BlockedTarget(
                "FORBIDDEN_PROCESS_ALLOWLIST_ENTRY",
            ));
        }
        self.allowed_process_names.insert(norm);
        Ok(())
    }

    pub fn allow_window_generation(&mut self, generation: &str) -> Result<(), Win32DriverError> {
        if generation.is_empty()
            || generation.len() > 256
            || generation.chars().any(char::is_control)
        {
            return Err(Win32DriverError::BlockedTarget("INVALID_WINDOW_GENERATION"));
        }
        self.allowed_window_generations
            .insert(generation.to_owned());
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Win32DriverError {
    UnsupportedPlatform,
    NonInteractiveSession(&'static str),
    ConsentRequired(&'static str),
    BlockedTarget(&'static str),
    InvalidRoi(&'static str),
    TargetChangedDuringCapture,
    EffectUnknown(&'static str),
    OsError(String),
}

impl Win32DriverError {
    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::EffectUnknown(_))
    }
}

impl std::fmt::Display for Win32DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedPlatform => write!(f, "WIN32_DRIVER_UNSUPPORTED_PLATFORM"),
            Self::NonInteractiveSession(c)
            | Self::ConsentRequired(c)
            | Self::BlockedTarget(c)
            | Self::InvalidRoi(c)
            | Self::EffectUnknown(c) => write!(f, "{c}"),
            Self::TargetChangedDuringCapture => write!(f, "TARGET_CHANGED_DURING_CAPTURE"),
            Self::OsError(e) => write!(f, "WIN32_OS_ERROR: {e}"),
        }
    }
}

impl std::error::Error for Win32DriverError {}

pub struct CapturedRoi {
    pub window_generation: String,
    pub roi: RoiRect,
    pub dpi: u32,
    pub frame_sha256: String,
    /// BGRA pixels held exclusively in a zeroizing memory buffer (never full screen).
    pub bgra_pixels: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OcrGateOutput {
    pub window_generation: String,
    pub frame_sha256: String,
    pub dpi: u32,
    pub roi: RoiRect,
    pub ocr_text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudSendPrepared {
    pub consent_payload_sha256: String,
    pub payload_bytes: Vec<u8>,
}

pub fn normalize_exe_name(name: &str) -> String {
    std::path::Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase()
}

pub fn is_browser_process(exe: &str) -> bool {
    matches!(
        normalize_exe_name(exe).as_str(),
        "chrome.exe"
            | "msedge.exe"
            | "brave.exe"
            | "firefox.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "chromium.exe"
            | "arc.exe"
            | "iexplore.exe"
            | "msedgewebview2.exe"
    )
}

pub fn is_sensitive_process(exe: &str) -> bool {
    matches!(
        normalize_exe_name(exe).as_str(),
        "logonui.exe"
            | "consent.exe"
            | "credentialuibroker.exe"
            | "winlogon.exe"
            | "lockapp.exe"
            | "keepass.exe"
            | "keepassxc.exe"
            | "1password.exe"
            | "bitwarden.exe"
            | "lastpass.exe"
            | "dashlane.exe"
            | "lsass.exe"
    )
}

pub fn classify_window(info: &WindowInfo, permitted: &Win32PermittedTargets) -> WindowSensitivity {
    let exe = normalize_exe_name(&info.process_name);
    if exe == "logonui.exe" || exe == "consent.exe" || exe == "winlogon.exe" || exe == "lockapp.exe"
    {
        return WindowSensitivity::BlockedUacSecureDesktop;
    }
    if exe == "credentialuibroker.exe" || is_sensitive_process(&exe) {
        return WindowSensitivity::BlockedCredentialDialog;
    }
    if info.display_affinity != 0 {
        return WindowSensitivity::BlockedProtectedContent;
    }
    if is_browser_process(&exe) {
        return WindowSensitivity::BlockedBrowserBoundary;
    }
    let class_lower = info.class_name.to_ascii_lowercase();
    if class_lower.contains("credential") || class_lower.contains("password") {
        return WindowSensitivity::BlockedPasswordInput;
    }
    let title_lower = info.title.to_lowercase();
    for kw in [
        "password",
        "passphrase",
        "pin code",
        "2fa",
        "mfa",
        "one-time",
        "otp",
        "credential",
        "windows security",
        "user account control",
        "bitlocker",
        "パスワード",
        "暗証番号",
        "認証コード",
        "資格情報",
        "ユーザー アカウント制御",
    ] {
        if title_lower.contains(kw) {
            return WindowSensitivity::BlockedPasswordInput;
        }
    }

    let process_ok = !exe.is_empty() && permitted.allowed_process_names.contains(&exe);
    let gen_ok = permitted
        .allowed_window_generations
        .contains(&info.window_generation);
    if process_ok && (permitted.allowed_window_generations.is_empty() || gen_ok) {
        WindowSensitivity::Permitted
    } else {
        WindowSensitivity::BlockedUnpermittedTarget
    }
}

pub fn gate_ocr_export(
    capture: &CapturedRoi,
    consent: &CaptureConsent,
    recognized_text: &str,
) -> Result<OcrGateOutput, Win32DriverError> {
    if !consent.allow_ocr {
        return Err(Win32DriverError::ConsentRequired("OCR_CONSENT_REQUIRED"));
    }
    Ok(OcrGateOutput {
        window_generation: capture.window_generation.clone(),
        frame_sha256: capture.frame_sha256.clone(),
        dpi: capture.dpi,
        roi: capture.roi,
        ocr_text: recognized_text.to_owned(),
    })
}

pub fn gate_save_roi<'a>(
    capture: &'a CapturedRoi,
    consent: &CaptureConsent,
) -> Result<&'a [u8], Win32DriverError> {
    if !consent.allow_save {
        return Err(Win32DriverError::ConsentRequired("SAVE_CONSENT_REQUIRED"));
    }
    Ok(capture.bgra_pixels.as_slice())
}

pub fn gate_cloud_send(
    capture: &CapturedRoi,
    consent: &CaptureConsent,
    sanitized_payload: Vec<u8>,
) -> Result<CloudSendPrepared, Win32DriverError> {
    if !consent.allow_cloud_send {
        return Err(Win32DriverError::ConsentRequired(
            "CLOUD_SEND_CONSENT_REQUIRED",
        ));
    }
    let Some(expected) = consent.expected_consent_payload_sha256.as_deref() else {
        return Err(Win32DriverError::ConsentRequired(
            "CONSENT_PAYLOAD_DIGEST_REQUIRED",
        ));
    };
    let actual = hex_digest(&Sha256::digest(&sanitized_payload));
    if actual != expected {
        return Err(Win32DriverError::ConsentRequired(
            "CONSENT_PAYLOAD_DIGEST_MISMATCH",
        ));
    }
    let _ = capture.frame_sha256;
    Ok(CloudSendPrepared {
        consent_payload_sha256: actual,
        payload_bytes: sanitized_payload,
    })
}

/// Cross-platform deterministic verifier for Win32 DesktopInput pre-send vs post-send
/// effect safety (R8-06): distinguishes pre-send fail-closed denials from post-send UNKNOWN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopInputSafetySnapshot {
    pub desktop_name: String,
    pub target_window: WindowInfo,
    pub foreground_hwnd: u64,
    pub point_owner_root_hwnd: Option<u64>,
}

pub fn verify_input_preconditions(
    target_generation: &str,
    action: &DesktopInputAction,
    permitted: &Win32PermittedTargets,
    consent: &DesktopInputConsent,
    snap: &DesktopInputSafetySnapshot,
) -> Result<(), Win32DriverError> {
    if !consent.allow_input {
        return Err(Win32DriverError::ConsentRequired(
            "DESKTOP_INPUT_CONSENT_REQUIRED",
        ));
    }
    action.validate()?;
    if !snap.desktop_name.eq_ignore_ascii_case("default") {
        return Err(Win32DriverError::NonInteractiveSession(
            "SECURE_OR_LOCKED_DESKTOP",
        ));
    }
    let sensitivity = classify_window(&snap.target_window, permitted);
    if sensitivity != WindowSensitivity::Permitted {
        return Err(Win32DriverError::BlockedTarget(
            "TARGET_WINDOW_SENSITIVE_OR_BLOCKED",
        ));
    }
    if snap.target_window.window_generation != target_generation {
        return Err(Win32DriverError::BlockedTarget(
            "TARGET_WINDOW_GENERATION_MISMATCH",
        ));
    }
    if snap.target_window.is_minimized || !snap.target_window.is_visible {
        return Err(Win32DriverError::BlockedTarget(
            "TARGET_WINDOW_BLOCKED_OR_NOT_VISIBLE",
        ));
    }
    if snap.foreground_hwnd != snap.target_window.hwnd {
        return Err(Win32DriverError::BlockedTarget(
            "TARGET_WINDOW_NOT_FOREGROUND",
        ));
    }
    if let DesktopInputAction::Click { x, y } = action {
        if *x >= snap.target_window.rect.width() || *y >= snap.target_window.rect.height() {
            return Err(Win32DriverError::InvalidRoi("INPUT_CLICK_OUTSIDE_WINDOW"));
        }
        match snap.point_owner_root_hwnd {
            Some(owner_hwnd) if owner_hwnd == snap.target_window.hwnd => {}
            _ => return Err(Win32DriverError::BlockedTarget("TARGET_WINDOW_OCCLUDED")),
        }
    }
    Ok(())
}

pub fn verify_input_post_send(
    expected_count: usize,
    sent_count: usize,
    before: &WindowInfo,
    after_desktop_name: &str,
    after_window: &WindowInfo,
    after_foreground_hwnd: u64,
    permitted: &Win32PermittedTargets,
) -> Result<(), Win32DriverError> {
    if expected_count > 0 && sent_count == 0 {
        return Err(Win32DriverError::OsError("SEND_INPUT_ZERO_SENT".into()));
    }
    if sent_count < expected_count {
        return Err(Win32DriverError::EffectUnknown("PARTIAL_SEND_INPUT"));
    }
    if !after_desktop_name.eq_ignore_ascii_case("default") {
        return Err(Win32DriverError::EffectUnknown(
            "DESKTOP_CHANGED_AFTER_INPUT",
        ));
    }
    let after_sens = classify_window(after_window, permitted);
    if after_foreground_hwnd != before.hwnd
        || after_window.window_generation != before.window_generation
        || after_sens != WindowSensitivity::Permitted
    {
        return Err(Win32DriverError::EffectUnknown(
            "TARGET_CHANGED_AFTER_INPUT",
        ));
    }
    Ok(())
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in bytes {
        s1 = (s1 + b as u32) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(chunk_type);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32_ieee(&crc_input).to_be_bytes());
}

/// Pure-Rust PNG encoder (uncompressed zlib stored blocks, zero extra Cargo deps)
/// converting BGRA ROI pixels into a valid `image/png` payload for AI vision consumption (R8-07).
pub fn encode_bgra_to_png(
    width: u32,
    height: u32,
    bgra: &[u8],
) -> Result<Vec<u8>, Win32DriverError> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or(Win32DriverError::InvalidRoi("PNG_SIZE_OVERFLOW"))?;
    if width == 0 || height == 0 || bgra.len() != expected {
        return Err(Win32DriverError::InvalidRoi("INVALID_BGRA_BUFFER"));
    }
    let row_bytes = (width as usize) * 4;
    let mut raw = Vec::with_capacity((row_bytes + 1) * (height as usize));
    for y in 0..(height as usize) {
        raw.push(0u8);
        let row = &bgra[y * row_bytes..(y + 1) * row_bytes];
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for px in row.chunks_exact(4) {
            raw.push(px[2]);
            raw.push(px[1]);
            raw.push(px[0]);
            raw.push(px[3]);
        }
    }
    let mut zlib = Vec::with_capacity(raw.len() + 6 + (raw.len() / 65535 + 1) * 5);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut pos = 0usize;
    while pos < raw.len() {
        let chunk_len = (raw.len() - pos).min(65535);
        let is_final = pos + chunk_len >= raw.len();
        zlib.push(if is_final { 0x01 } else { 0x00 });
        let len16 = chunk_len as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(64 + zlib.len());
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8);
    ihdr.push(6);
    ihdr.push(0);
    ihdr.push(0);
    ihdr.push(0);
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    push_png_chunk(&mut png, b"IDAT", &zlib);
    push_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(windows)]
mod platform {
    use super::*;
    use core::ffi::c_void;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    const DESKTOP_READOBJECTS: u32 = 0x0001;
    const UOI_NAME: u32 = 2;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    const PW_RENDERFULLCONTENT: u32 = 0x0000_0002;
    const DIB_RGB_COLORS: u32 = 0;
    const SRCCOPY: u32 = 0x00CC_0020;

    #[repr(C)]
    #[derive(Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct MonitorInfoExW {
        cb_size: u32,
        rc_monitor: Rect,
        rc_work: Rect,
        dw_flags: u32,
        sz_device: [u16; 32],
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1],
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            callback: unsafe extern "system" fn(*mut c_void, isize) -> i32,
            lparam: isize,
        ) -> i32;
        fn GetWindowTextW(hwnd: *mut c_void, lp_string: *mut u16, max_count: i32) -> i32;
        fn GetClassNameW(hwnd: *mut c_void, lp_class_name: *mut u16, max_count: i32) -> i32;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
        fn GetWindowRect(hwnd: *mut c_void, lp_rect: *mut Rect) -> i32;
        fn GetDpiForWindow(hwnd: *mut c_void) -> u32;
        fn MonitorFromWindow(hwnd: *mut c_void, dw_flags: u32) -> *mut c_void;
        fn GetMonitorInfoW(h_monitor: *mut c_void, lpmi: *mut MonitorInfoExW) -> i32;
        fn GetForegroundWindow() -> *mut c_void;
        fn IsWindowVisible(hwnd: *mut c_void) -> i32;
        fn IsIconic(hwnd: *mut c_void) -> i32;
        fn GetWindowDisplayAffinity(hwnd: *mut c_void, pdw_affinity: *mut u32) -> i32;
        fn OpenInputDesktop(dw_flags: u32, f_inherit: i32, dw_desired_access: u32) -> *mut c_void;
        fn CloseDesktop(h_desktop: *mut c_void) -> i32;
        fn GetUserObjectInformationW(
            h_obj: *mut c_void,
            n_index: i32,
            pv_info: *mut c_void,
            n_length: u32,
            lpn_length_needed: *mut u32,
        ) -> i32;
        fn GetDC(hwnd: *mut c_void) -> *mut c_void;
        fn ReleaseDC(hwnd: *mut c_void, hdc: *mut c_void) -> i32;
        fn PrintWindow(hwnd: *mut c_void, hdc_blt: *mut c_void, n_flags: u32) -> i32;
        fn SetCursorPos(x: i32, y: i32) -> i32;
        fn SendInput(c_inputs: u32, p_inputs: *const RawInput, cb_size: i32) -> u32;
        fn WindowFromPoint(point: Point) -> *mut c_void;
        fn GetAncestor(hwnd: *mut c_void, ga_flags: u32) -> *mut c_void;
    }

    const GA_ROOT: u32 = 2;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Point {
        x: i32,
        y: i32,
    }

    const INPUT_MOUSE: u32 = 0;
    const INPUT_KEYBOARD: u32 = 1;
    const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
    const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
    const KEYEVENTF_KEYUP: u32 = 0x0002;
    const KEYEVENTF_UNICODE: u32 = 0x0004;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MouseInput {
        dx: i32,
        dy: i32,
        mouse_data: u32,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KeybdInput {
        w_vk: u16,
        w_scan: u16,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union RawInputUnion {
        mi: MouseInput,
        ki: KeybdInput,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RawInput {
        r#type: u32,
        u: RawInputUnion,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: *mut c_void,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn GetProcessTimes(
            h_process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void;
        fn DeleteDC(hdc: *mut c_void) -> i32;
        fn CreateDIBSection(
            hdc: *mut c_void,
            pbmi: *const BitmapInfo,
            usage: u32,
            ppv_bits: *mut *mut c_void,
            h_section: *mut c_void,
            offset: u32,
        ) -> *mut c_void;
        fn SelectObject(hdc: *mut c_void, h: *mut c_void) -> *mut c_void;
        fn DeleteObject(ho: *mut c_void) -> i32;
        fn BitBlt(
            hdc: *mut c_void,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            hdc_src: *mut c_void,
            x1: i32,
            y1: i32,
            rop: u32,
        ) -> i32;
    }

    fn utf16_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        OsString::from_wide(&buf[..len])
            .to_string_lossy()
            .into_owned()
    }

    pub fn ensure_interactive_desktop() -> Result<(), Win32DriverError> {
        let hdesk = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
        if hdesk.is_null() {
            return Err(Win32DriverError::NonInteractiveSession(
                "UAC_OR_NON_INTERACTIVE_DESKTOP",
            ));
        }
        struct DeskGuard(*mut c_void);
        impl Drop for DeskGuard {
            fn drop(&mut self) {
                unsafe {
                    CloseDesktop(self.0);
                }
            }
        }
        let _guard = DeskGuard(hdesk);
        let mut buf = [0u16; 128];
        let mut needed: u32 = 0;
        let ok = unsafe {
            GetUserObjectInformationW(
                hdesk,
                UOI_NAME as i32,
                buf.as_mut_ptr().cast(),
                (buf.len() * 2) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(Win32DriverError::NonInteractiveSession(
                "DESKTOP_NAME_UNAVAILABLE",
            ));
        }
        let name = utf16_to_string(&buf).to_ascii_lowercase();
        if name != "default" {
            return Err(Win32DriverError::NonInteractiveSession(
                "SECURE_OR_LOCKED_DESKTOP",
            ));
        }
        Ok(())
    }

    fn query_process_identity(pid: u32) -> (Option<String>, String, u64) {
        if pid == 0 {
            return (None, String::new(), 0);
        }
        let proc_h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if proc_h.is_null() {
            return (None, String::new(), 0);
        }
        struct HandleGuard(*mut c_void);
        impl Drop for HandleGuard {
            fn drop(&mut self) {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
        let _guard = HandleGuard(proc_h);
        let mut path_buf = [0u16; 512];
        let mut size = path_buf.len() as u32;
        let path =
            if unsafe { QueryFullProcessImageNameW(proc_h, 0, path_buf.as_mut_ptr(), &mut size) }
                != 0
            {
                Some(utf16_to_string(&path_buf[..size as usize]))
            } else {
                None
            };
        let exe_name = path.as_deref().map(normalize_exe_name).unwrap_or_default();

        let mut c = FileTime { low: 0, high: 0 };
        let mut e = FileTime { low: 0, high: 0 };
        let mut k = FileTime { low: 0, high: 0 };
        let mut u = FileTime { low: 0, high: 0 };
        let start_100ns = if unsafe { GetProcessTimes(proc_h, &mut c, &mut e, &mut k, &mut u) } != 0
        {
            ((c.high as u64) << 32) | (c.low as u64)
        } else {
            0
        };
        (path, exe_name, start_100ns)
    }

    fn inspect_hwnd(hwnd: *mut c_void, fg_hwnd: *mut c_void) -> WindowInfo {
        let mut pid: u32 = 0;
        let tid = unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        let mut title_buf = [0u16; 256];
        let title_len =
            unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
        let title = if title_len > 0 {
            utf16_to_string(&title_buf[..title_len as usize])
        } else {
            String::new()
        };
        let mut class_buf = [0u16; 128];
        let class_len =
            unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32) };
        let class_name = if class_len > 0 {
            utf16_to_string(&class_buf[..class_len as usize])
        } else {
            String::new()
        };
        let mut r = Rect::default();
        let _ = unsafe { GetWindowRect(hwnd, &mut r) };
        let dpi = unsafe { GetDpiForWindow(hwnd) };
        let mut monitor_id = String::new();
        let mon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
        if !mon.is_null() {
            let mut mi = MonitorInfoExW {
                cb_size: core::mem::size_of::<MonitorInfoExW>() as u32,
                rc_monitor: Rect::default(),
                rc_work: Rect::default(),
                dw_flags: 0,
                sz_device: [0u16; 32],
            };
            if unsafe { GetMonitorInfoW(mon, &mut mi) } != 0 {
                monitor_id = utf16_to_string(&mi.sz_device);
            }
        }
        let mut affinity: u32 = 0;
        let _ = unsafe { GetWindowDisplayAffinity(hwnd, &mut affinity) };
        let is_visible = unsafe { IsWindowVisible(hwnd) } != 0;
        let is_minimized = unsafe { IsIconic(hwnd) } != 0;
        let (executable_path, process_name, start_100ns) = query_process_identity(pid);
        let hwnd_u64 = hwnd as usize as u64;
        let window_generation = format!("win32:{pid}:{start_100ns}:{hwnd_u64}");
        WindowInfo {
            hwnd: hwnd_u64,
            pid,
            tid,
            process_name,
            executable_path,
            title,
            class_name,
            rect: WindowRect {
                left: r.left,
                top: r.top,
                right: r.right,
                bottom: r.bottom,
            },
            dpi,
            monitor_id,
            is_foreground: hwnd == fg_hwnd,
            is_visible,
            is_minimized,
            display_affinity: affinity,
            process_start_time_100ns: start_100ns,
            window_generation,
            sensitivity: WindowSensitivity::BlockedUnpermittedTarget,
        }
    }

    unsafe extern "system" fn enum_proc(hwnd: *mut c_void, lparam: isize) -> i32 {
        let state = &mut *(lparam as *mut EnumState);
        if state.out.len() >= 512 {
            return 0;
        }
        let info = inspect_hwnd(hwnd, state.fg);
        state.out.push(info);
        1
    }

    struct EnumState {
        fg: *mut c_void,
        out: Vec<WindowInfo>,
    }

    pub fn enumerate_permitted_windows(
        permitted: &Win32PermittedTargets,
        consent: &CaptureConsent,
    ) -> Result<Vec<WindowInfo>, Win32DriverError> {
        if !consent.allow_enumerate {
            return Err(Win32DriverError::ConsentRequired(
                "ENUMERATE_CONSENT_REQUIRED",
            ));
        }
        ensure_interactive_desktop()?;
        let mut state = EnumState {
            fg: unsafe { GetForegroundWindow() },
            out: Vec::new(),
        };
        let ptr = (&raw mut state) as isize;
        let _ = unsafe { EnumWindows(enum_proc, ptr) };
        let mut filtered = Vec::new();
        for mut w in state.out {
            if !w.is_visible {
                continue;
            }
            w.sensitivity = classify_window(&w, permitted);
            if w.sensitivity == WindowSensitivity::Permitted {
                filtered.push(w);
            }
        }
        Ok(filtered)
    }

    pub fn capture_window_roi(
        target_generation: &str,
        roi: RoiRect,
        permitted: &Win32PermittedTargets,
        consent: &CaptureConsent,
    ) -> Result<CapturedRoi, Win32DriverError> {
        if !consent.allow_capture_roi {
            return Err(Win32DriverError::ConsentRequired(
                "CAPTURE_ROI_CONSENT_REQUIRED",
            ));
        }
        ensure_interactive_desktop()?;
        let windows = enumerate_permitted_windows(permitted, consent)?;
        let before = windows
            .into_iter()
            .find(|w| w.window_generation == target_generation)
            .ok_or(Win32DriverError::BlockedTarget(
                "WINDOW_NOT_PERMITTED_OR_NOT_FOUND",
            ))?;
        if before.sensitivity != WindowSensitivity::Permitted || before.is_minimized {
            return Err(Win32DriverError::BlockedTarget(
                "WINDOW_BLOCKED_OR_MINIMIZED",
            ));
        }
        roi.validate_for_window(before.rect)?;

        let hwnd = before.hwnd as usize as *mut c_void;
        let win_w = before.rect.width();
        let win_h = before.rect.height();

        let screen_dc = unsafe { GetDC(core::ptr::null_mut()) };
        if screen_dc.is_null() {
            return Err(Win32DriverError::OsError("GetDC failed".into()));
        }
        struct DcGuard(*mut c_void, *mut c_void);
        impl Drop for DcGuard {
            fn drop(&mut self) {
                unsafe {
                    ReleaseDC(self.0, self.1);
                }
            }
        }
        let _screen_guard = DcGuard(core::ptr::null_mut(), screen_dc);

        let full_dc = unsafe { CreateCompatibleDC(screen_dc) };
        let roi_dc = unsafe { CreateCompatibleDC(screen_dc) };
        if full_dc.is_null() || roi_dc.is_null() {
            if !full_dc.is_null() {
                unsafe { DeleteDC(full_dc) };
            }
            if !roi_dc.is_null() {
                unsafe { DeleteDC(roi_dc) };
            }
            return Err(Win32DriverError::OsError(
                "CreateCompatibleDC failed".into(),
            ));
        }
        struct MemDcGuard(*mut c_void);
        impl Drop for MemDcGuard {
            fn drop(&mut self) {
                unsafe {
                    DeleteDC(self.0);
                }
            }
        }
        let _full_dc_guard = MemDcGuard(full_dc);
        let _roi_dc_guard = MemDcGuard(roi_dc);

        let full_bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: core::mem::size_of::<BitmapInfoHeader>() as u32,
                bi_width: win_w,
                bi_height: -win_h,
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: 0,
                bi_size_image: 0,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            },
            bmi_colors: [0],
        };
        let mut full_bits: *mut c_void = core::ptr::null_mut();
        let full_bmp = unsafe {
            CreateDIBSection(
                full_dc,
                &raw const full_bmi,
                DIB_RGB_COLORS,
                &mut full_bits,
                core::ptr::null_mut(),
                0,
            )
        };
        if full_bmp.is_null() || full_bits.is_null() {
            if !full_bmp.is_null() {
                unsafe { DeleteObject(full_bmp) };
            }
            return Err(Win32DriverError::OsError(
                "CreateDIBSection(full) failed".into(),
            ));
        }
        struct ObjGuard(*mut c_void);
        impl Drop for ObjGuard {
            fn drop(&mut self) {
                unsafe {
                    DeleteObject(self.0);
                }
            }
        }
        let _full_bmp_guard = ObjGuard(full_bmp);

        let roi_bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: core::mem::size_of::<BitmapInfoHeader>() as u32,
                bi_width: roi.width as i32,
                bi_height: -(roi.height as i32),
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: 0,
                bi_size_image: 0,
                bi_x_pels_per_meter: 0,
                bi_y_pels_per_meter: 0,
                bi_clr_used: 0,
                bi_clr_important: 0,
            },
            bmi_colors: [0],
        };
        let mut roi_bits: *mut c_void = core::ptr::null_mut();
        let roi_bmp = unsafe {
            CreateDIBSection(
                roi_dc,
                &raw const roi_bmi,
                DIB_RGB_COLORS,
                &mut roi_bits,
                core::ptr::null_mut(),
                0,
            )
        };
        if roi_bmp.is_null() || roi_bits.is_null() {
            if !roi_bmp.is_null() {
                unsafe { DeleteObject(roi_bmp) };
            }
            return Err(Win32DriverError::OsError(
                "CreateDIBSection(roi) failed".into(),
            ));
        }
        let _roi_bmp_guard = ObjGuard(roi_bmp);

        let old_full = unsafe { SelectObject(full_dc, full_bmp) };
        let old_roi = unsafe { SelectObject(roi_dc, roi_bmp) };
        let printed = unsafe { PrintWindow(hwnd, full_dc, PW_RENDERFULLCONTENT) };
        let blitted = if printed != 0 {
            unsafe {
                BitBlt(
                    roi_dc,
                    0,
                    0,
                    roi.width as i32,
                    roi.height as i32,
                    full_dc,
                    roi.x as i32,
                    roi.y as i32,
                    SRCCOPY,
                )
            }
        } else {
            0
        };
        let roi_byte_len = (roi.width as usize) * (roi.height as usize) * 4;
        let mut out = Zeroizing::new(vec![0u8; roi_byte_len]);
        if blitted != 0 {
            let src = unsafe { core::slice::from_raw_parts(roi_bits.cast::<u8>(), roi_byte_len) };
            out.copy_from_slice(src);
        }
        // Immediately scrub the temporary full-window DIB before returning/dropping.
        let full_byte_len = (win_w as usize) * (win_h as usize) * 4;
        unsafe {
            core::ptr::write_bytes(full_bits.cast::<u8>(), 0, full_byte_len);
            SelectObject(full_dc, old_full);
            SelectObject(roi_dc, old_roi);
        }
        if printed == 0 || blitted == 0 {
            return Err(Win32DriverError::OsError(
                "PrintWindow/BitBlt failed".into(),
            ));
        }

        // TOCTOU verification: re-check interactive desktop + target generation & sensitivity after capture.
        ensure_interactive_desktop()?;
        let fg_now = unsafe { GetForegroundWindow() };
        let mut after = inspect_hwnd(hwnd, fg_now);
        after.sensitivity = classify_window(&after, permitted);
        if after.window_generation != before.window_generation
            || after.sensitivity != WindowSensitivity::Permitted
        {
            return Err(Win32DriverError::TargetChangedDuringCapture);
        }

        let frame_sha256 = hex_digest(&Sha256::digest(&out));
        Ok(CapturedRoi {
            window_generation: after.window_generation,
            roi,
            dpi: after.dpi,
            frame_sha256,
            bgra_pixels: out,
        })
    }

    fn key_to_vk(key: &str) -> Option<u16> {
        match key {
            "Enter" => Some(0x0D),
            "Tab" => Some(0x09),
            "Escape" => Some(0x1B),
            "Backspace" => Some(0x08),
            "Space" => Some(0x20),
            "ArrowLeft" => Some(0x25),
            "ArrowUp" => Some(0x26),
            "ArrowRight" => Some(0x27),
            "ArrowDown" => Some(0x28),
            _ => None,
        }
    }

    pub fn send_scoped_window_input(
        target_generation: &str,
        action: &DesktopInputAction,
        permitted: &Win32PermittedTargets,
        consent: &DesktopInputConsent,
    ) -> Result<DesktopInputReceipt, Win32DriverError> {
        if !consent.allow_input {
            return Err(Win32DriverError::ConsentRequired(
                "DESKTOP_INPUT_CONSENT_REQUIRED",
            ));
        }
        action.validate()?;
        ensure_interactive_desktop()?;
        let enum_consent = CaptureConsent {
            allow_enumerate: true,
            ..CaptureConsent::default()
        };
        let windows = enumerate_permitted_windows(permitted, &enum_consent)?;
        let before = windows
            .into_iter()
            .find(|w| w.window_generation == target_generation)
            .ok_or(Win32DriverError::BlockedTarget("TARGET_WINDOW_NOT_FOUND"))?;
        if before.sensitivity != WindowSensitivity::Permitted
            || before.is_minimized
            || !before.is_visible
        {
            return Err(Win32DriverError::BlockedTarget(
                "TARGET_WINDOW_BLOCKED_OR_NOT_VISIBLE",
            ));
        }
        let fg = unsafe { GetForegroundWindow() } as u64;
        if fg != before.hwnd {
            return Err(Win32DriverError::TargetChangedDuringCapture);
        }

        let mut inputs: Vec<RawInput> = Vec::new();
        match action {
            DesktopInputAction::Click { x, y } => {
                if *x >= before.rect.width() || *y >= before.rect.height() {
                    return Err(Win32DriverError::InvalidRoi("INPUT_CLICK_OUTSIDE_WINDOW"));
                }
                let abs_x = before.rect.left.saturating_add(*x);
                let abs_y = before.rect.top.saturating_add(*y);
                let hit_hwnd = unsafe { WindowFromPoint(Point { x: abs_x, y: abs_y }) };
                let hit_root = if hit_hwnd.is_null() {
                    core::ptr::null_mut()
                } else {
                    let anc = unsafe { GetAncestor(hit_hwnd, GA_ROOT) };
                    if anc.is_null() {
                        hit_hwnd
                    } else {
                        anc
                    }
                };
                if (hit_root as usize as u64) != before.hwnd {
                    return Err(Win32DriverError::BlockedTarget("TARGET_WINDOW_OCCLUDED"));
                }
                if unsafe { SetCursorPos(abs_x, abs_y) } == 0 {
                    return Err(Win32DriverError::OsError("SET_CURSOR_POS_FAILED".into()));
                }
                for flags in [MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP] {
                    inputs.push(RawInput {
                        r#type: INPUT_MOUSE,
                        u: RawInputUnion {
                            mi: MouseInput {
                                dx: 0,
                                dy: 0,
                                mouse_data: 0,
                                dw_flags: flags,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    });
                }
            }
            DesktopInputAction::TypeText { text } => {
                for unit in text.encode_utf16() {
                    inputs.push(RawInput {
                        r#type: INPUT_KEYBOARD,
                        u: RawInputUnion {
                            ki: KeybdInput {
                                w_vk: 0,
                                w_scan: unit,
                                dw_flags: KEYEVENTF_UNICODE,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    });
                    inputs.push(RawInput {
                        r#type: INPUT_KEYBOARD,
                        u: RawInputUnion {
                            ki: KeybdInput {
                                w_vk: 0,
                                w_scan: unit,
                                dw_flags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    });
                }
            }
            DesktopInputAction::KeyPress { key } => {
                let vk = key_to_vk(key)
                    .ok_or(Win32DriverError::InvalidRoi("INPUT_KEY_NOT_ALLOWLISTED"))?;
                for flags in [0u32, KEYEVENTF_KEYUP] {
                    inputs.push(RawInput {
                        r#type: INPUT_KEYBOARD,
                        u: RawInputUnion {
                            ki: KeybdInput {
                                w_vk: vk,
                                w_scan: 0,
                                dw_flags: flags,
                                time: 0,
                                dw_extra_info: 0,
                            },
                        },
                    });
                }
            }
        }

        ensure_interactive_desktop()?;
        let fg_pre = unsafe { GetForegroundWindow() };
        let pre_check = inspect_hwnd(before.hwnd as usize as *mut c_void, fg_pre);
        if (fg_pre as usize as u64) != before.hwnd
            || pre_check.window_generation != before.window_generation
            || classify_window(&pre_check, permitted) != WindowSensitivity::Permitted
            || pre_check.is_minimized
            || !pre_check.is_visible
        {
            return Err(Win32DriverError::BlockedTarget(
                "TARGET_CHANGED_BEFORE_INPUT",
            ));
        }

        if !inputs.is_empty() {
            let sent = unsafe {
                SendInput(
                    inputs.len() as u32,
                    inputs.as_ptr(),
                    std::mem::size_of::<RawInput>() as i32,
                )
            };
            if sent == 0 {
                return Err(Win32DriverError::OsError("SEND_INPUT_ZERO_SENT".into()));
            }
            if (sent as usize) < inputs.len() {
                return Err(Win32DriverError::EffectUnknown("PARTIAL_SEND_INPUT"));
            }
        }

        if ensure_interactive_desktop().is_err() {
            return Err(Win32DriverError::EffectUnknown(
                "DESKTOP_CHANGED_AFTER_INPUT",
            ));
        }
        let fg_after = unsafe { GetForegroundWindow() };
        let after_check = inspect_hwnd(before.hwnd as usize as *mut c_void, fg_after);
        if (fg_after as usize as u64) != before.hwnd
            || after_check.window_generation != before.window_generation
            || classify_window(&after_check, permitted) != WindowSensitivity::Permitted
        {
            return Err(Win32DriverError::EffectUnknown(
                "TARGET_CHANGED_AFTER_INPUT",
            ));
        }
        Ok(DesktopInputReceipt {
            window_generation: before.window_generation,
            action_kind: action.kind_name().to_owned(),
            foreground_verified: true,
        })
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub fn ensure_interactive_desktop() -> Result<(), Win32DriverError> {
        Err(Win32DriverError::UnsupportedPlatform)
    }

    pub fn enumerate_permitted_windows(
        _permitted: &Win32PermittedTargets,
        consent: &CaptureConsent,
    ) -> Result<Vec<WindowInfo>, Win32DriverError> {
        if !consent.allow_enumerate {
            return Err(Win32DriverError::ConsentRequired(
                "ENUMERATE_CONSENT_REQUIRED",
            ));
        }
        Err(Win32DriverError::UnsupportedPlatform)
    }

    pub fn capture_window_roi(
        _target_generation: &str,
        _roi: RoiRect,
        _permitted: &Win32PermittedTargets,
        consent: &CaptureConsent,
    ) -> Result<CapturedRoi, Win32DriverError> {
        if !consent.allow_capture_roi {
            return Err(Win32DriverError::ConsentRequired(
                "CAPTURE_ROI_CONSENT_REQUIRED",
            ));
        }
        Err(Win32DriverError::UnsupportedPlatform)
    }

    pub fn send_scoped_window_input(
        _target_generation: &str,
        action: &DesktopInputAction,
        _permitted: &Win32PermittedTargets,
        consent: &DesktopInputConsent,
    ) -> Result<DesktopInputReceipt, Win32DriverError> {
        if !consent.allow_input {
            return Err(Win32DriverError::ConsentRequired(
                "DESKTOP_INPUT_CONSENT_REQUIRED",
            ));
        }
        action.validate()?;
        Err(Win32DriverError::UnsupportedPlatform)
    }
}

pub use platform::{
    capture_window_roi, ensure_interactive_desktop, enumerate_permitted_windows,
    send_scoped_window_input,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_window(
        process_name: &str,
        title: &str,
        class_name: &str,
        affinity: u32,
    ) -> WindowInfo {
        WindowInfo {
            hwnd: 101,
            pid: 555,
            tid: 1,
            process_name: process_name.into(),
            executable_path: Some(format!("C:\\Windows\\{process_name}")),
            title: title.into(),
            class_name: class_name.into(),
            rect: WindowRect {
                left: 0,
                top: 0,
                right: 800,
                bottom: 600,
            },
            dpi: 96,
            monitor_id: "\\\\.\\DISPLAY1".into(),
            is_foreground: true,
            is_visible: true,
            is_minimized: false,
            display_affinity: affinity,
            process_start_time_100ns: 123456,
            window_generation: "win32:555:123456:101".into(),
            sensitivity: WindowSensitivity::BlockedUnpermittedTarget,
        }
    }

    #[test]
    fn blocks_sensitive_uac_protected_and_browser_windows_while_allowing_permitted() {
        let mut permitted = Win32PermittedTargets::default();
        permitted.allow_process("notepad.exe").unwrap();
        assert!(permitted.allow_process("chrome.exe").is_err());
        assert!(permitted.allow_process("keepassxc.exe").is_err());

        assert_eq!(
            classify_window(
                &sample_window("notepad.exe", "notes.txt", "Notepad", 0),
                &permitted
            ),
            WindowSensitivity::Permitted
        );
        assert_eq!(
            classify_window(
                &sample_window("notepad.exe", "Enter Password", "Notepad", 0),
                &permitted
            ),
            WindowSensitivity::BlockedPasswordInput
        );
        assert_eq!(
            classify_window(
                &sample_window("notepad.exe", "notes.txt", "Notepad", 0x11),
                &permitted
            ),
            WindowSensitivity::BlockedProtectedContent
        );
        assert_eq!(
            classify_window(
                &sample_window("consent.exe", "User Account Control", "#32770", 0),
                &permitted
            ),
            WindowSensitivity::BlockedUacSecureDesktop
        );
        assert_eq!(
            classify_window(
                &sample_window("chrome.exe", "Bank Login", "Chrome_WidgetWin_1", 0),
                &permitted
            ),
            WindowSensitivity::BlockedBrowserBoundary
        );
        assert_eq!(
            classify_window(
                &sample_window("calc.exe", "Calculator", "ApplicationFrameWindow", 0),
                &permitted
            ),
            WindowSensitivity::BlockedUnpermittedTarget
        );
    }

    #[test]
    fn roi_bounds_and_explicit_ocr_save_send_consents_are_enforced() {
        let rect = WindowRect {
            left: 100,
            top: 100,
            right: 500,
            bottom: 400,
        };
        assert!(RoiRect {
            x: 10,
            y: 10,
            width: 100,
            height: 100
        }
        .validate_for_window(rect)
        .is_ok());
        assert!(RoiRect {
            x: 350,
            y: 10,
            width: 100,
            height: 100
        }
        .validate_for_window(rect)
        .is_err());
        assert!(RoiRect {
            x: 0,
            y: 0,
            width: 0,
            height: 10
        }
        .validate_for_window(rect)
        .is_err());

        let cap = CapturedRoi {
            window_generation: "win32:555:123456:101".into(),
            roi: RoiRect {
                x: 0,
                y: 0,
                width: 2,
                height: 2,
            },
            dpi: 96,
            frame_sha256: "f".repeat(64),
            bgra_pixels: Zeroizing::new(vec![1u8; 16]),
        };

        let mut consent = CaptureConsent::default();
        assert!(matches!(
            gate_ocr_export(&cap, &consent, "hello"),
            Err(Win32DriverError::ConsentRequired(_))
        ));
        assert!(matches!(
            gate_save_roi(&cap, &consent),
            Err(Win32DriverError::ConsentRequired(_))
        ));
        assert!(matches!(
            gate_cloud_send(&cap, &consent, b"hello".to_vec()),
            Err(Win32DriverError::ConsentRequired(_))
        ));

        consent.allow_ocr = true;
        consent.allow_save = true;
        consent.allow_cloud_send = true;
        let payload = b"sanitized-roi".to_vec();
        consent.expected_consent_payload_sha256 = Some(hex_digest(&Sha256::digest(&payload)));
        assert!(gate_ocr_export(&cap, &consent, "hello").is_ok());
        assert_eq!(gate_save_roi(&cap, &consent).unwrap().len(), 16);
        assert!(gate_cloud_send(&cap, &consent, payload).is_ok());
        assert!(matches!(
            gate_cloud_send(&cap, &consent, b"tampered-roi".to_vec()),
            Err(Win32DriverError::ConsentRequired(
                "CONSENT_PAYLOAD_DIGEST_MISMATCH"
            ))
        ));
    }
}
