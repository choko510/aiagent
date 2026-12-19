use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::navigation::PrimarySection;
use client_transport::ai_connections::{
    AiConnectionDto, AiConnectionModelDto, AiProviderDefinitionDto, AiProvidersResponseDto,
    CliConnectionDto, clear_unused_secrets, normalize_ui_category,
};
use client_ui_model::SettingsSectionId;
use std::fmt;

/// Sub-tabs of the unified Console workspace (1:1 parity with retired Classic React Console).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleSubTab {
    #[default]
    Tasks,
    Memory,
    Browser,
    Automation,
    Device,
    Extraction,
    Artifacts,
    Connectors,
    Intelligence,
    Events,
    Development,
}

impl ConsoleSubTab {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tasks" | "task" => Some(Self::Tasks),
            "memory" | "policy" => Some(Self::Memory),
            "browser" | "takeover" => Some(Self::Browser),
            "automation" | "watches" | "campaigns" => Some(Self::Automation),
            "device" | "devices" => Some(Self::Device),
            "extraction" => Some(Self::Extraction),
            "artifacts" | "artifact" => Some(Self::Artifacts),
            "connectors" | "connector" => Some(Self::Connectors),
            "intelligence" => Some(Self::Intelligence),
            "events" | "webhooks" => Some(Self::Events),
            "development" | "dev" | "ntlint" => Some(Self::Development),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tasks => "tasks",
            Self::Memory => "memory",
            Self::Browser => "browser",
            Self::Automation => "automation",
            Self::Device => "device",
            Self::Extraction => "extraction",
            Self::Artifacts => "artifacts",
            Self::Connectors => "connectors",
            Self::Intelligence => "intelligence",
            Self::Events => "events",
            Self::Development => "development",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Tasks => "Tasks & Approvals",
            Self::Memory => "Memory & Policy",
            Self::Browser => "Browser Takeover",
            Self::Automation => "Automation & Notify",
            Self::Device => "Device Control",
            Self::Extraction => "Web Extraction",
            Self::Artifacts => "Artifacts",
            Self::Connectors => "Connectors",
            Self::Intelligence => "Intelligence",
            Self::Events => "Events & Webhooks",
            Self::Development => "Development / ntlint",
        }
    }

    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Tasks,
            Self::Memory,
            Self::Browser,
            Self::Automation,
            Self::Device,
            Self::Extraction,
            Self::Artifacts,
            Self::Connectors,
            Self::Intelligence,
            Self::Events,
            Self::Development,
        ]
    }
}

/// Top-level Workspace hub view (Settings, Console, Marketplace, Installed Extensions, Multimodal).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceTab {
    #[default]
    Console,
    Settings,
    Marketplace,
    Installed,
    Multimodal,
}

impl WorkspaceTab {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "console" => Some(Self::Console),
            "settings" | "status" => Some(Self::Settings),
            "marketplace" => Some(Self::Marketplace),
            "installed" | "extensions" => Some(Self::Installed),
            "multimodal" | "ingest" => Some(Self::Multimodal),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Console => "console",
            Self::Settings => "settings",
            Self::Marketplace => "marketplace",
            Self::Installed => "installed",
            Self::Multimodal => "multimodal",
        }
    }
}

/// Secret-free diagnostic snapshot from `GET /v1/system/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemStatusSnapshot {
    pub profile: String,
    pub db_connected: bool,
    pub schema_version: Option<i64>,
    pub dispatch_paused: bool,
    pub gateway_connected: bool,
    pub memory_pressure: String,
    pub recovery_hints: Vec<String>,
    pub loaded: bool,
}

/// Self-service session entry from `GET /v1/account/sessions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSessionSummary {
    pub session_id: String,
    pub created_at: String,
    pub expires_at: String,
    pub current: bool,
}

/// Self-service account state (`GET /v1/account/me`, sessions, profile/password feedback).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountProfileState {
    pub loaded: bool,
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub role_code: String,
    pub is_admin: bool,
    pub has_password: bool,
    pub must_change_password: bool,
    pub sessions: Vec<AccountSessionSummary>,
    pub feedback: Option<String>,
    pub feedback_is_error: bool,
    pub busy: bool,
}

/// Admin user row from `GET /v1/admin/users`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUserEntry {
    pub user_id: String,
    pub workspace_id: String,
    pub role_code: String,
    pub username: String,
    pub display_name: String,
    pub has_password: bool,
    pub must_change_password: bool,
    pub disabled: bool,
    pub is_self: bool,
    pub created_at: String,
}

/// Admin user management UI state (`Settings -> Users`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminUsersState {
    pub loaded: bool,
    pub users: Vec<AdminUserEntry>,
    pub last_temp_username: Option<String>,
    pub last_temp_password: Option<String>,
    pub feedback: Option<String>,
    pub feedback_is_error: bool,
    pub busy: bool,
}

/// Host-triggered Quickstart server updater state (`GET /v1/system/update/status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemUpdateState {
    pub loaded: bool,
    pub host_ready: bool,
    pub state: String,
    pub step: String,
    pub target_tag: String,
    pub current_image_id: String,
    pub latest_digest: String,
    pub update_available: Option<bool>,
    pub message: String,
    pub backup_file: String,
    pub setup_command: String,
    pub updated_at: String,
    pub busy: bool,
    #[serde(skip)]
    pub poll_generation: u64,
}

/// Single pinned local ONNX embedding model entry (`GET /v1/embedding/models`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalEmbeddingModelEntry {
    pub model_id: String,
    pub display_name: String,
    pub description: String,
    pub precision: String,
    pub dimensions: u32,
    pub license: String,
    pub recommended_for: String,
    pub installed: bool,
    pub is_active: bool,
    pub is_configured: bool,
    pub total_size_bytes: u64,
    pub installed_size_bytes: u64,
    pub download_state: String,
    pub downloaded_bytes: u64,
    pub download_percent: u8,
    pub current_file: String,
    pub error: String,
}

/// Local ONNX embedding model catalog & download state (`GET /v1/embedding/models`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalEmbeddingModelsState {
    pub loaded: bool,
    pub can_manage: bool,
    pub offline_mode: bool,
    pub configured_provider: String,
    pub configured_model: String,
    pub cache_dir: String,
    pub active_model_id: Option<String>,
    pub explicit_model_dir_configured: bool,
    pub explicit_model_env_pinned: bool,
    pub models: Vec<LocalEmbeddingModelEntry>,
    pub busy: bool,
    pub feedback: Option<String>,
    pub feedback_is_error: bool,
    #[serde(skip)]
    pub poll_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityBadge {
    pub name: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleTaskSummary {
    pub id: String,
    pub goal: String,
    pub state: String,
    pub profile: String,
    pub model: Option<String>,
    pub goal_revision: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MarketplaceCatalogItem {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub source: String,
    pub version: String,
    pub summary: String,
    #[serde(default)]
    pub owner_handle: String,
    #[serde(default)]
    pub slug: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledSkillItem {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub status: String,
    #[serde(default)]
    pub release_id: String,
    #[serde(default)]
    pub record_version: i64,
    #[serde(default)]
    pub content_digest: String,
    #[serde(default)]
    pub policy_revision: String,
    #[serde(default)]
    pub pending_approval_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpProviderItem {
    pub id: String,
    #[serde(default)]
    pub provider_id: String,
    pub name: String,
    pub endpoint: String,
    pub enabled: bool,
    pub approved: bool,
    pub status: String,
    #[serde(default)]
    pub pinned_version: String,
    #[serde(default)]
    pub record_version: i64,
    #[serde(default)]
    pub manifest_digest: String,
    #[serde(default)]
    pub schema_digest: String,
    #[serde(default)]
    pub pinned_tools_json: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultimodalArtifactSummary {
    pub artifact_id: String,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub parse_status: String,
    pub anchored_count: usize,
    pub unverified_count: usize,
    pub preview_chunks: Vec<String>,
    pub last_answer: Option<String>,
    #[serde(default)]
    pub active_job_id: Option<String>,
    #[serde(default)]
    pub citations: Vec<String>,
}

/// Status of a device emergency-stop request (confirmed ONLY after backend verification).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EmergencyStopStatus {
    #[default]
    Idle,
    Requesting,
    Confirmed,
    Failed,
    Unknown,
}

/// UI status for Backend idempotency receipt reconciliation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ReconciliationUiStatus {
    #[default]
    Idle,
    Reconciling,
    ConfirmedCommitted,
    InProgress,
    UnknownLocked,
    Unreconcilable,
}

/// Safe-Start & Emergency Stop runtime state (Rust-only, no React fallback).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeStartState {
    pub safe_mode: bool,
    pub startup_attempts: u32,
    pub lkg_theme_id: Option<String>,
    pub quarantined_ids: Vec<String>,
    pub emergency_stopped: bool,
    #[serde(default)]
    pub emergency_stop_status: EmergencyStopStatus,
    #[serde(default)]
    pub emergency_stop_detail: Option<String>,
    #[serde(default)]
    pub reconciliation_status: ReconciliationUiStatus,
    #[serde(default)]
    pub reconciliation_detail: Option<String>,
    pub last_recovery_reason: Option<String>,
}

impl SafeStartState {
    pub const MAX_STARTUP_ATTEMPTS_BEFORE_SAFE_MODE: u32 = 3;

    pub fn begin_startup(&mut self, query_safe_mode: bool) {
        self.startup_attempts = self.startup_attempts.saturating_add(1);
        if query_safe_mode || self.startup_attempts >= Self::MAX_STARTUP_ATTEMPTS_BEFORE_SAFE_MODE {
            self.safe_mode = true;
            self.last_recovery_reason = Some(if query_safe_mode {
                "safe_mode_query".to_owned()
            } else {
                "crash_loop_threshold".to_owned()
            });
        }
    }

    pub fn mark_healthy(&mut self) {
        self.startup_attempts = 0;
    }

    pub fn trigger_emergency_reset(&mut self, reason: &str) {
        self.safe_mode = true;
        self.startup_attempts = 0;
        self.lkg_theme_id = Some("builtin.dark".to_owned());
        self.last_recovery_reason = Some(reason.to_owned());
    }
}

/// Safely migrates non-secret Safe-Start / LKG fields from legacy React `localStorage` JSON
/// (`aiagent.v8.safestart.state.v1` / `aiagent.v8.studio.lkg.v1.record`).
///
/// Rejects any secret-like fields (`token`, `secret`, `password`, `cookie`, `apiKey`, `authorization`)
/// so sensitive data is never carried over.
fn extract_json_string_field(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let rest = raw[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_json_u32_field(raw: &str, key: &str) -> Option<u32> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let rest = raw[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn extract_json_string_array(raw: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let needle = format!("\"{key}\"");
    let Some(pos) = raw.find(&needle) else {
        return out;
    };
    let rest = raw[pos + needle.len()..].trim_start();
    let Some(rest) = rest.strip_prefix(':') else {
        return out;
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix('[') else {
        return out;
    };
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            ']' => break,
            '"' => {
                let mut item = String::new();
                let mut escaped = false;
                for c in chars.by_ref() {
                    if escaped {
                        item.push(c);
                        escaped = false;
                    } else if c == '\\' {
                        escaped = true;
                    } else if c == '"' {
                        break;
                    } else {
                        item.push(c);
                    }
                }
                if !item.is_empty() && item.len() <= 128 && !out.iter().any(|x| x == &item) {
                    out.push(item);
                    if out.len() >= 64 {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn json_contains_secret_key(raw: &str) -> bool {
    // Reject any JSON key containing sensitive substrings or \u escapes (fail-closed).
    const FORBIDDEN_KEY_SUBSTRINGS: &[&str] = &[
        "token",
        "secret",
        "password",
        "cookie",
        "authorization",
        "apikey",
        "api_key",
        "credential",
        "bearer",
    ];
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        let start = i + 1;
        i += 1;
        let mut escaped = false;
        let mut has_unicode_escape = false;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                if b == b'u' || b == b'U' {
                    has_unicode_escape = true;
                }
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                break;
            }
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_slice = &raw[start..i];
        i += 1;
        let mut j = i;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b':' {
            if has_unicode_escape {
                return true;
            }
            let lower_key = key_slice.to_ascii_lowercase();
            if FORBIDDEN_KEY_SUBSTRINGS
                .iter()
                .any(|sub| lower_key.contains(sub))
            {
                return true;
            }
        }
    }
    false
}

#[must_use]
pub fn migrate_legacy_safestart_json(raw_json: &str) -> Option<SafeStartState> {
    let trimmed = raw_json.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return None;
    }
    if json_contains_secret_key(trimmed) {
        return None;
    }
    let lkg_theme_id = extract_json_string_field(trimmed, "lkgThemeId")
        .or_else(|| extract_json_string_field(trimmed, "lkgThemeReleaseId"))
        .filter(|s| !s.is_empty() && s.len() <= 128);
    let startup_attempts = extract_json_u32_field(trimmed, "startupAttempts")
        .map(|n| n.min(10))
        .unwrap_or(0);
    let mut quarantined_ids = Vec::new();
    for field in [
        "quarantinedThemeIds",
        "quarantinedSurfaceIds",
        "quarantinedReleaseIds",
    ] {
        for item in extract_json_string_array(trimmed, field) {
            if !quarantined_ids.iter().any(|x| x == &item) && quarantined_ids.len() < 64 {
                quarantined_ids.push(item);
            }
        }
    }
    Some(SafeStartState {
        safe_mode: startup_attempts >= SafeStartState::MAX_STARTUP_ATTEMPTS_BEFORE_SAFE_MODE,
        startup_attempts,
        lkg_theme_id,
        quarantined_ids,
        emergency_stopped: false,
        emergency_stop_status: EmergencyStopStatus::Idle,
        emergency_stop_detail: None,
        reconciliation_status: ReconciliationUiStatus::Idle,
        reconciliation_detail: None,
        last_recovery_reason: None,
    })
}

/// Parsed URL query route supporting all legacy React URLs (`?ui=classic`, `?ui=v8`,
/// `?ui=v8-sandbox`, `?tab=...`, `?sub=...`, `?chat=...`, `?space=...`, `?channel=...`,
/// `?task=...`, `?safe_mode=1`) mapped directly into the Rust-only client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegacyUrlRoute {
    pub section: Option<PrimarySection>,
    pub workspace_tab: Option<WorkspaceTab>,
    pub settings_section: Option<SettingsSectionId>,
    pub console_sub_tab: Option<ConsoleSubTab>,
    pub chat_id: Option<String>,
    pub space_id: Option<String>,
    pub channel_id: Option<String>,
    pub task_id: Option<String>,
    pub safe_mode: bool,
    pub migrated_from_legacy_ui: Option<String>,
}

/// Parses a URL query string (with or without leading `?`) into a [`LegacyUrlRoute`].
#[must_use]
pub fn parse_legacy_url_query(query: &str) -> LegacyUrlRoute {
    let trimmed = query.trim().trim_start_matches('?');
    let mut route = LegacyUrlRoute::default();
    if trimmed.is_empty() {
        return route;
    }

    for pair in trimmed.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = k.trim().to_ascii_lowercase();
        let val = decode_query_component(v.trim());
        match key.as_str() {
            "ui" => {
                let lower = val.to_ascii_lowercase();
                if matches!(lower.as_str(), "classic" | "v8" | "v8-sandbox") {
                    route.migrated_from_legacy_ui = Some(lower.clone());
                    if lower == "classic" && route.section.is_none() {
                        route.section = Some(PrimarySection::Console);
                        route.workspace_tab = Some(WorkspaceTab::Console);
                    }
                }
            }
            "safe_mode" | "safemode" => {
                let lower = val.to_ascii_lowercase();
                if matches!(lower.as_str(), "1" | "true" | "yes") {
                    route.safe_mode = true;
                }
            }
            "tab" => {
                if val.trim().eq_ignore_ascii_case("privacy") {
                    route.workspace_tab = Some(WorkspaceTab::Settings);
                    route.settings_section = Some(SettingsSectionId::Privacy);
                    route.section = Some(PrimarySection::Console);
                } else if let Some(wt) = WorkspaceTab::parse(&val) {
                    route.workspace_tab = Some(wt);
                    route.section = Some(match wt {
                        WorkspaceTab::Marketplace | WorkspaceTab::Installed => {
                            PrimarySection::Marketplace
                        }
                        WorkspaceTab::Console
                        | WorkspaceTab::Settings
                        | WorkspaceTab::Multimodal => PrimarySection::Console,
                    });
                }
            }
            "section" => {
                if let Some(sec) = SettingsSectionId::parse(&val) {
                    route.settings_section = Some(sec);
                    if route.workspace_tab.is_none() {
                        route.workspace_tab = Some(WorkspaceTab::Settings);
                    }
                    if route.section.is_none() {
                        route.section = Some(PrimarySection::Console);
                    }
                }
            }
            "sub" => {
                if let Some(sub) = ConsoleSubTab::parse(&val) {
                    route.console_sub_tab = Some(sub);
                    if route.section.is_none() {
                        route.section = Some(PrimarySection::Console);
                    }
                    if route.workspace_tab.is_none() {
                        route.workspace_tab = Some(WorkspaceTab::Console);
                    }
                }
            }
            "chat" if is_safe_id(&val) => {
                route.chat_id = Some(val);
            }
            "space" if is_safe_id(&val) => {
                route.space_id = Some(val);
            }
            "channel" if is_safe_id(&val) => {
                route.channel_id = Some(val);
            }
            "task" if is_safe_id(&val) => {
                route.task_id = Some(val);
            }
            _ => {}
        }
    }
    route
}

fn is_safe_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
}

fn decode_query_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(byte) = u8::from_str_radix(hex, 16)
            {
                out.push(byte);
                i += 3;
                continue;
            }
            out.push(b'%');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Typed operation intent for immutable workspace confirmation flows (HF-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkspaceOperationIntent {
    SkillApproveRelease {
        approval_id: String,
        stage_id: String,
        content_digest: String,
        policy_revision: String,
    },
    SkillEnable {
        installation_id: String,
        release_id: String,
        record_version: i64,
        content_digest: String,
        policy_revision: String,
    },
    SkillUpdate {
        installation_id: String,
        target_release_id: String,
        record_version: i64,
        content_digest: String,
        policy_revision: String,
    },
    SkillRollback {
        installation_id: String,
        target_release_id: String,
        record_version: i64,
        content_digest: String,
        policy_revision: String,
    },
    SkillRemove {
        installation_id: String,
        record_version: i64,
    },
    SkillRevoke {
        installation_id: String,
        record_version: i64,
        reason: Option<String>,
    },
    McpApprove {
        provider_id: String,
        record_version: i64,
        manifest_digest: String,
        schema_digest: String,
    },
    McpPin {
        provider_id: String,
        record_version: i64,
        pinned_version: String,
        schema_digest: String,
        tools_json: String,
    },
    McpEnable {
        provider_id: String,
        record_version: i64,
        manifest_digest: String,
        schema_digest: String,
    },
    McpUpgrade {
        provider_id: String,
        record_version: i64,
        target_version: String,
        endpoint_url: String,
        schema_digest: String,
        tools_json: String,
    },
    McpRevoke {
        provider_id: String,
        record_version: i64,
        reason: Option<String>,
    },
    TaskApprovalDecide {
        task_id: String,
        approval_id: String,
        decision: String,
        request_sha256: String,
        record_version: i64,
        goal_revision: i64,
    },
    MemoryDelete {
        memory_id: String,
        version: i64,
    },
    MemoryConsentRevoke {
        consent_id: String,
        scope: String,
    },
    NotifyDeleteBinding {
        binding_id: String,
    },
    NotifyOptOut {
        binding_id: String,
        reason: Option<String>,
    },
    ArtifactDelete {
        artifact_id: String,
        version: i64,
    },
    MultimodalRevokeArtifact {
        artifact_id: String,
    },
    DeviceRevoke {
        session_id: String,
    },
    ExtractionRevoke {
        extraction_id: String,
    },
    ConnectorRevoke {
        connector_id: String,
    },
    EventRotateSecret {
        subscription_id: String,
    },
    EventDelete {
        subscription_id: String,
    },
    NotifySendLive {
        binding_id: String,
        title: String,
        summary_text: String,
    },
    NotifyDispatchPending {
        intent_ids: Vec<String>,
    },
    DevDemoApprove {
        cycle_id: String,
        design_revision: i64,
        demo_snapshot_digest: String,
    },
    LegacyRaw {
        action_kind: String,
        target_id: String,
        payload_json: Option<String>,
    },
}

/// Pending explicit user confirmation for a destructive or security-sensitive workspace action.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingWorkspaceConfirmation {
    pub action_kind: String,
    pub target_id: String,
    pub title: String,
    pub detail: String,
    pub payload_json: String,
    #[serde(default)]
    pub intent_id: String,
    #[serde(default)]
    pub captured_session_epoch: u64,
    #[serde(default)]
    pub captured_request_generation: u64,
    #[serde(default)]
    pub summary_rows: Vec<(String, String)>,
    #[serde(default)]
    pub intent: Option<WorkspaceOperationIntent>,
    #[serde(default)]
    pub payload_sha256: String,
}

impl PendingWorkspaceConfirmation {
    /// Verifies that this confirmation is still bound to the active session epoch,
    /// workspace request generation, and immutable payload SHA-256 digest (fail-closed).
    pub fn verify_integrity(
        &self,
        current_session_epoch: u64,
        current_request_generation: u64,
        recomputed_sha256: &str,
    ) -> Result<(), &'static str> {
        if self.captured_session_epoch != current_session_epoch {
            return Err("confirmation expired: session epoch changed");
        }
        if self.captured_request_generation != current_request_generation {
            return Err("confirmation expired: request generation changed");
        }
        if self.payload_sha256.trim().is_empty() || recomputed_sha256.trim().is_empty() {
            return Err("confirmation integrity failed: missing payload digest");
        }
        if !constant_time_str_eq(&self.payload_sha256, recomputed_sha256) {
            return Err("confirmation integrity failed: payload digest mismatch");
        }
        Ok(())
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MarketplaceDetailSnapshot {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub source: String,
    pub version: String,
    pub summary: String,
    pub repository_url: String,
    pub capabilities: Vec<String>,
    pub raw_metadata: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillIngestJobSnapshot {
    pub job_id: String,
    pub source_type: String,
    pub status: String,
    pub stage_id: Option<String>,
    pub approval_id: Option<String>,
    pub risk_level: Option<String>,
    pub error: Option<String>,
    #[serde(default)]
    pub content_digest: Option<String>,
    #[serde(default)]
    pub policy_revision: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub skill_name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub requested_capabilities: Vec<String>,
    #[serde(default)]
    pub scan_blocking: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedSkillFileEntry {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedFilePreview {
    pub path: String,
    pub content: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillVersionEntry {
    #[serde(default)]
    pub release_id: String,
    #[serde(default)]
    pub content_digest: String,
    pub version: String,
    pub status: String,
    pub installed_at: String,
    pub active: bool,
    #[serde(default)]
    pub skill_name: String,
    #[serde(default)]
    pub requested_capabilities: Vec<String>,
    #[serde(default)]
    pub scan_blocking: bool,
    #[serde(default)]
    pub trust_level: String,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub policy_revision: String,
}

/// Staged or candidate skill release snapshot for explicit update and rollback selection (HF-02).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillReleaseSnapshot {
    pub release_id: String,
    pub skill_name: String,
    pub version: String,
    pub content_digest: String,
    pub state: String,
    pub trust_level: String,
    pub scan_blocking: bool,
    pub requested_capabilities: Vec<String>,
    pub dependencies: Vec<String>,
    pub policy_revision: String,
}

/// Per-provider or ad-hoc MCP discovery snapshot (HF-05).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpDiscoverySnapshot {
    pub provider_id: String,
    pub endpoint_url: String,
    pub transport: String,
    pub protocol_revision: String,
    pub server_name: String,
    pub server_version: String,
    pub schema_digest: String,
    pub tools_json: String,
    pub tool_names: Vec<String>,
    pub discovery_generation: u64,
    pub matches_pinned_schema: Option<bool>,
}

/// Draft state for upgrading an existing pinned MCP provider (HF-05).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpUpgradeDraft {
    pub provider_id: String,
    pub endpoint_url: String,
    pub pinned_version: String,
    pub discovered: Option<McpDiscoverySnapshot>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskDetailSnapshot {
    pub id: String,
    pub goal: String,
    pub state: String,
    pub profile: String,
    pub model: Option<String>,
    pub goal_revision: i64,
    pub deadline_at: Option<String>,
    pub output_summary: Option<String>,
    pub error: Option<String>,
    pub pending_approvals: Vec<TaskApprovalSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskApprovalSummary {
    pub approval_id: String,
    pub task_id: String,
    pub action_type: String,
    pub status: String,
    pub request_sha256: String,
    pub record_version: i64,
    pub goal_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserSessionItem {
    pub session_id: String,
    pub task_id: String,
    pub status: String,
    pub current_url: String,
    pub takeover_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveSessionItem {
    pub session_id: String,
    pub status: String,
    pub target_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractionRecordItem {
    pub extraction_id: String,
    pub url: String,
    pub status: String,
    pub summary: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSessionItem {
    pub session_id: String,
    pub device_name: String,
    pub status: String,
    pub consent_granted: bool,
    pub paused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorItem {
    pub id: String,
    pub name: String,
    pub connector_type: String,
    pub status: String,
    pub enabled: bool,
    pub auth_mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XProviderStatusItem {
    pub provider_id: String,
    pub registered: bool,
    pub available: bool,
    pub enabled: bool,
    pub connection_state: String,
    pub connected_account_id: Option<String>,
    pub connected_username: Option<String>,
    pub credential_version: i64,
    pub session_mode: String,
    pub read_enabled: bool,
    pub write_enabled: bool,
    pub last_validated_at: Option<String>,
    pub reason_code: Option<String>,
    pub permission_status: String,
    pub permission_read_allowed: bool,
    pub permission_write_allowed: bool,
    pub permission_purpose: Option<String>,
    pub permission_policy_revision: Option<i64>,
    pub permission_allowed_hosts: Vec<String>,
    pub permission_expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XHandoffActiveState {
    pub handoff_id: String,
    pub provider_id: String,
    pub login_url: String,
    pub browser_session_id: Option<String>,
    pub state: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XMonitorItem {
    pub subscription_id: String,
    pub transport: String,
    pub monitor_kind: String,
    pub query: String,
    pub state: String,
    pub interval_s: i64,
    pub provider_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntelligenceReportItem {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RadarItem {
    pub id: String,
    pub topic: String,
    pub score: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchItem {
    pub id: String,
    pub name: String,
    pub schedule: String,
    pub status: String,
    pub enabled: bool,
    pub last_run_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CampaignItem {
    pub id: String,
    pub name: String,
    pub status: String,
    pub progress: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationBindingItem {
    pub id: String,
    pub channel_type: String,
    pub target: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationOutboxItem {
    pub id: String,
    pub channel_type: String,
    pub status: String,
    pub summary: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSnapshotItem {
    pub id: String,
    pub watch_id: String,
    pub summary: String,
    pub severity: String,
    pub detected_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevProjectItem {
    pub id: String,
    pub name: String,
    pub repo_url: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevCycleItem {
    pub id: String,
    pub project_id: String,
    pub status: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventSubscriptionItem {
    pub id: String,
    pub target_url: String,
    pub event_types: Vec<String>,
    pub enabled: bool,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventDeliveryItem {
    pub id: String,
    pub subscription_id: String,
    pub event_type: String,
    pub status: String,
    pub http_status: Option<u16>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryItem {
    pub id: String,
    pub namespace: String,
    pub key: String,
    pub value_preview: String,
    pub classification: String,
    pub status: String,
    pub version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryConsentItem {
    pub id: String,
    pub scope: String,
    pub granted: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryRevisionItem {
    pub version: i64,
    pub action: String,
    pub summary: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedArtifactItem {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub status: String,
    pub version: i64,
    pub created_at: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub byte_size: u64,
    #[serde(default)]
    pub mime_type: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactPreviewSnapshot {
    pub artifact_id: String,
    pub title: String,
    #[serde(default)]
    pub format: String,
    pub mime_type: String,
    #[serde(default)]
    pub preview_kind: String,
    pub content: String,
    #[serde(default)]
    pub download_url: Option<String>,
    pub version: i64,
    #[serde(default)]
    pub sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactVersionItem {
    #[serde(default)]
    pub artifact_id: String,
    pub version: i64,
    #[serde(default)]
    pub parent_artifact_id: Option<String>,
    #[serde(default)]
    pub file_name: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub byte_size: u64,
    #[serde(default)]
    pub status: String,
    pub summary: String,
    pub created_at: String,
    #[serde(default)]
    pub is_active: bool,
}

/// Bounded repair-loop telemetry surfaced from `repairState` and `inspection`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactRepairStateSnapshot {
    pub status: String,
    pub rounds_attempted: u32,
    pub repaired: bool,
    pub rolled_back: bool,
    pub original_defect_count: usize,
    pub final_defect_count: usize,
    pub defects_fixed: usize,
    pub rejected_count: usize,
    pub passed: bool,
    #[serde(default)]
    pub defects: Vec<String>,
}

/// Structured diff between two artifact versions (`GET /v1/artifacts/generated/{id}/compare?other_id=...`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactComparisonSnapshot {
    pub base_artifact_id: String,
    pub base_version: i64,
    pub other_artifact_id: String,
    pub other_version: i64,
    pub same_version_group: bool,
    pub sha256_changed: bool,
    pub byte_size_delta: i64,
    pub title_changed: bool,
    pub base_title: String,
    pub other_title: String,
    #[serde(default)]
    pub added_elements: Vec<String>,
    #[serde(default)]
    pub changed_elements: Vec<String>,
    #[serde(default)]
    pub removed_elements: Vec<String>,
    pub base_passed: bool,
    pub other_passed: bool,
    pub defect_count_delta: i64,
}

/// Active artifact job progress & cancellation state in the UI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactJobProgress {
    pub job_id: Option<String>,
    pub operation: String,
    pub status: String,
    pub progress_label: String,
    pub cancellable: bool,
}

/// Structured error detail returned by `/v1/artifacts/generated/*` endpoints
/// (e.g. `REVISION_NO_EFFECTIVE_CHANGE`, `UNSUPPORTED_REVISION_ELEMENT`, `QUALITY_CHECK_FAILED`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactErrorDetail {
    pub code: String,
    pub message: String,
    pub retryable: bool,
    #[serde(default)]
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultimodalJobItem {
    pub job_id: String,
    pub artifact_id: String,
    pub status: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserObservationSnapshot {
    pub session_id: String,
    pub mode: String,
    pub state: String,
    pub current_url: String,
    pub observation_text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevDesignCandidateItem {
    pub candidate_id: String,
    pub label: String,
    pub summary: String,
    pub fixture_ref: String,
    pub selected: bool,
}

/// Transient and cached state for Settings -> AI接続 & モデル (v0.4).
///
/// Security invariants:
/// - `form_values` is strictly transient in-memory draft state, NEVER persisted,
///   NEVER serialized, and redacted in `Debug` output.
/// - Unused secrets are scrubbed immediately on auth-mode switch, provider switch,
///   cancel, submit, or session purge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiLocalAllowlistRule {
    pub id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_prefix: String,
    pub allow_unauthenticated_http: bool,
}

#[derive(Clone)]
pub struct AiConnectionsState {
    pub providers_schema: Option<AiProvidersResponseDto>,
    pub connections: Vec<AiConnectionDto>,
    pub cli_connections: Vec<CliConnectionDto>,
    pub models: Vec<AiConnectionModelDto>,
    pub local_allowlist: Vec<AiLocalAllowlistRule>,
    pub selected_category: String,
    pub selected_provider_id: Option<String>,
    pub storage_target: String,
    pub device_only_supported: bool,
    pub editing_connection_id: Option<String>,
    pub rotating_connection_id: Option<String>,
    pub form_values: BTreeMap<String, String>,
    pub model_filter_query: String,
    pub model_filter_provider: String,
    pub model_filter_capability: String,
    pub last_sync_at: Option<String>,
    pub sync_status: String,
    pub windows_codex_bridge_supported: bool,
    pub codex_inspect_status: Option<String>,
    pub codex_inspect_detail: Option<String>,
    pub codex_consent_pending: bool,
    pub codex_target_server: Option<String>,
    pub codex_target_user: Option<String>,
    pub codex_will_replace: bool,
    pub codex_reconnect_connection_id: Option<String>,
    pub codex_reconnect_generation: Option<u64>,
    pub status_message: Option<String>,
    pub field_errors: BTreeMap<String, String>,
}

impl Default for AiConnectionsState {
    fn default() -> Self {
        Self {
            providers_schema: None,
            connections: Vec::new(),
            cli_connections: Vec::new(),
            models: Vec::new(),
            local_allowlist: Vec::new(),
            selected_category: "api_key".to_owned(),
            selected_provider_id: None,
            storage_target: "server".to_owned(),
            device_only_supported: false,
            editing_connection_id: None,
            rotating_connection_id: None,
            form_values: BTreeMap::new(),
            model_filter_query: String::new(),
            model_filter_provider: String::new(),
            model_filter_capability: String::new(),
            last_sync_at: None,
            sync_status: "idle".to_owned(),
            windows_codex_bridge_supported: false,
            codex_inspect_status: None,
            codex_inspect_detail: None,
            codex_consent_pending: false,
            codex_target_server: None,
            codex_target_user: None,
            codex_will_replace: false,
            codex_reconnect_connection_id: None,
            codex_reconnect_generation: None,
            status_message: None,
            field_errors: BTreeMap::new(),
        }
    }
}

impl fmt::Debug for AiConnectionsState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secret_ids: std::collections::BTreeSet<&str> = self
            .active_provider_definition()
            .map(|defn| {
                defn.fields
                    .iter()
                    .filter(|fld| fld.is_secret())
                    .map(|fld| fld.id.as_str())
                    .collect()
            })
            .unwrap_or_default();
        let redacted_form: BTreeMap<&str, &str> = self
            .form_values
            .iter()
            .map(|(k, v)| {
                let lower = k.to_ascii_lowercase();
                let is_secret_key = secret_ids.contains(k.as_str())
                    || lower.contains("secret")
                    || lower.contains("key")
                    || lower.contains("token")
                    || lower.contains("password");
                (
                    k.as_str(),
                    if is_secret_key {
                        "<REDACTED>"
                    } else {
                        v.as_str()
                    },
                )
            })
            .collect();
        f.debug_struct("AiConnectionsState")
            .field(
                "providers_schema_revision",
                &self.providers_schema.as_ref().map(|s| s.revision),
            )
            .field("connections_count", &self.connections.len())
            .field("cli_connections_count", &self.cli_connections.len())
            .field("models_count", &self.models.len())
            .field("selected_category", &self.selected_category)
            .field("selected_provider_id", &self.selected_provider_id)
            .field("storage_target", &self.storage_target)
            .field("device_only_supported", &self.device_only_supported)
            .field("editing_connection_id", &self.editing_connection_id)
            .field("rotating_connection_id", &self.rotating_connection_id)
            .field("form_values", &redacted_form)
            .field("model_filter_query", &self.model_filter_query)
            .field("model_filter_provider", &self.model_filter_provider)
            .field("model_filter_capability", &self.model_filter_capability)
            .field("last_sync_at", &self.last_sync_at)
            .field("sync_status", &self.sync_status)
            .field(
                "windows_codex_bridge_supported",
                &self.windows_codex_bridge_supported,
            )
            .field("codex_inspect_status", &self.codex_inspect_status)
            .field("codex_consent_pending", &self.codex_consent_pending)
            .field(
                "codex_reconnect_connection_id",
                &self.codex_reconnect_connection_id,
            )
            .field(
                "codex_reconnect_generation",
                &self.codex_reconnect_generation,
            )
            .field("status_message", &self.status_message)
            .field("field_errors", &self.field_errors)
            .finish()
    }
}

impl AiConnectionsState {
    /// Applies a verified `/v1/ai-providers` response, reusing the cached schema when
    /// `schema_version` and `revision` are unchanged. Returns `true` if updated.
    pub fn apply_providers_schema(&mut self, incoming: AiProvidersResponseDto) -> bool {
        if let Some(existing) = &self.providers_schema
            && existing.schema_version == incoming.schema_version
            && existing.revision == incoming.revision
        {
            return false;
        }
        self.providers_schema = Some(incoming);
        self.ensure_selected_provider_for_category();
        true
    }

    #[must_use]
    pub fn active_provider_definition(&self) -> Option<&AiProviderDefinitionDto> {
        let schema = self.providers_schema.as_ref()?;
        let selected_id = self.selected_provider_id.as_deref()?;
        schema
            .providers
            .iter()
            .find(|p| p.provider_id == selected_id)
    }

    pub fn ensure_selected_provider_for_category(&mut self) {
        let Some(schema) = &self.providers_schema else {
            return;
        };
        let keep_current = self.selected_provider_id.as_deref().is_some_and(|pid| {
            schema.providers.iter().any(|p| {
                p.provider_id == pid && normalize_ui_category(&p.category) == self.selected_category
            })
        });
        if !keep_current {
            self.selected_provider_id = schema
                .providers
                .iter()
                .find(|p| normalize_ui_category(&p.category) == self.selected_category)
                .map(|p| p.provider_id.clone());
        }
    }

    pub fn select_category(&mut self, category: &str) {
        let normalized = normalize_ui_category(category);
        if self.selected_category != normalized {
            self.clear_form();
            self.selected_category = normalized.to_owned();
            self.ensure_selected_provider_for_category();
        }
    }

    pub fn select_provider(&mut self, provider_id: Option<String>) {
        if self.selected_provider_id != provider_id {
            self.clear_form();
            self.selected_provider_id = provider_id;
        }
    }

    pub fn set_storage_target(&mut self, target: &str) {
        if target == "device_only" && self.device_only_supported {
            self.storage_target = "device_only".to_owned();
        } else {
            self.storage_target = "server".to_owned();
        }
    }

    /// Updates a transient form field value and immediately scrubs any secrets that became
    /// hidden (e.g. after switching `authMode`).
    pub fn set_form_field(&mut self, field_id: &str, value: String) {
        self.field_errors.remove(field_id);
        self.form_values.insert(field_id.to_owned(), value);
        if let Some(defn) = self.active_provider_definition().cloned() {
            clear_unused_secrets(&defn, &mut self.form_values);
        }
    }

    /// Scrubs all secret field values from transient in-memory form state.
    pub fn clear_transient_secrets(&mut self) {
        if let Some(defn) = self.active_provider_definition().cloned() {
            for field in &defn.fields {
                if field.is_secret() {
                    self.form_values.remove(&field.id);
                }
            }
        } else {
            self.form_values.retain(|k, _| {
                let lower = k.to_ascii_lowercase();
                !lower.contains("secret")
                    && !lower.contains("key")
                    && !lower.contains("token")
                    && !lower.contains("password")
            });
        }
    }

    /// Clears the active form draft, secrets, edit state, and validation errors.
    pub fn clear_form(&mut self) {
        self.form_values.clear();
        self.field_errors.clear();
        self.editing_connection_id = None;
        self.rotating_connection_id = None;
    }

    /// Begins editing an existing connection without ever prefilling secret fields.
    pub fn begin_edit_connection(&mut self, connection_id: &str) {
        self.clear_form();
        if let Some(conn) = self
            .connections
            .iter()
            .find(|c| c.id == connection_id)
            .cloned()
        {
            if let Some(cat) = self
                .providers_schema
                .as_ref()
                .and_then(|s| {
                    s.providers
                        .iter()
                        .find(|p| p.provider_id == conn.provider_id)
                })
                .map(|p| normalize_ui_category(&p.category))
            {
                self.selected_category = cat.to_owned();
            }
            self.selected_provider_id = Some(conn.provider_id.clone());
            self.storage_target =
                if conn.storage_target == "device_only" && self.device_only_supported {
                    "device_only".to_owned()
                } else {
                    "server".to_owned()
                };
            self.editing_connection_id = Some(conn.id);
            self.form_values
                .insert("displayName".to_owned(), conn.display_name);
            if let Some(ep) = conn.normalized_endpoint {
                self.form_values.insert("endpoint".to_owned(), ep.clone());
                self.form_values.insert("baseUrl".to_owned(), ep);
            }
            if let Some(model) = conn.default_model {
                self.form_values
                    .insert("defaultModel".to_owned(), model.clone());
                self.form_values.insert("modelId".to_owned(), model);
            }
        }
    }

    pub fn purge(&mut self) {
        *self = Self::default();
    }
}

/// Unified Rust-only state for Settings, Console (11 sub-tabs), Marketplace,
/// Installed Extensions, Multimodal Ingestion, Artifacts, and Safe-Start Recovery.
#[derive(Debug, Clone, Default)]
pub struct ProductWorkspaceState {
    pub active_tab: WorkspaceTab,
    pub active_settings_section: SettingsSectionId,
    pub privacy_admin: bool,
    pub active_console_sub_tab: ConsoleSubTab,
    /// Monotonic generation bumped on tab switch, purge, or logout to fence stale async responses.
    pub active_request_generation: u64,
    pub feedback_banner: Option<String>,
    pub error_banner: Option<String>,
    pub loading_section: Option<String>,
    pub pending_confirmation: Option<PendingWorkspaceConfirmation>,
    pub system_status: SystemStatusSnapshot,
    pub system_update: SystemUpdateState,
    pub local_embedding_models: LocalEmbeddingModelsState,
    pub account: AccountProfileState,
    pub admin_users: AdminUsersState,
    pub capabilities: Vec<CapabilityBadge>,
    // Console: Tasks & Approvals
    pub console_tasks: Vec<ConsoleTaskSummary>,
    pub console_tasks_query: String,
    pub console_tasks_status_filter: String,
    pub console_tasks_next_cursor: Option<String>,
    pub selected_task_id: Option<String>,
    pub selected_task_detail: Option<TaskDetailSnapshot>,
    pub console_section_summary: Option<String>,
    pub console_task_goal_draft: String,
    pub console_task_profile_draft: String,
    pub console_task_deadline_draft: String,
    pub last_failed_task_idempotency_key: Option<String>,
    pub task_sse_events: Vec<String>,
    pub task_sse_truncated_count: usize,
    // Marketplace & Skill Ingestion
    pub marketplace_query: String,
    pub marketplace_source_filter: String,
    pub marketplace_kind_filter: String,
    pub marketplace_cursor: Option<String>,
    pub marketplace_next_cursor: Option<String>,
    pub marketplace_total: usize,
    pub marketplace_items: Vec<MarketplaceCatalogItem>,
    pub selected_marketplace_detail: Option<MarketplaceDetailSnapshot>,
    pub active_ingest_job: Option<SkillIngestJobSnapshot>,
    pub staged_files: Vec<StagedSkillFileEntry>,
    pub selected_file_preview: Option<StagedFilePreview>,
    // Installed Skills & MCP Providers
    pub installed_skills: Vec<InstalledSkillItem>,
    pub selected_skill_id: Option<String>,
    pub skill_versions: Vec<SkillVersionEntry>,
    pub skill_history_by_installation: BTreeMap<String, Vec<SkillVersionEntry>>,
    pub staged_releases_by_id: BTreeMap<String, SkillReleaseSnapshot>,
    pub skill_update_picker_installation_id: Option<String>,
    pub mcp_providers: Vec<McpProviderItem>,
    pub selected_mcp_id: Option<String>,
    pub mcp_discovered_tools: Vec<String>,
    pub mcp_discovered_tools_json: String,
    pub mcp_discovered_schema_digest: Option<String>,
    pub mcp_discovered_provider_id: Option<String>,
    pub mcp_discovered_endpoint_url: Option<String>,
    pub mcp_discovery_by_provider: BTreeMap<String, McpDiscoverySnapshot>,
    pub mcp_adhoc_discovery: Option<McpDiscoverySnapshot>,
    pub mcp_discovery_generation: u64,
    pub mcp_upgrade_draft: Option<McpUpgradeDraft>,
    // Console: Browser & Live
    pub browser_sessions: Vec<BrowserSessionItem>,
    pub selected_browser_session_id: Option<String>,
    pub selected_browser_observation: Option<BrowserObservationSnapshot>,
    pub browser_obs_request_gen: u64,
    pub live_sessions: Vec<LiveSessionItem>,
    // Console: Extraction
    pub extraction_records: Vec<ExtractionRecordItem>,
    // Console: Device Control
    pub device_sessions: Vec<DeviceSessionItem>,
    // Console: Connectors
    pub connectors: Vec<ConnectorItem>,
    pub x_providers: Vec<XProviderStatusItem>,
    pub x_monitors: Vec<XMonitorItem>,
    pub x_active_handoff: Option<XHandoffActiveState>,
    // Console: Intelligence & Radar
    pub intelligence_reports: Vec<IntelligenceReportItem>,
    pub radar_items: Vec<RadarItem>,
    // Console: Automation, Notifications & Changes
    pub watches: Vec<WatchItem>,
    pub campaigns: Vec<CampaignItem>,
    pub selected_campaign_id: Option<String>,
    pub campaign_sse_events: Vec<String>,
    pub campaign_stream_gen: u64,
    pub notification_bindings: Vec<NotificationBindingItem>,
    pub notification_outbox: Vec<NotificationOutboxItem>,
    pub notify_selected_binding_id: String,
    pub notify_draft_title: String,
    pub notify_draft_body: String,
    pub notify_dry_run_preview: Option<String>,
    pub change_snapshots: Vec<ChangeSnapshotItem>,
    // Console: Development / ntlint
    pub dev_projects: Vec<DevProjectItem>,
    pub dev_cycles: Vec<DevCycleItem>,
    pub selected_dev_project_id: Option<String>,
    pub selected_dev_cycle_id: Option<String>,
    pub dev_design_revision: Option<i64>,
    pub dev_design_candidates: Vec<DevDesignCandidateItem>,
    pub dev_demo_decision: Option<String>,
    pub dev_demo_snapshot_digest: Option<String>,
    // Console: Events & Webhooks
    pub event_subscriptions: Vec<EventSubscriptionItem>,
    pub event_deliveries: Vec<EventDeliveryItem>,
    // Console: Memory & Policy
    pub memory_items: Vec<MemoryItem>,
    pub memory_consents: Vec<MemoryConsentItem>,
    pub selected_memory_id: Option<String>,
    pub memory_revisions: Vec<MemoryRevisionItem>,
    pub context_policy_summary: Option<String>,
    // Console: Artifacts (R12 / SPEC-GAP-0067)
    pub generated_artifacts: Vec<GeneratedArtifactItem>,
    pub selected_artifact_id: Option<String>,
    pub selected_artifact_preview: Option<ArtifactPreviewSnapshot>,
    pub artifact_versions: Vec<ArtifactVersionItem>,
    pub selected_artifact_repair_state: Option<ArtifactRepairStateSnapshot>,
    pub selected_artifact_comparison: Option<ArtifactComparisonSnapshot>,
    pub artifact_compare_other_id: Option<String>,
    pub artifact_job_progress: Option<ArtifactJobProgress>,
    pub artifact_error_detail: Option<ArtifactErrorDetail>,
    pub last_revision_plan_summary: Option<String>,
    // Multimodal Ingestion
    pub multimodal_artifact: Option<MultimodalArtifactSummary>,
    pub multimodal_jobs: Vec<MultimodalJobItem>,
    pub multimodal_status_summary: Option<String>,
    // Settings -> AI Connections & Models (v0.4)
    pub ai_connections: AiConnectionsState,
    // Safe-Start
    pub safe_start: SafeStartState,
}

impl ProductWorkspaceState {
    /// Increments and returns the workspace request generation fence.
    pub fn bump_request_generation(&mut self) -> u64 {
        self.active_request_generation = self.active_request_generation.saturating_add(1);
        self.active_request_generation
    }

    /// Switches directly to the Settings tab and selects the requested built-in section.
    pub fn open_settings_section(&mut self, section: SettingsSectionId) {
        self.active_tab = WorkspaceTab::Settings;
        self.active_settings_section = section;
        self.bump_request_generation();
    }

    /// Navigates directly to Settings -> Privacy & Data Lifecycle (`R16-08`).
    pub fn open_privacy_settings(&mut self) {
        self.open_settings_section(SettingsSectionId::Privacy);
    }

    /// Updates whether the active session has privacy admin/compliance privileges.
    pub fn set_privacy_admin(&mut self, is_admin: bool) {
        self.privacy_admin = is_admin;
    }

    /// Purges all tenant-scoped workspace data on logout or account/workspace switch,
    /// preserving only local Safe-Start recovery markers and bumping the generation fence.
    pub fn purge(&mut self) {
        self.bump_request_generation();
        self.feedback_banner = None;
        self.error_banner = None;
        self.loading_section = None;
        self.pending_confirmation = None;
        self.system_status = SystemStatusSnapshot::default();
        self.capabilities.clear();
        self.console_tasks.clear();
        self.console_tasks_query.clear();
        self.console_tasks_status_filter.clear();
        self.console_tasks_next_cursor = None;
        self.selected_task_id = None;
        self.selected_task_detail = None;
        self.console_section_summary = None;
        self.console_task_goal_draft.clear();
        self.console_task_profile_draft.clear();
        self.console_task_deadline_draft.clear();
        self.last_failed_task_idempotency_key = None;
        self.task_sse_events.clear();
        self.task_sse_truncated_count = 0;
        self.marketplace_query.clear();
        self.marketplace_source_filter.clear();
        self.marketplace_kind_filter.clear();
        self.marketplace_cursor = None;
        self.marketplace_next_cursor = None;
        self.marketplace_total = 0;
        self.marketplace_items.clear();
        self.selected_marketplace_detail = None;
        self.active_ingest_job = None;
        self.staged_files.clear();
        self.selected_file_preview = None;
        self.installed_skills.clear();
        self.selected_skill_id = None;
        self.skill_versions.clear();
        self.skill_history_by_installation.clear();
        self.staged_releases_by_id.clear();
        self.skill_update_picker_installation_id = None;
        self.mcp_providers.clear();
        self.selected_mcp_id = None;
        self.mcp_discovered_tools.clear();
        self.mcp_discovered_tools_json.clear();
        self.mcp_discovered_schema_digest = None;
        self.mcp_discovered_provider_id = None;
        self.mcp_discovered_endpoint_url = None;
        self.mcp_discovery_by_provider.clear();
        self.mcp_adhoc_discovery = None;
        self.mcp_discovery_generation = self.mcp_discovery_generation.saturating_add(1);
        self.mcp_upgrade_draft = None;
        self.browser_sessions.clear();
        self.selected_browser_session_id = None;
        self.selected_browser_observation = None;
        self.browser_obs_request_gen = self.browser_obs_request_gen.saturating_add(1);
        self.live_sessions.clear();
        self.extraction_records.clear();
        self.device_sessions.clear();
        self.connectors.clear();
        self.x_providers.clear();
        self.x_monitors.clear();
        self.x_active_handoff = None;
        self.intelligence_reports.clear();
        self.radar_items.clear();
        self.watches.clear();
        self.campaigns.clear();
        self.selected_campaign_id = None;
        self.campaign_sse_events.clear();
        self.campaign_stream_gen = self.campaign_stream_gen.saturating_add(1);
        self.notification_bindings.clear();
        self.notification_outbox.clear();
        self.notify_selected_binding_id.clear();
        self.notify_draft_title.clear();
        self.notify_draft_body.clear();
        self.notify_dry_run_preview = None;
        self.change_snapshots.clear();
        self.dev_projects.clear();
        self.dev_cycles.clear();
        self.selected_dev_project_id = None;
        self.selected_dev_cycle_id = None;
        self.dev_design_revision = None;
        self.dev_design_candidates.clear();
        self.dev_demo_decision = None;
        self.dev_demo_snapshot_digest = None;
        self.event_subscriptions.clear();
        self.event_deliveries.clear();
        self.memory_items.clear();
        self.memory_consents.clear();
        self.selected_memory_id = None;
        self.memory_revisions.clear();
        self.context_policy_summary = None;
        self.generated_artifacts.clear();
        self.selected_artifact_id = None;
        self.selected_artifact_preview = None;
        self.artifact_versions.clear();
        self.selected_artifact_repair_state = None;
        self.selected_artifact_comparison = None;
        self.artifact_compare_other_id = None;
        self.artifact_job_progress = None;
        self.artifact_error_detail = None;
        self.last_revision_plan_summary = None;
        self.multimodal_artifact = None;
        self.multimodal_jobs.clear();
        self.multimodal_status_summary = None;
        self.ai_connections.purge();
        self.system_update = SystemUpdateState::default();
        self.local_embedding_models = LocalEmbeddingModelsState::default();
        self.account = AccountProfileState::default();
        self.admin_users = AdminUsersState::default();
        self.active_settings_section = SettingsSectionId::General;
        self.privacy_admin = false;
        self.safe_start.emergency_stopped = false;
    }

    /// Purges all tenant-scoped workspace state on session or workspace change.
    pub fn purge_for_session_change(&mut self) {
        self.purge();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_url_query_maps_all_classic_and_v8_params() {
        let classic =
            parse_legacy_url_query("?ui=classic&tab=console&sub=browser&task=t_42&safe_mode=1");
        assert_eq!(classic.migrated_from_legacy_ui.as_deref(), Some("classic"));
        assert_eq!(classic.workspace_tab, Some(WorkspaceTab::Console));
        assert_eq!(classic.console_sub_tab, Some(ConsoleSubTab::Browser));
        assert_eq!(classic.task_id.as_deref(), Some("t_42"));
        assert!(classic.safe_mode);

        let v8 = parse_legacy_url_query("?ui=v8&space=sp_1&channel=ch_2&chat=conv_9");
        assert_eq!(v8.migrated_from_legacy_ui.as_deref(), Some("v8"));
        assert_eq!(v8.space_id.as_deref(), Some("sp_1"));
        assert_eq!(v8.channel_id.as_deref(), Some("ch_2"));
        assert_eq!(v8.chat_id.as_deref(), Some("conv_9"));

        let mkt = parse_legacy_url_query("?tab=marketplace");
        assert_eq!(mkt.workspace_tab, Some(WorkspaceTab::Marketplace));

        let mm = parse_legacy_url_query("?tab=multimodal");
        assert_eq!(mm.workspace_tab, Some(WorkspaceTab::Multimodal));
    }

    #[test]
    fn legacy_safestart_migration_keeps_non_secrets_and_rejects_secrets() {
        let valid = r#"{"lkgThemeId":"theme.ocean","startupAttempts":3,"quarantinedThemeIds":["bad.1","bad.2"]}"#;
        let migrated = migrate_legacy_safestart_json(valid).expect("valid legacy safestart");
        assert_eq!(migrated.lkg_theme_id.as_deref(), Some("theme.ocean"));
        assert_eq!(migrated.startup_attempts, 3);
        assert!(migrated.safe_mode);
        assert_eq!(migrated.quarantined_ids, vec!["bad.1", "bad.2"]);

        let secret = r#"{"lkgThemeId":"theme.ocean","accessToken":"secret-val"}"#;
        assert!(migrate_legacy_safestart_json(secret).is_none());

        let cookie = r#"{"session_cookie":"abc"}"#;
        assert!(migrate_legacy_safestart_json(cookie).is_none());
    }

    #[test]
    fn product_workspace_purge_clears_sensitive_session_data() {
        let mut ws = ProductWorkspaceState::default();
        ws.console_tasks.push(ConsoleTaskSummary {
            id: "t1".into(),
            goal: "Secret task".into(),
            state: "RUNNING".into(),
            profile: "default".into(),
            model: Some("gpt".into()),
            goal_revision: 1,
            created_at: "2026-12-08T00:00:00Z".into(),
        });
        ws.multimodal_artifact = Some(MultimodalArtifactSummary {
            artifact_id: "a1".into(),
            filename: "private.pdf".into(),
            mime_type: "application/pdf".into(),
            size_bytes: 2048,
            parse_status: "PARSED".into(),
            anchored_count: 2,
            unverified_count: 0,
            preview_chunks: vec!["Confidential".into()],
            last_answer: Some("Answer".into()),
            ..Default::default()
        });
        ws.system_status.schema_version = Some(65);
        ws.purge();
        assert!(ws.console_tasks.is_empty());
        assert!(ws.multimodal_artifact.is_none());
        assert!(ws.system_status.schema_version.is_none());
    }

    #[test]
    fn decode_query_handles_multibyte_utf8_without_panic() {
        assert_eq!(decode_query_component("%E3%81%82"), "あ");
        assert_eq!(decode_query_component("%あ"), "%あ");
        let r = parse_legacy_url_query("?tab=%あ&chat=conv_1");
        assert_eq!(r.chat_id.as_deref(), Some("conv_1"));
    }

    #[test]
    fn legacy_safestart_migration_rejects_escaped_quote_and_unicode_secret_keys() {
        let escaped_quote = r#"{"lkgThemeId":"a\"b","accessToken":"secret"}"#;
        assert!(migrate_legacy_safestart_json(escaped_quote).is_none());

        let unicode_key = r#"{"\u0074oken":"secret","lkgThemeId":"clean"}"#;
        assert!(migrate_legacy_safestart_json(unicode_key).is_none());
    }

    #[test]
    fn pending_workspace_confirmation_verify_integrity_enforces_epoch_generation_and_digest() {
        let confirm = PendingWorkspaceConfirmation {
            action_kind: "skill_update".into(),
            target_id: "inst-1".into(),
            title: "Update skill".into(),
            detail: "Update inst-1 to release rel-2".into(),
            payload_json: r#"{"targetReleaseId":"rel-2"}"#.into(),
            intent_id: "intent-42".into(),
            captured_session_epoch: 7,
            captured_request_generation: 13,
            summary_rows: vec![
                ("Installation".into(), "inst-1".into()),
                ("Release".into(), "rel-2".into()),
            ],
            intent: Some(WorkspaceOperationIntent::SkillUpdate {
                installation_id: "inst-1".into(),
                target_release_id: "rel-2".into(),
                record_version: 3,
                content_digest: "sha256:abc".into(),
                policy_revision: "pol-9".into(),
            }),
            payload_sha256: "e3b0c44298fc1c149afbf4c8996fb924".into(),
        };

        assert_eq!(
            confirm.verify_integrity(7, 13, "e3b0c44298fc1c149afbf4c8996fb924"),
            Ok(())
        );
        assert!(
            confirm
                .verify_integrity(8, 13, "e3b0c44298fc1c149afbf4c8996fb924")
                .is_err()
        );
        assert!(
            confirm
                .verify_integrity(7, 14, "e3b0c44298fc1c149afbf4c8996fb924")
                .is_err()
        );
        assert!(
            confirm
                .verify_integrity(7, 13, "deadbeef000000000000000000000000")
                .is_err()
        );
        assert!(confirm.verify_integrity(7, 13, "").is_err());

        let missing_digest = PendingWorkspaceConfirmation {
            payload_sha256: String::new(),
            ..confirm.clone()
        };
        assert!(
            missing_digest
                .verify_integrity(7, 13, "e3b0c44298fc1c149afbf4c8996fb924")
                .is_err()
        );

        let legacy_default = PendingWorkspaceConfirmation {
            action_kind: "skill_revoke".into(),
            target_id: "sk1".into(),
            title: "Revoke".into(),
            detail: "d".into(),
            payload_json: "{}".into(),
            ..Default::default()
        };
        assert!(legacy_default.intent.is_none());
        assert_eq!(legacy_default.captured_session_epoch, 0);
        assert!(legacy_default.payload_sha256.is_empty());
        assert!(
            legacy_default
                .verify_integrity(0, 0, "e3b0c44298fc1c149afbf4c8996fb924")
                .is_err()
        );
    }

    #[test]
    fn skill_history_by_installation_isolates_entries_per_installation() {
        let mut ws = ProductWorkspaceState::default();
        ws.skill_history_by_installation.insert(
            "inst-alpha".into(),
            vec![SkillVersionEntry {
                release_id: "rel-a1".into(),
                content_digest: "sha256:aaa".into(),
                version: "1.0.0".into(),
                status: "ACTIVE".into(),
                installed_at: "2026-12-09T00:00:00Z".into(),
                active: true,
                skill_name: "alpha-skill".into(),
                requested_capabilities: vec!["net.read".into()],
                scan_blocking: false,
                trust_level: "verified".into(),
                dependencies: vec!["core@1".into()],
                policy_revision: "pol-1".into(),
            }],
        );
        ws.skill_history_by_installation.insert(
            "inst-beta".into(),
            vec![SkillVersionEntry {
                release_id: "rel-b2".into(),
                content_digest: "sha256:bbb".into(),
                version: "2.1.0".into(),
                status: "STAGED".into(),
                installed_at: "2026-12-09T01:00:00Z".into(),
                active: false,
                skill_name: "beta-skill".into(),
                requested_capabilities: vec!["fs.write".into()],
                scan_blocking: true,
                trust_level: "untrusted".into(),
                dependencies: vec![],
                policy_revision: "pol-2".into(),
            }],
        );

        ws.skill_history_by_installation.remove("inst-alpha");
        assert!(!ws.skill_history_by_installation.contains_key("inst-alpha"));
        let beta = ws
            .skill_history_by_installation
            .get("inst-beta")
            .expect("inst-beta history remains intact");
        assert_eq!(beta.len(), 1);
        assert_eq!(beta[0].skill_name, "beta-skill");
        assert!(beta[0].scan_blocking);
        assert_eq!(beta[0].policy_revision, "pol-2");
    }

    #[test]
    fn mcp_discovery_by_provider_isolates_snapshots_and_adhoc_state() {
        let mut ws = ProductWorkspaceState::default();
        let prov1 = McpDiscoverySnapshot {
            provider_id: "prov-1".into(),
            endpoint_url: "https://mcp1.example/rpc".into(),
            transport: "streamable_http".into(),
            protocol_revision: "2025-03-26".into(),
            server_name: "SearchMCP".into(),
            server_version: "1.2.0".into(),
            schema_digest: "sha256:s1".into(),
            tools_json: r#"[{"name":"search"}]"#.into(),
            tool_names: vec!["search".into()],
            discovery_generation: 1,
            matches_pinned_schema: Some(true),
        };
        let prov2 = McpDiscoverySnapshot {
            provider_id: "prov-2".into(),
            endpoint_url: "https://mcp2.example/rpc".into(),
            transport: "sse".into(),
            protocol_revision: "2025-03-26".into(),
            server_name: "CalendarMCP".into(),
            server_version: "2.0.0".into(),
            schema_digest: "sha256:s2".into(),
            tools_json: r#"[{"name":"list_events"}]"#.into(),
            tool_names: vec!["list_events".into()],
            discovery_generation: 2,
            matches_pinned_schema: Some(false),
        };
        let adhoc = McpDiscoverySnapshot {
            provider_id: String::new(),
            endpoint_url: "https://adhoc.example/rpc".into(),
            transport: "streamable_http".into(),
            protocol_revision: "2025-03-26".into(),
            server_name: "AdhocMCP".into(),
            server_version: "0.1.0".into(),
            schema_digest: "sha256:adhoc".into(),
            tools_json: "[]".into(),
            tool_names: vec![],
            discovery_generation: 3,
            matches_pinned_schema: None,
        };

        ws.mcp_discovery_by_provider
            .insert("prov-1".into(), prov1.clone());
        ws.mcp_discovery_by_provider
            .insert("prov-2".into(), prov2.clone());
        ws.mcp_adhoc_discovery = Some(adhoc.clone());
        ws.mcp_discovery_generation = 3;

        ws.mcp_discovery_by_provider.remove("prov-1");
        assert!(!ws.mcp_discovery_by_provider.contains_key("prov-1"));
        assert_eq!(ws.mcp_discovery_by_provider.get("prov-2"), Some(&prov2));
        assert_eq!(ws.mcp_adhoc_discovery.as_ref(), Some(&adhoc));
    }

    #[test]
    fn purge_for_session_change_wipes_all_hf02_hf03_hf05_state() {
        let mut ws = ProductWorkspaceState::default();
        ws.skill_history_by_installation.insert(
            "inst-1".into(),
            vec![SkillVersionEntry {
                release_id: "rel-1".into(),
                version: "1.0.0".into(),
                ..Default::default()
            }],
        );
        ws.staged_releases_by_id.insert(
            "rel-2".into(),
            SkillReleaseSnapshot {
                release_id: "rel-2".into(),
                skill_name: "demo".into(),
                version: "1.1.0".into(),
                content_digest: "sha256:110".into(),
                state: "STAGED".into(),
                trust_level: "verified".into(),
                scan_blocking: false,
                requested_capabilities: vec!["net.read".into()],
                dependencies: vec![],
                policy_revision: "pol-3".into(),
            },
        );
        ws.skill_update_picker_installation_id = Some("inst-1".into());
        let snap = McpDiscoverySnapshot {
            provider_id: "prov-1".into(),
            endpoint_url: "https://mcp.example/rpc".into(),
            discovery_generation: 4,
            ..Default::default()
        };
        ws.mcp_discovery_by_provider
            .insert("prov-1".into(), snap.clone());
        ws.mcp_adhoc_discovery = Some(snap.clone());
        ws.mcp_discovery_generation = 4;
        ws.mcp_upgrade_draft = Some(McpUpgradeDraft {
            provider_id: "prov-1".into(),
            endpoint_url: "https://mcp.example/rpc".into(),
            pinned_version: "1.0.0".into(),
            discovered: Some(snap),
        });
        ws.pending_confirmation = Some(PendingWorkspaceConfirmation {
            action_kind: "mcp_upgrade".into(),
            target_id: "prov-1".into(),
            title: "Upgrade MCP".into(),
            detail: "Confirm upgrade".into(),
            payload_json: "{}".into(),
            intent_id: "i-1".into(),
            captured_session_epoch: 1,
            captured_request_generation: 2,
            summary_rows: vec![("Provider".into(), "prov-1".into())],
            intent: Some(WorkspaceOperationIntent::McpRevoke {
                provider_id: "prov-1".into(),
                record_version: 2,
                reason: Some("test".into()),
            }),
            payload_sha256: "abc".into(),
        });

        let prev_req_gen = ws.active_request_generation;
        let prev_disc_gen = ws.mcp_discovery_generation;

        ws.purge_for_session_change();

        assert!(ws.skill_history_by_installation.is_empty());
        assert!(ws.staged_releases_by_id.is_empty());
        assert!(ws.skill_update_picker_installation_id.is_none());
        assert!(ws.mcp_discovery_by_provider.is_empty());
        assert!(ws.mcp_adhoc_discovery.is_none());
        assert!(ws.mcp_upgrade_draft.is_none());
        assert!(ws.pending_confirmation.is_none());
        assert_eq!(ws.active_request_generation, prev_req_gen + 1);
        assert_eq!(ws.mcp_discovery_generation, prev_disc_gen + 1);
    }

    #[test]
    fn purge_clears_account_admin_users_and_system_update_state() {
        let mut ws = ProductWorkspaceState::default();
        ws.account.is_admin = true;
        ws.account.username = "admin".to_owned();
        ws.account.sessions.push(AccountSessionSummary {
            session_id: "s1".to_owned(),
            created_at: "2026-01-01".to_owned(),
            expires_at: "2026-01-02".to_owned(),
            current: true,
        });
        ws.admin_users.last_temp_username = Some("bob".to_owned());
        ws.admin_users.last_temp_password = Some("SecretTemp123!".to_owned());
        ws.admin_users.users.push(AdminUserEntry {
            user_id: "u1".to_owned(),
            workspace_id: "w1".to_owned(),
            role_code: "admin".to_owned(),
            username: "admin".to_owned(),
            display_name: "Admin".to_owned(),
            has_password: true,
            must_change_password: false,
            disabled: false,
            is_self: true,
            created_at: "2026-01-01".to_owned(),
        });
        ws.system_update.host_ready = true;
        ws.system_update.backup_file = "bak.sql.gz".to_owned();
        ws.local_embedding_models.loaded = true;
        ws.local_embedding_models.can_manage = true;
        ws.local_embedding_models.active_model_id = Some("harrier-oss-v1-0.6b-int8".to_owned());
        ws.local_embedding_models.feedback = Some("ok".to_owned());
        ws.local_embedding_models.poll_generation = 7;
        ws.purge();
        assert!(!ws.account.is_admin);
        assert!(ws.account.sessions.is_empty());
        assert!(ws.admin_users.last_temp_password.is_none());
        assert!(ws.admin_users.users.is_empty());
        assert!(!ws.system_update.host_ready);
        assert!(ws.system_update.backup_file.is_empty());
        assert!(!ws.local_embedding_models.loaded);
        assert!(!ws.local_embedding_models.can_manage);
        assert!(ws.local_embedding_models.active_model_id.is_none());
        assert!(ws.local_embedding_models.feedback.is_none());
        assert_eq!(ws.local_embedding_models.poll_generation, 0);
    }

    #[test]
    fn product_workspace_purge_clears_r12_artifact_state() {
        let mut ws = ProductWorkspaceState {
            selected_artifact_id: Some("art-2".into()),
            selected_artifact_preview: Some(ArtifactPreviewSnapshot {
                artifact_id: "art-2".into(),
                title: "deck.pptx".into(),
                format: "pptx".into(),
                mime_type:
                    "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                        .into(),
                preview_kind: "structured_summary".into(),
                content: "{}".into(),
                download_url: Some("/v1/artifacts/generated/art-2/download".into()),
                version: 2,
                sha256: "a".repeat(64),
            }),
            ..ProductWorkspaceState::default()
        };
        ws.artifact_versions.push(ArtifactVersionItem {
            artifact_id: "art-1".into(),
            version: 1,
            parent_artifact_id: None,
            file_name: "deck.pptx".into(),
            sha256: "b".repeat(64),
            byte_size: 2048,
            status: "ready".into(),
            summary: "v1".into(),
            created_at: "2026-12-12T00:00:00Z".into(),
            is_active: false,
        });
        ws.selected_artifact_repair_state = Some(ArtifactRepairStateSnapshot {
            status: "repaired".into(),
            rounds_attempted: 1,
            repaired: true,
            rolled_back: false,
            original_defect_count: 2,
            final_defect_count: 0,
            defects_fixed: 2,
            rejected_count: 0,
            passed: true,
            defects: vec![],
        });
        ws.selected_artifact_comparison = Some(ArtifactComparisonSnapshot {
            base_artifact_id: "art-1".into(),
            base_version: 1,
            other_artifact_id: "art-2".into(),
            other_version: 2,
            same_version_group: true,
            sha256_changed: true,
            byte_size_delta: 512,
            title_changed: true,
            base_title: "Old".into(),
            other_title: "New".into(),
            added_elements: vec!["slide:3".into()],
            changed_elements: vec!["slide:1".into()],
            removed_elements: vec![],
            base_passed: true,
            other_passed: true,
            defect_count_delta: 0,
        });
        ws.artifact_compare_other_id = Some("art-1".into());
        ws.artifact_job_progress = Some(ArtifactJobProgress {
            job_id: Some("job-9".into()),
            operation: "revise".into(),
            status: "running".into(),
            progress_label: "Revising...".into(),
            cancellable: true,
        });
        ws.artifact_error_detail = Some(ArtifactErrorDetail {
            code: "REVISION_NO_EFFECTIVE_CHANGE".into(),
            message: "no change".into(),
            retryable: false,
            fields: vec![],
        });
        ws.last_revision_plan_summary = Some("slide:1".into());

        ws.purge_for_session_change();

        assert!(ws.selected_artifact_id.is_none());
        assert!(ws.selected_artifact_preview.is_none());
        assert!(ws.artifact_versions.is_empty());
        assert!(ws.selected_artifact_repair_state.is_none());
        assert!(ws.selected_artifact_comparison.is_none());
        assert!(ws.artifact_compare_other_id.is_none());
        assert!(ws.artifact_job_progress.is_none());
        assert!(ws.artifact_error_detail.is_none());
        assert!(ws.last_revision_plan_summary.is_none());
    }
}
