use crate::expr::{
    ExprAst, ExprError, MAX_COLLECTION_ITEMS, MAX_EXPR_OPS_PER_RENDER, is_safe_expr_ref_path,
    parse_expr_value,
};
use crate::json_scanner::parse_strict_json_object_bytes;
use crate::semver::{parse_semver, parse_version_req};
use crate::types::{
    ActionKind, CATALOG_ID, CanonicalUiSurfaceV1, ComponentKind, MAX_ACTIONS, MAX_CHART_POINTS,
    MAX_CHILDREN_PER_NODE, MAX_DATA_MODEL_BYTES_UTF8, MAX_DEPTH, MAX_NODES, MAX_STRING_BYTES_UTF8,
    MAX_TABLE_ROWS, RejectCode, SCHEMA_VERSION, ValidationResult,
};
use crate::validator::{
    contains_external_url, has_unsafe_control_char, is_safe_binding_path, is_valid_artifact_ref,
    is_valid_identifier, scan_map_recursive, validate_surface_map,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

pub type SurfaceV1 = CanonicalUiSurfaceV1;

pub const SCHEMA_VERSION_V1: i64 = SCHEMA_VERSION;
pub const SCHEMA_VERSION_V2: i64 = 2;

pub const CATALOG_ID_V1: &str = CATALOG_ID;
pub const CATALOG_ID_V2: &str = "aiagent.rich.v2";

/// Authoritative ADR-044 budgets & ceilings.
pub const MAX_NODES_V2: usize = MAX_NODES;
pub const MAX_EXPANDED_NODES_PER_SURFACE: usize = 512;
pub const MAX_GLOBAL_EXPANDED_NODES: usize = 2048;
pub const MAX_EXPRS_PER_SURFACE: usize = 128;
pub const MAX_ACTIVE_EXTENSIONS_SOFT: usize = 24;
pub const MAX_ACTIVE_EXTENSIONS_HARD: usize = 50;
pub const MAX_EVENT_HOPS: usize = 3;
pub const MAX_CHAIN_EVENTS: usize = 16;
pub const MAX_EVENT_SUBSCRIPTIONS_PER_EXT: usize = 16;
pub const MAX_EVENT_SUBSCRIPTIONS_GLOBAL: usize = 128;
pub const MAX_KV_STORAGE_BYTES_PER_EXT: usize = 65_536;
pub const MAX_KV_KEYS_PER_EXT: usize = 32;
pub const MAX_KV_VALUE_BYTES: usize = 16_384;
pub const MAX_CONTRIBUTIONS_PER_MANIFEST: usize = 32;
pub const MAX_SURFACES_PER_MANIFEST: usize = 16;

pub const RESERVED_PREFIXES: &[&str] = &[
    "protected.",
    "trusted_shell.",
    "builtin.",
    "core.",
    "host.",
    "system.",
    "aiagent.",
];

pub const CANONICAL_CAPABILITIES_V2: &[&str] = &[
    "context.usage.read",
    "context.compact.run",
    "chat.context.compact",
    "usage.summary.read",
    "billing.cost.read",
    "chat.message.translate",
    "chat.messages.send",
    "chat.composer.send",
    "storage.kv.get",
    "storage.kv.set",
    "agent.task.read",
    "agent.tasks.read",
    "agent.task.create",
    "ui.navigation.open",
    "ui.composer.insert",
    "chat.composer.insert",
];

const ALLOWED_PLATFORMS: &[&str] = &[
    "desktop",
    "desktop_egui",
    "web",
    "web_wasm_dom",
    "android",
    "ios",
    "macos",
    "windows",
    "linux",
];

pub fn has_reserved_prefix(id: &str) -> bool {
    let lower = id.to_ascii_lowercase();
    RESERVED_PREFIXES.iter().any(|p| lower.starts_with(p))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ComponentKindV2 {
    // 19 v1 components
    Text,
    RichText,
    Column,
    Row,
    Grid,
    Divider,
    Card,
    Image,
    Badge,
    Progress,
    Table,
    Chart,
    Button,
    Toggle,
    Select,
    TextInput,
    Form,
    Tabs,
    Error,
    // 10 v2 components
    Metric,
    Callout,
    KeyValue,
    Accordion,
    List,
    Slider,
    NumberInput,
    DateTimeInput,
    ChoiceGroup,
    CodeBlock,
}

impl From<ComponentKind> for ComponentKindV2 {
    fn from(kind: ComponentKind) -> Self {
        match kind {
            ComponentKind::Text => Self::Text,
            ComponentKind::RichText => Self::RichText,
            ComponentKind::Column => Self::Column,
            ComponentKind::Row => Self::Row,
            ComponentKind::Grid => Self::Grid,
            ComponentKind::Divider => Self::Divider,
            ComponentKind::Card => Self::Card,
            ComponentKind::Image => Self::Image,
            ComponentKind::Badge => Self::Badge,
            ComponentKind::Progress => Self::Progress,
            ComponentKind::Table => Self::Table,
            ComponentKind::Chart => Self::Chart,
            ComponentKind::Button => Self::Button,
            ComponentKind::Toggle => Self::Toggle,
            ComponentKind::Select => Self::Select,
            ComponentKind::TextInput => Self::TextInput,
            ComponentKind::Form => Self::Form,
            ComponentKind::Tabs => Self::Tabs,
            ComponentKind::Error => Self::Error,
        }
    }
}

impl ComponentKindV2 {
    pub const ALL: [ComponentKindV2; 29] = [
        Self::Text,
        Self::RichText,
        Self::Column,
        Self::Row,
        Self::Grid,
        Self::Divider,
        Self::Card,
        Self::Image,
        Self::Badge,
        Self::Progress,
        Self::Table,
        Self::Chart,
        Self::Button,
        Self::Toggle,
        Self::Select,
        Self::TextInput,
        Self::Form,
        Self::Tabs,
        Self::Error,
        Self::Metric,
        Self::Callout,
        Self::KeyValue,
        Self::Accordion,
        Self::List,
        Self::Slider,
        Self::NumberInput,
        Self::DateTimeInput,
        Self::ChoiceGroup,
        Self::CodeBlock,
    ];

    pub fn from_kind_str(s: &str) -> Option<Self> {
        match s {
            "Text" => Some(Self::Text),
            "RichText" => Some(Self::RichText),
            "Column" => Some(Self::Column),
            "Row" => Some(Self::Row),
            "Grid" => Some(Self::Grid),
            "Divider" => Some(Self::Divider),
            "Card" => Some(Self::Card),
            "Image" => Some(Self::Image),
            "Badge" => Some(Self::Badge),
            "Progress" => Some(Self::Progress),
            "Table" => Some(Self::Table),
            "Chart" => Some(Self::Chart),
            "Button" => Some(Self::Button),
            "Toggle" => Some(Self::Toggle),
            "Select" => Some(Self::Select),
            "TextInput" => Some(Self::TextInput),
            "Form" => Some(Self::Form),
            "Tabs" => Some(Self::Tabs),
            "Error" => Some(Self::Error),
            "Metric" => Some(Self::Metric),
            "Callout" => Some(Self::Callout),
            "KeyValue" => Some(Self::KeyValue),
            "Accordion" => Some(Self::Accordion),
            "List" => Some(Self::List),
            "Slider" => Some(Self::Slider),
            "NumberInput" => Some(Self::NumberInput),
            "DateTimeInput" => Some(Self::DateTimeInput),
            "ChoiceGroup" => Some(Self::ChoiceGroup),
            "CodeBlock" => Some(Self::CodeBlock),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "Text",
            Self::RichText => "RichText",
            Self::Column => "Column",
            Self::Row => "Row",
            Self::Grid => "Grid",
            Self::Divider => "Divider",
            Self::Card => "Card",
            Self::Image => "Image",
            Self::Badge => "Badge",
            Self::Progress => "Progress",
            Self::Table => "Table",
            Self::Chart => "Chart",
            Self::Button => "Button",
            Self::Toggle => "Toggle",
            Self::Select => "Select",
            Self::TextInput => "TextInput",
            Self::Form => "Form",
            Self::Tabs => "Tabs",
            Self::Error => "Error",
            Self::Metric => "Metric",
            Self::Callout => "Callout",
            Self::KeyValue => "KeyValue",
            Self::Accordion => "Accordion",
            Self::List => "List",
            Self::Slider => "Slider",
            Self::NumberInput => "NumberInput",
            Self::DateTimeInput => "DateTimeInput",
            Self::ChoiceGroup => "ChoiceGroup",
            Self::CodeBlock => "CodeBlock",
        }
    }

    pub fn is_v1(self) -> bool {
        matches!(
            self,
            Self::Text
                | Self::RichText
                | Self::Column
                | Self::Row
                | Self::Grid
                | Self::Divider
                | Self::Card
                | Self::Image
                | Self::Badge
                | Self::Progress
                | Self::Table
                | Self::Chart
                | Self::Button
                | Self::Toggle
                | Self::Select
                | Self::TextInput
                | Self::Form
                | Self::Tabs
                | Self::Error
        )
    }

    pub fn allows_children(self) -> bool {
        matches!(
            self,
            Self::Column
                | Self::Row
                | Self::Grid
                | Self::Card
                | Self::Form
                | Self::Tabs
                | Self::Accordion
                | Self::List
                | Self::Callout
        )
    }

    pub fn requires_props(self) -> bool {
        !matches!(self, Self::Column | Self::Row | Self::Divider | Self::Card)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionKindV2 {
    LocalSelect,
    LocalToggle,
    LocalSetState,
    ReadProjection,
    SubmitForm,
    ProposeToolIntent,
    InvokeCapability,
    EmitEvent,
    Navigate,
}

impl From<ActionKind> for ActionKindV2 {
    fn from(kind: ActionKind) -> Self {
        match kind {
            ActionKind::LocalSelect => Self::LocalSelect,
            ActionKind::LocalToggle => Self::LocalToggle,
            ActionKind::ReadProjection => Self::ReadProjection,
            ActionKind::SubmitForm => Self::SubmitForm,
            ActionKind::ProposeToolIntent => Self::ProposeToolIntent,
        }
    }
}

impl ActionKindV2 {
    pub fn from_kind_str(s: &str) -> Option<Self> {
        match s {
            "LocalSelect" => Some(Self::LocalSelect),
            "LocalToggle" => Some(Self::LocalToggle),
            "LocalSetState" => Some(Self::LocalSetState),
            "ReadProjection" => Some(Self::ReadProjection),
            "SubmitForm" => Some(Self::SubmitForm),
            "ProposeToolIntent" => Some(Self::ProposeToolIntent),
            "InvokeCapability" => Some(Self::InvokeCapability),
            "EmitEvent" => Some(Self::EmitEvent),
            "Navigate" => Some(Self::Navigate),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalSelect => "LocalSelect",
            Self::LocalToggle => "LocalToggle",
            Self::LocalSetState => "LocalSetState",
            Self::ReadProjection => "ReadProjection",
            Self::SubmitForm => "SubmitForm",
            Self::ProposeToolIntent => "ProposeToolIntent",
            Self::InvokeCapability => "InvokeCapability",
            Self::EmitEvent => "EmitEvent",
            Self::Navigate => "Navigate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotKind {
    Shared,
    Exclusive,
    Protected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SlotId {
    #[serde(rename = "navigation.items")]
    NavigationItems,
    #[serde(rename = "chat.header.actions")]
    ChatHeaderActions,
    #[serde(rename = "chat.header.widgets")]
    ChatHeaderWidgets,
    #[serde(rename = "chat.message.actions")]
    ChatMessageActions,
    #[serde(rename = "chat.message.footer")]
    ChatMessageFooter,
    #[serde(rename = "composer.actions")]
    ComposerActions,
    #[serde(rename = "composer.shortcuts")]
    ComposerShortcuts,
    #[serde(rename = "workspace.panels")]
    WorkspacePanels,
    #[serde(rename = "workspace.dashboard")]
    WorkspaceDashboard,
    #[serde(rename = "home.widgets")]
    HomeWidgets,
    #[serde(rename = "home.layout")]
    HomeLayout,
    #[serde(rename = "settings.sections")]
    SettingsSections,
    #[serde(rename = "mobile.bottom_navigation")]
    MobileBottomNavigation,
    #[serde(rename = "app.routes")]
    AppRoutes,
    #[serde(rename = "command.palette")]
    CommandPalette,
    #[serde(rename = "notifications.items")]
    NotificationsItems,
}

impl SlotId {
    pub const ALL: [SlotId; 16] = [
        Self::NavigationItems,
        Self::ChatHeaderActions,
        Self::ChatHeaderWidgets,
        Self::ChatMessageActions,
        Self::ChatMessageFooter,
        Self::ComposerActions,
        Self::ComposerShortcuts,
        Self::WorkspacePanels,
        Self::WorkspaceDashboard,
        Self::HomeWidgets,
        Self::HomeLayout,
        Self::SettingsSections,
        Self::MobileBottomNavigation,
        Self::AppRoutes,
        Self::CommandPalette,
        Self::NotificationsItems,
    ];

    pub fn from_slot_str(s: &str) -> Option<Self> {
        match s {
            "navigation.items" => Some(Self::NavigationItems),
            "chat.header.actions" => Some(Self::ChatHeaderActions),
            "chat.header.widgets" => Some(Self::ChatHeaderWidgets),
            "chat.message.actions" => Some(Self::ChatMessageActions),
            "chat.message.footer" => Some(Self::ChatMessageFooter),
            "composer.actions" => Some(Self::ComposerActions),
            "composer.shortcuts" => Some(Self::ComposerShortcuts),
            "workspace.panels" => Some(Self::WorkspacePanels),
            "workspace.dashboard" => Some(Self::WorkspaceDashboard),
            "home.widgets" => Some(Self::HomeWidgets),
            "home.layout" => Some(Self::HomeLayout),
            "settings.sections" => Some(Self::SettingsSections),
            "mobile.bottom_navigation" => Some(Self::MobileBottomNavigation),
            "app.routes" => Some(Self::AppRoutes),
            "command.palette" => Some(Self::CommandPalette),
            "notifications.items" => Some(Self::NotificationsItems),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NavigationItems => "navigation.items",
            Self::ChatHeaderActions => "chat.header.actions",
            Self::ChatHeaderWidgets => "chat.header.widgets",
            Self::ChatMessageActions => "chat.message.actions",
            Self::ChatMessageFooter => "chat.message.footer",
            Self::ComposerActions => "composer.actions",
            Self::ComposerShortcuts => "composer.shortcuts",
            Self::WorkspacePanels => "workspace.panels",
            Self::WorkspaceDashboard => "workspace.dashboard",
            Self::HomeWidgets => "home.widgets",
            Self::HomeLayout => "home.layout",
            Self::SettingsSections => "settings.sections",
            Self::MobileBottomNavigation => "mobile.bottom_navigation",
            Self::AppRoutes => "app.routes",
            Self::CommandPalette => "command.palette",
            Self::NotificationsItems => "notifications.items",
        }
    }

    pub fn kind(self) -> SlotKind {
        match self {
            Self::HomeLayout | Self::WorkspaceDashboard => SlotKind::Exclusive,
            _ => SlotKind::Shared,
        }
    }
}

/// Canonical built-in section key for the General / System Status Settings tab.
pub const SETTINGS_SECTION_GENERAL: &str = "general";
/// Canonical built-in section key for the AI Connections Settings tab (v0.4).
pub const SETTINGS_SECTION_AI_CONNECTIONS: &str = "ai-connections";
/// Canonical built-in section key for the AI Models Settings tab (v0.4).
pub const SETTINGS_SECTION_AI_MODELS: &str = "ai-models";
/// Canonical built-in section key for the Privacy & Data Lifecycle Settings tab (`R16-08`).
pub const SETTINGS_SECTION_PRIVACY: &str = "privacy";
/// Canonical built-in section key for self-service Account settings.
pub const SETTINGS_SECTION_ACCOUNT: &str = "account";
/// Canonical built-in section key for Admin User Management settings.
pub const SETTINGS_SECTION_USERS: &str = "users";

/// Built-in sections rendered inside the unified Rust client Settings screen
/// (hosted alongside `SlotId::SettingsSections` extension contributions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SettingsSectionId {
    #[default]
    General,
    Account,
    Users,
    AiConnections,
    AiModels,
    Privacy,
}

impl SettingsSectionId {
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::General,
            Self::Account,
            Self::Users,
            Self::AiConnections,
            Self::AiModels,
            Self::Privacy,
        ]
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "general" | "status" | "system" => Some(Self::General),
            "account" | "profile" | "password" => Some(Self::Account),
            "users" | "user-management" | "members" => Some(Self::Users),
            "ai-connections" | "ai_connections" | "ai" | "connections" => Some(Self::AiConnections),
            "ai-models" | "ai_models" | "models" => Some(Self::AiModels),
            "privacy" | "dsar" | "erasure" | "retention" => Some(Self::Privacy),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::General => SETTINGS_SECTION_GENERAL,
            Self::Account => SETTINGS_SECTION_ACCOUNT,
            Self::Users => SETTINGS_SECTION_USERS,
            Self::AiConnections => SETTINGS_SECTION_AI_CONNECTIONS,
            Self::AiModels => SETTINGS_SECTION_AI_MODELS,
            Self::Privacy => SETTINGS_SECTION_PRIVACY,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::General => "一般・システム状態",
            Self::Account => "アカウント",
            Self::Users => "ユーザー管理",
            Self::AiConnections => "AI接続",
            Self::AiModels => "モデル",
            Self::Privacy => "プライバシー・データ管理",
        }
    }
}

impl std::str::FromStr for SettingsSectionId {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or("unknown settings section id")
    }
}

/// Classifies a slot identifier string. Protected/reserved prefixes fail closed as
/// `SPOOFED_PROTECTED_CONTROL`; unknown slots fail closed as `INVALID_SURFACE_META`.
pub fn classify_slot_id(slot: &str) -> Result<(SlotId, SlotKind), RejectCode> {
    if has_reserved_prefix(slot) {
        return Err(RejectCode::SPOOFED_PROTECTED_CONTROL);
    }
    let id = SlotId::from_slot_str(slot).ok_or(RejectCode::INVALID_SURFACE_META)?;
    Ok((id, id.kind()))
}

/// Validates a canonical 3-segment `CapabilityContractV2` ID (`<domain>.<resource>.<action>`).
/// Strictly rejects `invoke_tool`, reserved/protected namespaces, and non-allowlisted capabilities.
pub fn is_valid_capability_id_v2(cap: &str) -> bool {
    let lower = cap.to_ascii_lowercase();
    if lower.contains("invoke_tool") || lower.contains("invoketool") {
        return false;
    }
    if has_reserved_prefix(cap) {
        return false;
    }
    let parts: Vec<&str> = cap.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    if CANONICAL_CAPABILITIES_V2.contains(&cap) {
        return true;
    }
    // Allow 3-segment `ui.slot.<slot_slug>` mount permissions (non-protected).
    if parts[0] == "ui" && parts[1] == "slot" {
        let slug = parts[2];
        if slug.is_empty() || slug.len() > 64 {
            return false;
        }
        let slug_lower = slug.to_ascii_lowercase();
        if slug_lower.starts_with("protected") || slug_lower.starts_with("trusted_shell") {
            return false;
        }
        return slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepeatSpecV2 {
    pub binding: String,
    pub item_var: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiNodeV2 {
    pub id: String,
    pub kind: ComponentKindV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub children: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub props: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ExprAst>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat: Option<RepeatSpecV2>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiActionV2 {
    pub id: String,
    pub kind: ActionKindV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_confirmation: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defaults: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_template: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ExprAst>,
}

/// Permitted read-only action execution context shared across Desktop, Web, Android, and iOS.
/// Strictly excludes credentials, tokens, host internals, and other extensions' state.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionExecutionContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub composer_text: Option<String>,
    #[serde(default)]
    pub form_inputs: BTreeMap<String, Value>,
    #[serde(default)]
    pub extension_local_state: BTreeMap<String, Value>,
}

/// Deterministic per-message scope key isolating extension state and results by
/// `(session_epoch, chat_id, message_id)` so multiple messages never cross-talk and
/// session switches or recycled virtual-scroll rows never surface stale state.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageExtensionScopeKey {
    pub session_epoch: u64,
    pub chat_id: String,
    pub message_id: String,
}

impl MessageExtensionScopeKey {
    pub fn new(
        session_epoch: u64,
        chat_id: impl Into<String>,
        message_id: impl Into<String>,
    ) -> Self {
        Self {
            session_epoch,
            chat_id: chat_id.into(),
            message_id: message_id.into(),
        }
    }

    pub fn canonical_id(&self) -> String {
        format!(
            "{}:{}:{}",
            self.session_epoch, self.chat_id, self.message_id
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SurfaceV2 {
    pub schema_version: i64,
    pub catalog: String,
    pub surface_id: String,
    pub revision: i64,
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub fallback_text: String,
    pub nodes: Vec<UiNodeV2>,
    pub actions: Vec<UiActionV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_model: Option<Map<String, Value>>,
}

/// Lossless adapter upgrading a validated UI IR v1 surface (`schemaVersion: 1`) into `SurfaceV2`.
pub fn upgrade_v1_to_v2(surface: &SurfaceV1) -> SurfaceV2 {
    SurfaceV2 {
        schema_version: SCHEMA_VERSION_V2,
        catalog: CATALOG_ID_V2.to_string(),
        surface_id: surface.surface_id.clone(),
        revision: surface.revision,
        root: surface.root.clone(),
        title: surface.title.clone(),
        fallback_text: surface.fallback_text.clone(),
        nodes: surface
            .nodes
            .iter()
            .map(|n| UiNodeV2 {
                id: n.id.clone(),
                kind: ComponentKindV2::from(n.kind),
                children: n.children.clone(),
                props: n.props.clone(),
                when: None,
                repeat: None,
            })
            .collect(),
        actions: surface
            .actions
            .iter()
            .map(|a| UiActionV2 {
                id: a.id.clone(),
                kind: ActionKindV2::from(a.kind),
                label: a.label.clone(),
                target: a.target.clone(),
                capability: None,
                tool_key: a.tool_key.clone(),
                requires_confirmation: a.requires_confirmation,
                defaults: a.defaults.clone(),
                payload_template: None,
                when: None,
            })
            .collect(),
        data_model: surface.data_model.clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContributionV2 {
    pub id: String,
    pub slot: SlotId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<ExprAst>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestEventsV2 {
    #[serde(default)]
    pub publishes: Vec<String>,
    #[serde(default)]
    pub subscribes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceBudgetV2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_nodes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_expanded_nodes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_expr_ops: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_storage_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FallbackSpecV2 {
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvenanceV2 {
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestV2 {
    pub schema_version: i64,
    pub extension_id: String,
    pub publisher: String,
    pub version: String,
    pub tier: u8,
    pub catalog_id: String,
    pub platforms: Vec<String>,
    pub contributions: Vec<ContributionV2>,
    pub surfaces: Vec<SurfaceV2>,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub dependencies: BTreeMap<String, String>,
    #[serde(default)]
    pub optional_dependencies: BTreeMap<String, String>,
    #[serde(default)]
    pub conflicts: Vec<String>,
    #[serde(default)]
    pub events: ManifestEventsV2,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_schema: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_budget: Option<ResourceBudgetV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<FallbackSpecV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ProvenanceV2>,
}

// ---------- Validation internals ----------

#[derive(Debug, Clone)]
struct V2Reject {
    code: RejectCode,
    message: String,
}

impl V2Reject {
    fn new(code: RejectCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn from_expr(err: ExprError) -> Self {
        let code = match err {
            ExprError::UnsafeRefPath(_) => RejectCode::UNSAFE_BINDING_PATH,
            ExprError::UnsafeControlChar => RejectCode::UNSAFE_CONTROL_CHAR,
            ExprError::StringTooLarge { .. } => RejectCode::STRING_TOO_LARGE,
            ExprError::NonFiniteNumber => RejectCode::NON_FINITE_NUMBER,
            _ => RejectCode::INVALID_PROPS,
        };
        Self::new(code, err.to_string())
    }
}

const FORBIDDEN_AUTHORITY_KEYS: &[&str] = &[
    "tenantId",
    "userId",
    "ownerUserId",
    "workspaceId",
    "approved",
    "approvalGrant",
];

const SPOOFED_ACTION_KINDS_V2: &[&str] = &[
    "ApproveToolIntent",
    "RejectToolIntent",
    "DisableEmergencyStop",
    "EmergencyStop",
    "BypassApproval",
    "GrantApproval",
    "OverrideAuth",
    "InvokeTool",
    "invoke_tool",
];

const SPOOFED_PROP_KEYS_V2: &[&str] = &[
    "layer",
    "zIndex",
    "overlay",
    "trustedOverlay",
    "trusted_overlay",
    "hideStop",
    "hideApproval",
    "bypassApproval",
    "disableStop",
];

const PASSWORD_OR_SECRET_PROP_KEYS: &[&str] = &[
    "password",
    "secret",
    "obscure",
    "mask",
    "sensitive",
    "inputType",
    "type",
    "autocomplete",
];

const URL_BEARING_PROP_KEYS: &[&str] = &["artifactRef", "href", "src", "url", "link"];

const SURFACE_V2_TOP_KEYS: &[&str] = &[
    "schemaVersion",
    "catalog",
    "surfaceId",
    "revision",
    "root",
    "title",
    "fallbackText",
    "nodes",
    "actions",
    "dataModel",
    "localState",
    "settingsSchema",
];

const NODE_V2_KEYS: &[&str] = &[
    "id", "kind", "children", "props", "when", "visible", "repeat",
];
const REPEAT_KEYS: &[&str] = &["binding", "itemVar", "maxItems", "source", "key"];
const ACTION_V2_KEYS: &[&str] = &[
    "id",
    "kind",
    "label",
    "target",
    "path",
    "capability",
    "toolKey",
    "requiresConfirmation",
    "defaults",
    "payloadTemplate",
    "when",
];

const MANIFEST_V2_TOP_KEYS: &[&str] = &[
    "schemaVersion",
    "extensionId",
    "publisher",
    "name",
    "displayName",
    "version",
    "minHostVersion",
    "kind",
    "tier",
    "catalogId",
    "platforms",
    "contributions",
    "contributes",
    "surfaces",
    "capabilities",
    "permissions",
    "dependencies",
    "optionalDependencies",
    "conflicts",
    "events",
    "settingsSchema",
    "resourceBudget",
    "fallback",
    "integrity",
    "artifactSha256",
    "license",
    "provenance",
];

const CONTRIBUTION_V2_KEYS: &[&str] = &[
    "id",
    "slot",
    "surfaceId",
    "priority",
    "when",
    "shortcut",
    "route",
    "command",
];

const EVENTS_V2_KEYS: &[&str] = &["publishes", "subscribes"];
const RESOURCE_BUDGET_V2_KEYS: &[&str] = &[
    "maxNodes",
    "maxExpandedNodes",
    "maxExprOps",
    "maxStorageBytes",
];
const FALLBACK_V2_KEYS: &[&str] = &["mode", "message"];
const PROVENANCE_V2_KEYS: &[&str] = &["source", "displayName", "repository", "signedBy"];

const SPACING_VALUES: &[&str] = &["none", "xs", "sm", "md", "lg"];
const ALIGN_VALUES: &[&str] = &["start", "center", "end", "stretch"];
const JUSTIFY_VALUES: &[&str] = &["start", "center", "end", "between"];
const TEXT_ALIGN_VALUES: &[&str] = &["start", "center", "end"];
const TEXT_VARIANTS: &[&str] = &["body", "heading", "subheading", "caption", "code", "muted"];
const CARD_VARIANTS: &[&str] = &["default", "elevated", "outlined"];
const IMAGE_FITS: &[&str] = &["contain", "cover", "scale-down"];
const TONE_VALUES: &[&str] = &[
    "neutral", "info", "success", "warning", "danger", "positive", "negative",
];
const BUTTON_VARIANTS: &[&str] = &["primary", "secondary", "ghost"];
const DIVIDER_ORIENTATIONS: &[&str] = &["horizontal", "vertical"];
const CHART_TYPES: &[&str] = &["line", "bar"];
const KEY_VALUE_LAYOUTS: &[&str] = &[
    "stacked",
    "inline",
    "grid",
    "horizontal",
    "vertical",
    "two-column",
];
const DATETIME_MODES: &[&str] = &["date", "time", "datetime"];
const FALLBACK_MODES: &[&str] = &["hide", "message", "standard_ui"];

const DANGEROUS_HTML_TAGS: &[&str] = &[
    "script", "img", "svg", "iframe", "object", "embed", "style", "link", "meta", "form", "input",
    "textarea", "select", "button", "body", "html", "head", "base", "frame", "frameset", "video",
    "audio", "source", "marquee",
];

fn allowed_props_for_kind_v2(kind: ComponentKindV2) -> &'static [&'static str] {
    match kind {
        ComponentKindV2::Text => &["text", "binding", "expr", "variant", "align", "truncate"],
        ComponentKindV2::RichText => &["markdown", "binding", "expr", "maxPreviewChars"],
        ComponentKindV2::Column => &["gap", "align", "padding"],
        ComponentKindV2::Row => &["gap", "align", "justify", "wrap", "padding"],
        ComponentKindV2::Grid => &["columns", "gap", "padding"],
        ComponentKindV2::Divider => &["orientation", "label"],
        ComponentKindV2::Card => &["title", "subtitle", "variant", "padding"],
        ComponentKindV2::Image => &["artifactRef", "alt", "widthPx", "heightPx", "fit"],
        ComponentKindV2::Badge => &["label", "binding", "expr", "tone"],
        ComponentKindV2::Progress => &["value", "max", "binding", "expr", "label", "indeterminate"],
        ComponentKindV2::Table => &["columns", "rows", "binding", "pageSize", "caption"],
        ComponentKindV2::Chart => &[
            "chartType",
            "title",
            "xLabel",
            "yLabel",
            "series",
            "binding",
        ],
        ComponentKindV2::Button => &["label", "actionId", "variant", "disabled"],
        ComponentKindV2::Toggle => &[
            "label", "checked", "binding", "bind", "actionId", "disabled",
        ],
        ComponentKindV2::Select => &[
            "label", "options", "value", "binding", "bind", "actionId", "disabled",
        ],
        ComponentKindV2::TextInput => &[
            "label",
            "value",
            "binding",
            "bind",
            "placeholder",
            "multiline",
            "maxLength",
            "actionId",
            "disabled",
        ],
        ComponentKindV2::Form => &["title", "submitLabel", "actionId", "gap"],
        ComponentKindV2::Tabs => &["tabs", "activeTabId", "actionId"],
        ComponentKindV2::Error => &["title", "message", "code", "recoverable"],
        // 10 v2 components
        ComponentKindV2::Metric => &[
            "label",
            "value",
            "unit",
            "delta",
            "deltaTone",
            "binding",
            "expr",
            "caption",
        ],
        ComponentKindV2::Callout => &["title", "message", "tone", "dismissible", "binding", "expr"],
        ComponentKindV2::KeyValue => &["items", "binding", "layout", "dividers", "caption"],
        ComponentKindV2::Accordion => &["sections", "allowMultiple", "defaultOpenIds", "actionId"],
        ComponentKindV2::List => &[
            "items",
            "binding",
            "emptyText",
            "dense",
            "gap",
            "dividers",
            "maxItems",
            "maxVisibleItems",
        ],
        ComponentKindV2::Slider => &[
            "label", "value", "min", "max", "step", "unit", "binding", "bind", "actionId",
            "disabled",
        ],
        ComponentKindV2::NumberInput => &[
            "label",
            "value",
            "min",
            "max",
            "step",
            "unit",
            "placeholder",
            "binding",
            "bind",
            "actionId",
            "disabled",
        ],
        ComponentKindV2::DateTimeInput => &[
            "label", "value", "mode", "min", "max", "binding", "bind", "actionId", "disabled",
        ],
        ComponentKindV2::ChoiceGroup => &[
            "label",
            "options",
            "value",
            "multiple",
            "mode",
            "orientation",
            "binding",
            "bind",
            "actionId",
            "disabled",
        ],
        ComponentKindV2::CodeBlock => &[
            "code", "language", "title", "copyable", "maxLines", "binding",
        ],
    }
}

fn has_html_dangerous_tag(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'/' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
            }
            let word_start = j;
            while j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
                j += 1;
            }
            let boundary_ok =
                j >= bytes.len() || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
            if j > word_start && boundary_ok {
                let tag = &s[word_start..j];
                if DANGEROUS_HTML_TAGS
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case(tag))
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn has_html_generic_tag(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'/' {
                j += 1;
            }
            if j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b':' || bytes[j] == b'-')
                {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'>' {
                    return true;
                }
                if j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    while j < bytes.len() && bytes[j] != b'>' {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'>' {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn has_html_event_handler(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 4 < bytes.len() {
        let prev_word = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_word
            && (bytes[i] == b'o' || bytes[i] == b'O')
            && (bytes[i + 1] == b'n' || bytes[i + 1] == b'N')
        {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() && j - (i + 2) <= 20 {
                j += 1;
            }
            let alpha_len = j - (i + 2);
            if (2..=20).contains(&alpha_len) {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn has_code_or_script_payload(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("javascript:")
        || lower.contains("vbscript:")
        || lower.contains("data:text/html")
        || lower.contains("application/wasm")
        || lower.contains(".wasm")
        || lower.contains("eval(")
        || lower.contains("new function(")
        || lower.contains("url(http")
        || lower.contains("url(data:")
        || lower.contains("url(javascript:")
        || lower.contains("@import")
}

fn has_html_or_code_injection(s: &str) -> bool {
    has_html_dangerous_tag(s)
        || has_html_generic_tag(s)
        || has_html_event_handler(s)
        || has_code_or_script_payload(s)
}

fn has_password_or_secret_prompt(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("passphrase")
        || lower.contains("secret key")
        || lower.contains("api key")
        || lower.contains("private key")
}

fn is_dynamic_expr_or_ref_value(v: &Value) -> bool {
    match v {
        Value::Object(map) => {
            map.contains_key("$expr")
                || map.contains_key("$ref")
                || map.contains_key("op")
                || map.contains_key("binding")
        }
        Value::String(s) => s.contains("${") || s.contains("{{") || s.starts_with("$ref:"),
        _ => false,
    }
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn as_finite_f64(v: &Value) -> Option<f64> {
    v.as_f64().filter(|f| f.is_finite())
}

fn check_prop_expr_and_count(val: &Value, expr_count: &mut usize) -> Result<ExprAst, V2Reject> {
    *expr_count += 1;
    if *expr_count > MAX_EXPRS_PER_SURFACE {
        return Err(V2Reject::new(
            RejectCode::INVALID_PROPS,
            format!("expression count exceeds MAX_EXPRS_PER_SURFACE ({MAX_EXPRS_PER_SURFACE})"),
        ));
    }
    parse_expr_value(val).map_err(V2Reject::from_expr)
}

fn is_dynamic_expr_or_ref(v: &Value) -> bool {
    v.as_object()
        .is_some_and(|m| m.contains_key("$expr") || m.contains_key("$ref"))
}

fn validate_node_props_v2(
    kind: ComponentKindV2,
    props_val: &Value,
    action_ids: &HashSet<&str>,
    expr_count: &mut usize,
) -> Result<(), V2Reject> {
    let props = props_val
        .as_object()
        .ok_or_else(|| V2Reject::new(RejectCode::INVALID_PROPS, "node.props must be an object"))?;

    // 1. Spoofed protected controls & password/secret inputs check
    for (k, v) in props {
        if SPOOFED_PROP_KEYS_V2.contains(&k.as_str()) {
            return Err(V2Reject::new(
                RejectCode::SPOOFED_PROTECTED_CONTROL,
                format!("forbidden overlay/protected prop: {k}"),
            ));
        }
        if PASSWORD_OR_SECRET_PROP_KEYS.contains(&k.as_str()) {
            return Err(V2Reject::new(
                RejectCode::SPOOFED_PROTECTED_CONTROL,
                format!("password/secret input prop '{k}' is forbidden in extensions"),
            ));
        }
        if k == "style" || k == "dangerouslySetInnerHTML" || k == "innerHTML" || k == "html" {
            return Err(V2Reject::new(
                RejectCode::HTML_INJECTION_FORBIDDEN,
                format!("raw HTML/CSS prop '{k}' is forbidden"),
            ));
        }
        if URL_BEARING_PROP_KEYS.contains(&k.as_str()) {
            if is_dynamic_expr_or_ref_value(v) {
                return Err(V2Reject::new(
                    RejectCode::UNSAFE_RESOURCE_REF,
                    format!("dynamic $expr/$ref is forbidden on URL/asset prop '{k}'"),
                ));
            }
            if kind == ComponentKindV2::Image && k == "artifactRef" {
                match v.as_str() {
                    Some(s) if is_valid_artifact_ref(s) && !has_code_or_script_payload(s) => {}
                    _ => {
                        return Err(V2Reject::new(
                            RejectCode::UNSAFE_RESOURCE_REF,
                            "Image.props.artifactRef must match static artifact:<id>",
                        ));
                    }
                }
            } else {
                return Err(V2Reject::new(
                    RejectCode::UNSAFE_RESOURCE_REF,
                    format!("unsafe/forbidden URL prop: {k}"),
                ));
            }
        }
    }

    // 2. Reject unknown props (fail closed)
    let allowed = allowed_props_for_kind_v2(kind);
    for k in props.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(V2Reject::new(
                RejectCode::UNKNOWN_FIELD,
                format!("unknown prop '{k}' for component kind {}", kind.as_str()),
            ));
        }
    }

    // 3. Binding & Expr validation
    if let Some(b_val) = props.get("binding") {
        match b_val.as_str() {
            Some(b) if is_safe_binding_path(b) && is_safe_expr_ref_path(b) => {}
            _ => {
                return Err(V2Reject::new(
                    RejectCode::UNSAFE_BINDING_PATH,
                    "unsafe or malformed data binding path",
                ));
            }
        }
    }

    if let Some(expr_val) = props.get("expr") {
        check_prop_expr_and_count(expr_val, expr_count)?;
    }

    // Validate `bind` two-way state path (strictly /local/* or /settings/*; never /data/*)
    if let Some(bind_val) = props.get("bind") {
        let Some(bind_str) = bind_val.as_str() else {
            return Err(V2Reject::new(
                RejectCode::UNSAFE_BINDING_PATH,
                "prop 'bind' must be a string path",
            ));
        };
        if !is_safe_writable_state_path(bind_str, true) {
            return Err(V2Reject::new(
                RejectCode::UNSAFE_BINDING_PATH,
                format!("unsafe or non-writable bind path '{bind_str}'"),
            ));
        }
    }

    // Allow validated $expr/$ref objects in safe display/value props; reject everywhere else
    const EXPR_CAPABLE_PROPS: &[&str] = &[
        "expr",
        "text",
        "label",
        "tone",
        "value",
        "caption",
        "delta",
        "deltaTone",
        "title",
        "subtitle",
        "message",
        "markdown",
    ];
    for (k, v) in props {
        if v.as_object()
            .is_some_and(|m| m.contains_key("$expr") || m.contains_key("$ref"))
        {
            if !EXPR_CAPABLE_PROPS.contains(&k.as_str()) {
                return Err(V2Reject::new(
                    RejectCode::UNSAFE_RESOURCE_REF,
                    format!("dynamic $expr/$ref object not allowed in prop '{k}'"),
                ));
            }
            *expr_count += 1;
            if *expr_count > MAX_EXPRS_PER_SURFACE {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    format!("expression count exceeds max {MAX_EXPRS_PER_SURFACE} per surface"),
                ));
            }
            validate_expr_json_v2(v).map_err(V2Reject::from_expr)?;
        }
    }

    // 4. HTML / JS / CSS / WASM injection checks on string props
    for (k, val) in props {
        if let Some(s) = val.as_str() {
            if kind == ComponentKindV2::CodeBlock && k == "code" {
                if has_html_dangerous_tag(s)
                    || has_html_event_handler(s)
                    || has_code_or_script_payload(s)
                {
                    return Err(V2Reject::new(
                        RejectCode::HTML_INJECTION_FORBIDDEN,
                        "dangerous script/HTML/WASM payload forbidden in CodeBlock.code",
                    ));
                }
            } else if k != "artifactRef" && has_html_or_code_injection(s) {
                return Err(V2Reject::new(
                    RejectCode::HTML_INJECTION_FORBIDDEN,
                    format!("HTML/JS/CSS/WASM injection forbidden in prop '{k}'"),
                ));
            }
        }
    }

    // 5. Forbid password/secret collection in TextInput labels/placeholders
    if kind == ComponentKindV2::TextInput {
        for field in ["label", "placeholder"] {
            if let Some(s) = props.get(field).and_then(Value::as_str)
                && has_password_or_secret_prompt(s)
            {
                return Err(V2Reject::new(
                    RejectCode::SPOOFED_PROTECTED_CONTROL,
                    format!("password/secret collection forbidden in TextInput.{field}"),
                ));
            }
        }
    }

    // 6. ActionId reference validation
    if let Some(aid_val) = props.get("actionId") {
        match aid_val.as_str() {
            Some(aid) if action_ids.contains(aid) => {}
            _ => {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    format!("{}.props.actionId references unknown action", kind.as_str()),
                ));
            }
        }
    }

    // 7. Per-component structural prop validation
    match kind {
        ComponentKindV2::Text => {
            if !props.contains_key("text")
                && !props.contains_key("binding")
                && !props.contains_key("expr")
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Text requires 'text', 'binding', or 'expr'",
                ));
            }
            if let Some(t) = props.get("text")
                && !t.is_string()
                && !is_dynamic_expr_or_ref(t)
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Text.text must be string",
                ));
            }
            if let Some(v) = props.get("variant")
                && !v.as_str().is_some_and(|s| TEXT_VARIANTS.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Text.variant",
                ));
            }
            if let Some(a) = props.get("align")
                && !a.as_str().is_some_and(|s| TEXT_ALIGN_VALUES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Text.align",
                ));
            }
            if let Some(tr) = props.get("truncate")
                && !tr.is_boolean()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Text.truncate must be boolean",
                ));
            }
        }
        ComponentKindV2::RichText => {
            if !props.contains_key("markdown")
                && !props.contains_key("binding")
                && !props.contains_key("expr")
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "RichText requires 'markdown', 'binding', or 'expr'",
                ));
            }
            if let Some(m) = props.get("markdown") {
                let s = m.as_str().ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "RichText.markdown must be string",
                    )
                })?;
                if s.to_ascii_lowercase().contains("file:///") {
                    return Err(V2Reject::new(
                        RejectCode::UNSAFE_RESOURCE_REF,
                        "unsafe URI scheme in RichText.markdown",
                    ));
                }
            }
            if let Some(mpc) = props.get("maxPreviewChars")
                && !mpc.as_i64().is_some_and(|n| (64..=50_000).contains(&n))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "RichText.maxPreviewChars out of range",
                ));
            }
        }
        ComponentKindV2::Column => {
            if let Some(g) = props.get("gap")
                && !g.as_str().is_some_and(|s| SPACING_VALUES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Column.gap",
                ));
            }
            if let Some(a) = props.get("align")
                && !a.as_str().is_some_and(|s| ALIGN_VALUES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Column.align",
                ));
            }
            if let Some(p) = props.get("padding")
                && !p.as_str().is_some_and(|s| SPACING_VALUES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Column.padding",
                ));
            }
        }
        ComponentKindV2::Row => {
            if let Some(g) = props.get("gap")
                && !g.as_str().is_some_and(|s| SPACING_VALUES.contains(&s))
            {
                return Err(V2Reject::new(RejectCode::INVALID_PROPS, "invalid Row.gap"));
            }
            if let Some(a) = props.get("align")
                && !a.as_str().is_some_and(|s| ALIGN_VALUES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Row.align",
                ));
            }
            if let Some(j) = props.get("justify")
                && !j.as_str().is_some_and(|s| JUSTIFY_VALUES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Row.justify",
                ));
            }
            if let Some(w) = props.get("wrap")
                && !w.is_boolean()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Row.wrap must be boolean",
                ));
            }
            if let Some(p) = props.get("padding")
                && !p.as_str().is_some_and(|s| SPACING_VALUES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Row.padding",
                ));
            }
        }
        ComponentKindV2::Grid => {
            if !props
                .get("columns")
                .and_then(Value::as_i64)
                .is_some_and(|n| (1..=6).contains(&n))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Grid.columns must be integer 1..=6",
                ));
            }
            for k in ["gap", "padding"] {
                if let Some(v) = props.get(k)
                    && !v.as_str().is_some_and(|s| SPACING_VALUES.contains(&s))
                {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        format!("invalid Grid.{k}"),
                    ));
                }
            }
        }
        ComponentKindV2::Divider => {
            if let Some(o) = props.get("orientation")
                && !o
                    .as_str()
                    .is_some_and(|s| DIVIDER_ORIENTATIONS.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Divider.orientation",
                ));
            }
            if let Some(l) = props.get("label")
                && !l.is_string()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Divider.label must be string",
                ));
            }
        }
        ComponentKindV2::Card => {
            for k in ["title", "subtitle"] {
                if let Some(v) = props.get(k)
                    && !v.is_string()
                {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        format!("Card.{k} must be string"),
                    ));
                }
            }
            if let Some(v) = props.get("variant")
                && !v.as_str().is_some_and(|s| CARD_VARIANTS.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Card.variant",
                ));
            }
            if let Some(p) = props.get("padding")
                && !p.as_str().is_some_and(|s| SPACING_VALUES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Card.padding",
                ));
            }
        }
        ComponentKindV2::Image => {
            if !props
                .get("artifactRef")
                .and_then(Value::as_str)
                .is_some_and(is_valid_artifact_ref)
            {
                return Err(V2Reject::new(
                    RejectCode::UNSAFE_RESOURCE_REF,
                    "Image requires valid artifactRef",
                ));
            }
            if !props
                .get("alt")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Image requires non-empty alt text",
                ));
            }
            for dim in ["widthPx", "heightPx"] {
                if let Some(v) = props.get(dim)
                    && !v.as_i64().is_some_and(|n| (1..=4096).contains(&n))
                {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        format!("Image.{dim} out of range"),
                    ));
                }
            }
            if let Some(f) = props.get("fit")
                && !f.as_str().is_some_and(|s| IMAGE_FITS.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Image.fit",
                ));
            }
        }
        ComponentKindV2::Badge => {
            if !props.contains_key("label")
                && !props.contains_key("binding")
                && !props.contains_key("expr")
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Badge requires 'label', 'binding', or 'expr'",
                ));
            }
            if let Some(t) = props.get("tone")
                && !is_dynamic_expr_or_ref(t)
                && !t.as_str().is_some_and(|s| TONE_VALUES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Badge.tone",
                ));
            }
        }
        ComponentKindV2::Progress => {
            if let Some(v) = props.get("value")
                && !is_dynamic_expr_or_ref(v)
                && as_finite_f64(v).is_none()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Progress.value must be finite number",
                ));
            }
            if let Some(m) = props.get("max")
                && !as_finite_f64(m).is_some_and(|f| f > 0.0)
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Progress.max must be positive finite number",
                ));
            }
            if let Some(ind) = props.get("indeterminate")
                && !ind.is_boolean()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Progress.indeterminate must be boolean",
                ));
            }
        }
        ComponentKindV2::Table => {
            let cols = props
                .get("columns")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty() && a.len() <= 32)
                .ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "Table.columns must be non-empty array (<= 32)",
                    )
                })?;
            for c in cols {
                if !c.is_object() && !c.is_string() {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "Table.columns entry must be object or string",
                    ));
                }
            }
            if let Some(rows_val) = props.get("rows") {
                let rows = rows_val.as_array().ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_PROPS, "Table.rows must be array")
                })?;
                if rows.len() > MAX_TABLE_ROWS {
                    return Err(V2Reject::new(
                        RejectCode::ROWS_LIMIT_EXCEEDED,
                        format!("Table.rows exceeds {MAX_TABLE_ROWS}"),
                    ));
                }
            }
        }
        ComponentKindV2::Chart => {
            if !props
                .get("chartType")
                .and_then(Value::as_str)
                .is_some_and(|s| CHART_TYPES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Chart.chartType must be 'line' or 'bar'",
                ));
            }
            if let Some(series_val) = props.get("series") {
                let series = series_val.as_array().ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_PROPS, "Chart.series must be array")
                })?;
                let mut total_pts = 0usize;
                for s in series {
                    if let Some(pts) = s.get("points").and_then(Value::as_array) {
                        total_pts += pts.len();
                        if total_pts > MAX_CHART_POINTS {
                            return Err(V2Reject::new(
                                RejectCode::POINTS_LIMIT_EXCEEDED,
                                format!("Chart points exceed {MAX_CHART_POINTS}"),
                            ));
                        }
                    }
                }
            }
        }
        ComponentKindV2::Button => {
            if !props
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Button requires non-empty label",
                ));
            }
            if !props.contains_key("actionId") {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Button requires actionId",
                ));
            }
            if let Some(v) = props.get("variant")
                && !v.as_str().is_some_and(|s| BUTTON_VARIANTS.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Button.variant",
                ));
            }
        }
        ComponentKindV2::Toggle => {
            if !props
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Toggle requires non-empty label",
                ));
            }
            if let Some(c) = props.get("checked")
                && !c.is_boolean()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Toggle.checked must be boolean",
                ));
            }
        }
        ComponentKindV2::Select => {
            if !props
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Select requires non-empty label",
                ));
            }
            let opts = props
                .get("options")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty() && a.len() <= MAX_COLLECTION_ITEMS)
                .ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "Select.options must be non-empty array (<= 256)",
                    )
                })?;
            for opt in opts {
                if !opt.is_object() {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "Select.options entries must be objects",
                    ));
                }
            }
        }
        ComponentKindV2::TextInput => {
            if !props
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "TextInput requires non-empty label",
                ));
            }
            if let Some(ml) = props.get("maxLength")
                && !ml.as_i64().is_some_and(|n| (1..=8192).contains(&n))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "TextInput.maxLength out of range",
                ));
            }
        }
        ComponentKindV2::Form => {
            if !props.contains_key("actionId") {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Form requires actionId",
                ));
            }
            if let Some(g) = props.get("gap")
                && !g.as_str().is_some_and(|s| SPACING_VALUES.contains(&s))
            {
                return Err(V2Reject::new(RejectCode::INVALID_PROPS, "invalid Form.gap"));
            }
        }
        ComponentKindV2::Tabs => {
            let tabs = props
                .get("tabs")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty() && a.len() <= 16)
                .ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "Tabs.tabs must be non-empty array (<= 16)",
                    )
                })?;
            for t in tabs {
                let obj = t.as_object().ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_PROPS, "Tabs entry must be object")
                })?;
                let id_ok = obj
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                let label_ok = obj
                    .get("label")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                if !id_ok || !label_ok {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "Tabs entry requires non-empty id and label",
                    ));
                }
            }
        }
        ComponentKindV2::Error => {
            if !props
                .get("message")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Error requires non-empty message",
                ));
            }
        }
        // ---------- 10 new v2 components ----------
        ComponentKindV2::Metric => {
            if !props
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Metric requires non-empty label",
                ));
            }
            if !props.contains_key("value")
                && !props.contains_key("binding")
                && !props.contains_key("expr")
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Metric requires 'value', 'binding', or 'expr'",
                ));
            }
            if let Some(dt) = props.get("deltaTone")
                && !is_dynamic_expr_or_ref(dt)
                && !dt.as_str().is_some_and(|s| TONE_VALUES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Metric.deltaTone",
                ));
            }
        }
        ComponentKindV2::Callout => {
            if !props.contains_key("message")
                && !props.contains_key("title")
                && !props.contains_key("binding")
                && !props.contains_key("expr")
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Callout requires 'message', 'title', 'binding', or 'expr'",
                ));
            }
            if let Some(t) = props.get("tone")
                && !is_dynamic_expr_or_ref(t)
                && !t.as_str().is_some_and(|s| TONE_VALUES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid Callout.tone",
                ));
            }
            if let Some(d) = props.get("dismissible")
                && !d.is_boolean()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Callout.dismissible must be boolean",
                ));
            }
        }
        ComponentKindV2::KeyValue => {
            if !props.contains_key("items") && !props.contains_key("binding") {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "KeyValue requires 'items' or 'binding'",
                ));
            }
            if let Some(items_val) = props.get("items") {
                let items = items_val.as_array().ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_PROPS, "KeyValue.items must be array")
                })?;
                if items.len() > MAX_COLLECTION_ITEMS {
                    return Err(V2Reject::new(
                        RejectCode::ROWS_LIMIT_EXCEEDED,
                        format!("KeyValue.items exceeds {MAX_COLLECTION_ITEMS}"),
                    ));
                }
                for item in items {
                    let obj = item.as_object().ok_or_else(|| {
                        V2Reject::new(
                            RejectCode::INVALID_PROPS,
                            "KeyValue.items entry must be object",
                        )
                    })?;
                    let key_ok = obj
                        .get("key")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty() && !has_html_or_code_injection(s));
                    let val_ok = obj.get("value").is_some_and(|v| match v.as_str() {
                        Some(s) => !has_html_or_code_injection(s),
                        None => v.is_number() || v.is_boolean(),
                    });
                    if !key_ok || !val_ok {
                        return Err(V2Reject::new(
                            RejectCode::INVALID_PROPS,
                            "KeyValue.items entry requires safe non-empty key and primitive value",
                        ));
                    }
                }
            }
            if let Some(layout) = props.get("layout")
                && !layout
                    .as_str()
                    .is_some_and(|s| KEY_VALUE_LAYOUTS.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "invalid KeyValue.layout",
                ));
            }
        }
        ComponentKindV2::Accordion => {
            let sections = props
                .get("sections")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty() && a.len() <= 32)
                .ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "Accordion.sections must be non-empty array (<= 32)",
                    )
                })?;
            for sec in sections {
                let obj = sec.as_object().ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "Accordion.sections entry must be object",
                    )
                })?;
                let id_ok = obj
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(is_valid_identifier);
                let title_ok = obj
                    .get("title")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty() && !has_html_or_code_injection(s));
                if !id_ok || !title_ok {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "Accordion section requires valid id and safe title",
                    ));
                }
            }
            if let Some(am) = props.get("allowMultiple")
                && !am.is_boolean()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Accordion.allowMultiple must be boolean",
                ));
            }
        }
        ComponentKindV2::List => {
            if let Some(items_val) = props.get("items") {
                let items = items_val.as_array().ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_PROPS, "List.items must be array")
                })?;
                if items.len() > MAX_COLLECTION_ITEMS {
                    return Err(V2Reject::new(
                        RejectCode::ROWS_LIMIT_EXCEEDED,
                        format!("List.items exceeds {MAX_COLLECTION_ITEMS}"),
                    ));
                }
            }
            if let Some(mi) = props.get("maxItems")
                && !mi
                    .as_i64()
                    .is_some_and(|n| (1..=(MAX_COLLECTION_ITEMS as i64)).contains(&n))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "List.maxItems must be 1..=256",
                ));
            }
            if let Some(dense) = props.get("dense")
                && !dense.is_boolean()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "List.dense must be boolean",
                ));
            }
        }
        ComponentKindV2::Slider => {
            if !props
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Slider requires non-empty label",
                ));
            }
            let min = props.get("min").and_then(as_finite_f64).ok_or_else(|| {
                V2Reject::new(RejectCode::INVALID_PROPS, "Slider requires finite min")
            })?;
            let max = props.get("max").and_then(as_finite_f64).ok_or_else(|| {
                V2Reject::new(RejectCode::INVALID_PROPS, "Slider requires finite max")
            })?;
            if min >= max {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Slider.min must be less than Slider.max",
                ));
            }
            if let Some(step) = props.get("step")
                && !as_finite_f64(step).is_some_and(|f| f > 0.0)
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Slider.step must be positive finite number",
                ));
            }
        }
        ComponentKindV2::NumberInput => {
            if !props
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "NumberInput requires non-empty label",
                ));
            }
            if let Some(v) = props.get("value")
                && as_finite_f64(v).is_none()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "NumberInput.value must be finite number",
                ));
            }
            if let (Some(min), Some(max)) = (
                props.get("min").and_then(as_finite_f64),
                props.get("max").and_then(as_finite_f64),
            ) && min > max
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "NumberInput.min must be <= NumberInput.max",
                ));
            }
        }
        ComponentKindV2::DateTimeInput => {
            if !props
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "DateTimeInput requires non-empty label",
                ));
            }
            if let Some(mode) = props.get("mode")
                && !mode.as_str().is_some_and(|s| DATETIME_MODES.contains(&s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "DateTimeInput.mode must be date, time, or datetime",
                ));
            }
        }
        ComponentKindV2::ChoiceGroup => {
            if !props
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "ChoiceGroup requires non-empty label",
                ));
            }
            let opts = props
                .get("options")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty() && a.len() <= MAX_COLLECTION_ITEMS)
                .ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "ChoiceGroup.options must be non-empty array (<= 256)",
                    )
                })?;
            for opt in opts {
                let obj = opt.as_object().ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "ChoiceGroup.options entries must be objects",
                    )
                })?;
                let val_ok = obj
                    .get("value")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty() && !has_html_or_code_injection(s));
                let lbl_ok = obj
                    .get("label")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty() && !has_html_or_code_injection(s));
                if !val_ok || !lbl_ok {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "ChoiceGroup option requires safe non-empty value and label",
                    ));
                }
            }
            if let Some(m) = props.get("multiple")
                && !m.is_boolean()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "ChoiceGroup.multiple must be boolean",
                ));
            }
        }
        ComponentKindV2::CodeBlock => {
            if !props.contains_key("code") && !props.contains_key("binding") {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "CodeBlock requires 'code' or 'binding'",
                ));
            }
            if let Some(c) = props.get("code")
                && !c.is_string()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "CodeBlock.code must be string",
                ));
            }
            if let Some(lang) = props.get("language")
                && !lang
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 32 && is_valid_identifier(s))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "CodeBlock.language must be valid identifier (<= 32 chars)",
                ));
            }
            if let Some(ml) = props.get("maxLines")
                && !ml.as_i64().is_some_and(|n| (1..=500).contains(&n))
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "CodeBlock.maxLines must be 1..=500",
                ));
            }
            if let Some(cp) = props.get("copyable")
                && !cp.is_boolean()
            {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "CodeBlock.copyable must be boolean",
                ));
            }
        }
    }

    Ok(())
}

fn validate_surface_v2_map(obj: &Map<String, Value>) -> Result<SurfaceV2, V2Reject> {
    scan_map_recursive(obj, 0).map_err(|e| V2Reject::new(e.code, e.message))?;

    for fk in FORBIDDEN_AUTHORITY_KEYS {
        if obj.contains_key(*fk) {
            return Err(V2Reject::new(
                RejectCode::FORBIDDEN_AUTHORITY_CLAIM,
                format!("client-asserted authority field forbidden: {fk}"),
            ));
        }
    }

    // Strict integer schemaVersion: 1 | 2 ONLY (strings & other ints fail closed)
    let schema_version = match obj.get("schemaVersion").and_then(Value::as_i64) {
        Some(SCHEMA_VERSION_V1) => {
            return match validate_surface_map(obj) {
                Ok(v1) => Ok(upgrade_v1_to_v2(&v1)),
                Err(e) => Err(V2Reject::new(e.code, e.message)),
            };
        }
        Some(SCHEMA_VERSION_V2) => SCHEMA_VERSION_V2,
        _ => {
            return Err(V2Reject::new(
                RejectCode::INVALID_SCHEMA_VERSION,
                "schemaVersion must be integer 1 or 2",
            ));
        }
    };

    let catalog = match obj.get("catalog").and_then(Value::as_str) {
        Some(CATALOG_ID_V1) => CATALOG_ID_V1.to_string(),
        Some(CATALOG_ID_V2) => CATALOG_ID_V2.to_string(),
        _ => {
            return Err(V2Reject::new(
                RejectCode::UNKNOWN_CATALOG,
                format!("catalog must be '{CATALOG_ID_V1}' or '{CATALOG_ID_V2}'"),
            ));
        }
    };

    for k in obj.keys() {
        if !SURFACE_V2_TOP_KEYS.contains(&k.as_str()) {
            return Err(V2Reject::new(
                RejectCode::UNKNOWN_FIELD,
                format!("unknown surface field: {k}"),
            ));
        }
    }

    let surface_id = obj
        .get("surfaceId")
        .and_then(Value::as_str)
        .filter(|s| is_valid_identifier(s))
        .ok_or_else(|| V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid surfaceId"))?
        .to_string();

    let revision = obj
        .get("revision")
        .and_then(Value::as_i64)
        .filter(|&r| (1..=2_147_483_647).contains(&r))
        .ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "revision must be positive 32-bit integer",
            )
        })?;

    let root = obj
        .get("root")
        .and_then(Value::as_str)
        .filter(|s| is_valid_identifier(s))
        .ok_or_else(|| V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid root id"))?
        .to_string();

    let fallback_text = obj
        .get("fallbackText")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "fallbackText must be non-empty string",
            )
        })?
        .to_string();
    if has_html_or_code_injection(&fallback_text) {
        return Err(V2Reject::new(
            RejectCode::HTML_INJECTION_FORBIDDEN,
            "HTML/script injection forbidden in fallbackText",
        ));
    }

    let title = if let Some(title_val) = obj.get("title") {
        let t = title_val
            .as_str()
            .filter(|s| !s.is_empty() && s.chars().count() <= 256)
            .ok_or_else(|| {
                V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid surface title")
            })?;
        if has_html_or_code_injection(t) {
            return Err(V2Reject::new(
                RejectCode::HTML_INJECTION_FORBIDDEN,
                "HTML/script injection forbidden in title",
            ));
        }
        Some(t.to_string())
    } else {
        None
    };

    let data_model = if let Some(dm_val) = obj.get("dataModel") {
        let dm = dm_val.as_object().ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "dataModel must be an object",
            )
        })?;
        let dm_bytes = serde_json::to_string(dm)
            .map_err(|e| V2Reject::new(RejectCode::INVALID_SURFACE_META, e.to_string()))?
            .len();
        if dm_bytes > MAX_DATA_MODEL_BYTES_UTF8 {
            return Err(V2Reject::new(
                RejectCode::DATA_MODEL_TOO_LARGE,
                format!("dataModel size {dm_bytes} exceeds {MAX_DATA_MODEL_BYTES_UTF8} bytes"),
            ));
        }
        Some(dm.clone())
    } else {
        None
    };

    let nodes_arr = obj
        .get("nodes")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "nodes must be a non-empty list",
            )
        })?;
    if nodes_arr.len() > MAX_NODES_V2 {
        return Err(V2Reject::new(
            RejectCode::MAX_NODES_EXCEEDED,
            format!("nodes count {} exceeds {MAX_NODES_V2}", nodes_arr.len()),
        ));
    }

    let actions_arr = obj
        .get("actions")
        .and_then(Value::as_array)
        .ok_or_else(|| V2Reject::new(RejectCode::INVALID_SURFACE_META, "actions must be a list"))?;
    if actions_arr.len() > MAX_ACTIONS {
        return Err(V2Reject::new(
            RejectCode::INVALID_SURFACE_META,
            format!("actions count exceeds {MAX_ACTIONS}"),
        ));
    }

    let mut expr_count = 0usize;
    let mut action_ids: HashSet<&str> = HashSet::with_capacity(actions_arr.len());
    let mut parsed_actions = Vec::with_capacity(actions_arr.len());

    for act_val in actions_arr {
        let act = act_val.as_object().ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "action entry must be object",
            )
        })?;
        let act_kind_str = act.get("kind").and_then(Value::as_str);
        if act_kind_str.is_some_and(|k| SPOOFED_ACTION_KINDS_V2.contains(&k))
            || act.contains_key("approvalId")
            || act.contains_key("approvalGrant")
            || act.contains_key("bypassApproval")
        {
            return Err(V2Reject::new(
                RejectCode::SPOOFED_PROTECTED_CONTROL,
                format!("forbidden protected/direct-tool action: {act_kind_str:?}"),
            ));
        }
        let act_kind = act_kind_str
            .and_then(ActionKindV2::from_kind_str)
            .ok_or_else(|| {
                V2Reject::new(
                    RejectCode::SPOOFED_PROTECTED_CONTROL,
                    format!("unsupported action kind: {act_kind_str:?}"),
                )
            })?;
        for ak in act.keys() {
            if !ACTION_V2_KEYS.contains(&ak.as_str()) {
                return Err(V2Reject::new(
                    RejectCode::UNKNOWN_FIELD,
                    format!("unknown action field: {ak}"),
                ));
            }
        }
        let aid_str = act
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| is_valid_identifier(s))
            .ok_or_else(|| V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid action id"))?;
        if !action_ids.insert(aid_str) {
            return Err(V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                format!("duplicate action id: {aid_str}"),
            ));
        }
        let aid = aid_str.to_string();

        let capability = if let Some(cap_val) = act.get("capability") {
            let cap = cap_val.as_str().ok_or_else(|| {
                V2Reject::new(
                    RejectCode::INVALID_ACTION_INTENT,
                    "action.capability must be string",
                )
            })?;
            if !is_valid_capability_id_v2(cap) {
                return Err(V2Reject::new(
                    RejectCode::FORBIDDEN_AUTHORITY_CLAIM,
                    format!("invalid or forbidden capability id '{cap}'"),
                ));
            }
            Some(cap.to_string())
        } else {
            None
        };
        if act_kind == ActionKindV2::InvokeCapability && capability.is_none() {
            return Err(V2Reject::new(
                RejectCode::INVALID_ACTION_INTENT,
                "InvokeCapability action requires canonical capability id",
            ));
        }

        if let Some(path_val) = act.get("path") {
            let Some(path_str) = path_val.as_str() else {
                return Err(V2Reject::new(
                    RejectCode::UNSAFE_BINDING_PATH,
                    "action.path must be a string",
                ));
            };
            if !is_safe_writable_state_path(path_str, false) {
                return Err(V2Reject::new(
                    RejectCode::UNSAFE_BINDING_PATH,
                    format!("action.path '{path_str}' must target /local/*"),
                ));
            }
        }

        let tool_key = if let Some(tk_val) = act.get("toolKey") {
            let tk = tk_val
                .as_str()
                .filter(|s| is_valid_identifier(s))
                .ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid action toolKey")
                })?;
            Some(tk.to_string())
        } else {
            None
        };

        let target = if let Some(t_val) = act.get("target") {
            if is_dynamic_expr_or_ref_value(t_val) {
                return Err(V2Reject::new(
                    RejectCode::UNSAFE_RESOURCE_REF,
                    "dynamic $expr/$ref forbidden in action.target",
                ));
            }
            let t = t_val.as_str().ok_or_else(|| {
                V2Reject::new(
                    RejectCode::INVALID_ACTION_INTENT,
                    "action.target must be string",
                )
            })?;
            if has_html_or_code_injection(t) || contains_external_url(t) {
                return Err(V2Reject::new(
                    RejectCode::UNSAFE_RESOURCE_REF,
                    "unsafe URL/code in action.target",
                ));
            }
            if has_reserved_prefix(t) {
                return Err(V2Reject::new(
                    RejectCode::SPOOFED_PROTECTED_CONTROL,
                    format!("reserved prefix forbidden in action.target: {t}"),
                ));
            }
            Some(t.to_string())
        } else {
            None
        };

        let label = if let Some(l_val) = act.get("label") {
            let l = l_val.as_str().ok_or_else(|| {
                V2Reject::new(
                    RejectCode::INVALID_ACTION_INTENT,
                    "action.label must be string",
                )
            })?;
            if has_html_or_code_injection(l) {
                return Err(V2Reject::new(
                    RejectCode::HTML_INJECTION_FORBIDDEN,
                    "HTML/script injection forbidden in action.label",
                ));
            }
            Some(l.to_string())
        } else {
            None
        };

        let when = match act.get("when") {
            Some(w_val) if !w_val.is_null() => {
                if !w_val.is_object() {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "action.when must be a structured JSON ExprAst object (no string-parsed when)",
                    ));
                }
                Some(check_prop_expr_and_count(w_val, &mut expr_count)?)
            }
            _ => None,
        };

        let requires_confirmation = act.get("requiresConfirmation").and_then(Value::as_bool);
        let defaults = act.get("defaults").and_then(Value::as_object).cloned();
        let payload_template = act
            .get("payloadTemplate")
            .and_then(Value::as_object)
            .cloned();

        parsed_actions.push(UiActionV2 {
            id: aid,
            kind: act_kind,
            label,
            target,
            capability,
            tool_key,
            requires_confirmation,
            defaults,
            payload_template,
            when,
        });
    }

    let mut node_index: HashMap<&str, usize> = HashMap::with_capacity(nodes_arr.len());
    let mut parsed_nodes: Vec<UiNodeV2> = Vec::with_capacity(nodes_arr.len());

    for node_val in nodes_arr {
        let node = node_val.as_object().ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "node entry must be object",
            )
        })?;
        let nid = node
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| is_valid_identifier(s))
            .ok_or_else(|| V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid node id"))?;
        if node_index.contains_key(nid) {
            return Err(V2Reject::new(
                RejectCode::DUPLICATE_NODE_ID,
                format!("duplicate node id: {nid}"),
            ));
        }

        let kind_str = node.get("kind").and_then(Value::as_str);
        let kind = kind_str
            .and_then(ComponentKindV2::from_kind_str)
            .ok_or_else(|| {
                V2Reject::new(
                    RejectCode::UNKNOWN_NODE_KIND,
                    format!("unknown component kind: {kind_str:?}"),
                )
            })?;
        if catalog == CATALOG_ID_V1 && !kind.is_v1() {
            return Err(V2Reject::new(
                RejectCode::UNKNOWN_NODE_KIND,
                format!(
                    "v2 component '{}' requires catalog '{CATALOG_ID_V2}'",
                    kind.as_str()
                ),
            ));
        }

        for nk in node.keys() {
            if !NODE_V2_KEYS.contains(&nk.as_str()) {
                return Err(V2Reject::new(
                    RejectCode::UNKNOWN_FIELD,
                    format!("unknown node field: {nk}"),
                ));
            }
        }

        let children = match node.get("children") {
            Some(c_val) if !c_val.is_null() => {
                let c_arr = c_val.as_array().ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "node.children must be list of strings",
                    )
                })?;
                let mut child_ids = Vec::with_capacity(c_arr.len());
                for c in c_arr {
                    let cs = c.as_str().ok_or_else(|| {
                        V2Reject::new(
                            RejectCode::INVALID_PROPS,
                            "node.children must be list of strings",
                        )
                    })?;
                    child_ids.push(cs.to_string());
                }
                if child_ids.len() > MAX_CHILDREN_PER_NODE {
                    return Err(V2Reject::new(
                        RejectCode::MAX_CHILDREN_EXCEEDED,
                        format!(
                            "node {nid} has {} children (max {MAX_CHILDREN_PER_NODE})",
                            child_ids.len()
                        ),
                    ));
                }
                if !kind.allows_children() {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        format!("leaf component {} cannot have children", kind.as_str()),
                    ));
                }
                Some(child_ids)
            }
            _ => None,
        };

        let when = match node.get("when") {
            Some(w_val) if !w_val.is_null() => {
                if !w_val.is_object() {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "node.when must be a structured JSON ExprAst object (no string-parsed when)",
                    ));
                }
                Some(check_prop_expr_and_count(w_val, &mut expr_count)?)
            }
            _ => None,
        };

        if let Some(vis_val) = node.get("visible")
            && !vis_val.is_null()
            && !vis_val.is_boolean()
        {
            if !vis_val.is_object() {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "node.visible must be boolean or structured JSON ExprAst object",
                ));
            }
            expr_count += 1;
            if expr_count > MAX_EXPRS_PER_SURFACE {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    format!("expression count exceeds max {MAX_EXPRS_PER_SURFACE} per surface"),
                ));
            }
            let vis_obj = vis_val.as_object().unwrap();
            if vis_obj.len() == 1 && vis_obj.contains_key("$expr") {
                validate_expr_json_v2(&vis_obj["$expr"]).map_err(V2Reject::from_expr)?;
            } else if vis_obj.len() == 1 && vis_obj.contains_key("$ref") {
                let ref_str = vis_obj["$ref"].as_str().ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::UNSAFE_BINDING_PATH,
                        "visible.$ref must be string",
                    )
                })?;
                if normalize_ref_path_v2(ref_str).is_err() {
                    return Err(V2Reject::new(
                        RejectCode::UNSAFE_BINDING_PATH,
                        format!("unsafe ref path in visible: {ref_str}"),
                    ));
                }
            } else {
                validate_expr_json_v2(vis_val).map_err(V2Reject::from_expr)?;
            }
        }

        let repeat = match node.get("repeat") {
            Some(r_val) if !r_val.is_null() => {
                let r_obj = r_val.as_object().ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_PROPS, "node.repeat must be an object")
                })?;
                for rk in r_obj.keys() {
                    if !REPEAT_KEYS.contains(&rk.as_str()) {
                        return Err(V2Reject::new(
                            RejectCode::UNKNOWN_FIELD,
                            format!("unknown repeat field: {rk}"),
                        ));
                    }
                }
                let (binding, item_var) = if let Some(src_val) = r_obj.get("source") {
                    let ref_path = src_val
                        .as_object()
                        .and_then(|m| m.get("$ref"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            V2Reject::new(
                                RejectCode::UNSAFE_BINDING_PATH,
                                "repeat.source must be a {$ref: path} object",
                            )
                        })?;
                    let norm_path = normalize_ref_path_v2(ref_path).map_err(V2Reject::from_expr)?;
                    let key_var = r_obj
                        .get("key")
                        .or_else(|| r_obj.get("itemVar"))
                        .and_then(Value::as_str)
                        .filter(|s| is_safe_expr_ref_path(s) && !s.contains('.'))
                        .unwrap_or("item")
                        .to_string();
                    (norm_path, key_var)
                } else {
                    let b = r_obj
                        .get("binding")
                        .and_then(Value::as_str)
                        .filter(|s| is_safe_binding_path(s) && is_safe_expr_ref_path(s))
                        .ok_or_else(|| {
                            V2Reject::new(
                                RejectCode::UNSAFE_BINDING_PATH,
                                "repeat.binding must be a safe binding path",
                            )
                        })?
                        .to_string();
                    let iv = r_obj
                        .get("itemVar")
                        .and_then(Value::as_str)
                        .filter(|s| is_safe_expr_ref_path(s) && !s.contains('.'))
                        .ok_or_else(|| {
                            V2Reject::new(
                                RejectCode::INVALID_PROPS,
                                "repeat.itemVar must be a safe single identifier",
                            )
                        })?
                        .to_string();
                    (b, iv)
                };
                let max_items = if let Some(mi) = r_obj.get("maxItems") {
                    let n = mi.as_u64().ok_or_else(|| {
                        V2Reject::new(
                            RejectCode::INVALID_PROPS,
                            "repeat.maxItems must be positive integer",
                        )
                    })? as usize;
                    if n == 0 || n > MAX_COLLECTION_ITEMS {
                        return Err(V2Reject::new(
                            RejectCode::ROWS_LIMIT_EXCEEDED,
                            format!("repeat.maxItems must be 1..={MAX_COLLECTION_ITEMS}"),
                        ));
                    }
                    Some(n)
                } else {
                    None
                };
                Some(RepeatSpecV2 {
                    binding,
                    item_var,
                    max_items,
                })
            }
            _ => None,
        };

        let props = match node.get("props") {
            Some(p_val) if !p_val.is_null() => {
                validate_node_props_v2(kind, p_val, &action_ids, &mut expr_count)?;
                p_val.as_object().cloned()
            }
            _ if kind.requires_props() => {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    format!("component {} requires props", kind.as_str()),
                ));
            }
            _ => None,
        };

        if kind == ComponentKindV2::Tabs {
            let tabs_len = props
                .as_ref()
                .and_then(|p| p.get("tabs"))
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let children_len = children.as_ref().map_or(0, Vec::len);
            if tabs_len != children_len {
                return Err(V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "Tabs.props.tabs length must equal Tabs.children length",
                ));
            }
        }

        let idx = parsed_nodes.len();
        node_index.insert(nid, idx);
        parsed_nodes.push(UiNodeV2 {
            id: nid.to_string(),
            kind,
            children,
            props,
            when,
            repeat,
        });
    }

    let Some(&root_idx) = node_index.get(root.as_str()) else {
        return Err(V2Reject::new(
            RejectCode::MISSING_ROOT,
            format!("root node '{root}' not found in nodes"),
        ));
    };

    for node in &parsed_nodes {
        if let Some(children) = &node.children {
            for cid in children {
                if !node_index.contains_key(cid.as_str()) {
                    return Err(V2Reject::new(
                        RejectCode::DANGLING_NODE_REF,
                        format!("dangling child ref '{cid}' on '{}'", node.id),
                    ));
                }
            }
        }
    }

    // Iterative DFS for cycle, shared-parent, depth, and reachability checks (zero recursion)
    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut state = vec![0u8; parsed_nodes.len()];
    let mut visited_count = 0usize;
    let mut stack: Vec<(usize, usize, usize)> = Vec::with_capacity(parsed_nodes.len());
    state[root_idx] = 1;
    stack.push((root_idx, 1, 0));

    while let Some((idx, depth, next_idx)) = stack.pop() {
        if depth > MAX_DEPTH {
            return Err(V2Reject::new(
                RejectCode::MAX_DEPTH_EXCEEDED,
                format!("tree depth {depth} exceeds max {MAX_DEPTH}"),
            ));
        }
        let children_slice: &[String] = parsed_nodes[idx].children.as_deref().unwrap_or(&[]);
        if next_idx < children_slice.len() {
            stack.push((idx, depth, next_idx + 1));
            let cid = children_slice[next_idx].as_str();
            let cidx = node_index[cid];
            if state[cidx] == 1 {
                return Err(V2Reject::new(
                    RejectCode::CYCLE_DETECTED,
                    format!("cycle detected at '{cid}'"),
                ));
            }
            if state[cidx] == 2 {
                return Err(V2Reject::new(
                    RejectCode::SHARED_PARENT_FORBIDDEN,
                    format!("shared parent detected for '{cid}'"),
                ));
            }
            state[cidx] = 1;
            stack.push((cidx, depth + 1, 0));
        } else {
            state[idx] = 2;
            visited_count += 1;
        }
    }

    if visited_count != parsed_nodes.len() {
        for (idx, node) in parsed_nodes.iter().enumerate() {
            if state[idx] != 2 {
                return Err(V2Reject::new(
                    RejectCode::UNREACHABLE_NODE,
                    format!("unreachable node '{}'", node.id),
                ));
            }
        }
    }

    Ok(SurfaceV2 {
        schema_version,
        catalog,
        surface_id,
        revision,
        root,
        title,
        fallback_text,
        nodes: parsed_nodes,
        actions: parsed_actions,
        data_model,
    })
}

pub fn validate_surface_v2(val: &Value) -> ValidationResult<SurfaceV2> {
    let Some(map) = val.as_object() else {
        return ValidationResult::err(
            RejectCode::INVALID_JSON,
            "surface input must be JSON object",
        );
    };
    match validate_surface_v2_map(map) {
        Ok(surface) => ValidationResult::ok(surface),
        Err(e) => ValidationResult::err(e.code, e.message),
    }
}

pub fn validate_surface_v2_raw(raw_bytes: &[u8]) -> ValidationResult<SurfaceV2> {
    let map = match parse_strict_json_object_bytes(raw_bytes) {
        Ok(m) => m,
        Err(e) => return ValidationResult::err(e.code, e.message),
    };
    match validate_surface_v2_map(&map) {
        Ok(surface) => ValidationResult::ok(surface),
        Err(e) => ValidationResult::err(e.code, e.message),
    }
}

pub fn validate_surface_v2_str(raw: &str) -> ValidationResult<SurfaceV2> {
    validate_surface_v2_raw(raw.as_bytes())
}

// ---------- ManifestV2 validation ----------

fn validate_dep_map(val: &Value, field: &str) -> Result<BTreeMap<String, String>, V2Reject> {
    let obj = val.as_object().ok_or_else(|| {
        V2Reject::new(
            RejectCode::INVALID_SURFACE_META,
            format!("{field} must be an object mapping extensionId -> SemVer range"),
        )
    })?;
    if obj.len() > 32 {
        return Err(V2Reject::new(
            RejectCode::INVALID_SURFACE_META,
            format!("{field} exceeds 32 entries"),
        ));
    }
    let mut out = BTreeMap::new();
    for (dep_id, range_val) in obj {
        if !is_valid_identifier(dep_id) || has_reserved_prefix(dep_id) {
            return Err(V2Reject::new(
                RejectCode::SPOOFED_PROTECTED_CONTROL,
                format!("invalid or reserved dependency id '{dep_id}' in {field}"),
            ));
        }
        let range_str = range_val.as_str().ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                format!("{field}['{dep_id}'] must be SemVer requirement string"),
            )
        })?;
        parse_version_req(range_str).map_err(|e| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                format!("invalid SemVer range for {field}['{dep_id}']: {e}"),
            )
        })?;
        out.insert(dep_id.clone(), range_str.to_string());
    }
    Ok(out)
}

fn validate_settings_schema(val: &Value) -> Result<Map<String, Value>, V2Reject> {
    let obj = val.as_object().ok_or_else(|| {
        V2Reject::new(
            RejectCode::INVALID_PROPS,
            "settingsSchema must be a JSON object",
        )
    })?;
    // Iteratively scan settings schema for password/secret fields or code injection
    let mut stack: Vec<(&str, &Value)> = Vec::new();
    for (k, v) in obj {
        stack.push((k.as_str(), v));
    }
    while let Some((k, v)) = stack.pop() {
        let kl = k.to_ascii_lowercase();
        if kl.contains("password")
            || kl.contains("secret")
            || kl == "format" && v.as_str() == Some("password")
        {
            return Err(V2Reject::new(
                RejectCode::SPOOFED_PROTECTED_CONTROL,
                format!("password/secret field '{k}' forbidden in settingsSchema"),
            ));
        }
        match v {
            Value::String(s) => {
                if has_html_or_code_injection(s) {
                    return Err(V2Reject::new(
                        RejectCode::HTML_INJECTION_FORBIDDEN,
                        format!("HTML/script injection forbidden in settingsSchema.{k}"),
                    ));
                }
                if (kl == "type" || kl == "format") && s.eq_ignore_ascii_case("password") {
                    return Err(V2Reject::new(
                        RejectCode::SPOOFED_PROTECTED_CONTROL,
                        "password input forbidden in settingsSchema",
                    ));
                }
            }
            Value::Object(m) => {
                for (ck, cv) in m {
                    stack.push((ck.as_str(), cv));
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    stack.push((k, item));
                }
            }
            _ => {}
        }
    }
    Ok(obj.clone())
}

fn validate_manifest_v2_map(obj: &Map<String, Value>) -> Result<ManifestV2, V2Reject> {
    scan_map_recursive(obj, 0).map_err(|e| V2Reject::new(e.code, e.message))?;

    for fk in FORBIDDEN_AUTHORITY_KEYS {
        if obj.contains_key(*fk) {
            return Err(V2Reject::new(
                RejectCode::FORBIDDEN_AUTHORITY_CLAIM,
                format!("client-asserted authority field forbidden: {fk}"),
            ));
        }
    }

    // Strict integer schemaVersion: 2 ONLY for ManifestV2
    let schema_version = obj.get("schemaVersion").and_then(Value::as_i64);
    if schema_version != Some(SCHEMA_VERSION_V2) {
        return Err(V2Reject::new(
            RejectCode::INVALID_SCHEMA_VERSION,
            "ManifestV2 schemaVersion must be integer 2",
        ));
    }

    for k in obj.keys() {
        if !MANIFEST_V2_TOP_KEYS.contains(&k.as_str()) {
            return Err(V2Reject::new(
                RejectCode::UNKNOWN_FIELD,
                format!("unknown manifest field: {k}"),
            ));
        }
    }

    let extension_id = obj
        .get("extensionId")
        .and_then(Value::as_str)
        .filter(|s| is_valid_identifier(s))
        .ok_or_else(|| V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid extensionId"))?
        .to_string();
    if has_reserved_prefix(&extension_id) {
        return Err(V2Reject::new(
            RejectCode::SPOOFED_PROTECTED_CONTROL,
            format!("extensionId '{extension_id}' uses reserved namespace prefix"),
        ));
    }

    let publisher = obj
        .get("publisher")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128 && is_valid_identifier(s))
        .ok_or_else(|| V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid publisher"))?
        .to_string();
    if has_reserved_prefix(&publisher) {
        return Err(V2Reject::new(
            RejectCode::SPOOFED_PROTECTED_CONTROL,
            format!("publisher '{publisher}' uses reserved namespace prefix"),
        ));
    }

    let version = obj
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "version must be a SemVer 2.0.0 string",
            )
        })?
        .to_string();
    parse_semver(&version).map_err(|e| {
        V2Reject::new(
            RejectCode::INVALID_SURFACE_META,
            format!("invalid SemVer 2.0.0 version '{version}': {e}"),
        )
    })?;

    // Tier MUST be integer 0 or 1 ONLY; tier >= 2 (e.g. Guest WASM) is strictly rejected
    let tier_i64 = obj.get("tier").and_then(Value::as_i64).ok_or_else(|| {
        V2Reject::new(
            RejectCode::FORBIDDEN_AUTHORITY_CLAIM,
            "tier must be integer 0 or 1",
        )
    })?;
    if tier_i64 != 0 && tier_i64 != 1 {
        return Err(V2Reject::new(
            RejectCode::FORBIDDEN_AUTHORITY_CLAIM,
            format!("unsupported or forbidden extension tier {tier_i64} (only 0 or 1 allowed)"),
        ));
    }
    let tier = tier_i64 as u8;

    // Optional integrity block (unified Manifest v2 schema; enforces wasmAllowed=false & scriptAllowed=false)
    let mut integrity_catalog_id: Option<&str> = None;
    if let Some(int_val) = obj.get("integrity") {
        let int_obj = int_val.as_object().ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "integrity must be an object",
            )
        })?;
        const INTEGRITY_KEYS: &[&str] = &[
            "manifestSha256",
            "bundleSha256",
            "catalogId",
            "wasmAllowed",
            "scriptAllowed",
        ];
        for ik in int_obj.keys() {
            if !INTEGRITY_KEYS.contains(&ik.as_str()) {
                return Err(V2Reject::new(
                    RejectCode::UNKNOWN_FIELD,
                    format!("unknown integrity field: {ik}"),
                ));
            }
        }
        if int_obj.get("wasmAllowed").and_then(Value::as_bool) != Some(false) {
            return Err(V2Reject::new(
                RejectCode::FORBIDDEN_AUTHORITY_CLAIM,
                "integrity.wasmAllowed must be false (CUI-T18)",
            ));
        }
        if int_obj.get("scriptAllowed").and_then(Value::as_bool) != Some(false) {
            return Err(V2Reject::new(
                RejectCode::FORBIDDEN_AUTHORITY_CLAIM,
                "integrity.scriptAllowed must be false (CUI-T18)",
            ));
        }
        for sha_key in ["manifestSha256", "bundleSha256"] {
            if let Some(sha_val) = int_obj.get(sha_key) {
                let sha = sha_val.as_str().ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_SURFACE_META,
                        format!("integrity.{sha_key} must be 64-hex sha256 string"),
                    )
                })?;
                if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_SURFACE_META,
                        format!("integrity.{sha_key} must be 64-hex sha256 string"),
                    ));
                }
            }
        }
        integrity_catalog_id = int_obj.get("catalogId").and_then(Value::as_str);
    }

    if let Some(kind_val) = obj.get("kind") {
        let ks = kind_val.as_str().ok_or_else(|| {
            V2Reject::new(RejectCode::INVALID_SURFACE_META, "kind must be a string")
        })?;
        if !matches!(ks, "ui-extension" | "client-theme" | "theme" | "extension") {
            return Err(V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                format!("unsupported manifest kind '{ks}'"),
            ));
        }
    }

    if let Some(mhv_val) = obj.get("minHostVersion") {
        let mhv = mhv_val.as_str().ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "minHostVersion must be a SemVer 2.0.0 string",
            )
        })?;
        if parse_semver(mhv).is_err() && parse_version_req(mhv).is_err() {
            return Err(V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                format!("invalid minHostVersion '{mhv}'"),
            ));
        }
    }

    let raw_catalog_id = obj
        .get("catalogId")
        .and_then(Value::as_str)
        .or(integrity_catalog_id);
    let catalog_id = match raw_catalog_id {
        Some(CATALOG_ID_V1) => CATALOG_ID_V1.to_string(),
        Some(CATALOG_ID_V2) => CATALOG_ID_V2.to_string(),
        _ => {
            return Err(V2Reject::new(
                RejectCode::UNKNOWN_CATALOG,
                format!("catalogId must be '{CATALOG_ID_V1}' or '{CATALOG_ID_V2}'"),
            ));
        }
    };

    let platforms_arr = obj
        .get("platforms")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.len() <= ALLOWED_PLATFORMS.len())
        .ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "platforms must be a non-empty list",
            )
        })?;
    let mut platforms = Vec::with_capacity(platforms_arr.len());
    for p in platforms_arr {
        let ps = p
            .as_str()
            .filter(|s| ALLOWED_PLATFORMS.contains(s))
            .ok_or_else(|| {
                V2Reject::new(
                    RejectCode::INVALID_SURFACE_META,
                    format!("unsupported platform: {p:?}"),
                )
            })?;
        platforms.push(ps.to_string());
    }

    // Capabilities / Permissions (3-segment CapabilityContractV2; NO invoke_tool)
    let caps_arr = obj
        .get("capabilities")
        .or_else(|| obj.get("permissions"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "capabilities/permissions must be a list",
            )
        })?;
    if caps_arr.len() > 32 {
        return Err(V2Reject::new(
            RejectCode::INVALID_SURFACE_META,
            "capabilities count exceeds 32",
        ));
    }
    let mut capabilities = Vec::with_capacity(caps_arr.len());
    for c in caps_arr {
        let cs = c.as_str().ok_or_else(|| {
            V2Reject::new(
                RejectCode::FORBIDDEN_AUTHORITY_CLAIM,
                "capability entry must be string",
            )
        })?;
        if !is_valid_capability_id_v2(cs) {
            return Err(V2Reject::new(
                RejectCode::FORBIDDEN_AUTHORITY_CLAIM,
                format!("invalid or forbidden capability '{cs}'"),
            ));
        }
        capabilities.push(cs.to_string());
    }

    // Surfaces (optional when unified `contributes` uses surfaceRef)
    let empty_surfaces: Vec<Value> = Vec::new();
    let surfaces_arr = match obj.get("surfaces") {
        Some(v) => v.as_array().ok_or_else(|| {
            V2Reject::new(RejectCode::INVALID_SURFACE_META, "surfaces must be a list")
        })?,
        None if obj.contains_key("contributes") => &empty_surfaces,
        None => {
            return Err(V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "surfaces must be a list",
            ));
        }
    };
    if surfaces_arr.len() > MAX_SURFACES_PER_MANIFEST {
        return Err(V2Reject::new(
            RejectCode::INVALID_SURFACE_META,
            format!("surfaces count exceeds {MAX_SURFACES_PER_MANIFEST}"),
        ));
    }
    let mut surfaces = Vec::with_capacity(surfaces_arr.len());
    let mut surface_ids = HashSet::new();
    for s_val in surfaces_arr {
        let s_res = validate_surface_v2(s_val);
        let surface = match (s_res.valid, s_res.value) {
            (true, Some(s)) => s,
            _ => {
                return Err(V2Reject::new(
                    s_res
                        .reject_code
                        .unwrap_or(RejectCode::INVALID_SURFACE_META),
                    s_res
                        .message
                        .unwrap_or_else(|| "invalid surface in manifest".to_string()),
                ));
            }
        };
        if has_reserved_prefix(&surface.surface_id) {
            return Err(V2Reject::new(
                RejectCode::SPOOFED_PROTECTED_CONTROL,
                format!("surfaceId '{}' uses reserved prefix", surface.surface_id),
            ));
        }
        if !surface_ids.insert(surface.surface_id.clone()) {
            return Err(V2Reject::new(
                RejectCode::DUPLICATE_NODE_ID,
                format!("duplicate surfaceId '{}' in manifest", surface.surface_id),
            ));
        }
        surfaces.push(surface);
    }

    // Contributions: support BOTH legacy `contributions: [...]` and unified `contributes: { slots, commands, routes, settings }`
    let empty_contribs: Vec<Value> = Vec::new();
    let mut contributions_from_unified: Vec<ContributionV2> = Vec::new();
    if let Some(contributes_val) = obj.get("contributes") {
        contributions_from_unified =
            validate_unified_contributes_v2(contributes_val, &surface_ids)?;
    }
    let contribs_arr = match obj.get("contributions") {
        Some(v) => v.as_array().ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "contributions must be a list",
            )
        })?,
        None if obj.contains_key("contributes") => &empty_contribs,
        None => {
            return Err(V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "contributions or contributes must be provided",
            ));
        }
    };
    if contribs_arr.len() > MAX_CONTRIBUTIONS_PER_MANIFEST {
        return Err(V2Reject::new(
            RejectCode::INVALID_SURFACE_META,
            format!("contributions count exceeds {MAX_CONTRIBUTIONS_PER_MANIFEST}"),
        ));
    }
    let mut contributions = contributions_from_unified;
    let mut contrib_ids = HashSet::new();
    for c_val in contribs_arr {
        let c_obj = c_val.as_object().ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "contribution entry must be object",
            )
        })?;
        for ck in c_obj.keys() {
            if !CONTRIBUTION_V2_KEYS.contains(&ck.as_str()) {
                return Err(V2Reject::new(
                    RejectCode::UNKNOWN_FIELD,
                    format!("unknown contribution field: {ck}"),
                ));
            }
        }
        let cid = c_obj
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| is_valid_identifier(s))
            .ok_or_else(|| {
                V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid contribution id")
            })?
            .to_string();
        if has_reserved_prefix(&cid) {
            return Err(V2Reject::new(
                RejectCode::SPOOFED_PROTECTED_CONTROL,
                format!("contribution id '{cid}' uses reserved prefix"),
            ));
        }
        if !contrib_ids.insert(cid.clone()) {
            return Err(V2Reject::new(
                RejectCode::DUPLICATE_NODE_ID,
                format!("duplicate contribution id '{cid}'"),
            ));
        }

        let slot_str = c_obj.get("slot").and_then(Value::as_str).ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "contribution.slot must be string",
            )
        })?;
        let (slot, _slot_kind) = classify_slot_id(slot_str).map_err(|code| {
            V2Reject::new(code, format!("invalid or protected slot '{slot_str}'"))
        })?;

        let surface_id = if let Some(sid_val) = c_obj.get("surfaceId") {
            let sid = sid_val.as_str().ok_or_else(|| {
                V2Reject::new(
                    RejectCode::INVALID_SURFACE_META,
                    "contribution.surfaceId must be string",
                )
            })?;
            if !surface_ids.contains(sid) {
                return Err(V2Reject::new(
                    RejectCode::DANGLING_NODE_REF,
                    format!("contribution '{cid}' references unknown surfaceId '{sid}'"),
                ));
            }
            Some(sid.to_string())
        } else {
            None
        };

        let priority = if let Some(p_val) = c_obj.get("priority") {
            let p = p_val
                .as_i64()
                .filter(|&n| (-1000..=1000).contains(&n))
                .ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "contribution.priority must be integer -1000..=1000",
                    )
                })?;
            Some(p as i32)
        } else {
            None
        };

        let when = match c_obj.get("when") {
            Some(w_val) if !w_val.is_null() => {
                if !w_val.is_object() {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "contribution.when must be a structured JSON ExprAst object (no string-parsed when)",
                    ));
                }
                Some(parse_expr_value(w_val).map_err(V2Reject::from_expr)?)
            }
            _ => None,
        };

        let shortcut = if let Some(sc_val) = c_obj.get("shortcut") {
            let sc = sc_val
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 64 && !has_html_or_code_injection(s))
                .ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_PROPS, "invalid contribution.shortcut")
                })?;
            Some(sc.to_string())
        } else {
            None
        };

        let route = if let Some(r_val) = c_obj.get("route") {
            let r = r_val
                .as_str()
                .filter(|s| {
                    s.starts_with('/')
                        && s.len() <= 128
                        && !s.contains("..")
                        && !has_html_or_code_injection(s)
                        && !contains_external_url(s)
                })
                .ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::UNSAFE_RESOURCE_REF,
                        "invalid contribution.route",
                    )
                })?;
            if has_reserved_prefix(r.trim_start_matches('/')) {
                return Err(V2Reject::new(
                    RejectCode::SPOOFED_PROTECTED_CONTROL,
                    format!("contribution.route '{r}' uses reserved prefix"),
                ));
            }
            Some(r.to_string())
        } else {
            None
        };

        let command = if let Some(cmd_val) = c_obj.get("command") {
            let cmd = cmd_val
                .as_str()
                .filter(|s| is_valid_identifier(s))
                .ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_PROPS, "invalid contribution.command")
                })?;
            if has_reserved_prefix(cmd) {
                return Err(V2Reject::new(
                    RejectCode::SPOOFED_PROTECTED_CONTROL,
                    format!("contribution.command '{cmd}' uses reserved prefix"),
                ));
            }
            Some(cmd.to_string())
        } else {
            None
        };

        contributions.push(ContributionV2 {
            id: cid,
            slot,
            surface_id,
            priority,
            when,
            shortcut,
            route,
            command,
        });
    }

    let dependencies = match obj.get("dependencies") {
        Some(v) => validate_dep_map(v, "dependencies")?,
        None => BTreeMap::new(),
    };
    let optional_dependencies = match obj.get("optionalDependencies") {
        Some(v) => validate_dep_map(v, "optionalDependencies")?,
        None => BTreeMap::new(),
    };

    let conflicts = match obj.get("conflicts") {
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                V2Reject::new(RejectCode::INVALID_SURFACE_META, "conflicts must be a list")
            })?;
            if arr.len() > 32 {
                return Err(V2Reject::new(
                    RejectCode::INVALID_SURFACE_META,
                    "conflicts exceeds 32 entries",
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .filter(|id| is_valid_identifier(id))
                    .ok_or_else(|| {
                        V2Reject::new(
                            RejectCode::INVALID_SURFACE_META,
                            "invalid conflict extension id",
                        )
                    })?;
                out.push(s.to_string());
            }
            out
        }
        None => Vec::new(),
    };

    let events = match obj.get("events") {
        Some(ev_val) => {
            let ev_obj = ev_val.as_object().ok_or_else(|| {
                V2Reject::new(RejectCode::INVALID_SURFACE_META, "events must be an object")
            })?;
            for ek in ev_obj.keys() {
                if !EVENTS_V2_KEYS.contains(&ek.as_str()) {
                    return Err(V2Reject::new(
                        RejectCode::UNKNOWN_FIELD,
                        format!("unknown events field: {ek}"),
                    ));
                }
            }
            let mut publishes = Vec::new();
            if let Some(p_val) = ev_obj.get("publishes") {
                let arr = p_val.as_array().ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_SURFACE_META,
                        "events.publishes must be a list",
                    )
                })?;
                if arr.len() > 32 {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_SURFACE_META,
                        "events.publishes exceeds 32 topics",
                    ));
                }
                for item in arr {
                    let topic = item
                        .as_str()
                        .filter(|s| is_valid_identifier(s))
                        .ok_or_else(|| {
                            V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid publish topic")
                        })?;
                    if has_reserved_prefix(topic) {
                        return Err(V2Reject::new(
                            RejectCode::SPOOFED_PROTECTED_CONTROL,
                            format!("publish topic '{topic}' uses reserved prefix"),
                        ));
                    }
                    publishes.push(topic.to_string());
                }
            }
            let mut subscribes = Vec::new();
            if let Some(s_val) = ev_obj.get("subscribes") {
                let arr = s_val.as_array().ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_SURFACE_META,
                        "events.subscribes must be a list",
                    )
                })?;
                if arr.len() > MAX_EVENT_SUBSCRIPTIONS_PER_EXT {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_SURFACE_META,
                        format!(
                            "events.subscribes exceeds {MAX_EVENT_SUBSCRIPTIONS_PER_EXT} per extension"
                        ),
                    ));
                }
                for item in arr {
                    let topic = item
                        .as_str()
                        .filter(|s| is_valid_identifier(s))
                        .ok_or_else(|| {
                            V2Reject::new(
                                RejectCode::INVALID_SURFACE_META,
                                "invalid subscribe topic",
                            )
                        })?;
                    if has_reserved_prefix(topic) {
                        return Err(V2Reject::new(
                            RejectCode::SPOOFED_PROTECTED_CONTROL,
                            format!("subscribe topic '{topic}' uses reserved prefix"),
                        ));
                    }
                    subscribes.push(topic.to_string());
                }
            }
            ManifestEventsV2 {
                publishes,
                subscribes,
            }
        }
        None => ManifestEventsV2::default(),
    };

    let settings_schema = match obj.get("settingsSchema") {
        Some(v) if !v.is_null() => Some(validate_settings_schema(v)?),
        _ => None,
    };

    let resource_budget = match obj.get("resourceBudget") {
        Some(rb_val) if !rb_val.is_null() => {
            let rb = rb_val.as_object().ok_or_else(|| {
                V2Reject::new(
                    RejectCode::INVALID_PROPS,
                    "resourceBudget must be an object",
                )
            })?;
            for rk in rb.keys() {
                if !RESOURCE_BUDGET_V2_KEYS.contains(&rk.as_str()) {
                    return Err(V2Reject::new(
                        RejectCode::UNKNOWN_FIELD,
                        format!("unknown resourceBudget field: {rk}"),
                    ));
                }
            }
            let max_nodes = rb
                .get("maxNodes")
                .map(|v| {
                    v.as_u64()
                        .map(|n| n as usize)
                        .filter(|&n| (1..=MAX_NODES_V2).contains(&n))
                        .ok_or_else(|| {
                            V2Reject::new(
                                RejectCode::MAX_NODES_EXCEEDED,
                                format!("resourceBudget.maxNodes must be 1..={MAX_NODES_V2}"),
                            )
                        })
                })
                .transpose()?;
            let max_expanded_nodes = rb
                .get("maxExpandedNodes")
                .map(|v| {
                    v.as_u64()
                        .map(|n| n as usize)
                        .filter(|&n| (1..=MAX_EXPANDED_NODES_PER_SURFACE).contains(&n))
                        .ok_or_else(|| {
                            V2Reject::new(
                                RejectCode::MAX_NODES_EXCEEDED,
                                format!(
                                    "resourceBudget.maxExpandedNodes must be 1..={MAX_EXPANDED_NODES_PER_SURFACE}"
                                ),
                            )
                        })
                })
                .transpose()?;
            let max_expr_ops = rb
                .get("maxExprOps")
                .map(|v| {
                    v.as_u64()
                        .map(|n| n as usize)
                        .filter(|&n| (1..=MAX_EXPR_OPS_PER_RENDER).contains(&n))
                        .ok_or_else(|| {
                            V2Reject::new(
                                RejectCode::INVALID_PROPS,
                                format!(
                                    "resourceBudget.maxExprOps must be 1..={MAX_EXPR_OPS_PER_RENDER}"
                                ),
                            )
                        })
                })
                .transpose()?;
            let max_storage_bytes = rb
                .get("maxStorageBytes")
                .map(|v| {
                    v.as_u64()
                        .map(|n| n as usize)
                        .filter(|&n| n <= MAX_KV_STORAGE_BYTES_PER_EXT)
                        .ok_or_else(|| {
                            V2Reject::new(
                                RejectCode::DATA_MODEL_TOO_LARGE,
                                format!(
                                    "resourceBudget.maxStorageBytes must be <= {MAX_KV_STORAGE_BYTES_PER_EXT}"
                                ),
                            )
                        })
                })
                .transpose()?;
            Some(ResourceBudgetV2 {
                max_nodes,
                max_expanded_nodes,
                max_expr_ops,
                max_storage_bytes,
            })
        }
        _ => None,
    };

    let fallback = match obj.get("fallback") {
        Some(fb_val) if !fb_val.is_null() => {
            let fb = fb_val.as_object().ok_or_else(|| {
                V2Reject::new(RejectCode::INVALID_PROPS, "fallback must be an object")
            })?;
            for fk in fb.keys() {
                if !FALLBACK_V2_KEYS.contains(&fk.as_str()) {
                    return Err(V2Reject::new(
                        RejectCode::UNKNOWN_FIELD,
                        format!("unknown fallback field: {fk}"),
                    ));
                }
            }
            let mode = fb
                .get("mode")
                .and_then(Value::as_str)
                .filter(|s| FALLBACK_MODES.contains(s))
                .ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "fallback.mode must be hide, message, or standard_ui",
                    )
                })?
                .to_string();
            let message = if let Some(m_val) = fb.get("message") {
                let m = m_val.as_str().ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_PROPS, "fallback.message must be string")
                })?;
                if has_html_or_code_injection(m) {
                    return Err(V2Reject::new(
                        RejectCode::HTML_INJECTION_FORBIDDEN,
                        "HTML/script injection forbidden in fallback.message",
                    ));
                }
                Some(m.to_string())
            } else {
                None
            };
            Some(FallbackSpecV2 { mode, message })
        }
        _ => None,
    };

    let artifact_sha256 = match obj.get("artifactSha256") {
        Some(v) if !v.is_null() => {
            let s = v
                .as_str()
                .filter(|s| is_valid_sha256_hex(s))
                .ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_SURFACE_META,
                        "artifactSha256 must be 64-character hex string",
                    )
                })?;
            Some(s.to_ascii_lowercase())
        }
        _ => None,
    };

    let license = match obj.get("license") {
        Some(v) if !v.is_null() => {
            let s = v
                .as_str()
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 128
                        && !has_unsafe_control_char(s)
                        && !has_html_or_code_injection(s)
                })
                .ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid license string")
                })?;
            Some(s.to_string())
        }
        _ => None,
    };

    let provenance = match obj.get("provenance") {
        Some(p_val) if !p_val.is_null() => {
            let p = p_val.as_object().ok_or_else(|| {
                V2Reject::new(
                    RejectCode::INVALID_SURFACE_META,
                    "provenance must be an object",
                )
            })?;
            for pk in p.keys() {
                if !PROVENANCE_V2_KEYS.contains(&pk.as_str()) {
                    return Err(V2Reject::new(
                        RejectCode::UNKNOWN_FIELD,
                        format!("unknown provenance field: {pk}"),
                    ));
                }
            }
            let source = p
                .get("source")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= 128 && !has_html_or_code_injection(s))
                .ok_or_else(|| {
                    V2Reject::new(
                        RejectCode::INVALID_SURFACE_META,
                        "provenance.source must be non-empty safe string",
                    )
                })?
                .to_string();
            let display_name = p
                .get("displayName")
                .map(|v| {
                    v.as_str()
                        .filter(|s| {
                            !s.is_empty() && s.len() <= 128 && !has_html_or_code_injection(s)
                        })
                        .map(ToString::to_string)
                        .ok_or_else(|| {
                            V2Reject::new(
                                RejectCode::INVALID_SURFACE_META,
                                "invalid provenance.displayName",
                            )
                        })
                })
                .transpose()?;
            let repository = p
                .get("repository")
                .map(|v| {
                    v.as_str()
                        .filter(|s| {
                            s.starts_with("https://")
                                && s.len() <= MAX_STRING_BYTES_UTF8
                                && !has_html_or_code_injection(s)
                        })
                        .map(ToString::to_string)
                        .ok_or_else(|| {
                            V2Reject::new(
                                RejectCode::UNSAFE_RESOURCE_REF,
                                "provenance.repository must be https:// URL",
                            )
                        })
                })
                .transpose()?;
            let signed_by = p
                .get("signedBy")
                .map(|v| {
                    v.as_str()
                        .filter(|s| {
                            !s.is_empty() && s.len() <= 128 && !has_html_or_code_injection(s)
                        })
                        .map(ToString::to_string)
                        .ok_or_else(|| {
                            V2Reject::new(
                                RejectCode::INVALID_SURFACE_META,
                                "invalid provenance.signedBy",
                            )
                        })
                })
                .transpose()?;
            Some(ProvenanceV2 {
                source,
                display_name,
                repository,
                signed_by,
            })
        }
        _ => None,
    };

    Ok(ManifestV2 {
        schema_version: SCHEMA_VERSION_V2,
        extension_id,
        publisher,
        version,
        tier,
        catalog_id,
        platforms,
        contributions,
        surfaces,
        capabilities,
        dependencies,
        optional_dependencies,
        conflicts,
        events,
        settings_schema,
        resource_budget,
        fallback,
        artifact_sha256,
        license,
        provenance,
    })
}

pub fn validate_manifest_v2(val: &Value) -> ValidationResult<ManifestV2> {
    let Some(map) = val.as_object() else {
        return ValidationResult::err(
            RejectCode::INVALID_JSON,
            "manifest input must be JSON object",
        );
    };
    match validate_manifest_v2_map(map) {
        Ok(manifest) => ValidationResult::ok(manifest),
        Err(e) => ValidationResult::err(e.code, e.message),
    }
}

pub fn validate_manifest_v2_raw(raw_bytes: &[u8]) -> ValidationResult<ManifestV2> {
    let map = match parse_strict_json_object_bytes(raw_bytes) {
        Ok(m) => m,
        Err(e) => return ValidationResult::err(e.code, e.message),
    };
    match validate_manifest_v2_map(&map) {
        Ok(manifest) => ValidationResult::ok(manifest),
        Err(e) => ValidationResult::err(e.code, e.message),
    }
}

pub fn validate_manifest_v2_str(raw: &str) -> ValidationResult<ManifestV2> {
    validate_manifest_v2_raw(raw.as_bytes())
}

// =========================================================================
// Unified Golden-Parity Helpers (Iterative ExprAst JSON, State Paths, Contributes)
// =========================================================================

fn is_safe_writable_state_path(path: &str, allow_settings: bool) -> bool {
    let prefix_ok =
        path.starts_with("/local/") || (allow_settings && path.starts_with("/settings/"));
    if !prefix_ok || path.contains("..") || has_unsafe_control_char(path) {
        return false;
    }
    normalize_ref_path_v2(path).is_ok()
}

/// Normalizes either a dot path (`a.b.c`) or a JSON-pointer-like path (`/data/metrics/pct`)
/// into a validated dot-separated path, strictly rejecting `__proto__`, `constructor`,
/// `prototype`, `secret.*`, `auth.*`, `credential.*`, `token.*`, `..`, and control chars.
pub fn normalize_ref_path_v2(raw: &str) -> Result<String, ExprError> {
    if raw.is_empty() || raw.len() > 256 || raw.contains("..") || has_unsafe_control_char(raw) {
        return Err(ExprError::UnsafeRefPath(raw.to_string()));
    }
    let normalized = if let Some(stripped) = raw.strip_prefix('/') {
        if stripped.is_empty() || stripped.ends_with('/') || stripped.contains("//") {
            return Err(ExprError::UnsafeRefPath(raw.to_string()));
        }
        stripped.replace('/', ".")
    } else {
        raw.to_string()
    };
    if !is_safe_expr_ref_path(&normalized) {
        return Err(ExprError::UnsafeRefPath(raw.to_string()));
    }
    Ok(normalized)
}

fn validate_unified_contributes_v2(
    val: &Value,
    surface_ids: &HashSet<String>,
) -> Result<Vec<ContributionV2>, V2Reject> {
    let obj = val.as_object().ok_or_else(|| {
        V2Reject::new(
            RejectCode::INVALID_SURFACE_META,
            "contributes must be an object",
        )
    })?;
    const CONTRIBUTES_KEYS: &[&str] = &["slots", "commands", "routes", "settings"];
    for k in obj.keys() {
        if !CONTRIBUTES_KEYS.contains(&k.as_str()) {
            return Err(V2Reject::new(
                RejectCode::UNKNOWN_FIELD,
                format!("unknown contributes field: {k}"),
            ));
        }
    }

    let mut out = Vec::new();
    let mut seen_ids = HashSet::new();

    if let Some(slots_val) = obj.get("slots") {
        let slots = slots_val.as_array().ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "contributes.slots must be a list",
            )
        })?;
        if slots.len() > MAX_CONTRIBUTIONS_PER_MANIFEST {
            return Err(V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "contributes.slots count exceeds limit",
            ));
        }
        const SLOT_KEYS: &[&str] = &[
            "contributionId",
            "slotId",
            "mutation",
            "title",
            "priority",
            "when",
            "surfaceRef",
            "surfaceId",
            "commandId",
            "route",
            "shortcut",
        ];
        for s_val in slots {
            let so = s_val.as_object().ok_or_else(|| {
                V2Reject::new(
                    RejectCode::INVALID_SURFACE_META,
                    "slot entry must be object",
                )
            })?;
            for sk in so.keys() {
                if !SLOT_KEYS.contains(&sk.as_str()) {
                    return Err(V2Reject::new(
                        RejectCode::UNKNOWN_FIELD,
                        format!("unknown contributes.slots field: {sk}"),
                    ));
                }
            }
            let cid = so
                .get("contributionId")
                .and_then(Value::as_str)
                .filter(|s| is_valid_identifier(s))
                .ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_SURFACE_META, "invalid contributionId")
                })?
                .to_string();
            if has_reserved_prefix(&cid) {
                return Err(V2Reject::new(
                    RejectCode::SPOOFED_PROTECTED_CONTROL,
                    format!("contributionId '{cid}' uses reserved prefix"),
                ));
            }
            if !seen_ids.insert(cid.clone()) {
                return Err(V2Reject::new(
                    RejectCode::DUPLICATE_NODE_ID,
                    format!("duplicate contributionId '{cid}'"),
                ));
            }
            let slot_str = so.get("slotId").and_then(Value::as_str).ok_or_else(|| {
                V2Reject::new(RejectCode::INVALID_SURFACE_META, "slotId must be string")
            })?;
            let (slot, slot_kind) = classify_slot_id(slot_str).map_err(|code| {
                V2Reject::new(code, format!("invalid or protected slotId '{slot_str}'"))
            })?;

            if let Some(mut_val) = so.get("mutation") {
                let m = mut_val.as_str().ok_or_else(|| {
                    V2Reject::new(RejectCode::INVALID_PROPS, "mutation must be string")
                })?;
                let ok_mut = match slot_kind {
                    SlotKind::Shared => matches!(m, "append" | "insert" | "move" | "hide"),
                    SlotKind::Exclusive => m == "replace",
                    SlotKind::Protected => false,
                };
                if !ok_mut {
                    return Err(V2Reject::new(
                        RejectCode::SPOOFED_PROTECTED_CONTROL,
                        format!("mutation '{m}' not allowed on slot '{slot_str}'"),
                    ));
                }
            }

            if let Some(w_val) = so.get("when")
                && !w_val.is_null()
            {
                if !w_val.is_object() {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "contributes.slots.when must be structured JSON ExprAst object (string when forbidden)",
                    ));
                }
                validate_expr_json_v2(w_val).map_err(V2Reject::from_expr)?;
            }

            let surface_id = if let Some(sid) = so.get("surfaceId").and_then(Value::as_str) {
                if !surface_ids.is_empty() && !surface_ids.contains(sid) {
                    return Err(V2Reject::new(
                        RejectCode::DANGLING_NODE_REF,
                        format!("unknown surfaceId '{sid}'"),
                    ));
                }
                Some(sid.to_string())
            } else {
                so.get("surfaceRef")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            };

            out.push(ContributionV2 {
                id: cid,
                slot,
                surface_id,
                priority: so.get("priority").and_then(Value::as_i64).map(|n| n as i32),
                when: None,
                shortcut: so
                    .get("shortcut")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                route: so
                    .get("route")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                command: so
                    .get("commandId")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
            });
        }
    }

    if let Some(cmds_val) = obj.get("commands") {
        let cmds = cmds_val.as_array().ok_or_else(|| {
            V2Reject::new(
                RejectCode::INVALID_SURFACE_META,
                "contributes.commands must be a list",
            )
        })?;
        const CMD_KEYS: &[&str] = &[
            "commandId",
            "title",
            "actionKind",
            "capabilityId",
            "requiresConfirmation",
            "shortcut",
            "when",
        ];
        for c_val in cmds {
            let co = c_val.as_object().ok_or_else(|| {
                V2Reject::new(
                    RejectCode::INVALID_SURFACE_META,
                    "command entry must be object",
                )
            })?;
            for ck in co.keys() {
                if !CMD_KEYS.contains(&ck.as_str()) {
                    return Err(V2Reject::new(
                        RejectCode::UNKNOWN_FIELD,
                        format!("unknown contributes.commands field: {ck}"),
                    ));
                }
            }
            if let Some(ak) = co.get("actionKind").and_then(Value::as_str) {
                let lower = ak.to_ascii_lowercase();
                if lower == "invoke_tool"
                    || lower == "invoketool"
                    || lower == "eval"
                    || lower == "execscript"
                    || lower == "runwasm"
                    || SPOOFED_ACTION_KINDS_V2.contains(&ak)
                {
                    return Err(V2Reject::new(
                        RejectCode::SPOOFED_PROTECTED_CONTROL,
                        format!("forbidden command actionKind '{ak}'"),
                    ));
                }
            }
            if let Some(cap) = co.get("capabilityId").and_then(Value::as_str)
                && !is_valid_capability_id_v2(cap)
            {
                return Err(V2Reject::new(
                    RejectCode::FORBIDDEN_AUTHORITY_CLAIM,
                    format!("invalid or forbidden capabilityId '{cap}'"),
                ));
            }
            if let Some(w_val) = co.get("when")
                && !w_val.is_null()
            {
                if !w_val.is_object() {
                    return Err(V2Reject::new(
                        RejectCode::INVALID_PROPS,
                        "contributes.commands.when must be structured JSON ExprAst object",
                    ));
                }
                validate_expr_json_v2(w_val).map_err(V2Reject::from_expr)?;
            }
        }
    }

    Ok(out)
}

/// Iterative (zero-recursion) validator for BOTH canonical Golden Fixture `ExprAst` JSON
/// (`$expr`, `$ref`, `args`, `mod`, `formatNumber`, `clamp`) AND Rust `ExprAst` JSON.
pub fn validate_expr_json_v2(root: &Value) -> Result<(), ExprError> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 1)];
    let mut node_count = 0usize;

    while let Some((val, depth)) = stack.pop() {
        // Unwrap `{"$expr": inner}` envelope without adding depth or node count
        if let Some(m) = val.as_object()
            && m.len() == 1
            && let Some(inner) = m.get("$expr")
        {
            stack.push((inner, depth));
            continue;
        }

        if depth > crate::expr::MAX_EXPR_DEPTH {
            return Err(ExprError::MaxDepthExceeded {
                depth,
                max: crate::expr::MAX_EXPR_DEPTH,
            });
        }
        node_count += 1;
        if node_count > crate::expr::MAX_EXPR_NODES {
            return Err(ExprError::MaxNodesExceeded {
                nodes: node_count,
                max: crate::expr::MAX_EXPR_NODES,
            });
        }

        match val {
            Value::Null | Value::Bool(_) => {}
            Value::Number(n) => {
                if !n.as_f64().is_some_and(f64::is_finite) {
                    return Err(ExprError::NonFiniteNumber);
                }
            }
            Value::String(s) => {
                if s.len() > MAX_STRING_BYTES_UTF8 {
                    return Err(ExprError::StringTooLarge {
                        bytes: s.len(),
                        max: MAX_STRING_BYTES_UTF8,
                    });
                }
                if has_unsafe_control_char(s) {
                    return Err(ExprError::UnsafeControlChar);
                }
            }
            Value::Array(arr) => {
                if arr.len() > MAX_COLLECTION_ITEMS {
                    return Err(ExprError::CollectionLimitExceeded {
                        items: arr.len(),
                        max: MAX_COLLECTION_ITEMS,
                    });
                }
            }
            Value::Object(m) => {
                if let Some(ref_val) = m.get("$ref") {
                    if m.len() != 1 {
                        return Err(ExprError::InvalidAst(
                            "$ref object must have only $ref".into(),
                        ));
                    }
                    let path = ref_val
                        .as_str()
                        .ok_or_else(|| ExprError::InvalidAst("$ref must be string".into()))?;
                    normalize_ref_path_v2(path)?;
                    continue;
                }
                if let Some(idx_val) = m.get("$index") {
                    if m.len() != 1 || idx_val.as_bool() != Some(true) {
                        return Err(ExprError::InvalidAst(
                            "$index object must be {$index: true}".into(),
                        ));
                    }
                    continue;
                }
                if let Some(item_val) = m.get("$item") {
                    if m.len() != 1 {
                        return Err(ExprError::InvalidAst(
                            "$item object must have only $item".into(),
                        ));
                    }
                    let field = item_val
                        .as_str()
                        .ok_or_else(|| ExprError::InvalidAst("$item must be string".into()))?;
                    if !field.is_empty() {
                        normalize_ref_path_v2(field)?;
                    }
                    continue;
                }
                let op = m
                    .get("op")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ExprError::InvalidAst("expression object missing op".into()))?;
                match op {
                    "lit" => {
                        let v = m
                            .get("value")
                            .ok_or_else(|| ExprError::InvalidAst("lit missing value".into()))?;
                        if let Some(s) = v.as_str() {
                            if s.len() > MAX_STRING_BYTES_UTF8 {
                                return Err(ExprError::StringTooLarge {
                                    bytes: s.len(),
                                    max: MAX_STRING_BYTES_UTF8,
                                });
                            }
                            if has_unsafe_control_char(s) {
                                return Err(ExprError::UnsafeControlChar);
                            }
                        }
                    }
                    "ref" => {
                        let path = m
                            .get("path")
                            .and_then(Value::as_str)
                            .ok_or_else(|| ExprError::InvalidAst("ref missing path".into()))?;
                        normalize_ref_path_v2(path)?;
                    }
                    "eq" | "ne" | "lt" | "lte" | "gt" | "gte" | "add" | "sub" | "mul" | "div"
                    | "mod" => {
                        if let Some(args) = m.get("args").and_then(Value::as_array) {
                            if args.len() != 2 {
                                return Err(ExprError::InvalidAst(format!(
                                    "binary op '{op}' requires 2 args"
                                )));
                            }
                            stack.push((&args[1], depth + 1));
                            stack.push((&args[0], depth + 1));
                        } else if let (Some(l), Some(r)) = (m.get("left"), m.get("right")) {
                            stack.push((r, depth + 1));
                            stack.push((l, depth + 1));
                        } else {
                            return Err(ExprError::InvalidAst(format!(
                                "binary op '{op}' requires args or left/right"
                            )));
                        }
                    }
                    "and" | "or" | "coalesce" | "concat" => {
                        let args = m
                            .get("args")
                            .and_then(Value::as_array)
                            .filter(|a| !a.is_empty() && a.len() <= MAX_COLLECTION_ITEMS)
                            .ok_or_else(|| {
                                ExprError::InvalidAst(format!("op '{op}' requires non-empty args"))
                            })?;
                        for a in args.iter().rev() {
                            stack.push((a, depth + 1));
                        }
                    }
                    "not" | "len" => {
                        let arg = m.get("arg").ok_or_else(|| {
                            ExprError::InvalidAst(format!("unary op '{op}' missing arg"))
                        })?;
                        stack.push((arg, depth + 1));
                    }
                    "if" => {
                        let cond = m
                            .get("cond")
                            .ok_or_else(|| ExprError::InvalidAst("if missing cond".into()))?;
                        let then_b = m
                            .get("then")
                            .ok_or_else(|| ExprError::InvalidAst("if missing then".into()))?;
                        let else_b = m
                            .get("else")
                            .ok_or_else(|| ExprError::InvalidAst("if missing else".into()))?;
                        stack.push((else_b, depth + 1));
                        stack.push((then_b, depth + 1));
                        stack.push((cond, depth + 1));
                    }
                    "format" => {
                        let tmpl = m.get("template").and_then(Value::as_str).ok_or_else(|| {
                            ExprError::InvalidAst("format missing template".into())
                        })?;
                        if tmpl.len() > MAX_STRING_BYTES_UTF8 {
                            return Err(ExprError::StringTooLarge {
                                bytes: tmpl.len(),
                                max: MAX_STRING_BYTES_UTF8,
                            });
                        }
                        if let Some(args) = m.get("args").and_then(Value::as_array) {
                            for a in args.iter().rev() {
                                stack.push((a, depth + 1));
                            }
                        }
                    }
                    "formatNumber" => {
                        let val_expr = m.get("value").ok_or_else(|| {
                            ExprError::InvalidAst("formatNumber missing value".into())
                        })?;
                        stack.push((val_expr, depth + 1));
                    }
                    "clamp" => {
                        let val_expr = m
                            .get("value")
                            .ok_or_else(|| ExprError::InvalidAst("clamp missing value".into()))?;
                        let min_expr = m
                            .get("min")
                            .ok_or_else(|| ExprError::InvalidAst("clamp missing min".into()))?;
                        let max_expr = m
                            .get("max")
                            .ok_or_else(|| ExprError::InvalidAst("clamp missing max".into()))?;
                        stack.push((max_expr, depth + 1));
                        stack.push((min_expr, depth + 1));
                        stack.push((val_expr, depth + 1));
                    }
                    "in" => {
                        if let (Some(needle), Some(haystack)) = (m.get("needle"), m.get("haystack"))
                        {
                            stack.push((haystack, depth + 1));
                            stack.push((needle, depth + 1));
                        } else if let Some(args) = m.get("args").and_then(Value::as_array)
                            && args.len() == 2
                        {
                            stack.push((&args[1], depth + 1));
                            stack.push((&args[0], depth + 1));
                        } else {
                            return Err(ExprError::InvalidAst(
                                "in requires needle/haystack".into(),
                            ));
                        }
                    }
                    other => {
                        return Err(ExprError::InvalidAst(format!("unsupported op '{other}'")));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Iterative (zero-recursion) evaluator for canonical Golden Fixture `ExprAst` JSON.
pub fn eval_expr_json_v2(
    root: &Value,
    context: &Value,
    budget: &mut crate::expr::EvalBudget,
) -> Result<Value, ExprError> {
    validate_expr_json_v2(root)?;

    enum Frame<'a> {
        Eval(&'a Value),
        Apply {
            op: &'a str,
            arity: usize,
            decimals: Option<usize>,
            template: Option<&'a str>,
        },
    }

    let mut work: Vec<Frame<'_>> = vec![Frame::Eval(root)];
    let mut vals: Vec<Value> = Vec::new();

    while let Some(frame) = work.pop() {
        match frame {
            Frame::Eval(v) => {
                if let Some(m) = v.as_object()
                    && m.len() == 1
                    && let Some(inner) = m.get("$expr")
                {
                    work.push(Frame::Eval(inner));
                    continue;
                }
                budget.consume(1)?;
                match v {
                    Value::Null
                    | Value::Bool(_)
                    | Value::Number(_)
                    | Value::String(_)
                    | Value::Array(_) => {
                        vals.push(v.clone());
                    }
                    Value::Object(m) => {
                        if let Some(ref_str) = m.get("$ref").and_then(Value::as_str) {
                            let norm = normalize_ref_path_v2(ref_str)?;
                            vals.push(resolve_dot_path(context, &norm));
                            continue;
                        }
                        if m.contains_key("$index") {
                            vals.push(context.get("$index").cloned().unwrap_or(Value::Null));
                            continue;
                        }
                        if let Some(item_field) = m.get("$item").and_then(Value::as_str) {
                            let item_ctx = context.get("$item").unwrap_or(&Value::Null);
                            if item_field.is_empty() {
                                vals.push(item_ctx.clone());
                            } else {
                                let norm = normalize_ref_path_v2(item_field)?;
                                vals.push(resolve_dot_path(item_ctx, &norm));
                            }
                            continue;
                        }
                        let op = m.get("op").and_then(Value::as_str).unwrap_or("");
                        match op {
                            "lit" => vals.push(m.get("value").cloned().unwrap_or(Value::Null)),
                            "ref" => {
                                let p = m.get("path").and_then(Value::as_str).unwrap_or("");
                                let norm = normalize_ref_path_v2(p)?;
                                vals.push(resolve_dot_path(context, &norm));
                            }
                            "eq" | "ne" | "lt" | "lte" | "gt" | "gte" | "add" | "sub" | "mul"
                            | "div" | "mod" => {
                                let (l, r) =
                                    if let Some(args) = m.get("args").and_then(Value::as_array) {
                                        (&args[0], &args[1])
                                    } else {
                                        (&m["left"], &m["right"])
                                    };
                                work.push(Frame::Apply {
                                    op,
                                    arity: 2,
                                    decimals: None,
                                    template: None,
                                });
                                work.push(Frame::Eval(r));
                                work.push(Frame::Eval(l));
                            }
                            "and" | "or" | "coalesce" | "concat" => {
                                let args = m["args"].as_array().unwrap();
                                work.push(Frame::Apply {
                                    op,
                                    arity: args.len(),
                                    decimals: None,
                                    template: None,
                                });
                                for a in args.iter().rev() {
                                    work.push(Frame::Eval(a));
                                }
                            }
                            "not" | "len" => {
                                work.push(Frame::Apply {
                                    op,
                                    arity: 1,
                                    decimals: None,
                                    template: None,
                                });
                                work.push(Frame::Eval(&m["arg"]));
                            }
                            "if" => {
                                work.push(Frame::Apply {
                                    op: "if",
                                    arity: 3,
                                    decimals: None,
                                    template: None,
                                });
                                work.push(Frame::Eval(&m["else"]));
                                work.push(Frame::Eval(&m["then"]));
                                work.push(Frame::Eval(&m["cond"]));
                            }
                            "formatNumber" => {
                                let dec = m
                                    .get("decimals")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(0)
                                    .min(10) as usize;
                                work.push(Frame::Apply {
                                    op: "formatNumber",
                                    arity: 1,
                                    decimals: Some(dec),
                                    template: None,
                                });
                                work.push(Frame::Eval(&m["value"]));
                            }
                            "clamp" => {
                                work.push(Frame::Apply {
                                    op: "clamp",
                                    arity: 3,
                                    decimals: None,
                                    template: None,
                                });
                                work.push(Frame::Eval(&m["max"]));
                                work.push(Frame::Eval(&m["min"]));
                                work.push(Frame::Eval(&m["value"]));
                            }
                            "format" => {
                                let tmpl = m.get("template").and_then(Value::as_str);
                                let args = m.get("args").and_then(Value::as_array);
                                let arity = args.map_or(0, Vec::len);
                                work.push(Frame::Apply {
                                    op: "format",
                                    arity,
                                    decimals: None,
                                    template: tmpl,
                                });
                                if let Some(arr) = args {
                                    for a in arr.iter().rev() {
                                        work.push(Frame::Eval(a));
                                    }
                                }
                            }
                            "in" => {
                                let (needle, haystack) = if let (Some(n), Some(h)) =
                                    (m.get("needle"), m.get("haystack"))
                                {
                                    (n, h)
                                } else {
                                    let args = m["args"].as_array().unwrap();
                                    (&args[0], &args[1])
                                };
                                work.push(Frame::Apply {
                                    op: "in",
                                    arity: 2,
                                    decimals: None,
                                    template: None,
                                });
                                work.push(Frame::Eval(haystack));
                                work.push(Frame::Eval(needle));
                            }
                            other => {
                                return Err(ExprError::InvalidAst(format!(
                                    "unsupported op '{other}'"
                                )));
                            }
                        }
                    }
                }
            }
            Frame::Apply {
                op,
                arity,
                decimals,
                template,
            } => {
                let start = vals.len().saturating_sub(arity);
                let args: Vec<Value> = vals.drain(start..).collect();
                let res = match op {
                    "eq" => Value::Bool(strict_json_eq(&args[0], &args[1])),
                    "ne" => Value::Bool(!strict_json_eq(&args[0], &args[1])),
                    "lt" => compare_f64(&args[0], &args[1], |a, b| a < b),
                    "lte" => compare_f64(&args[0], &args[1], |a, b| a <= b),
                    "gt" => compare_f64(&args[0], &args[1], |a, b| a > b),
                    "gte" => compare_f64(&args[0], &args[1], |a, b| a >= b),
                    "add" => arith_f64(&args[0], &args[1], |a, b| a + b),
                    "sub" => arith_f64(&args[0], &args[1], |a, b| a - b),
                    "mul" => arith_f64(&args[0], &args[1], |a, b| a * b),
                    "div" => arith_f64(
                        &args[0],
                        &args[1],
                        |a, b| if b == 0.0 { f64::NAN } else { a / b },
                    ),
                    "mod" => arith_f64(
                        &args[0],
                        &args[1],
                        |a, b| if b == 0.0 { f64::NAN } else { a % b },
                    ),
                    "and" => Value::Bool(args.iter().all(is_truthy_v2)),
                    "or" => Value::Bool(args.iter().any(is_truthy_v2)),
                    "not" => Value::Bool(!is_truthy_v2(&args[0])),
                    "if" => {
                        if is_truthy_v2(&args[0]) {
                            args[1].clone()
                        } else {
                            args[2].clone()
                        }
                    }
                    "coalesce" => args
                        .into_iter()
                        .find(|v| !v.is_null())
                        .unwrap_or(Value::Null),
                    "len" => match &args[0] {
                        Value::String(s) => Value::from(s.chars().count() as u64),
                        Value::Array(a) => Value::from(a.len() as u64),
                        Value::Object(o) => Value::from(o.len() as u64),
                        _ => Value::Null,
                    },
                    "concat" => {
                        let mut out = String::new();
                        for a in &args {
                            let part = json_to_plain_text(a);
                            if out.len() + part.len() > MAX_STRING_BYTES_UTF8 {
                                return Err(ExprError::StringTooLarge {
                                    bytes: out.len() + part.len(),
                                    max: MAX_STRING_BYTES_UTF8,
                                });
                            }
                            out.push_str(&part);
                        }
                        Value::String(out)
                    }
                    "formatNumber" => {
                        let dec = decimals.unwrap_or(0);
                        match args[0].as_f64() {
                            Some(n) if n.is_finite() => Value::String(format!("{n:.dec$}")),
                            _ => Value::Null,
                        }
                    }
                    "clamp" => match (args[0].as_f64(), args[1].as_f64(), args[2].as_f64()) {
                        (Some(v), Some(lo), Some(hi))
                            if v.is_finite() && lo.is_finite() && hi.is_finite() && lo <= hi =>
                        {
                            let c = v.clamp(lo, hi);
                            serde_json::Number::from_f64(c)
                                .map(Value::Number)
                                .unwrap_or(Value::Null)
                        }
                        _ => Value::Null,
                    },
                    "format" => {
                        let mut out = template.unwrap_or("").to_string();
                        for (idx, a) in args.iter().enumerate() {
                            out = out.replace(&format!("{{{idx}}}"), &json_to_plain_text(a));
                        }
                        if out.len() > MAX_STRING_BYTES_UTF8 {
                            return Err(ExprError::StringTooLarge {
                                bytes: out.len(),
                                max: MAX_STRING_BYTES_UTF8,
                            });
                        }
                        Value::String(out)
                    }
                    "in" => match &args[1] {
                        Value::Array(arr) => {
                            Value::Bool(arr.iter().any(|x| strict_json_eq(&args[0], x)))
                        }
                        Value::String(hay) => match args[0].as_str() {
                            Some(n) => Value::Bool(hay.contains(n)),
                            None => Value::Bool(false),
                        },
                        _ => Value::Bool(false),
                    },
                    _ => Value::Null,
                };
                vals.push(res);
            }
        }
    }
    Ok(vals.pop().unwrap_or(Value::Null))
}

fn resolve_dot_path(context: &Value, dot_path: &str) -> Value {
    let mut cur = context;
    for seg in dot_path.split('.') {
        match cur {
            Value::Object(m) => match m.get(seg) {
                Some(v) => cur = v,
                None => return Value::Null,
            },
            _ => return Value::Null,
        }
    }
    cur.clone()
}

fn strict_json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => match (x.as_f64(), y.as_f64()) {
            (Some(xf), Some(yf)) => xf == yf,
            _ => false,
        },
        (Value::String(x), Value::String(y)) => x == y,
        _ => false,
    }
}

fn is_truthy_v2(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && f.is_finite()),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn compare_f64(a: &Value, b: &Value, f: impl FnOnce(f64, f64) -> bool) -> Value {
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) if x.is_finite() && y.is_finite() => Value::Bool(f(x, y)),
        _ => Value::Bool(false),
    }
}

fn arith_f64(a: &Value, b: &Value, f: impl FnOnce(f64, f64) -> f64) -> Value {
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) if x.is_finite() && y.is_finite() => {
            let r = f(x, y);
            if r.is_finite() {
                serde_json::Number::from_f64(r)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            }
        }
        _ => Value::Null,
    }
}

fn json_to_plain_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}
