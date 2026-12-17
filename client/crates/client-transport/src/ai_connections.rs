//! Typed DTOs and schema-driven dynamic form engine for v0.4 AI Connection Management,
//! LiteLLM SDK integration, and official CLI execution (`/v1/ai-providers`, `/v1/ai-connections`,
//! `/v1/ai-local-allowlist`, `/v1/cli-connections`).
//!
//! Pure Rust + serde — compiles on all targets (`x86_64`, `wasm32-unknown-unknown`,
//! `aarch64-linux-android`, `aarch64-apple-ios`) with zero OS-specific dependencies.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Supported client schema version for `/v1/ai-providers`.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Canonical field types supported by the schema-driven dynamic form renderer.
pub const VALID_FIELD_TYPES: &[&str] = &[
    "text",
    "secret",
    "url",
    "integer",
    "select",
    "boolean",
    "model_select",
];

// ============================================================================
// Typed API Contract DTOs (v0.4)
// ============================================================================

/// Option entry for `select` / `model_select` fields.
/// Accepts either `{ "value": "...", "label": "..." }` or a plain string `"..."` on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderFieldOptionDto {
    pub value: String,
    pub label: String,
}

impl<'de> Deserialize<'de> for AiProviderFieldOptionDto {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum WireOption {
            Plain(String),
            Object {
                value: String,
                #[serde(default)]
                label: Option<String>,
            },
        }
        match WireOption::deserialize(deserializer)? {
            WireOption::Plain(s) => Ok(Self {
                label: s.clone(),
                value: s,
            }),
            WireOption::Object { value, label } => Ok(Self {
                label: label.unwrap_or_else(|| value.clone()),
                value,
            }),
        }
    }
}

/// Conditional visibility rule for a provider form field (`visibleWhen`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiFieldVisibilityRuleDto {
    pub field: String,
    pub equals: Value,
}

impl AiFieldVisibilityRuleDto {
    /// Evaluates whether `current_value` matches `self.equals`.
    #[must_use]
    pub fn matches(&self, current_value: Option<&str>) -> bool {
        let Some(actual) = current_value else {
            return false;
        };
        match &self.equals {
            Value::String(expected) => actual == expected.as_str(),
            Value::Bool(expected) => match actual.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => *expected,
                "false" | "0" | "" => !*expected,
                _ => false,
            },
            Value::Number(num) => actual.trim() == num.to_string(),
            Value::Null => actual.is_empty(),
            other => actual == other,
        }
    }
}

/// Field definition inside `AiProviderDefinitionDto`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderFieldDto {
    pub id: String,
    #[serde(rename = "type", alias = "fieldType", alias = "field_type")]
    pub field_type: String,
    pub label: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default, alias = "max_length")]
    pub max_length: Option<usize>,
    #[serde(default)]
    pub options: Vec<AiProviderFieldOptionDto>,
    #[serde(
        default,
        rename = "default",
        alias = "defaultValue",
        alias = "default_value"
    )]
    pub default_value: Option<Value>,
    #[serde(default, alias = "visible_when")]
    pub visible_when: Option<AiFieldVisibilityRuleDto>,
    #[serde(default, alias = "required_when_visible")]
    pub required_when_visible: bool,
    #[serde(default, alias = "help_text")]
    pub help_text: Option<String>,
}

impl AiProviderFieldDto {
    /// Returns true if this field holds a secret (API key, token, private key, etc.).
    #[must_use]
    pub fn is_secret(&self) -> bool {
        self.field_type == "secret"
    }

    /// Converts `default_value` into a string representation for non-secret form state.
    #[must_use]
    pub fn default_value_as_str(&self) -> Option<String> {
        if self.is_secret() {
            return None;
        }
        match self.default_value.as_ref()? {
            Value::String(s) => Some(s.clone()),
            Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_owned()),
            Value::Number(n) => Some(n.to_string()),
            Value::Null => None,
            other => Some(other.to_string()),
        }
    }
}

/// Normalizes backend provider category strings (`native`, `litellm`, `local`, `custom`, `subscription`)
/// into the 4 canonical UI category tab IDs (`api_key`, `local_ai`, `custom`, `subscription`).
#[must_use]
pub fn normalize_ui_category(backend_category: &str) -> &'static str {
    match backend_category.trim().to_ascii_lowercase().as_str() {
        "native" | "litellm" | "api_key" => "api_key",
        "local" | "local_ai" => "local_ai",
        "custom" => "custom",
        "subscription" => "subscription",
        _ => "api_key",
    }
}

fn deserialize_capabilities<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum WireCapabilities {
        List(Vec<String>),
        Map(BTreeMap<String, String>),
        Null,
    }
    match Option::<WireCapabilities>::deserialize(deserializer)? {
        Some(WireCapabilities::List(list)) => Ok(list),
        Some(WireCapabilities::Map(map)) => Ok(map
            .into_iter()
            .filter_map(|(k, v)| {
                if v.trim().eq_ignore_ascii_case("supported") {
                    Some(k)
                } else {
                    None
                }
            })
            .collect()),
        Some(WireCapabilities::Null) | None => Ok(Vec::new()),
    }
}

fn deserialize_quota_remaining<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    let Some(val) = opt else {
        return Ok(None);
    };
    match val {
        Value::Null => Ok(None),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Value::Object(map) => {
            let mut parts: Vec<String> = Vec::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(v) = map.get(k) {
                    if v.is_null() {
                        continue;
                    }
                    let rendered = match v {
                        Value::String(s) => s.trim().to_owned(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        other => other.to_string(),
                    };
                    if !rendered.is_empty() {
                        parts.push(format!("{k}: {rendered}"));
                    }
                }
            }
            if parts.is_empty() {
                Ok(None)
            } else {
                Ok(Some(parts.join(", ")))
            }
        }
        other => Ok(Some(other.to_string())),
    }
}

/// Single AI provider schema returned by `GET /v1/ai-providers`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderDefinitionDto {
    #[serde(alias = "id", alias = "provider_id")]
    pub provider_id: String,
    #[serde(alias = "display_name")]
    pub display_name: String,
    pub category: String,
    #[serde(default, alias = "route_kind")]
    pub route_kind: String,
    #[serde(default, alias = "auth_modes")]
    pub auth_modes: Vec<String>,
    #[serde(default)]
    pub fields: Vec<AiProviderFieldDto>,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub verified: bool,
    #[serde(default, alias = "enabled_for_execution")]
    pub enabled_for_execution: bool,
    #[serde(default, alias = "is_local")]
    pub is_local: bool,
    #[serde(default, alias = "networkNote", alias = "network_condition")]
    pub network_condition: Option<String>,
    #[serde(default, alias = "windows_only")]
    pub windows_only: bool,
}

/// Top-level response from `GET /v1/ai-providers`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProvidersResponseDto {
    #[serde(alias = "schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub revision: u32,
    #[serde(default)]
    pub providers: Vec<AiProviderDefinitionDto>,
}

/// User-configured AI connection returned by `GET /v1/ai-connections`.
/// Note: Secrets are NEVER returned by the server in this DTO (`has_secret` + `secret_generation` only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiConnectionDto {
    pub id: String,
    #[serde(alias = "display_name")]
    pub display_name: String,
    #[serde(alias = "provider_id")]
    pub provider_id: String,
    #[serde(default, alias = "route_kind")]
    pub route_kind: String,
    #[serde(default, alias = "storage_target")]
    pub storage_target: String,
    #[serde(default, alias = "normalized_endpoint")]
    pub normalized_endpoint: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default, alias = "last_verified_at")]
    pub last_verified_at: Option<String>,
    #[serde(default, alias = "last_error_code")]
    pub last_error_code: Option<String>,
    #[serde(default, alias = "default_model")]
    pub default_model: Option<String>,
    #[serde(default, alias = "allow_autonomous")]
    pub allow_autonomous: bool,
    #[serde(default, alias = "allow_metered_fallback")]
    pub allow_metered_fallback: bool,
    #[serde(default, alias = "secret_generation")]
    pub secret_generation: u32,
    #[serde(default, alias = "has_secret")]
    pub has_secret: bool,
    #[serde(default, alias = "schema_revision")]
    pub schema_revision: u32,
}

/// Model catalog item synced for an AI connection (`GET /v1/ai-connections/{id}/models` or aggregate).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiConnectionModelDto {
    #[serde(alias = "model", alias = "model_id")]
    pub model_id: String,
    #[serde(default, alias = "display_name")]
    pub display_name: String,
    #[serde(default, alias = "provider_id")]
    pub provider_id: String,
    #[serde(default, alias = "connection_id")]
    pub connection_id: Option<String>,
    #[serde(default)]
    pub source: String,
    #[serde(default, alias = "observed_at")]
    pub observed_at: Option<String>,
    #[serde(default)]
    pub availability: String,
    #[serde(default, alias = "is_new")]
    pub is_new: bool,
    #[serde(default)]
    pub changed: bool,
    #[serde(default)]
    pub deprecated: bool,
    #[serde(default, alias = "deprecation_date")]
    pub deprecation_date: Option<String>,
    #[serde(default, alias = "replacement_model")]
    pub replacement_model: Option<String>,
    #[serde(default, deserialize_with = "deserialize_capabilities")]
    pub capabilities: Vec<String>,
    #[serde(default, alias = "max_context_tokens")]
    pub max_context_tokens: Option<u64>,
    #[serde(default, alias = "max_output_tokens")]
    pub max_output_tokens: Option<u64>,
    #[serde(default)]
    pub pricing: Option<Value>,
    #[serde(default, alias = "has_manual_override")]
    pub has_manual_override: bool,
}

/// Official CLI subscription connection (e.g. Codex CLI) returned by `GET /v1/cli-connections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliConnectionDto {
    pub id: String,
    #[serde(alias = "cli_kind")]
    pub cli_kind: String,
    #[serde(default, alias = "server_label")]
    pub server_label: String,
    #[serde(default, alias = "owner_user_id")]
    pub owner_user_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, alias = "last_verified_at")]
    pub last_verified_at: Option<String>,
    #[serde(
        default,
        alias = "quota_remaining",
        deserialize_with = "deserialize_quota_remaining"
    )]
    pub quota_remaining: Option<String>,
    #[serde(default, alias = "quota_observed_at")]
    pub quota_observed_at: Option<String>,
    #[serde(default, alias = "last_error_code")]
    pub last_error_code: Option<String>,
    #[serde(default, alias = "secret_generation")]
    pub secret_generation: u64,
}

// ============================================================================
// Schema-Driven Dynamic Form Engine
// ============================================================================

/// Outcome of validating a single `AiProviderDefinitionDto` on the client.
/// Failures are strictly isolated per provider so unaffected providers remain usable,
/// and existing connections can still be inspected and deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderSchemaCheckResult {
    Valid,
    RequiresClientUpdate { reason: String },
    InvalidSchema { reason: String },
}

impl ProviderSchemaCheckResult {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid)
    }
}

/// Validates a provider definition against client capabilities and structural invariants.
#[must_use]
pub fn validate_provider_schema(
    schema_version: u32,
    defn: &AiProviderDefinitionDto,
) -> ProviderSchemaCheckResult {
    if schema_version != SUPPORTED_SCHEMA_VERSION {
        return ProviderSchemaCheckResult::RequiresClientUpdate {
            reason: format!(
                "スキーマバージョン {schema_version} はこのクライアント（対応: v{SUPPORTED_SCHEMA_VERSION}）では未対応です。クライアントを更新してください。"
            ),
        };
    }

    let mut seen_ids = BTreeSet::new();
    let mut field_map: BTreeMap<&str, &AiProviderFieldDto> = BTreeMap::new();

    for field in &defn.fields {
        let id = field.id.trim();
        if id.is_empty() {
            return ProviderSchemaCheckResult::InvalidSchema {
                reason: "空のフィールド ID が含まれています。".to_owned(),
            };
        }
        if !seen_ids.insert(id) {
            return ProviderSchemaCheckResult::InvalidSchema {
                reason: format!("重複するフィールド ID が検出されました: {id}"),
            };
        }
        if field.is_secret() && field.default_value.is_some() {
            return ProviderSchemaCheckResult::InvalidSchema {
                reason: format!("秘密情報フィールド '{id}' に既定値 (default) は設定できません。"),
            };
        }
        field_map.insert(id, field);
    }

    // Validate visibleWhen references and detect cycles.
    for field in &defn.fields {
        if let Some(rule) = &field.visible_when {
            let mut visited = BTreeSet::new();
            visited.insert(field.id.as_str());
            let mut cursor = rule.field.as_str();
            loop {
                if !field_map.contains_key(cursor) {
                    return ProviderSchemaCheckResult::InvalidSchema {
                        reason: format!(
                            "フィールド '{}' の visibleWhen が未定義フィールド '{}' を参照しています。",
                            field.id, cursor
                        ),
                    };
                }
                if !visited.insert(cursor) {
                    return ProviderSchemaCheckResult::InvalidSchema {
                        reason: format!(
                            "フィールド '{}' の visibleWhen に循環参照が検出されました。",
                            field.id
                        ),
                    };
                }
                match field_map.get(cursor).and_then(|f| f.visible_when.as_ref()) {
                    Some(next_rule) => cursor = next_rule.field.as_str(),
                    None => break,
                }
            }
        }
    }

    // Check field types: unknown required (or requiredWhenVisible) field types require client update.
    for field in &defn.fields {
        if !VALID_FIELD_TYPES.contains(&field.field_type.as_str())
            && (field.required || field.required_when_visible)
        {
            return ProviderSchemaCheckResult::RequiresClientUpdate {
                reason: format!(
                    "必須フィールド '{}' の型 '{}' はこのクライアントで未対応です。クライアントを更新してください。",
                    field.id, field.field_type
                ),
            };
        }
    }

    ProviderSchemaCheckResult::Valid
}

fn effective_value<'a>(
    field: &AiProviderFieldDto,
    values: &'a BTreeMap<String, String>,
    owned_default: &'a mut Option<String>,
) -> Option<&'a str> {
    if let Some(v) = values.get(&field.id) {
        return Some(v.as_str());
    }
    *owned_default = field.default_value_as_str();
    owned_default.as_deref()
}

fn is_field_visible(
    field_id: &str,
    field_map: &BTreeMap<&str, &AiProviderFieldDto>,
    values: &BTreeMap<String, String>,
    depth: usize,
) -> bool {
    if depth > field_map.len() {
        return false;
    }
    let Some(field) = field_map.get(field_id) else {
        return false;
    };
    let Some(rule) = &field.visible_when else {
        return true;
    };
    if !is_field_visible(rule.field.as_str(), field_map, values, depth + 1) {
        return false;
    }
    let Some(parent) = field_map.get(rule.field.as_str()) else {
        return false;
    };
    let mut default_buf = None;
    let parent_val = effective_value(parent, values, &mut default_buf);
    rule.matches(parent_val)
}

/// Evaluates which fields of `defn` are currently visible given `values`.
/// Unknown optional field types are skipped cleanly.
#[must_use]
pub fn evaluate_visible_fields<'a>(
    defn: &'a AiProviderDefinitionDto,
    values: &BTreeMap<String, String>,
) -> Vec<&'a AiProviderFieldDto> {
    let field_map: BTreeMap<&str, &AiProviderFieldDto> =
        defn.fields.iter().map(|f| (f.id.as_str(), f)).collect();
    defn.fields
        .iter()
        .filter(|field| {
            VALID_FIELD_TYPES.contains(&field.field_type.as_str())
                && is_field_visible(field.id.as_str(), &field_map, values, 0)
        })
        .collect()
}

/// Removes any secret field values that are no longer visible (e.g. after switching auth mode)
/// so unused secrets are immediately scrubbed from in-memory draft state.
pub fn clear_unused_secrets(defn: &AiProviderDefinitionDto, values: &mut BTreeMap<String, String>) {
    let visible_ids: BTreeSet<&str> = evaluate_visible_fields(defn, values)
        .into_iter()
        .map(|f| f.id.as_str())
        .collect();
    for field in &defn.fields {
        if field.is_secret() && !visible_ids.contains(field.id.as_str()) {
            values.remove(&field.id);
        }
    }
}

/// Validates visible fields and builds the submission payload for create or edit.
///
/// Guarantees:
/// - Hidden fields are strictly omitted from the returned payload.
/// - Missing required visible fields return a per-field error map (`Err(BTreeMap<field_id, message>)`).
/// - In edit mode (`is_edit = true`), empty `secret` fields are omitted (keeping the existing secret)
///   rather than failing required validation.
pub fn build_submission_payload(
    defn: &AiProviderDefinitionDto,
    values: &BTreeMap<String, String>,
    is_edit: bool,
) -> Result<BTreeMap<String, Value>, BTreeMap<String, String>> {
    let visible = evaluate_visible_fields(defn, values);
    let mut payload = BTreeMap::new();
    let mut errors = BTreeMap::new();

    for field in visible {
        let mut default_buf = None;
        let raw_opt = effective_value(field, values, &mut default_buf);
        let raw_trimmed = raw_opt.map(str::trim).unwrap_or("");
        let is_req = field.required || field.required_when_visible;

        if field.is_secret() {
            if raw_trimmed.is_empty() {
                if is_req && !is_edit {
                    errors.insert(field.id.clone(), format!("{} は必須です。", field.label));
                }
                continue;
            }
            if let Some(max_len) = field.max_length
                && raw_trimmed.chars().count() > max_len
            {
                errors.insert(
                    field.id.clone(),
                    format!("{} は {max_len} 文字以内で入力してください。", field.label),
                );
                continue;
            }
            payload.insert(field.id.clone(), Value::String(raw_trimmed.to_owned()));
            continue;
        }

        if field.field_type == "boolean" {
            let parsed = matches!(
                raw_trimmed.to_ascii_lowercase().as_str(),
                "true" | "1" | "on" | "yes"
            );
            payload.insert(field.id.clone(), Value::Bool(parsed));
            continue;
        }

        if raw_trimmed.is_empty() {
            if is_req {
                errors.insert(field.id.clone(), format!("{} は必須です。", field.label));
            }
            continue;
        }

        if let Some(max_len) = field.max_length
            && raw_trimmed.chars().count() > max_len
        {
            errors.insert(
                field.id.clone(),
                format!("{} は {max_len} 文字以内で入力してください。", field.label),
            );
            continue;
        }

        match field.field_type.as_str() {
            "integer" => match raw_trimmed.parse::<i64>() {
                Ok(n) => {
                    payload.insert(field.id.clone(), Value::Number(n.into()));
                }
                Err(_) => {
                    errors.insert(
                        field.id.clone(),
                        format!("{} は整数で入力してください。", field.label),
                    );
                }
            },
            "url" => {
                let lower = raw_trimmed.to_ascii_lowercase();
                if !lower.starts_with("https://") && !lower.starts_with("http://") {
                    errors.insert(
                        field.id.clone(),
                        format!(
                            "{} は http:// または https:// で始まるURLを入力してください。",
                            field.label
                        ),
                    );
                } else {
                    payload.insert(field.id.clone(), Value::String(raw_trimmed.to_owned()));
                }
            }
            "select"
                if !field.options.is_empty()
                    && !field.options.iter().any(|o| o.value == raw_trimmed) =>
            {
                errors.insert(
                    field.id.clone(),
                    format!("{} の選択値が不正です。", field.label),
                );
            }
            _ => {
                payload.insert(field.id.clone(), Value::String(raw_trimmed.to_owned()));
            }
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_provider() -> AiProviderDefinitionDto {
        AiProviderDefinitionDto {
            provider_id: "openai".into(),
            display_name: "OpenAI".into(),
            category: "api_key".into(),
            route_kind: "litellm".into(),
            auth_modes: vec!["api_key".into(), "azure_ad".into()],
            fields: vec![
                AiProviderFieldDto {
                    id: "authMode".into(),
                    field_type: "select".into(),
                    label: "認証方式".into(),
                    required: true,
                    max_length: None,
                    options: vec![
                        AiProviderFieldOptionDto {
                            value: "api_key".into(),
                            label: "APIキー".into(),
                        },
                        AiProviderFieldOptionDto {
                            value: "azure_ad".into(),
                            label: "Entra ID".into(),
                        },
                    ],
                    default_value: Some(json!("api_key")),
                    visible_when: None,
                    required_when_visible: false,
                    help_text: None,
                },
                AiProviderFieldDto {
                    id: "apiKey".into(),
                    field_type: "secret".into(),
                    label: "APIキー".into(),
                    required: false,
                    max_length: Some(256),
                    options: vec![],
                    default_value: None,
                    visible_when: Some(AiFieldVisibilityRuleDto {
                        field: "authMode".into(),
                        equals: json!("api_key"),
                    }),
                    required_when_visible: true,
                    help_text: Some("sk-...".into()),
                },
                AiProviderFieldDto {
                    id: "clientSecret".into(),
                    field_type: "secret".into(),
                    label: "クライアントシークレット".into(),
                    required: false,
                    max_length: Some(256),
                    options: vec![],
                    default_value: None,
                    visible_when: Some(AiFieldVisibilityRuleDto {
                        field: "authMode".into(),
                        equals: json!("azure_ad"),
                    }),
                    required_when_visible: true,
                    help_text: None,
                },
                AiProviderFieldDto {
                    id: "endpoint".into(),
                    field_type: "url".into(),
                    label: "エンドポイント".into(),
                    required: false,
                    max_length: Some(512),
                    options: vec![],
                    default_value: None,
                    visible_when: Some(AiFieldVisibilityRuleDto {
                        field: "authMode".into(),
                        equals: json!("azure_ad"),
                    }),
                    required_when_visible: true,
                    help_text: None,
                },
            ],
            actions: vec!["verify".into(), "sync_models".into()],
            verified: true,
            enabled_for_execution: true,
            is_local: false,
            network_condition: None,
            windows_only: false,
        }
    }

    #[test]
    fn schema_validation_accepts_valid_provider_and_rejects_bad_version() {
        let defn = sample_provider();
        assert_eq!(
            validate_provider_schema(SUPPORTED_SCHEMA_VERSION, &defn),
            ProviderSchemaCheckResult::Valid
        );
        assert!(matches!(
            validate_provider_schema(99, &defn),
            ProviderSchemaCheckResult::RequiresClientUpdate { .. }
        ));
    }

    #[test]
    fn unknown_required_field_type_isolates_only_affected_provider() {
        let good = sample_provider();
        let mut future = sample_provider();
        future.provider_id = "future_provider".into();
        future.fields.push(AiProviderFieldDto {
            id: "biometricToken".into(),
            field_type: "hardware_key_v2".into(),
            label: "Hardware Key".into(),
            required: true,
            max_length: None,
            options: vec![],
            default_value: None,
            visible_when: None,
            required_when_visible: false,
            help_text: None,
        });

        assert_eq!(
            validate_provider_schema(SUPPORTED_SCHEMA_VERSION, &good),
            ProviderSchemaCheckResult::Valid
        );
        assert!(matches!(
            validate_provider_schema(SUPPORTED_SCHEMA_VERSION, &future),
            ProviderSchemaCheckResult::RequiresClientUpdate { .. }
        ));
    }

    #[test]
    fn schema_validation_rejects_duplicate_ids_cycles_undefined_refs_and_secret_defaults() {
        // Duplicate ID
        let mut dup = sample_provider();
        dup.fields.push(dup.fields[0].clone());
        assert!(matches!(
            validate_provider_schema(SUPPORTED_SCHEMA_VERSION, &dup),
            ProviderSchemaCheckResult::InvalidSchema { .. }
        ));

        // Undefined visibleWhen ref
        let mut undef = sample_provider();
        undef.fields[1].visible_when = Some(AiFieldVisibilityRuleDto {
            field: "nonexistent".into(),
            equals: json!("x"),
        });
        assert!(matches!(
            validate_provider_schema(SUPPORTED_SCHEMA_VERSION, &undef),
            ProviderSchemaCheckResult::InvalidSchema { .. }
        ));

        // Cyclic visibleWhen ref
        let mut cyclic = sample_provider();
        cyclic.fields[0].visible_when = Some(AiFieldVisibilityRuleDto {
            field: "apiKey".into(),
            equals: json!("x"),
        });
        assert!(matches!(
            validate_provider_schema(SUPPORTED_SCHEMA_VERSION, &cyclic),
            ProviderSchemaCheckResult::InvalidSchema { .. }
        ));

        // Default on secret field
        let mut sec_def = sample_provider();
        sec_def.fields[1].default_value = Some(json!("sk-leaked"));
        assert!(matches!(
            validate_provider_schema(SUPPORTED_SCHEMA_VERSION, &sec_def),
            ProviderSchemaCheckResult::InvalidSchema { .. }
        ));
    }

    #[test]
    fn hidden_fields_are_stripped_and_unused_secrets_cleared_on_auth_mode_switch() {
        let defn = sample_provider();
        let mut values = BTreeMap::new();
        values.insert("authMode".into(), "api_key".into());
        values.insert("apiKey".into(), "sk-secret-123".into());
        values.insert("clientSecret".into(), "should-never-submit".into());
        values.insert("endpoint".into(), "https://hidden.example.com".into());

        // Hidden fields must not be submitted
        let payload = build_submission_payload(&defn, &values, false).expect("valid payload");
        assert_eq!(payload.get("authMode"), Some(&json!("api_key")));
        assert_eq!(payload.get("apiKey"), Some(&json!("sk-secret-123")));
        assert!(!payload.contains_key("clientSecret"));
        assert!(!payload.contains_key("endpoint"));

        // Switch auth mode to azure_ad and clear unused secrets
        values.insert("authMode".into(), "azure_ad".into());
        clear_unused_secrets(&defn, &mut values);
        assert!(!values.contains_key("apiKey"));
        assert_eq!(
            values.get("clientSecret").map(String::as_str),
            Some("should-never-submit")
        );
    }

    #[test]
    fn edit_mode_allows_empty_secret_while_create_mode_requires_it() {
        let defn = sample_provider();
        let mut values = BTreeMap::new();
        values.insert("authMode".into(), "api_key".into());

        let create_err = build_submission_payload(&defn, &values, false).unwrap_err();
        assert!(create_err.contains_key("apiKey"));

        let edit_ok = build_submission_payload(&defn, &values, true).expect("edit allows keep");
        assert!(!edit_ok.contains_key("apiKey"));
        assert_eq!(edit_ok.get("authMode"), Some(&json!("api_key")));
    }

    #[test]
    fn backend_wire_contract_deserialization_and_category_normalization() {
        // Provider with "id", "native"/"litellm"/"local", and "networkNote"
        let raw_providers = json!({
            "schemaVersion": 1,
            "revision": 3,
            "providers": [
                {
                    "id": "openai",
                    "displayName": "OpenAI",
                    "category": "native",
                    "networkNote": "Public HTTPS"
                },
                {
                    "id": "deepseek",
                    "displayName": "DeepSeek",
                    "category": "litellm"
                },
                {
                    "id": "ollama",
                    "displayName": "Ollama",
                    "category": "local",
                    "networkNote": "LAN / localhost allowlist required"
                }
            ]
        });
        let parsed: AiProvidersResponseDto = serde_json::from_value(raw_providers).unwrap();
        assert_eq!(parsed.providers.len(), 3);
        assert_eq!(parsed.providers[0].provider_id, "openai");
        assert_eq!(
            parsed.providers[0].network_condition.as_deref(),
            Some("Public HTTPS")
        );
        assert_eq!(
            normalize_ui_category(&parsed.providers[0].category),
            "api_key"
        );
        assert_eq!(
            normalize_ui_category(&parsed.providers[1].category),
            "api_key"
        );
        assert_eq!(
            normalize_ui_category(&parsed.providers[2].category),
            "local_ai"
        );
        assert_eq!(normalize_ui_category("custom"), "custom");
        assert_eq!(normalize_ui_category("subscription"), "subscription");
        assert_eq!(normalize_ui_category("unknown_cat"), "api_key");

        // AiConnectionModelDto with "model" alias, capabilities map/vec/null, and connectionId
        let model_map: AiConnectionModelDto = serde_json::from_value(json!({
            "model": "gpt-4o",
            "connectionId": "conn-123",
            "capabilities": {
                "tools": "supported",
                "vision": "supported",
                "audio": "unsupported"
            }
        }))
        .unwrap();
        assert_eq!(model_map.model_id, "gpt-4o");
        assert_eq!(model_map.display_name, "");
        assert_eq!(model_map.provider_id, "");
        assert_eq!(model_map.connection_id.as_deref(), Some("conn-123"));
        assert_eq!(model_map.capabilities, vec!["tools", "vision"]);

        let model_vec: AiConnectionModelDto = serde_json::from_value(json!({
            "modelId": "claude-sonnet-4",
            "displayName": "Claude Sonnet 4",
            "providerId": "anthropic",
            "capabilities": ["tools", "streaming"]
        }))
        .unwrap();
        assert_eq!(model_vec.capabilities, vec!["tools", "streaming"]);

        let model_null: AiConnectionModelDto = serde_json::from_value(json!({
            "modelId": "llama3",
            "capabilities": null
        }))
        .unwrap();
        assert!(model_null.capabilities.is_empty());

        // CliConnectionDto with quotaRemaining as object, string, or null
        let cli_obj: CliConnectionDto = serde_json::from_value(json!({
            "id": "cli-1",
            "cliKind": "codex_cli",
            "quotaRemaining": { "daily": 42, "reset": "2026-12-18T00:00:00Z" }
        }))
        .unwrap();
        assert_eq!(
            cli_obj.quota_remaining.as_deref(),
            Some("daily: 42, reset: 2026-12-18T00:00:00Z")
        );

        let cli_str: CliConnectionDto = serde_json::from_value(json!({
            "id": "cli-2",
            "cliKind": "codex_cli",
            "quotaRemaining": "80% remaining"
        }))
        .unwrap();
        assert_eq!(cli_str.quota_remaining.as_deref(), Some("80% remaining"));

        let cli_null: CliConnectionDto = serde_json::from_value(json!({
            "id": "cli-3",
            "cliKind": "codex_cli",
            "quotaRemaining": null
        }))
        .unwrap();
        assert_eq!(cli_null.quota_remaining, None);
        assert_eq!(cli_null.secret_generation, 0);

        // CliConnectionDto secretGeneration (camelCase, snake_case, and default 0)
        let cli_gen_camel: CliConnectionDto = serde_json::from_value(json!({
            "id": "cli-4",
            "cliKind": "codex_cli",
            "secretGeneration": 3
        }))
        .unwrap();
        assert_eq!(cli_gen_camel.secret_generation, 3);

        let cli_gen_snake: CliConnectionDto = serde_json::from_value(json!({
            "id": "cli-5",
            "cli_kind": "codex_cli",
            "secret_generation": 7
        }))
        .unwrap();
        assert_eq!(cli_gen_snake.secret_generation, 7);
    }
}
