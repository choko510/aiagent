//! Authoritative, host-testable Request Builders and Response Parsers for
//! Workspace, Skill Lifecycle, MCP Lifecycle, and Multimodal E2E API contracts.
//!
//! Design invariants (R11-Final):
//! - Zero `web_sys` dependency: every builder and parser runs identically in
//!   host `cargo test` and `wasm32-unknown-unknown` browser execution.
//! - Fail-closed: missing required fields (digest, revision, approvalId,
//!   tool schemas, idempotencyKey, jobId) return `Err(ContractError)` instead
//!   of fabricating fallback IDs/statuses or sending empty `{}` payloads.

use client_core::product_workspace::{
    InstalledSkillItem, McpDiscoverySnapshot, McpProviderItem, PendingWorkspaceConfirmation,
    SkillIngestJobSnapshot, SkillReleaseSnapshot, SkillVersionEntry, StagedSkillFileEntry,
    WorkspaceOperationIntent,
};
use client_transport::sha256_hex;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt;

/// Protocol or contract validation error surfaced directly to the UI error banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractError {
    MissingRequiredField {
        operation: &'static str,
        field: &'static str,
    },
    InvalidContractValue {
        operation: &'static str,
        field: &'static str,
        reason: String,
    },
    InvalidJson {
        operation: &'static str,
        detail: String,
    },
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRequiredField { operation, field } => {
                write!(
                    f,
                    "Protocol error ({operation}): missing required field '{field}'"
                )
            }
            Self::InvalidContractValue {
                operation,
                field,
                reason,
            } => {
                write!(
                    f,
                    "Protocol error ({operation}): invalid '{field}': {reason}"
                )
            }
            Self::InvalidJson { operation, detail } => {
                write!(
                    f,
                    "Protocol error ({operation}): invalid JSON payload ({detail})"
                )
            }
        }
    }
}

impl std::error::Error for ContractError {}

fn is_valid_sha256_hex(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn require_non_empty<'a>(
    operation: &'static str,
    field: &'static str,
    value: &'a str,
) -> Result<&'a str, ContractError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Err(ContractError::MissingRequiredField { operation, field })
    } else {
        Ok(trimmed)
    }
}

fn require_sha256<'a>(
    operation: &'static str,
    field: &'static str,
    value: &'a str,
) -> Result<&'a str, ContractError> {
    let trimmed = require_non_empty(operation, field, value)?;
    if !is_valid_sha256_hex(trimmed) {
        return Err(ContractError::InvalidContractValue {
            operation,
            field,
            reason: "must be a 64-character hexadecimal SHA-256 digest".to_owned(),
        });
    }
    Ok(trimmed)
}

fn require_positive_revision(
    operation: &'static str,
    field: &'static str,
    value: i64,
) -> Result<i64, ContractError> {
    if value < 1 {
        return Err(ContractError::InvalidContractValue {
            operation,
            field,
            reason: format!("expected revision >= 1, got {value}"),
        });
    }
    Ok(value)
}

fn extract_string_list(val: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    match val {
        Some(Value::Array(arr)) => {
            for entry in arr {
                let candidate = entry
                    .as_str()
                    .or_else(|| entry.get("name").and_then(Value::as_str))
                    .or_else(|| entry.get("id").and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(item) = candidate
                    && !out.iter().any(|existing: &String| existing == item)
                {
                    out.push(item.to_owned());
                }
            }
        }
        Some(Value::Object(map)) => {
            for key in map.keys() {
                let trimmed = key.trim();
                if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
                    out.push(trimmed.to_owned());
                }
            }
        }
        _ => {}
    }
    out
}

fn extract_requested_capabilities(release: Option<&Value>, root: Option<&Value>) -> Vec<String> {
    let candidates = [
        release.and_then(|r| r.pointer("/manifest/permissions")),
        release.and_then(|r| r.get("requestedCapabilities")),
        release.and_then(|r| r.pointer("/manifest/capabilities")),
        release.and_then(|r| r.get("capabilities")),
        root.and_then(|r| r.get("requestedCapabilities")),
        root.and_then(|r| r.pointer("/manifest/permissions")),
        root.and_then(|r| r.pointer("/manifest/capabilities")),
        root.and_then(|r| r.get("capabilities")),
    ];
    for candidate in candidates {
        let items = extract_string_list(candidate);
        if !items.is_empty() {
            return items;
        }
    }
    Vec::new()
}

fn extract_dependencies(release: Option<&Value>) -> Vec<String> {
    let candidates = [
        release.and_then(|r| r.pointer("/manifest/dependencies")),
        release.and_then(|r| r.get("dependencies")),
    ];
    for candidate in candidates {
        let items = extract_string_list(candidate);
        if !items.is_empty() {
            return items;
        }
    }
    Vec::new()
}

fn extract_scan_blocking(release: Option<&Value>, root: Option<&Value>) -> bool {
    if let Some(flag) = release
        .and_then(|r| r.pointer("/scan/blocking"))
        .and_then(Value::as_bool)
        .or_else(|| {
            release
                .and_then(|r| r.get("scanBlocking"))
                .and_then(Value::as_bool)
        })
        .or_else(|| {
            root.and_then(|r| r.pointer("/scan/blocking"))
                .and_then(Value::as_bool)
        })
        .or_else(|| {
            root.and_then(|r| r.get("scanBlocking"))
                .and_then(Value::as_bool)
        })
    {
        return flag;
    }
    release
        .and_then(|r| r.pointer("/scan/decision"))
        .or_else(|| root.and_then(|r| r.pointer("/scan/decision")))
        .and_then(Value::as_str)
        .map(|s| {
            let norm = s.trim().to_ascii_lowercase();
            matches!(norm.as_str(), "block" | "blocked")
        })
        .unwrap_or(false)
}

fn compute_sorted_string_diff(current: &[String], next: &[String]) -> (Vec<String>, Vec<String>) {
    let current_set: BTreeSet<String> = current
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let next_set: BTreeSet<String> = next
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let added = next_set.difference(&current_set).cloned().collect();
    let removed = current_set.difference(&next_set).cloned().collect();
    (added, removed)
}

// ============================================================================
// Skill Lifecycle Request Builders & Response Parsers
// ============================================================================

/// Builds `POST /v1/extensions/skills/ingest-source` payload.
pub fn build_skill_ingest_source_request(
    source_kind: &str,
    locator: &str,
    owner_handle: Option<&str>,
    slug: Option<&str>,
) -> Result<Value, ContractError> {
    let op = "skill_ingest_source";
    let kind = require_non_empty(op, "sourceKind", source_kind)?.to_ascii_lowercase();
    match kind.as_str() {
        "github" => {
            let loc = require_non_empty(op, "locator", locator)?;
            Ok(json!({
                "sourceKind": "github",
                "locator": loc,
            }))
        }
        "clawhub" => {
            let owner = require_non_empty(op, "ownerHandle", owner_handle.unwrap_or(""))?;
            let sl = require_non_empty(op, "slug", slug.unwrap_or(locator))?;
            Ok(json!({
                "sourceKind": "clawhub",
                "ownerHandle": owner,
                "slug": sl,
            }))
        }
        other => Err(ContractError::InvalidContractValue {
            operation: op,
            field: "sourceKind",
            reason: format!("unsupported sourceKind '{other}' (expected 'github' or 'clawhub')"),
        }),
    }
}

/// Builds `POST /v1/extensions/skills/approvals` payload.
pub fn build_skill_approval_request(
    action: &str,
    release_id: &str,
    expected_content_digest: &str,
    expected_revision: Option<i64>,
    installation_id: Option<&str>,
    target_release_id: Option<&str>,
) -> Result<Value, ContractError> {
    let op = "skill_create_approval";
    let act = require_non_empty(op, "action", action)?;
    if !matches!(act, "install" | "enable" | "update" | "rollback") {
        return Err(ContractError::InvalidContractValue {
            operation: op,
            field: "action",
            reason: format!("unsupported approval action '{act}'"),
        });
    }
    let rel = require_non_empty(op, "releaseId", release_id)?;
    let digest = require_sha256(op, "expectedContentDigest", expected_content_digest)?;

    let mut map = serde_json::Map::new();
    map.insert("action".to_owned(), Value::String(act.to_owned()));
    map.insert("releaseId".to_owned(), Value::String(rel.to_owned()));
    map.insert(
        "expectedContentDigest".to_owned(),
        Value::String(digest.to_owned()),
    );

    if matches!(act, "enable" | "update" | "rollback") {
        let rev =
            require_positive_revision(op, "expectedRevision", expected_revision.unwrap_or(0))?;
        map.insert("expectedRevision".to_owned(), json!(rev));
        if let Some(inst) = installation_id.map(str::trim).filter(|s| !s.is_empty()) {
            map.insert("installationId".to_owned(), Value::String(inst.to_owned()));
        }
    }
    if matches!(act, "update" | "rollback") {
        let target = require_non_empty(op, "targetReleaseId", target_release_id.unwrap_or(""))?;
        map.insert(
            "targetReleaseId".to_owned(),
            Value::String(target.to_owned()),
        );
    }

    Ok(Value::Object(map))
}

/// Builds `POST /v1/extensions/skills/releases/{release_id}/install` payload.
pub fn build_skill_install_request(
    expected_content_digest: &str,
    approval_id: &str,
) -> Result<Value, ContractError> {
    let op = "skill_install";
    let digest = require_sha256(op, "expectedContentDigest", expected_content_digest)?;
    let approval = require_non_empty(op, "approvalId", approval_id)?;
    Ok(json!({
        "expectedContentDigest": digest,
        "approvalId": approval,
    }))
}

/// Builds `POST /v1/extensions/skills/installations/{installation_id}/enable` payload.
pub fn build_skill_enable_request(
    expected_revision: i64,
    expected_content_digest: &str,
    approval_id: &str,
) -> Result<Value, ContractError> {
    let op = "skill_enable";
    let rev = require_positive_revision(op, "expectedRevision", expected_revision)?;
    let digest = require_sha256(op, "expectedContentDigest", expected_content_digest)?;
    let approval = require_non_empty(op, "approvalId", approval_id)?;
    Ok(json!({
        "expectedRevision": rev,
        "expectedContentDigest": digest,
        "approvalId": approval,
    }))
}

/// Builds `POST /v1/extensions/skills/installations/{installation_id}/disable` or `/remove` payload.
pub fn build_skill_revision_request(expected_revision: i64) -> Result<Value, ContractError> {
    let rev = require_positive_revision("skill_revision", "expectedRevision", expected_revision)?;
    Ok(json!({
        "expectedRevision": rev,
    }))
}

/// Builds `POST /v1/extensions/skills/installations/{installation_id}/update` or `/rollback` payload.
pub fn build_skill_update_or_rollback_request(
    target_release_id: &str,
    expected_revision: i64,
    expected_content_digest: &str,
    approval_id: &str,
) -> Result<Value, ContractError> {
    let op = "skill_update_or_rollback";
    let target = require_non_empty(op, "targetReleaseId", target_release_id)?;
    let rev = require_positive_revision(op, "expectedRevision", expected_revision)?;
    let digest = require_sha256(op, "expectedContentDigest", expected_content_digest)?;
    let approval = require_non_empty(op, "approvalId", approval_id)?;
    Ok(json!({
        "targetReleaseId": target,
        "expectedRevision": rev,
        "expectedContentDigest": digest,
        "approvalId": approval,
    }))
}

/// Strictly parses `POST /v1/extensions/skills/ingest` or `/ingest-source` response.
/// Supports backend `receipt.result.release` envelope without fabricating fake IDs/statuses.
pub fn parse_skill_ingest_response(
    body: &str,
    source_type: &str,
) -> Result<SkillIngestJobSnapshot, ContractError> {
    let op = "parse_skill_ingest_response";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let receipt_result = v.pointer("/receipt/result");
    let release = receipt_result
        .and_then(|r| r.get("release"))
        .or_else(|| v.get("release"));

    let stage_id = release
        .and_then(|r| r.get("id"))
        .and_then(Value::as_str)
        .or_else(|| v.get("releaseId").and_then(Value::as_str))
        .or_else(|| v.get("stageId").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let job_id = v
        .pointer("/job/id")
        .and_then(Value::as_str)
        .or_else(|| v.pointer("/receipt/id").and_then(Value::as_str))
        .or_else(|| v.pointer("/receipt/receiptId").and_then(Value::as_str))
        .or_else(|| v.get("jobId").and_then(Value::as_str))
        .or_else(|| v.get("id").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| stage_id.clone())
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "job.id",
        })?;

    let content_digest = release
        .and_then(|r| r.get("contentDigest"))
        .and_then(Value::as_str)
        .or_else(|| v.get("contentDigest").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let status = v
        .pointer("/job/status")
        .and_then(Value::as_str)
        .or_else(|| release.and_then(|r| r.get("state")).and_then(Value::as_str))
        .or_else(|| v.pointer("/receipt/status").and_then(Value::as_str))
        .or_else(|| v.get("status").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "status",
        })?;

    let risk_level = release
        .and_then(|r| r.pointer("/scan/riskClass"))
        .and_then(Value::as_str)
        .or_else(|| {
            release
                .and_then(|r| r.pointer("/scan/decision"))
                .and_then(Value::as_str)
        })
        .or_else(|| v.get("riskLevel").and_then(Value::as_str))
        .map(str::to_owned);

    let approval_id = receipt_result
        .and_then(|r| r.get("approvalId"))
        .and_then(Value::as_str)
        .or_else(|| v.get("approvalId").and_then(Value::as_str))
        .map(str::to_owned);

    let skill_name = release
        .and_then(|r| r.pointer("/manifest/name"))
        .and_then(Value::as_str)
        .or_else(|| {
            release
                .and_then(|r| r.get("skillName"))
                .and_then(Value::as_str)
        })
        .or_else(|| release.and_then(|r| r.get("name")).and_then(Value::as_str))
        .or_else(|| v.get("skillName").and_then(Value::as_str))
        .or_else(|| v.pointer("/manifest/name").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let version = release
        .and_then(|r| r.pointer("/manifest/version"))
        .and_then(Value::as_str)
        .or_else(|| {
            release
                .and_then(|r| r.get("version"))
                .and_then(Value::as_str)
        })
        .or_else(|| v.get("version").and_then(Value::as_str))
        .or_else(|| v.pointer("/manifest/version").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let requested_capabilities = extract_requested_capabilities(release, Some(&v));
    let scan_blocking = extract_scan_blocking(release, Some(&v));

    Ok(SkillIngestJobSnapshot {
        job_id,
        source_type: source_type.to_owned(),
        status,
        stage_id,
        approval_id,
        risk_level,
        error: v.get("error").and_then(Value::as_str).map(str::to_owned),
        content_digest,
        policy_revision: receipt_result
            .and_then(|r| r.get("policyRevision"))
            .and_then(Value::as_str)
            .or_else(|| {
                release
                    .and_then(|r| r.get("policyRevision"))
                    .and_then(Value::as_str)
            })
            .map(str::to_owned),
        expires_at: receipt_result
            .and_then(|r| r.get("expiresAt"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        skill_name,
        version,
        requested_capabilities,
        scan_blocking,
    })
}

/// Parsed approval token returned from `POST /v1/extensions/skills/approvals`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSkillApproval {
    pub approval_id: String,
    pub expires_at: Option<String>,
    pub policy_revision: Option<String>,
}

/// Strictly parses `POST /v1/extensions/skills/approvals` (`receipt.result.approvalId`).
pub fn parse_skill_approval_response(body: &str) -> Result<ParsedSkillApproval, ContractError> {
    let op = "parse_skill_approval_response";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let result = v.pointer("/receipt/result").unwrap_or(&v);
    let approval_id = result
        .get("approvalId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "receipt.result.approvalId",
        })?
        .to_owned();

    Ok(ParsedSkillApproval {
        approval_id,
        expires_at: result
            .get("expiresAt")
            .and_then(Value::as_str)
            .map(str::to_owned),
        policy_revision: result
            .get("policyRevision")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

/// Parses `GET /v1/extensions/skills/installations`.
pub fn parse_skill_installations_response(
    body: &str,
) -> Result<Vec<InstalledSkillItem>, ContractError> {
    let op = "parse_skill_installations_response";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let arr = v
        .get("installations")
        .or_else(|| v.get("items"))
        .and_then(Value::as_array)
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "installations",
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(ContractError::MissingRequiredField {
                operation: op,
                field: "installations[].id",
            })?;
        let desired = item.get("desired").and_then(Value::as_str).unwrap_or("");
        let effective = item.get("effective").and_then(Value::as_str).unwrap_or("");
        let enabled = item
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| {
                effective.eq_ignore_ascii_case("enabled") || desired.eq_ignore_ascii_case("enabled")
            });
        let status = if !effective.is_empty() {
            effective.to_owned()
        } else if !desired.is_empty() {
            desired.to_owned()
        } else {
            item.get("status")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or(ContractError::MissingRequiredField {
                    operation: op,
                    field: "installations[].status",
                })?
                .to_owned()
        };
        let release_id = item
            .get("releaseId")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(ContractError::MissingRequiredField {
                operation: op,
                field: "installations[].releaseId",
            })?
            .to_owned();
        let record_version = item
            .get("recordVersion")
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
            })
            .filter(|&n| n >= 1)
            .ok_or(ContractError::MissingRequiredField {
                operation: op,
                field: "installations[].recordVersion",
            })?;
        let content_digest = item
            .get("approvedReleaseDigest")
            .or_else(|| item.get("contentDigest"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(ContractError::MissingRequiredField {
                operation: op,
                field: "installations[].contentDigest",
            })?
            .to_owned();
        out.push(InstalledSkillItem {
            id: id.to_owned(),
            name: item
                .get("skillName")
                .or_else(|| item.get("name"))
                .and_then(Value::as_str)
                .unwrap_or(id)
                .to_owned(),
            version: item
                .get("version")
                .or_else(|| item.get("policyRevision"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            enabled,
            status,
            release_id,
            record_version,
            content_digest,
            policy_revision: item
                .get("policyRevision")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            pending_approval_id: None,
        });
    }
    Ok(out)
}

/// Parses `GET /v1/extensions/skills/installations/{id}/history` (`releases[]`).
pub fn parse_skill_history_response(body: &str) -> Result<Vec<SkillVersionEntry>, ContractError> {
    let op = "parse_skill_history_response";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let arr = v
        .get("releases")
        .or_else(|| v.get("versions"))
        .or_else(|| v.get("items"))
        .and_then(Value::as_array)
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "releases",
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let release_id = item
            .get("id")
            .or_else(|| item.get("releaseId"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(ContractError::MissingRequiredField {
                operation: op,
                field: "releases[].id",
            })?
            .to_owned();
        let content_digest = item
            .get("contentDigest")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(ContractError::MissingRequiredField {
                operation: op,
                field: "releases[].contentDigest",
            })?
            .to_owned();
        let version = item
            .pointer("/manifest/version")
            .and_then(Value::as_str)
            .or_else(|| item.get("version").and_then(Value::as_str))
            .unwrap_or("")
            .to_owned();
        let status = item
            .get("state")
            .or_else(|| item.get("status"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(ContractError::MissingRequiredField {
                operation: op,
                field: "releases[].state",
            })?
            .to_owned();
        let installed_at = item
            .get("createdAt")
            .or_else(|| item.get("installedAt"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let skill_name = item
            .pointer("/manifest/name")
            .and_then(Value::as_str)
            .or_else(|| item.get("skillName").and_then(Value::as_str))
            .or_else(|| item.get("name").and_then(Value::as_str))
            .unwrap_or("")
            .trim()
            .to_owned();
        let requested_capabilities = extract_requested_capabilities(Some(item), None);
        let scan_blocking = extract_scan_blocking(Some(item), None);
        let trust_level = item
            .get("trustLevel")
            .or_else(|| item.pointer("/trust/level"))
            .or_else(|| item.pointer("/scan/riskClass"))
            .or_else(|| item.pointer("/scan/decision"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let dependencies = extract_dependencies(Some(item));
        let policy_revision = item
            .get("policyRevision")
            .or_else(|| item.pointer("/policy/revision"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        out.push(SkillVersionEntry {
            release_id,
            content_digest,
            version,
            status,
            installed_at,
            active: item.get("active").and_then(Value::as_bool).unwrap_or(false),
            skill_name,
            requested_capabilities,
            scan_blocking,
            trust_level,
            dependencies,
            policy_revision,
        });
    }
    Ok(out)
}

/// Strictly parses a staged skill release snapshot from ingest, stage, or job responses
/// (supports `receipt.result.release`, `release`, or top-level release object).
pub fn parse_skill_release_snapshot(body: &str) -> Result<SkillReleaseSnapshot, ContractError> {
    let op = "parse_skill_release_snapshot";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let receipt_result = v.pointer("/receipt/result");
    let rel = receipt_result
        .and_then(|r| r.get("release"))
        .or_else(|| v.get("release"))
        .unwrap_or(&v);

    let release_id = rel
        .get("id")
        .or_else(|| rel.get("releaseId"))
        .or_else(|| v.get("releaseId"))
        .or_else(|| v.get("stageId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "release.id",
        })?
        .to_owned();

    let content_digest = rel
        .get("contentDigest")
        .or_else(|| v.get("contentDigest"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "release.contentDigest",
        })?
        .to_owned();

    let state = rel
        .get("state")
        .or_else(|| rel.get("status"))
        .or_else(|| v.pointer("/job/status"))
        .or_else(|| v.get("status"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "release.state",
        })?
        .to_owned();

    let skill_name = rel
        .pointer("/manifest/name")
        .and_then(Value::as_str)
        .or_else(|| rel.get("skillName").and_then(Value::as_str))
        .or_else(|| rel.get("name").and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_owned();

    let version = rel
        .pointer("/manifest/version")
        .and_then(Value::as_str)
        .or_else(|| rel.get("version").and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_owned();

    let trust_level = rel
        .get("trustLevel")
        .or_else(|| rel.pointer("/trust/level"))
        .or_else(|| rel.pointer("/scan/riskClass"))
        .or_else(|| rel.pointer("/scan/decision"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();

    let policy_revision = rel
        .get("policyRevision")
        .or_else(|| receipt_result.and_then(|r| r.get("policyRevision")))
        .or_else(|| v.get("policyRevision"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();

    Ok(SkillReleaseSnapshot {
        release_id,
        skill_name,
        version,
        content_digest,
        state,
        trust_level,
        scan_blocking: extract_scan_blocking(Some(rel), Some(&v)),
        requested_capabilities: extract_requested_capabilities(Some(rel), Some(&v)),
        dependencies: extract_dependencies(Some(rel)),
        policy_revision,
    })
}

/// Computes deterministic `(added, removed)` capability diffs between installed and target releases.
#[must_use]
pub fn compute_capability_diff(
    installed_caps: &[String],
    target_caps: &[String],
) -> (Vec<String>, Vec<String>) {
    compute_sorted_string_diff(installed_caps, target_caps)
}

/// Fail-closed validation ensuring a candidate release target belongs to the selected installation
/// and represents a real, SHA-256-verified state transition (HF-02).
pub fn verify_skill_target_belongs_to_installation(
    installed: &InstalledSkillItem,
    target_skill_name: &str,
    target_release_id: &str,
    target_digest: &str,
) -> Result<(), ContractError> {
    let op = "verify_skill_target_belongs_to_installation";
    let rel_id = require_non_empty(op, "targetReleaseId", target_release_id)?;
    let _ = require_sha256(op, "targetDigest", target_digest)?;
    if rel_id == installed.release_id.trim() {
        return Err(ContractError::InvalidContractValue {
            operation: op,
            field: "targetReleaseId",
            reason: format!(
                "target release '{rel_id}' is already the active release for this installation"
            ),
        });
    }
    let installed_name = installed.name.trim();
    if installed_name.is_empty() {
        return Err(ContractError::MissingRequiredField {
            operation: op,
            field: "installedSkillName",
        });
    }
    let candidate_name = target_skill_name.trim();
    if candidate_name.is_empty() {
        return Err(ContractError::MissingRequiredField {
            operation: op,
            field: "targetSkillName",
        });
    }
    if !installed_name.eq_ignore_ascii_case(candidate_name) {
        return Err(ContractError::InvalidContractValue {
            operation: op,
            field: "targetSkillName",
            reason: format!(
                "cross-skill target mismatch: installation is '{installed_name}' but target release belongs to '{candidate_name}'"
            ),
        });
    }
    Ok(())
}

/// Builds an immutable, SHA-256-bound [`PendingWorkspaceConfirmation`] from a typed
/// [`WorkspaceOperationIntent`] (HF-03).
pub fn build_pending_confirmation(
    intent: WorkspaceOperationIntent,
    session_epoch: u64,
    request_generation: u64,
    title: String,
    detail: String,
    summary_rows: Vec<(String, String)>,
) -> Result<PendingWorkspaceConfirmation, ContractError> {
    let op = "build_pending_confirmation";
    let (action_kind, target_id) = match &intent {
        WorkspaceOperationIntent::SkillApproveRelease { stage_id, .. } => {
            ("skill_approve_release".to_owned(), stage_id.clone())
        }
        WorkspaceOperationIntent::SkillEnable {
            installation_id, ..
        } => ("skill_enable".to_owned(), installation_id.clone()),
        WorkspaceOperationIntent::SkillUpdate {
            installation_id, ..
        } => ("skill_update".to_owned(), installation_id.clone()),
        WorkspaceOperationIntent::SkillRollback {
            installation_id, ..
        } => ("skill_rollback".to_owned(), installation_id.clone()),
        WorkspaceOperationIntent::SkillRemove {
            installation_id, ..
        } => ("skill_remove".to_owned(), installation_id.clone()),
        WorkspaceOperationIntent::SkillRevoke {
            installation_id, ..
        } => ("skill_revoke".to_owned(), installation_id.clone()),
        WorkspaceOperationIntent::McpApprove { provider_id, .. } => {
            ("mcp_approve".to_owned(), provider_id.clone())
        }
        WorkspaceOperationIntent::McpPin { provider_id, .. } => {
            ("mcp_pin".to_owned(), provider_id.clone())
        }
        WorkspaceOperationIntent::McpEnable { provider_id, .. } => {
            ("mcp_enable".to_owned(), provider_id.clone())
        }
        WorkspaceOperationIntent::McpUpgrade { provider_id, .. } => {
            ("mcp_upgrade".to_owned(), provider_id.clone())
        }
        WorkspaceOperationIntent::McpRevoke { provider_id, .. } => {
            ("mcp_revoke".to_owned(), provider_id.clone())
        }
        WorkspaceOperationIntent::TaskApprovalDecide { approval_id, .. } => {
            ("task_approval_decide".to_owned(), approval_id.clone())
        }
        WorkspaceOperationIntent::MemoryDelete { memory_id, .. } => {
            ("memory_delete".to_owned(), memory_id.clone())
        }
        WorkspaceOperationIntent::MemoryConsentRevoke { consent_id, .. } => {
            ("memory_consent_revoke".to_owned(), consent_id.clone())
        }
        WorkspaceOperationIntent::NotifyDeleteBinding { binding_id } => {
            ("notify_delete_binding".to_owned(), binding_id.clone())
        }
        WorkspaceOperationIntent::NotifyOptOut { binding_id, .. } => {
            ("notify_opt_out".to_owned(), binding_id.clone())
        }
        WorkspaceOperationIntent::ArtifactDelete { artifact_id, .. } => {
            ("artifact_delete".to_owned(), artifact_id.clone())
        }
        WorkspaceOperationIntent::MultimodalRevokeArtifact { artifact_id } => {
            ("multimodal_revoke_artifact".to_owned(), artifact_id.clone())
        }
        WorkspaceOperationIntent::DeviceRevoke { session_id } => {
            ("device_revoke".to_owned(), session_id.clone())
        }
        WorkspaceOperationIntent::ExtractionRevoke { extraction_id } => {
            ("extraction_revoke".to_owned(), extraction_id.clone())
        }
        WorkspaceOperationIntent::ConnectorRevoke { connector_id } => {
            ("connector_revoke".to_owned(), connector_id.clone())
        }
        WorkspaceOperationIntent::EventRotateSecret { subscription_id } => {
            ("event_rotate_secret".to_owned(), subscription_id.clone())
        }
        WorkspaceOperationIntent::EventDelete { subscription_id } => {
            ("event_delete".to_owned(), subscription_id.clone())
        }
        WorkspaceOperationIntent::NotifySendLive { binding_id, .. } => {
            ("notify_send_live".to_owned(), binding_id.clone())
        }
        WorkspaceOperationIntent::NotifyDispatchPending { intent_ids } => (
            "notify_dispatch_pending".to_owned(),
            format!("pending:{}", intent_ids.len()),
        ),
        WorkspaceOperationIntent::DevDemoApprove { cycle_id, .. } => {
            ("dev_demo_approve".to_owned(), cycle_id.clone())
        }
        WorkspaceOperationIntent::LegacyRaw {
            action_kind,
            target_id,
            ..
        } => (action_kind.clone(), target_id.clone()),
    };

    let clean_action_kind = require_non_empty(op, "actionKind", &action_kind)?.to_owned();
    let clean_target_id = require_non_empty(op, "targetId", &target_id)?.to_owned();
    let payload_json = serde_json::to_string(&intent).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let payload_sha256 = sha256_hex(payload_json.as_bytes());
    let short_hash = &payload_sha256[..16.min(payload_sha256.len())];
    let intent_id = format!("{clean_action_kind}:{clean_target_id}:{short_hash}");

    Ok(PendingWorkspaceConfirmation {
        action_kind: clean_action_kind,
        target_id: clean_target_id,
        title,
        detail,
        payload_json,
        intent_id,
        captured_session_epoch: session_epoch,
        captured_request_generation: request_generation,
        summary_rows,
        intent: Some(intent),
        payload_sha256,
    })
}

/// Parses `GET /v1/extensions/skills/releases/{id}/files` (`files[].relativePath`, `byteSize`).
pub fn parse_skill_files_response(body: &str) -> Result<Vec<StagedSkillFileEntry>, ContractError> {
    let op = "parse_skill_files_response";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let arr = v
        .get("files")
        .or_else(|| v.get("items"))
        .and_then(Value::as_array)
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "files",
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(path) = item
            .get("relativePath")
            .or_else(|| item.get("path"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        out.push(StagedSkillFileEntry {
            path: path.to_owned(),
            size_bytes: item
                .get("byteSize")
                .or_else(|| item.get("sizeBytes"))
                .and_then(Value::as_u64)
                .unwrap_or(0),
            sha256: item
                .get("sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        });
    }
    Ok(out)
}

// ============================================================================
// MCP Lifecycle Request Builders & Response Parsers
// ============================================================================

/// Builds `POST /v1/mcp/providers/discover` payload.
pub fn build_mcp_discover_request(endpoint_url: &str) -> Result<Value, ContractError> {
    let url = require_non_empty("mcp_discover", "endpointUrl", endpoint_url)?;
    Ok(json!({
        "endpointUrl": url,
    }))
}

/// Builds `POST /v1/mcp/providers` payload (`RegisterMcpProviderRequest`).
pub fn build_mcp_register_request(
    provider_id: &str,
    display_name: &str,
    endpoint_url: &str,
    pinned_version: &str,
    auth_mode: Option<&str>,
    tool_schemas_json: Option<&str>,
) -> Result<Value, ContractError> {
    let op = "mcp_register";
    let pid = require_non_empty(op, "providerId", provider_id)?;
    let name = require_non_empty(op, "displayName", display_name)?;
    let url = require_non_empty(op, "endpointUrl", endpoint_url)?;
    let ver = require_non_empty(op, "pinnedVersion", pinned_version)?;
    if ver.eq_ignore_ascii_case("latest") {
        return Err(ContractError::InvalidContractValue {
            operation: op,
            field: "pinnedVersion",
            reason: "pinnedVersion cannot be 'latest'".to_owned(),
        });
    }
    let auth = auth_mode
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("none");

    let mut tool_schemas: Vec<Value> = Vec::new();
    let mut allowed_tools: Vec<String> = Vec::new();
    if let Some(raw_tools) = tool_schemas_json.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed: Value =
            serde_json::from_str(raw_tools).map_err(|e| ContractError::InvalidJson {
                operation: op,
                detail: e.to_string(),
            })?;
        let arr = parsed
            .as_array()
            .ok_or_else(|| ContractError::InvalidContractValue {
                operation: op,
                field: "toolSchemas",
                reason: "must be a JSON array of tool schema objects".to_owned(),
            })?;
        for item in arr {
            if let Some(tool_name) = item.get("name").and_then(Value::as_str) {
                allowed_tools.push(tool_name.to_owned());
            }
            tool_schemas.push(item.clone());
        }
    }

    Ok(json!({
        "providerId": pid,
        "displayName": name,
        "endpointUrl": url,
        "pinnedVersion": ver,
        "sourceKind": "manual",
        "transport": "streamable_http",
        "authMode": auth,
        "allowedTools": allowed_tools,
        "toolSchemas": tool_schemas,
        "manifest": {
            "providerId": pid,
            "displayName": name,
            "endpointUrl": url,
            "pinnedVersion": ver,
        },
    }))
}

/// Builds `POST /v1/mcp/providers/{providerId}/approve` or `/enable` payload.
pub fn build_mcp_approve_or_enable_request(
    expected_record_version: i64,
    expected_manifest_digest: &str,
    expected_schema_digest: &str,
) -> Result<Value, ContractError> {
    let op = "mcp_approve_or_enable";
    let rev = require_positive_revision(op, "expectedRecordVersion", expected_record_version)?;
    let manifest = require_sha256(op, "expectedManifestDigest", expected_manifest_digest)?;
    let schema = require_sha256(op, "expectedSchemaDigest", expected_schema_digest)?;
    Ok(json!({
        "expectedRecordVersion": rev,
        "expectedManifestDigest": manifest,
        "expectedSchemaDigest": schema,
    }))
}

/// Builds `POST /v1/mcp/providers/{providerId}/pin` payload (`PinMcpProviderRequest`).
pub fn build_mcp_pin_request(
    expected_record_version: i64,
    expected_schema_digest: &str,
    tools_json: &str,
) -> Result<Value, ContractError> {
    let op = "mcp_pin";
    let rev = require_positive_revision(op, "expectedRecordVersion", expected_record_version)?;
    let schema = require_sha256(op, "expectedSchemaDigest", expected_schema_digest)?;
    let raw = require_non_empty(op, "tools", tools_json)?;
    let parsed: Value = serde_json::from_str(raw).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| ContractError::InvalidContractValue {
            operation: op,
            field: "tools",
            reason: "must be a JSON array of tool schema objects".to_owned(),
        })?;
    if arr.is_empty() {
        return Err(ContractError::InvalidContractValue {
            operation: op,
            field: "tools",
            reason: "at least one tool schema is required to pin".to_owned(),
        });
    }
    let mut normalized_tools: Vec<Value> = Vec::with_capacity(arr.len());
    for tool in arr {
        let name = tool
            .get("name")
            .or_else(|| tool.get("sourceName"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ContractError::InvalidContractValue {
                operation: op,
                field: "tools",
                reason: "every tool schema must include a non-empty 'name' or 'sourceName'"
                    .to_owned(),
            })?;
        let mut obj = tool.as_object().cloned().unwrap_or_default();
        obj.insert("name".to_owned(), Value::String(name.to_owned()));
        obj.entry("inputSchema".to_owned())
            .or_insert_with(|| json!({ "type": "object", "properties": {} }));
        normalized_tools.push(Value::Object(obj));
    }
    Ok(json!({
        "expectedRecordVersion": rev,
        "expectedSchemaDigest": schema,
        "tools": normalized_tools,
    }))
}

/// Builds `POST /v1/mcp/providers/{providerId}/credentials` payload (`BindMcpCredentialRequest`).
pub fn build_mcp_credential_bind_request(header_name: &str, secret: &str) -> Result<Value, String> {
    let clean_header = header_name.trim();
    if clean_header.is_empty() {
        return Err(
            "Protocol error (mcp_bind_credentials): missing required field 'headerName'".to_owned(),
        );
    }
    if secret.trim().is_empty() {
        return Err(
            "Protocol error (mcp_bind_credentials): missing required field 'secret'".to_owned(),
        );
    }
    Ok(json!({
        "headerName": clean_header,
        "secret": secret,
    }))
}

/// Builds `POST /v1/mcp/providers/{providerId}/disable` payload.
pub fn build_mcp_disable_request(expected_record_version: i64) -> Result<Value, ContractError> {
    let rev = require_positive_revision(
        "mcp_disable",
        "expectedRecordVersion",
        expected_record_version,
    )?;
    Ok(json!({
        "expectedRecordVersion": rev,
    }))
}

/// Builds `POST /v1/mcp/providers/{providerId}/upgrade` payload (`UpgradeMcpProviderRequest`).
pub fn build_mcp_upgrade_request(
    expected_record_version: i64,
    endpoint_url: &str,
    pinned_version: &str,
    tool_schemas_json: Option<&str>,
) -> Result<Value, ContractError> {
    let op = "mcp_upgrade";
    let rev = require_positive_revision(op, "expectedRecordVersion", expected_record_version)?;
    let url = require_non_empty(op, "endpointUrl", endpoint_url)?;
    let ver = require_non_empty(op, "pinnedVersion", pinned_version)?;
    if ver.eq_ignore_ascii_case("latest") {
        return Err(ContractError::InvalidContractValue {
            operation: op,
            field: "pinnedVersion",
            reason: "pinnedVersion cannot be 'latest'".to_owned(),
        });
    }
    let mut tool_schemas: Vec<Value> = Vec::new();
    let mut allowed_tools: Vec<String> = Vec::new();
    if let Some(raw_tools) = tool_schemas_json.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed: Value =
            serde_json::from_str(raw_tools).map_err(|e| ContractError::InvalidJson {
                operation: op,
                detail: e.to_string(),
            })?;
        if let Some(arr) = parsed.as_array() {
            for item in arr {
                if let Some(name) = item
                    .get("name")
                    .or_else(|| item.get("sourceName"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    allowed_tools.push(name.to_owned());
                    let mut obj = item.as_object().cloned().unwrap_or_default();
                    obj.insert("name".to_owned(), Value::String(name.to_owned()));
                    obj.entry("inputSchema".to_owned())
                        .or_insert_with(|| json!({ "type": "object", "properties": {} }));
                    tool_schemas.push(Value::Object(obj));
                }
            }
        }
    }
    Ok(json!({
        "expectedRecordVersion": rev,
        "endpointUrl": url,
        "pinnedVersion": ver,
        "allowedTools": allowed_tools,
        "toolSchemas": tool_schemas,
        "manifest": {
            "endpointUrl": url,
            "pinnedVersion": ver,
        },
    }))
}

/// Parsed response from `POST /v1/mcp/providers/discover`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMcpDiscovery {
    pub provider_id: String,
    pub endpoint_url: String,
    pub schema_digest: String,
    pub tool_names: Vec<String>,
    pub tools_json: String,
}

/// Parses `POST /v1/mcp/providers/discover`.
pub fn parse_mcp_discover_response(body: &str) -> Result<ParsedMcpDiscovery, ContractError> {
    let op = "parse_mcp_discover_response";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let tools =
        v.get("tools")
            .and_then(Value::as_array)
            .ok_or(ContractError::MissingRequiredField {
                operation: op,
                field: "tools",
            })?;
    let tool_names: Vec<String> = tools
        .iter()
        .filter_map(|t| {
            t.get("name")
                .and_then(Value::as_str)
                .or_else(|| t.as_str())
                .map(str::to_owned)
        })
        .collect();
    let tools_json = serde_json::to_string(tools).unwrap_or_else(|_| "[]".to_owned());
    Ok(ParsedMcpDiscovery {
        provider_id: v
            .get("providerId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        endpoint_url: v
            .get("endpointUrl")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        schema_digest: v
            .get("schemaDigest")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        tool_names,
        tools_json,
    })
}

/// Parses `POST /v1/mcp/providers/discover` or `POST /v1/mcp/providers/{id}/discover`
/// into a structured [`McpDiscoverySnapshot`] (HF-05).
pub fn parse_mcp_discovery_snapshot(
    provider_id: Option<&str>,
    endpoint_url: &str,
    body: &str,
) -> Result<McpDiscoverySnapshot, ContractError> {
    let op = "parse_mcp_discovery_snapshot";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let target = v
        .get("discovery")
        .or_else(|| v.pointer("/receipt/result"))
        .unwrap_or(&v);
    let tools = target
        .get("tools")
        .or_else(|| target.get("toolSchemas"))
        .or_else(|| v.get("tools"))
        .or_else(|| v.get("toolSchemas"))
        .and_then(Value::as_array)
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "tools",
        })?;
    let tool_names: Vec<String> = tools
        .iter()
        .filter_map(|t| {
            t.get("name")
                .or_else(|| t.get("sourceName"))
                .and_then(Value::as_str)
                .or_else(|| t.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .collect();
    let tools_json = serde_json::to_string(tools).unwrap_or_else(|_| "[]".to_owned());
    let resolved_provider_id = provider_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            target
                .get("providerId")
                .or_else(|| v.get("providerId"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
        .to_owned();
    let resolved_endpoint_url = target
        .get("endpointUrl")
        .or_else(|| target.get("endpoint"))
        .or_else(|| v.get("endpointUrl"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| endpoint_url.trim())
        .to_owned();
    let transport = target
        .get("transport")
        .or_else(|| v.get("transport"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("streamable_http")
        .to_owned();
    let protocol_revision = target
        .get("protocolRevision")
        .or_else(|| target.get("protocolVersion"))
        .or_else(|| v.get("protocolRevision"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let server_name = target
        .get("serverName")
        .or_else(|| target.pointer("/serverInfo/name"))
        .or_else(|| v.get("serverName"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let server_version = target
        .get("serverVersion")
        .or_else(|| target.pointer("/serverInfo/version"))
        .or_else(|| v.get("serverVersion"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let schema_digest = target
        .get("schemaDigest")
        .or_else(|| target.get("manifestDigest"))
        .or_else(|| v.get("schemaDigest"))
        .or_else(|| v.get("manifestDigest"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let discovery_generation = target
        .get("discoveryGeneration")
        .or_else(|| v.get("discoveryGeneration"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let matches_pinned_schema = target
        .get("matchesPinnedSchema")
        .or_else(|| v.get("matchesPinnedSchema"))
        .and_then(Value::as_bool);

    Ok(McpDiscoverySnapshot {
        provider_id: resolved_provider_id,
        endpoint_url: resolved_endpoint_url,
        transport,
        protocol_revision,
        server_name,
        server_version,
        schema_digest,
        tools_json,
        tool_names,
        discovery_generation,
        matches_pinned_schema,
    })
}

/// Computes deterministic `(added, removed)` tool name diffs for MCP schema drift review (HF-05).
#[must_use]
pub fn compute_mcp_schema_diff(
    current_tools: &[String],
    next_tools: &[String],
) -> (Vec<String>, Vec<String>) {
    compute_sorted_string_diff(current_tools, next_tools)
}

/// Parses `GET /v1/mcp/providers` preserving slug `providerId`, `recordVersion`, and digests.
pub fn parse_mcp_providers_response(body: &str) -> Result<Vec<McpProviderItem>, ContractError> {
    let op = "parse_mcp_providers_response";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let arr = v
        .get("providers")
        .or_else(|| v.get("items"))
        .and_then(Value::as_array)
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "providers",
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let provider_id = item
            .get("providerId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(provider_id);
        let (Some(id), Some(slug)) = (id, provider_id.or(id)) else {
            continue;
        };
        let effective_state = item
            .get("effectiveState")
            .or_else(|| item.get("state"))
            .or_else(|| item.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("registered");
        let approval_status = item
            .get("approvalStatus")
            .and_then(Value::as_str)
            .unwrap_or("");
        let enabled = item
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| effective_state.eq_ignore_ascii_case("enabled"));
        let approved = item
            .get("approved")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| {
                approval_status.eq_ignore_ascii_case("approved")
                    || matches!(
                        effective_state.to_ascii_lowercase().as_str(),
                        "approved" | "pinned" | "enabled"
                    )
            });
        let status = if effective_state.eq_ignore_ascii_case("revoked")
            || effective_state.eq_ignore_ascii_case("enabled")
        {
            effective_state.to_owned()
        } else if approval_status.eq_ignore_ascii_case("approved") {
            "approved".to_owned()
        } else {
            effective_state.to_owned()
        };
        let pinned_tools_json = item
            .get("pinnedTools")
            .or_else(|| item.get("toolSchemas"))
            .and_then(Value::as_array)
            .map(|a| serde_json::to_string(a).unwrap_or_else(|_| "[]".to_owned()))
            .unwrap_or_default();
        out.push(McpProviderItem {
            id: id.to_owned(),
            provider_id: slug.to_owned(),
            name: item
                .get("displayName")
                .or_else(|| item.get("name"))
                .and_then(Value::as_str)
                .unwrap_or(slug)
                .to_owned(),
            endpoint: item
                .get("endpointUrl")
                .or_else(|| item.get("endpoint"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            enabled,
            approved,
            status,
            pinned_version: item
                .get("pinnedVersion")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            record_version: item
                .get("recordVersion")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            manifest_digest: item
                .get("manifestDigest")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            schema_digest: item
                .get("schemaDigest")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            pinned_tools_json,
        });
    }
    Ok(out)
}

// ============================================================================
// Multimodal E2E Request Builders & Response Parsers
// ============================================================================

/// Builds `POST /v1/multimodal/artifacts/{artifact_id}/jobs` payload (`CreateJobRequest`).
pub fn build_multimodal_create_job_request(
    requested_fields: &[String],
    allow_local_ocr: bool,
    idempotency_key: &str,
) -> Result<Value, ContractError> {
    let op = "multimodal_create_job";
    let idem = require_non_empty(op, "idempotencyKey", idempotency_key)?;
    if requested_fields.is_empty() {
        return Err(ContractError::InvalidContractValue {
            operation: op,
            field: "requestedFields",
            reason: "at least one requested field is required".to_owned(),
        });
    }
    Ok(json!({
        "requestedFields": requested_fields,
        "allowLocalOcr": allow_local_ocr,
        "idempotencyKey": idem,
    }))
}

/// Strictly parsed multimodal job response (`jobId` + `status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMultimodalJob {
    pub job_id: String,
    pub artifact_id: Option<String>,
    pub status: String,
    pub summary: String,
}

/// Strictly parses multimodal job create/run/cancel responses.
/// Fails closed if camelCase `jobId` or `status` is missing (zero fallback to `artifactId` or `"QUEUED"`).
pub fn parse_multimodal_job_response(body: &str) -> Result<ParsedMultimodalJob, ContractError> {
    let op = "parse_multimodal_job_response";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let target = v.get("job").unwrap_or(&v);
    let job_id = target
        .get("jobId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "jobId",
        })?
        .to_owned();
    let status = target
        .get("status")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "status",
        })?
        .to_owned();
    let artifact_id = target
        .get("artifactId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let summary = target
        .get("summary")
        .or_else(|| target.get("errorMessage"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    Ok(ParsedMultimodalJob {
        job_id,
        artifact_id,
        status,
        summary,
    })
}

/// Parsed response from `GET /v1/multimodal/artifacts/{id}/context`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMultimodalContext {
    pub job_id: Option<String>,
    pub chunks: Vec<String>,
    pub anchored_count: usize,
    pub unverified_count: usize,
}

/// Parses `GET /v1/multimodal/artifacts/{id}/context`.
pub fn parse_multimodal_context_response(
    body: &str,
) -> Result<ParsedMultimodalContext, ContractError> {
    let op = "parse_multimodal_context_response";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let arr =
        v.get("chunks")
            .and_then(Value::as_array)
            .ok_or(ContractError::MissingRequiredField {
                operation: op,
                field: "chunks",
            })?;
    let mut chunks = Vec::with_capacity(arr.len());
    let mut anchored = 0usize;
    let mut unverified = 0usize;
    for chunk in arr {
        let text = chunk
            .get("text")
            .or_else(|| chunk.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let anchor = chunk
            .get("anchor")
            .or_else(|| chunk.get("chunkId"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if !anchor.is_empty() {
            anchored += 1;
        } else {
            unverified += 1;
        }
        if !text.is_empty() {
            if anchor.is_empty() {
                chunks.push(text.to_owned());
            } else {
                chunks.push(format!("[{anchor}] {text}"));
            }
        }
    }
    Ok(ParsedMultimodalContext {
        job_id: v.get("jobId").and_then(Value::as_str).map(str::to_owned),
        chunks,
        anchored_count: anchored,
        unverified_count: unverified,
    })
}

/// Builds `POST /v1/multimodal/artifacts/{id}/answer` payload.
pub fn build_multimodal_answer_request(question: &str) -> Result<Value, ContractError> {
    let q = require_non_empty("multimodal_answer", "question", question)?;
    Ok(json!({ "question": q }))
}

/// Parsed response from `POST /v1/multimodal/artifacts/{id}/answer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMultimodalAnswer {
    pub answer: String,
    pub status: String,
    pub citations: Vec<String>,
    pub anchored_count: usize,
}

/// Parses `POST /v1/multimodal/artifacts/{id}/answer`.
pub fn parse_multimodal_answer_response(
    body: &str,
) -> Result<ParsedMultimodalAnswer, ContractError> {
    let op = "parse_multimodal_answer_response";
    let v: Value = serde_json::from_str(body).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let answer = v
        .get("answer")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "answer",
        })?
        .to_owned();
    let status = v
        .get("status")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ContractError::MissingRequiredField {
            operation: op,
            field: "status",
        })?
        .to_owned();
    let mut citations = Vec::new();
    if let Some(arr) = v.get("citations").and_then(Value::as_array) {
        for c in arr {
            let chunk_id = c
                .get("chunkId")
                .or_else(|| c.get("anchor"))
                .or_else(|| c.get("fieldKey"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let quote = c
                .get("quote")
                .or_else(|| c.get("excerpt"))
                .or_else(|| c.get("rawText"))
                .or_else(|| c.get("normalized"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !chunk_id.is_empty() && !quote.is_empty() {
                citations.push(format!("[{chunk_id}] {quote}"));
            } else if !chunk_id.is_empty() {
                citations.push(format!("[{chunk_id}]"));
            } else if !quote.is_empty() {
                citations.push(quote.to_owned());
            } else if let Some(s) = c.as_str().filter(|s| !s.is_empty()) {
                citations.push(s.to_owned());
            }
        }
    }
    let anchored_count = citations.len();
    Ok(ParsedMultimodalAnswer {
        answer,
        status,
        citations,
        anchored_count,
    })
}

/// Builds strict `POST /v1/tasks` (`TaskSubmitCommandV1`, `extra="forbid"`) payload for multimodal handoff.
/// Never includes `artifact_ids` (which violates `extra="forbid"`).
pub fn build_multimodal_handoff_task_request(
    goal: &str,
    profile: Option<&str>,
    model: Option<&str>,
) -> Result<Value, ContractError> {
    let op = "multimodal_handoff_task";
    let g = require_non_empty(op, "goal", goal)?;
    let prof = profile
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let mut map = serde_json::Map::new();
    map.insert("schemaVersion".to_owned(), Value::String("1.0".to_owned()));
    map.insert("goal".to_owned(), Value::String(g.to_owned()));
    map.insert("profile".to_owned(), Value::String(prof.to_owned()));
    if let Some(m) = model.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert("model".to_owned(), Value::String(m.to_owned()));
    }
    Ok(Value::Object(map))
}

/// Builds `POST /v1/campaigns/{id}/{action}` payload (`expectedControlVersion`).
pub fn build_campaign_control_request(
    expected_control_version: i64,
) -> Result<Value, ContractError> {
    let rev = require_positive_revision(
        "campaign_control",
        "expectedControlVersion",
        expected_control_version,
    )?;
    Ok(json!({ "expectedControlVersion": rev }))
}

/// Builds `POST /v1/notifications/bindings/{id}/consent` payload (`granted`).
pub fn build_notify_consent_request(granted: bool) -> Value {
    json!({ "granted": granted })
}

/// Builds `POST /v1/events/subscriptions/{id}/dry-run` payload (`payload` dict).
pub fn build_event_dry_run_request(payload: Value) -> Result<Value, ContractError> {
    if !payload.is_object() {
        return Err(ContractError::InvalidContractValue {
            operation: "event_dry_run",
            field: "payload",
            reason: "payload must be a JSON object".to_owned(),
        });
    }
    Ok(json!({ "payload": payload }))
}

/// Builds `POST /v1/tasks/{id}/approvals/{approvalId}/decision` (`ApprovalDecisionCommandV1`).
/// Builds `POST /v1/tasks/{taskId}/steer` payload (`TaskSteerCommandV1`).
/// Builds `POST /v1/artifacts/generated` payload (`GenerationRequestV1`) with strict per-format plan.
pub fn build_artifact_generate_request(
    format: &str,
    title: &str,
    prompt: &str,
) -> Result<Value, ContractError> {
    let op = "artifact_generate";
    let t = require_non_empty(op, "title", title)?;
    let p = require_non_empty(op, "prompt", prompt)?;
    let fmt = match format.trim().to_ascii_lowercase().as_str() {
        "html" | "pdf" | "docx" | "xlsx" | "pptx" | "svg" | "png" => {
            format.trim().to_ascii_lowercase()
        }
        other => {
            return Err(ContractError::InvalidContractValue {
                operation: op,
                field: "format",
                reason: format!("unsupported artifact format '{other}'"),
            });
        }
    };
    let plan = match fmt.as_str() {
        "html" => json!({
            "format": "html",
            "title": t,
            "sections": [{ "heading": t, "paragraphs": [p] }],
        }),
        "pdf" => json!({
            "format": "pdf",
            "title": t,
            "blocks": [{ "kind": "paragraph", "text": p }],
        }),
        "docx" => json!({
            "format": "docx",
            "title": t,
            "blocks": [{ "kind": "paragraph", "text": p }],
        }),
        "pptx" => json!({
            "format": "pptx",
            "title": t,
            "slides": [{ "layout": "title_content", "title": t, "bullets": [p] }],
        }),
        "xlsx" => json!({
            "format": "xlsx",
            "title": t,
            "sheets": [{ "name": "Summary", "rows": [[t, p]] }],
        }),
        "svg" | "png" => json!({
            "format": fmt,
            "title": t,
            "categories": [t],
            "series": [{ "name": "Value", "values": [1.0] }],
        }),
        _ => unreachable!(),
    };
    Ok(json!({
        "format": fmt,
        "fileName": format!("{t}.{fmt}"),
        "plan": plan,
    }))
}

pub fn build_task_steer_request(
    goal: &str,
    expected_goal_revision: i64,
) -> Result<Value, ContractError> {
    let op = "task_steer";
    let g = require_non_empty(op, "goal", goal)?;
    let rev = require_positive_revision(op, "expectedGoalRevision", expected_goal_revision)?;
    Ok(json!({
        "schemaVersion": "1.0",
        "goal": g,
        "expectedGoalRevision": rev.to_string(),
    }))
}

pub fn build_approval_decision_request(
    decision: &str,
    expected_record_version: i64,
    request_sha256: Option<&str>,
) -> Result<Value, ContractError> {
    let op = "task_approval_decide";
    let rev = require_positive_revision(op, "expectedRecordVersion", expected_record_version)?;
    let sha = require_sha256(op, "requestSha256", request_sha256.unwrap_or(""))?;
    let norm = match decision.trim().to_ascii_uppercase().as_str() {
        "APPROVE" | "APPROVED" => "APPROVED",
        "DENY" | "REJECT" | "REJECTED" => "REJECTED",
        other => {
            return Err(ContractError::InvalidContractValue {
                operation: op,
                field: "decision",
                reason: format!("unsupported decision '{other}'"),
            });
        }
    };
    Ok(json!({
        "schemaVersion": "1.0",
        "decision": norm,
        "expectedRecordVersion": rev.to_string(),
        "requestSha256": sha,
    }))
}

/// Target scope for structured artifact revisions (`SPEC-GAP-0067` / R12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactRevisionTarget {
    Full,
    Slide {
        slide_number: u32,
    },
    Page {
        page_index: u32,
    },
    Section {
        section_index: u32,
    },
    Sheet {
        sheet_name: String,
        cell_ref: Option<String>,
    },
}

fn validate_xlsx_cell_ref(op: &'static str, raw: &str) -> Result<String, ContractError> {
    let trimmed = raw.trim().to_ascii_uppercase();
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_uppercase() {
        i += 1;
    }
    let row_part = if i < trimmed.len() { &trimmed[i..] } else { "" };
    if i == 0
        || i > 3
        || row_part.is_empty()
        || row_part.len() > 5
        || row_part.starts_with('0')
        || !row_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ContractError::InvalidContractValue {
            operation: op,
            field: "cellRef",
            reason: format!("invalid A1 cell coordinate '{raw}'"),
        });
    }
    Ok(trimmed)
}

fn parse_scalar_cell_value(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.starts_with('=') {
        return json!({ "kind": "formula", "formula": trimmed });
    }
    if trimmed.eq_ignore_ascii_case("true") {
        return Value::Bool(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return Value::Bool(false);
    }
    let no_commas = trimmed.replace(',', "");
    if let Ok(n) = no_commas.parse::<i64>() {
        return Value::Number(n.into());
    }
    if let Ok(f) = no_commas.parse::<f64>()
        && let Some(num) = serde_json::Number::from_f64(f)
    {
        return Value::Number(num);
    }
    Value::String(trimmed.to_owned())
}

/// Builds `POST /v1/artifacts/generated/{id}/revise` (`RevisionRequestV1`, `extra="forbid"`).
///
/// Supports full-document instruction revisions as well as targeted slide, page, section,
/// sheet, and cell patches so the backend applies real structural edits rather than no-ops.
pub fn build_artifact_revise_request(
    format: Option<&str>,
    title: Option<&str>,
    instruction: &str,
    target: Option<&ArtifactRevisionTarget>,
    target_content: Option<&str>,
) -> Result<Value, ContractError> {
    let op = "artifact_revise";
    let fmt = format
        .map(|f| f.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let instr = instruction.trim();
    let opt_title = title.map(str::trim).filter(|s| !s.is_empty());
    let opt_content = target_content.map(str::trim).filter(|s| !s.is_empty());

    if instr.is_empty() && opt_title.is_none() && opt_content.is_none() {
        return Err(ContractError::MissingRequiredField {
            operation: op,
            field: "instruction",
        });
    }

    let mut obj = serde_json::Map::new();
    obj.insert("schemaVersion".to_owned(), Value::String("1.0".to_owned()));
    obj.insert(
        "editMode".to_owned(),
        Value::String("plan_regeneration".to_owned()),
    );
    if !instr.is_empty() {
        obj.insert(
            "instruction".to_owned(),
            Value::String(instr.chars().take(1000).collect()),
        );
    }

    match target.unwrap_or(&ArtifactRevisionTarget::Full) {
        ArtifactRevisionTarget::Full => {
            if let Some(t) = opt_title {
                obj.insert(
                    "title".to_owned(),
                    Value::String(t.chars().take(300).collect()),
                );
            }
        }
        ArtifactRevisionTarget::Slide { slide_number } => {
            if *slide_number == 0 || *slide_number > 100 {
                return Err(ContractError::InvalidContractValue {
                    operation: op,
                    field: "slideIndex",
                    reason: "slideIndex must be between 1 and 100".to_owned(),
                });
            }
            if !fmt.is_empty() && fmt != "pptx" {
                return Err(ContractError::InvalidContractValue {
                    operation: op,
                    field: "slideIndex",
                    reason: format!("slide target requires pptx format (got '{fmt}')"),
                });
            }
            if opt_title.is_some() || opt_content.is_some() {
                let bullets: Vec<String> = opt_content
                    .map(|c| {
                        c.lines()
                            .map(str::trim)
                            .filter(|l| !l.is_empty())
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                obj.insert(
                    "slideUpdates".to_owned(),
                    json!([{
                        "slideNumber": slide_number,
                        "slide": {
                            "layout": "title_content",
                            "title": opt_title.unwrap_or("Updated Slide"),
                            "bullets": bullets,
                        }
                    }]),
                );
            } else {
                let scoped = format!("Slide {slide_number}: {instr}");
                obj.insert(
                    "instruction".to_owned(),
                    Value::String(scoped.chars().take(1000).collect()),
                );
            }
        }
        ArtifactRevisionTarget::Section { section_index } => {
            if *section_index == 0 || *section_index > 100 {
                return Err(ContractError::InvalidContractValue {
                    operation: op,
                    field: "sectionIndex",
                    reason: "sectionIndex must be between 1 and 100".to_owned(),
                });
            }
            if !fmt.is_empty() && !matches!(fmt.as_str(), "html" | "docx" | "pdf") {
                return Err(ContractError::InvalidContractValue {
                    operation: op,
                    field: "sectionIndex",
                    reason: format!("section target requires html/docx/pdf format (got '{fmt}')"),
                });
            }
            if opt_title.is_some() || opt_content.is_some() {
                let mut patch = serde_json::Map::new();
                patch.insert("sectionIndex".to_owned(), json!(section_index));
                if let Some(h) = opt_title {
                    patch.insert("newHeading".to_owned(), Value::String(h.to_owned()));
                }
                if let Some(c) = opt_content {
                    let paras: Vec<String> = c
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(ToOwned::to_owned)
                        .collect();
                    if !paras.is_empty() {
                        patch.insert("paragraphs".to_owned(), json!(paras));
                    }
                }
                obj.insert(
                    "sectionUpdates".to_owned(),
                    Value::Array(vec![Value::Object(patch)]),
                );
            } else {
                let scoped = format!("Section {section_index}: {instr}");
                obj.insert(
                    "instruction".to_owned(),
                    Value::String(scoped.chars().take(1000).collect()),
                );
            }
        }
        ArtifactRevisionTarget::Page { page_index } => {
            if *page_index == 0 || *page_index > 100 {
                return Err(ContractError::InvalidContractValue {
                    operation: op,
                    field: "pageIndex",
                    reason: "pageIndex must be between 1 and 100".to_owned(),
                });
            }
            if !fmt.is_empty() && !matches!(fmt.as_str(), "docx" | "pdf" | "html") {
                return Err(ContractError::InvalidContractValue {
                    operation: op,
                    field: "pageIndex",
                    reason: format!("page target requires docx/pdf/html format (got '{fmt}')"),
                });
            }
            if opt_title.is_some() || opt_content.is_some() {
                let mut patch = serde_json::Map::new();
                patch.insert("sectionIndex".to_owned(), json!(page_index));
                if let Some(h) = opt_title {
                    patch.insert("newHeading".to_owned(), Value::String(h.to_owned()));
                }
                if let Some(c) = opt_content {
                    let paras: Vec<String> = c
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(ToOwned::to_owned)
                        .collect();
                    if !paras.is_empty() {
                        patch.insert("paragraphs".to_owned(), json!(paras));
                    }
                }
                obj.insert(
                    "pageUpdates".to_owned(),
                    Value::Array(vec![Value::Object(patch)]),
                );
            } else {
                let scoped = format!("Page {page_index}: {instr}");
                obj.insert(
                    "instruction".to_owned(),
                    Value::String(scoped.chars().take(1000).collect()),
                );
            }
        }
        ArtifactRevisionTarget::Sheet {
            sheet_name,
            cell_ref,
        } => {
            let sname = require_non_empty(op, "sheetName", sheet_name)?;
            if sname.len() > 31 {
                return Err(ContractError::InvalidContractValue {
                    operation: op,
                    field: "sheetName",
                    reason: "sheetName must be <= 31 characters".to_owned(),
                });
            }
            if !fmt.is_empty() && fmt != "xlsx" {
                return Err(ContractError::InvalidContractValue {
                    operation: op,
                    field: "sheetName",
                    reason: format!("sheet target requires xlsx format (got '{fmt}')"),
                });
            }
            if let Some(raw_cell) = cell_ref.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let coord = validate_xlsx_cell_ref(op, raw_cell)?;
                let cell_val = opt_content.or(opt_title).unwrap_or(instr);
                obj.insert(
                    "cellUpdates".to_owned(),
                    json!([{
                        "sheet": sname,
                        "cell": coord,
                        "value": parse_scalar_cell_value(cell_val),
                    }]),
                );
            } else if opt_title.is_some() || opt_content.is_some() {
                let mut patch = serde_json::Map::new();
                patch.insert("name".to_owned(), Value::String(sname.to_owned()));
                if let Some(new_name) = opt_title {
                    patch.insert("newName".to_owned(), Value::String(new_name.to_owned()));
                }
                if let Some(c) = opt_content {
                    let append_rows: Vec<Vec<Value>> = c
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(|line| line.split(',').map(parse_scalar_cell_value).collect())
                        .collect();
                    if !append_rows.is_empty() {
                        patch.insert("appendRows".to_owned(), json!(append_rows));
                    }
                }
                obj.insert(
                    "sheetUpdates".to_owned(),
                    Value::Array(vec![Value::Object(patch)]),
                );
            } else {
                let scoped = format!("Sheet '{sname}': {instr}");
                obj.insert(
                    "instruction".to_owned(),
                    Value::String(scoped.chars().take(1000).collect()),
                );
            }
        }
    }

    Ok(Value::Object(obj))
}

/// Builds `POST /v1/artifacts/generated/{id}/rollback` payload.
pub fn build_artifact_rollback_request(
    target_artifact_id: Option<&str>,
    target_version: Option<i64>,
) -> Result<Value, ContractError> {
    let op = "artifact_rollback";
    if let Some(tid) = target_artifact_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(json!({ "targetArtifactId": tid }));
    }
    if let Some(ver) = target_version {
        if ver < 1 {
            return Err(ContractError::InvalidContractValue {
                operation: op,
                field: "targetVersion",
                reason: "targetVersion must be >= 1".to_owned(),
            });
        }
        return Ok(json!({ "targetVersion": ver }));
    }
    Err(ContractError::MissingRequiredField {
        operation: op,
        field: "targetArtifactId",
    })
}

/// Parses `repairState` and `inspection` from any artifact detail/generate/revise/preview response.
#[must_use]
pub fn parse_artifact_repair_state(
    val: &Value,
) -> Option<client_core::product_workspace::ArtifactRepairStateSnapshot> {
    let repair_obj = val
        .get("repairState")
        .or_else(|| val.get("manifest").and_then(|m| m.get("repairState")));
    let inspection_obj = val.get("inspection");
    if repair_obj.is_none() && inspection_obj.is_none() {
        return None;
    }
    let rounds_attempted = repair_obj
        .and_then(|r| r.get("roundsAttempted"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let repaired = repair_obj
        .and_then(|r| r.get("repaired"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rolled_back = repair_obj
        .and_then(|r| r.get("rolledBack"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let original_defect_count = repair_obj
        .and_then(|r| r.get("originalArtifact"))
        .and_then(|o| o.get("defectCount"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let final_defect_count = repair_obj
        .and_then(|r| r.get("verifiedRevision"))
        .and_then(|v| v.get("defectCount"))
        .and_then(Value::as_u64)
        .or_else(|| {
            inspection_obj
                .and_then(|i| i.get("defects"))
                .and_then(Value::as_array)
                .map(|a| a.len() as u64)
        })
        .unwrap_or(0) as usize;
    let rejected_count = repair_obj
        .and_then(|r| r.get("rejectedRevisions"))
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    let passed = repair_obj
        .and_then(|r| r.get("verifiedRevision"))
        .and_then(|v| v.get("passed"))
        .and_then(Value::as_bool)
        .or_else(|| {
            inspection_obj
                .and_then(|i| i.get("passed"))
                .and_then(Value::as_bool)
        })
        .unwrap_or(true);
    let status = if rolled_back {
        "rolled_back".to_owned()
    } else if repaired {
        "repaired".to_owned()
    } else if !passed {
        "failed".to_owned()
    } else {
        "verified".to_owned()
    };
    let defects = inspection_obj
        .and_then(|i| i.get("defects"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .take(20)
                .map(|d| {
                    let code = d.get("code").and_then(Value::as_str).unwrap_or("DEFECT");
                    let loc = d
                        .get("location")
                        .and_then(Value::as_str)
                        .unwrap_or("document");
                    let msg = d.get("message").and_then(Value::as_str).unwrap_or("");
                    if msg.is_empty() {
                        format!("{code} @ {loc}")
                    } else {
                        format!("{code} @ {loc}: {msg}")
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    Some(
        client_core::product_workspace::ArtifactRepairStateSnapshot {
            status,
            rounds_attempted,
            repaired,
            rolled_back,
            original_defect_count,
            final_defect_count,
            defects_fixed: original_defect_count.saturating_sub(final_defect_count),
            rejected_count,
            passed,
            defects,
        },
    )
}

/// Parses `GET /v1/artifacts/generated/{id}` into version lineage and repair state.
pub fn parse_artifact_detail_response(
    raw: &str,
) -> Result<
    (
        Vec<client_core::product_workspace::ArtifactVersionItem>,
        Option<client_core::product_workspace::ArtifactRepairStateSnapshot>,
    ),
    ContractError,
> {
    let op = "artifact_detail";
    let val: Value = serde_json::from_str(raw).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let active_id = val
        .get("artifact")
        .and_then(|a| a.get("artifactId").or_else(|| a.get("id")))
        .and_then(Value::as_str)
        .unwrap_or("");
    let versions = val
        .get("versions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let vid = v
                        .get("artifactId")
                        .or_else(|| v.get("id"))
                        .and_then(Value::as_str)?
                        .to_owned();
                    let ver = v.get("version").and_then(Value::as_i64).unwrap_or(1);
                    let sha = v
                        .get("sha256")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let sha_prefix: String = sha.chars().take(12).collect();
                    let file_name = v
                        .get("fileName")
                        .and_then(Value::as_str)
                        .unwrap_or(&vid)
                        .to_owned();
                    let created_at = v
                        .get("createdAt")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let status = v
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("ready")
                        .to_owned();
                    let byte_size = v.get("byteSize").and_then(Value::as_u64).unwrap_or(0);
                    let parent_artifact_id = v
                        .get("parentArtifactId")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    Some(client_core::product_workspace::ArtifactVersionItem {
                        is_active: !active_id.is_empty() && vid == active_id,
                        artifact_id: vid,
                        version: ver,
                        parent_artifact_id,
                        file_name,
                        sha256: sha,
                        byte_size,
                        status,
                        summary: format!("v{ver} ({sha_prefix})"),
                        created_at,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let repair_state = parse_artifact_repair_state(&val);
    Ok((versions, repair_state))
}

/// Parses `GET /v1/artifacts/generated/{id}/compare?other_id=...`.
pub fn parse_artifact_compare_response(
    raw: &str,
) -> Result<client_core::product_workspace::ArtifactComparisonSnapshot, ContractError> {
    let op = "artifact_compare";
    let val: Value = serde_json::from_str(raw).map_err(|e| ContractError::InvalidJson {
        operation: op,
        detail: e.to_string(),
    })?;
    let base = val.get("baseArtifact");
    let other = val.get("otherArtifact");
    let plan_diff = val.get("planDiff");
    let insp_diff = val.get("inspectionDiff");
    let str_list = |obj: Option<&Value>, key: &str| -> Vec<String> {
        obj.and_then(|o| o.get(key))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(client_core::product_workspace::ArtifactComparisonSnapshot {
        base_artifact_id: base
            .and_then(|b| b.get("artifactId"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        base_version: base
            .and_then(|b| b.get("version"))
            .and_then(Value::as_i64)
            .unwrap_or(0),
        other_artifact_id: other
            .and_then(|o| o.get("artifactId"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        other_version: other
            .and_then(|o| o.get("version"))
            .and_then(Value::as_i64)
            .unwrap_or(0),
        same_version_group: val
            .get("sameVersionGroup")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        sha256_changed: val
            .get("sha256Changed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        byte_size_delta: val
            .get("byteSizeDelta")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        title_changed: plan_diff
            .and_then(|d| d.get("titleChanged"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        base_title: plan_diff
            .and_then(|d| d.get("baseTitle"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        other_title: plan_diff
            .and_then(|d| d.get("otherTitle"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        added_elements: str_list(plan_diff, "addedElements"),
        changed_elements: str_list(plan_diff, "changedElements"),
        removed_elements: str_list(plan_diff, "removedElements"),
        base_passed: insp_diff
            .and_then(|i| i.get("basePassed"))
            .and_then(Value::as_bool)
            .unwrap_or(true),
        other_passed: insp_diff
            .and_then(|i| i.get("otherPassed"))
            .and_then(Value::as_bool)
            .unwrap_or(true),
        defect_count_delta: insp_diff
            .and_then(|i| i.get("defectCountDelta"))
            .and_then(Value::as_i64)
            .unwrap_or(0),
    })
}

/// Parses structured FastAPI error responses from `/v1/artifacts/generated/*`.
#[must_use]
pub fn parse_artifact_error_detail(
    http_status: u16,
    val_opt: Option<&Value>,
) -> client_core::product_workspace::ArtifactErrorDetail {
    if let Some(val) = val_opt {
        let detail = val.get("detail").unwrap_or(val);
        if let Some(obj) = detail.as_object() {
            let code = obj
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("ARTIFACT_ERROR")
                .to_owned();
            let message = obj
                .get("message")
                .or_else(|| obj.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or(&code)
                .to_owned();
            let retryable = obj
                .get("retryable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let fields = obj
                .get("fields")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            return client_core::product_workspace::ArtifactErrorDetail {
                code,
                message,
                retryable,
                fields,
            };
        }
        if let Some(s) = detail.as_str() {
            return client_core::product_workspace::ArtifactErrorDetail {
                code: format!("HTTP_{http_status}"),
                message: s.to_owned(),
                retryable: http_status == 429 || http_status >= 500,
                fields: Vec::new(),
            };
        }
    }
    client_core::product_workspace::ArtifactErrorDetail {
        code: format!("HTTP_{http_status}"),
        message: "request rejected".to_owned(),
        retryable: http_status == 429 || http_status >= 500,
        fields: Vec::new(),
    }
}

/// Builds `POST /v1/devices/{id}/consents` (`ConsentUpdateRequest`, `extra="forbid"`).
pub fn build_device_consent_request(
    capability_kind: &str,
    granted: bool,
    target_scope: Value,
) -> Result<Value, ContractError> {
    let op = "device_consent";
    let cap = require_non_empty(op, "capabilityKind", capability_kind)?;
    if !target_scope.is_object() {
        return Err(ContractError::InvalidContractValue {
            operation: op,
            field: "targetScope",
            reason: "targetScope must be a JSON object".to_owned(),
        });
    }
    Ok(json!({
        "capabilityKind": cap,
        "granted": granted,
        "targetScope": target_scope,
    }))
}

/// Builds `POST /v1/connectors/providers/{id}/oauth/start` payload (`redirectUri`).
/// Rejects fragments or userinfo to prevent open-redirect or credential-in-URI abuse (SPEC-GAP-0046).
pub fn build_connector_oauth_start_request(redirect_uri: &str) -> Result<Value, ContractError> {
    let uri = require_non_empty("connector_oauth_start", "redirectUri", redirect_uri)?;
    if uri.contains('#') || uri.contains('@') {
        return Err(ContractError::InvalidContractValue {
            operation: "connector_oauth_start",
            field: "redirectUri",
            reason: "redirectUri must not contain fragments or userinfo".to_owned(),
        });
    }
    Ok(json!({ "redirectUri": uri }))
}

/// Parsed response from `POST /v1/connectors/providers/{id}/oauth/start` (R16-07 / SPEC-GAP-0046).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorOAuthStartResponse {
    pub authorization_url: String,
    pub state: String,
    pub provider_id: String,
}

/// Parses `POST /v1/connectors/providers/{id}/oauth/start` response and validates scheme safety.
pub fn parse_connector_oauth_start_response(
    raw: &str,
    fallback_provider_id: &str,
) -> Result<ConnectorOAuthStartResponse, ContractError> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| ContractError::InvalidContractValue {
            operation: "connector_oauth_start_response",
            field: "body",
            reason: e.to_string(),
        })?;
    let auth_url = val
        .get("authorizationUrl")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if !(auth_url.starts_with("https://") || auth_url.starts_with("http://")) {
        return Err(ContractError::InvalidContractValue {
            operation: "connector_oauth_start_response",
            field: "authorizationUrl",
            reason: "authorizationUrl must be an http(s) URL".to_owned(),
        });
    }
    let state = val
        .get("state")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let provider_id = val
        .get("providerId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_provider_id)
        .to_owned();
    Ok(ConnectorOAuthStartResponse {
        authorization_url: auth_url.to_owned(),
        state,
        provider_id,
    })
}

/// Validates a browser `postMessage` OAuth callback event strictly against same-origin policy (R16-07).
/// Rejects cross-origin messages, unexpected message types, or malformed provider IDs.
pub fn validate_oauth_callback_post_message(
    event_origin: &str,
    expected_origin: &str,
    msg_type: &str,
    provider_id: &str,
    code: &str,
    state: &str,
    redirect_uri: &str,
) -> Result<(String, Value), ContractError> {
    if event_origin.trim().is_empty() || event_origin.trim() != expected_origin.trim() {
        return Err(ContractError::InvalidContractValue {
            operation: "connector_oauth_callback_message",
            field: "origin",
            reason: "cross-origin postMessage rejected".to_owned(),
        });
    }
    if msg_type.trim() != "aiagent:oauth_callback" {
        return Err(ContractError::InvalidContractValue {
            operation: "connector_oauth_callback_message",
            field: "type",
            reason: "unexpected postMessage type".to_owned(),
        });
    }
    let pid = require_non_empty(
        "connector_oauth_callback_message",
        "providerId",
        provider_id,
    )?;
    if pid.len() > 64
        || !pid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ContractError::InvalidContractValue {
            operation: "connector_oauth_callback_message",
            field: "providerId",
            reason: "invalid providerId".to_owned(),
        });
    }
    let payload = build_connector_oauth_callback_request(code, state, redirect_uri)?;
    Ok((pid.to_owned(), payload))
}

/// Builds `POST /v1/connectors/providers/{id}/oauth/callback` payload (`code`, `state`, `redirectUri`).
pub fn build_connector_oauth_callback_request(
    code: &str,
    state: &str,
    redirect_uri: &str,
) -> Result<Value, ContractError> {
    let code_v = require_non_empty("connector_oauth_callback", "code", code)?;
    let state_v = require_non_empty("connector_oauth_callback", "state", state)?;
    let uri_v = require_non_empty("connector_oauth_callback", "redirectUri", redirect_uri)?;
    if uri_v.contains('#') || uri_v.contains('@') {
        return Err(ContractError::InvalidContractValue {
            operation: "connector_oauth_callback",
            field: "redirectUri",
            reason: "redirectUri must not contain fragments or userinfo".to_owned(),
        });
    }
    Ok(json!({
        "code": code_v,
        "state": state_v,
        "redirectUri": uri_v,
    }))
}

/// Builds `POST /v1/connectors/providers/{id}/credentials` payload for API-key connectors
/// (including query-param auth such as Keepa `?key=` or Rakuten `?applicationId=`).
/// Secrets are never persisted in client state or re-displayed after submission.
pub fn build_connector_api_key_bind_request(
    api_key: &str,
    granted_scopes: &[&str],
    query_param_name: Option<&str>,
) -> Result<Value, ContractError> {
    let key = require_non_empty("connector_credentials_bind", "apiKey", api_key)?;
    if granted_scopes.is_empty() {
        return Err(ContractError::InvalidContractValue {
            operation: "connector_credentials_bind",
            field: "grantedScopes",
            reason: "at least one granted scope is required".to_owned(),
        });
    }
    let mut obj = json!({
        "credentialType": "api_key",
        "apiKey": key,
        "grantedScopes": granted_scopes,
    });
    if let Some(q) = query_param_name.map(str::trim).filter(|s| !s.is_empty()) {
        if !q.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(ContractError::InvalidContractValue {
                operation: "connector_credentials_bind",
                field: "queryParamName",
                reason: "queryParamName must be alphanumeric/underscore".to_owned(),
            });
        }
        obj["queryParamName"] = json!(q);
    }
    Ok(obj)
}

/// Validates that `provider_id` is one of the 3 canonical X Connector v2 providers.
fn validate_x_provider_id(op: &'static str, provider_id: &str) -> Result<String, ContractError> {
    let pid = provider_id.trim();
    match pid {
        "twifork" | "twscrape" | "official_x_api" => Ok(pid.to_owned()),
        _ => Err(ContractError::InvalidContractValue {
            operation: op,
            field: "provider_id",
            reason: "must be one of twifork, twscrape, official_x_api".to_owned(),
        }),
    }
}

/// Builds `POST /v1/connectors/x/providers/{provider_id}/toggle` payload.
pub fn build_x_provider_toggle_request(enabled: bool) -> Value {
    json!({ "enabled": enabled })
}

/// Builds `POST /v1/connectors/x/handoff/start` payload (strictly no manual cookies).
pub fn build_x_handoff_start_request(
    provider_id: &str,
    user_consent_attested: bool,
    purpose: &str,
    read_scope: bool,
    write_scope: bool,
) -> Result<Value, ContractError> {
    let pid = validate_x_provider_id("x_handoff_start", provider_id)?;
    if pid == "official_x_api" {
        return Err(ContractError::InvalidContractValue {
            operation: "x_handoff_start",
            field: "provider_id",
            reason: "official_x_api must use standard OAuth flow, not unofficial Browser Handoff"
                .to_owned(),
        });
    }
    let purp = require_non_empty("x_handoff_start", "purpose", purpose)?;
    Ok(json!({
        "provider_id": pid,
        "user_consent_attested": user_consent_attested,
        "purpose": purp,
        "read_scope": read_scope,
        "write_scope": write_scope,
    }))
}

/// Builds `POST /v1/connectors/x/handoff/complete` payload (strictly via handoff_id/browser_session_id).
pub fn build_x_handoff_complete_request(
    handoff_id: &str,
    browser_session_id: Option<&str>,
    provider_id: &str,
    write_scope_granted: bool,
) -> Result<Value, ContractError> {
    let hid = require_non_empty("x_handoff_complete", "handoff_id", handoff_id)?;
    let pid = validate_x_provider_id("x_handoff_complete", provider_id)?;
    let mut obj = serde_json::Map::new();
    obj.insert("handoff_id".to_owned(), json!(hid));
    obj.insert("provider_id".to_owned(), json!(pid));
    obj.insert("write_scope_granted".to_owned(), json!(write_scope_granted));
    if let Some(bsid) = browser_session_id.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("browser_session_id".to_owned(), json!(bsid));
    }
    Ok(Value::Object(obj))
}

/// Builds `POST /v1/connectors/x/handoff/abort` payload.
pub fn build_x_handoff_abort_request(
    handoff_id: &str,
    provider_id: &str,
    browser_session_id: Option<&str>,
) -> Result<Value, ContractError> {
    let hid = require_non_empty("x_handoff_abort", "handoff_id", handoff_id)?;
    let pid = validate_x_provider_id("x_handoff_abort", provider_id)?;
    let mut obj = serde_json::Map::new();
    obj.insert("handoff_id".to_owned(), json!(hid));
    obj.insert("provider_id".to_owned(), json!(pid));
    if let Some(bsid) = browser_session_id.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("browser_session_id".to_owned(), json!(bsid));
    }
    Ok(Value::Object(obj))
}

/// Builds `POST /v1/connectors/x/disconnect` payload.
pub fn build_x_disconnect_request(provider_id: Option<&str>) -> Result<Value, ContractError> {
    match provider_id {
        Some(raw) if !raw.trim().is_empty() => {
            let pid = validate_x_provider_id("x_disconnect", raw)?;
            Ok(json!({ "provider_id": pid }))
        }
        _ => Ok(json!({})),
    }
}

/// Builds `POST /v1/connectors/x/monitors` payload.
pub fn build_x_monitor_create_request(
    transport: &str,
    monitor_kind: &str,
    query: &str,
    interval_s: f64,
    user_consent_attested: bool,
) -> Result<Value, ContractError> {
    let tr = match transport.trim() {
        "x_twifork_poll" | "x_twscrape_poll" | "x_official_poll" => transport.trim(),
        _ => {
            return Err(ContractError::InvalidContractValue {
                operation: "x_monitor_create",
                field: "transport",
                reason: "must be x_twifork_poll, x_twscrape_poll, or x_official_poll".to_owned(),
            });
        }
    };
    let mk = match monitor_kind.trim() {
        "keyword_watch" | "account_watch" | "reply_watch" => monitor_kind.trim(),
        _ => {
            return Err(ContractError::InvalidContractValue {
                operation: "x_monitor_create",
                field: "monitor_kind",
                reason: "must be keyword_watch, account_watch, or reply_watch".to_owned(),
            });
        }
    };
    let q = require_non_empty("x_monitor_create", "query", query)?;
    let clamped_interval = if interval_s.is_finite() {
        interval_s.clamp(10.0, 86400.0)
    } else {
        60.0
    };
    Ok(json!({
        "transport": tr,
        "monitor_kind": mk,
        "query": q,
        "purpose": "monitoring",
        "interval_s": clamped_interval,
        "user_consent_attested": user_consent_attested,
    }))
}

/// Parses `POST /v1/connectors/x/handoff/start` response into `XHandoffActiveState`.
pub fn parse_x_handoff_start_response(
    raw: &str,
) -> Result<client_core::product_workspace::XHandoffActiveState, ContractError> {
    let root: Value = serde_json::from_str(raw).map_err(|e| ContractError::InvalidJson {
        operation: "x_handoff_start",
        detail: e.to_string(),
    })?;
    let handoff_id = root
        .get("handoff_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ContractError::MissingRequiredField {
            operation: "x_handoff_start",
            field: "handoff_id",
        })?
        .to_owned();
    let provider_id = root
        .get("provider_id")
        .and_then(|v| v.as_str())
        .unwrap_or("twifork")
        .to_owned();
    let login_url = root
        .get("login_url")
        .and_then(|v| v.as_str())
        .unwrap_or("https://x.com/i/flow/login")
        .to_owned();
    let browser_session_id = root
        .get("browser_session_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let state = root
        .get("state")
        .and_then(|v| v.as_str())
        .unwrap_or("waiting_user_login")
        .to_owned();
    let expires_at = root
        .get("expires_at")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    Ok(client_core::product_workspace::XHandoffActiveState {
        handoff_id,
        provider_id,
        login_url,
        browser_session_id,
        state,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const SAMPLE_SHA_2: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    #[test]
    fn skill_approval_and_install_builders_enforce_digest_and_revision() {
        let approval =
            build_skill_approval_request("install", "rel-1", SAMPLE_SHA, None, None, None)
                .expect("valid install approval");
        assert_eq!(approval["action"], "install");
        assert_eq!(approval["releaseId"], "rel-1");
        assert_eq!(approval["expectedContentDigest"], SAMPLE_SHA);

        assert!(
            build_skill_approval_request("install", "rel-1", "not-a-sha", None, None, None)
                .is_err()
        );
        assert!(
            build_skill_approval_request("enable", "rel-1", SAMPLE_SHA, None, None, None).is_err()
        );

        let install = build_skill_install_request(SAMPLE_SHA, "apr-1").expect("valid install");
        assert_eq!(install["expectedContentDigest"], SAMPLE_SHA);
        assert_eq!(install["approvalId"], "apr-1");

        let enable = build_skill_enable_request(2, SAMPLE_SHA, "apr-2").expect("valid enable");
        assert_eq!(enable["expectedRevision"], 2);
        assert_eq!(enable["approvalId"], "apr-2");
        assert!(build_skill_enable_request(0, SAMPLE_SHA, "apr-2").is_err());

        let upd = build_skill_update_or_rollback_request("rel-2", 3, SAMPLE_SHA, "apr-3")
            .expect("valid update");
        assert_eq!(upd["targetReleaseId"], "rel-2");
        assert_eq!(upd["expectedRevision"], 3);
    }

    #[test]
    fn skill_parsers_read_nested_receipt_and_fail_closed_on_missing_fields() {
        let ingest_json = json!({
            "receipt": {
                "receiptId": "rcpt-1",
                "status": "STAGED",
                "result": {
                    "release": {
                        "id": "rel-42",
                        "contentDigest": SAMPLE_SHA,
                        "state": "staged",
                        "scan": { "riskClass": "low" }
                    }
                }
            }
        })
        .to_string();
        let snap = parse_skill_ingest_response(&ingest_json, "zip").expect("valid ingest");
        assert_eq!(snap.stage_id.as_deref(), Some("rel-42"));
        assert_eq!(snap.content_digest.as_deref(), Some(SAMPLE_SHA));
        assert_eq!(snap.status, "staged");

        assert!(parse_skill_ingest_response("{}", "zip").is_err());

        let approval_json = json!({
            "receipt": {
                "result": {
                    "approvalId": "apr-99",
                    "expiresAt": "2026-12-09T00:00:00Z",
                    "policyRevision": "pol-1"
                }
            }
        })
        .to_string();
        let parsed_apr = parse_skill_approval_response(&approval_json).expect("valid approval");
        assert_eq!(parsed_apr.approval_id, "apr-99");
        assert!(parse_skill_approval_response(r#"{"receipt":{"result":{}}}"#).is_err());
    }

    #[test]
    fn mcp_builders_enforce_pinned_version_digests_and_tool_schemas() {
        assert!(
            build_mcp_register_request(
                "my-mcp",
                "My MCP",
                "https://mcp.example.test",
                "latest",
                None,
                None,
            )
            .is_err()
        );
        let reg = build_mcp_register_request(
            "my-mcp",
            "My MCP",
            "https://mcp.example.test",
            "1.2.0",
            Some("none"),
            Some(r#"[{"name":"echo","description":"Echo","inputSchema":{"type":"object"}}]"#),
        )
        .expect("valid register");
        assert_eq!(reg["providerId"], "my-mcp");
        assert_eq!(reg["pinnedVersion"], "1.2.0");
        assert_eq!(reg["sourceKind"], "manual");
        assert_eq!(reg["transport"], "streamable_http");

        let apr = build_mcp_approve_or_enable_request(1, SAMPLE_SHA, SAMPLE_SHA_2)
            .expect("valid approve");
        assert_eq!(apr["expectedRecordVersion"], 1);
        assert_eq!(apr["expectedManifestDigest"], SAMPLE_SHA);
        assert_eq!(apr["expectedSchemaDigest"], SAMPLE_SHA_2);

        let pin = build_mcp_pin_request(
            2,
            SAMPLE_SHA_2,
            r#"[{"name":"echo","description":"Echo","inputSchema":{"type":"object"}}]"#,
        )
        .expect("valid pin");
        assert_eq!(pin["expectedRecordVersion"], 2);
        assert_eq!(pin["tools"].as_array().unwrap().len(), 1);
        assert!(build_mcp_pin_request(2, SAMPLE_SHA_2, "[]").is_err());

        let dis = build_mcp_disable_request(3).expect("valid disable");
        assert_eq!(dis["expectedRecordVersion"], 3);
    }

    #[test]
    fn multimodal_builders_and_parsers_are_strict_camel_case_and_fail_closed() {
        let req = build_multimodal_create_job_request(&["summary".to_owned()], false, "mm-idem-1")
            .expect("valid create job");
        assert_eq!(req["idempotencyKey"], "mm-idem-1");
        assert!(build_multimodal_create_job_request(&[], false, "").is_err());

        let job_json = json!({
            "jobId": "job-123",
            "artifactId": "art-456",
            "status": "QUEUED"
        })
        .to_string();
        let parsed = parse_multimodal_job_response(&job_json).expect("valid job");
        assert_eq!(parsed.job_id, "job-123");
        assert_eq!(parsed.status, "QUEUED");

        // Must NEVER fall back to artifactId or default status!
        assert!(parse_multimodal_job_response(r#"{"artifactId":"art-456"}"#).is_err());
        assert!(parse_multimodal_job_response(r#"{"jobId":"job-123"}"#).is_err());

        // TaskSubmitCommandV1 handoff must NEVER contain artifact_ids
        let handoff = build_multimodal_handoff_task_request("Analyze doc", None, None)
            .expect("valid handoff");
        assert_eq!(handoff["schemaVersion"], "1.0");
        assert!(handoff.get("artifact_ids").is_none());
    }

    #[test]
    fn r11_emit_contract_samples_for_cross_lang_parity() {
        let samples = vec![
            ("skill_ingest_github", build_skill_ingest_source_request("github", "https://github.com/org/repo", None, None).unwrap()),
            ("skill_ingest_clawhub", build_skill_ingest_source_request("clawhub", "", Some("alice"), Some("demo-skill")).unwrap()),
            ("skill_approval", build_skill_approval_request("install", "rel-1", SAMPLE_SHA, None, None, None).unwrap()),
            ("skill_install", build_skill_install_request(SAMPLE_SHA, "apr-1").unwrap()),
            ("skill_enable", build_skill_enable_request(1, SAMPLE_SHA, "apr-2").unwrap()),
            ("skill_disable", build_skill_revision_request(2).unwrap()),
            ("skill_update", build_skill_update_or_rollback_request("rel-2", 2, SAMPLE_SHA, "apr-3").unwrap()),
            ("mcp_discover", build_mcp_discover_request("https://mcp.example.test/rpc").unwrap()),
            (
                "mcp_register",
                build_mcp_register_request(
                    "demo-mcp",
                    "Demo MCP",
                    "https://mcp.example.test/rpc",
                    "1.0.0",
                    Some("none"),
                    Some(r#"[{"name":"echo","description":"Echo input","inputSchema":{"type":"object"}}]"#),
                )
                .unwrap(),
            ),
            ("mcp_approve", build_mcp_approve_or_enable_request(1, SAMPLE_SHA, SAMPLE_SHA_2).unwrap()),
            (
                "mcp_pin",
                build_mcp_pin_request(
                    2,
                    SAMPLE_SHA_2,
                    r#"[{"name":"echo","description":"Echo input","inputSchema":{"type":"object"}}]"#,
                )
                .unwrap(),
            ),
            ("mcp_disable", build_mcp_disable_request(3).unwrap()),
            (
                "mcp_upgrade",
                build_mcp_upgrade_request(
                    4,
                    "https://mcp.example.test/rpc",
                    "1.1.0",
                    Some(r#"[{"name":"echo","description":"Echo input","inputSchema":{"type":"object"}}]"#),
                )
                .unwrap(),
            ),
            (
                "mm_handoff",
                build_multimodal_handoff_task_request("Analyze multimodal artifact art-1", Some("default"), None).unwrap(),
            ),
            (
                "approval_decision",
                build_approval_decision_request("APPROVED", 1, Some(SAMPLE_SHA)).unwrap(),
            ),
            (
                "task_steer",
                build_task_steer_request("R11 steer verification", 1).unwrap(),
            ),
            (
                "artifact_html",
                build_artifact_generate_request("html", "R11 Artifact Report", "Generate summary").unwrap(),
            ),
            (
                "artifact_revise",
                build_artifact_revise_request(
                    Some("html"),
                    Some("R11 Artifact Report v2"),
                    "Refine executive summary",
                    Some(&ArtifactRevisionTarget::Full),
                    None,
                )
                .unwrap(),
            ),
        ];
        for (name, val) in samples {
            println!("R11_CONTRACT_SAMPLE:{name}={}", val);
        }
    }

    #[test]
    fn hf02_skill_ingest_history_and_release_snapshot_populate_metadata_and_scan_blocking() {
        let ingest_json = json!({
            "receipt": {
                "receiptId": "rcpt-hf02",
                "status": "STAGED",
                "result": {
                    "policyRevision": "pol-v4",
                    "release": {
                        "id": "rel-100",
                        "contentDigest": SAMPLE_SHA,
                        "state": "staged",
                        "trustLevel": "reviewed",
                        "manifest": {
                            "name": "repo-auditor",
                            "version": "2.1.0",
                            "permissions": ["fs:read", "net:https"],
                            "dependencies": ["core-utils"]
                        },
                        "scan": {
                            "decision": "block",
                            "riskClass": "high"
                        }
                    }
                }
            }
        })
        .to_string();

        let job = parse_skill_ingest_response(&ingest_json, "github").expect("valid ingest");
        assert_eq!(job.skill_name.as_deref(), Some("repo-auditor"));
        assert_eq!(job.version.as_deref(), Some("2.1.0"));
        assert_eq!(
            job.requested_capabilities,
            vec!["fs:read".to_owned(), "net:https".to_owned()]
        );
        assert!(job.scan_blocking);
        assert_eq!(job.policy_revision.as_deref(), Some("pol-v4"));

        let release = parse_skill_release_snapshot(&ingest_json).expect("valid release snapshot");
        assert_eq!(release.release_id, "rel-100");
        assert_eq!(release.skill_name, "repo-auditor");
        assert_eq!(release.version, "2.1.0");
        assert_eq!(release.content_digest, SAMPLE_SHA);
        assert_eq!(release.state, "staged");
        assert_eq!(release.trust_level, "reviewed");
        assert!(release.scan_blocking);
        assert_eq!(
            release.requested_capabilities,
            vec!["fs:read".to_owned(), "net:https".to_owned()]
        );
        assert_eq!(release.dependencies, vec!["core-utils".to_owned()]);
        assert_eq!(release.policy_revision, "pol-v4");

        // Fail-closed on missing required release fields.
        assert!(parse_skill_release_snapshot("{}").is_err());

        let history_json = json!({
            "releases": [
                {
                    "id": "rel-99",
                    "contentDigest": SAMPLE_SHA_2,
                    "state": "installed",
                    "createdAt": "2026-12-08T00:00:00Z",
                    "active": true,
                    "policyRevision": "pol-v3",
                    "manifest": {
                        "name": "repo-auditor",
                        "version": "2.0.0",
                        "capabilities": ["fs:read"],
                        "dependencies": ["base-lib"]
                    },
                    "scan": {
                        "blocking": false,
                        "riskClass": "low"
                    }
                }
            ]
        })
        .to_string();

        let history = parse_skill_history_response(&history_json).expect("valid history");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].skill_name, "repo-auditor");
        assert_eq!(
            history[0].requested_capabilities,
            vec!["fs:read".to_owned()]
        );
        assert_eq!(history[0].dependencies, vec!["base-lib".to_owned()]);
        assert!(!history[0].scan_blocking);
        assert_eq!(history[0].trust_level, "low");
        assert_eq!(history[0].policy_revision, "pol-v3");
    }

    #[test]
    fn hf02_capability_diff_and_target_verification_enforce_cross_skill_guard() {
        let installed_caps = vec![
            "net:http".to_owned(),
            "fs:read".to_owned(),
            "fs:read".to_owned(),
        ];
        let target_caps = vec![
            "proc:exec".to_owned(),
            "fs:read".to_owned(),
            "env:read".to_owned(),
        ];
        let (added, removed) = compute_capability_diff(&installed_caps, &target_caps);
        assert_eq!(added, vec!["env:read".to_owned(), "proc:exec".to_owned()]);
        assert_eq!(removed, vec!["net:http".to_owned()]);

        let installed = InstalledSkillItem {
            id: "inst-1".to_owned(),
            name: "Repo-Auditor".to_owned(),
            version: "1.0.0".to_owned(),
            enabled: true,
            status: "enabled".to_owned(),
            release_id: "rel-1".to_owned(),
            record_version: 2,
            content_digest: SAMPLE_SHA.to_owned(),
            policy_revision: "pol-1".to_owned(),
            pending_approval_id: None,
        };

        // Valid same-skill update (case-insensitive trimmed name match).
        assert!(
            verify_skill_target_belongs_to_installation(
                &installed,
                " repo-auditor ",
                "rel-2",
                SAMPLE_SHA_2,
            )
            .is_ok()
        );

        // Reject empty target release ID.
        assert!(
            verify_skill_target_belongs_to_installation(
                &installed,
                "repo-auditor",
                "   ",
                SAMPLE_SHA_2,
            )
            .is_err()
        );

        // Reject invalid SHA-256 digest.
        assert!(
            verify_skill_target_belongs_to_installation(
                &installed,
                "repo-auditor",
                "rel-2",
                "not-a-valid-sha",
            )
            .is_err()
        );

        // Reject no-op update/rollback targeting the currently active release.
        assert!(
            verify_skill_target_belongs_to_installation(
                &installed,
                "repo-auditor",
                "rel-1",
                SAMPLE_SHA_2,
            )
            .is_err()
        );

        // Reject cross-skill target mismatch.
        assert!(
            verify_skill_target_belongs_to_installation(
                &installed,
                "totally-different-skill",
                "rel-2",
                SAMPLE_SHA_2,
            )
            .is_err()
        );

        // Reject empty or whitespace target_skill_name fail-closed.
        assert!(
            verify_skill_target_belongs_to_installation(&installed, "", "rel-2", SAMPLE_SHA_2)
                .is_err()
        );
        assert!(
            verify_skill_target_belongs_to_installation(&installed, "   ", "rel-2", SAMPLE_SHA_2)
                .is_err()
        );

        // Reject empty installed skill name fail-closed.
        let mut unnamed_installed = installed.clone();
        unnamed_installed.name = "   ".to_owned();
        assert!(
            verify_skill_target_belongs_to_installation(
                &unnamed_installed,
                "repo-auditor",
                "rel-2",
                SAMPLE_SHA_2,
            )
            .is_err()
        );
    }

    #[test]
    fn hf05_mcp_credential_bind_request_validates_and_matches_backend_contract() {
        let payload = build_mcp_credential_bind_request("  X-API-Key  ", "secret-token-value")
            .expect("valid credential bind payload");
        assert_eq!(payload["headerName"], "X-API-Key");
        assert_eq!(payload["secret"], "secret-token-value");
        assert_eq!(payload.as_object().unwrap().len(), 2);

        assert!(build_mcp_credential_bind_request("", "secret-token-value").is_err());
        assert!(build_mcp_credential_bind_request("   ", "secret-token-value").is_err());
        assert!(build_mcp_credential_bind_request("Authorization", "").is_err());
        assert!(build_mcp_credential_bind_request("Authorization", "   ").is_err());
    }

    #[test]
    fn hf03_pending_confirmation_hashes_intent_and_detects_tampering_or_epoch_drift() {
        let intent = WorkspaceOperationIntent::SkillUpdate {
            installation_id: "inst-42".to_owned(),
            target_release_id: "rel-99".to_owned(),
            record_version: 5,
            content_digest: SAMPLE_SHA_2.to_owned(),
            policy_revision: "pol-7".to_owned(),
        };
        let mut pending = build_pending_confirmation(
            intent,
            10,
            25,
            "Confirm Skill Update".to_owned(),
            "Upgrade repo-auditor to rel-99".to_owned(),
            vec![
                ("Installation".to_owned(), "inst-42".to_owned()),
                ("Target Release".to_owned(), "rel-99".to_owned()),
            ],
        )
        .expect("valid pending confirmation");

        assert_eq!(pending.action_kind, "skill_update");
        assert_eq!(pending.target_id, "inst-42");
        assert_eq!(pending.captured_session_epoch, 10);
        assert_eq!(pending.captured_request_generation, 25);
        assert_eq!(pending.payload_sha256.len(), 64);
        assert!(pending.intent.is_some());

        let recomputed = sha256_hex(pending.payload_json.as_bytes());
        assert_eq!(pending.verify_integrity(10, 25, &recomputed), Ok(()));

        // Session epoch drift fails closed.
        assert!(pending.verify_integrity(11, 25, &recomputed).is_err());

        // Request generation drift fails closed.
        assert!(pending.verify_integrity(10, 26, &recomputed).is_err());

        // Payload tampering fails closed.
        pending.payload_json.push(' ');
        let tampered = sha256_hex(pending.payload_json.as_bytes());
        assert!(pending.verify_integrity(10, 25, &tampered).is_err());
    }

    #[test]
    fn hf05_mcp_discovery_snapshot_and_schema_diff_parse_and_compare_tools() {
        let discover_json = json!({
            "providerId": "docs-mcp",
            "endpointUrl": "https://mcp.example.test/v2",
            "transport": "streamable_http",
            "protocolRevision": "2025-03-26",
            "serverInfo": {
                "name": "Docs MCP",
                "version": "1.4.0"
            },
            "schemaDigest": SAMPLE_SHA,
            "discoveryGeneration": 3,
            "matchesPinnedSchema": false,
            "toolSchemas": [
                {"name": "search_docs", "inputSchema": {"type": "object"}},
                {"name": "fetch_page", "inputSchema": {"type": "object"}}
            ]
        })
        .to_string();

        let snap = parse_mcp_discovery_snapshot(
            Some("docs-mcp"),
            "https://fallback.example.test",
            &discover_json,
        )
        .expect("valid discovery snapshot");
        assert_eq!(snap.provider_id, "docs-mcp");
        assert_eq!(snap.endpoint_url, "https://mcp.example.test/v2");
        assert_eq!(snap.server_name, "Docs MCP");
        assert_eq!(snap.server_version, "1.4.0");
        assert_eq!(snap.protocol_revision, "2025-03-26");
        assert_eq!(snap.schema_digest, SAMPLE_SHA);
        assert_eq!(snap.discovery_generation, 3);
        assert_eq!(snap.matches_pinned_schema, Some(false));
        assert_eq!(
            snap.tool_names,
            vec!["search_docs".to_owned(), "fetch_page".to_owned()]
        );
        assert!(snap.tools_json.contains("search_docs"));

        // Fail-closed when tools/toolSchemas is missing.
        assert!(parse_mcp_discovery_snapshot(None, "https://mcp.example.test", "{}").is_err());

        let (added, removed) = compute_mcp_schema_diff(
            &["search_docs".to_owned(), "legacy_list".to_owned()],
            &snap.tool_names,
        );
        assert_eq!(added, vec!["fetch_page".to_owned()]);
        assert_eq!(removed, vec!["legacy_list".to_owned()]);
    }

    #[test]
    fn camp_f_connector_oauth_and_credential_builders_enforce_contracts() {
        let start = build_connector_oauth_start_request(
            "https://app.example.test/v1/connectors/providers/github_readonly/oauth/callback",
        )
        .expect("valid redirectUri");
        assert_eq!(
            start["redirectUri"],
            "https://app.example.test/v1/connectors/providers/github_readonly/oauth/callback"
        );
        assert!(build_connector_oauth_start_request("https://evil.test/#frag").is_err());

        let cb = build_connector_oauth_callback_request(
            "auth-code-123",
            "nonce.hmac",
            "https://app.example.test/v1/connectors/providers/github_readonly/oauth/callback",
        )
        .expect("valid callback");
        assert_eq!(cb["code"], "auth-code-123");
        assert_eq!(cb["state"], "nonce.hmac");
        assert!(build_connector_oauth_callback_request("", "s", "https://a.test/cb").is_err());

        let keepa_bind =
            build_connector_api_key_bind_request("keepa-secret-key", &["keepa.read"], Some("key"))
                .expect("valid Keepa key bind");
        assert_eq!(keepa_bind["credentialType"], "api_key");
        assert_eq!(keepa_bind["queryParamName"], "key");
        assert!(build_connector_api_key_bind_request("k", &[], None).is_err());
        assert!(build_connector_api_key_bind_request("k", &["s"], Some("bad;param")).is_err());

        // R16-07: OAuth start response parsing & strict same-origin postMessage validation
        let parsed = parse_connector_oauth_start_response(
            r#"{"authorizationUrl":"https://idp.example.test/authorize?state=s1","state":"s1","providerId":"github_readonly"}"#,
            "fallback",
        )
        .expect("valid start response");
        assert_eq!(parsed.provider_id, "github_readonly");
        assert!(
            parsed
                .authorization_url
                .starts_with("https://idp.example.test/authorize")
        );
        assert!(
            parse_connector_oauth_start_response(
                r#"{"authorizationUrl":"javascript:alert(1)","state":"s1"}"#,
                "github_readonly",
            )
            .is_err()
        );

        let (pid, body) = validate_oauth_callback_post_message(
            "https://app.example.test",
            "https://app.example.test",
            "aiagent:oauth_callback",
            "github_readonly",
            "code-xyz",
            "state-xyz",
            "https://app.example.test/v1/connectors/providers/github_readonly/oauth/callback",
        )
        .expect("same-origin callback accepted");
        assert_eq!(pid, "github_readonly");
        assert_eq!(body["code"], "code-xyz");
        assert!(
            validate_oauth_callback_post_message(
                "https://evil.example.test",
                "https://app.example.test",
                "aiagent:oauth_callback",
                "github_readonly",
                "code-xyz",
                "state-xyz",
                "https://app.example.test/v1/connectors/providers/github_readonly/oauth/callback",
            )
            .is_err()
        );
    }

    #[test]
    fn x_connector_v2_request_builders_and_handoff_parser_enforce_contracts() {
        let toggle = build_x_provider_toggle_request(true);
        assert_eq!(toggle["enabled"], true);

        let start = build_x_handoff_start_request("twifork", true, "chat", true, false)
            .expect("valid handoff start");
        assert_eq!(start["provider_id"], "twifork");
        assert_eq!(start["user_consent_attested"], true);
        assert!(start.get("cookies").is_none());
        assert!(
            build_x_handoff_start_request("unknown_provider", true, "chat", true, false).is_err()
        );

        let complete = build_x_handoff_complete_request("xhnd_1", Some("bs_1"), "twscrape", false)
            .expect("valid handoff complete");
        assert_eq!(complete["handoff_id"], "xhnd_1");
        assert_eq!(complete["browser_session_id"], "bs_1");
        assert_eq!(complete["provider_id"], "twscrape");
        assert!(complete.get("cookies").is_none());
        assert!(build_x_handoff_complete_request("", None, "twifork", false).is_err());

        let abort =
            build_x_handoff_abort_request("xhnd_1", "twifork", Some("bs_1")).expect("valid abort");
        assert_eq!(abort["handoff_id"], "xhnd_1");

        let disc = build_x_disconnect_request(Some("official_x_api")).expect("valid disconnect");
        assert_eq!(disc["provider_id"], "official_x_api");
        assert!(build_x_disconnect_request(Some("bad")).is_err());

        let mon = build_x_monitor_create_request(
            "x_twifork_poll",
            "keyword_watch",
            "rust wasm",
            45.0,
            true,
        )
        .expect("valid monitor");
        assert_eq!(mon["transport"], "x_twifork_poll");
        assert_eq!(mon["monitor_kind"], "keyword_watch");
        assert_eq!(mon["query"], "rust wasm");
        assert_eq!(mon["interval_s"], 45.0);
        assert!(
            build_x_monitor_create_request("invalid", "keyword_watch", "q", 60.0, true).is_err()
        );

        let parsed = parse_x_handoff_start_response(
            r#"{"handoff_id":"xhnd_abc","provider_id":"twifork","login_url":"https://x.com/i/flow/login","browser_session_id":"bs_99","state":"waiting_user_login","expires_at":"2026-12-10T18:00:00Z"}"#,
        )
        .expect("valid handoff start response");
        assert_eq!(parsed.handoff_id, "xhnd_abc");
        assert_eq!(parsed.provider_id, "twifork");
        assert_eq!(parsed.browser_session_id.as_deref(), Some("bs_99"));
        assert!(parse_x_handoff_start_response("{}").is_err());
    }

    #[test]
    fn r12_artifact_targeted_revise_compare_rollback_and_error_contracts() {
        let slide_payload = build_artifact_revise_request(
            Some("pptx"),
            Some("Revenue Slide"),
            "Update Q4 slide",
            Some(&ArtifactRevisionTarget::Slide { slide_number: 2 }),
            Some("Revenue +20%\nMargin +3pt"),
        )
        .expect("slide revise payload");
        assert_eq!(slide_payload["editMode"], "plan_regeneration");
        assert_eq!(slide_payload["slideUpdates"][0]["slideNumber"], 2);
        assert_eq!(
            slide_payload["slideUpdates"][0]["slide"]["title"],
            "Revenue Slide"
        );

        let cell_payload = build_artifact_revise_request(
            Some("xlsx"),
            None,
            "Update B2",
            Some(&ArtifactRevisionTarget::Sheet {
                sheet_name: "Summary".into(),
                cell_ref: Some("B2".into()),
            }),
            Some("=SUM(A1:A5)"),
        )
        .expect("cell revise payload");
        assert_eq!(cell_payload["cellUpdates"][0]["sheet"], "Summary");
        assert_eq!(cell_payload["cellUpdates"][0]["cell"], "B2");
        assert_eq!(cell_payload["cellUpdates"][0]["value"]["kind"], "formula");

        let sec_payload = build_artifact_revise_request(
            Some("html"),
            Some("Conclusion"),
            "Refine section 2",
            Some(&ArtifactRevisionTarget::Section { section_index: 2 }),
            Some("Updated body line"),
        )
        .expect("section revise payload");
        assert_eq!(sec_payload["sectionUpdates"][0]["sectionIndex"], 2);
        assert_eq!(sec_payload["sectionUpdates"][0]["newHeading"], "Conclusion");

        assert!(
            build_artifact_revise_request(
                Some("xlsx"),
                None,
                "Bad cell",
                Some(&ArtifactRevisionTarget::Sheet {
                    sheet_name: "Summary".into(),
                    cell_ref: Some("Z0".into()),
                }),
                Some("42"),
            )
            .is_err()
        );

        let rb = build_artifact_rollback_request(Some("art-v1"), None).expect("rollback");
        assert_eq!(rb["targetArtifactId"], "art-v1");

        let err_val = json!({
            "detail": {
                "error": "UNSUPPORTED_REVISION_ELEMENT",
                "message": "macros_or_vba not supported"
            }
        });
        let err = parse_artifact_error_detail(422, Some(&err_val));
        assert_eq!(err.code, "UNSUPPORTED_REVISION_ELEMENT");
        assert!(err.message.contains("macros_or_vba"));
    }
}
