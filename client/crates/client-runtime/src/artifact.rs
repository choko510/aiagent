use client_transport::{DownloadedArtifact, ProductClient, TransportError};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const DEFAULT_MAX_ARTIFACT_PREVIEW_BYTES: usize = 10 * 1024 * 1024; // 10 MiB
pub const DEFAULT_MAX_ARTIFACT_DOWNLOAD_BYTES: usize = 100 * 1024 * 1024; // 100 MiB

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactPolicy {
    pub max_preview_bytes: usize,
    pub max_download_bytes: usize,
}

impl Default for ArtifactPolicy {
    fn default() -> Self {
        Self {
            max_preview_bytes: DEFAULT_MAX_ARTIFACT_PREVIEW_BYTES,
            max_download_bytes: DEFAULT_MAX_ARTIFACT_DOWNLOAD_BYTES,
        }
    }
}

/// Safe classification of a downloaded artifact for preview.
///
/// Raw HTML / XHTML / SVG / JavaScript is strictly refused from active execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArtifactPreviewDisposition {
    SafePreview {
        artifact_id: String,
        mime_type: String,
        bytes: Vec<u8>,
    },
    RawHtmlExecutionRejected {
        artifact_id: String,
        mime_type: String,
        byte_length: usize,
        reason: String,
    },
    SizeLimitExceeded {
        artifact_id: String,
        byte_length: usize,
        max_bytes: usize,
    },
}

impl ArtifactPreviewDisposition {
    #[must_use]
    pub const fn executes_raw_html(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactError {
    SizeLimitExceeded {
        artifact_id: String,
        byte_length: usize,
        max_bytes: usize,
    },
    RawHtmlExecutionRejected {
        artifact_id: String,
        mime_type: String,
    },
    Transport(TransportError),
}

impl fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SizeLimitExceeded {
                artifact_id,
                byte_length,
                max_bytes,
            } => write!(
                f,
                "artifact '{artifact_id}' size {byte_length} bytes exceeds limit {max_bytes} bytes"
            ),
            Self::RawHtmlExecutionRejected {
                artifact_id,
                mime_type,
            } => write!(
                f,
                "artifact '{artifact_id}' ({mime_type}) raw HTML/script execution is blocked"
            ),
            Self::Transport(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ArtifactError {}

impl From<TransportError> for ArtifactError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

/// Returns `true` for MIME types or payload prefixes that could execute raw HTML/JS/SVG.
#[must_use]
pub fn is_raw_html_or_active_script(mime_type: &str, bytes: &[u8]) -> bool {
    let base = mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(
        base.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "image/svg+xml"
            | "application/javascript"
            | "text/javascript"
            | "application/ecmascript"
    ) {
        return true;
    }

    // Content-sniffing defense-in-depth for mislabeled HTML/SVG/script payloads.
    let prefix_len = bytes.len().min(512);
    if let Ok(head) = std::str::from_utf8(&bytes[..prefix_len]) {
        let trimmed = head.trim_start().to_ascii_lowercase();
        if trimmed.starts_with("<!doctype html")
            || trimmed.starts_with("<html")
            || trimmed.starts_with("<script")
            || trimmed.starts_with("<svg")
        {
            return true;
        }
    }
    false
}

/// Classifies an already-downloaded artifact against [`ArtifactPolicy`].
#[must_use]
pub fn classify_artifact_preview(
    artifact_id: &str,
    artifact: DownloadedArtifact,
    policy: ArtifactPolicy,
) -> ArtifactPreviewDisposition {
    let mime_type = artifact
        .content_type
        .unwrap_or_else(|| "application/octet-stream".to_string());
    if artifact.bytes.len() > policy.max_preview_bytes {
        return ArtifactPreviewDisposition::SizeLimitExceeded {
            artifact_id: artifact_id.to_string(),
            byte_length: artifact.bytes.len(),
            max_bytes: policy.max_preview_bytes,
        };
    }
    if is_raw_html_or_active_script(&mime_type, &artifact.bytes) {
        return ArtifactPreviewDisposition::RawHtmlExecutionRejected {
            artifact_id: artifact_id.to_string(),
            mime_type,
            byte_length: artifact.bytes.len(),
            reason: "raw HTML/SVG/script execution is strictly prohibited in preview".to_string(),
        };
    }
    ArtifactPreviewDisposition::SafePreview {
        artifact_id: artifact_id.to_string(),
        mime_type,
        bytes: artifact.bytes,
    }
}

/// Fetches an artifact for safe preview, enforcing size cap and raw HTML rejection.
pub fn fetch_artifact_preview(
    client: &ProductClient,
    artifact_id: &str,
    policy: ArtifactPolicy,
) -> Result<ArtifactPreviewDisposition, TransportError> {
    let downloaded = client.download_artifact(artifact_id)?;
    Ok(classify_artifact_preview(artifact_id, downloaded, policy))
}

/// Fetches an artifact for download, enforcing the configured download byte cap.
pub fn fetch_artifact_download(
    client: &ProductClient,
    artifact_id: &str,
    policy: ArtifactPolicy,
) -> Result<DownloadedArtifact, ArtifactError> {
    let downloaded = client.download_artifact(artifact_id)?;
    if downloaded.bytes.len() > policy.max_download_bytes {
        return Err(ArtifactError::SizeLimitExceeded {
            artifact_id: artifact_id.to_string(),
            byte_length: downloaded.bytes.len(),
            max_bytes: policy.max_download_bytes,
        });
    }
    Ok(downloaded)
}

use client_core::product_workspace::{
    ArtifactComparisonSnapshot, ArtifactErrorDetail, ArtifactRepairStateSnapshot,
    ArtifactVersionItem, GeneratedArtifactItem,
};
use serde_json::{Map, Value, json};

/// Target scope for structured artifact revisions (`POST /v1/artifacts/generated/{id}/revise`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArtifactRevisionScope {
    #[default]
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

/// User-authored revision draft serialized to `RevisionRequestV1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRevisionDraft {
    pub instruction: String,
    pub scope: ArtifactRevisionScope,
    pub target_title: Option<String>,
    pub target_content: Option<String>,
}

/// Parsed response from `GET /v1/artifacts/generated/{id}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedArtifactDetail {
    pub artifact: GeneratedArtifactItem,
    pub versions: Vec<ArtifactVersionItem>,
    pub repair_state: Option<ArtifactRepairStateSnapshot>,
    pub inspection_passed: bool,
    pub defect_count: usize,
}

/// Validates an Excel A1-style cell reference (`^[A-Z]{1,3}[1-9][0-9]{0,4}$`).
pub fn validate_cell_ref(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed.len() < 2 || trimmed.len() > 8 {
        return Err(format!("invalid cell reference '{raw}'"));
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_uppercase() {
        i += 1;
    }
    if i == 0 || i > 3 || i >= bytes.len() {
        return Err(format!("invalid cell reference '{raw}'"));
    }
    let row_part = &trimmed[i..];
    if row_part.is_empty()
        || row_part.len() > 5
        || row_part.starts_with('0')
        || !row_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid cell reference '{raw}'"));
    }
    Ok(trimmed)
}

fn parse_scalar_cell_json(raw: &str) -> Value {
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

/// Builds a strict `RevisionRequestV1` JSON payload (`extra="forbid"`) for
/// `POST /v1/artifacts/generated/{id}/revise`.
pub fn build_revision_request_json(
    format: &str,
    draft: &ArtifactRevisionDraft,
) -> Result<Value, String> {
    let fmt = format.trim().to_ascii_lowercase();
    let instruction = draft.instruction.trim();
    let target_title = draft
        .target_title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_content = draft
        .target_content
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if instruction.is_empty() && target_title.is_none() && target_content.is_none() {
        return Err("revision requires an instruction or targeted update".to_owned());
    }

    let mut obj = Map::new();
    obj.insert("schemaVersion".to_owned(), Value::String("1.0".to_owned()));
    obj.insert(
        "editMode".to_owned(),
        Value::String("plan_regeneration".to_owned()),
    );
    if !instruction.is_empty() {
        obj.insert(
            "instruction".to_owned(),
            Value::String(instruction.chars().take(1000).collect()),
        );
    }

    match &draft.scope {
        ArtifactRevisionScope::Full => {
            if let Some(title) = target_title {
                obj.insert(
                    "title".to_owned(),
                    Value::String(title.chars().take(300).collect()),
                );
            }
        }
        ArtifactRevisionScope::Slide { slide_number } => {
            if *slide_number == 0 || *slide_number > 100 {
                return Err("slide number must be between 1 and 100".to_owned());
            }
            if !fmt.is_empty() && fmt != "pptx" {
                return Err(format!(
                    "slide target is only supported for pptx (got '{fmt}')"
                ));
            }
            if target_title.is_some() || target_content.is_some() {
                let slide_title = target_title.unwrap_or("Updated Slide");
                let bullets: Vec<String> = target_content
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
                            "title": slide_title,
                            "bullets": bullets,
                        }
                    }]),
                );
            } else {
                let scoped = format!("Slide {slide_number}: {instruction}");
                obj.insert(
                    "instruction".to_owned(),
                    Value::String(scoped.chars().take(1000).collect()),
                );
            }
        }
        ArtifactRevisionScope::Section { section_index } => {
            if *section_index == 0 || *section_index > 100 {
                return Err("section index must be between 1 and 100".to_owned());
            }
            if !fmt.is_empty() && !matches!(fmt.as_str(), "html" | "docx" | "pdf") {
                return Err(format!(
                    "section target is only supported for html, docx, or pdf (got '{fmt}')"
                ));
            }
            if target_title.is_some() || target_content.is_some() {
                let mut patch = Map::new();
                patch.insert("sectionIndex".to_owned(), json!(section_index));
                if let Some(h) = target_title {
                    patch.insert("newHeading".to_owned(), Value::String(h.to_owned()));
                }
                if let Some(c) = target_content {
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
                let scoped = format!("Section {section_index}: {instruction}");
                obj.insert(
                    "instruction".to_owned(),
                    Value::String(scoped.chars().take(1000).collect()),
                );
            }
        }
        ArtifactRevisionScope::Page { page_index } => {
            if *page_index == 0 || *page_index > 100 {
                return Err("page index must be between 1 and 100".to_owned());
            }
            if !fmt.is_empty() && !matches!(fmt.as_str(), "docx" | "pdf" | "html") {
                return Err(format!(
                    "page target is only supported for docx, pdf, or html (got '{fmt}')"
                ));
            }
            if target_title.is_some() || target_content.is_some() {
                let mut patch = Map::new();
                patch.insert("sectionIndex".to_owned(), json!(page_index));
                if let Some(h) = target_title {
                    patch.insert("newHeading".to_owned(), Value::String(h.to_owned()));
                }
                if let Some(c) = target_content {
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
                let scoped = format!("Page {page_index}: {instruction}");
                obj.insert(
                    "instruction".to_owned(),
                    Value::String(scoped.chars().take(1000).collect()),
                );
            }
        }
        ArtifactRevisionScope::Sheet {
            sheet_name,
            cell_ref,
        } => {
            let sname = sheet_name.trim();
            if sname.is_empty() || sname.len() > 31 {
                return Err("sheet name must be 1..=31 characters".to_owned());
            }
            if !fmt.is_empty() && fmt != "xlsx" {
                return Err(format!(
                    "sheet target is only supported for xlsx (got '{fmt}')"
                ));
            }
            if let Some(raw_cell) = cell_ref.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let valid_cell = validate_cell_ref(raw_cell)?;
                let cell_val_str = target_content.or(target_title).unwrap_or(instruction);
                obj.insert(
                    "cellUpdates".to_owned(),
                    json!([{
                        "sheet": sname,
                        "cell": valid_cell,
                        "value": parse_scalar_cell_json(cell_val_str),
                    }]),
                );
            } else if target_title.is_some() || target_content.is_some() {
                let mut patch = Map::new();
                patch.insert("name".to_owned(), Value::String(sname.to_owned()));
                if let Some(new_name) = target_title {
                    patch.insert("newName".to_owned(), Value::String(new_name.to_owned()));
                }
                if let Some(c) = target_content {
                    let append_rows: Vec<Vec<Value>> = c
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(|line| line.split(',').map(parse_scalar_cell_json).collect())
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
                let scoped = format!("Sheet '{sname}': {instruction}");
                obj.insert(
                    "instruction".to_owned(),
                    Value::String(scoped.chars().take(1000).collect()),
                );
            }
        }
    }

    Ok(Value::Object(obj))
}

/// Builds `POST /v1/artifacts/generated/{id}/rollback` JSON payload.
pub fn build_rollback_request_json(
    target_artifact_id: Option<&str>,
    target_version: Option<i64>,
) -> Result<Value, String> {
    let mut obj = Map::new();
    if let Some(tid) = target_artifact_id.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("targetArtifactId".to_owned(), Value::String(tid.to_owned()));
    } else if let Some(ver) = target_version {
        if ver < 1 {
            return Err("targetVersion must be >= 1".to_owned());
        }
        obj.insert("targetVersion".to_owned(), json!(ver));
    } else {
        return Err("rollback requires targetArtifactId or targetVersion".to_owned());
    }
    Ok(Value::Object(obj))
}

/// Parses `repairState` and `inspection` fields from a backend artifact response JSON value.
#[must_use]
pub fn parse_repair_state_from_value(val: &Value) -> Option<ArtifactRepairStateSnapshot> {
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
    let defects: Vec<String> = inspection_obj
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

    Some(ArtifactRepairStateSnapshot {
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
    })
}

/// Parses `GET /v1/artifacts/generated/{id}` returning artifact metadata, version lineage,
/// `repairState`, and inspection status.
pub fn parse_artifact_detail_response(raw_json: &str) -> Result<ParsedArtifactDetail, String> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid artifact detail JSON: {e}"))?;
    let art = val
        .get("artifact")
        .ok_or_else(|| "missing artifact object in detail response".to_owned())?;
    let active_id = art
        .get("artifactId")
        .or_else(|| art.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| "missing artifactId in detail response".to_owned())?
        .to_owned();
    let artifact = GeneratedArtifactItem {
        id: active_id.clone(),
        title: art
            .get("fileName")
            .or_else(|| art.get("title"))
            .and_then(Value::as_str)
            .unwrap_or(&active_id)
            .to_owned(),
        kind: art
            .get("format")
            .or_else(|| art.get("kind"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        status: art
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("ready")
            .to_owned(),
        version: art.get("version").and_then(Value::as_i64).unwrap_or(1),
        created_at: art
            .get("createdAt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        sha256: art
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        byte_size: art.get("byteSize").and_then(Value::as_u64).unwrap_or(0),
        mime_type: art
            .get("mimeType")
            .and_then(Value::as_str)
            .unwrap_or("application/octet-stream")
            .to_owned(),
    };

    let versions: Vec<ArtifactVersionItem> = val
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
                    Some(ArtifactVersionItem {
                        is_active: vid == active_id,
                        artifact_id: vid,
                        version: ver,
                        parent_artifact_id,
                        file_name: file_name.clone(),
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

    let inspection = val.get("inspection");
    let inspection_passed = inspection
        .and_then(|i| i.get("passed"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let defect_count = inspection
        .and_then(|i| i.get("defects"))
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);

    Ok(ParsedArtifactDetail {
        artifact,
        versions,
        repair_state: parse_repair_state_from_value(&val),
        inspection_passed,
        defect_count,
    })
}

/// Parses `GET /v1/artifacts/generated/{id}/compare?other_id=...` into [`ArtifactComparisonSnapshot`].
pub fn parse_artifact_compare_response(
    raw_json: &str,
) -> Result<ArtifactComparisonSnapshot, String> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid compare JSON: {e}"))?;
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

    Ok(ArtifactComparisonSnapshot {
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

/// Parses structured FastAPI error responses (e.g. `REVISION_NO_EFFECTIVE_CHANGE`,
/// `UNSUPPORTED_REVISION_ELEMENT`, `QUALITY_CHECK_FAILED`) into [`ArtifactErrorDetail`].
#[must_use]
pub fn parse_artifact_error_detail(http_status: u16, raw_body: &str) -> ArtifactErrorDetail {
    if let Ok(val) = serde_json::from_str::<Value>(raw_body) {
        let detail = val.get("detail").unwrap_or(&val);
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
            return ArtifactErrorDetail {
                code,
                message,
                retryable,
                fields,
            };
        }
        if let Some(s) = detail.as_str() {
            return ArtifactErrorDetail {
                code: format!("HTTP_{http_status}"),
                message: s.to_owned(),
                retryable: http_status == 429 || http_status >= 500,
                fields: Vec::new(),
            };
        }
    }
    ArtifactErrorDetail {
        code: format!("HTTP_{http_status}"),
        message: raw_body.trim().chars().take(400).collect(),
        retryable: http_status == 429 || http_status >= 500,
        fields: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_revision_request_supports_all_target_scopes() {
        let slide_req = build_revision_request_json(
            "pptx",
            &ArtifactRevisionDraft {
                instruction: "Update slide 2 bullets".into(),
                scope: ArtifactRevisionScope::Slide { slide_number: 2 },
                target_title: Some("Q4 Highlights".into()),
                target_content: Some(
                    "Revenue up 18%
Margin improved"
                        .into(),
                ),
            },
        )
        .expect("slide patch");
        assert_eq!(slide_req["editMode"], "plan_regeneration");
        assert_eq!(slide_req["slideUpdates"][0]["slideNumber"], 2);
        assert_eq!(
            slide_req["slideUpdates"][0]["slide"]["title"],
            "Q4 Highlights"
        );

        let cell_req = build_revision_request_json(
            "xlsx",
            &ArtifactRevisionDraft {
                instruction: "Set B2 to 2500".into(),
                scope: ArtifactRevisionScope::Sheet {
                    sheet_name: "Summary".into(),
                    cell_ref: Some("b2".into()),
                },
                target_title: None,
                target_content: Some("2500".into()),
            },
        )
        .expect("cell patch");
        assert_eq!(cell_req["cellUpdates"][0]["sheet"], "Summary");
        assert_eq!(cell_req["cellUpdates"][0]["cell"], "B2");
        assert_eq!(cell_req["cellUpdates"][0]["value"], 2500);

        let sec_req = build_revision_request_json(
            "html",
            &ArtifactRevisionDraft {
                instruction: "Update section 1".into(),
                scope: ArtifactRevisionScope::Section { section_index: 1 },
                target_title: Some("Executive Summary".into()),
                target_content: Some("Updated paragraph".into()),
            },
        )
        .expect("section patch");
        assert_eq!(sec_req["sectionUpdates"][0]["sectionIndex"], 1);
        assert_eq!(
            sec_req["sectionUpdates"][0]["newHeading"],
            "Executive Summary"
        );

        assert!(validate_cell_ref("A1").is_ok());
        assert!(validate_cell_ref("AA12").is_ok());
        assert!(validate_cell_ref("A0").is_err());
        assert!(validate_cell_ref("123").is_err());
    }

    #[test]
    fn parse_detail_compare_and_structured_errors() {
        let detail_json = json!({
            "artifact": {
                "artifactId": "art-2",
                "version": 2,
                "format": "pptx",
                "fileName": "deck.pptx",
                "mimeType": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "byteSize": 4096,
                "sha256": "a".repeat(64),
                "status": "ready",
                "createdAt": "2026-12-12T01:00:00Z"
            },
            "manifest": {
                "repairState": {
                    "originalArtifact": { "defectCount": 2, "passed": false },
                    "verifiedRevision": { "source": "repaired", "roundNumber": 1, "defectCount": 0, "passed": true },
                    "rejectedRevisions": [],
                    "roundsAttempted": 1,
                    "repaired": true,
                    "rolledBack": false
                }
            },
            "inspection": { "passed": true, "defects": [] },
            "versions": [
                {
                    "artifactId": "art-1",
                    "version": 1,
                    "fileName": "deck.pptx",
                    "sha256": "b".repeat(64),
                    "byteSize": 3900,
                    "status": "ready",
                    "createdAt": "2026-12-12T00:30:00Z"
                },
                {
                    "artifactId": "art-2",
                    "version": 2,
                    "parentArtifactId": "art-1",
                    "fileName": "deck.pptx",
                    "sha256": "a".repeat(64),
                    "byteSize": 4096,
                    "status": "ready",
                    "createdAt": "2026-12-12T01:00:00Z"
                }
            ]
        })
        .to_string();

        let parsed = parse_artifact_detail_response(&detail_json).expect("detail parsed");
        assert_eq!(parsed.versions.len(), 2);
        assert!(!parsed.versions[0].is_active);
        assert!(parsed.versions[1].is_active);
        let rs = parsed.repair_state.expect("repair state present");
        assert_eq!(rs.status, "repaired");
        assert_eq!(rs.rounds_attempted, 1);
        assert_eq!(rs.defects_fixed, 2);

        let cmp_json = json!({
            "baseArtifact": { "artifactId": "art-1", "version": 1 },
            "otherArtifact": { "artifactId": "art-2", "version": 2 },
            "sameVersionGroup": true,
            "sha256Changed": true,
            "byteSizeDelta": 196,
            "planDiff": {
                "titleChanged": true,
                "baseTitle": "Old",
                "otherTitle": "New",
                "changedElements": ["slide:2"],
                "addedElements": ["slide:3"],
                "removedElements": []
            },
            "inspectionDiff": {
                "basePassed": true,
                "otherPassed": true,
                "defectCountDelta": -2
            }
        })
        .to_string();
        let cmp = parse_artifact_compare_response(&cmp_json).expect("compare parsed");
        assert_eq!(cmp.changed_elements, vec!["slide:2"]);
        assert_eq!(cmp.added_elements, vec!["slide:3"]);
        assert_eq!(cmp.byte_size_delta, 196);

        let err = parse_artifact_error_detail(
            422,
            r#"{"detail":{"error":"REVISION_NO_EFFECTIVE_CHANGE","message":"revision produced zero changes"}}"#,
        );
        assert_eq!(err.code, "REVISION_NO_EFFECTIVE_CHANGE");
        assert!(err.message.contains("zero changes"));
        assert!(!err.retryable);

        let rb = build_rollback_request_json(Some("art-1"), None).expect("rollback");
        assert_eq!(rb["targetArtifactId"], "art-1");
    }
}
