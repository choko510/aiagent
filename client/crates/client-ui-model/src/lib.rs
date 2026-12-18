pub use serde_json;
pub mod expr;
pub mod json_scanner;
pub mod queue;
pub mod semver;
pub mod sha256;
pub mod types;
pub mod v2;
pub mod validator;

pub use expr::{
    EvalBudget, ExprAst, ExprError, ExprStats, MAX_COLLECTION_ITEMS, MAX_EXPR_DEPTH,
    MAX_EXPR_NODES, MAX_EXPR_OPS_PER_RENDER, eval_expr, is_safe_expr_ref_path, parse_expr_value,
    validate_expr,
};
pub use json_scanner::{
    StrictParseError, parse_strict_json_object_bytes, parse_strict_json_object_str,
};
pub use queue::SurfaceUpdateQueue;
pub use semver::{
    Comparator, ComparatorOp, SemVer, SemVerError, VersionReq, is_legacy_v1_version, matches_req,
    matches_req_str, parse_semver, parse_version_req,
};
pub use sha256::{StreamingSha256, sha256_bytes, sha256_hex};
pub use types::{
    ActionIntentV1, ActionKind, CATALOG_ID, CanonicalUiSurfaceV1, ComponentKind, MAX_ACTIONS,
    MAX_ACTIVE_SURFACES, MAX_AGGREGATE_UPDATES_PER_SEC, MAX_CHART_POINTS, MAX_CHILDREN_PER_NODE,
    MAX_DATA_MODEL_BYTES_UTF8, MAX_DEPTH, MAX_GLOBAL_QUEUED_UPDATES, MAX_NODES,
    MAX_SNAPSHOT_BYTES_UTF8, MAX_STRING_BYTES_UTF8, MAX_TABLE_ROWS, MIN_SURFACE_UPDATE_INTERVAL_MS,
    RejectCode, SCHEMA_VERSION, StreamApplyResult, StreamEnvelopeV1, StreamPatchOp,
    SurfaceStreamState, ThemeBase, ThemeDensity, ThemeManifestV1, ThemeMotionV1, ThemeOpacityV1,
    ThemeProtectedShellV1, ThemeTypographyV1, UiActionV1, UiNodeV1, ValidationResult,
};
pub use v2::{
    ActionExecutionContext, ActionKindV2, CANONICAL_CAPABILITIES_V2, CATALOG_ID_V1, CATALOG_ID_V2,
    ComponentKindV2, ContributionV2, FallbackSpecV2, MAX_ACTIVE_EXTENSIONS_HARD,
    MAX_ACTIVE_EXTENSIONS_SOFT, MAX_CHAIN_EVENTS, MAX_EVENT_HOPS, MAX_EVENT_SUBSCRIPTIONS_GLOBAL,
    MAX_EVENT_SUBSCRIPTIONS_PER_EXT, MAX_EXPANDED_NODES_PER_SURFACE, MAX_EXPRS_PER_SURFACE,
    MAX_GLOBAL_EXPANDED_NODES, MAX_KV_KEYS_PER_EXT, MAX_KV_STORAGE_BYTES_PER_EXT,
    MAX_KV_VALUE_BYTES, MAX_NODES_V2, ManifestEventsV2, ManifestV2, MessageExtensionScopeKey,
    ProvenanceV2, RESERVED_PREFIXES, RepeatSpecV2, ResourceBudgetV2, SCHEMA_VERSION_V1,
    SCHEMA_VERSION_V2, SETTINGS_SECTION_ACCOUNT, SETTINGS_SECTION_AI_CONNECTIONS,
    SETTINGS_SECTION_AI_MODELS, SETTINGS_SECTION_GENERAL, SETTINGS_SECTION_PRIVACY,
    SETTINGS_SECTION_USERS, SettingsSectionId, SlotId, SlotKind, SurfaceV1, SurfaceV2, UiActionV2,
    UiNodeV2, classify_slot_id, has_reserved_prefix, is_valid_capability_id_v2, upgrade_v1_to_v2,
    validate_manifest_v2, validate_manifest_v2_raw, validate_manifest_v2_str, validate_surface_v2,
    validate_surface_v2_raw, validate_surface_v2_str,
};
pub use validator::{
    contains_external_url, contrast_ratio, has_unsafe_control_char, is_hex_color,
    is_opaque_hex_color, is_safe_binding_path, is_valid_artifact_ref, is_valid_theme_asset_ref,
    is_valid_theme_id, validate_action_intent, validate_action_intent_raw,
    validate_action_intent_str, validate_action_intent_value, validate_surface_raw,
    validate_surface_str, validate_surface_value, validate_theme_raw, validate_theme_str,
    validate_theme_value,
};
