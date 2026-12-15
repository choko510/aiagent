//! Shared, bounded, verified-library image decoder, scoped background decode worker,
//! and digest-keyed LRU texture cache for `egui` (Generative UI, Artifact previews,
//! and Browser Live Observation frames).
//!
//! Security & resource guarantees:
//! - Uses verified libraries (`image` with `png`/`jpeg`/`bmp`, `base64`, `sha2`) instead of
//!   custom DEFLATE/Huffman/PNG/BMP parsers.
//! - Enforces product MIME allowlist (`image/png`, `image/jpeg`, `image/bmp`) and magic-byte
//!   verification; strictly blocks SVG, external URLs, and non-image data URIs.
//! - Enforces pre-decode AND post-decode size/dimension/pixel/allocation bounds via checked
//!   arithmetic and `image::Limits` before allocating pixel buffers.
//! - Provides a bounded background worker (`BoundedImageDecodeWorker`) with max queue depth
//!   and `ImageDecodeScopeFence` (`session_epoch`, `stream_generation`, `scope_key`) so UI
//!   threads do not block and stale-epoch/cross-scope results are discarded.
//! - Keys cached entries by SHA-256 digest (never raw data URI strings) and enforces a total
//!   byte budget covering raw encoded bytes + decoded RGBA + estimated GPU texture memory.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use egui::{ColorImage, Context, TextureHandle, TextureOptions};
use image::codecs::png::PngEncoder;
use image::{ColorType, ImageEncoder, ImageFormat, ImageReader, Limits as ImageCrateLimits};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::Cursor;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::thread::{self, JoinHandle};

/// Default maximum number of decoded textures retained in [`ArtifactImageCache`].
pub const DEFAULT_MAX_IMAGE_CACHE_ENTRIES: usize = 32;
/// Default maximum encoded payload size in bytes (8 MiB).
pub const DEFAULT_MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
/// Default maximum image width or height in pixels.
pub const DEFAULT_MAX_IMAGE_DIMENSION: u32 = 4096;
/// Default maximum total pixel count (`width * height`).
pub const DEFAULT_MAX_IMAGE_PIXELS: usize = 4096 * 4096;
/// Default maximum total cache byte budget (raw + decoded RGBA + estimated GPU texture, 64 MiB).
pub const DEFAULT_MAX_IMAGE_CACHE_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum pending jobs in [`BoundedImageDecodeWorker`].
pub const DEFAULT_MAX_DECODE_QUEUE: usize = 8;

/// Bounded decoding and caching limits for [`ArtifactImageCache`] and shared decode APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactImageLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
    pub max_dimension: u32,
    pub max_pixels: usize,
}

impl Default for ArtifactImageLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_IMAGE_CACHE_ENTRIES,
            max_bytes: DEFAULT_MAX_IMAGE_BYTES,
            max_dimension: DEFAULT_MAX_IMAGE_DIMENSION,
            max_pixels: DEFAULT_MAX_IMAGE_PIXELS,
        }
    }
}

impl ArtifactImageLimits {
    /// Strict limits tailored for live browser observation frames (4 MiB payload, 4096px edge).
    #[must_use]
    pub const fn for_browser_observation() -> Self {
        Self {
            max_entries: 4,
            max_bytes: 4 * 1024 * 1024,
            max_dimension: DEFAULT_MAX_IMAGE_DIMENSION,
            max_pixels: DEFAULT_MAX_IMAGE_PIXELS,
        }
    }

    /// Maximum decoded RGBA byte length (`max_pixels * 4`), checked against overflow.
    #[must_use]
    pub const fn max_decoded_bytes(&self) -> usize {
        match self.max_pixels.checked_mul(4) {
            Some(v) => v,
            None => usize::MAX,
        }
    }
}

/// Shared cache byte-budget policy covering raw encoded bytes + decoded RGBA + estimated GPU bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageCacheBudget {
    /// Total estimated memory ceiling across raw payloads + uploaded GPU textures.
    pub max_total_bytes: usize,
    /// Estimated multiplier per decoded RGBA byte (CPU copy + GPU texture copy = 2x).
    pub decoded_plus_gpu_multiplier: usize,
}

impl Default for ImageCacheBudget {
    fn default() -> Self {
        Self {
            max_total_bytes: DEFAULT_MAX_IMAGE_CACHE_TOTAL_BYTES,
            decoded_plus_gpu_multiplier: 2,
        }
    }
}

/// Scope and epoch fence attached to every asynchronous image decode request and result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ImageDecodeScopeFence {
    pub session_epoch: u64,
    pub stream_generation: u64,
    pub scope_key: String,
}

impl ImageDecodeScopeFence {
    #[must_use]
    pub fn new(session_epoch: u64, stream_generation: u64, scope_key: impl Into<String>) -> Self {
        Self {
            session_epoch,
            stream_generation,
            scope_key: scope_key.into(),
        }
    }

    /// Returns `true` when this result still matches the currently active fence.
    #[must_use]
    pub fn matches_active(&self, active: &Self) -> bool {
        self.session_epoch == active.session_epoch
            && self.stream_generation >= active.stream_generation
            && self.scope_key == active.scope_key
    }
}

/// Allowed raster image MIME types matching the product allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedImageFormat {
    Png,
    Jpeg,
    Bmp,
}

impl AllowedImageFormat {
    #[must_use]
    pub const fn mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Bmp => "image/bmp",
        }
    }

    #[must_use]
    pub const fn to_image_format(self) -> ImageFormat {
        match self {
            Self::Png => ImageFormat::Png,
            Self::Jpeg => ImageFormat::Jpeg,
            Self::Bmp => ImageFormat::Bmp,
        }
    }

    /// Parses a normalized MIME string against the strict raster allowlist.
    pub fn from_mime(mime: &str) -> Result<Self, ArtifactImageError> {
        let normalized = mime
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match normalized.as_str() {
            "image/png" => Ok(Self::Png),
            "image/jpeg" | "image/jpg" => Ok(Self::Jpeg),
            "image/bmp" | "image/x-ms-bmp" => Ok(Self::Bmp),
            "image/svg+xml" => Err(ArtifactImageError::UnsupportedFormat {
                detail: "SVG is blocked for native raster rendering".to_string(),
            }),
            other => Err(ArtifactImageError::UnsupportedFormat {
                detail: format!("MIME '{other}' is outside the raster allowlist (PNG/JPEG/BMP)"),
            }),
        }
    }

    /// Detects an allowed format strictly from magic bytes.
    pub fn detect_magic(bytes: &[u8]) -> Result<Self, ArtifactImageError> {
        if bytes.len() >= 8 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Ok(Self::Png);
        }
        if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
            return Ok(Self::Jpeg);
        }
        if bytes.len() >= 2 && &bytes[0..2] == b"BM" {
            return Ok(Self::Bmp);
        }
        Err(ArtifactImageError::UnsupportedFormat {
            detail: "expected PNG, JPEG, or BMP magic bytes".to_string(),
        })
    }
}

/// Computes a deterministic SHA-256 hex digest key for raw image bytes or cache normalization.
#[must_use]
pub fn digest_key_for_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Normalizes an artifact reference into a bounded cache key.
/// Inline `data:` URIs are hashed via SHA-256 so raw base64 strings are never used as map keys.
#[must_use]
pub fn normalize_cache_key(artifact_ref: &str) -> String {
    let trimmed = artifact_ref.trim();
    if trimmed.starts_with("data:") || trimmed.len() > 256 {
        digest_key_for_bytes(trimmed.as_bytes())
    } else {
        trimmed.to_string()
    }
}

/// Typed, bounded error returned when an image artifact or frame cannot be decoded or loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactImageError {
    EmptyPayload,
    PayloadTooLarge {
        byte_len: usize,
        max_bytes: usize,
    },
    DimensionsOutOfBounds {
        width: u32,
        height: u32,
        max_dimension: u32,
        max_pixels: usize,
    },
    UnsupportedFormat {
        detail: String,
    },
    CorruptPayload {
        detail: String,
    },
    MissingArtifact {
        artifact_ref: String,
    },
    QueueFull {
        capacity: usize,
    },
}

impl ArtifactImageError {
    /// Returns a user-facing localized error message (`ja` when `locale_ja` is true, else `en`).
    #[must_use]
    pub fn localized_message(&self, locale_ja: bool) -> String {
        match self {
            Self::EmptyPayload => {
                if locale_ja {
                    "画像データが空です。".to_string()
                } else {
                    "Image payload is empty.".to_string()
                }
            }
            Self::PayloadTooLarge {
                byte_len,
                max_bytes,
            } => {
                if locale_ja {
                    format!("画像サイズが上限を超えています（{byte_len} / {max_bytes} バイト）。")
                } else {
                    format!("Image payload exceeds size limit ({byte_len} / {max_bytes} bytes).")
                }
            }
            Self::DimensionsOutOfBounds {
                width,
                height,
                max_dimension,
                max_pixels,
            } => {
                if locale_ja {
                    format!(
                        "画像解像度が上限を超えています（{width}x{height}、最大辺 {max_dimension}px / 最大画素数 {max_pixels}）。"
                    )
                } else {
                    format!(
                        "Image dimensions {width}x{height} exceed limits (max edge {max_dimension}px, max pixels {max_pixels})."
                    )
                }
            }
            Self::UnsupportedFormat { detail } => {
                if locale_ja {
                    format!("未対応の画像形式です: {detail}")
                } else {
                    format!("Unsupported image format: {detail}")
                }
            }
            Self::CorruptPayload { detail } => {
                if locale_ja {
                    format!("画像データが破損しています: {detail}")
                } else {
                    format!("Corrupt image payload: {detail}")
                }
            }
            Self::MissingArtifact { artifact_ref } => {
                if locale_ja {
                    format!("画像アーティファクトが読み込まれていません: {artifact_ref}")
                } else {
                    format!("Image artifact is not loaded: {artifact_ref}")
                }
            }
            Self::QueueFull { capacity } => {
                if locale_ja {
                    format!("画像デコード待機列が上限（{capacity}件）に達しました。")
                } else {
                    format!("Image decode queue is full (capacity {capacity}).")
                }
            }
        }
    }
}

impl fmt::Display for ArtifactImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.localized_message(false))
    }
}

impl std::error::Error for ArtifactImageError {}

/// A cached, GPU-uploaded `egui::TextureHandle` with its exact pixel dimensions.
#[derive(Clone)]
pub struct CachedImageTexture {
    pub handle: TextureHandle,
    pub size: [usize; 2],
}

impl fmt::Debug for CachedImageTexture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedImageTexture")
            .field("texture_id", &self.handle.id())
            .field("size", &self.size)
            .finish()
    }
}

#[derive(Clone)]
struct CachedEntryRecord {
    scope_key: Option<String>,
    estimated_bytes: usize,
    entry: CachedEntry,
}

#[derive(Clone)]
enum CachedEntry {
    Texture(CachedImageTexture),
    Error(ArtifactImageError),
}

impl fmt::Debug for CachedEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Texture(tex) => f.debug_tuple("Texture").field(tex).finish(),
            Self::Error(err) => f.debug_tuple("Error").field(err).finish(),
        }
    }
}

/// Bounded digest-keyed LRU image decoder and `egui::TextureHandle` cache.
///
/// Enforces both entry-count and total estimated byte budget (raw encoded payloads +
/// decoded RGBA + GPU texture allocation). Inline data URIs are keyed by SHA-256 digest
/// rather than storing raw base64 strings as map keys.
#[derive(Clone)]
pub struct ArtifactImageCache {
    limits: ArtifactImageLimits,
    budget: ImageCacheBudget,
    raw_payloads: HashMap<String, (Option<String>, Vec<u8>)>,
    entries: HashMap<String, CachedEntryRecord>,
    lru_order: VecDeque<String>,
    total_raw_bytes: usize,
    total_texture_bytes: usize,
    eviction_count: u64,
}

impl fmt::Debug for ArtifactImageCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactImageCache")
            .field("limits", &self.limits)
            .field("budget", &self.budget)
            .field("raw_payload_count", &self.raw_payloads.len())
            .field("cached_entry_count", &self.entries.len())
            .field("total_estimated_bytes", &self.total_estimated_bytes())
            .field("eviction_count", &self.eviction_count)
            .finish()
    }
}

impl Default for ArtifactImageCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ArtifactImageCache {
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits_and_budget(ArtifactImageLimits::default(), ImageCacheBudget::default())
    }

    #[must_use]
    pub fn with_limits(limits: ArtifactImageLimits) -> Self {
        Self::with_limits_and_budget(limits, ImageCacheBudget::default())
    }

    #[must_use]
    pub fn with_limits_and_budget(limits: ArtifactImageLimits, budget: ImageCacheBudget) -> Self {
        Self {
            limits: ArtifactImageLimits {
                max_entries: limits.max_entries.max(1),
                ..limits
            },
            budget: ImageCacheBudget {
                max_total_bytes: budget.max_total_bytes.max(1024),
                decoded_plus_gpu_multiplier: budget.decoded_plus_gpu_multiplier.max(1),
            },
            raw_payloads: HashMap::new(),
            entries: HashMap::new(),
            lru_order: VecDeque::new(),
            total_raw_bytes: 0,
            total_texture_bytes: 0,
            eviction_count: 0,
        }
    }

    #[must_use]
    pub const fn limits(&self) -> ArtifactImageLimits {
        self.limits
    }

    #[must_use]
    pub const fn budget(&self) -> ImageCacheBudget {
        self.budget
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub const fn eviction_count(&self) -> u64 {
        self.eviction_count
    }

    /// Returns total estimated memory currently accounted for across raw + decoded + GPU entries.
    #[must_use]
    pub const fn total_estimated_bytes(&self) -> usize {
        self.total_raw_bytes.saturating_add(self.total_texture_bytes)
    }

    /// Registers or replaces raw encoded image bytes (PNG/JPEG/BMP) for `artifact_ref`.
    pub fn register_bytes(&mut self, artifact_ref: impl Into<String>, bytes: Vec<u8>) {
        self.register_scoped_bytes(artifact_ref, None, bytes);
    }

    /// Registers raw encoded image bytes tagged with an optional `scope_key` for scoped eviction.
    pub fn register_scoped_bytes(
        &mut self,
        artifact_ref: impl Into<String>,
        scope_key: Option<String>,
        bytes: Vec<u8>,
    ) {
        let key = normalize_cache_key(&artifact_ref.into());
        self.remove_key_internal(&key);
        if bytes.len() > self.limits.max_bytes {
            self.insert_entry(
                key,
                scope_key,
                0,
                CachedEntry::Error(ArtifactImageError::PayloadTooLarge {
                    byte_len: bytes.len(),
                    max_bytes: self.limits.max_bytes,
                }),
            );
            return;
        }
        let max_raw_entries = self.limits.max_entries.saturating_mul(2).max(4);
        while self.raw_payloads.len() >= max_raw_entries
            || self.total_estimated_bytes().saturating_add(bytes.len())
                > self.budget.max_total_bytes
        {
            if !self.evict_oldest() {
                break;
            }
        }
        self.total_raw_bytes = self.total_raw_bytes.saturating_add(bytes.len());
        self.raw_payloads.insert(key.clone(), (scope_key, bytes));
        self.lru_order.push_back(key);
    }

    /// Returns `true` if raw bytes or a decoded texture are registered for `artifact_ref`.
    #[must_use]
    pub fn has_artifact(&self, artifact_ref: &str) -> bool {
        let key = normalize_cache_key(artifact_ref);
        self.raw_payloads.contains_key(&key) || self.entries.contains_key(&key)
    }

    /// Evicts all entries and raw payloads associated with `scope_key`.
    pub fn purge_scope(&mut self, scope_key: &str) {
        let keys_to_remove: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, rec)| rec.scope_key.as_deref() == Some(scope_key))
            .map(|(k, _)| k.clone())
            .chain(
                self.raw_payloads
                    .iter()
                    .filter(|(_, (sk, _))| sk.as_deref() == Some(scope_key))
                    .map(|(k, _)| k.clone()),
            )
            .collect();
        for key in keys_to_remove {
            self.remove_key_internal(&key);
        }
    }

    /// Clears all cached textures, errors, and registered raw payloads.
    pub fn clear(&mut self) {
        self.raw_payloads.clear();
        self.entries.clear();
        self.lru_order.clear();
        self.total_raw_bytes = 0;
        self.total_texture_bytes = 0;
    }

    /// Decodes encoded image bytes into an `egui::ColorImage` under configured bounds.
    pub fn decode_bytes(&self, bytes: &[u8]) -> Result<ColorImage, ArtifactImageError> {
        decode_image_bytes_with_limits(bytes, self.limits)
    }

    /// Decodes an inline `data:image/...;base64,...` URI into an `egui::ColorImage`.
    pub fn decode_data_uri(&self, uri: &str) -> Result<ColorImage, ArtifactImageError> {
        decode_data_uri_with_limits(uri, self.limits)
    }

    /// Returns a cached [`CachedImageTexture`] for `artifact_ref`, lazily decoding registered
    /// bytes or an inline `data:image/...;base64,...` URI and uploading to `egui::Context`.
    pub fn get_or_load_texture(
        &mut self,
        ctx: &Context,
        artifact_ref: &str,
    ) -> Result<CachedImageTexture, ArtifactImageError> {
        let trimmed = artifact_ref.trim();
        if trimmed.is_empty() {
            return Err(ArtifactImageError::MissingArtifact {
                artifact_ref: String::new(),
            });
        }
        let key = normalize_cache_key(trimmed);

        if self.entries.contains_key(&key) {
            self.touch_lru(&key);
            return match self.entries.get(&key).map(|r| &r.entry) {
                Some(CachedEntry::Texture(tex)) => Ok(tex.clone()),
                Some(CachedEntry::Error(err)) => Err(err.clone()),
                None => Err(ArtifactImageError::MissingArtifact {
                    artifact_ref: key,
                }),
            };
        }

        let (scope_key, decode_result) = if let Some((sk, raw)) = self.raw_payloads.get(&key) {
            (sk.clone(), decode_image_bytes_with_limits(raw, self.limits))
        } else if trimmed.starts_with("data:") {
            (None, decode_data_uri_with_limits(trimmed, self.limits))
        } else {
            return Err(ArtifactImageError::MissingArtifact {
                artifact_ref: key,
            });
        };

        let (estimated_bytes, entry) = match decode_result {
            Ok(color_image) => {
                let size = color_image.resolution();
                let est = size[0]
                    .saturating_mul(size[1])
                    .saturating_mul(4)
                    .saturating_mul(self.budget.decoded_plus_gpu_multiplier);
                let texture_name = format!("artifact_image:{key}");
                let handle = ctx.load_texture(texture_name, color_image, TextureOptions::LINEAR);
                (est, CachedEntry::Texture(CachedImageTexture { handle, size }))
            }
            Err(err) => (0, CachedEntry::Error(err)),
        };

        self.insert_entry(key, scope_key, estimated_bytes, entry.clone());
        match entry {
            CachedEntry::Texture(tex) => Ok(tex),
            CachedEntry::Error(err) => Err(err),
        }
    }

    fn touch_lru(&mut self, key: &str) {
        self.lru_order.retain(|k| k != key);
        self.lru_order.push_back(key.to_string());
    }

    fn remove_key_internal(&mut self, key: &str) {
        if let Some(rec) = self.entries.remove(key) {
            self.total_texture_bytes = self.total_texture_bytes.saturating_sub(rec.estimated_bytes);
        }
        if let Some((_, raw)) = self.raw_payloads.remove(key) {
            self.total_raw_bytes = self.total_raw_bytes.saturating_sub(raw.len());
        }
        self.lru_order.retain(|k| k != key);
    }

    fn evict_oldest(&mut self) -> bool {
        while let Some(oldest) = self.lru_order.pop_front() {
            let had_entry = self.entries.remove(&oldest);
            let had_raw = self.raw_payloads.remove(&oldest);
            if let Some(rec) = &had_entry {
                self.total_texture_bytes =
                    self.total_texture_bytes.saturating_sub(rec.estimated_bytes);
            }
            if let Some((_, raw)) = &had_raw {
                self.total_raw_bytes = self.total_raw_bytes.saturating_sub(raw.len());
            }
            if had_entry.is_some() || had_raw.is_some() {
                self.eviction_count = self.eviction_count.saturating_add(1);
                return true;
            }
        }
        false
    }

    fn insert_entry(
        &mut self,
        key: String,
        scope_key: Option<String>,
        estimated_bytes: usize,
        entry: CachedEntry,
    ) {
        self.remove_key_internal(&key);
        while self.entries.len() >= self.limits.max_entries
            || (self.total_estimated_bytes().saturating_add(estimated_bytes)
                > self.budget.max_total_bytes
                && (!self.entries.is_empty() || !self.raw_payloads.is_empty()))
        {
            if !self.evict_oldest() {
                break;
            }
        }
        self.total_texture_bytes = self.total_texture_bytes.saturating_add(estimated_bytes);
        self.entries.insert(
            key.clone(),
            CachedEntryRecord {
                scope_key,
                estimated_bytes,
                entry,
            },
        );
        self.lru_order.push_back(key);
    }
}

/// Decodes raw image bytes (strictly PNG, JPEG, or BMP) into an `egui::ColorImage`
/// using verified `image` crate decoders with pre-decode and post-decode bounds.
pub fn decode_image_bytes_with_limits(
    bytes: &[u8],
    limits: ArtifactImageLimits,
) -> Result<ColorImage, ArtifactImageError> {
    if bytes.is_empty() {
        return Err(ArtifactImageError::EmptyPayload);
    }
    if bytes.len() > limits.max_bytes {
        return Err(ArtifactImageError::PayloadTooLarge {
            byte_len: bytes.len(),
            max_bytes: limits.max_bytes,
        });
    }

    let format = AllowedImageFormat::detect_magic(bytes)?;
    decode_with_format(bytes, format, limits)
}

/// Decodes a live browser observation frame using the shared verified decoder with
/// MIME allowlist + magic-byte cross-check and strict frame bounds.
pub fn decode_browser_frame_bytes(
    bytes: &[u8],
    declared_mime: Option<&str>,
    limits: ArtifactImageLimits,
) -> Result<ColorImage, ArtifactImageError> {
    if bytes.is_empty() {
        return Err(ArtifactImageError::EmptyPayload);
    }
    if bytes.len() > limits.max_bytes {
        return Err(ArtifactImageError::PayloadTooLarge {
            byte_len: bytes.len(),
            max_bytes: limits.max_bytes,
        });
    }
    let detected = AllowedImageFormat::detect_magic(bytes)?;
    if let Some(mime) = declared_mime
        && !mime.trim().is_empty()
    {
        let expected = AllowedImageFormat::from_mime(mime)?;
        if expected != detected {
            return Err(ArtifactImageError::UnsupportedFormat {
                detail: format!(
                    "declared MIME '{}' does not match detected magic format '{}'",
                    mime.trim(),
                    detected.mime()
                ),
            });
        }
    }
    decode_with_format(bytes, detected, limits)
}

fn decode_with_format(
    bytes: &[u8],
    format: AllowedImageFormat,
    limits: ArtifactImageLimits,
) -> Result<ColorImage, ArtifactImageError> {
    let mut header_reader = ImageReader::with_format(Cursor::new(bytes), format.to_image_format());
    let max_alloc_bytes = limits
        .max_decoded_bytes()
        .checked_mul(4)
        .unwrap_or(usize::MAX)
        .min(256 * 1024 * 1024) as u64;
    let mut header_limits = ImageCrateLimits::default();
    header_limits.max_alloc = Some(max_alloc_bytes.min(1024 * 1024));
    header_reader.limits(header_limits);

    let (width, height) = header_reader
        .into_dimensions()
        .map_err(|e| ArtifactImageError::CorruptPayload {
            detail: format!("failed to read {} header: {e}", format.mime()),
        })?;
    let (w_usize, h_usize) = validate_dimensions(width, height, limits)?;
    let expected_rgba_len = w_usize
        .checked_mul(h_usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or(ArtifactImageError::DimensionsOutOfBounds {
            width,
            height,
            max_dimension: limits.max_dimension,
            max_pixels: limits.max_pixels,
        })?;
    if expected_rgba_len > limits.max_decoded_bytes() {
        return Err(ArtifactImageError::DimensionsOutOfBounds {
            width,
            height,
            max_dimension: limits.max_dimension,
            max_pixels: limits.max_pixels,
        });
    }

    let mut reader = ImageReader::with_format(Cursor::new(bytes), format.to_image_format());
    let mut crate_limits = ImageCrateLimits::default();
    crate_limits.max_image_width = Some(limits.max_dimension);
    crate_limits.max_image_height = Some(limits.max_dimension);
    crate_limits.max_alloc = Some(max_alloc_bytes);
    reader.limits(crate_limits);

    let dynamic = reader.decode().map_err(|e| {
        if matches!(e, image::ImageError::Limits(_)) {
            ArtifactImageError::DimensionsOutOfBounds {
                width,
                height,
                max_dimension: limits.max_dimension,
                max_pixels: limits.max_pixels,
            }
        } else {
            ArtifactImageError::CorruptPayload {
                detail: format!("{} decode error: {e}", format.mime()),
            }
        }
    })?;

    let rgba = dynamic.into_rgba8();
    let (dw, dh) = rgba.dimensions();
    let (dw_usize, dh_usize) = validate_dimensions(dw, dh, limits)?;
    let raw_rgba = rgba.into_raw();
    let actual_expected = dw_usize
        .checked_mul(dh_usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or(ArtifactImageError::CorruptPayload {
            detail: "decoded RGBA size overflow".to_string(),
        })?;
    if raw_rgba.len() != actual_expected || raw_rgba.len() > limits.max_decoded_bytes() {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "decoded RGBA buffer length mismatch".to_string(),
        });
    }

    Ok(ColorImage::from_rgba_unmultiplied(
        [dw_usize, dh_usize],
        &raw_rgba,
    ))
}

/// Decodes an inline `data:image/...;base64,...` URI into an `egui::ColorImage`.
/// Rejects external URLs, SVG, non-image MIME types, and mismatched MIME vs magic bytes.
pub fn decode_data_uri_with_limits(
    uri: &str,
    limits: ArtifactImageLimits,
) -> Result<ColorImage, ArtifactImageError> {
    let trimmed = uri.trim();
    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("file://")
        || trimmed.starts_with("//")
    {
        return Err(ArtifactImageError::UnsupportedFormat {
            detail: "external image URLs are blocked; use registered artifact bytes or raster data URI"
                .to_string(),
        });
    }
    let Some(rest) = trimmed.strip_prefix("data:") else {
        return Err(ArtifactImageError::UnsupportedFormat {
            detail: "not a data URI".to_string(),
        });
    };
    let Some((meta, payload)) = rest.split_once(',') else {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "malformed data URI missing comma separator".to_string(),
        });
    };
    let meta_lower = meta.to_ascii_lowercase();
    if !meta_lower.contains(";base64") {
        return Err(ArtifactImageError::UnsupportedFormat {
            detail: "only base64-encoded image data URIs are supported".to_string(),
        });
    }
    let declared_format = AllowedImageFormat::from_mime(&meta_lower)?;

    // Quick upper bound check before decoding base64 (4 chars -> 3 bytes).
    let max_b64_len = limits
        .max_bytes
        .saturating_div(3)
        .saturating_add(2)
        .saturating_mul(4);
    let cleaned: String = payload.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.len() > max_b64_len {
        return Err(ArtifactImageError::PayloadTooLarge {
            byte_len: cleaned.len() * 3 / 4,
            max_bytes: limits.max_bytes,
        });
    }
    let decoded = BASE64_STANDARD
        .decode(cleaned.as_bytes())
        .map_err(|e| ArtifactImageError::CorruptPayload {
            detail: format!("invalid base64 payload: {e}"),
        })?;
    decode_browser_frame_bytes(&decoded, Some(declared_format.mime()), limits)
}

fn validate_dimensions(
    width: u32,
    height: u32,
    limits: ArtifactImageLimits,
) -> Result<(usize, usize), ArtifactImageError> {
    if width == 0 || height == 0 {
        return Err(ArtifactImageError::CorruptPayload {
            detail: format!("invalid zero dimension {width}x{height}"),
        });
    }
    if width > limits.max_dimension || height > limits.max_dimension {
        return Err(ArtifactImageError::DimensionsOutOfBounds {
            width,
            height,
            max_dimension: limits.max_dimension,
            max_pixels: limits.max_pixels,
        });
    }
    let w = usize::try_from(width).map_err(|_| ArtifactImageError::DimensionsOutOfBounds {
        width,
        height,
        max_dimension: limits.max_dimension,
        max_pixels: limits.max_pixels,
    })?;
    let h = usize::try_from(height).map_err(|_| ArtifactImageError::DimensionsOutOfBounds {
        width,
        height,
        max_dimension: limits.max_dimension,
        max_pixels: limits.max_pixels,
    })?;
    let pixels = w
        .checked_mul(h)
        .ok_or(ArtifactImageError::DimensionsOutOfBounds {
            width,
            height,
            max_dimension: limits.max_dimension,
            max_pixels: limits.max_pixels,
        })?;
    if pixels > limits.max_pixels {
        return Err(ArtifactImageError::DimensionsOutOfBounds {
            width,
            height,
            max_dimension: limits.max_dimension,
            max_pixels: limits.max_pixels,
        });
    }
    Ok((w, h))
}

/// Request submitted to [`BoundedImageDecodeWorker`].
#[derive(Debug, Clone)]
pub struct ImageDecodeJob {
    pub request_id: u64,
    pub fence: ImageDecodeScopeFence,
    pub declared_mime: Option<String>,
    pub bytes: Vec<u8>,
    pub limits: ArtifactImageLimits,
}

/// Result returned by [`BoundedImageDecodeWorker`], retaining its scope/epoch fence.
pub struct DecodedImageResult {
    pub request_id: u64,
    pub fence: ImageDecodeScopeFence,
    pub digest_key: String,
    pub outcome: Result<ColorImage, ArtifactImageError>,
}

impl fmt::Debug for DecodedImageResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedImageResult")
            .field("request_id", &self.request_id)
            .field("fence", &self.fence)
            .field("digest_key", &self.digest_key)
            .field("ok", &self.outcome.is_ok())
            .finish()
    }
}

/// Bounded background worker thread for non-blocking image decoding off the UI thread.
///
/// Enforces a hard queue capacity (`max_queue`) and attaches [`ImageDecodeScopeFence`]
/// to every result so stale-epoch or cross-scope decodes can be dropped immediately.
pub struct BoundedImageDecodeWorker {
    tx: Option<SyncSender<ImageDecodeJob>>,
    rx: Receiver<DecodedImageResult>,
    capacity: usize,
    pending_count: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for BoundedImageDecodeWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedImageDecodeWorker")
            .field("capacity", &self.capacity)
            .field("pending_count", &self.pending_count.load(Ordering::Relaxed))
            .finish()
    }
}

impl BoundedImageDecodeWorker {
    #[must_use]
    pub fn spawn(max_queue: usize) -> Self {
        let capacity = max_queue.clamp(1, 64);
        let (job_tx, job_rx) = mpsc::sync_channel::<ImageDecodeJob>(capacity);
        let (res_tx, res_rx) = mpsc::channel::<DecodedImageResult>();
        let pending_count = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let pending_bg = Arc::clone(&pending_count);
        let shutdown_bg = Arc::clone(&shutdown);

        let handle = thread::Builder::new()
            .name("aiagent-image-decode".to_string())
            .spawn(move || {
                while let Ok(job) = job_rx.recv() {
                    if shutdown_bg.load(Ordering::Acquire) {
                        pending_bg.fetch_sub(1, Ordering::AcqRel);
                        break;
                    }
                    let digest_key = digest_key_for_bytes(&job.bytes);
                    let outcome = decode_browser_frame_bytes(
                        &job.bytes,
                        job.declared_mime.as_deref(),
                        job.limits,
                    );
                    pending_bg.fetch_sub(1, Ordering::AcqRel);
                    let _ = res_tx.send(DecodedImageResult {
                        request_id: job.request_id,
                        fence: job.fence,
                        digest_key,
                        outcome,
                    });
                }
            })
            .ok();

        Self {
            tx: Some(job_tx),
            rx: res_rx,
            capacity,
            pending_count,
            shutdown,
            handle,
        }
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending_count.load(Ordering::Acquire)
    }

    /// Non-blocking submission. Returns `Err(ArtifactImageError::QueueFull)` when the
    /// bounded queue is saturated so the UI thread never blocks.
    pub fn try_submit(&self, job: ImageDecodeJob) -> Result<(), ArtifactImageError> {
        let Some(ref tx) = self.tx else {
            return Err(ArtifactImageError::QueueFull {
                capacity: self.capacity,
            });
        };
        let prev = self.pending_count.fetch_add(1, Ordering::AcqRel);
        if prev >= self.capacity {
            self.pending_count.fetch_sub(1, Ordering::AcqRel);
            return Err(ArtifactImageError::QueueFull {
                capacity: self.capacity,
            });
        }
        match tx.try_send(job) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.pending_count.fetch_sub(1, Ordering::AcqRel);
                Err(ArtifactImageError::QueueFull {
                    capacity: self.capacity,
                })
            }
        }
    }

    /// Drains all completed decode results matching `active_fence` (stale results are dropped).
    pub fn drain_matching(&self, active_fence: &ImageDecodeScopeFence) -> Vec<DecodedImageResult> {
        let mut out = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(res) => {
                    if res.fence.matches_active(active_fence) {
                        out.push(res);
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        out
    }

    /// Drains all completed decode results without filtering.
    pub fn drain_all(&self) -> Vec<DecodedImageResult> {
        let mut out = Vec::new();
        while let Ok(res) = self.rx.try_recv() {
            out.push(res);
        }
        out
    }
}

impl Drop for BoundedImageDecodeWorker {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Encodes an RGBA8 buffer (`width * height * 4` bytes) into a standards-compliant PNG
/// using `image::codecs::png::PngEncoder`.
#[must_use]
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let encoder = PngEncoder::new(&mut out);
    let _ = encoder.write_image(rgba, width, height, ColorType::Rgba8.into());
    out
}

/// Encodes an RGB8 buffer (`width * height * 3` bytes) into a standards-compliant JPEG
/// (useful for tests and browser-frame roundtrip verification).
#[must_use]
pub fn encode_rgb_jpeg(width: u32, height: u32, rgb: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 95);
    let _ = encoder.encode(rgb, width, height, ColorType::Rgb8.into());
    out
}

/// Encodes an RGBA8 buffer (`width * height * 4` bytes) into a standards-compliant BMP.
#[must_use]
pub fn encode_rgba_bmp(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = image::codecs::bmp::BmpEncoder::new(&mut out);
    let _ = encoder.encode(rgba, width, height, ColorType::Rgba8.into());
    out
}
