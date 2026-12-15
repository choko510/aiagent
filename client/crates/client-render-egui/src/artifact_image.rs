//! Bounded, zero-new-dependency image decoder and LRU texture cache for `egui`
//! Generative UI (`ComponentKindV2::Image`) and Desktop Artifact preview panels.
//!
//! Supports:
//! - Real PNG decoding (RFC 2083 + RFC 1950 zlib + RFC 1951 DEFLATE: stored, fixed Huffman,
//!   and dynamic Huffman blocks; color types Grayscale, RGB, Indexed/PLTE+tRNS, Grayscale+Alpha,
//!   and RGBA; 8-bit and 16-bit depth; scanline filters None/Sub/Up/Average/Paeth)
//! - Uncompressed 24-bit and 32-bit BMP decoding
//! - Binary Netpbm PPM (`P6`) and PGM (`P5`) decoding
//! - Inline base64 data URIs (`data:image/png;base64,...`, `data:image/bmp;base64,...`, etc.)
//!
//! Strictly enforces bounded byte size, pixel dimensions, decompression output size,
//! and LRU cache capacity so invalid, corrupt, or oversized payloads produce typed,
//! localized errors instead of panics or crossed-line placeholders.

use egui::{ColorImage, Context, TextureHandle, TextureOptions};
use std::collections::{HashMap, VecDeque};
use std::fmt;

/// Default maximum number of decoded textures retained in [`ArtifactImageCache`].
pub const DEFAULT_MAX_IMAGE_CACHE_ENTRIES: usize = 32;
/// Default maximum encoded payload size in bytes (8 MiB).
pub const DEFAULT_MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
/// Default maximum image width or height in pixels.
pub const DEFAULT_MAX_IMAGE_DIMENSION: u32 = 4096;
/// Default maximum total pixel count (width * height).
pub const DEFAULT_MAX_IMAGE_PIXELS: usize = 4096 * 4096;

/// Bounded decoding and caching limits for [`ArtifactImageCache`].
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

/// Typed, bounded error returned when an image artifact cannot be decoded or loaded.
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

/// Bounded LRU image decoder and `egui::TextureHandle` cache keyed by `artifactRef`.
#[derive(Clone)]
pub struct ArtifactImageCache {
    limits: ArtifactImageLimits,
    raw_payloads: HashMap<String, Vec<u8>>,
    entries: HashMap<String, CachedEntry>,
    lru_order: VecDeque<String>,
    eviction_count: u64,
}

impl fmt::Debug for ArtifactImageCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactImageCache")
            .field("limits", &self.limits)
            .field("raw_payload_count", &self.raw_payloads.len())
            .field("cached_entry_count", &self.entries.len())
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
        Self::with_limits(ArtifactImageLimits::default())
    }

    #[must_use]
    pub fn with_limits(limits: ArtifactImageLimits) -> Self {
        Self {
            limits: ArtifactImageLimits {
                max_entries: limits.max_entries.max(1),
                ..limits
            },
            raw_payloads: HashMap::new(),
            entries: HashMap::new(),
            lru_order: VecDeque::new(),
            eviction_count: 0,
        }
    }

    #[must_use]
    pub const fn limits(&self) -> ArtifactImageLimits {
        self.limits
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

    /// Registers or replaces raw encoded image bytes (PNG/BMP/PPM) for `artifact_ref`.
    /// Invalidates any previously cached texture or error for that key.
    pub fn register_bytes(&mut self, artifact_ref: impl Into<String>, bytes: Vec<u8>) {
        let key = artifact_ref.into();
        self.entries.remove(&key);
        self.raw_payloads.remove(&key);
        self.lru_order.retain(|k| k != &key);
        if bytes.len() > self.limits.max_bytes {
            self.insert_entry(
                key,
                CachedEntry::Error(ArtifactImageError::PayloadTooLarge {
                    byte_len: bytes.len(),
                    max_bytes: self.limits.max_bytes,
                }),
            );
            return;
        }
        let max_raw_entries = self.limits.max_entries.saturating_mul(2).max(4);
        let max_raw_bytes = self.limits.max_bytes.saturating_mul(4);
        let mut current_raw_bytes: usize = self.raw_payloads.values().map(Vec::len).sum();
        while self.raw_payloads.len() >= max_raw_entries
            || current_raw_bytes.saturating_add(bytes.len()) > max_raw_bytes
        {
            let victim = self
                .lru_order
                .iter()
                .find(|k| self.raw_payloads.contains_key(k.as_str()))
                .cloned()
                .or_else(|| self.raw_payloads.keys().next().cloned());
            if let Some(v) = victim {
                if let Some(removed) = self.raw_payloads.remove(&v) {
                    current_raw_bytes = current_raw_bytes.saturating_sub(removed.len());
                }
            } else {
                break;
            }
        }
        self.raw_payloads.insert(key, bytes);
    }

    /// Returns `true` if raw bytes or a decoded texture are registered for `artifact_ref`.
    #[must_use]
    pub fn has_artifact(&self, artifact_ref: &str) -> bool {
        self.raw_payloads.contains_key(artifact_ref) || self.entries.contains_key(artifact_ref)
    }

    /// Clears all cached textures, errors, and registered raw payloads.
    pub fn clear(&mut self) {
        self.raw_payloads.clear();
        self.entries.clear();
        self.lru_order.clear();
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
        let key = artifact_ref.trim();
        if key.is_empty() {
            return Err(ArtifactImageError::MissingArtifact {
                artifact_ref: String::new(),
            });
        }

        if self.entries.contains_key(key) {
            self.touch_lru(key);
            return match self.entries.get(key) {
                Some(CachedEntry::Texture(tex)) => Ok(tex.clone()),
                Some(CachedEntry::Error(err)) => Err(err.clone()),
                None => Err(ArtifactImageError::MissingArtifact {
                    artifact_ref: key.to_string(),
                }),
            };
        }

        let decode_result = if let Some(raw) = self.raw_payloads.get(key) {
            decode_image_bytes_with_limits(raw, self.limits)
        } else if key.starts_with("data:") {
            decode_data_uri_with_limits(key, self.limits)
        } else {
            return Err(ArtifactImageError::MissingArtifact {
                artifact_ref: key.to_string(),
            });
        };

        let entry = match decode_result {
            Ok(color_image) => {
                let size = color_image.resolution();
                let texture_name = format!("artifact_image:{key}");
                let handle = ctx.load_texture(texture_name, color_image, TextureOptions::LINEAR);
                CachedEntry::Texture(CachedImageTexture { handle, size })
            }
            Err(err) => CachedEntry::Error(err),
        };

        self.insert_entry(key.to_string(), entry.clone());
        match entry {
            CachedEntry::Texture(tex) => Ok(tex),
            CachedEntry::Error(err) => Err(err),
        }
    }

    fn touch_lru(&mut self, key: &str) {
        self.lru_order.retain(|k| k != key);
        self.lru_order.push_back(key.to_string());
    }

    fn insert_entry(&mut self, key: String, entry: CachedEntry) {
        self.lru_order.retain(|k| k != &key);
        while self.entries.len() >= self.limits.max_entries {
            if let Some(oldest) = self.lru_order.pop_front() {
                self.entries.remove(&oldest);
                self.raw_payloads.remove(&oldest);
                self.eviction_count = self.eviction_count.saturating_add(1);
            } else {
                break;
            }
        }
        self.raw_payloads.remove(&key);
        self.entries.insert(key.clone(), entry);
        self.lru_order.push_back(key);
    }
}

/// Decodes raw image bytes (PNG, BMP, or Netpbm PPM/PGM) into an `egui::ColorImage`.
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

    if bytes.len() >= 8 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return decode_png(bytes, limits);
    }
    if bytes.len() >= 2 && &bytes[0..2] == b"BM" {
        return decode_bmp(bytes, limits);
    }
    if bytes.len() >= 2 && (bytes.starts_with(b"P6") || bytes.starts_with(b"P5")) {
        return decode_netpbm(bytes, limits);
    }

    Err(ArtifactImageError::UnsupportedFormat {
        detail: "expected PNG, BMP, or Netpbm (P5/P6) image bytes".to_string(),
    })
}

/// Decodes an inline `data:image/...;base64,...` URI into an `egui::ColorImage`.
pub fn decode_data_uri_with_limits(
    uri: &str,
    limits: ArtifactImageLimits,
) -> Result<ColorImage, ArtifactImageError> {
    let trimmed = uri.trim();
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
    if meta_lower.contains("image/svg+xml") {
        return Err(ArtifactImageError::UnsupportedFormat {
            detail: "SVG data URIs are blocked for native raster rendering".to_string(),
        });
    }
    if !meta_lower.contains(";base64") {
        return Err(ArtifactImageError::UnsupportedFormat {
            detail: "only base64-encoded image data URIs are supported".to_string(),
        });
    }
    // Quick upper bound check before decoding base64 (4 chars -> 3 bytes).
    let max_b64_len = limits
        .max_bytes
        .saturating_div(3)
        .saturating_add(2)
        .saturating_mul(4);
    if payload.len() > max_b64_len {
        return Err(ArtifactImageError::PayloadTooLarge {
            byte_len: payload.len() * 3 / 4,
            max_bytes: limits.max_bytes,
        });
    }
    let decoded = decode_base64(payload)?;
    decode_image_bytes_with_limits(&decoded, limits)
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
    let w = width as usize;
    let h = height as usize;
    let pixels = w
        .checked_mul(h)
        .ok_or(ArtifactImageError::DimensionsOutOfBounds {
            width,
            height,
            max_dimension: limits.max_dimension,
            max_pixels: limits.max_pixels,
        })?;
    if width > limits.max_dimension || height > limits.max_dimension || pixels > limits.max_pixels {
        return Err(ArtifactImageError::DimensionsOutOfBounds {
            width,
            height,
            max_dimension: limits.max_dimension,
            max_pixels: limits.max_pixels,
        });
    }
    Ok((w, h))
}

// ============================================================================
// Pure-Rust Base64 Decoder
// ============================================================================

fn decode_base64(input: &str) -> Result<Vec<u8>, ArtifactImageError> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = [0u8; 4];
    let mut len = 0usize;
    let mut seen_pad = false;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            seen_pad = true;
            buf[len] = 64; // sentinel for padding
            len += 1;
        } else {
            if seen_pad {
                return Err(ArtifactImageError::CorruptPayload {
                    detail: "unexpected data after base64 padding".to_string(),
                });
            }
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => {
                    return Err(ArtifactImageError::CorruptPayload {
                        detail: "invalid base64 character".to_string(),
                    });
                }
            };
            buf[len] = val;
            len += 1;
        }

        if len == 4 {
            if buf[0] >= 64 || buf[1] >= 64 {
                return Err(ArtifactImageError::CorruptPayload {
                    detail: "invalid base64 padding position".to_string(),
                });
            }
            out.push((buf[0] << 2) | (buf[1] >> 4));
            if buf[2] < 64 {
                out.push((buf[1] << 4) | (buf[2] >> 2));
                if buf[3] < 64 {
                    out.push((buf[2] << 6) | buf[3]);
                }
            } else if buf[3] < 64 {
                return Err(ArtifactImageError::CorruptPayload {
                    detail: "invalid base64 padding sequence".to_string(),
                });
            }
            len = 0;
        }
    }

    if len != 0 {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "truncated base64 payload".to_string(),
        });
    }

    Ok(out)
}

// ============================================================================
// Pure-Rust PNG Decoder (RFC 2083 + RFC 1950 zlib + RFC 1951 DEFLATE)
// ============================================================================

fn decode_png(bytes: &[u8], limits: ArtifactImageLimits) -> Result<ColorImage, ArtifactImageError> {
    if bytes.len() < 8 || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "invalid PNG signature".to_string(),
        });
    }

    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut saw_ihdr = false;
    let mut saw_iend = false;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat_data: Vec<u8> = Vec::new();

    while pos + 12 <= bytes.len() {
        let chunk_len =
            u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
                as usize;
        let chunk_type = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(chunk_len) else {
            return Err(ArtifactImageError::CorruptPayload {
                detail: "PNG chunk length overflow".to_string(),
            });
        };
        let Some(crc_end) = data_end.checked_add(4) else {
            return Err(ArtifactImageError::CorruptPayload {
                detail: "PNG chunk CRC overflow".to_string(),
            });
        };
        if crc_end > bytes.len() {
            return Err(ArtifactImageError::CorruptPayload {
                detail: "truncated PNG chunk".to_string(),
            });
        }
        let chunk_data = &bytes[data_start..data_end];
        let expected_crc = u32::from_be_bytes([
            bytes[data_end],
            bytes[data_end + 1],
            bytes[data_end + 2],
            bytes[data_end + 3],
        ]);
        let computed_crc = crc32_png(&bytes[pos + 4..data_end]);
        if computed_crc != expected_crc {
            return Err(ArtifactImageError::CorruptPayload {
                detail: "PNG chunk CRC mismatch".to_string(),
            });
        }

        match chunk_type {
            b"IHDR" => {
                if saw_ihdr || chunk_len != 13 {
                    return Err(ArtifactImageError::CorruptPayload {
                        detail: "invalid PNG IHDR chunk".to_string(),
                    });
                }
                width = u32::from_be_bytes([
                    chunk_data[0],
                    chunk_data[1],
                    chunk_data[2],
                    chunk_data[3],
                ]);
                height = u32::from_be_bytes([
                    chunk_data[4],
                    chunk_data[5],
                    chunk_data[6],
                    chunk_data[7],
                ]);
                bit_depth = chunk_data[8];
                color_type = chunk_data[9];
                let compression = chunk_data[10];
                let filter = chunk_data[11];
                let interlace = chunk_data[12];
                if compression != 0 || filter != 0 {
                    return Err(ArtifactImageError::UnsupportedFormat {
                        detail: format!(
                            "unsupported PNG compression={compression} or filter={filter}"
                        ),
                    });
                }
                if interlace != 0 {
                    return Err(ArtifactImageError::UnsupportedFormat {
                        detail: "interlaced Adam7 PNG is not supported".to_string(),
                    });
                }
                let _ = validate_dimensions(width, height, limits)?;
                saw_ihdr = true;
            }
            b"PLTE" => {
                if chunk_len == 0 || !chunk_len.is_multiple_of(3) {
                    return Err(ArtifactImageError::CorruptPayload {
                        detail: "invalid PNG PLTE length".to_string(),
                    });
                }
                palette.clear();
                for rgb in chunk_data.as_chunks::<3>().0 {
                    palette.push([rgb[0], rgb[1], rgb[2]]);
                }
            }
            b"tRNS" => {
                trns = chunk_data.to_vec();
            }
            b"IDAT" => {
                if !saw_ihdr {
                    return Err(ArtifactImageError::CorruptPayload {
                        detail: "PNG IDAT appeared before IHDR".to_string(),
                    });
                }
                if idat_data.len().saturating_add(chunk_data.len()) > limits.max_bytes {
                    return Err(ArtifactImageError::PayloadTooLarge {
                        byte_len: idat_data.len().saturating_add(chunk_data.len()),
                        max_bytes: limits.max_bytes,
                    });
                }
                idat_data.extend_from_slice(chunk_data);
            }
            b"IEND" => {
                saw_iend = true;
                break;
            }
            _ => {}
        }

        pos = crc_end;
    }

    if !saw_ihdr || !saw_iend || idat_data.is_empty() {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "incomplete PNG stream (missing IHDR, IDAT, or IEND)".to_string(),
        });
    }

    let (w, h) = validate_dimensions(width, height, limits)?;
    let (channels, bytes_per_pixel, row_bytes) = match (color_type, bit_depth) {
        (0, 8) => (1usize, 1usize, w),
        (0, 16) => (1, 2, w * 2),
        (2, 8) => (3, 3, w * 3),
        (2, 16) => (3, 6, w * 6),
        (3, 8) => (1, 1, w),
        (4, 8) => (2, 2, w * 2),
        (4, 16) => (2, 4, w * 4),
        (6, 8) => (4, 4, w * 4),
        (6, 16) => (4, 8, w * 8),
        _ => {
            return Err(ArtifactImageError::UnsupportedFormat {
                detail: format!("PNG color_type={color_type}, bit_depth={bit_depth}"),
            });
        }
    };
    let _ = channels;

    let expected_raw_len =
        (row_bytes + 1)
            .checked_mul(h)
            .ok_or_else(|| ArtifactImageError::CorruptPayload {
                detail: "PNG scanline buffer size overflow".to_string(),
            })?;

    let raw = inflate_zlib(&idat_data, expected_raw_len)?;
    if raw.len() != expected_raw_len {
        return Err(ArtifactImageError::CorruptPayload {
            detail: format!(
                "PNG decompressed size mismatch: got {} expected {expected_raw_len}",
                raw.len()
            ),
        });
    }

    // Unfilter scanlines
    let mut unfiltered = vec![0u8; row_bytes * h];
    for y in 0..h {
        let src_row_start = y * (row_bytes + 1);
        let filter_type = raw[src_row_start];
        let src = &raw[src_row_start + 1..src_row_start + 1 + row_bytes];
        let dst_start = y * row_bytes;
        for x in 0..row_bytes {
            let left = if x >= bytes_per_pixel {
                unfiltered[dst_start + x - bytes_per_pixel]
            } else {
                0
            };
            let up = if y > 0 {
                unfiltered[(y - 1) * row_bytes + x]
            } else {
                0
            };
            let up_left = if y > 0 && x >= bytes_per_pixel {
                unfiltered[(y - 1) * row_bytes + x - bytes_per_pixel]
            } else {
                0
            };
            let recon = match filter_type {
                0 => src[x],
                1 => src[x].wrapping_add(left),
                2 => src[x].wrapping_add(up),
                3 => src[x].wrapping_add(((u16::from(left) + u16::from(up)) / 2) as u8),
                4 => src[x].wrapping_add(paeth_predictor(left, up, up_left)),
                other => {
                    return Err(ArtifactImageError::CorruptPayload {
                        detail: format!("invalid PNG filter byte {other}"),
                    });
                }
            };
            unfiltered[dst_start + x] = recon;
        }
    }

    // Convert to RGBA8
    let mut rgba = Vec::with_capacity(w * h * 4);
    match (color_type, bit_depth) {
        (6, 8) => rgba.extend_from_slice(&unfiltered),
        (6, 16) => {
            for px in unfiltered.as_chunks::<8>().0 {
                rgba.extend_from_slice(&[px[0], px[2], px[4], px[6]]);
            }
        }
        (2, 8) => {
            for px in unfiltered.as_chunks::<3>().0 {
                rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
        }
        (2, 16) => {
            for px in unfiltered.as_chunks::<6>().0 {
                rgba.extend_from_slice(&[px[0], px[2], px[4], 255]);
            }
        }
        (0, 8) => {
            for &g in &unfiltered {
                rgba.extend_from_slice(&[g, g, g, 255]);
            }
        }
        (0, 16) => {
            for px in unfiltered.as_chunks::<2>().0 {
                rgba.extend_from_slice(&[px[0], px[0], px[0], 255]);
            }
        }
        (4, 8) => {
            for px in unfiltered.as_chunks::<2>().0 {
                rgba.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
        }
        (4, 16) => {
            for px in unfiltered.as_chunks::<4>().0 {
                rgba.extend_from_slice(&[px[0], px[0], px[0], px[2]]);
            }
        }
        (3, 8) => {
            for &idx in &unfiltered {
                let rgb = palette.get(idx as usize).ok_or_else(|| {
                    ArtifactImageError::CorruptPayload {
                        detail: format!("PNG palette index {idx} out of range"),
                    }
                })?;
                let alpha = trns.get(idx as usize).copied().unwrap_or(255);
                rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], alpha]);
            }
        }
        _ => unreachable!(),
    }

    Ok(ColorImage::from_rgba_unmultiplied([w, h], &rgba))
}

#[inline]
fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a_i = i32::from(a);
    let b_i = i32::from(b);
    let c_i = i32::from(c);
    let p = a_i + b_i - c_i;
    let pa = (p - a_i).abs();
    let pb = (p - b_i).abs();
    let pc = (p - c_i).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn crc32_png(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

// ============================================================================
// Pure-Rust RFC 1950 zlib + RFC 1951 DEFLATE Inflate (Bounded)
// ============================================================================

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn ensure_bits(&mut self, n: u8) -> Result<(), ArtifactImageError> {
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err(ArtifactImageError::CorruptPayload {
                    detail: "unexpected EOF in DEFLATE stream".to_string(),
                });
            }
            self.bit_buf |= u32::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, ArtifactImageError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let val = self.bit_buf & ((1u32 << n) - 1);
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let discard = self.bit_count % 8;
        self.bit_buf >>= discard;
        self.bit_count -= discard;
    }

    fn read_aligned_bytes(&mut self, count: usize) -> Result<Vec<u8>, ArtifactImageError> {
        self.align_to_byte();
        let mut out = Vec::with_capacity(count);
        while out.len() < count && self.bit_count >= 8 {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
        let rem = count - out.len();
        if self.byte_pos + rem > self.data.len() {
            return Err(ArtifactImageError::CorruptPayload {
                detail: "truncated stored DEFLATE block".to_string(),
            });
        }
        out.extend_from_slice(&self.data[self.byte_pos..self.byte_pos + rem]);
        self.byte_pos += rem;
        Ok(out)
    }

    fn remaining_aligned_slice(&mut self) -> &'a [u8] {
        self.align_to_byte();
        let buffered_bytes = (self.bit_count / 8) as usize;
        let start = self.byte_pos.saturating_sub(buffered_bytes);
        &self.data[start..]
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
    max_bits: u8,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, ArtifactImageError> {
        let mut counts = [0u16; 16];
        let mut max_bits = 0u8;
        for &len in lengths {
            if len > 15 {
                return Err(ArtifactImageError::CorruptPayload {
                    detail: "invalid Huffman code length > 15".to_string(),
                });
            }
            if len > 0 {
                counts[len as usize] += 1;
                if len > max_bits {
                    max_bits = len;
                }
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..=15 {
            offsets[bits] = total;
            total = total.saturating_add(counts[bits]);
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize] as usize;
                symbols[idx] = sym as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Self {
            counts,
            symbols,
            max_bits,
        })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, ArtifactImageError> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..=self.max_bits {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[len as usize]);
            if code - count < first {
                let sym_idx = (index + (code - first)) as usize;
                return self.symbols.get(sym_idx).copied().ok_or_else(|| {
                    ArtifactImageError::CorruptPayload {
                        detail: "Huffman symbol index out of range".to_string(),
                    }
                });
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(ArtifactImageError::CorruptPayload {
            detail: "invalid Huffman code in DEFLATE stream".to_string(),
        })
    }
}

fn inflate_zlib(data: &[u8], max_output_len: usize) -> Result<Vec<u8>, ArtifactImageError> {
    if data.len() < 6 {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "zlib stream too short".to_string(),
        });
    }
    let cmf = data[0];
    let flg = data[1];
    if (cmf & 0x0F) != 8 {
        return Err(ArtifactImageError::UnsupportedFormat {
            detail: format!("unsupported zlib compression method {}", cmf & 0x0F),
        });
    }
    if ((u16::from(cmf) << 8) | u16::from(flg)) % 31 != 0 {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "invalid zlib header checksum".to_string(),
        });
    }
    let mut start = 2usize;
    if (flg & 0x20) != 0 {
        if data.len() < 10 {
            return Err(ArtifactImageError::CorruptPayload {
                detail: "truncated zlib preset dictionary".to_string(),
            });
        }
        start = 6;
    }

    let mut reader = BitReader::new(&data[start..]);
    let mut out = Vec::with_capacity(max_output_len.min(65_536));

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                // Stored uncompressed block
                let hdr = reader.read_aligned_bytes(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return Err(ArtifactImageError::CorruptPayload {
                        detail: "DEFLATE stored block LEN/NLEN mismatch".to_string(),
                    });
                }
                if out.len().saturating_add(len as usize) > max_output_len {
                    return Err(ArtifactImageError::CorruptPayload {
                        detail: "DEFLATE output exceeded expected scanline bound".to_string(),
                    });
                }
                let block = reader.read_aligned_bytes(len as usize)?;
                out.extend_from_slice(&block);
            }
            1 => {
                let mut lit_lengths = [0u8; 288];
                lit_lengths[0..144].fill(8);
                lit_lengths[144..256].fill(9);
                lit_lengths[256..280].fill(7);
                lit_lengths[280..288].fill(8);
                let dist_lengths = [5u8; 32];
                let lit_tree = HuffmanTree::from_lengths(&lit_lengths)?;
                let dist_tree = HuffmanTree::from_lengths(&dist_lengths)?;
                decode_huffman_block(&mut reader, &lit_tree, &dist_tree, &mut out, max_output_len)?;
            }
            2 => {
                let hlit = (reader.read_bits(5)? as usize) + 257;
                let hdist = (reader.read_bits(5)? as usize) + 1;
                let hclen = (reader.read_bits(4)? as usize) + 4;
                const CODE_LEN_ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut cl_lengths = [0u8; 19];
                for i in 0..hclen {
                    cl_lengths[CODE_LEN_ORDER[i]] = reader.read_bits(3)? as u8;
                }
                let cl_tree = HuffmanTree::from_lengths(&cl_lengths)?;
                let total_codes = hlit + hdist;
                let mut lengths = Vec::with_capacity(total_codes);
                while lengths.len() < total_codes {
                    let sym = cl_tree.decode(&mut reader)?;
                    match sym {
                        0..=15 => lengths.push(sym as u8),
                        16 => {
                            let prev = *lengths.last().ok_or_else(|| {
                                ArtifactImageError::CorruptPayload {
                                    detail: "DEFLATE repeat code 16 with no previous length"
                                        .to_string(),
                                }
                            })?;
                            let repeat = (reader.read_bits(2)? as usize) + 3;
                            for _ in 0..repeat {
                                lengths.push(prev);
                            }
                        }
                        17 => {
                            let repeat = (reader.read_bits(3)? as usize) + 3;
                            lengths.resize(lengths.len() + repeat, 0);
                        }
                        18 => {
                            let repeat = (reader.read_bits(7)? as usize) + 11;
                            lengths.resize(lengths.len() + repeat, 0);
                        }
                        _ => {
                            return Err(ArtifactImageError::CorruptPayload {
                                detail: "invalid DEFLATE code-length symbol".to_string(),
                            });
                        }
                    }
                    if lengths.len() > total_codes {
                        return Err(ArtifactImageError::CorruptPayload {
                            detail: "DEFLATE code lengths exceeded header count".to_string(),
                        });
                    }
                }
                let lit_tree = HuffmanTree::from_lengths(&lengths[..hlit])?;
                let dist_tree = HuffmanTree::from_lengths(&lengths[hlit..])?;
                decode_huffman_block(&mut reader, &lit_tree, &dist_tree, &mut out, max_output_len)?;
            }
            _ => {
                return Err(ArtifactImageError::CorruptPayload {
                    detail: "invalid DEFLATE block type 3".to_string(),
                });
            }
        }

        if bfinal != 0 {
            break;
        }
    }

    let trailer = reader.remaining_aligned_slice();
    if trailer.len() >= 4 {
        let expected_adler = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let actual_adler = adler32(&out);
        if actual_adler != expected_adler {
            return Err(ArtifactImageError::CorruptPayload {
                detail: "zlib Adler-32 checksum mismatch".to_string(),
            });
        }
    }

    Ok(out)
}

fn decode_huffman_block(
    reader: &mut BitReader<'_>,
    lit_tree: &HuffmanTree,
    dist_tree: &HuffmanTree,
    out: &mut Vec<u8>,
    max_output_len: usize,
) -> Result<(), ArtifactImageError> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    loop {
        let sym = lit_tree.decode(reader)?;
        match sym {
            0..=255 => {
                if out.len() >= max_output_len {
                    return Err(ArtifactImageError::CorruptPayload {
                        detail: "DEFLATE literal exceeded expected output bound".to_string(),
                    });
                }
                out.push(sym as u8);
            }
            256 => break,
            257..=285 => {
                let len_idx = (sym - 257) as usize;
                let length = usize::from(LEN_BASE[len_idx])
                    + (reader.read_bits(LEN_EXTRA[len_idx])? as usize);
                let dist_sym = dist_tree.decode(reader)? as usize;
                if dist_sym >= 30 {
                    return Err(ArtifactImageError::CorruptPayload {
                        detail: "invalid DEFLATE distance symbol".to_string(),
                    });
                }
                let distance = usize::from(DIST_BASE[dist_sym])
                    + (reader.read_bits(DIST_EXTRA[dist_sym])? as usize);
                if distance == 0 || distance > out.len() {
                    return Err(ArtifactImageError::CorruptPayload {
                        detail: "DEFLATE distance out of bounds".to_string(),
                    });
                }
                if out.len().saturating_add(length) > max_output_len {
                    return Err(ArtifactImageError::CorruptPayload {
                        detail: "DEFLATE copy exceeded expected output bound".to_string(),
                    });
                }
                for _ in 0..length {
                    let b = out[out.len() - distance];
                    out.push(b);
                }
            }
            _ => {
                return Err(ArtifactImageError::CorruptPayload {
                    detail: "invalid DEFLATE literal/length symbol".to_string(),
                });
            }
        }
    }
    Ok(())
}

// ============================================================================
// Pure-Rust BMP (24/32-bit BI_RGB) & Netpbm (P5/P6) Decoders
// ============================================================================

fn decode_bmp(bytes: &[u8], limits: ArtifactImageLimits) -> Result<ColorImage, ArtifactImageError> {
    if bytes.len() < 54 {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "BMP header too short".to_string(),
        });
    }
    let pixel_offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let dib_size = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
    if dib_size < 40 {
        return Err(ArtifactImageError::UnsupportedFormat {
            detail: format!("unsupported BMP DIB header size {dib_size}"),
        });
    }
    let raw_w = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
    let raw_h = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
    let bpp = u16::from_le_bytes([bytes[28], bytes[29]]);
    let compression = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);
    if raw_w <= 0 || raw_h == 0 || raw_h == i32::MIN {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "invalid BMP dimensions".to_string(),
        });
    }
    if compression != 0 {
        return Err(ArtifactImageError::UnsupportedFormat {
            detail: format!("unsupported BMP compression {compression}"),
        });
    }
    if bpp != 24 && bpp != 32 {
        return Err(ArtifactImageError::UnsupportedFormat {
            detail: format!("unsupported BMP bit depth {bpp}"),
        });
    }
    let top_down = raw_h < 0;
    let (w, h) = validate_dimensions(raw_w as u32, raw_h.unsigned_abs(), limits)?;
    let bytes_per_px = (bpp / 8) as usize;
    let row_stride = (w * bytes_per_px).div_ceil(4) * 4;
    let required = pixel_offset.checked_add(row_stride * h).ok_or_else(|| {
        ArtifactImageError::CorruptPayload {
            detail: "BMP pixel offset overflow".to_string(),
        }
    })?;
    if required > bytes.len() {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "truncated BMP pixel data".to_string(),
        });
    }

    let mut rgba = vec![0u8; w * h * 4];
    for y in 0..h {
        let src_y = if top_down { y } else { h - 1 - y };
        let src_row = &bytes[pixel_offset + src_y * row_stride..];
        for x in 0..w {
            let si = x * bytes_per_px;
            let di = (y * w + x) * 4;
            rgba[di] = src_row[si + 2];
            rgba[di + 1] = src_row[si + 1];
            rgba[di + 2] = src_row[si];
            rgba[di + 3] = if bytes_per_px == 4 {
                src_row[si + 3]
            } else {
                255
            };
        }
    }
    Ok(ColorImage::from_rgba_unmultiplied([w, h], &rgba))
}

fn decode_netpbm(
    bytes: &[u8],
    limits: ArtifactImageLimits,
) -> Result<ColorImage, ArtifactImageError> {
    let is_rgb = bytes.starts_with(b"P6");
    let mut pos = 2usize;

    let read_token = |pos: &mut usize| -> Option<String> {
        while *pos < bytes.len() {
            let b = bytes[*pos];
            if b == b'#' {
                while *pos < bytes.len() && bytes[*pos] != b'\n' {
                    *pos += 1;
                }
            } else if b.is_ascii_whitespace() {
                *pos += 1;
            } else {
                break;
            }
        }
        let start = *pos;
        while *pos < bytes.len() && !bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if start == *pos {
            None
        } else {
            Some(String::from_utf8_lossy(&bytes[start..*pos]).into_owned())
        }
    };

    let width: u32 = read_token(&mut pos)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ArtifactImageError::CorruptPayload {
            detail: "invalid Netpbm width".to_string(),
        })?;
    let height: u32 = read_token(&mut pos)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ArtifactImageError::CorruptPayload {
            detail: "invalid Netpbm height".to_string(),
        })?;
    let maxval: u32 = read_token(&mut pos)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ArtifactImageError::CorruptPayload {
            detail: "invalid Netpbm maxval".to_string(),
        })?;
    if maxval != 255 {
        return Err(ArtifactImageError::UnsupportedFormat {
            detail: format!("unsupported Netpbm maxval {maxval}"),
        });
    }
    if pos >= bytes.len() || !bytes[pos].is_ascii_whitespace() {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "missing whitespace after Netpbm header".to_string(),
        });
    }
    pos += 1;

    let (w, h) = validate_dimensions(width, height, limits)?;
    let channels = if is_rgb { 3 } else { 1 };
    let expected = w * h * channels;
    if pos + expected > bytes.len() {
        return Err(ArtifactImageError::CorruptPayload {
            detail: "truncated Netpbm pixel data".to_string(),
        });
    }
    let data = &bytes[pos..pos + expected];
    let mut rgba = Vec::with_capacity(w * h * 4);
    if is_rgb {
        for px in data.as_chunks::<3>().0 {
            rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
        }
    } else {
        for &g in data {
            rgba.extend_from_slice(&[g, g, g, 255]);
        }
    }
    Ok(ColorImage::from_rgba_unmultiplied([w, h], &rgba))
}

/// Encodes raw RGBA8 pixels into a valid standard PNG byte buffer (useful for tests
/// and synthetic raster previews without external dependencies).
#[must_use]
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    assert_eq!(
        rgba.len(),
        w * h * 4,
        "rgba length must equal width*height*4"
    );

    let mut raw = Vec::with_capacity((w * 4 + 1) * h);
    for y in 0..h {
        raw.push(0); // filter type None
        let row_start = y * w * 4;
        raw.extend_from_slice(&rgba[row_start..row_start + w * 4]);
    }

    // Wrap raw scanlines in valid zlib stream with stored DEFLATE blocks.
    let mut zlib = Vec::with_capacity(raw.len() + 16);
    zlib.push(0x78); // CMF: DEFLATE, 32K window
    zlib.push(0x01); // FLG: no dict, check bits valid (0x7801 % 31 == 0)
    let mut offset = 0usize;
    while offset < raw.len() || raw.is_empty() {
        let chunk_len = (raw.len() - offset).min(65_535);
        let is_final = offset + chunk_len >= raw.len();
        zlib.push(u8::from(is_final)); // BFINAL | BTYPE=00
        let len_u16 = chunk_len as u16;
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&(!len_u16).to_le_bytes());
        zlib.extend_from_slice(&raw[offset..offset + chunk_len]);
        offset += chunk_len;
        if is_final {
            break;
        }
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    push_png_chunk(&mut out, b"IHDR", &ihdr);
    push_png_chunk(&mut out, b"IDAT", &zlib);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_png(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}
