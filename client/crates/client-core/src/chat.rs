use client_ui_model::CanonicalUiSurfaceV1;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Post-IME-composition grace window (ms) to suppress stray Enter key events.
pub const DEFAULT_IME_GRACE_MS: u64 = 50;

/// Maximum number of recent non-timeline finalized run tombstones retained in Layer 2.
pub const MAX_RECENT_FINALIZED_RUNS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    User,
    Assistant,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Sending,
    #[default]
    Sent,
    Streaming,
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatMessage {
    pub id: String,
    pub channel_id: String,
    pub thread_id: Option<String>,
    pub role: MessageRole,
    pub content: String,
    /// ISO-8601 UTC timestamp string used together with `id` for stable ordering.
    pub created_at: String,
    pub updated_at: Option<String>,
    pub reply_to_message_id: Option<String>,
    pub run_id: Option<String>,
    pub delivery_status: DeliveryStatus,
    pub artifact_ids: Vec<String>,
    pub ui_surface: Option<CanonicalUiSurfaceV1>,
    pub pinned: bool,
}

/// Server-returned keyset cursor page metadata (`UiMessagePageInfoDto`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeysetPageInfo {
    pub limit: u32,
    pub has_more_before: bool,
    pub has_more_after: bool,
    pub oldest_cursor: Option<String>,
    pub newest_cursor: Option<String>,
    pub next_before_cursor: Option<String>,
    pub next_after_cursor: Option<String>,
}

/// Active keyset cursor state for a timeline.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeysetCursorState {
    pub before: Option<String>,
    pub after: Option<String>,
    pub oldest_cursor: Option<String>,
    pub newest_cursor: Option<String>,
    pub has_more_before: bool,
    pub has_more_after: bool,
    pub loading_before: bool,
    pub loading_after: bool,
}

/// Per-run live streaming accumulation buffer supporting concurrent multi-run responses.
use crate::activity::RunStatus;

/// Decoded stream cursor matching backend base64url JSON 3-tuple
/// `[created_at_utc_iso, model_attempt_id_uuid, seq_int]` and Postgres
/// `(created_at, model_attempt_id, seq)` total ordering.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamCursor {
    pub created_at_us: i64,
    pub attempt_id: String,
    pub seq: u64,
}

impl StreamCursor {
    /// Decodes a backend base64url-encoded JSON 3-tuple stream cursor using pure Rust `std`.
    #[must_use]
    pub fn decode_base64url(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return None;
        }
        let decoded = decode_base64url_bytes(trimmed)?;
        let json = std::str::from_utf8(&decoded).ok()?;
        let (raw_ts, raw_attempt, seq) = parse_cursor_json_tuple(json)?;
        if raw_attempt.is_empty() || raw_attempt.len() > 128 {
            return None;
        }
        let created_at_us = parse_iso8601_utc_us(&raw_ts)?;
        let attempt_id = if is_canonical_uuid(&raw_attempt) {
            raw_attempt.to_ascii_lowercase()
        } else {
            raw_attempt
        };
        Some(Self {
            created_at_us,
            attempt_id,
            seq,
        })
    }
}

fn is_canonical_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn decode_base64url_bytes(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut pad_count = 0usize;
    for &b in bytes.iter().rev() {
        if b == b'=' {
            pad_count += 1;
        } else {
            break;
        }
    }
    if pad_count > 2 {
        return None;
    }
    if pad_count > 0 && !bytes.len().is_multiple_of(4) {
        return None;
    }
    let unpadded = &bytes[..bytes.len() - pad_count];
    if unpadded.len() % 4 == 1 {
        return None;
    }

    let mut out = Vec::with_capacity((unpadded.len() * 3) / 4);
    let (chunks, rem) = unpadded.as_chunks::<4>();
    for chunk in chunks {
        let v0 = b64url_val(chunk[0])?;
        let v1 = b64url_val(chunk[1])?;
        let v2 = b64url_val(chunk[2])?;
        let v3 = b64url_val(chunk[3])?;
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }
    match rem.len() {
        0 => {}
        2 => {
            let v0 = b64url_val(rem[0])?;
            let v1 = b64url_val(rem[1])?;
            out.push((v0 << 2) | (v1 >> 4));
        }
        3 => {
            let v0 = b64url_val(rem[0])?;
            let v1 = b64url_val(rem[1])?;
            let v2 = b64url_val(rem[2])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => return None,
    }
    Some(out)
}

fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn skip_json_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn parse_json_string(bytes: &[u8], pos: &mut usize) -> Option<String> {
    if bytes.get(*pos) != Some(&b'"') {
        return None;
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let ch = bytes[*pos];
        *pos += 1;
        match ch {
            b'"' => return Some(out),
            b'\\' => {
                let esc = *bytes.get(*pos)?;
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(bytes.get(*pos..*pos + 4)?).ok()?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        *pos += 4;
                        out.push(char::from_u32(code)?);
                    }
                    _ => return None,
                }
            }
            0x00..=0x1F => return None,
            _ => {
                let start = *pos - 1;
                while *pos < bytes.len()
                    && bytes[*pos] != b'"'
                    && bytes[*pos] != b'\\'
                    && bytes[*pos] >= 0x20
                {
                    *pos += 1;
                }
                out.push_str(std::str::from_utf8(&bytes[start..*pos]).ok()?);
            }
        }
    }
    None
}

fn parse_json_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let start = *pos;
    let first = *bytes.get(*pos)?;
    if !first.is_ascii_digit() {
        return None;
    }
    if first == b'0' {
        *pos += 1;
        if bytes.get(*pos).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        return Some(0);
    }
    let mut acc = 0u64;
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        let d = u64::from(bytes[*pos] - b'0');
        acc = acc.checked_mul(10)?.checked_add(d)?;
        *pos += 1;
    }
    if *pos == start {
        return None;
    }
    Some(acc)
}

fn parse_cursor_json_tuple(json: &str) -> Option<(String, String, u64)> {
    let bytes = json.as_bytes();
    let mut pos = 0usize;
    skip_json_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b'[') {
        return None;
    }
    pos += 1;

    skip_json_ws(bytes, &mut pos);
    let ts = parse_json_string(bytes, &mut pos)?;

    skip_json_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b',') {
        return None;
    }
    pos += 1;

    skip_json_ws(bytes, &mut pos);
    let attempt_id = parse_json_string(bytes, &mut pos)?;

    skip_json_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b',') {
        return None;
    }
    pos += 1;

    skip_json_ws(bytes, &mut pos);
    let seq = parse_json_u64(bytes, &mut pos)?;

    skip_json_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b']') {
        return None;
    }
    pos += 1;

    skip_json_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return None;
    }
    Some((ts, attempt_id, seq))
}

fn parse_ascii_u32(slice: &[u8]) -> Option<u32> {
    if slice.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn parse_iso8601_utc_us(raw: &str) -> Option<i64> {
    let b = raw.as_bytes();
    if b.len() < 19 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year = i64::from(parse_ascii_u32(&b[0..4])?);
    let month = parse_ascii_u32(&b[5..7])?;
    let day = parse_ascii_u32(&b[8..10])?;
    let hour = i64::from(parse_ascii_u32(&b[11..13])?);
    let minute = i64::from(parse_ascii_u32(&b[14..16])?);
    let second = i64::from(parse_ascii_u32(&b[17..19])?);

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut pos = 19usize;
    let mut micros = 0i64;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        let mut digits_taken = 0u32;
        while pos < b.len() && b[pos].is_ascii_digit() {
            if digits_taken < 6 {
                micros = micros * 10 + i64::from(b[pos] - b'0');
                digits_taken += 1;
            }
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
        while digits_taken < 6 {
            micros *= 10;
            digits_taken += 1;
        }
    }

    let tz = &b[pos..];
    let offset_secs = match tz {
        [] | [b'Z'] | [b'z'] => 0i64,
        [sign @ (b'+' | b'-'), rest @ ..] => {
            let (tz_h, tz_m) = match rest {
                [h0, h1, b':', m0, m1] => (
                    i64::from(parse_ascii_u32(&[*h0, *h1])?),
                    i64::from(parse_ascii_u32(&[*m0, *m1])?),
                ),
                [h0, h1, m0, m1] => (
                    i64::from(parse_ascii_u32(&[*h0, *h1])?),
                    i64::from(parse_ascii_u32(&[*m0, *m1])?),
                ),
                [h0, h1] => (i64::from(parse_ascii_u32(&[*h0, *h1])?), 0i64),
                _ => return None,
            };
            if tz_h > 23 || tz_m > 59 {
                return None;
            }
            let mag = tz_h * 3600 + tz_m * 60;
            if *sign == b'+' { mag } else { -mag }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?
        .checked_sub(offset_secs)?;
    total_secs.checked_mul(1_000_000)?.checked_add(micros)
}

/// Snapshot of an in-flight active run returned alongside a message page (`activeRuns`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveRunSnapshot {
    pub run_id: String,
    pub task_id: Option<String>,
    pub reply_to_message_id: Option<String>,
    pub status: String,
    pub provisional_content: String,
    pub chunk_ids: Vec<String>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamingRunBuffer {
    pub run_id: String,
    pub task_id: Option<String>,
    pub reply_to_message_id: Option<String>,
    pub state: String,
    pub accumulated_text: String,
    pub seen_chunk_ids: BTreeSet<String>,
    pub last_seq: u64,
    pub last_cursor: Option<String>,
    #[serde(default)]
    pub last_decoded_cursor: Option<StreamCursor>,
}

/// Input payload for [`ChatTimelineState::apply_stream_delta`].
/// Outcome of applying a `run.state` SSE event to [`ChatTimelineState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStateApplyOutcome {
    /// Event was applied (or finalized cleanly).
    Applied,
    /// Event was ignored as stale (already finalized, stale epoch, or cursor <= evicted floor).
    IgnoredStale,
    /// Cursor-less non-terminal `run.state` arrived for an unknown run after Layer-2 eviction.
    /// The run was NOT inserted into `active_streams`; caller should trigger an authoritative
    /// snapshot reload (`hydrate_page` / `activeRuns`) to reconcile genuine new runs vs evicted runs.
    NeedsAuthoritativeSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamDeltaInput {
    pub run_id: String,
    pub task_id: Option<String>,
    pub reply_to_message_id: Option<String>,
    pub chunk_id: String,
    pub cursor: Option<String>,
    pub seq: u64,
    pub delta: String,
}

/// Guards Enter-to-submit during and immediately after IME composition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImeCompositionGuard {
    pub is_composing: bool,
    pub last_composition_end_ms: Option<u64>,
    pub grace_window_ms: u64,
}

impl Default for ImeCompositionGuard {
    fn default() -> Self {
        Self {
            is_composing: false,
            last_composition_end_ms: None,
            grace_window_ms: DEFAULT_IME_GRACE_MS,
        }
    }
}

impl ImeCompositionGuard {
    pub fn on_composition_start(&mut self) {
        self.is_composing = true;
    }

    pub fn on_composition_end(&mut self, now_ms: u64) {
        self.is_composing = false;
        self.last_composition_end_ms = Some(now_ms);
    }

    /// Returns `true` when Enter must NOT submit the message (active composition or within grace window).
    #[must_use]
    pub fn should_suppress_enter_submit(&self, now_ms: u64) -> bool {
        if self.is_composing {
            return true;
        }
        if let Some(ended_at) = self.last_composition_end_ms
            && now_ms.saturating_sub(ended_at) <= self.grace_window_ms
        {
            return true;
        }
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentUploadStatus {
    Pending,
    Uploading,
    Completed,
    Failed { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentDraft {
    pub local_id: String,
    pub file_name: String,
    pub media_type: String,
    pub byte_length: u64,
    pub sha256: Option<String>,
    pub upload_id: Option<String>,
    pub artifact_id: Option<String>,
    pub progress_bytes: u64,
    pub status: AttachmentUploadStatus,
    pub preview_object_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatManagementState {
    pub search_query: String,
    pub search_matches: Vec<String>,
    pub pinned_message_ids: BTreeSet<String>,
    pub rename_draft: Option<String>,
    pub archived: bool,
    pub deleted_message_ids: BTreeSet<String>,
}

/// Computed visible range and spacers for variable-height message virtualization.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VirtualWindow {
    pub start_index: usize,
    pub end_index: usize,
    pub total_height: f32,
    pub top_spacer: f32,
    pub bottom_spacer: f32,
}

/// Scroll anchor used to keep viewport stable when prepending older pages.
#[derive(Debug, Clone, PartialEq)]
pub struct ScrollAnchor {
    pub at_bottom: bool,
    pub message_id: Option<String>,
    pub item_offset: f32,
}

#[derive(Debug, Clone, Copy)]
struct CachedHeight {
    height: f32,
    measured: bool,
}

/// O(log N) variable-height timeline virtualizer capable of 10k+ messages.
#[derive(Debug, Clone)]
pub struct VirtualizerState {
    entries: Vec<CachedHeight>,
    prefix_offsets: Vec<f32>,
    dirty: bool,
    width_bucket: u16,
    pub item_spacing: f32,
}

impl Default for VirtualizerState {
    fn default() -> Self {
        Self::new(8.0)
    }
}

impl VirtualizerState {
    #[must_use]
    pub fn new(item_spacing: f32) -> Self {
        Self {
            entries: Vec::new(),
            prefix_offsets: vec![0.0],
            dirty: false,
            width_bucket: 0,
            item_spacing,
        }
    }

    pub fn sync_messages(&mut self, messages: &[ChatMessage], content_width: f32) {
        let bucket = (content_width.max(120.0) / 16.0).round() as u16;
        let width_changed = bucket != self.width_bucket;
        if width_changed {
            self.width_bucket = bucket;
        }

        if self.entries.len() != messages.len() {
            self.entries.clear();
            self.entries.reserve(messages.len());
            for msg in messages {
                self.entries.push(CachedHeight {
                    height: estimate_message_height(msg, content_width),
                    measured: false,
                });
            }
            self.dirty = true;
        } else if width_changed {
            for (entry, msg) in self.entries.iter_mut().zip(messages.iter()) {
                if !entry.measured {
                    entry.height = estimate_message_height(msg, content_width);
                    self.dirty = true;
                }
            }
        }

        if self.dirty {
            self.rebuild_offsets();
        }
    }

    pub fn record_measured_height(&mut self, index: usize, measured_height: f32) -> f32 {
        let Some(entry) = self.entries.get_mut(index) else {
            return 0.0;
        };
        let clamped = measured_height.max(40.0);
        let delta = clamped - entry.height;
        if delta.abs() > 0.5 || !entry.measured {
            entry.height = clamped;
            entry.measured = true;
            self.dirty = true;
            return delta;
        }
        0.0
    }

    fn ensure_offsets(&mut self) {
        if self.dirty {
            self.rebuild_offsets();
        }
    }

    fn rebuild_offsets(&mut self) {
        self.prefix_offsets.clear();
        self.prefix_offsets.reserve(self.entries.len() + 1);
        let mut acc = 0.0f32;
        self.prefix_offsets.push(0.0);
        for (idx, entry) in self.entries.iter().enumerate() {
            acc += entry.height;
            if idx + 1 < self.entries.len() {
                acc += self.item_spacing;
            }
            self.prefix_offsets.push(acc);
        }
        self.dirty = false;
    }

    #[must_use]
    pub fn total_height(&mut self) -> f32 {
        self.ensure_offsets();
        *self.prefix_offsets.last().unwrap_or(&0.0)
    }

    #[must_use]
    pub fn compute_window(
        &mut self,
        scroll_y: f32,
        viewport_height: f32,
        overscan: usize,
    ) -> VirtualWindow {
        self.ensure_offsets();
        let n = self.entries.len();
        let total_height = *self.prefix_offsets.last().unwrap_or(&0.0);
        if n == 0 {
            return VirtualWindow {
                start_index: 0,
                end_index: 0,
                total_height: 0.0,
                top_spacer: 0.0,
                bottom_spacer: 0.0,
            };
        }

        let top_y = scroll_y.max(0.0);
        let bottom_y = (top_y + viewport_height.max(1.0)).max(top_y);
        let first_visible = self.prefix_offsets[1..]
            .partition_point(|&bottom| bottom <= top_y)
            .min(n - 1);
        let past_last = self.prefix_offsets[..n].partition_point(|&top| top < bottom_y);

        let start_index = first_visible.saturating_sub(overscan);
        let end_index = (past_last + overscan).min(n).max(start_index);
        let top_spacer = self.prefix_offsets[start_index];
        let end_offset = self.prefix_offsets[end_index];
        let bottom_spacer = (total_height - end_offset).max(0.0);

        VirtualWindow {
            start_index,
            end_index,
            total_height,
            top_spacer,
            bottom_spacer,
        }
    }

    pub fn capture_anchor(
        &mut self,
        messages: &[ChatMessage],
        scroll_y: f32,
        viewport_height: f32,
    ) -> ScrollAnchor {
        self.ensure_offsets();
        let total = self.total_height();
        let at_bottom =
            total <= viewport_height + 4.0 || (scroll_y + viewport_height + 24.0 >= total);
        if self.entries.is_empty() || messages.is_empty() {
            return ScrollAnchor {
                at_bottom: true,
                message_id: None,
                item_offset: 0.0,
            };
        }
        let idx = self.prefix_offsets[1..]
            .partition_point(|&bottom| bottom <= scroll_y.max(0.0))
            .min(self.entries.len() - 1);
        let item_top = self.prefix_offsets[idx];
        ScrollAnchor {
            at_bottom,
            message_id: messages.get(idx).map(|m| m.id.clone()),
            item_offset: (scroll_y - item_top).max(0.0),
        }
    }

    pub fn resolve_anchor(
        &mut self,
        messages: &[ChatMessage],
        anchor: &ScrollAnchor,
        viewport_height: f32,
    ) -> f32 {
        self.ensure_offsets();
        let total = self.total_height();
        if total <= viewport_height {
            return 0.0;
        }
        if anchor.at_bottom {
            return (total - viewport_height).max(0.0);
        }
        if let Some(ref target_id) = anchor.message_id
            && let Some(idx) = messages.iter().position(|m| m.id == *target_id)
        {
            let new_top = self.prefix_offsets.get(idx).copied().unwrap_or(0.0);
            return (new_top + anchor.item_offset).clamp(0.0, (total - viewport_height).max(0.0));
        }
        0.0
    }

    pub fn purge(&mut self) {
        self.entries.clear();
        self.prefix_offsets.clear();
        self.prefix_offsets.push(0.0);
        self.dirty = false;
        self.width_bucket = 0;
    }
}

#[must_use]
pub fn estimate_message_height(msg: &ChatMessage, content_width: f32) -> f32 {
    let text_width = (content_width - 76.0).max(180.0);
    let approx_chars_per_line = (text_width / 11.5).max(14.0);
    let mut lines = 0.0f32;
    let mut in_code = false;

    for raw_line in msg.content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_code = !in_code;
            lines += 1.2;
            continue;
        }
        if in_code {
            lines += 1.0;
        } else {
            let units: f32 = raw_line
                .chars()
                .map(|c| if c.is_ascii() { 0.6 } else { 1.15 })
                .sum();
            lines += (units / approx_chars_per_line).ceil().max(1.0);
        }
    }
    if lines == 0.0 {
        lines = 1.0;
    }
    let surface_h = if msg.ui_surface.is_some() { 180.0 } else { 0.0 };
    (52.0 + lines * 21.0 + surface_h).max(60.0)
}

/// Complete chat timeline state with keyset paging, streaming, IME guard, and 10k+ virtualization.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FinalizedRunEntry {
    run_id: String,
    last_cursor: Option<StreamCursor>,
}

fn finalized_run_id_for_message(msg: &ChatMessage) -> Option<&str> {
    if msg.role == MessageRole::User
        || msg.id.starts_with("stream-")
        || matches!(
            msg.delivery_status,
            DeliveryStatus::Sending | DeliveryStatus::Streaming
        )
    {
        return None;
    }
    msg.run_id.as_deref().filter(|rid| !rid.is_empty())
}

#[derive(Debug, Clone, Default)]
pub struct ChatTimelineState {
    pub channel_id: Option<String>,
    pub thread_id: Option<String>,
    /// Deduplicated messages in strict ascending `(created_at, id)` order.
    pub messages: Vec<ChatMessage>,
    index_by_id: BTreeMap<String, usize>,
    pub cursor: KeysetCursorState,
    pub active_streams: BTreeMap<String, StreamingRunBuffer>,
    /// Layer 1: Exact ref-counted set of finalized run IDs present in `self.messages`.
    finalized_runs_in_timeline: BTreeMap<String, usize>,
    /// Layer 2: Bounded FIFO ring (256) of recently finalized runs not covered by Layer 1.
    finalized_run_ids: BTreeSet<String>,
    finalized_run_order: VecDeque<FinalizedRunEntry>,
    /// Layer 3: Eviction-advancing monotonic cursor floor populated ONLY when a Layer-2 entry
    /// carrying `last_cursor: Some(c)` is evicted past `MAX_RECENT_FINALIZED_RUNS`.
    pub evicted_finalized_cursor_floor: Option<StreamCursor>,
    /// Set to `true` once any Layer-2 tombstone has been evicted in the current `stream_epoch`
    /// (including cursor-less finalized runs). Prevents delayed cursor-less `run.state` events
    /// from resurrecting evicted runs into `active_streams` until authoritative snapshot resync.
    pub has_evicted_finalized_runs: bool,
    /// Layer 4: Monotonic stream epoch incremented on channel clear/switch or full snapshot resync.
    pub stream_epoch: u64,
    /// Deduplication flag: set when a cursor-less non-terminal `run.state` after Layer-2
    /// eviction triggers an authoritative snapshot reload; cleared once the snapshot arrives.
    pub authoritative_resync_pending: bool,
    pub draft_text: String,
    pub ime_guard: ImeCompositionGuard,
    pub selected_model: Option<String>,
    pub available_models: Vec<String>,
    pub attachments: Vec<AttachmentDraft>,
    pub management: ChatManagementState,
    pub virtualizer: VirtualizerState,
}

impl ChatTimelineState {
    fn increment_timeline_finalized_run(&mut self, run_id: &str) {
        *self
            .finalized_runs_in_timeline
            .entry(run_id.to_owned())
            .or_insert(0) += 1;
    }

    fn decrement_timeline_finalized_run(&mut self, run_id: &str) {
        if let Some(count) = self.finalized_runs_in_timeline.get_mut(run_id) {
            if *count <= 1 {
                self.finalized_runs_in_timeline.remove(run_id);
            } else {
                *count -= 1;
            }
        }
    }

    fn rebuild_finalized_runs_in_timeline(&mut self) {
        self.finalized_runs_in_timeline.clear();
        for msg in &self.messages {
            if let Some(rid) = finalized_run_id_for_message(msg) {
                *self
                    .finalized_runs_in_timeline
                    .entry(rid.to_owned())
                    .or_insert(0) += 1;
            }
        }
    }

    /// Merges a keyset-paged batch of messages with ID deduplication and stable `(created_at, id)` ordering.
    ///
    /// When `preserve_older` is `true`, already-loaded older messages are retained alongside the
    /// newly fetched page (preserving canonical deduplication and ordering contract).
    pub fn merge_page(
        &mut self,
        incoming: Vec<ChatMessage>,
        page_info: KeysetPageInfo,
        preserve_older: bool,
    ) {
        self.authoritative_resync_pending = false;
        let incoming_empty = incoming.is_empty();
        let prev_oldest_key = self
            .messages
            .first()
            .map(|m| (m.created_at.clone(), m.id.clone()));
        if !preserve_older {
            self.messages.clear();
            self.index_by_id.clear();
            self.finalized_runs_in_timeline.clear();
        }

        let mut merged_by_id: BTreeMap<String, ChatMessage> = BTreeMap::new();
        for existing in self.messages.drain(..) {
            if !self.management.deleted_message_ids.contains(&existing.id) {
                merged_by_id.insert(existing.id.clone(), existing);
            }
        }
        for msg in incoming {
            if !self.management.deleted_message_ids.contains(&msg.id) {
                merged_by_id.insert(msg.id.clone(), msg);
            }
        }

        let mut ordered: Vec<ChatMessage> = merged_by_id.into_values().collect();
        ordered.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });

        self.index_by_id.clear();
        for (idx, msg) in ordered.iter().enumerate() {
            self.index_by_id.insert(msg.id.clone(), idx);
        }
        self.messages = ordered;
        self.rebuild_finalized_runs_in_timeline();

        if preserve_older {
            let extended_older = match (prev_oldest_key.as_ref(), self.messages.first()) {
                (None, Some(_)) => true,
                (Some((prev_ts, prev_id)), Some(curr)) => {
                    (curr.created_at.as_str(), curr.id.as_str())
                        < (prev_ts.as_str(), prev_id.as_str())
                }
                _ => false,
            };
            if self.cursor.oldest_cursor.is_none() || extended_older {
                self.cursor.oldest_cursor = page_info.oldest_cursor;
                self.cursor.before = page_info.next_before_cursor;
                self.cursor.has_more_before = page_info.has_more_before;
            } else if !page_info.has_more_before && incoming_empty {
                self.cursor.has_more_before = false;
            }
            if page_info.newest_cursor.is_some() {
                self.cursor.newest_cursor = page_info.newest_cursor;
                self.cursor.after = page_info.next_after_cursor;
                self.cursor.has_more_after = page_info.has_more_after;
            }
        } else {
            self.cursor.before = page_info.next_before_cursor;
            self.cursor.after = page_info.next_after_cursor;
            self.cursor.oldest_cursor = page_info.oldest_cursor;
            self.cursor.newest_cursor = page_info.newest_cursor;
            self.cursor.has_more_before = page_info.has_more_before;
            self.cursor.has_more_after = page_info.has_more_after;
        }
        self.cursor.loading_before = false;
        self.cursor.loading_after = false;
        self.refresh_search_matches();
    }

    /// Begins a full snapshot resync: bumps `stream_epoch`, clears transient stream buffers,
    /// recent tombstones, evicted cursor floor, and `stream-*` placeholder rows.
    pub fn begin_full_snapshot_resync(&mut self) {
        self.authoritative_resync_pending = false;
        self.stream_epoch = self.stream_epoch.saturating_add(1);
        self.active_streams.clear();
        self.finalized_run_ids.clear();
        self.finalized_run_order.clear();
        self.evicted_finalized_cursor_floor = None;
        self.has_evicted_finalized_runs = false;
        let before = self.messages.len();
        self.messages.retain(|m| !m.id.starts_with("stream-"));
        if self.messages.len() != before {
            self.rebuild_index();
            self.rebuild_finalized_runs_in_timeline();
            self.refresh_search_matches();
        }
    }

    /// Hydrates a fetched message page together with authoritative `active_runs` snapshots,
    /// reconciling in-flight stream buffers against persisted finalized messages and returning
    /// the recommended SSE resume cursor (minimum cursor across active runs so none miss chunks).
    pub fn hydrate_page(
        &mut self,
        incoming: Vec<ChatMessage>,
        active_runs: Vec<ActiveRunSnapshot>,
        page_info: KeysetPageInfo,
        preserve_older: bool,
    ) -> Option<String> {
        self.authoritative_resync_pending = false;
        self.merge_page(incoming, page_info, preserve_older);

        // Remove any active stream already superseded by a persisted finalized message.
        self.active_streams
            .retain(|rid, _| !self.finalized_runs_in_timeline.contains_key(rid));

        let active_run_ids: BTreeSet<String> = active_runs
            .iter()
            .filter(|snap| !RunStatus::parse(&snap.status).is_terminal())
            .map(|snap| snap.run_id.clone())
            .collect();

        if !preserve_older {
            self.active_streams
                .retain(|rid, _| active_run_ids.contains(rid));
        }

        for snap in active_runs {
            if self.finalized_runs_in_timeline.contains_key(&snap.run_id) {
                continue;
            }
            let parsed = RunStatus::parse(&snap.status);
            let decoded_next = snap
                .next_cursor
                .as_deref()
                .and_then(StreamCursor::decode_base64url);
            if parsed.is_terminal() {
                let prev_cursor = self
                    .active_streams
                    .remove(&snap.run_id)
                    .and_then(|b| b.last_decoded_cursor);
                let best_cursor = match (decoded_next, prev_cursor) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                self.record_finalized_run(&snap.run_id, best_cursor);
                continue;
            }

            let normalized_state = if parsed == RunStatus::Unknown {
                if snap.status.is_empty() {
                    "RUNNING".to_owned()
                } else {
                    snap.status
                }
            } else {
                parsed.as_canonical_str().to_owned()
            };
            let snap_seq = decoded_next.as_ref().map(|c| c.seq).unwrap_or(0);

            if let Some(existing) = self.active_streams.get_mut(&snap.run_id) {
                let existing_is_newer = match (&existing.last_decoded_cursor, &decoded_next) {
                    (Some(cur), Some(inc)) => cur > inc,
                    (Some(_), None) => true,
                    (None, Some(_)) => false,
                    (None, None) => {
                        existing.accumulated_text.len() > snap.provisional_content.len()
                    }
                };
                if existing.task_id.is_none() {
                    existing.task_id = snap.task_id;
                }
                if existing.reply_to_message_id.is_none() {
                    existing.reply_to_message_id = snap.reply_to_message_id;
                }
                existing.state = normalized_state;
                for cid in snap.chunk_ids {
                    existing.seen_chunk_ids.insert(cid);
                }
                if !existing_is_newer {
                    existing.accumulated_text = snap.provisional_content;
                    if snap_seq > 0 {
                        existing.last_seq = snap_seq;
                    }
                    if snap.next_cursor.is_some() {
                        existing.last_cursor = snap.next_cursor;
                    }
                    if decoded_next.is_some() {
                        existing.last_decoded_cursor = decoded_next;
                    }
                }
            } else {
                self.active_streams.insert(
                    snap.run_id.clone(),
                    StreamingRunBuffer {
                        run_id: snap.run_id,
                        task_id: snap.task_id,
                        reply_to_message_id: snap.reply_to_message_id,
                        state: normalized_state,
                        accumulated_text: snap.provisional_content,
                        seen_chunk_ids: snap.chunk_ids.into_iter().collect(),
                        last_seq: snap_seq,
                        last_cursor: snap.next_cursor,
                        last_decoded_cursor: decoded_next,
                    },
                );
            }
        }

        // Choose the minimum decoded cursor across active runs so resuming SSE replays
        // every missing chunk for all concurrent active runs (already-seen chunks are deduped).
        let mut best_decoded: Option<(&StreamCursor, &str)> = None;
        let mut fallback_raw: Option<&str> = None;
        for buf in self.active_streams.values() {
            if let Some(ref raw) = buf.last_cursor {
                if fallback_raw.is_none() {
                    fallback_raw = Some(raw.as_str());
                }
                if let Some(ref decoded) = buf.last_decoded_cursor
                    && best_decoded.is_none_or(|(cur, _)| decoded < cur)
                {
                    best_decoded = Some((decoded, raw.as_str()));
                }
            }
        }
        best_decoded
            .map(|(_, raw)| raw.to_owned())
            .or_else(|| fallback_raw.map(str::to_owned))
    }

    /// Clears all loaded messages and keeps `index_by_id`, lifecycle fences, and `search_matches` synchronized.
    pub fn clear_messages(&mut self) {
        self.messages.clear();
        self.index_by_id.clear();
        self.finalized_runs_in_timeline.clear();
        self.management.search_matches.clear();
        self.active_streams.clear();
        self.finalized_run_ids.clear();
        self.finalized_run_order.clear();
        self.evicted_finalized_cursor_floor = None;
        self.has_evicted_finalized_runs = false;
        self.stream_epoch = self.stream_epoch.saturating_add(1);
    }

    fn resolve_index_by_id(&mut self, message_id: &str) -> Option<usize> {
        if let Some(&idx) = self.index_by_id.get(message_id) {
            if self.messages.get(idx).is_some_and(|m| m.id == message_id) {
                return Some(idx);
            }
            self.rebuild_index();
            return self.index_by_id.get(message_id).copied();
        }
        if self.index_by_id.len() != self.messages.len() {
            self.rebuild_index();
            return self.index_by_id.get(message_id).copied();
        }
        None
    }

    /// Removes a message (e.g. optimistic or streaming placeholder) and rebuilds `index_by_id`
    /// and `finalized_runs_in_timeline` so subsequent `upsert_message` calls never observe stale indices.
    pub fn remove_message_by_id(&mut self, message_id: &str) {
        let before = self.messages.len();
        let mut removed_run_ids: Vec<String> = Vec::new();
        self.messages.retain(|m| {
            if m.id == message_id {
                if let Some(rid) = finalized_run_id_for_message(m) {
                    removed_run_ids.push(rid.to_owned());
                }
                false
            } else {
                true
            }
        });
        for rid in removed_run_ids {
            self.decrement_timeline_finalized_run(&rid);
        }
        if self.messages.len() != before {
            self.rebuild_index();
            self.management.search_matches.retain(|id| id != message_id);
        }
    }

    /// Upserts a single message while keeping `(created_at, id)` ascending order and deduplication.
    pub fn upsert_message(&mut self, msg: ChatMessage) {
        if self.management.deleted_message_ids.contains(&msg.id) {
            return;
        }
        let search_query = self.management.search_query.trim().to_lowercase();
        if let Some(idx) = self.resolve_index_by_id(&msg.id) {
            let old_finalized_run =
                finalized_run_id_for_message(&self.messages[idx]).map(str::to_owned);
            let new_finalized_run = finalized_run_id_for_message(&msg).map(str::to_owned);
            let order_unchanged = self.messages[idx].created_at == msg.created_at;
            let was_matching = !search_query.is_empty()
                && self.messages[idx]
                    .content
                    .to_lowercase()
                    .contains(&search_query);
            let now_matching =
                !search_query.is_empty() && msg.content.to_lowercase().contains(&search_query);
            self.messages[idx] = msg;
            if old_finalized_run != new_finalized_run {
                if let Some(old_rid) = old_finalized_run {
                    self.decrement_timeline_finalized_run(&old_rid);
                }
                if let Some(new_rid) = new_finalized_run {
                    self.increment_timeline_finalized_run(&new_rid);
                }
            }
            if order_unchanged {
                if was_matching != now_matching {
                    self.refresh_search_matches();
                }
                return;
            }
        } else {
            let is_strictly_newer = self
                .messages
                .last()
                .is_none_or(|last| (&last.created_at, &last.id) < (&msg.created_at, &msg.id));
            let idx = self.messages.len();
            let id = msg.id.clone();
            let new_finalized_run = finalized_run_id_for_message(&msg).map(str::to_owned);
            let matches_search =
                !search_query.is_empty() && msg.content.to_lowercase().contains(&search_query);
            self.messages.push(msg);
            if let Some(new_rid) = new_finalized_run {
                self.increment_timeline_finalized_run(&new_rid);
            }
            if is_strictly_newer {
                self.index_by_id.insert(id.clone(), idx);
                if matches_search {
                    self.management.search_matches.push(id);
                }
                return;
            }
        }

        self.messages.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        self.rebuild_index();
        self.refresh_search_matches();
    }

    fn is_run_finalized(&self, run_id: &str) -> bool {
        self.finalized_runs_in_timeline.contains_key(run_id)
            || self.finalized_run_ids.contains(run_id)
    }

    fn record_finalized_run(&mut self, run_id: &str, last_cursor: Option<StreamCursor>) {
        // Layer 1 already covers this run: skip Layer 2 FIFO insertion so reconnect
        // terminal `run.state` floods do not churn recent tombstones.
        if self.finalized_runs_in_timeline.contains_key(run_id) {
            return;
        }
        if self.finalized_run_ids.contains(run_id) {
            if let Some(new_cur) = last_cursor
                && let Some(entry) = self
                    .finalized_run_order
                    .iter_mut()
                    .find(|e| e.run_id == run_id)
                && entry
                    .last_cursor
                    .as_ref()
                    .is_none_or(|prev| new_cur > *prev)
            {
                entry.last_cursor = Some(new_cur);
            }
            return;
        }
        while self.finalized_run_order.len() >= MAX_RECENT_FINALIZED_RUNS {
            if let Some(oldest) = self.finalized_run_order.pop_front() {
                self.finalized_run_ids.remove(&oldest.run_id);
                self.has_evicted_finalized_runs = true;
                if let Some(evicted_cursor) = oldest.last_cursor {
                    let advance = match &self.evicted_finalized_cursor_floor {
                        None => true,
                        Some(cur) => evicted_cursor > *cur,
                    };
                    if advance {
                        self.evicted_finalized_cursor_floor = Some(evicted_cursor);
                    }
                }
            }
        }
        self.finalized_run_ids.insert(run_id.to_owned());
        self.finalized_run_order.push_back(FinalizedRunEntry {
            run_id: run_id.to_owned(),
            last_cursor,
        });
    }

    /// Applies a stream delta only when `expected_stream_epoch` matches `self.stream_epoch`,
    /// fencing stale SSE chunks emitted prior to `clear_messages()`, `begin_full_snapshot_resync()`,
    /// or `purge()`.
    pub fn apply_stream_delta_with_epoch(
        &mut self,
        expected_stream_epoch: u64,
        input: StreamDeltaInput,
    ) {
        if expected_stream_epoch != self.stream_epoch {
            return;
        }
        self.apply_stream_delta(input);
    }

    pub fn apply_stream_delta(&mut self, input: StreamDeltaInput) {
        let decoded_cursor = input
            .cursor
            .as_deref()
            .and_then(StreamCursor::decode_base64url);

        if self.is_run_finalized(&input.run_id) {
            return;
        }

        // Layer 3: Reject any run without an accepted cursor yet (including an empty
        // `run.state` placeholder) if its decoded stream cursor is at or below the
        // evicted finalized cursor floor. Never compare `run_id` lexicographically.
        let has_no_accepted_cursor = self
            .active_streams
            .get(&input.run_id)
            .and_then(|b| b.last_decoded_cursor.as_ref())
            .is_none();
        if has_no_accepted_cursor
            && let (Some(cur), Some(floor)) =
                (&decoded_cursor, &self.evicted_finalized_cursor_floor)
            && cur <= floor
        {
            if self
                .active_streams
                .get(&input.run_id)
                .is_some_and(|b| b.accumulated_text.is_empty() && b.last_decoded_cursor.is_none())
            {
                self.active_streams.remove(&input.run_id);
            }
            return;
        }

        let entry = self
            .active_streams
            .entry(input.run_id.clone())
            .or_insert_with(|| StreamingRunBuffer {
                run_id: input.run_id,
                task_id: input.task_id.clone(),
                reply_to_message_id: input.reply_to_message_id.clone(),
                state: "STREAMING".to_owned(),
                accumulated_text: String::new(),
                seen_chunk_ids: BTreeSet::new(),
                last_seq: 0,
                last_cursor: None,
                last_decoded_cursor: None,
            });

        // For an active run, prefer StreamCursor comparison when both decode (fixing
        // multi-attempt retry `seq` resets), falling back to `seq <= last_seq` when absent.
        let mut reset_seq_for_new_attempt = false;
        match (&decoded_cursor, &entry.last_decoded_cursor) {
            (Some(incoming_cur), Some(last_cur)) => {
                if incoming_cur <= last_cur {
                    return;
                }
                if incoming_cur.attempt_id != last_cur.attempt_id {
                    reset_seq_for_new_attempt = true;
                }
            }
            _ => {
                if input.seq > 0 && entry.last_seq > 0 && input.seq <= entry.last_seq {
                    return;
                }
            }
        }

        if !entry.seen_chunk_ids.insert(input.chunk_id) {
            return;
        }
        if entry.task_id.is_none() {
            entry.task_id = input.task_id;
        }
        if entry.reply_to_message_id.is_none() {
            entry.reply_to_message_id = input.reply_to_message_id;
        }
        entry.accumulated_text.push_str(&input.delta);
        if reset_seq_for_new_attempt || input.seq > entry.last_seq {
            entry.last_seq = input.seq;
        }
        if let Some(cur) = decoded_cursor {
            if entry
                .last_decoded_cursor
                .as_ref()
                .is_none_or(|prev| cur > *prev)
            {
                entry.last_decoded_cursor = Some(cur);
                entry.last_cursor = input.cursor;
            }
        } else if input.cursor.is_some() && entry.last_decoded_cursor.is_none() {
            entry.last_cursor = input.cursor;
        }
    }

    /// Applies a run state transition only when `expected_stream_epoch` matches `self.stream_epoch`.
    pub fn apply_run_state_with_epoch(
        &mut self,
        expected_stream_epoch: u64,
        run_id: String,
        task_id: Option<String>,
        state: String,
    ) -> RunStateApplyOutcome {
        if expected_stream_epoch != self.stream_epoch {
            return RunStateApplyOutcome::IgnoredStale;
        }
        self.apply_run_state(run_id, task_id, state)
    }

    /// Applies a run state transition with an optional stream cursor only when
    /// `expected_stream_epoch` matches `self.stream_epoch`.
    pub fn apply_run_state_with_epoch_and_cursor(
        &mut self,
        expected_stream_epoch: u64,
        run_id: String,
        task_id: Option<String>,
        state: String,
        cursor: Option<String>,
    ) -> RunStateApplyOutcome {
        if expected_stream_epoch != self.stream_epoch {
            return RunStateApplyOutcome::IgnoredStale;
        }
        self.apply_run_state_with_cursor(run_id, task_id, state, cursor)
    }

    /// Applies a cursor-less `run.state` transition.
    ///
    /// Once Layer-2 tombstone eviction has occurred in the current `stream_epoch`
    /// (`has_evicted_finalized_runs || evicted_finalized_cursor_floor.is_some()`), a
    /// non-terminal cursor-less `run.state` for an unknown `run_id` is NOT inserted into
    /// `active_streams` (preventing zombie resurrection of evicted runs) and returns
    /// [`RunStateApplyOutcome::NeedsAuthoritativeSnapshot`] so the caller triggers an
    /// authoritative snapshot reload (`hydrate_page` / `activeRuns`).
    pub fn apply_run_state(
        &mut self,
        run_id: String,
        task_id: Option<String>,
        state: String,
    ) -> RunStateApplyOutcome {
        self.apply_run_state_with_cursor(run_id, task_id, state, None)
    }

    /// Applies a `run.state` transition with an optional backend stream cursor.
    pub fn apply_run_state_with_cursor(
        &mut self,
        run_id: String,
        task_id: Option<String>,
        state: String,
        cursor: Option<String>,
    ) -> RunStateApplyOutcome {
        let parsed = RunStatus::parse(&state);
        let decoded_cursor = cursor.as_deref().and_then(StreamCursor::decode_base64url);

        if self.is_run_finalized(&run_id) {
            return RunStateApplyOutcome::IgnoredStale;
        }
        if parsed.is_terminal() {
            if let Some(existing) = self.active_streams.get(&run_id) {
                let last_cursor = match (&existing.last_decoded_cursor, &decoded_cursor) {
                    (Some(a), Some(b)) => Some(a.clone().max(b.clone())),
                    (Some(a), None) => Some(a.clone()),
                    (None, Some(b)) => Some(b.clone()),
                    (None, None) => None,
                };
                if existing.accumulated_text.is_empty() {
                    self.active_streams.remove(&run_id);
                    self.record_finalized_run(&run_id, last_cursor);
                    return RunStateApplyOutcome::Applied;
                }
            } else {
                self.record_finalized_run(&run_id, decoded_cursor);
                return RunStateApplyOutcome::Applied;
            }
        } else if !self.active_streams.contains_key(&run_id) {
            let eviction_occurred =
                self.has_evicted_finalized_runs || self.evicted_finalized_cursor_floor.is_some();
            if eviction_occurred {
                match (&decoded_cursor, &self.evicted_finalized_cursor_floor) {
                    // Cursor-less non-terminal run.state for an unknown run after Layer-2
                    // eviction: do NOT insert into active_streams (prevent zombie resurrection),
                    // and request an authoritative snapshot reload to reconcile new vs evicted runs.
                    (None, _) => return RunStateApplyOutcome::NeedsAuthoritativeSnapshot,
                    // Cursor is at or below the evicted finalized cursor floor: stale -> reject.
                    (Some(cur), Some(floor)) if cur <= floor => {
                        return RunStateApplyOutcome::IgnoredStale;
                    }
                    // Cursor is strictly above floor (or only cursor-less runs were evicted):
                    // provably fresh cursor-bearing event -> allow admission.
                    (Some(_), _) => {}
                }
            }
        }
        let normalized_state = if parsed == RunStatus::Unknown {
            state
        } else {
            parsed.as_canonical_str().to_owned()
        };
        let mut terminal_cursor: Option<StreamCursor> = None;
        {
            let entry = self
                .active_streams
                .entry(run_id.clone())
                .or_insert_with(|| StreamingRunBuffer {
                    run_id: run_id.clone(),
                    task_id: task_id.clone(),
                    reply_to_message_id: None,
                    state: normalized_state.clone(),
                    accumulated_text: String::new(),
                    seen_chunk_ids: BTreeSet::new(),
                    last_seq: 0,
                    last_cursor: None,
                    last_decoded_cursor: None,
                });
            if entry.task_id.is_none() {
                entry.task_id = task_id;
            }
            entry.state = normalized_state;
            if let Some(cur) = decoded_cursor
                && entry
                    .last_decoded_cursor
                    .as_ref()
                    .is_none_or(|prev| cur > *prev)
            {
                entry.last_decoded_cursor = Some(cur);
                entry.last_cursor = cursor;
            }
            if parsed.is_terminal() {
                terminal_cursor = entry.last_decoded_cursor.clone();
            }
        }
        if parsed.is_terminal() {
            self.record_finalized_run(&run_id, terminal_cursor);
        }
        RunStateApplyOutcome::Applied
    }

    /// Applies a finalized assistant message only when `expected_stream_epoch` matches `self.stream_epoch`.
    pub fn apply_message_final_with_epoch(
        &mut self,
        expected_stream_epoch: u64,
        message: ChatMessage,
    ) {
        if expected_stream_epoch != self.stream_epoch {
            return;
        }
        self.apply_message_final(message);
    }

    pub fn apply_message_final(&mut self, message: ChatMessage) {
        let run_id = message.run_id.clone();
        let last_cursor = run_id
            .as_deref()
            .and_then(|rid| self.active_streams.remove(rid))
            .and_then(|buf| buf.last_decoded_cursor);
        if let Some(ref rid) = run_id {
            let placeholder_id = format!("stream-{rid}");
            self.remove_message_by_id(&placeholder_id);
        }
        self.upsert_message(message);
        if let Some(ref rid) = run_id {
            self.record_finalized_run(rid, last_cursor);
        }
    }

    #[must_use]
    pub fn can_submit_draft(&self, now_ms: u64) -> bool {
        if self.ime_guard.should_suppress_enter_submit(now_ms) {
            return false;
        }
        if self.attachments.iter().any(|a| {
            matches!(
                a.status,
                AttachmentUploadStatus::Pending | AttachmentUploadStatus::Uploading
            )
        }) {
            return false;
        }
        let has_ready_attachment = self
            .attachments
            .iter()
            .any(|a| a.status == AttachmentUploadStatus::Completed && a.artifact_id.is_some());
        !self.draft_text.trim().is_empty() || has_ready_attachment
    }

    pub fn toggle_pin_message(&mut self, message_id: &str) {
        if let Some(idx) = self.resolve_index_by_id(message_id) {
            let pinned = !self.messages[idx].pinned;
            self.messages[idx].pinned = pinned;
            if pinned {
                self.management
                    .pinned_message_ids
                    .insert(message_id.to_owned());
            } else {
                self.management.pinned_message_ids.remove(message_id);
            }
        }
    }

    pub fn delete_message(&mut self, message_id: &str) {
        self.management
            .deleted_message_ids
            .insert(message_id.to_owned());
        self.management.pinned_message_ids.remove(message_id);
        let mut removed_run_ids: Vec<String> = Vec::new();
        self.messages.retain(|m| {
            if m.id == message_id {
                if let Some(rid) = finalized_run_id_for_message(m) {
                    removed_run_ids.push(rid.to_owned());
                }
                false
            } else {
                true
            }
        });
        for rid in removed_run_ids {
            self.decrement_timeline_finalized_run(&rid);
        }
        self.rebuild_index();
        self.refresh_search_matches();
    }

    pub fn set_search_query(&mut self, query: String) {
        self.management.search_query = query;
        self.refresh_search_matches();
    }

    fn refresh_search_matches(&mut self) {
        let q = self.management.search_query.trim().to_lowercase();
        if q.is_empty() {
            self.management.search_matches.clear();
            return;
        }
        self.management.search_matches = self
            .messages
            .iter()
            .filter(|m| m.content.to_lowercase().contains(&q))
            .map(|m| m.id.clone())
            .collect();
    }

    fn rebuild_index(&mut self) {
        self.index_by_id.clear();
        for (idx, msg) in self.messages.iter().enumerate() {
            self.index_by_id.insert(msg.id.clone(), idx);
        }
    }

    pub fn purge(&mut self) {
        self.authoritative_resync_pending = false;
        self.channel_id = None;
        self.thread_id = None;
        self.messages.clear();
        self.index_by_id.clear();
        self.finalized_runs_in_timeline.clear();
        self.cursor = KeysetCursorState::default();
        self.active_streams.clear();
        self.finalized_run_ids.clear();
        self.finalized_run_order.clear();
        self.evicted_finalized_cursor_floor = None;
        self.has_evicted_finalized_runs = false;
        self.stream_epoch = self.stream_epoch.saturating_add(1);
        self.draft_text.clear();
        self.ime_guard = ImeCompositionGuard::default();
        self.selected_model = None;
        self.available_models.clear();
        self.attachments.clear();
        self.management = ChatManagementState::default();
        self.virtualizer.purge();
    }
}

#[cfg(test)]
mod r11_chat_tests {
    use super::*;

    fn encode_b64url(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let (chunks, rem) = bytes.as_chunks::<3>();
        for c in chunks {
            let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push(TABLE[(n & 0x3F) as usize] as char);
        }
        match rem {
            [a] => {
                let n = u32::from(*a) << 16;
                out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
                out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            }
            [a, b] => {
                let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
                out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
                out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
                out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            }
            _ => {}
        }
        out
    }

    fn make_cursor(iso_ts: &str, attempt_id: &str, seq: u64) -> String {
        let json = format!(r#"["{iso_ts}","{attempt_id}",{seq}]"#);
        encode_b64url(json.as_bytes())
    }

    fn ts_for_tick(tick: usize) -> String {
        let secs = tick % 60;
        let mins = (tick / 60) % 60;
        let hours = (tick / 3600) % 24;
        format!("2026-12-09T{hours:02}:{mins:02}:{secs:02}.000000+00:00")
    }

    fn make_assistant_msg(
        id: &str,
        run_id: Option<&str>,
        created_at: &str,
        content: &str,
    ) -> ChatMessage {
        ChatMessage {
            id: id.to_owned(),
            channel_id: "ch-1".to_owned(),
            thread_id: None,
            role: MessageRole::Assistant,
            content: content.to_owned(),
            created_at: created_at.to_owned(),
            updated_at: None,
            reply_to_message_id: None,
            run_id: run_id.map(str::to_owned),
            delivery_status: DeliveryStatus::Sent,
            artifact_ids: Vec::new(),
            ui_surface: None,
            pinned: false,
        }
    }

    #[test]
    fn stream_cursor_decodes_backend_base64url_and_matches_postgres_ordering() {
        let c1 = make_cursor(
            "2026-12-09T10:00:00.123456+00:00",
            "01900000-0000-7000-8000-000000000001",
            1,
        );
        let c2 = make_cursor(
            "2026-12-09T10:00:00.123456Z",
            "01900000-0000-7000-8000-000000000001",
            2,
        );
        let c3 = make_cursor(
            "2026-12-09T19:00:00.123456+09:00",
            "01900000-0000-7000-8000-000000000002",
            1,
        );
        let c4 = make_cursor(
            "2026-12-09T10:00:01+00:00",
            "01900000-0000-7000-8000-000000000000",
            1,
        );

        let d1 = StreamCursor::decode_base64url(&c1).expect("decode c1");
        let d2 = StreamCursor::decode_base64url(&c2).expect("decode c2");
        let d3 = StreamCursor::decode_base64url(&c3).expect("decode c3");
        let d4 = StreamCursor::decode_base64url(&c4).expect("decode c4");

        assert_eq!(d1.created_at_us, d2.created_at_us);
        assert_eq!(d1.created_at_us, d3.created_at_us);
        assert!(d1 < d2);
        assert!(d2 < d3);
        assert!(d3 < d4);

        // Reject malformed inputs
        assert!(StreamCursor::decode_base64url("").is_none());
        assert!(StreamCursor::decode_base64url("not-valid-base64!!!").is_none());
        assert!(StreamCursor::decode_base64url(&encode_b64url(b"[1,2,3]")).is_none());
        assert!(
            StreamCursor::decode_base64url(&encode_b64url(b"[\"bad-ts\",\"att\",1]")).is_none()
        );
        assert!(
            StreamCursor::decode_base64url(&encode_b64url(b"[\"2026-12-09T10:00:00Z\",\"\",1]"))
                .is_none()
        );
        assert!(
            StreamCursor::decode_base64url(&encode_b64url(
                b"[\"2026-12-09T10:00:00Z\",\"att\",-1]"
            ))
            .is_none()
        );
    }

    #[test]
    fn finalized_run_ids_evicts_chronologically_fifo_not_lexicographically() {
        let mut timeline = ChatTimelineState::default();
        for i in 0..255u32 {
            let rid = format!("run_z_{i:03}");
            timeline.apply_run_state(rid, None, "SUCCEEDED".to_owned());
        }
        timeline.apply_run_state("run_a_newest".to_owned(), None, "SUCCEEDED".to_owned());
        timeline.apply_run_state("run_z_255".to_owned(), None, "SUCCEEDED".to_owned());

        timeline.apply_stream_delta(StreamDeltaInput {
            run_id: "run_a_newest".to_owned(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "late-chunk".to_owned(),
            delta: "zombie".to_owned(),
            seq: 99,
            cursor: None,
        });
        assert!(!timeline.active_streams.contains_key("run_a_newest"));
    }

    #[test]
    fn hf01_over_256_and_1000_finalized_with_cursor_floor_rejects_late_deltas_and_preserves_active()
    {
        let mut tl = ChatTimelineState::default();
        // Long-running active run started at tick 0
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "01900000-0000-7000-8000-000000000000".to_owned(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c-live-1".to_owned(),
            seq: 1,
            delta: "still running".to_owned(),
            cursor: Some(make_cursor(&ts_for_tick(0), "att-0000", 1)),
        });

        // Stream and finalize 1050 runs (without persisted messages so Layer 2 + Layer 3 exercise)
        for i in 1..=1050usize {
            let rid = format!("01900000-0000-7000-8000-{i:012}");
            let cur = make_cursor(&ts_for_tick(i), &format!("att-{i:04}"), 1);
            tl.apply_stream_delta(StreamDeltaInput {
                run_id: rid.clone(),
                task_id: None,
                reply_to_message_id: None,
                chunk_id: format!("c-{i}-1"),
                seq: 1,
                delta: String::new(),
                cursor: Some(cur),
            });
            tl.apply_run_state(rid, None, "SUCCEEDED".to_owned());
        }
        assert_eq!(tl.finalized_run_ids.len(), MAX_RECENT_FINALIZED_RUNS);
        assert!(tl.evicted_finalized_cursor_floor.is_some());

        // Late deltas for evicted runs (1..=794) with cursor <= floor MUST be rejected
        for old_i in [1usize, 42, 257, 500, 794] {
            let old_rid = format!("01900000-0000-7000-8000-{old_i:012}");
            let old_cur = make_cursor(&ts_for_tick(old_i), &format!("att-{old_i:04}"), 1);
            tl.apply_stream_delta(StreamDeltaInput {
                run_id: old_rid.clone(),
                task_id: None,
                reply_to_message_id: None,
                chunk_id: format!("stale-{old_i}"),
                seq: 99,
                delta: "ghost resurrection".to_owned(),
                cursor: Some(old_cur),
            });
            assert!(
                !tl.active_streams.contains_key(&old_rid),
                "Evicted finalized run {old_rid} resurrected!"
            );
        }

        // Old active run continues receiving chunks cleanly
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "01900000-0000-7000-8000-000000000000".to_owned(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c-live-2".to_owned(),
            seq: 2,
            delta: " + more".to_owned(),
            cursor: Some(make_cursor(&ts_for_tick(1051), "att-0000", 2)),
        });
        assert_eq!(
            tl.active_streams["01900000-0000-7000-8000-000000000000"].accumulated_text,
            "still running + more"
        );
    }

    #[test]
    fn hf01_unknown_legitimate_run_with_smaller_run_id_than_evicted_is_never_rejected() {
        let mut tl = ChatTimelineState::default();
        // Finalize 300 runs with lexicographically LARGE run_ids ("run-z-...")
        for i in 1..=300usize {
            let rid = format!("run-z-{i:04}");
            let cur = make_cursor(&ts_for_tick(i), &format!("att-z-{i:04}"), 1);
            tl.apply_stream_delta(StreamDeltaInput {
                run_id: rid.clone(),
                task_id: None,
                reply_to_message_id: None,
                chunk_id: format!("c-{i}"),
                seq: 1,
                delta: String::new(),
                cursor: Some(cur),
            });
            tl.apply_run_state(rid, None, "SUCCEEDED".to_owned());
        }
        assert!(tl.evicted_finalized_cursor_floor.is_some());

        // Unknown legitimate run with lexicographically SMALLER run_id ("run-a-0001") and newer cursor
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "run-a-0001".to_owned(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c-new-1".to_owned(),
            seq: 1,
            delta: "legitimate response".to_owned(),
            cursor: Some(make_cursor(&ts_for_tick(301), "att-a-0001", 1)),
        });
        assert_eq!(
            tl.active_streams
                .get("run-a-0001")
                .map(|b| b.accumulated_text.as_str()),
            Some("legitimate response")
        );

        // Also works when cursor is absent (no lexicographic run_id rejection!)
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "run-a-0002".to_owned(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c-new-2".to_owned(),
            seq: 1,
            delta: "no cursor legitimate".to_owned(),
            cursor: None,
        });
        assert_eq!(
            tl.active_streams
                .get("run-a-0002")
                .map(|b| b.accumulated_text.as_str()),
            Some("no cursor legitimate")
        );
    }

    #[test]
    fn hf01_creation_vs_completion_and_first_event_order_inversion() {
        let mut tl = ChatTimelineState::default();
        // Run A was created earlier (smaller UUIDv7), Run B..300 were created later and finished first
        let run_a = "01900000-0000-7000-8000-000000000001".to_owned();
        for i in 2..=300usize {
            let rid = format!("01900000-0000-7000-8000-{i:012}");
            tl.apply_stream_delta(StreamDeltaInput {
                run_id: rid.clone(),
                task_id: None,
                reply_to_message_id: None,
                chunk_id: format!("c-{i}"),
                seq: 1,
                delta: String::new(),
                cursor: Some(make_cursor(&ts_for_tick(i), &format!("att-{i:04}"), 1)),
            });
            tl.apply_run_state(rid, None, "SUCCEEDED".to_owned());
        }
        // Now Run A emits its VERY FIRST event at tick 305 (after Run B..44 were evicted)
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: run_a.clone(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c-a-1".to_owned(),
            seq: 1,
            delta: "delayed first token".to_owned(),
            cursor: Some(make_cursor(&ts_for_tick(305), "att-0001", 1)),
        });
        assert_eq!(
            tl.active_streams
                .get(&run_a)
                .map(|b| b.accumulated_text.as_str()),
            Some("delayed first token")
        );
    }

    #[test]
    fn hf01_same_timestamp_runs_ordered_by_attempt_id_and_seq() {
        let mut tl = ChatTimelineState::default();
        let same_ts = "2026-12-09T12:00:00.000000+00:00";

        // First run finalized with attempt_id "att-m" at same_ts, then evicted by 256 more
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "run-evicted".to_owned(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c-ev".to_owned(),
            seq: 5,
            delta: String::new(),
            cursor: Some(make_cursor(same_ts, "att-m", 5)),
        });
        tl.apply_run_state("run-evicted".to_owned(), None, "SUCCEEDED".to_owned());

        for i in 0..MAX_RECENT_FINALIZED_RUNS {
            tl.apply_run_state(format!("run-fill-{i:03}"), None, "SUCCEEDED".to_owned());
        }
        assert_eq!(
            tl.evicted_finalized_cursor_floor
                .as_ref()
                .map(|c| (c.attempt_id.as_str(), c.seq)),
            Some(("att-m", 5))
        );

        // Unseen run at same_ts with smaller attempt_id ("att-a") is <= floor -> rejected
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "run-stale-same-ts".to_owned(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c-stale".to_owned(),
            seq: 9,
            delta: "stale".to_owned(),
            cursor: Some(make_cursor(same_ts, "att-a", 9)),
        });
        assert!(!tl.active_streams.contains_key("run-stale-same-ts"));

        // Unseen run at same_ts with larger attempt_id ("att-z") is > floor -> accepted
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "run-fresh-same-ts".to_owned(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c-fresh".to_owned(),
            seq: 1,
            delta: "fresh".to_owned(),
            cursor: Some(make_cursor(same_ts, "att-z", 1)),
        });
        assert_eq!(
            tl.active_streams
                .get("run-fresh-same-ts")
                .map(|b| b.accumulated_text.as_str()),
            Some("fresh")
        );
    }

    #[test]
    fn hf01_terminal_run_state_then_valid_message_final_and_late_events_rejected() {
        let mut tl = ChatTimelineState::default();
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "run-1".to_owned(),
            task_id: Some("task-1".to_owned()),
            reply_to_message_id: None,
            chunk_id: "c-1".to_owned(),
            seq: 1,
            delta: "partial".to_owned(),
            cursor: Some(make_cursor(&ts_for_tick(1), "att-1", 1)),
        });
        // Terminal run.state arrives before message.final
        tl.apply_run_state(
            "run-1".to_owned(),
            Some("task-1".to_owned()),
            "SUCCEEDED".to_owned(),
        );
        assert!(tl.active_streams.contains_key("run-1")); // keeps partial text visible until message.final

        // Late delta after terminal run.state MUST be rejected
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "run-1".to_owned(),
            task_id: Some("task-1".to_owned()),
            reply_to_message_id: None,
            chunk_id: "c-2".to_owned(),
            seq: 2,
            delta: " late".to_owned(),
            cursor: Some(make_cursor(&ts_for_tick(2), "att-1", 2)),
        });
        assert_eq!(tl.active_streams["run-1"].accumulated_text, "partial");

        // Late non-terminal run.state MUST be rejected
        tl.apply_run_state(
            "run-1".to_owned(),
            Some("task-1".to_owned()),
            "RUNNING".to_owned(),
        );
        assert_eq!(tl.active_streams["run-1"].state, "SUCCEEDED");

        // Valid message.final MUST still succeed, clear active_streams, and populate Layer 1
        tl.apply_message_final(make_assistant_msg(
            "msg-1",
            Some("run-1"),
            &ts_for_tick(3),
            "final authoritative answer",
        ));
        assert!(!tl.active_streams.contains_key("run-1"));
        assert_eq!(tl.messages.len(), 1);
        assert_eq!(tl.messages[0].content, "final authoritative answer");
        assert_eq!(tl.finalized_runs_in_timeline.get("run-1"), Some(&1));
    }

    #[test]
    fn hf01_reconnect_terminal_flood_for_timeline_runs_does_not_churn_layer2_tombstones() {
        let mut tl = ChatTimelineState::default();
        // Put 300 finalized messages into timeline (Layer 1)
        for i in 0..300usize {
            let rid = format!("run-tl-{i:04}");
            tl.apply_message_final(make_assistant_msg(
                &format!("msg-{i:04}"),
                Some(&rid),
                &ts_for_tick(i),
                "done",
            ));
        }
        assert_eq!(tl.finalized_runs_in_timeline.len(), 300);
        assert!(tl.finalized_run_ids.is_empty());

        // Record one recent non-timeline tombstone in Layer 2
        tl.apply_run_state("run-recent-orphan".to_owned(), None, "FAILED".to_owned());
        assert!(tl.finalized_run_ids.contains("run-recent-orphan"));

        // Reconnect replays terminal run.state for all 300 timeline runs
        for i in 0..300usize {
            tl.apply_run_state(format!("run-tl-{i:04}"), None, "SUCCEEDED".to_owned());
        }
        // Layer 2 MUST NOT have been churned; "run-recent-orphan" is still protected
        assert_eq!(tl.finalized_run_ids.len(), 1);
        assert!(tl.finalized_run_ids.contains("run-recent-orphan"));
    }

    #[test]
    fn hf01_multi_attempt_retry_seq_reset_handled_via_stream_cursor() {
        let mut tl = ChatTimelineState::default();
        let run_id = "run-retry".to_owned();

        // Attempt 1 emits seq 1, 2, 3
        for seq in 1..=3u64 {
            tl.apply_stream_delta(StreamDeltaInput {
                run_id: run_id.clone(),
                task_id: None,
                reply_to_message_id: None,
                chunk_id: format!("att-1:{seq}"),
                seq,
                delta: format!("a1-{seq} "),
                cursor: Some(make_cursor(
                    &ts_for_tick(seq as usize),
                    "01900000-0000-7000-8000-000000000001",
                    seq,
                )),
            });
        }
        assert_eq!(tl.active_streams[&run_id].last_seq, 3);

        // Attempt 2 retries at later timestamp with seq reset back to 1 and 2
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: run_id.clone(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "att-2:1".to_owned(),
            seq: 1,
            delta: "a2-1 ".to_owned(),
            cursor: Some(make_cursor(
                &ts_for_tick(10),
                "01900000-0000-7000-8000-000000000002",
                1,
            )),
        });
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: run_id.clone(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "att-2:2".to_owned(),
            seq: 2,
            delta: "a2-2".to_owned(),
            cursor: Some(make_cursor(
                &ts_for_tick(11),
                "01900000-0000-7000-8000-000000000002",
                2,
            )),
        });
        assert_eq!(
            tl.active_streams[&run_id].accumulated_text,
            "a1-1 a1-2 a1-3 a2-1 a2-2"
        );
        assert_eq!(tl.active_streams[&run_id].last_seq, 2);

        // Stale replay from Attempt 1 seq 4 (older timestamp) MUST be rejected by cursor
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: run_id.clone(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "att-1:4".to_owned(),
            seq: 4,
            delta: "stale".to_owned(),
            cursor: Some(make_cursor(
                &ts_for_tick(4),
                "01900000-0000-7000-8000-000000000001",
                4,
            )),
        });
        assert_eq!(
            tl.active_streams[&run_id].accumulated_text,
            "a1-1 a1-2 a1-3 a2-1 a2-2"
        );
    }

    #[test]
    fn hf01_thread_switch_session_switch_and_stale_epoch_rejection() {
        let mut tl = ChatTimelineState::default();
        tl.apply_message_final(make_assistant_msg("m1", Some("r1"), &ts_for_tick(1), "hi"));
        let epoch0 = tl.stream_epoch;

        // Thread switch (`clear_messages`)
        tl.clear_messages();
        assert_eq!(tl.stream_epoch, epoch0 + 1);
        assert!(tl.finalized_runs_in_timeline.is_empty());
        assert!(tl.evicted_finalized_cursor_floor.is_none());

        // Stale epoch delta, run_state, AND message_final MUST be dropped
        tl.apply_stream_delta_with_epoch(
            epoch0,
            StreamDeltaInput {
                run_id: "stale-run".to_owned(),
                task_id: None,
                reply_to_message_id: None,
                chunk_id: "c1".to_owned(),
                seq: 1,
                delta: "stale".to_owned(),
                cursor: None,
            },
        );
        tl.apply_run_state_with_epoch(epoch0, "stale-run".to_owned(), None, "RUNNING".to_owned());
        tl.apply_message_final_with_epoch(
            epoch0,
            make_assistant_msg("m-stale", Some("stale-run"), &ts_for_tick(2), "stale final"),
        );
        assert!(tl.active_streams.is_empty());
        assert!(tl.messages.is_empty());

        // Session switch (`purge`)
        let epoch1 = tl.stream_epoch;
        tl.purge();
        assert_eq!(tl.stream_epoch, epoch1 + 1);
        tl.apply_message_final_with_epoch(
            epoch1,
            make_assistant_msg("m-stale-2", Some("stale-run-2"), &ts_for_tick(3), "stale"),
        );
        assert!(tl.messages.is_empty());
    }

    #[test]
    fn hf01_ten_thousand_runs_bounded_retention() {
        let mut tl = ChatTimelineState::default();
        for i in 0..10_000usize {
            let rid = format!("run-{i:05}");
            let cur = make_cursor(&ts_for_tick(i), &format!("att-{i:05}"), 1);
            tl.apply_stream_delta(StreamDeltaInput {
                run_id: rid.clone(),
                task_id: None,
                reply_to_message_id: None,
                chunk_id: format!("c-{i}"),
                seq: 1,
                delta: String::new(),
                cursor: Some(cur),
            });
            tl.apply_run_state(rid, None, "SUCCEEDED".to_owned());
            assert!(tl.finalized_run_ids.len() <= MAX_RECENT_FINALIZED_RUNS);
            assert!(tl.finalized_run_order.len() <= MAX_RECENT_FINALIZED_RUNS);
        }
        assert_eq!(tl.finalized_run_ids.len(), MAX_RECENT_FINALIZED_RUNS);
        assert_eq!(tl.finalized_run_order.len(), MAX_RECENT_FINALIZED_RUNS);
        assert!(tl.evicted_finalized_cursor_floor.is_some());
    }

    #[test]
    fn hf01_begin_full_snapshot_resync_and_hydrate_page_active_runs_reconciliation() {
        let mut tl = ChatTimelineState::default();
        // Insert a persisted message and a `stream-*` placeholder
        tl.upsert_message(make_assistant_msg(
            "m-persisted",
            Some("run-old"),
            &ts_for_tick(1),
            "old",
        ));
        tl.upsert_message(ChatMessage {
            id: "stream-run-zombie".to_owned(),
            channel_id: "ch-1".to_owned(),
            thread_id: None,
            role: MessageRole::Assistant,
            content: "zombie".to_owned(),
            created_at: ts_for_tick(2),
            updated_at: None,
            reply_to_message_id: None,
            run_id: Some("run-zombie".to_owned()),
            delivery_status: DeliveryStatus::Sending,
            artifact_ids: Vec::new(),
            ui_surface: None,
            pinned: false,
        });
        assert!(!tl.finalized_runs_in_timeline.contains_key("run-zombie"));
        assert_eq!(tl.finalized_runs_in_timeline.get("run-old"), Some(&1));

        let pre_epoch = tl.stream_epoch;
        tl.begin_full_snapshot_resync();
        assert_eq!(tl.stream_epoch, pre_epoch + 1);
        assert!(tl.messages.iter().all(|m| !m.id.starts_with("stream-")));
        assert!(tl.active_streams.is_empty());

        let cur_a = make_cursor(&ts_for_tick(10), "att-a", 2);
        let cur_b = make_cursor(&ts_for_tick(20), "att-b", 4);
        let resume_cursor = tl.hydrate_page(
            vec![
                make_assistant_msg("m-persisted", Some("run-old"), &ts_for_tick(1), "old"),
                make_assistant_msg("m-done", Some("run-done"), &ts_for_tick(5), "completed"),
            ],
            vec![
                // Already finalized in incoming messages -> must be skipped
                ActiveRunSnapshot {
                    run_id: "run-done".to_owned(),
                    task_id: Some("t-done".to_owned()),
                    reply_to_message_id: None,
                    status: "RUNNING".to_owned(),
                    provisional_content: "stale provisional".to_owned(),
                    chunk_ids: vec!["att-d:1".to_owned()],
                    next_cursor: Some(make_cursor(&ts_for_tick(4), "att-d", 1)),
                },
                // Two concurrent active runs -> resume cursor should be the earlier one (cur_a)
                ActiveRunSnapshot {
                    run_id: "run-b".to_owned(),
                    task_id: Some("t-b".to_owned()),
                    reply_to_message_id: Some("u-2".to_owned()),
                    status: "RUNNING".to_owned(),
                    provisional_content: "hello b".to_owned(),
                    chunk_ids: vec!["att-b:4".to_owned()],
                    next_cursor: Some(cur_b.clone()),
                },
                ActiveRunSnapshot {
                    run_id: "run-a".to_owned(),
                    task_id: Some("t-a".to_owned()),
                    reply_to_message_id: Some("u-1".to_owned()),
                    status: "RUNNING".to_owned(),
                    provisional_content: "hello a".to_owned(),
                    chunk_ids: vec!["att-a:2".to_owned()],
                    next_cursor: Some(cur_a.clone()),
                },
            ],
            KeysetPageInfo::default(),
            false,
        );

        assert_eq!(resume_cursor.as_deref(), Some(cur_a.as_str()));
        assert!(!tl.active_streams.contains_key("run-done"));
        assert_eq!(tl.active_streams["run-a"].accumulated_text, "hello a");
        assert_eq!(tl.active_streams["run-b"].accumulated_text, "hello b");

        // Replayed chunk <= hydrated cursor for run-a is deduplicated
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "run-a".to_owned(),
            task_id: Some("t-a".to_owned()),
            reply_to_message_id: Some("u-1".to_owned()),
            chunk_id: "att-a:2".to_owned(),
            seq: 2,
            delta: "dup".to_owned(),
            cursor: Some(cur_a),
        });
        assert_eq!(tl.active_streams["run-a"].accumulated_text, "hello a");

        // New chunk > hydrated cursor for run-a appends cleanly
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "run-a".to_owned(),
            task_id: Some("t-a".to_owned()),
            reply_to_message_id: Some("u-1".to_owned()),
            chunk_id: "att-a:3".to_owned(),
            seq: 3,
            delta: " world".to_owned(),
            cursor: Some(make_cursor(&ts_for_tick(25), "att-a", 3)),
        });
        assert_eq!(tl.active_streams["run-a"].accumulated_text, "hello a world");

        // Deleting a persisted message decrements Layer 1 cleanly
        tl.delete_message("m-done");
        assert!(!tl.finalized_runs_in_timeline.contains_key("run-done"));
    }

    #[test]
    fn hf01_stale_run_state_placeholder_followed_by_stale_delta_rejected_by_floor() {
        let mut tl = ChatTimelineState::default();
        // Finalize enough runs to evict run-00000 and advance evicted_finalized_cursor_floor.
        for i in 0..=(MAX_RECENT_FINALIZED_RUNS + 2) {
            let rid = format!("run-{i:05}");
            let cur = make_cursor(&ts_for_tick(i + 1), &format!("att-{i:05}"), 1);
            tl.apply_stream_delta(StreamDeltaInput {
                run_id: rid.clone(),
                task_id: None,
                reply_to_message_id: None,
                chunk_id: format!("c-{i}"),
                seq: 1,
                delta: String::new(),
                cursor: Some(cur),
            });
            tl.apply_run_state(rid, None, "SUCCEEDED".to_owned());
        }
        assert!(!tl.finalized_run_ids.contains("run-00000"));
        assert!(tl.evicted_finalized_cursor_floor.is_some());

        // Delayed cursor-less non-terminal run.state for an evicted run MUST be rejected
        // immediately (fail-closed) without creating any zombie placeholder in active_streams.
        tl.apply_run_state("run-00000".to_owned(), None, "RUNNING".to_owned());
        assert!(
            !tl.active_streams.contains_key("run-00000"),
            "delayed cursor-less run.state must not resurrect evicted finished run"
        );

        // Stale run.delta at or below the evicted floor must also be rejected.
        let stale_cur = make_cursor(&ts_for_tick(1), "att-00000", 1);
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "run-00000".to_owned(),
            task_id: None,
            reply_to_message_id: None,
            chunk_id: "c-stale".to_owned(),
            seq: 2,
            delta: "zombie-resurrection".to_owned(),
            cursor: Some(stale_cur),
        });
        assert!(
            !tl.active_streams.contains_key("run-00000"),
            "stale run.delta <= floor must not resurrect evicted run"
        );
    }

    #[test]
    fn r11_evicted_finished_run_cannot_resurrect_via_cursorless_run_state_with_or_without_cursor_floor()
     {
        // Case A: 260 cursor-less runs finalized -> run-00000 evicted even with floor == None.
        let mut tl_no_floor = ChatTimelineState::default();
        for i in 0..=(MAX_RECENT_FINALIZED_RUNS + 4) {
            tl_no_floor.apply_run_state(format!("run-cl-{i:04}"), None, "SUCCEEDED".to_owned());
        }
        assert!(!tl_no_floor.finalized_run_ids.contains("run-cl-0000"));
        assert!(tl_no_floor.has_evicted_finalized_runs);
        assert!(tl_no_floor.evicted_finalized_cursor_floor.is_none());

        // Delayed cursor-less RUNNING / QUEUED / STREAMING events MUST NOT resurrect run-cl-0000.
        for state in ["RUNNING", "QUEUED", "STREAMING"] {
            tl_no_floor.apply_run_state("run-cl-0000".to_owned(), None, state.to_owned());
            assert!(
                !tl_no_floor.active_streams.contains_key("run-cl-0000"),
                "evicted cursor-less run resurrected on state {state}"
            );
        }

        // Case B: 260 cursor-bearing runs finalized -> run-00000 evicted with cursor floor set.
        let mut tl_with_floor = ChatTimelineState::default();
        for i in 0..=(MAX_RECENT_FINALIZED_RUNS + 4) {
            let rid = format!("run-cb-{i:04}");
            tl_with_floor.apply_stream_delta(StreamDeltaInput {
                run_id: rid.clone(),
                task_id: None,
                reply_to_message_id: None,
                chunk_id: format!("chk-{i}"),
                seq: 1,
                delta: String::new(),
                cursor: Some(make_cursor(&ts_for_tick(i + 1), &format!("att-{i:04}"), 1)),
            });
            tl_with_floor.apply_run_state(rid, None, "FAILED".to_owned());
        }
        assert!(!tl_with_floor.finalized_run_ids.contains("run-cb-0000"));
        assert!(tl_with_floor.has_evicted_finalized_runs);
        assert!(tl_with_floor.evicted_finalized_cursor_floor.is_some());

        // Delayed cursor-less run.state MUST NOT resurrect evicted run.
        tl_with_floor.apply_run_state(
            "run-cb-0000".to_owned(),
            Some("t-0".to_owned()),
            "RUNNING".to_owned(),
        );
        assert!(!tl_with_floor.active_streams.contains_key("run-cb-0000"));

        // Delayed cursor-bearing run.state <= floor MUST also be rejected.
        tl_with_floor.apply_run_state_with_cursor(
            "run-cb-0000".to_owned(),
            Some("t-0".to_owned()),
            "RUNNING".to_owned(),
            Some(make_cursor(&ts_for_tick(1), "att-0000", 1)),
        );
        assert!(!tl_with_floor.active_streams.contains_key("run-cb-0000"));
    }

    #[test]
    fn r11_legitimate_new_runs_accepted_via_delta_snapshot_and_resync_epoch_after_eviction() {
        let mut tl = ChatTimelineState::default();
        // Evict early runs past 256-entry Layer 2 ring.
        for i in 0..=(MAX_RECENT_FINALIZED_RUNS + 10) {
            let rid = format!("run-old-{i:04}");
            tl.apply_stream_delta(StreamDeltaInput {
                run_id: rid.clone(),
                task_id: None,
                reply_to_message_id: None,
                chunk_id: format!("c-{i}"),
                seq: 1,
                delta: String::new(),
                cursor: Some(make_cursor(&ts_for_tick(i + 1), &format!("att-{i:04}"), 1)),
            });
            tl.apply_run_state(rid, None, "SUCCEEDED".to_owned());
        }
        assert!(tl.has_evicted_finalized_runs);

        // 1. Legitimate new run admitted via cursor-bearing delta > floor, then updated via cursor-less run.state.
        tl.apply_stream_delta(StreamDeltaInput {
            run_id: "run-new-delta".to_owned(),
            task_id: Some("t-new-1".to_owned()),
            reply_to_message_id: None,
            chunk_id: "c-new-1".to_owned(),
            seq: 1,
            delta: "hello".to_owned(),
            cursor: Some(make_cursor(&ts_for_tick(500), "att-new-1", 1)),
        });
        assert!(tl.active_streams.contains_key("run-new-delta"));
        tl.apply_run_state(
            "run-new-delta".to_owned(),
            Some("t-new-1".to_owned()),
            "RUNNING".to_owned(),
        );
        assert_eq!(tl.active_streams["run-new-delta"].state, "RUNNING");

        // 2. Legitimate new run admitted via authoritative backend snapshot (`hydrate_page` active_runs),
        //    then updated via cursor-less run.state.
        let _ = tl.hydrate_page(
            Vec::new(),
            vec![ActiveRunSnapshot {
                run_id: "run-new-snap".to_owned(),
                task_id: Some("t-new-2".to_owned()),
                reply_to_message_id: None,
                status: "QUEUED".to_owned(),
                provisional_content: String::new(),
                chunk_ids: Vec::new(),
                next_cursor: None,
            }],
            KeysetPageInfo::default(),
            true,
        );
        assert_eq!(tl.active_streams["run-new-snap"].state, "QUEUED");
        tl.apply_run_state(
            "run-new-snap".to_owned(),
            Some("t-new-2".to_owned()),
            "RUNNING".to_owned(),
        );
        assert_eq!(tl.active_streams["run-new-snap"].state, "RUNNING");

        // 3. Legitimate new run admitted via cursor-bearing run.state > floor.
        tl.apply_run_state_with_cursor(
            "run-new-cur-state".to_owned(),
            Some("t-new-3".to_owned()),
            "RUNNING".to_owned(),
            Some(make_cursor(&ts_for_tick(501), "att-new-3", 1)),
        );
        assert_eq!(tl.active_streams["run-new-cur-state"].state, "RUNNING");

        // 4. Full snapshot resync bumps stream_epoch (fencing old epoch delayed cursor-less events)
        //    and resets eviction state so fresh cursor-less runs in the new epoch are accepted.
        let pre_epoch = tl.stream_epoch;
        tl.begin_full_snapshot_resync();
        assert_eq!(tl.stream_epoch, pre_epoch + 1);
        assert!(!tl.has_evicted_finalized_runs);

        // Pre-resync delayed cursor-less run.state is fenced by stream_epoch.
        tl.apply_run_state_with_epoch(
            pre_epoch,
            "run-old-0000".to_owned(),
            None,
            "RUNNING".to_owned(),
        );
        assert!(!tl.active_streams.contains_key("run-old-0000"));

        // New-epoch legitimate cursor-less run.state is accepted cleanly.
        let post_epoch = tl.stream_epoch;
        tl.apply_run_state_with_epoch(
            post_epoch,
            "run-post-resync".to_owned(),
            None,
            "RUNNING".to_owned(),
        );
        assert_eq!(tl.active_streams["run-post-resync"].state, "RUNNING");
    }

    #[test]
    fn r11_cursorless_run_state_flood_keeps_history_strictly_bounded() {
        let mut tl = ChatTimelineState::default();
        for i in 0..2_000usize {
            let rid = format!("run-flood-{i:05}");
            tl.apply_run_state(rid.clone(), None, "SUCCEEDED".to_owned());
            assert!(tl.finalized_run_ids.len() <= MAX_RECENT_FINALIZED_RUNS);
            assert!(tl.finalized_run_order.len() <= MAX_RECENT_FINALIZED_RUNS);
            assert!(tl.active_streams.is_empty());
        }
        assert_eq!(tl.finalized_run_ids.len(), MAX_RECENT_FINALIZED_RUNS);
        assert_eq!(tl.finalized_run_order.len(), MAX_RECENT_FINALIZED_RUNS);
        assert!(tl.has_evicted_finalized_runs);

        // Delayed cursor-less RUNNING events for all evicted runs (0..1744) must never resurrect
        // and must not grow active_streams or finalized_run_ids.
        for i in 0..1_744usize {
            tl.apply_run_state(format!("run-flood-{i:05}"), None, "RUNNING".to_owned());
        }
        assert!(tl.active_streams.is_empty());
        assert_eq!(tl.finalized_run_ids.len(), MAX_RECENT_FINALIZED_RUNS);
        assert_eq!(tl.finalized_run_order.len(), MAX_RECENT_FINALIZED_RUNS);
    }
}
