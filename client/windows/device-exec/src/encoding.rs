//! Text encoding detection and decoding (UTF-8, BOM, UTF-16LE/BE, CP932/Shift_JIS, GBK, etc.).
//!
//! Selectively adapted from `fastsh/src/encoding.rs` (commits `ed05f34362725afe932bfbaa76f1fa270ec9512e`..`v1.4.2`),
//! stripped of `deno_task_shell` pipe adapters, CLI `iconv`, and ambient `FASTSH_FALLBACK_ENCODING`.

use encoding_rs::{Encoding, UTF_16BE, UTF_16LE, UTF_8};

/// Explicit or automatic encoding mode for decoding file contents or process output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EncodingMode {
    /// UTF-8 fast path with UTF-8/UTF-16 BOM sniffing and optional platform codepage fallback.
    #[default]
    Auto,
    /// Strict UTF-8 lossy decode without BOM sniffing or codepage fallback.
    None,
    /// Force decoding with a specific `encoding_rs` encoding.
    Explicit(&'static Encoding),
}

impl EncodingMode {
    pub fn bom_sniffing(self) -> bool {
        matches!(self, Self::Auto) || matches!(self, Self::Explicit(enc) if enc == UTF_8)
    }
}

/// Resolves an encoding label (WHATWG labels plus common Windows codepage aliases like `cp932`).
pub fn resolve_encoding_mode(label: &str) -> Result<EncodingMode, String> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return Ok(EncodingMode::Auto);
    }
    let norm = trimmed.to_ascii_lowercase();
    if norm == "auto" {
        return Ok(EncodingMode::Auto);
    }
    if norm == "none" {
        return Ok(EncodingMode::None);
    }
    let mapped = match norm.as_str() {
        "cp932" | "ms932" | "windows-31j" | "sjis" | "shift_jis" | "shift-jis" => {
            Some(encoding_rs::SHIFT_JIS)
        }
        "cp936" | "ms936" | "gbk" | "gb2312" => Some(encoding_rs::GBK),
        "gb18030" => Some(encoding_rs::GB18030),
        "cp949" | "ms949" | "euc-kr" | "euckr" => Some(encoding_rs::EUC_KR),
        "cp950" | "ms950" | "big5" => Some(encoding_rs::BIG5),
        "euc-jp" | "eucjp" => Some(encoding_rs::EUC_JP),
        "cp1252" | "latin1" | "iso-8859-1" => Some(encoding_rs::WINDOWS_1252),
        "utf8" | "utf-8" => Some(UTF_8),
        "utf16le" | "utf-16le" => Some(UTF_16LE),
        "utf16be" | "utf-16be" => Some(UTF_16BE),
        other => Encoding::for_label_no_replacement(other.as_bytes()),
    };
    mapped
        .map(EncodingMode::Explicit)
        .ok_or_else(|| format!("UNSUPPORTED_ENCODING: {label}"))
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetConsoleOutputCP() -> u32;
    fn GetOEMCP() -> u32;
    fn GetACP() -> u32;
}

/// Maps a Windows code page identifier to its corresponding `encoding_rs` encoding.
pub fn windows_codepage_to_encoding(cp: u32) -> Option<&'static Encoding> {
    match cp {
        866 => Some(encoding_rs::IBM866),
        874 => Some(encoding_rs::WINDOWS_874),
        932 => Some(encoding_rs::SHIFT_JIS),
        936 => Some(encoding_rs::GBK),
        949 => Some(encoding_rs::EUC_KR),
        950 => Some(encoding_rs::BIG5),
        1250 => Some(encoding_rs::WINDOWS_1250),
        1251 => Some(encoding_rs::WINDOWS_1251),
        1252 => Some(encoding_rs::WINDOWS_1252),
        1253 => Some(encoding_rs::WINDOWS_1253),
        1254 => Some(encoding_rs::WINDOWS_1254),
        1255 => Some(encoding_rs::WINDOWS_1255),
        1256 => Some(encoding_rs::WINDOWS_1256),
        1257 => Some(encoding_rs::WINDOWS_1257),
        1258 => Some(encoding_rs::WINDOWS_1258),
        54936 => Some(encoding_rs::GB18030),
        _ => None,
    }
}

/// Picks an automatic Windows fallback encoding from `(GetConsoleOutputCP, GetOEMCP, GetACP)`.
pub fn detect_windows_codepage_encoding(
    console_cp: u32,
    oem_cp: u32,
    acp: u32,
) -> Option<&'static Encoding> {
    if console_cp != 0 && console_cp != 65001 {
        if let Some(enc) = windows_codepage_to_encoding(console_cp) {
            return Some(enc);
        }
    }
    if oem_cp != 0 && oem_cp != 65001 {
        if let Some(enc) = windows_codepage_to_encoding(oem_cp) {
            return Some(enc);
        }
    }
    if matches!(acp, 932 | 936 | 949 | 950 | 54936) {
        return windows_codepage_to_encoding(acp);
    }
    None
}

/// Returns the active Windows console/OEM/CJK-ACP fallback encoding, if any.
pub fn system_console_encoding() -> Option<&'static Encoding> {
    #[cfg(windows)]
    {
        let (console_cp, oem_cp, acp) = unsafe { (GetConsoleOutputCP(), GetOEMCP(), GetACP()) };
        detect_windows_codepage_encoding(console_cp, oem_cp, acp)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Result of decoding raw bytes into UTF-8 text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedText {
    pub text: String,
    pub encoding_used: &'static str,
    pub invalid_sequences: usize,
    pub had_bom: bool,
}

fn decode_utf8_lossy_counted(bytes: &[u8]) -> (String, usize) {
    let mut out = String::with_capacity(bytes.len());
    let mut invalid_sequences = 0usize;
    let mut cursor = bytes;
    loop {
        match std::str::from_utf8(cursor) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let (valid, after_valid) = cursor.split_at(err.valid_up_to());
                out.push_str(
                    std::str::from_utf8(valid).expect("valid_up_to is always valid UTF-8"),
                );
                out.push('\u{FFFD}');
                invalid_sequences += 1;
                let skip = err.error_len().unwrap_or(after_valid.len());
                cursor = &after_valid[skip..];
            }
        }
    }
    (out, invalid_sequences)
}

/// Decodes raw bytes according to `mode` and optional fallback encoding (e.g. `SHIFT_JIS` for CP932).
///
/// Assumes the byte slice was not truncated at a fixed byte ceiling. For bounded/truncated
/// reads, call [`decode_bytes_truncated`] so incomplete trailing UTF-8 sequences are trimmed
/// strictly in UTF-8 decoding modes without mutating raw, CP932, or UTF-16 byte buffers.
pub fn decode_bytes(
    bytes: &[u8],
    mode: EncodingMode,
    fallback: Option<&'static Encoding>,
) -> DecodedText {
    decode_bytes_truncated(bytes, mode, fallback, false)
}

/// Decodes raw bytes according to `mode`, optional `fallback` encoding, and whether the
/// input buffer was truncated at a fixed byte ceiling (`truncated`).
///
/// Decodes `bytes` with a non-UTF-8 `encoding_rs::Encoding`.
///
/// When `truncated == true`, uses the streaming decoder with `last = false` so an
/// incomplete trailing multi-byte sequence (e.g., split CP932/GBK kanji, odd trailing
/// UTF-16 byte, or split UTF-16 surrogate pair at the byte cap) is omitted cleanly without
/// setting `had_errors = true`, while genuine mid-buffer invalid bytes still report errors.
fn decode_with_encoding(enc: &'static Encoding, bytes: &[u8], truncated: bool) -> (String, bool) {
    if !truncated {
        let (cow, had_errors) = enc.decode_without_bom_handling(bytes);
        return (cow.into_owned(), had_errors);
    }
    let mut decoder = enc.new_decoder_without_bom_handling();
    let cap = decoder
        .max_utf8_buffer_length(bytes.len())
        .unwrap_or_else(|| bytes.len().saturating_mul(4));
    let mut out = String::with_capacity(cap);
    let (_res, _read, had_errors) = decoder.decode_to_string(bytes, &mut out, false);
    (out, had_errors)
}

/// When `truncated` is `true`, incomplete trailing UTF-8 sequences (1-3 bytes) are trimmed
/// only when decoding as UTF-8 (`EncodingMode::Explicit(UTF_8)`, UTF-8 BOM, or UTF-8
/// auto-detection that is not an ambiguous single-byte legacy character such as CP932
/// half-width katakana `0xC2..=0xDF`). Non-UTF-8 decoders (CP932/CJK, UTF-16LE/BE) use
/// streaming decoding (`last = false`) when `truncated` is `true` so split trailing
/// multi-byte characters or odd trailing UTF-16 bytes never trigger false errors or mojibake.
/// `EncodingMode::None` never trims raw bytes.
pub fn decode_bytes_truncated(
    bytes: &[u8],
    mode: EncodingMode,
    fallback: Option<&'static Encoding>,
    truncated: bool,
) -> DecodedText {
    if bytes.is_empty() {
        return DecodedText {
            text: String::new(),
            encoding_used: "utf-8",
            invalid_sequences: 0,
            had_bom: false,
        };
    }

    match mode {
        EncodingMode::None => {
            let (text, invalid_sequences) = decode_utf8_lossy_counted(bytes);
            DecodedText {
                text,
                encoding_used: "utf-8",
                invalid_sequences,
                had_bom: false,
            }
        }
        EncodingMode::Explicit(enc) => {
            if enc == UTF_8 {
                let (slice, had_bom) = match bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
                    Some(rest) => (rest, true),
                    None => (bytes, false),
                };
                let slice = if truncated {
                    trim_truncated_utf8_tail_slice(slice)
                } else {
                    slice
                };
                let (text, invalid_sequences) = decode_utf8_lossy_counted(slice);
                DecodedText {
                    text,
                    encoding_used: "utf-8",
                    invalid_sequences,
                    had_bom,
                }
            } else {
                let (text, had_errors) = decode_with_encoding(enc, bytes, truncated);
                DecodedText {
                    text,
                    encoding_used: enc.name(),
                    invalid_sequences: usize::from(had_errors),
                    had_bom: false,
                }
            }
        }
        EncodingMode::Auto => {
            // BOM sniffing first (UTF-8, UTF-16LE, UTF-16BE).
            if let Some((enc, bom_len)) = Encoding::for_bom(bytes) {
                let slice = &bytes[bom_len..];
                if enc == UTF_8 {
                    let slice = if truncated {
                        trim_truncated_utf8_tail_slice(slice)
                    } else {
                        slice
                    };
                    let (text, invalid_sequences) = decode_utf8_lossy_counted(slice);
                    return DecodedText {
                        text,
                        encoding_used: "utf-8",
                        invalid_sequences,
                        had_bom: true,
                    };
                }
                let (text, had_errors) = decode_with_encoding(enc, slice, truncated);
                return DecodedText {
                    text,
                    encoding_used: enc.name(),
                    invalid_sequences: usize::from(had_errors),
                    had_bom: true,
                };
            }

            // Single-pass UTF-8 validation (fast path + capture error for truncated-tail check).
            let utf8_err = match std::str::from_utf8(bytes) {
                Ok(valid) => {
                    return DecodedText {
                        text: valid.to_owned(),
                        encoding_used: "utf-8",
                        invalid_sequences: 0,
                        had_bom: false,
                    };
                }
                Err(err) => err,
            };

            // Fallback encoding if explicitly provided or detected from Windows console codepage.
            let eff_fallback = fallback.or_else(system_console_encoding);

            // When truncated at a byte ceiling, handle a valid UTF-8 prefix followed by an
            // incomplete 1-3 byte UTF-8 tail without misclassifying a valid CP932 buffer
            // ending in a single-byte half-width katakana (e.g. ASCII + 0xC2..=0xDF).
            if truncated && utf8_err.error_len().is_none() {
                let valid_prefix = &bytes[..utf8_err.valid_up_to()];
                let tail = &bytes[utf8_err.valid_up_to()..];
                let ambiguous_legacy_single_byte = !valid_prefix.iter().any(|&b| b >= 0x80)
                    && tail.len() == 1
                    && eff_fallback.is_some_and(|enc| !enc.decode_without_bom_handling(bytes).1);
                if !ambiguous_legacy_single_byte {
                    let valid = std::str::from_utf8(valid_prefix)
                        .expect("valid_up_to is always valid UTF-8");
                    return DecodedText {
                        text: valid.to_owned(),
                        encoding_used: "utf-8",
                        invalid_sequences: 0,
                        had_bom: false,
                    };
                }
            }

            if let Some(enc) = eff_fallback {
                let (text, had_errors) = decode_with_encoding(enc, bytes, truncated);
                if !had_errors {
                    return DecodedText {
                        text,
                        encoding_used: enc.name(),
                        invalid_sequences: 0,
                        had_bom: false,
                    };
                }
            }

            let (text, invalid_sequences) = decode_utf8_lossy_counted(bytes);
            DecodedText {
                text,
                encoding_used: "utf-8",
                invalid_sequences,
                had_bom: false,
            }
        }
    }
}

/// Non-destructively returns `bytes` with an incomplete trailing UTF-8 sequence (1-3 bytes)
/// trimmed when every preceding byte is valid UTF-8 (`err.error_len().is_none()`).
#[inline]
pub fn trim_truncated_utf8_tail_slice(bytes: &[u8]) -> &[u8] {
    if let Err(err) = std::str::from_utf8(bytes) {
        if err.error_len().is_none() {
            return &bytes[..err.valid_up_to()];
        }
    }
    bytes
}

/// Trims an incomplete trailing UTF-8 sequence (1-3 bytes) in place when every preceding
/// byte is valid UTF-8 (`err.error_len().is_none()`).
///
/// Prefer [`decode_bytes_truncated`] over mutating raw byte buffers in I/O layers so
/// non-UTF-8 (CP932, UTF-16) and raw byte consumers never lose trailing bytes.
pub fn trim_truncated_utf8_tail(buf: &mut Vec<u8>) {
    let trimmed_len = trim_truncated_utf8_tail_slice(buf).len();
    buf.truncate(trimmed_len);
}

/// Checks whether a byte sample looks binary (contains NUL byte, excluding UTF-16 BOM).
#[inline]
pub fn is_binary_sample(sample: &[u8]) -> bool {
    if sample.starts_with(b"\xFF\xFE") || sample.starts_with(b"\xFE\xFF") {
        return false;
    }
    memchr::memchr(0, sample).is_some()
}

/// Mode-aware binary check: allows NUL bytes when the caller explicitly requested
/// BOM-less UTF-16LE or UTF-16BE decoding.
#[inline]
pub fn is_binary_sample_for_mode(sample: &[u8], mode: EncodingMode) -> bool {
    if matches!(mode, EncodingMode::Explicit(enc) if enc == UTF_16LE || enc == UTF_16BE) {
        return false;
    }
    is_binary_sample(sample)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_cp932_and_utf16_aliases() {
        assert_eq!(
            resolve_encoding_mode("cp932").unwrap(),
            EncodingMode::Explicit(encoding_rs::SHIFT_JIS)
        );
        assert_eq!(
            resolve_encoding_mode("UTF-16LE").unwrap(),
            EncodingMode::Explicit(UTF_16LE)
        );
        assert!(resolve_encoding_mode("nonexistent-enc").is_err());
    }

    #[test]
    fn decodes_cp932_and_utf16_bom_and_utf8() {
        // "テスト" in Shift_JIS / CP932
        let cp932 = [0x83, 0x65, 0x83, 0x58, 0x83, 0x67];
        let dec = decode_bytes(&cp932, EncodingMode::Auto, Some(encoding_rs::SHIFT_JIS));
        assert_eq!(dec.text, "テスト");
        assert_eq!(dec.encoding_used, "Shift_JIS");
        assert_eq!(dec.invalid_sequences, 0);

        // UTF-16LE with BOM: "あ" (U+3042)
        let utf16le = [0xFF, 0xFE, 0x42, 0x30];
        let dec16 = decode_bytes(&utf16le, EncodingMode::Auto, None);
        assert_eq!(dec16.text, "あ");
        assert!(dec16.had_bom);
        assert!(!is_binary_sample(&utf16le));
        assert!(is_binary_sample(b"abc\0def"));
    }

    #[test]
    fn detects_windows_codepages() {
        assert_eq!(
            detect_windows_codepage_encoding(932, 932, 932),
            Some(encoding_rs::SHIFT_JIS)
        );
        assert_eq!(
            detect_windows_codepage_encoding(0, 65001, 936),
            Some(encoding_rs::GBK)
        );
        assert_eq!(detect_windows_codepage_encoding(65001, 65001, 1252), None);
    }
    #[test]
    fn trims_incomplete_utf8_tail_without_touching_legacy_bytes() {
        // "a日" is [b'a', 0xE6, 0x97, 0xA5]; truncating at 3 bytes leaves incomplete 2-byte tail.
        let mut cut = "a日".as_bytes()[..3].to_vec();
        trim_truncated_utf8_tail(&mut cut);
        assert_eq!(cut, b"a");
        let dec = decode_bytes(&cut, EncodingMode::Auto, Some(encoding_rs::SHIFT_JIS));
        assert_eq!(dec.text, "a");
        assert_eq!(dec.encoding_used, "utf-8");
        assert_eq!(dec.invalid_sequences, 0);

        // 4-byte emoji cut after 2 bytes: "ok😀" -> keep "ok"
        let full = "ok😀".as_bytes();
        let mut cut4 = full[..4].to_vec();
        trim_truncated_utf8_tail(&mut cut4);
        assert_eq!(cut4, b"ok");

        // Valid Shift_JIS bytes ("テスト") must not be truncated because invalid UTF-8 occurs before EOF.
        let mut sjis = vec![0x83, 0x65, 0x83, 0x58, 0x83, 0x67];
        trim_truncated_utf8_tail(&mut sjis);
        assert_eq!(sjis, vec![0x83, 0x65, 0x83, 0x58, 0x83, 0x67]);
    }

    #[test]
    fn r10_decode_bytes_truncated_aligns_utf8_cp932_utf16_explicit_and_raw() {
        // 1. UTF-8 truncated mid-3-byte kanji ("a日" cut to 3 bytes) with CP932 fallback -> UTF-8 "a", no mojibake.
        let utf8_cut3 = &"a日".as_bytes()[..3];
        let d = decode_bytes_truncated(
            utf8_cut3,
            EncodingMode::Auto,
            Some(encoding_rs::SHIFT_JIS),
            true,
        );
        assert_eq!(d.text, "a");
        assert_eq!(d.encoding_used, "utf-8");
        assert_eq!(d.invalid_sequences, 0);

        // 1b. UTF-8 truncated mid-3-byte kanji after 1st lead byte ("a日" cut to 2 bytes [b'a', 0xE6]) with CP932 fallback.
        let utf8_cut2 = &"a日".as_bytes()[..2];
        let d2 = decode_bytes_truncated(
            utf8_cut2,
            EncodingMode::Auto,
            Some(encoding_rs::SHIFT_JIS),
            true,
        );
        assert_eq!(d2.text, "a");
        assert_eq!(d2.encoding_used, "utf-8");
        assert_eq!(d2.invalid_sequences, 0);

        // 1c. UTF-8 with BOM truncated mid-4-byte emoji ("ok😀") -> UTF-8 "ok", had_bom=true.
        let mut bom_utf8 = vec![0xEF, 0xBB, 0xBF];
        bom_utf8.extend_from_slice(&"ok😀".as_bytes()[..4]);
        let dbom = decode_bytes_truncated(
            &bom_utf8,
            EncodingMode::Auto,
            Some(encoding_rs::SHIFT_JIS),
            true,
        );
        assert_eq!(dbom.text, "ok");
        assert_eq!(dbom.encoding_used, "utf-8");
        assert!(dbom.had_bom);
        assert_eq!(dbom.invalid_sequences, 0);

        // 1d. Non-ASCII UTF-8 prefix + truncated 2-byte char ("日本語é" cut at 0xC3) with CP932 fallback -> trims 0xC3.
        let utf8_2b = "日本語é".as_bytes();
        let d2b = decode_bytes_truncated(
            &utf8_2b[..utf8_2b.len() - 1],
            EncodingMode::Auto,
            Some(encoding_rs::SHIFT_JIS),
            true,
        );
        assert_eq!(d2b.text, "日本語");
        assert_eq!(d2b.encoding_used, "utf-8");
        assert_eq!(d2b.invalid_sequences, 0);

        // 2. CP932 pure ASCII + trailing half-width katakana 0xC2 ('ﾂ') at truncation ceiling -> MUST NOT drop 0xC2!
        let cp932_hw = [b'a', b'b', b'c', 0xC2];
        let d_hw = decode_bytes_truncated(
            &cp932_hw,
            EncodingMode::Auto,
            Some(encoding_rs::SHIFT_JIS),
            true,
        );
        assert_eq!(d_hw.text, "abcﾂ");
        assert_eq!(d_hw.encoding_used, "Shift_JIS");
        assert_eq!(d_hw.invalid_sequences, 0);

        // 2b. CP932 kanji ("テスト") with truncated=true -> decodes Shift_JIS intact.
        let cp932_kanji = [0x83, 0x65, 0x83, 0x58, 0x83, 0x67];
        let d_kanji = decode_bytes_truncated(
            &cp932_kanji,
            EncodingMode::Auto,
            Some(encoding_rs::SHIFT_JIS),
            true,
        );
        assert_eq!(d_kanji.text, "テスト");
        assert_eq!(d_kanji.encoding_used, "Shift_JIS");
        assert_eq!(d_kanji.invalid_sequences, 0);

        // 3. UTF-16LE & UTF-16BE (with BOM in Auto mode, and BOM-less in Explicit mode) never lose bytes.
        let utf16le_bom = [0xFF, 0xFE, 0x42, 0x30]; // "あ"
        let d16le = decode_bytes_truncated(&utf16le_bom, EncodingMode::Auto, None, true);
        assert_eq!(d16le.text, "あ");
        assert_eq!(d16le.encoding_used, "UTF-16LE");
        assert!(d16le.had_bom);
        assert_eq!(d16le.invalid_sequences, 0);

        let utf16be_bom = [0xFE, 0xFF, 0x30, 0x42]; // "あ"
        let d16be = decode_bytes_truncated(&utf16be_bom, EncodingMode::Auto, None, true);
        assert_eq!(d16be.text, "あ");
        assert_eq!(d16be.encoding_used, "UTF-16BE");
        assert!(d16be.had_bom);
        assert_eq!(d16be.invalid_sequences, 0);

        let utf16le_nobom = [0x61, 0x00, 0x42, 0x30]; // "aあ"
        let d16le_exp =
            decode_bytes_truncated(&utf16le_nobom, EncodingMode::Explicit(UTF_16LE), None, true);
        assert_eq!(d16le_exp.text, "aあ");
        assert_eq!(d16le_exp.encoding_used, "UTF-16LE");
        assert_eq!(d16le_exp.invalid_sequences, 0);
        assert!(!is_binary_sample_for_mode(
            &utf16le_nobom,
            EncodingMode::Explicit(UTF_16LE)
        ));

        let utf16be_nobom = [0x00, 0x61, 0x30, 0x42]; // "aあ"
        let d16be_exp =
            decode_bytes_truncated(&utf16be_nobom, EncodingMode::Explicit(UTF_16BE), None, true);
        assert_eq!(d16be_exp.text, "aあ");
        assert_eq!(d16be_exp.encoding_used, "UTF-16BE");
        assert_eq!(d16be_exp.invalid_sequences, 0);
        assert!(!is_binary_sample_for_mode(
            &utf16be_nobom,
            EncodingMode::Explicit(UTF_16BE)
        ));

        // 4. Explicit UTF-8 trims when truncated=true, reports error when truncated=false.
        let d_exp_u8_t =
            decode_bytes_truncated(utf8_cut3, EncodingMode::Explicit(UTF_8), None, true);
        assert_eq!(d_exp_u8_t.text, "a");
        assert_eq!(d_exp_u8_t.invalid_sequences, 0);
        let d_exp_u8_f =
            decode_bytes_truncated(utf8_cut3, EncodingMode::Explicit(UTF_8), None, false);
        assert_eq!(d_exp_u8_f.text, "a\u{FFFD}");
        assert_eq!(d_exp_u8_f.invalid_sequences, 1);

        // 5. Explicit CP932 preserves 0xC2 even without Auto fallback.
        let d_exp_sjis = decode_bytes_truncated(
            &cp932_hw,
            EncodingMode::Explicit(encoding_rs::SHIFT_JIS),
            None,
            true,
        );
        assert_eq!(d_exp_sjis.text, "abcﾂ");
        assert_eq!(d_exp_sjis.encoding_used, "Shift_JIS");
        assert_eq!(d_exp_sjis.invalid_sequences, 0);

        // 6. EncodingMode::None NEVER trims raw bytes even when truncated=true.
        let d_none = decode_bytes_truncated(utf8_cut3, EncodingMode::None, None, true);
        assert_eq!(d_none.text, "a\u{FFFD}");
        assert_eq!(d_none.invalid_sequences, 1);

        // 7. P1-1 regression: CP932 multi-byte kanji split at an odd byte ceiling ("日本語テスト" -> 9 bytes)
        // must decode cleanly as Shift_JIS in both Auto and Explicit modes (no UTF-8 mojibake).
        let (sjis_full, _, _) = encoding_rs::SHIFT_JIS.encode("日本語テスト");
        let sjis_split = &sjis_full[..9]; // "日本語テ" (8 bytes) + dangling lead byte 0x83
        let d_sjis_auto = decode_bytes_truncated(
            sjis_split,
            EncodingMode::Auto,
            Some(encoding_rs::SHIFT_JIS),
            true,
        );
        assert_eq!(d_sjis_auto.text, "日本語テ");
        assert_eq!(d_sjis_auto.encoding_used, "Shift_JIS");
        assert_eq!(d_sjis_auto.invalid_sequences, 0);

        let d_sjis_exp = decode_bytes_truncated(
            sjis_split,
            EncodingMode::Explicit(encoding_rs::SHIFT_JIS),
            None,
            true,
        );
        assert_eq!(d_sjis_exp.text, "日本語テ");
        assert_eq!(d_sjis_exp.encoding_used, "Shift_JIS");
        assert_eq!(d_sjis_exp.invalid_sequences, 0);

        // 8. P2-1 regression: UTF-16LE/BE odd-byte and split-surrogate truncation emit zero spurious errors.
        let utf16le_odd = [0xFF, 0xFE, 0x42, 0x30, 0x44]; // BOM + "あ" + 1st byte of "い"
        let d16le_odd = decode_bytes_truncated(&utf16le_odd, EncodingMode::Auto, None, true);
        assert_eq!(d16le_odd.text, "あ");
        assert_eq!(d16le_odd.encoding_used, "UTF-16LE");
        assert!(d16le_odd.had_bom);
        assert_eq!(d16le_odd.invalid_sequences, 0);

        // UTF-16LE BOM-less "a😀" (0x61 0x00, high surrogate 0x3D 0xD8, low surrogate 0x00 0xDE) cut after high surrogate.
        let utf16le_surrogate_cut = [0x61, 0x00, 0x3D, 0xD8];
        let d16le_sur = decode_bytes_truncated(
            &utf16le_surrogate_cut,
            EncodingMode::Explicit(UTF_16LE),
            None,
            true,
        );
        assert_eq!(d16le_sur.text, "a");
        assert_eq!(d16le_sur.encoding_used, "UTF-16LE");
        assert_eq!(d16le_sur.invalid_sequences, 0);
    }

    #[test]
    fn utf16_bom_empty_and_non_nul_cjk_decode_cleanly() {
        // BOM-only UTF-16LE / UTF-16BE files (empty body).
        let d_empty_le = decode_bytes(&[0xFF, 0xFE], EncodingMode::Auto, None);
        assert_eq!(d_empty_le.text, "");
        assert_eq!(d_empty_le.encoding_used, "UTF-16LE");
        assert!(d_empty_le.had_bom);
        assert_eq!(d_empty_le.invalid_sequences, 0);

        let d_empty_be = decode_bytes(&[0xFE, 0xFF], EncodingMode::Auto, None);
        assert_eq!(d_empty_be.text, "");
        assert_eq!(d_empty_be.encoding_used, "UTF-16BE");
        assert!(d_empty_be.had_bom);
        assert_eq!(d_empty_be.invalid_sequences, 0);

        // NUL-free UTF-16LE CJK ("漢字" = 22 6F 57 5B) must stay UTF-16LE, not UTF-8.
        let d_cjk_le = decode_bytes(&[0xFF, 0xFE, 0x22, 0x6F, 0x57, 0x5B], EncodingMode::Auto, None);
        assert_eq!(d_cjk_le.text, "漢字");
        assert_eq!(d_cjk_le.encoding_used, "UTF-16LE");
        assert!(d_cjk_le.had_bom);
        assert_eq!(d_cjk_le.invalid_sequences, 0);
    }
}
