//! Strict `orth` bijective cloister boundary, byte-counting sinks, aspect
//! budget fitting, canonical float formatting, and standalone v0.3 line codecs.

use crate::atom::{TextSink, is_blank_or_invisible, write_atom_to};
use crate::error::{DecodeError, EncodeError};
use crate::limits::{
    MAX_ASPECT_COMPACT_BYTES, MAX_ASPECT_MOTIFS, MAX_ASPECT_SIGILS, MAX_ASPECT_TAINT,
    MAX_MARKER_LINE_BYTES,
};
use crate::model::{AspectDigest, Foil, Frame, Marker, Strain, Tremor};

use super::check_dec_limit;
use super::decode::{LenientOptions, decode_inner};
use super::decode_markers::{parse_aspect, parse_foil, parse_strain, parse_tremor};
use super::encode::{
    encode_aspect, encode_aspect_to, encode_foil, encode_strain, encode_tremor, encode_unchecked,
    try_encode,
};
use super::v1_decode::{parse_v1_aspect, parse_v1_foil, parse_v1_strain, parse_v1_tremor};
use super::v1_encode::{encode_v1_aspect_to, encode_v1_foil, encode_v1_strain, encode_v1_tremor};
use super::validate::{validate_aspect, validate_foil, validate_strain, validate_tremor};

/// Decode a standalone line in the v0.3 form, falling back to the Marain-1 form.
///
/// The v0.3 parse runs first and its result (or error) is returned unchanged whenever the line is
/// not a canonical Marain-1 line, so every line accepted before Marain-1 decodes exactly as it
/// did. A Marain-1 line is accepted only if it validates and re-encodes byte-for-byte.
fn decode_line_v03_or_v1<T>(
    line: &str,
    v03: impl FnOnce(&str, usize) -> Result<T, DecodeError>,
    v1: impl FnOnce(&str, usize) -> Result<T, DecodeError>,
    canonical_v1: impl FnOnce(&T) -> Result<String, EncodeError>,
) -> Result<T, DecodeError> {
    let v03_err = match v03(line, 1) {
        Ok(value) => return Ok(value),
        Err(e) => e,
    };
    match v1(line, 1) {
        Ok(value) if canonical_v1(&value).is_ok_and(|enc| enc == line) => Ok(value),
        _ => Err(v03_err),
    }
}

fn is_orth_version(version: Option<&str>) -> bool {
    matches!(
        version,
        Some(crate::model::V03_VERSION | crate::model::MARAIN1_VERSION)
    )
}

/// Encode a [`Frame`] in strict `orth` bijective cloister boundary mode (Pitch #6 Threat 4).
///
/// Enforces canonical Marain v0.3 (`@ok/0.3`) or Marain-1 (`@1.0`) framing, rejects unpinned
/// `@hearsay` markers, and fails closed with [`EncodeError::OrthViolation`] (`E_ORTH_VIOLATION`).
pub fn encode_orth(frame: &Frame) -> Result<String, EncodeError> {
    if !is_orth_version(frame.header.version.as_deref()) {
        return Err(EncodeError::OrthViolation {
            reason: format!(
                "orth boundary requires protocol version {} or {}, got {:?}",
                crate::model::V03_VERSION,
                crate::model::MARAIN1_VERSION,
                frame.header.version
            ),
        });
    }
    if frame
        .markers
        .iter()
        .any(|m| matches!(m, Marker::Hearsay(_)))
    {
        return Err(EncodeError::OrthViolation {
            reason: "unpinned @hearsay marker is forbidden across orth cloister boundaries"
                .to_owned(),
        });
    }
    try_encode(frame).map_err(|e| EncodeError::OrthViolation {
        reason: e.to_string(),
    })
}

/// Decode a wire string in strict `orth` bijective cloister boundary mode (Pitch #6 Threat 4).
///
/// Rejects loose/unstructured prose, unpinned `@hearsay` (`epistemic=hearsay`),
/// duplicate attributes, legacy non-v0.3 envelopes, and any non-canonical encoding
/// where `encode_orth(&frame) != input`, failing closed with [`DecodeError::OrthViolation`]
/// (`E_ORTH_VIOLATION`).
pub fn decode_orth(input: &str) -> Result<Frame, DecodeError> {
    if input.is_empty() {
        return Err(DecodeError::OrthViolation {
            line: 1,
            reason: "empty input is not a valid orth frame".to_owned(),
        });
    }
    let frame = decode_inner(input, false, false, &LenientOptions::strict()).map_err(|e| {
        DecodeError::OrthViolation {
            line: match &e {
                DecodeError::Syntax { line, .. }
                | DecodeError::InvalidAtom { line, .. }
                | DecodeError::InvalidNumber { line, .. }
                | DecodeError::InconsistentTruncation { line, .. }
                | DecodeError::InvalidSourceSpan { line, .. }
                | DecodeError::MissingHashPin { line, .. }
                | DecodeError::InvalidIllocution { line, .. }
                | DecodeError::InvalidErrorCode { line, .. }
                | DecodeError::InvalidTallyDigest { line, .. }
                | DecodeError::InvalidFloat { line, .. }
                | DecodeError::OrthViolation { line, .. }
                | DecodeError::InvalidFoil { line, .. }
                | DecodeError::UnsupportedVersion { line, .. } => *line,
                _ => 1,
            },
            reason: e.to_string(),
        }
    })?;
    if !is_orth_version(frame.header.version.as_deref()) {
        return Err(DecodeError::OrthViolation {
            line: 1,
            reason: format!(
                "orth boundary requires protocol version {} or {}, got {:?}",
                crate::model::V03_VERSION,
                crate::model::MARAIN1_VERSION,
                frame.header.version
            ),
        });
    }
    if frame
        .markers
        .iter()
        .any(|m| matches!(m, Marker::Hearsay(_)))
    {
        return Err(DecodeError::OrthViolation {
            line: 1,
            reason: "unpinned @hearsay marker is forbidden across orth cloister boundaries"
                .to_owned(),
        });
    }
    // Stream-compare canonical encoding directly against `input` with zero heap allocation.
    let mut matcher = MatchSink {
        expected: input.as_bytes(),
        pos: 0,
        matched: true,
    };
    encode_unchecked(&mut matcher, &frame);
    if !matcher.matched || matcher.pos != input.len() {
        return Err(DecodeError::OrthViolation {
            line: 1,
            reason: "non-canonical wire encoding (encode_orth(decode(s)) != s)".to_owned(),
        });
    }
    Ok(frame)
}

struct ByteCounter {
    len: usize,
}

impl std::fmt::Write for ByteCounter {
    #[inline]
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.len = self.len.saturating_add(s.len());
        Ok(())
    }
}

impl TextSink for ByteCounter {
    #[inline]
    fn push_str(&mut self, s: &str) {
        self.len = self.len.saturating_add(s.len());
    }

    #[inline]
    fn push(&mut self, c: char) {
        self.len = self.len.saturating_add(c.len_utf8());
    }
}

pub(super) struct MatchSink<'a> {
    pub(super) expected: &'a [u8],
    pub(super) pos: usize,
    pub(super) matched: bool,
}

impl MatchSink<'_> {
    #[inline]
    fn check_bytes(&mut self, b: &[u8]) {
        if !self.matched {
            return;
        }
        let end = self.pos + b.len();
        if end > self.expected.len() || &self.expected[self.pos..end] != b {
            self.matched = false;
        } else {
            self.pos = end;
        }
    }
}

impl std::fmt::Write for MatchSink<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.check_bytes(s.as_bytes());
        Ok(())
    }
}

impl TextSink for MatchSink<'_> {
    #[inline]
    fn push_str(&mut self, s: &str) {
        self.check_bytes(s.as_bytes());
    }

    #[inline]
    fn push(&mut self, c: char) {
        if !self.matched {
            return;
        }
        if c.is_ascii() {
            if self.pos < self.expected.len() && self.expected[self.pos] == c as u8 {
                self.pos += 1;
            } else {
                self.matched = false;
            }
        } else {
            let mut buf = [0u8; 4];
            self.check_bytes(c.encode_utf8(&mut buf).as_bytes());
        }
    }
}

/// Compute the exact canonical text-encoded byte length of `frame` without heap allocation.
pub(crate) fn canonical_text_frame_bytes(frame: &Frame) -> usize {
    let mut counter = ByteCounter { len: 0 };
    encode_unchecked(&mut counter, frame);
    counter.len
}

/// Compute the exact canonical compact `@aspect` byte length without heap allocation.
pub(crate) fn canonical_aspect_bytes(aspect: &AspectDigest) -> usize {
    let mut counter = ByteCounter { len: 0 };
    encode_aspect_to(&mut counter, aspect);
    counter.len
}

/// Deterministically truncate an [`AspectDigest`] so its compact `@aspect` wire line
/// fits within `max_bytes` (e.g. [`MAX_ASPECT_COMPACT_BYTES`] = 150 B).
pub fn fit_aspect_budget(aspect: &mut AspectDigest, max_bytes: usize) {
    const EMPTY_ASPECT_BYTES: usize = "@aspect sig=[] taint=[] motif=[]".len();
    const TRUNC_SUFFIX_BYTES: usize = " trunc=true".len();
    const MIN_TRUNCATED_BYTES: usize = EMPTY_ASPECT_BYTES + TRUNC_SUFFIX_BYTES;

    let cap = max_bytes.min(MAX_ASPECT_COMPACT_BYTES);
    aspect.sigils.retain(|s| !is_blank_or_invisible(s));
    aspect.taint.retain(|t| !is_blank_or_invisible(t));
    aspect.motifs.retain(|m| !is_blank_or_invisible(m));
    let mut did_truncate = false;
    if aspect.sigils.len() > MAX_ASPECT_SIGILS {
        aspect.sigils.truncate(MAX_ASPECT_SIGILS);
        did_truncate = true;
    }
    if aspect.taint.len() > MAX_ASPECT_TAINT {
        aspect.taint.truncate(MAX_ASPECT_TAINT);
        did_truncate = true;
    }
    if aspect.motifs.len() > MAX_ASPECT_MOTIFS {
        aspect.motifs.truncate(MAX_ASPECT_MOTIFS);
        did_truncate = true;
    }
    let had_entries =
        !aspect.sigils.is_empty() || !aspect.taint.is_empty() || !aspect.motifs.is_empty();
    if did_truncate {
        aspect.truncated = true;
    }
    if canonical_aspect_bytes(aspect) <= cap {
        return;
    }
    if had_entries {
        aspect.truncated = true;
    }

    let base_bytes = if aspect.truncated {
        MIN_TRUNCATED_BYTES
    } else {
        EMPTY_ASPECT_BYTES
    };
    let atom_len = |item: &str| {
        let mut c = ByteCounter { len: 0 };
        write_atom_to(&mut c, item);
        c.len
    };
    let max_single_atom = cap.saturating_sub(base_bytes);
    aspect.sigils.retain(|s| atom_len(s) <= max_single_atom);
    aspect.taint.retain(|t| atom_len(t) <= max_single_atom);
    aspect.motifs.retain(|m| atom_len(m) <= max_single_atom);

    // Balanced truncation: trim the longest non-empty bucket first so a large
    // file retains representative sigils, taint tags, AND BLAKE3 motif hashes
    // within the 150 B budget whenever possible.
    while canonical_aspect_bytes(aspect) > cap {
        let s_len = aspect.sigils.len();
        let t_len = aspect.taint.len();
        let m_len = aspect.motifs.len();
        if s_len == 0 && t_len == 0 && m_len == 0 {
            break;
        }
        if s_len >= m_len && s_len >= t_len && s_len > 1 {
            aspect.sigils.pop();
        } else if m_len >= t_len && m_len > 1 {
            aspect.motifs.pop();
        } else if t_len > 1 {
            aspect.taint.pop();
        } else if s_len > 0 {
            aspect.sigils.pop();
        } else if t_len > 0 {
            aspect.taint.pop();
        } else {
            aspect.motifs.pop();
        }
    }
}

/// Validate and encode a standalone compact `@aspect` wire line (guaranteed `<= 150 B`).
pub fn encode_aspect_compact(aspect: &AspectDigest) -> Result<String, EncodeError> {
    validate_aspect(aspect)?;
    let mut out = String::new();
    encode_aspect(&mut out, aspect);
    Ok(out)
}

/// Validate and encode a standalone compact `@aspect` line in the canonical Marain-1 form
/// (`@aspect [sigils] [taint] [motifs][ trunc]`). The Marain-1 form is never longer than the
/// v0.3 form, so any digest that fits [`MAX_ASPECT_COMPACT_BYTES`] in v0.3 fits here too.
/// [`decode_aspect_line`] decodes both forms to the same [`AspectDigest`].
pub fn encode_aspect_compact_v1(aspect: &AspectDigest) -> Result<String, EncodeError> {
    validate_aspect(aspect)?;
    let mut out = String::new();
    encode_v1_aspect_to(&mut out, aspect);
    if out.len() > MAX_ASPECT_COMPACT_BYTES {
        return Err(EncodeError::LimitExceeded {
            field: "aspect.bytes",
            actual: out.len(),
            max: MAX_ASPECT_COMPACT_BYTES,
        });
    }
    Ok(out)
}

/// Format a finite float canonically (fixed 2..4 decimals in `[1e-4, 1e15)` when exact,
/// scientific notation for extreme magnitudes so every finite `f64` encodes in `<= 24` bytes).
pub fn format_canonical_float(v: f64) -> String {
    if !v.is_finite() {
        return format!("{v}");
    }
    let v = if v == 0.0 { 0.0 } else { v };
    if v == 0.0 {
        return "0.00".to_owned();
    }
    let abs = v.abs();
    if !(1e-4..1e15).contains(&abs) {
        return format!("{v:e}");
    }
    let s4 = format!("{v:.4}");
    if s4.parse::<f64>().ok() == Some(v) {
        let trimmed = s4.trim_end_matches('0');
        if let Some(dot) = trimmed.find('.') {
            let dec_len = trimmed.len() - dot - 1;
            if dec_len < 2 {
                return format!("{v:.2}");
            }
        }
        trimmed.to_owned()
    } else {
        let s = format!("{v}");
        if s.len() <= 24 { s } else { format!("{v:e}") }
    }
}

pub(super) fn contains_raw_line_break(s: &str) -> bool {
    s.contains('\n') || s.contains('\r') || s.contains('\u{2028}') || s.contains('\u{2029}')
}

/// Decode a standalone compact `@aspect` wire line (v0.3 or canonical Marain-1 form) into an [`AspectDigest`].
pub fn decode_aspect_line(line: &str) -> Result<AspectDigest, DecodeError> {
    check_dec_limit("aspect.bytes", line.len(), MAX_ASPECT_COMPACT_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: 1,
            message: "unescaped line separator in @aspect line".to_owned(),
        });
    }
    decode_line_v03_or_v1(line, parse_aspect, parse_v1_aspect, |a| {
        validate_aspect(a)?;
        let mut out = String::new();
        encode_v1_aspect_to(&mut out, a);
        Ok(out)
    })
}

/// Validate and encode a standalone `@tremor` wire line.
pub fn encode_tremor_line(tremor: &Tremor) -> Result<String, EncodeError> {
    validate_tremor(tremor)?;
    let mut out = String::new();
    encode_tremor(&mut out, tremor);
    Ok(out)
}

/// Decode a standalone `@tremor` wire line (v0.3 or canonical Marain-1 form) into a [`Tremor`].
pub fn decode_tremor_line(line: &str) -> Result<Tremor, DecodeError> {
    check_dec_limit("tremor.bytes", line.len(), MAX_MARKER_LINE_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: 1,
            message: "unescaped line separator in @tremor line".to_owned(),
        });
    }
    decode_line_v03_or_v1(line, parse_tremor, parse_v1_tremor, |t| {
        validate_tremor(t)?;
        let mut out = String::new();
        encode_v1_tremor(&mut out, t);
        Ok(out)
    })
}

/// Validate and encode a standalone `@strain` wire line.
pub fn encode_strain_line(strain: &Strain) -> Result<String, EncodeError> {
    validate_strain(strain)?;
    let mut out = String::new();
    encode_strain(&mut out, strain);
    Ok(out)
}

/// Decode a standalone `@strain` wire line (v0.3 or canonical Marain-1 form) into a [`Strain`].
pub fn decode_strain_line(line: &str) -> Result<Strain, DecodeError> {
    check_dec_limit("strain.bytes", line.len(), MAX_MARKER_LINE_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: 1,
            message: "unescaped line separator in @strain line".to_owned(),
        });
    }
    decode_line_v03_or_v1(line, parse_strain, parse_v1_strain, |st| {
        validate_strain(st)?;
        let mut out = String::new();
        encode_v1_strain(&mut out, st);
        Ok(out)
    })
}

/// Validate and encode a standalone `@foil` wire line (mandatory `sim=true`).
pub fn encode_foil_line(foil: &Foil) -> Result<String, EncodeError> {
    validate_foil(foil)?;
    let mut out = String::new();
    encode_foil(&mut out, foil);
    Ok(out)
}

/// Decode a standalone `@foil` wire line (v0.3 or canonical Marain-1 form) into a [`Foil`], rejecting missing/false/duplicate `sim=`.
pub fn decode_foil_line(line: &str) -> Result<Foil, DecodeError> {
    check_dec_limit("foil.bytes", line.len(), MAX_MARKER_LINE_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: 1,
            message: "unescaped line separator in @foil line".to_owned(),
        });
    }
    decode_line_v03_or_v1(line, parse_foil, parse_v1_foil, |f| {
        validate_foil(f)?;
        let mut out = String::new();
        encode_v1_foil(&mut out, f);
        Ok(out)
    })
}
