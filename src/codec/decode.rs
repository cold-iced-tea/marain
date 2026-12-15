//! Marain v0.1–v0.3 text frame decoder, cursor, primitive parsers, and core body decoders.

use crate::atom::{
    decode_atom_prefix, decode_file_atom_prefix, decode_line_text, is_blank_or_invisible,
};
use crate::error::DecodeError;
use crate::limits::{
    MAX_EDGE_GROUPS, MAX_EDGES_PER_GROUP, MAX_FLOAT_TOKEN_BYTES, MAX_FRAME_BYTES,
    MAX_IMPORTS_PER_SYMBOL, MAX_INV_CLAIMS, MAX_MARKERS, MAX_STRING_BYTES, MAX_SYMBOLS,
    MAX_TAINT_LABELS,
};
use crate::model::{
    Confidence, CpgRole, Direction, Durability, EdgeGroup, EdgeUnit, Frame, FrameBody, Header,
    Illocution, LoopSignal, Marker, MatchKind, NavEdge, NavFrame, Provenance, SymbolRecord,
    SymbolicError, is_valid_hash_pin, is_valid_loop_action, is_valid_symbolic_error_code,
    is_valid_version_token,
};

use super::decode_graph::{parse_cutover, parse_edit, parse_ego_map, parse_slice};
use super::decode_markers::{parse_aspect, parse_marker, parse_strain};
use super::orth::canonical_text_frame_bytes;
use super::validate::check_frame_strings;
use super::{check_dec_limit, invalid_hash_pin_message};

// Decoder
// ============================================================================

pub(super) struct Cursor<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
    last_had_newline: bool,
}

impl<'a> Cursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            line: 0,
            last_had_newline: false,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    pub(super) fn line_no(&self) -> usize {
        self.line
    }

    pub(super) fn last_had_newline(&self) -> bool {
        self.last_had_newline
    }

    pub(super) fn peek_line(&self) -> Option<&'a str> {
        if self.is_eof() {
            return None;
        }
        let rest = &self.src[self.pos..];
        match rest.find('\n') {
            Some(idx) => Some(&rest[..idx]),
            None => Some(rest),
        }
    }

    pub(super) fn next_line(&mut self) -> Option<(usize, &'a str)> {
        if self.is_eof() {
            return None;
        }
        self.line += 1;
        let rest = &self.src[self.pos..];
        match rest.find('\n') {
            Some(idx) => {
                let s = &rest[..idx];
                self.pos += idx + 1;
                self.last_had_newline = true;
                Some((self.line, s))
            }
            None => {
                self.pos = self.src.len();
                self.last_had_newline = false;
                Some((self.line, rest))
            }
        }
    }

    pub(super) fn take_verbatim_bytes(
        &mut self,
        len: usize,
        header_line: usize,
    ) -> Result<String, DecodeError> {
        check_dec_limit("@src.bytes", len, MAX_STRING_BYTES)?;
        if !self.last_had_newline {
            return Err(DecodeError::InvalidSourceSpan {
                line: header_line,
                expected_bytes: len,
            });
        }
        let end = self
            .pos
            .checked_add(len)
            .ok_or(DecodeError::InvalidSourceSpan {
                line: header_line,
                expected_bytes: len,
            })?;
        if end > self.src.len() || !self.src.is_char_boundary(end) {
            return Err(DecodeError::InvalidSourceSpan {
                line: header_line,
                expected_bytes: len,
            });
        }
        let slice = &self.src[self.pos..end];
        self.line += slice.bytes().filter(|&b| b == b'\n').count();
        self.pos = end;
        self.last_had_newline = false;
        if !self.is_eof() {
            if self.src.as_bytes()[self.pos] == b'\n' {
                self.pos += 1;
                self.line += 1;
                if self.is_eof() {
                    return Err(DecodeError::Syntax {
                        line: self.line,
                        message: "unexpected trailing newline after @src payload at EOF".to_owned(),
                    });
                }
            } else {
                return Err(DecodeError::Syntax {
                    line: self.line + 1,
                    message: "expected newline after @src payload".to_owned(),
                });
            }
        }
        Ok(slice.to_owned())
    }
}

/// Configuration for [`parse_llm_with_options`] (explicit opt-in lenient LLM-writer ingest).
///
/// Each flag enables a single mechanical normalization for untrusted or LLM-authored drafts.
/// All flags default to `true` via [`LenientOptions::default`].
///
/// # Asymmetric I/O Contract
/// Lenient parsing is strictly for untrusted/LLM-authored drafts before canonical strict
/// re-emission via [`try_encode`](crate::try_encode) or [`encode`](crate::encode).
/// Strict tool-to-tool wire verification MUST continue to use [`decode`](crate::decode)
/// or [`decode_orth`](crate::decode_orth).
///
/// For every input accepted by [`parse_llm`] / [`parse_llm_with_options`], the returned
/// [`Frame`] is normalized so that `decode(&try_encode(&frame)?) == Ok(frame)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LenientOptions {
    /// In v0.3 (`@ok/0.3`, legacy `@ok`, or headerless UID) navigation edge-group headers,
    /// accept omitted or mismatched peer/unit counts and normalize them from the actual
    /// parsed leaves without pre-allocating from untrusted counts.
    /// Has no effect on Marain-1 (`@1.0`) frames.
    pub normalize_v03_group_counts: bool,
    /// In Marain-1 (`@1.0`) navigation leaves, accept redundant `x1` multiplicity on
    /// single-call leaves and normalize to canonical count `1` (omitted on re-encode).
    /// Has no effect on v0.3 frames.
    pub allow_v1_redundant_x1: bool,
    /// In Marain-1 (`@1.0`) frames, accept explicit lexical provenance aliases `<heur`
    /// (heuristic `<~` / `~>` / `~`) and `<exact` (exact `<=` / `=>` / `=`) in A6 ring
    /// positions. Has no effect on v0.3 frames.
    pub allow_v1_provenance_aliases: bool,
}

impl Default for LenientOptions {
    fn default() -> Self {
        Self {
            normalize_v03_group_counts: true,
            allow_v1_redundant_x1: true,
            allow_v1_provenance_aliases: true,
        }
    }
}

impl LenientOptions {
    /// Returns options with every lenient normalization disabled (strict [`decode`] semantics).
    pub const fn strict() -> Self {
        Self {
            normalize_v03_group_counts: false,
            allow_v1_redundant_x1: false,
            allow_v1_provenance_aliases: false,
        }
    }
}

/// Decode a Marain wire string (Marain-1 `@1.0`, v0.3, or v0.2.1/v0.1) strictly into a [`Frame`].
pub fn decode(input: &str) -> Result<Frame, DecodeError> {
    decode_inner(input, true, true, &LenientOptions::strict())
}

/// Parse an untrusted/LLM-authored Marain draft with default [`LenientOptions`].
///
/// This is an explicit opt-in lenient ingest helper for asymmetric I/O: LLMs may emit
/// mechanical deviations (v0.3 omitted/mismatched group leaf counts, Marain-1 redundant
/// `x1` leaf multiplicity, or Marain-1 `<heur` / `<exact` lexical provenance aliases),
/// which are normalized into a canonical [`Frame`] that re-encodes to strict wire form
/// (`decode(&try_encode(&frame)?) == Ok(frame)`).
///
/// Never use this for strict tool-to-tool wire verification; use [`decode`] or
/// [`decode_orth`](crate::decode_orth) instead.
pub fn parse_llm(input: &str) -> Result<Frame, DecodeError> {
    parse_llm_with_options(input, &LenientOptions::default())
}

/// Parse an untrusted/LLM-authored Marain draft with explicit [`LenientOptions`].
///
/// When all options are `false` ([`LenientOptions::strict`]), this behaves identically to
/// strict [`decode`]. Never use this for strict tool-to-tool wire verification.
pub fn parse_llm_with_options(input: &str, opts: &LenientOptions) -> Result<Frame, DecodeError> {
    decode_inner(input, true, true, opts)
}

fn is_headerless_symbol_line(line: &str) -> bool {
    if line.starts_with('@') {
        return false;
    }
    let Ok((file, rest)) = decode_file_atom_prefix(line, 1) else {
        return false;
    };
    if is_blank_or_invisible(&file) {
        return false;
    }
    let rest = if let Some(after_colon) = rest.strip_prefix(':') {
        let Ok((sym, r)) = decode_atom_prefix(after_colon, 1) else {
            return false;
        };
        if is_blank_or_invisible(&sym) {
            return false;
        }
        r
    } else {
        rest
    };
    let Some(rest) = rest.strip_prefix(" [") else {
        return false;
    };
    let Ok((kind, rest)) = decode_atom_prefix(rest, 1) else {
        return false;
    };
    if is_blank_or_invisible(&kind) {
        return false;
    }
    let Some(rest) = rest.strip_prefix(" L") else {
        return false;
    };
    let Ok((start_line, rest)) = parse_u32_prefix(rest, "start_line", 1) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('-') else {
        return false;
    };
    let Ok((end_line, rest)) = parse_u32_prefix(rest, "end_line", 1) else {
        return false;
    };
    start_line >= 1 && start_line <= end_line && rest.starts_with(']')
}

fn is_headerless_uid_start(line: &str) -> bool {
    is_marker_line(line)
        || line.starts_with("@sym ")
        || line.starts_with("@not_found ")
        || line.starts_with("@edit ")
        || line.starts_with("@cutover ")
        || line.starts_with("@ego ")
        || line.starts_with("@slice ")
        || line.starts_with("@err ")
        || line.starts_with("@aspect ")
        || line.starts_with("@strain ")
        || line.starts_with("@ ")
        || is_headerless_symbol_line(line)
}

pub(super) fn decode_inner(
    input: &str,
    check_canonical_len: bool,
    allow_default_header: bool,
    opts: &LenientOptions,
) -> Result<Frame, DecodeError> {
    check_dec_limit("frame.bytes", input.len(), MAX_FRAME_BYTES)?;
    let mut cur = Cursor::new(input);
    let Some(first_line) = cur.peek_line() else {
        return Err(DecodeError::UnexpectedEof {
            context: "reading header",
        });
    };
    if first_line.starts_with("@1.0 ") || first_line == "@1.0" {
        return super::v1_decode::decode_v1_frame(&mut cur, input, check_canonical_len, opts);
    }
    if first_line.starts_with('@') && first_line.as_bytes().get(1).is_some_and(u8::is_ascii_digit) {
        let ver = first_line[1..]
            .split_ascii_whitespace()
            .next()
            .unwrap_or(&first_line[1..]);
        return Err(DecodeError::UnsupportedVersion {
            line: 1,
            version: ver.to_owned(),
        });
    }
    let (line_no, header) = if allow_default_header
        && !first_line.starts_with("@ok")
        && is_headerless_uid_start(first_line)
    {
        (1, Header::headerless_uid_default())
    } else {
        let (ln, header_line) = cur.next_line().unwrap();
        (ln, parse_header(header_line, ln)?)
    };

    let body = if let Some(first) = cur.peek_line() {
        if is_marker_line(first) {
            FrameBody::Empty
        } else if first.starts_with("@not_found ") {
            let (ln, line) = cur.next_line().unwrap();
            parse_not_found(line, ln)?
        } else if first.starts_with("@edit ") {
            FrameBody::Edit(parse_edit(&mut cur)?)
        } else if first.starts_with("@cutover ") {
            let (ln, line) = cur.next_line().unwrap();
            FrameBody::Cutover(parse_cutover(line, ln)?)
        } else if first.starts_with("@ego ") {
            FrameBody::EgoMap(parse_ego_map(&mut cur)?)
        } else if first.starts_with("@slice ") {
            FrameBody::Slice(parse_slice(&mut cur)?)
        } else if first.starts_with("@err ") {
            let (ln, line) = cur.next_line().unwrap();
            FrameBody::Error(parse_error(line, ln)?)
        } else if first.starts_with("@aspect ") {
            let (ln, line) = cur.next_line().unwrap();
            FrameBody::Aspect(parse_aspect(line, ln)?)
        } else if first.starts_with("@strain ") {
            let (ln, line) = cur.next_line().unwrap();
            FrameBody::Strain(parse_strain(line, ln)?)
        } else if first.starts_with("@ ") {
            FrameBody::Navigation(parse_navigation(&mut cur, opts)?)
        } else {
            let mut symbols = Vec::new();
            while let Some(next) = cur.peek_line() {
                if is_marker_line(next) {
                    break;
                }
                check_dec_limit("symbols", symbols.len() + 1, MAX_SYMBOLS)?;
                symbols.push(parse_symbol(&mut cur)?);
            }
            FrameBody::Symbols(symbols)
        }
    } else {
        FrameBody::Empty
    };

    let mut seen_tally_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_foil_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut markers = Vec::new();
    while let Some((ln, line)) = cur.next_line() {
        check_dec_limit("markers", markers.len() + 1, MAX_MARKERS)?;
        let marker = parse_marker(line, ln)?;
        match &marker {
            Marker::Tally(t) if !seen_tally_ids.insert(t.tally_id.clone()) => {
                return Err(DecodeError::Syntax {
                    line: ln,
                    message: format!("duplicate @tally id `{}` in frame markers", t.tally_id),
                });
            }
            Marker::Foil(f) if !seen_foil_ids.insert(f.foil_id.clone()) => {
                return Err(DecodeError::Syntax {
                    line: ln,
                    message: format!("duplicate @foil id `{}` in frame markers", f.foil_id),
                });
            }
            _ => {}
        }
        markers.push(marker);
    }
    if cur.last_had_newline {
        return Err(DecodeError::Syntax {
            line: cur.line,
            message: "unexpected trailing newline at EOF".to_owned(),
        });
    }

    let frame = Frame {
        header,
        body,
        markers,
    };
    if frame.is_unknown_abstain() && frame.header.wager.is_some_and(|w| w > 0.0) {
        return Err(DecodeError::InvalidFloat {
            line: line_no,
            field: "header.wager",
            raw: format!(
                "{} (UNKNOWN/abstain must have zero wager)",
                frame.header.wager.unwrap_or(0.0)
            ),
        });
    }
    if let Some(q) = frame.header.quarantined {
        let min_q = frame.min_quarantined_count();
        if q < min_q {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!(
                    "header.quarantined={q} undercounts {min_q} distinct quarantined symbol(s)/marker(s) in frame"
                ),
            });
        }
    }
    if let (Some(hdr_act), FrameBody::Error(err)) = (frame.header.illocution, &frame.body)
        && hdr_act != err.illocution
    {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!(
                "header.illocution ({}) contradicts @err illocution ({})",
                hdr_act.as_str(),
                err.illocution.as_str()
            ),
        });
    }
    let mut raw_str_bytes: usize = 0;
    check_frame_strings(&frame, |s| {
        check_dec_limit("string.bytes", s.len(), MAX_STRING_BYTES)?;
        raw_str_bytes = raw_str_bytes.saturating_add(s.len());
        Ok(())
    })?;
    if input.len() > MAX_FRAME_BYTES / 16 || raw_str_bytes > MAX_FRAME_BYTES / 16 {
        if check_canonical_len {
            let text_bytes = canonical_text_frame_bytes(&frame);
            check_dec_limit("frame.bytes", text_bytes, MAX_FRAME_BYTES)?;
        }
        let bin_bytes = crate::binary::canonical_binary_frame_bytes(&frame);
        check_dec_limit("binary.frame.bytes", bin_bytes, MAX_FRAME_BYTES)?;
    }
    Ok(frame)
}

fn is_marker_line(line: &str) -> bool {
    line.starts_with("@none ")
        || line.starts_with("@unknown ")
        || line.starts_with("@unsearched ")
        || line.starts_with("@quarantined ")
        || line.starts_with("!stale ")
        || line.starts_with("!suspended ")
        || line.starts_with("@tally ")
        || line.starts_with("@hearsay ")
        || line.starts_with("@tremor ")
        || line.starts_with("@foil ")
}

pub(super) fn expect_prefix<'a>(
    input: &'a str,
    prefix: &str,
    line: usize,
) -> Result<&'a str, DecodeError> {
    input
        .strip_prefix(prefix)
        .ok_or_else(|| DecodeError::Syntax {
            line,
            message: format!("expected `{prefix}`"),
        })
}

pub(super) fn parse_u64_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(u64, &'a str), DecodeError> {
    let end = input.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 || (end > 1 && input.as_bytes()[0] == b'0') {
        return Err(DecodeError::InvalidNumber { line, field });
    }
    let val = input[..end]
        .parse::<u64>()
        .map_err(|_| DecodeError::InvalidNumber { line, field })?;
    Ok((val, &input[end..]))
}

pub(super) fn parse_usize_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(usize, &'a str), DecodeError> {
    let (v, rest) = parse_u64_prefix(input, field, line)?;
    let val = usize::try_from(v).map_err(|_| DecodeError::InvalidNumber { line, field })?;
    Ok((val, rest))
}

pub(super) fn parse_u32_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(u32, &'a str), DecodeError> {
    let (v, rest) = parse_u64_prefix(input, field, line)?;
    let val = u32::try_from(v).map_err(|_| DecodeError::InvalidNumber { line, field })?;
    Ok((val, rest))
}

pub(super) fn parse_u8_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(u8, &'a str), DecodeError> {
    let (v, rest) = parse_u64_prefix(input, field, line)?;
    let val = u8::try_from(v).map_err(|_| DecodeError::InvalidNumber { line, field })?;
    Ok((val, rest))
}

fn is_canonical_nonneg_float_syntax(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.is_empty() {
        return false;
    }
    let mut i = 0usize;
    if b[i] == b'0' {
        i += 1;
        if i < b.len() && b[i].is_ascii_digit() {
            return false;
        }
    } else if matches!(b[i], b'1'..=b'9') {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return false;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    if i < b.len() && matches!(b[i], b'e' | b'E') {
        i += 1;
        if i < b.len() && matches!(b[i], b'+' | b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    i == b.len()
}

fn parse_finite_f64_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(f64, &'a str), DecodeError> {
    let scan_cap = input.len().min(MAX_FLOAT_TOKEN_BYTES + 1);
    let end = input.as_bytes()[..scan_cap]
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(scan_cap);
    if end > MAX_FLOAT_TOKEN_BYTES {
        return Err(DecodeError::LimitExceeded {
            field,
            actual: end,
            max: MAX_FLOAT_TOKEN_BYTES,
        });
    }
    let raw = &input[..end];
    if !is_canonical_nonneg_float_syntax(raw) {
        return Err(DecodeError::InvalidFloat {
            line,
            field,
            raw: raw.to_owned(),
        });
    }
    let val = raw.parse::<f64>().map_err(|_| DecodeError::InvalidFloat {
        line,
        field,
        raw: raw.to_owned(),
    })?;
    if !val.is_finite() || (val == 0.0 && val.is_sign_negative()) {
        return Err(DecodeError::InvalidFloat {
            line,
            field,
            raw: raw.to_owned(),
        });
    }
    // Reject non-zero mantissas that underflow to 0.0 (e.g. `1e-999`).
    let mantissa = raw.split(['e', 'E']).next().unwrap_or(raw);
    if val == 0.0 && mantissa.bytes().any(|c| matches!(c, b'1'..=b'9')) {
        return Err(DecodeError::InvalidFloat {
            line,
            field,
            raw: raw.to_owned(),
        });
    }
    Ok((val, &input[end..]))
}

pub(super) fn parse_unit_f64_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(f64, &'a str), DecodeError> {
    let (val, rest) = parse_finite_f64_prefix(input, field, line)?;
    if !(0.0..=1.0).contains(&val) {
        return Err(DecodeError::InvalidFloat {
            line,
            field,
            raw: format!("{val}"),
        });
    }
    Ok((val, rest))
}

pub(super) fn parse_nonneg_f64_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(f64, &'a str), DecodeError> {
    let (val, rest) = parse_finite_f64_prefix(input, field, line)?;
    if val < 0.0 {
        return Err(DecodeError::InvalidFloat {
            line,
            field,
            raw: format!("{val}"),
        });
    }
    Ok((val, rest))
}

pub(super) fn parse_bool_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(bool, &'a str), DecodeError> {
    if let Some(r) = input.strip_prefix("true") {
        Ok((true, r))
    } else if let Some(r) = input.strip_prefix("false") {
        Ok((false, r))
    } else {
        Err(DecodeError::Syntax {
            line,
            message: format!("expected `true` or `false` for {field}"),
        })
    }
}

pub(super) fn parse_taint_list(
    input: &str,
    line: usize,
) -> Result<(Vec<String>, &str), DecodeError> {
    let mut rest = expect_prefix(input, "[", line)?;
    let mut labels = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if let Some(after_close) = rest.strip_prefix(']') {
        return Ok((labels, after_close));
    }
    loop {
        check_dec_limit("taint", labels.len() + 1, MAX_TAINT_LABELS)?;
        let (lbl, r) = decode_atom_prefix(rest, line)?;
        if is_blank_or_invisible(&lbl) {
            return Err(DecodeError::Syntax {
                line,
                message: "taint label must not be empty".to_owned(),
            });
        }
        if !seen.insert(lbl.clone()) {
            return Err(DecodeError::Syntax {
                line,
                message: format!("duplicate taint label `{lbl}`"),
            });
        }
        labels.push(lbl);
        if let Some(after_comma) = r.strip_prefix(',') {
            rest = after_comma;
        } else if let Some(after_close) = r.strip_prefix(']') {
            return Ok((labels, after_close));
        } else {
            return Err(DecodeError::Syntax {
                line,
                message: "expected `,` or `]` in taint list".to_owned(),
            });
        }
    }
}

fn parse_header(line: &str, line_no: usize) -> Result<Header, DecodeError> {
    let rest = expect_prefix(line, "@ok", line_no)?;
    let (version, rest) = if let Some(after_slash) = rest.strip_prefix('/') {
        let (v, r) = decode_atom_prefix(after_slash, line_no)?;
        if is_blank_or_invisible(&v) {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: "header.version must not be empty".to_owned(),
            });
        }
        if !is_valid_version_token(&v) {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!(
                    "invalid header.version `{v}` (expected canonical major.minor[.patch] version token)"
                ),
            });
        }
        if !crate::model::is_legacy_version(&v) {
            return Err(DecodeError::UnsupportedVersion {
                line: line_no,
                version: v,
            });
        }
        (Some(v), r)
    } else {
        (None, rest)
    };
    let rest = expect_prefix(rest, " task=", line_no)?;
    let (task, rest) = decode_atom_prefix(rest, line_no)?;
    if is_blank_or_invisible(&task) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "header.task must not be empty".to_owned(),
        });
    }
    let rest = expect_prefix(rest, " updated=", line_no)?;
    let (updated, rest) = parse_u64_prefix(rest, "updated", line_no)?;
    let mut rest = expect_prefix(rest, " inv=[", line_no)?;
    let mut inv = Vec::new();
    let mut seen_inv = std::collections::HashSet::new();
    if let Some(after_close) = rest.strip_prefix(']') {
        rest = after_close;
    } else {
        loop {
            check_dec_limit("header.inv", inv.len() + 1, MAX_INV_CLAIMS)?;
            let (claim, r) = decode_atom_prefix(rest, line_no)?;
            if is_blank_or_invisible(&claim) {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "header.inv claim must not be empty".to_owned(),
                });
            }
            if !seen_inv.insert(claim.clone()) {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: format!("duplicate header.inv claim `{claim}`"),
                });
            }
            inv.push(claim);
            if let Some(after_comma) = r.strip_prefix(',') {
                rest = after_comma;
            } else if let Some(after_close) = r.strip_prefix(']') {
                rest = after_close;
                break;
            } else {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "expected `,` or `]` in inv list".to_owned(),
                });
            }
        }
    }
    let (quarantined, rest) = if let Some(after_q_key) = rest.strip_prefix(" quarantined=") {
        if let Some(after_q) = after_q_key.strip_prefix('?') {
            (None, after_q)
        } else {
            let (n, r) = parse_u64_prefix(after_q_key, "quarantined", line_no)?;
            (Some(n), r)
        }
    } else if version.is_some() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "expected ` quarantined=` in versioned header".to_owned(),
        });
    } else {
        (None, rest)
    };
    let rest = expect_prefix(rest, " loop=", line_no)?;
    let (action, rest) = decode_atom_prefix(rest, line_no)?;
    if !is_valid_loop_action(&action) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!(
                "invalid loop_signal.action `{action}` (expected ok, warn, halt, or stop)"
            ),
        });
    }
    let rest = expect_prefix(rest, "(", line_no)?;
    let (hit_count, rest) = parse_u64_prefix(rest, "loop.hit_count", line_no)?;
    let mut rest = expect_prefix(rest, ")", line_no)?;

    let mut illocution = None;
    let mut durability = None;
    let mut wager = None;
    while !rest.is_empty() {
        let after_sp = expect_prefix(rest, " ", line_no)?;
        if let Some(v) = after_sp.strip_prefix("act=") {
            let (tok, r) = decode_atom_prefix(v, line_no)?;
            if illocution.is_some() {
                return Err(DecodeError::InvalidIllocution {
                    line: line_no,
                    raw: tok,
                });
            }
            let act = Illocution::parse_strict(&tok).ok_or(DecodeError::InvalidIllocution {
                line: line_no,
                raw: tok,
            })?;
            illocution = Some(act);
            rest = r;
        } else if let Some(v) = after_sp.strip_prefix("dur=") {
            if durability.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `dur=` attribute in header".to_owned(),
                });
            }
            let (tok, r) = decode_atom_prefix(v, line_no)?;
            let dur = Durability::parse(&tok).ok_or_else(|| DecodeError::Syntax {
                line: line_no,
                message: format!("unknown durability `{tok}`"),
            })?;
            durability = Some(dur);
            rest = r;
        } else if let Some(v) = after_sp.strip_prefix("wager=") {
            if wager.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `wager=` attribute in header".to_owned(),
                });
            }
            let (val, r) = parse_unit_f64_prefix(v, "header.wager", line_no)?;
            wager = Some(val);
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected trailing text in header: `{rest}`"),
            });
        }
    }

    Ok(Header {
        version,
        task,
        updated,
        inv,
        quarantined,
        loop_signal: LoopSignal { action, hit_count },
        illocution,
        durability,
        wager,
    })
}

fn parse_not_found(line: &str, line_no: usize) -> Result<FrameBody, DecodeError> {
    let rest = expect_prefix(line, "@not_found do_not_infer=", line_no)?;
    let (do_not_infer, rest) = parse_bool_prefix(rest, "do_not_infer", line_no)?;
    let rest = expect_prefix(rest, " query=", line_no)?;
    let (query, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("not_found.query", &query, line_no)?;
    if !rest.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in @not_found: `{rest}`"),
        });
    }
    Ok(FrameBody::NotFound {
        do_not_infer,
        query,
    })
}

pub(super) fn require_decoded_pin(
    field: &'static str,
    value: &str,
    line: usize,
) -> Result<(), DecodeError> {
    if is_blank_or_invisible(value) {
        return Err(DecodeError::MissingHashPin { line, field });
    }
    Ok(())
}

pub(super) fn require_decoded_hash_pin(
    field: &'static str,
    value: &str,
    line: usize,
) -> Result<(), DecodeError> {
    require_decoded_pin(field, value, line)?;
    if !is_valid_hash_pin(value) {
        return Err(DecodeError::Syntax {
            line,
            message: invalid_hash_pin_message(field, value),
        });
    }
    Ok(())
}

fn parse_error(line: &str, line_no: usize) -> Result<SymbolicError, DecodeError> {
    let rest = expect_prefix(line, "@err act=", line_no)?;
    let (act_tok, rest) = decode_atom_prefix(rest, line_no)?;
    let illocution = Illocution::parse_strict(&act_tok).ok_or(DecodeError::InvalidIllocution {
        line: line_no,
        raw: act_tok,
    })?;
    let rest = expect_prefix(rest, " code=", line_no)?;
    let (code, mut rest) = decode_atom_prefix(rest, line_no)?;
    if !is_valid_symbolic_error_code(&code) {
        return Err(DecodeError::InvalidErrorCode {
            line: line_no,
            raw: code,
        });
    }
    let mut subject = None;
    if let Some(v) = rest.strip_prefix(" sym=") {
        let (s, r) = decode_atom_prefix(v, line_no)?;
        require_decoded_pin("error.subject", &s, line_no)?;
        subject = Some(s);
        rest = r;
    }
    let rest = expect_prefix(rest, " retryable=", line_no)?;
    let (retryable, trailing) = parse_bool_prefix(rest, "retryable", line_no)?;
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in @err: `{trailing}`"),
        });
    }
    Ok(SymbolicError {
        illocution,
        code,
        subject,
        retryable,
    })
}

fn parse_symbol(cur: &mut Cursor<'_>) -> Result<SymbolRecord, DecodeError> {
    let Some((line_no, line)) = cur.next_line() else {
        return Err(DecodeError::UnexpectedEof {
            context: "reading symbol record",
        });
    };
    let (is_primary, rest) = if let Some(r) = line.strip_prefix("@sym ") {
        (true, r)
    } else {
        (false, line)
    };
    let (file, rest) = decode_file_atom_prefix(rest, line_no)?;
    if is_blank_or_invisible(&file) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "symbol `file` must not be empty".to_owned(),
        });
    }
    let (symbol, rest) = if let Some(after_colon) = rest.strip_prefix(':') {
        let (sym, r) = decode_atom_prefix(after_colon, line_no)?;
        require_decoded_pin("symbol.symbol", &sym, line_no)?;
        (Some(sym), r)
    } else {
        (None, rest)
    };
    let rest = expect_prefix(rest, " [", line_no)?;
    let (kind, rest) = decode_atom_prefix(rest, line_no)?;
    if is_blank_or_invisible(&kind) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "symbol `kind` must not be empty".to_owned(),
        });
    }
    let rest = expect_prefix(rest, " L", line_no)?;
    let (start_line, rest) = parse_u32_prefix(rest, "start_line", line_no)?;
    let rest = expect_prefix(rest, "-", line_no)?;
    let (end_line, rest) = parse_u32_prefix(rest, "end_line", line_no)?;
    if start_line == 0 {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "symbol start_line must be >= 1 (1-based inclusive)".to_owned(),
        });
    }
    if start_line > end_line {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("symbol start_line ({start_line}) > end_line ({end_line})"),
        });
    }
    let mut rest = expect_prefix(rest, "]", line_no)?;

    let mut sig_hash = None;
    let mut body_hash = None;
    let mut doc_hash = None;
    let mut match_kind = None;
    let mut quarantined = false;
    let mut seen_quarantined = false;
    let mut durability = None;
    let mut confidence = None;
    let mut signature = None;

    while !rest.is_empty() {
        if let Some(sig_text) = rest.strip_prefix(" :: ") {
            let decoded_sig = decode_line_text(sig_text, line_no)?;
            if is_blank_or_invisible(&decoded_sig) {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "symbol signature must not be blank or invisible".to_owned(),
                });
            }
            signature = Some(decoded_sig);
            break;
        }
        let after_space = expect_prefix(rest, " ", line_no)?;
        if let Some(v) = after_space.strip_prefix("sig=") {
            if sig_hash.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `sig=` attribute in symbol record".to_owned(),
                });
            }
            let (atom, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_hash_pin("symbol.sig_hash", &atom, line_no)?;
            sig_hash = Some(atom);
            rest = r;
        } else if let Some(v) = after_space.strip_prefix("body=") {
            if body_hash.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `body=` attribute in symbol record".to_owned(),
                });
            }
            let (atom, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_hash_pin("symbol.body_hash", &atom, line_no)?;
            body_hash = Some(atom);
            rest = r;
        } else if let Some(v) = after_space.strip_prefix("doc=") {
            if doc_hash.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `doc=` attribute in symbol record".to_owned(),
                });
            }
            let (atom, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_hash_pin("symbol.doc_hash", &atom, line_no)?;
            doc_hash = Some(atom);
            rest = r;
        } else if let Some(v) = after_space.strip_prefix("match=") {
            if match_kind.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `match=` attribute in symbol record".to_owned(),
                });
            }
            let (atom, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("symbol.match_kind", &atom, line_no)?;
            match_kind = Some(MatchKind::from_atom(atom));
            rest = r;
        } else if let Some(v) = after_space.strip_prefix("quarantined=") {
            if seen_quarantined {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `quarantined=` attribute in symbol record".to_owned(),
                });
            }
            seen_quarantined = true;
            let (q, r) = parse_bool_prefix(v, "quarantined", line_no)?;
            quarantined = q;
            rest = r;
        } else if let Some(v) = after_space.strip_prefix("dur=") {
            if durability.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `dur=` attribute in symbol record".to_owned(),
                });
            }
            let (tok, r) = decode_atom_prefix(v, line_no)?;
            durability = Some(Durability::parse(&tok).ok_or_else(|| DecodeError::Syntax {
                line: line_no,
                message: format!("unknown durability `{tok}`"),
            })?);
            rest = r;
        } else if let Some(v) = after_space.strip_prefix("conf=") {
            if confidence.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `conf=` attribute in symbol record".to_owned(),
                });
            }
            let (tok, r) = decode_atom_prefix(v, line_no)?;
            confidence = Some(Confidence::parse(&tok).ok_or_else(|| DecodeError::Syntax {
                line: line_no,
                message: format!("unknown confidence `{tok}`"),
            })?);
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected attribute in symbol record: `{after_space}`"),
            });
        }
    }

    let mut imports = Vec::new();
    if let Some(next) = cur.peek_line()
        && next.starts_with("@imports ")
    {
        let (imp_line_no, imp_hdr) = cur.next_line().unwrap();
        let count_str = expect_prefix(imp_hdr, "@imports ", imp_line_no)?;
        let (count, trailing) = parse_usize_prefix(count_str, "imports.count", imp_line_no)?;
        if !trailing.is_empty() {
            return Err(DecodeError::Syntax {
                line: imp_line_no,
                message: format!("unexpected trailing text in @imports: `{trailing}`"),
            });
        }
        if count == 0 {
            return Err(DecodeError::Syntax {
                line: imp_line_no,
                message: "@imports count must be >= 1".to_owned(),
            });
        }
        check_dec_limit("symbol.imports", count, MAX_IMPORTS_PER_SYMBOL)?;
        for _ in 0..count {
            let Some((ln, imp_line)) = cur.next_line() else {
                return Err(DecodeError::UnexpectedEof {
                    context: "reading @imports entries",
                });
            };
            let body = expect_prefix(imp_line, "  ", ln)?;
            let imp = decode_line_text(body, ln)?;
            if is_blank_or_invisible(&imp) {
                return Err(DecodeError::Syntax {
                    line: ln,
                    message: "symbol @imports entry must not be blank or invisible".to_owned(),
                });
            }
            imports.push(imp);
        }
    }

    let mut body_preview = None;
    if let Some(next) = cur.peek_line()
        && next.starts_with("@src ")
    {
        let (src_line_no, src_hdr) = cur.next_line().unwrap();
        let len_str = expect_prefix(src_hdr, "@src ", src_line_no)?;
        let (byte_len, trailing) = parse_usize_prefix(len_str, "src.bytes", src_line_no)?;
        if !trailing.is_empty() {
            return Err(DecodeError::Syntax {
                line: src_line_no,
                message: format!("unexpected trailing text in @src: `{trailing}`"),
            });
        }
        body_preview = Some(cur.take_verbatim_bytes(byte_len, src_line_no)?);
    }

    Ok(SymbolRecord {
        is_primary,
        file,
        symbol,
        kind,
        start_line,
        end_line,
        sig_hash,
        body_hash,
        doc_hash,
        match_kind,
        quarantined,
        durability,
        confidence,
        signature,
        imports,
        body_preview,
    })
}

fn parse_navigation(cur: &mut Cursor<'_>, opts: &LenientOptions) -> Result<NavFrame, DecodeError> {
    let Some((line_no, root_line)) = cur.next_line() else {
        return Err(DecodeError::UnexpectedEof {
            context: "reading navigation root",
        });
    };
    let rest = expect_prefix(root_line, "@ ", line_no)?;
    let (root, trailing) = decode_atom_prefix(rest, line_no)?;
    if is_blank_or_invisible(&root) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "nav.root must not be empty".to_owned(),
        });
    }
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in navigation root: `{trailing}`"),
        });
    }

    let mut groups = Vec::new();
    let mut seen_groups = std::collections::HashSet::new();
    let mut expanded_bytes = root.len();
    check_dec_limit("string.bytes", root.len(), MAX_STRING_BYTES)?;
    while let Some(next) = cur.peek_line() {
        if is_marker_line(next) {
            break;
        }
        if !next.starts_with("  ") || next.starts_with("    ") {
            let (ln, bad) = cur.next_line().unwrap();
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("expected 2-space indented edge group header, got `{bad}`"),
            });
        }
        check_dec_limit("nav.groups", groups.len() + 1, MAX_EDGE_GROUPS)?;
        let group = parse_edge_group(cur, &mut expanded_bytes, opts)?;
        if !seen_groups.insert((
            group.provenance,
            group.direction,
            group.kind.clone(),
            group.unit,
        )) {
            return Err(DecodeError::InconsistentTruncation {
                line: line_no,
                message: format!(
                    "duplicate EdgeGroup ({:?}, {:?}, `{}`, {:?})",
                    group.provenance, group.direction, group.kind, group.unit
                ),
            });
        }
        groups.push(group);
    }

    Ok(NavFrame { root, groups })
}

enum ParsedV03GroupCounts {
    Strict {
        total_peers: usize,
        expected_displayed: usize,
        expected_omitted: usize,
        unit: EdgeUnit,
        total_units: u64,
        expected_disp_units: u64,
    },
    Lenient {
        unit: EdgeUnit,
        declared_omitted: u64,
        declared_total_units: u64,
    },
}

fn parse_lenient_v03_group_tail(
    rest: &str,
    hdr_line_no: usize,
) -> Result<ParsedV03GroupCounts, DecodeError> {
    if rest.is_empty() {
        return Ok(ParsedV03GroupCounts::Lenient {
            unit: EdgeUnit::Sites,
            declared_omitted: 0,
            declared_total_units: 0,
        });
    }
    let rest = expect_prefix(rest, " ", hdr_line_no)?;
    if let Some(after_total) = rest.strip_prefix("total=") {
        let (_total_peers, r) = parse_u64_prefix(after_total, "total", hdr_line_no)?;
        let r = expect_prefix(r, " displayed=", hdr_line_no)?;
        let (_displayed, r) = parse_u64_prefix(r, "displayed", hdr_line_no)?;
        let r = expect_prefix(r, " omitted=", hdr_line_no)?;
        let (omitted, r) = parse_u64_prefix(r, "omitted", hdr_line_no)?;
        let r = expect_prefix(r, " ", hdr_line_no)?;
        let (unit_str, r) = parse_unit_name(r, hdr_line_no)?;
        let unit = EdgeUnit::parse(unit_str).ok_or_else(|| DecodeError::Syntax {
            line: hdr_line_no,
            message: format!("unknown edge unit `{unit_str}`"),
        })?;
        let r = expect_prefix(r, "=", hdr_line_no)?;
        let (total_u, r) = parse_u64_prefix(r, "total_units", hdr_line_no)?;
        let r = expect_prefix(r, "/", hdr_line_no)?;
        let (_disp_u, r) = parse_u64_prefix(r, "displayed_units", hdr_line_no)?;
        if !r.is_empty() {
            return Err(DecodeError::Syntax {
                line: hdr_line_no,
                message: format!("unexpected trailing text in edge group header: `{r}`"),
            });
        }
        return Ok(ParsedV03GroupCounts::Lenient {
            unit,
            declared_omitted: omitted,
            declared_total_units: total_u,
        });
    }
    if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        // Uncapped form with declared peer count; never pre-allocate or bound-check
        // the untrusted declared count here (actual parsed leaves are bounded below).
        let (_declared_peers, r) = parse_u64_prefix(rest, "peers", hdr_line_no)?;
        if r.is_empty() {
            return Ok(ParsedV03GroupCounts::Lenient {
                unit: EdgeUnit::Sites,
                declared_omitted: 0,
                declared_total_units: 0,
            });
        }
        let r = expect_prefix(r, " ", hdr_line_no)?;
        let (unit_str, r) = parse_unit_name(r, hdr_line_no)?;
        let unit = EdgeUnit::parse(unit_str).ok_or_else(|| DecodeError::Syntax {
            line: hdr_line_no,
            message: format!("unknown edge unit `{unit_str}`"),
        })?;
        if r.is_empty() {
            return Ok(ParsedV03GroupCounts::Lenient {
                unit,
                declared_omitted: 0,
                declared_total_units: 0,
            });
        }
        let r = expect_prefix(r, "=", hdr_line_no)?;
        let (_total_u, r) = parse_u64_prefix(r, "total_units", hdr_line_no)?;
        if !r.is_empty() {
            return Err(DecodeError::Syntax {
                line: hdr_line_no,
                message: format!("unexpected trailing text in edge group header: `{r}`"),
            });
        }
        return Ok(ParsedV03GroupCounts::Lenient {
            unit,
            declared_omitted: 0,
            declared_total_units: 0,
        });
    }
    if rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        // Omitted peer count, starting directly with a valid edge unit name (e.g. `sites` or `sites=3`).
        let (unit_str, r) = parse_unit_name(rest, hdr_line_no)?;
        let unit = EdgeUnit::parse(unit_str).ok_or_else(|| DecodeError::Syntax {
            line: hdr_line_no,
            message: format!("unknown edge unit `{unit_str}`"),
        })?;
        if r.is_empty() {
            return Ok(ParsedV03GroupCounts::Lenient {
                unit,
                declared_omitted: 0,
                declared_total_units: 0,
            });
        }
        let r = expect_prefix(r, "=", hdr_line_no)?;
        let (_total_u, r) = parse_u64_prefix(r, "total_units", hdr_line_no)?;
        if !r.is_empty() {
            return Err(DecodeError::Syntax {
                line: hdr_line_no,
                message: format!("unexpected trailing text in edge group header: `{r}`"),
            });
        }
        return Ok(ParsedV03GroupCounts::Lenient {
            unit,
            declared_omitted: 0,
            declared_total_units: 0,
        });
    }
    Err(DecodeError::InvalidNumber {
        line: hdr_line_no,
        field: "peers",
    })
}

fn parse_edge_group(
    cur: &mut Cursor<'_>,
    expanded_bytes: &mut usize,
    opts: &LenientOptions,
) -> Result<EdgeGroup, DecodeError> {
    let (hdr_line_no, hdr) = cur.next_line().unwrap();
    let rest = expect_prefix(hdr, "  ", hdr_line_no)?;
    let mut parts = rest.splitn(2, ' ');
    let prov_tok = parts.next().unwrap_or("");
    let rest = parts.next().ok_or_else(|| DecodeError::Syntax {
        line: hdr_line_no,
        message: "missing direction in edge group header".to_owned(),
    })?;
    let provenance = Provenance::parse(prov_tok).ok_or_else(|| DecodeError::Syntax {
        line: hdr_line_no,
        message: format!("unknown provenance `{prov_tok}`"),
    })?;

    let mut parts = rest.splitn(2, ' ');
    let dir_tok = parts.next().unwrap_or("");
    let rest = parts.next().ok_or_else(|| DecodeError::Syntax {
        line: hdr_line_no,
        message: "missing kind in edge group header".to_owned(),
    })?;
    let direction = Direction::parse_any(dir_tok).ok_or_else(|| DecodeError::Syntax {
        line: hdr_line_no,
        message: format!("unknown direction `{dir_tok}`"),
    })?;

    let (kind, rest) = decode_atom_prefix(rest, hdr_line_no)?;
    if is_blank_or_invisible(&kind) {
        return Err(DecodeError::Syntax {
            line: hdr_line_no,
            message: "group.kind must not be empty".to_owned(),
        });
    }

    let parsed_counts = if opts.normalize_v03_group_counts {
        parse_lenient_v03_group_tail(rest, hdr_line_no)?
    } else {
        let rest = expect_prefix(rest, " ", hdr_line_no)?;
        let (
            total_peers,
            expected_displayed,
            expected_omitted,
            unit,
            total_units,
            expected_disp_units,
        ) = if let Some(after_total) = rest.strip_prefix("total=") {
            let (total_peers, r) = parse_usize_prefix(after_total, "total", hdr_line_no)?;
            let r = expect_prefix(r, " displayed=", hdr_line_no)?;
            let (displayed, r) = parse_usize_prefix(r, "displayed", hdr_line_no)?;
            check_dec_limit("group.entries", displayed, MAX_EDGES_PER_GROUP)?;
            let r = expect_prefix(r, " omitted=", hdr_line_no)?;
            let (omitted, r) = parse_usize_prefix(r, "omitted", hdr_line_no)?;
            let r = expect_prefix(r, " ", hdr_line_no)?;
            let (unit_str, r) = parse_unit_name(r, hdr_line_no)?;
            let unit = EdgeUnit::parse(unit_str).ok_or_else(|| DecodeError::Syntax {
                line: hdr_line_no,
                message: format!("unknown edge unit `{unit_str}`"),
            })?;
            let r = expect_prefix(r, "=", hdr_line_no)?;
            let (total_u, r) = parse_u64_prefix(r, "total_units", hdr_line_no)?;
            let r = expect_prefix(r, "/", hdr_line_no)?;
            let (disp_u, r) = parse_u64_prefix(r, "displayed_units", hdr_line_no)?;
            if !r.is_empty() {
                return Err(DecodeError::Syntax {
                    line: hdr_line_no,
                    message: format!("unexpected trailing text in edge group header: `{r}`"),
                });
            }
            if total_peers < displayed || total_peers - displayed != omitted {
                return Err(DecodeError::InconsistentTruncation {
                    line: hdr_line_no,
                    message: format!(
                        "total={total_peers}, displayed={displayed}, omitted={omitted}"
                    ),
                });
            }
            if omitted == 0 {
                if total_u != disp_u {
                    return Err(DecodeError::InconsistentTruncation {
                        line: hdr_line_no,
                        message: format!(
                            "uncapped group has total_units={total_u} != displayed_units={disp_u}"
                        ),
                    });
                }
            } else {
                let min_total_u = disp_u.checked_add(omitted as u64).ok_or_else(|| {
                    DecodeError::InconsistentTruncation {
                        line: hdr_line_no,
                        message: "minimum total_units overflowed u64".to_owned(),
                    }
                })?;
                if total_u < min_total_u {
                    return Err(DecodeError::InconsistentTruncation {
                        line: hdr_line_no,
                        message: format!(
                            "total_units={total_u} < displayed_units={disp_u} + omitted={omitted}"
                        ),
                    });
                }
            }
            (total_peers, displayed, omitted, unit, total_u, disp_u)
        } else {
            let (total_peers, r) = parse_usize_prefix(rest, "peers", hdr_line_no)?;
            check_dec_limit("group.entries", total_peers, MAX_EDGES_PER_GROUP)?;
            let r = expect_prefix(r, " ", hdr_line_no)?;
            let (unit_str, r) = parse_unit_name(r, hdr_line_no)?;
            let unit = EdgeUnit::parse(unit_str).ok_or_else(|| DecodeError::Syntax {
                line: hdr_line_no,
                message: format!("unknown edge unit `{unit_str}`"),
            })?;
            let r = expect_prefix(r, "=", hdr_line_no)?;
            let (total_u, r) = parse_u64_prefix(r, "total_units", hdr_line_no)?;
            if !r.is_empty() {
                return Err(DecodeError::Syntax {
                    line: hdr_line_no,
                    message: format!("unexpected trailing text in edge group header: `{r}`"),
                });
            }
            (total_peers, total_peers, 0, unit, total_u, total_u)
        };
        ParsedV03GroupCounts::Strict {
            total_peers,
            expected_displayed,
            expected_omitted,
            unit,
            total_units,
            expected_disp_units,
        }
    };

    // Parse 4-space and 6-space leaf/scope lines belonging to this group.
    let mut entries = Vec::new();
    let mut seen_targets = std::collections::HashSet::new();
    let mut current_parent: Option<String> = None;

    while let Some(next) = cur.peek_line() {
        if next.starts_with("      ") {
            let (ln, line) = cur.next_line().unwrap();
            let Some(parent) = &current_parent else {
                return Err(DecodeError::Syntax {
                    line: ln,
                    message: "6-space indented leaf without preceding 4-space file scope"
                        .to_owned(),
                });
            };
            check_dec_limit("group.entries", entries.len() + 1, MAX_EDGES_PER_GROUP)?;
            let (member, count, cpg_role, taint) = parse_leaf(&line[6..], ln)?;
            let target_len = parent.len().saturating_add(1).saturating_add(member.len());
            check_dec_limit("string.bytes", target_len, MAX_STRING_BYTES)?;
            *expanded_bytes = expanded_bytes.saturating_add(target_len);
            check_dec_limit("frame.bytes", *expanded_bytes, MAX_FRAME_BYTES)?;
            let target = format!("{parent}:{member}");
            if !seen_targets.insert(target.clone()) {
                return Err(DecodeError::InconsistentTruncation {
                    line: ln,
                    message: format!("duplicate NavEdge target `{target}` in EdgeGroup"),
                });
            }
            entries.push(NavEdge {
                target,
                count,
                cpg_role,
                taint,
            });
        } else if next.starts_with("    ") {
            let (ln, line) = cur.next_line().unwrap();
            let has_children = cur.peek_line().is_some_and(|l| l.starts_with("      "));
            if has_children {
                let (parent, trailing) = decode_atom_prefix(&line[4..], ln)?;
                if is_blank_or_invisible(&parent) {
                    return Err(DecodeError::Syntax {
                        line: ln,
                        message: "navigation file scope must not be empty".to_owned(),
                    });
                }
                if !trailing.is_empty() {
                    return Err(DecodeError::Syntax {
                        line: ln,
                        message: format!(
                            "unexpected trailing text on file scope line: `{trailing}`"
                        ),
                    });
                }
                check_dec_limit("string.bytes", parent.len(), MAX_STRING_BYTES)?;
                current_parent = Some(parent);
            } else {
                current_parent = None;
                check_dec_limit("group.entries", entries.len() + 1, MAX_EDGES_PER_GROUP)?;
                let (target, count, cpg_role, taint) = parse_leaf(&line[4..], ln)?;
                check_dec_limit("string.bytes", target.len(), MAX_STRING_BYTES)?;
                *expanded_bytes = expanded_bytes.saturating_add(target.len());
                check_dec_limit("frame.bytes", *expanded_bytes, MAX_FRAME_BYTES)?;
                if !seen_targets.insert(target.clone()) {
                    return Err(DecodeError::InconsistentTruncation {
                        line: ln,
                        message: format!("duplicate NavEdge target `{target}` in EdgeGroup"),
                    });
                }
                entries.push(NavEdge {
                    target,
                    count,
                    cpg_role,
                    taint,
                });
            }
        } else {
            break;
        }
    }

    let actual_disp_units = entries
        .iter()
        .try_fold(0u64, |acc, e| acc.checked_add(u64::from(e.count)))
        .ok_or_else(|| DecodeError::InconsistentTruncation {
            line: hdr_line_no,
            message: "displayed_units overflowed u64".to_owned(),
        })?;

    let (unit, total_peers, total_units) = match parsed_counts {
        ParsedV03GroupCounts::Strict {
            total_peers,
            expected_displayed,
            expected_omitted,
            unit,
            total_units,
            expected_disp_units,
        } => {
            if entries.len() != expected_displayed {
                return Err(DecodeError::InconsistentTruncation {
                    line: hdr_line_no,
                    message: format!(
                        "header declared displayed={expected_displayed} (omitted={expected_omitted}) but {} entries were present",
                        entries.len()
                    ),
                });
            }
            if actual_disp_units != expected_disp_units {
                return Err(DecodeError::InconsistentTruncation {
                    line: hdr_line_no,
                    message: format!(
                        "header declared displayed_units={expected_disp_units} but entries sum to {actual_disp_units}"
                    ),
                });
            }
            (unit, total_peers, total_units)
        }
        ParsedV03GroupCounts::Lenient {
            unit,
            declared_omitted,
            declared_total_units,
        } => {
            let actual_peers = entries.len();
            if declared_omitted == 0 {
                (unit, actual_peers, actual_disp_units)
            } else if let Ok(omitted_usize) = usize::try_from(declared_omitted)
                && let Some(norm_total_peers) = actual_peers.checked_add(omitted_usize)
                && let Some(min_total_units) = actual_disp_units.checked_add(declared_omitted)
            {
                (
                    unit,
                    norm_total_peers,
                    declared_total_units.max(min_total_units),
                )
            } else {
                // Adversarial overflow in declared_omitted: fall back to actual parsed counts.
                (unit, actual_peers, actual_disp_units)
            }
        }
    };

    Ok(EdgeGroup {
        provenance,
        direction,
        kind,
        unit,
        total_peers,
        total_units,
        entries,
    })
}

fn parse_unit_name(input: &str, line: usize) -> Result<(&str, &str), DecodeError> {
    let end = input.bytes().take_while(u8::is_ascii_alphabetic).count();
    if end == 0 {
        return Err(DecodeError::Syntax {
            line,
            message: "expected edge unit name".to_owned(),
        });
    }
    Ok((&input[..end], &input[end..]))
}

type ParsedLeaf = (String, u32, Option<CpgRole>, Vec<String>);

fn parse_leaf(input: &str, line: usize) -> Result<ParsedLeaf, DecodeError> {
    let (name, mut rest) = decode_atom_prefix(input, line)?;
    if is_blank_or_invisible(&name) {
        return Err(DecodeError::Syntax {
            line,
            message: "edge.target must not be empty".to_owned(),
        });
    }
    let mut count = 1u32;
    let mut cpg_role = None;
    let mut taint = Vec::new();

    if let Some(after_x) = rest.strip_prefix(" x") {
        let (c, r) = parse_u32_prefix(after_x, "multiplicity", line)?;
        if c < 2 {
            return Err(DecodeError::Syntax {
                line,
                message: format!("explicit multiplicity x{c} must be >= 2"),
            });
        }
        count = c;
        rest = r;
    }

    let mut seen_taint = false;
    while !rest.is_empty() {
        let after_sp = expect_prefix(rest, " ", line)?;
        if let Some(v) = after_sp.strip_prefix("role=") {
            if cpg_role.is_some() {
                return Err(DecodeError::Syntax {
                    line,
                    message: "duplicate `role=` attribute on leaf line".to_owned(),
                });
            }
            let (tok, r) = decode_atom_prefix(v, line)?;
            cpg_role = Some(CpgRole::parse(&tok).ok_or_else(|| DecodeError::Syntax {
                line,
                message: format!("unknown CPG role `{tok}`"),
            })?);
            rest = r;
        } else if let Some(v) = after_sp.strip_prefix("taint=") {
            if seen_taint {
                return Err(DecodeError::Syntax {
                    line,
                    message: "duplicate `taint=` attribute on leaf line".to_owned(),
                });
            }
            seen_taint = true;
            let (labels, r) = parse_taint_list(v, line)?;
            taint = labels;
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line,
                message: format!("unexpected trailing text on leaf line: `{rest}`"),
            });
        }
    }

    Ok((name, count, cpg_role, taint))
}
