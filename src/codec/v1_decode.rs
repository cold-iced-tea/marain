//! Marain-1 (v1.0, A6 "sigil rings") strict text frame decoder.
//!
//! No alias layer: accepts only canonical Marain-1 (`@1.0`) constructs and
//! rejects v0.3 keywords/markers inside `@1.0` frames.

use std::collections::{HashMap, HashSet};

use crate::atom::{
    decode_atom_prefix_excluding_lead, decode_file_atom_prefix_excluding_lead, decode_line_text,
    decode_quoted_prefix, is_blank_or_invisible,
};
use crate::error::DecodeError;
use crate::limits::{
    MAX_ASPECT_COMPACT_BYTES, MAX_ASPECT_MOTIFS, MAX_ASPECT_SIGILS, MAX_ASPECT_TAINT,
    MAX_ATTENTION_CUES, MAX_EDGE_GROUPS, MAX_EDGES_PER_GROUP, MAX_EGO_EDGES, MAX_EGO_HOPS,
    MAX_EGO_NODES, MAX_FRAME_BYTES, MAX_IMPORTS_PER_SYMBOL, MAX_INV_CLAIMS, MAX_MARKERS,
    MAX_SLICE_ENTRIES, MAX_STRAIN_WINDOW, MAX_STRING_BYTES, MAX_SYMBOLS, MAX_TREMOR_FIELD_BYTES,
};
use crate::model::{
    AspectDigest, AttentionCue, Confidence, CpgRole, CutoverState, Direction, Durability,
    EdgeGroup, EdgeUnit, EditFrame, EgoEdge, EgoMap, EgoNode, FederatedId, FederatedSlice, Foil,
    Frame, FrameBody, Header, Hearsay, Illocution, LoopSignal, MARAIN1_VERSION, Marker, MatchKind,
    NavEdge, NavFrame, Provenance, SliceEntry, StagedCutover, Strain, StrainTrend, SymbolRecord,
    SymbolicError, Tally, TallyKind, Tremor, TremorKind, is_valid_loop_action,
    is_valid_symbolic_error_code, is_valid_tally_digest,
};

use super::decode::{
    Cursor, LenientOptions, expect_prefix, parse_bool_prefix, parse_nonneg_f64_prefix,
    parse_u8_prefix, parse_u32_prefix, parse_u64_prefix, parse_unit_f64_prefix, parse_usize_prefix,
    require_decoded_hash_pin, require_decoded_pin,
};
use super::orth::{MatchSink, canonical_text_frame_bytes, contains_raw_line_break};
use super::v1_encode::{
    LEAD_ABS_KIND, LEAD_NODE_ID, LEAD_TOP_FILE, LEAD_V1_BASE, encode_v1_unchecked,
};
use super::validate::{
    check_frame_strings, validate_canonical_aspect_digest, validate_ego_reachability,
};
use super::{check_dec_limit, invalid_hash_pin_message};

/// Tracks exact byte substitutions made by Marain-1 lenient normalizations so the
/// canonicality check still verifies every other byte of the frame verbatim.
struct LenientEdits {
    base_ptr: usize,
    base_len: usize,
    edits: Vec<(usize, usize, &'static str)>,
}

impl LenientEdits {
    fn new(input: &str) -> Self {
        Self {
            base_ptr: input.as_ptr() as usize,
            base_len: input.len(),
            edits: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.edits.is_empty()
    }

    fn record(&mut self, slice: &str, replacement: &'static str) {
        let start = slice.as_ptr() as usize - self.base_ptr;
        let end = start + slice.len();
        debug_assert!(end <= self.base_len);
        self.edits.push((start, end, replacement));
    }

    fn apply(&self, input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut cursor = 0usize;
        for &(start, end, replacement) in &self.edits {
            debug_assert!(start >= cursor && end <= input.len());
            out.push_str(&input[cursor..start]);
            out.push_str(replacement);
            cursor = end;
        }
        out.push_str(&input[cursor..]);
        out
    }
}

#[inline]
fn decode_v1_atom_prefix(input: &str, line: usize) -> Result<(String, &str), DecodeError> {
    decode_atom_prefix_excluding_lead(input, line, LEAD_V1_BASE)
}

#[inline]
fn decode_v1_file_atom_prefix(input: &str, line: usize) -> Result<(String, &str), DecodeError> {
    decode_file_atom_prefix_excluding_lead(input, line, LEAD_V1_BASE)
}

fn parse_taint_list_v1(input: &str, line: usize) -> Result<(Vec<String>, &str), DecodeError> {
    let mut rest = expect_prefix(input, "[", line)?;
    let mut labels = Vec::new();
    let mut seen = HashSet::new();
    if let Some(after_close) = rest.strip_prefix(']') {
        return Ok((labels, after_close));
    }
    loop {
        check_dec_limit("taint", labels.len() + 1, crate::limits::MAX_TAINT_LABELS)?;
        let (lbl, r) = decode_v1_atom_prefix(rest, line)?;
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

fn is_v1_marker_line(line: &str) -> bool {
    line.starts_with("- ")
        || line.starts_with("| ")
        || line.starts_with("_ ")
        || line.starts_with('@')
            && (line.starts_with("@quarantined ")
                || line.starts_with("@stale ")
                || line.starts_with("@suspended ")
                || line.starts_with("@tremor ")
                || line.starts_with("@foil "))
        || line.starts_with('#')
        || line.starts_with("> ")
}

fn parse_v1_dur_prefix(input: &str) -> Option<(Durability, &str)> {
    if let Some(r) = input.strip_prefix("^volatile") {
        Some((Durability::Volatile, r))
    } else if let Some(r) = input.strip_prefix("^normal") {
        Some((Durability::Normal, r))
    } else if let Some(r) = input.strip_prefix("^durable") {
        Some((Durability::Durable, r))
    } else {
        None
    }
}

fn parse_v1_conf_prefix(input: &str) -> Option<(Confidence, &str)> {
    let mut chars = input.chars();
    let c = chars.next()?;
    let conf = match c {
        '=' => Confidence::Exact,
        '~' => Confidence::Heuristic,
        '+' => Confidence::Dynamic,
        '*' => Confidence::Unknown,
        _ => return None,
    };
    Some((conf, chars.as_str()))
}

/// Parses a Marain-1 confidence sigil, additionally accepting `<heur` / `<exact` lexical
/// provenance aliases when `opts.allow_v1_provenance_aliases` is enabled.
/// Returns `(conf, rest, matched_alias_len)` where `matched_alias_len` is `Some(len)`
/// only when a lenient lexical alias was matched.
fn parse_v1_conf_prefix_opt<'a>(
    input: &'a str,
    opts: &LenientOptions,
) -> Option<(Confidence, &'a str, Option<usize>)> {
    if opts.allow_v1_provenance_aliases {
        if let Some(r) = input.strip_prefix("<heur")
            && (r.is_empty() || r.starts_with(' '))
        {
            return Some((Confidence::Heuristic, r, Some(5)));
        }
        if let Some(r) = input.strip_prefix("<exact")
            && (r.is_empty() || r.starts_with(' '))
        {
            return Some((Confidence::Exact, r, Some(6)));
        }
    }
    parse_v1_conf_prefix(input).map(|(c, r)| (c, r, None))
}

fn parse_v1_role_prefix(input: &str) -> Option<(CpgRole, &str)> {
    for (kw, role) in [
        ("source", CpgRole::Source),
        ("transform", CpgRole::Transform),
        ("guard", CpgRole::Guard),
        ("sink", CpgRole::Sink),
    ] {
        if let Some(r) = input.strip_prefix(kw)
            && (r.is_empty() || r.starts_with(' '))
        {
            return Some((role, r));
        }
    }
    None
}

fn parse_v1_nav_arrow<'a>(
    input: &'a str,
    line: usize,
    opts: &LenientOptions,
    edits: &mut LenientEdits,
) -> Result<(Provenance, Direction, &'a str), DecodeError> {
    if opts.allow_v1_provenance_aliases {
        if let Some(r) = input.strip_prefix("<heur")
            && (r.is_empty() || r.starts_with(' '))
        {
            edits.record(&input[..5], "<~");
            return Ok((Provenance::StaticHeuristic, Direction::In, r));
        }
        if let Some(r) = input.strip_prefix("<exact")
            && (r.is_empty() || r.starts_with(' '))
        {
            edits.record(&input[..6], "<=");
            return Ok((Provenance::StaticExact, Direction::In, r));
        }
    }
    for (tok, prov, dir) in [
        ("<=", Provenance::StaticExact, Direction::In),
        ("<~", Provenance::StaticHeuristic, Direction::In),
        ("<+", Provenance::Dynamic, Direction::In),
        ("<*", Provenance::Unknown, Direction::In),
        ("=>", Provenance::StaticExact, Direction::Out),
        ("~>", Provenance::StaticHeuristic, Direction::Out),
        ("+>", Provenance::Dynamic, Direction::Out),
        ("*>", Provenance::Unknown, Direction::Out),
    ] {
        if let Some(r) = input.strip_prefix(tok) {
            return Ok((prov, dir, r));
        }
    }
    Err(DecodeError::Syntax {
        line,
        message: format!("expected Marain-1 navigation arrow in `{input}`"),
    })
}

fn parse_v1_ego_arrow<'a>(
    input: &'a str,
    line: usize,
    opts: &LenientOptions,
    edits: &mut LenientEdits,
) -> Result<(Provenance, &'a str), DecodeError> {
    if opts.allow_v1_provenance_aliases {
        if let Some(r) = input.strip_prefix("<heur")
            && (r.is_empty() || r.starts_with(' '))
        {
            edits.record(&input[..5], "~>");
            return Ok((Provenance::StaticHeuristic, r));
        }
        if let Some(r) = input.strip_prefix("<exact")
            && (r.is_empty() || r.starts_with(' '))
        {
            edits.record(&input[..6], "=>");
            return Ok((Provenance::StaticExact, r));
        }
    }
    for (tok, prov) in [
        ("=>", Provenance::StaticExact),
        ("~>", Provenance::StaticHeuristic),
        ("+>", Provenance::Dynamic),
        ("*>", Provenance::Unknown),
    ] {
        if let Some(r) = input.strip_prefix(tok) {
            return Ok((prov, r));
        }
    }
    Err(DecodeError::Syntax {
        line,
        message: format!("expected Marain-1 ego edge arrow in `{input}`"),
    })
}

fn parse_atom_list_v1<'a>(
    input: &'a str,
    field: &'static str,
    max: usize,
    line: usize,
) -> Result<(Vec<String>, &'a str), DecodeError> {
    let mut rest = expect_prefix(input, "[", line)?;
    let mut items = Vec::new();
    if let Some(after_close) = rest.strip_prefix(']') {
        return Ok((items, after_close));
    }
    loop {
        check_dec_limit(field, items.len() + 1, max)?;
        let (item, r) = decode_v1_atom_prefix(rest, line)?;
        items.push(item);
        if let Some(after_comma) = r.strip_prefix(',') {
            rest = after_comma;
        } else if let Some(after_close) = r.strip_prefix(']') {
            return Ok((items, after_close));
        } else {
            return Err(DecodeError::Syntax {
                line,
                message: format!("expected `,` or `]` in `{field}` list"),
            });
        }
    }
}

pub(super) fn decode_v1_frame(
    cur: &mut Cursor<'_>,
    input: &str,
    check_canonical_len: bool,
    opts: &LenientOptions,
) -> Result<Frame, DecodeError> {
    let mut edits = LenientEdits::new(input);
    let (line_no, header_line) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
        context: "reading Marain-1 header",
    })?;
    let header = parse_v1_header(header_line, line_no)?;

    let body = if let Some(first) = cur.peek_line() {
        if is_v1_marker_line(first) {
            FrameBody::Empty
        } else if first.starts_with("@not_found ") {
            let (ln, line) = cur.next_line().unwrap();
            parse_v1_not_found(line, ln)?
        } else if first.starts_with("@edit ") {
            FrameBody::Edit(parse_v1_edit(cur)?)
        } else if first.starts_with("@cutover ") {
            let (ln, line) = cur.next_line().unwrap();
            FrameBody::Cutover(parse_v1_cutover(line, ln)?)
        } else if first.starts_with("@ego ") {
            FrameBody::EgoMap(parse_v1_ego_map(cur, opts, &mut edits)?)
        } else if first.starts_with("@slice ") {
            FrameBody::Slice(parse_v1_slice(cur, opts, &mut edits)?)
        } else if first.starts_with("@err ") {
            let (ln, line) = cur.next_line().unwrap();
            FrameBody::Error(parse_v1_error(line, ln)?)
        } else if first.starts_with("@aspect ") {
            let (ln, line) = cur.next_line().unwrap();
            FrameBody::Aspect(parse_v1_aspect(line, ln)?)
        } else if first.starts_with("@strain ") {
            let (ln, line) = cur.next_line().unwrap();
            FrameBody::Strain(parse_v1_strain(line, ln)?)
        } else if first.starts_with("@ ") {
            FrameBody::Navigation(parse_v1_navigation(cur, opts, &mut edits)?)
        } else {
            let mut symbols = Vec::new();
            while let Some(next) = cur.peek_line() {
                if is_v1_marker_line(next) {
                    break;
                }
                check_dec_limit("symbols", symbols.len() + 1, MAX_SYMBOLS)?;
                symbols.push(parse_v1_symbol(cur, opts, &mut edits)?);
            }
            FrameBody::Symbols(symbols)
        }
    } else {
        FrameBody::Empty
    };

    let mut seen_tally_ids: HashSet<String> = HashSet::new();
    let mut seen_foil_ids: HashSet<String> = HashSet::new();
    let mut markers = Vec::new();
    while let Some((ln, line)) = cur.next_line() {
        check_dec_limit("markers", markers.len() + 1, MAX_MARKERS)?;
        let marker = parse_v1_marker(line, ln)?;
        match &marker {
            Marker::Tally(t) if !seen_tally_ids.insert(t.tally_id.clone()) => {
                return Err(DecodeError::Syntax {
                    line: ln,
                    message: format!("duplicate tally id `{}` in frame markers", t.tally_id),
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
    if cur.last_had_newline() {
        return Err(DecodeError::Syntax {
            line: cur.line_no(),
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

    // Strict canonicality: Marain-1 decode() accepts only canonical byte-for-byte encodings.
    // Under lenient mode, only the exact substitutions recorded in `edits` may differ.
    let normalized_buf;
    let expected_bytes = if edits.is_empty() {
        input.as_bytes()
    } else {
        normalized_buf = edits.apply(input);
        normalized_buf.as_bytes()
    };
    let mut matcher = MatchSink {
        expected: expected_bytes,
        pos: 0,
        matched: true,
    };
    encode_v1_unchecked(&mut matcher, &frame);
    if !matcher.matched || matcher.pos != expected_bytes.len() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "non-canonical Marain-1 encoding".to_owned(),
        });
    }
    Ok(frame)
}

fn parse_v1_header(line: &str, line_no: usize) -> Result<Header, DecodeError> {
    let rest = expect_prefix(line, "@1.0 ", line_no)?;
    let (task, mut rest) = decode_atom_prefix_excluding_lead(rest, line_no, LEAD_V1_BASE)?;
    if is_blank_or_invisible(&task) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "header.task must not be empty".to_owned(),
        });
    }

    let mut illocution = None;
    let mut wager = None;
    let mut durability = None;
    let mut quarantined = Some(0u64);
    let mut loop_signal = LoopSignal::new("ok", 1);
    let mut updated = 0u64;
    let mut inv = Vec::new();

    // Canonical order: [stance] [wager] [dur] [quarantined=] [loop=] [updated=] [inv=]
    if let Some(after) = rest.strip_prefix(" !")
        && (after.is_empty() || after.starts_with(' '))
    {
        illocution = Some(Illocution::Assert);
        rest = after;
    } else if let Some(after) = rest.strip_prefix(" ?")
        && (after.is_empty() || after.starts_with(' '))
    {
        illocution = Some(Illocution::Petition);
        rest = after;
    }

    if let Some(after_sp) = rest.strip_prefix(' ')
        && after_sp.as_bytes().first().is_some_and(u8::is_ascii_digit)
    {
        let (val, r) = parse_unit_f64_prefix(after_sp, "header.wager", line_no)?;
        wager = Some(val);
        rest = r;
    }

    if let Some(after_sp) = rest.strip_prefix(' ')
        && let Some((dur, r)) = parse_v1_dur_prefix(after_sp)
        && (r.is_empty() || r.starts_with(' '))
    {
        durability = Some(dur);
        rest = r;
    }

    if let Some(v) = rest.strip_prefix(" quarantined=") {
        if let Some(r) = v.strip_prefix('*')
            && (r.is_empty() || r.starts_with(' '))
        {
            quarantined = None;
            rest = r;
        } else {
            let (n, r) = parse_u64_prefix(v, "quarantined", line_no)?;
            quarantined = Some(n);
            rest = r;
        }
    }

    if let Some(v) = rest.strip_prefix(" loop=") {
        let (action, r) = decode_v1_atom_prefix(v, line_no)?;
        if !is_valid_loop_action(&action) {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!(
                    "invalid loop_signal.action `{action}` (expected ok, warn, halt, or stop)"
                ),
            });
        }
        let r = expect_prefix(r, "(", line_no)?;
        let (hit_count, r) = parse_u64_prefix(r, "loop.hit_count", line_no)?;
        let r = expect_prefix(r, ")", line_no)?;
        loop_signal = LoopSignal { action, hit_count };
        rest = r;
    }

    if let Some(v) = rest.strip_prefix(" updated=") {
        let (u, r) = parse_u64_prefix(v, "updated", line_no)?;
        updated = u;
        rest = r;
    }

    if let Some(v) = rest.strip_prefix(" inv=") {
        let mut r = expect_prefix(v, "[", line_no)?;
        let mut seen_inv = HashSet::new();
        if let Some(after_close) = r.strip_prefix(']') {
            rest = after_close;
        } else {
            loop {
                check_dec_limit("header.inv", inv.len() + 1, MAX_INV_CLAIMS)?;
                let (claim, next_r) = decode_v1_atom_prefix(r, line_no)?;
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
                if let Some(after_comma) = next_r.strip_prefix(',') {
                    r = after_comma;
                } else if let Some(after_close) = next_r.strip_prefix(']') {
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
    }

    if !rest.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in Marain-1 header: `{rest}`"),
        });
    }

    Ok(Header {
        version: Some(MARAIN1_VERSION.to_owned()),
        task,
        updated,
        inv,
        quarantined,
        loop_signal,
        illocution,
        durability,
        wager,
    })
}

fn parse_v1_symbol(
    cur: &mut Cursor<'_>,
    opts: &LenientOptions,
    edits: &mut LenientEdits,
) -> Result<SymbolRecord, DecodeError> {
    let (line_no, line) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
        context: "reading Marain-1 symbol record",
    })?;
    let (is_primary, rest) = if let Some(r) = line.strip_prefix("@sym ") {
        (true, r)
    } else {
        (false, line)
    };
    let (file, rest) = decode_file_atom_prefix_excluding_lead(rest, line_no, LEAD_TOP_FILE)?;
    if is_blank_or_invisible(&file) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "symbol `file` must not be empty".to_owned(),
        });
    }
    let (symbol, rest) = if let Some(after_colon) = rest.strip_prefix(':') {
        let (sym, r) = decode_v1_atom_prefix(after_colon, line_no)?;
        require_decoded_pin("symbol.symbol", &sym, line_no)?;
        (Some(sym), r)
    } else {
        (None, rest)
    };
    let rest = expect_prefix(rest, " [", line_no)?;
    let (kind, rest) = decode_v1_atom_prefix(rest, line_no)?;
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
    let mut durability = None;
    let mut confidence = None;
    let mut signature = None;

    if let Some(v) = rest.strip_prefix(" sig=") {
        let (atom, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_hash_pin("symbol.sig_hash", &atom, line_no)?;
        sig_hash = Some(atom);
        rest = r;
    }
    if let Some(v) = rest.strip_prefix(" body=") {
        let (atom, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_hash_pin("symbol.body_hash", &atom, line_no)?;
        body_hash = Some(atom);
        rest = r;
    }
    if let Some(v) = rest.strip_prefix(" doc=") {
        let (atom, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_hash_pin("symbol.doc_hash", &atom, line_no)?;
        doc_hash = Some(atom);
        rest = r;
    }
    if let Some(v) = rest.strip_prefix(" match=") {
        let (atom, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_pin("symbol.match_kind", &atom, line_no)?;
        match_kind = Some(MatchKind::from_atom(atom));
        rest = r;
    }
    if let Some(r) = rest.strip_prefix(" quarantined")
        && (r.is_empty() || r.starts_with(' '))
    {
        quarantined = true;
        rest = r;
    }
    if let Some(after_sp) = rest.strip_prefix(' ')
        && let Some((dur, r)) = parse_v1_dur_prefix(after_sp)
        && (r.is_empty() || r.starts_with(' '))
    {
        durability = Some(dur);
        rest = r;
    }
    if let Some(after_sp) = rest.strip_prefix(' ')
        && let Some((conf, r, alias_len)) = parse_v1_conf_prefix_opt(after_sp, opts)
        && (r.is_empty() || r.starts_with(' '))
    {
        if let Some(len) = alias_len {
            let repl = match conf {
                Confidence::Heuristic => "~",
                Confidence::Exact => "=",
                _ => unreachable!(),
            };
            edits.record(&after_sp[..len], repl);
        }
        confidence = Some(conf);
        rest = r;
    }
    if let Some(sig_text) = rest.strip_prefix(" :: ") {
        let decoded_sig = decode_line_text(sig_text, line_no)?;
        if is_blank_or_invisible(&decoded_sig) {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: "symbol signature must not be blank or invisible".to_owned(),
            });
        }
        signature = Some(decoded_sig);
        rest = "";
    }
    if !rest.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in Marain-1 symbol record: `{rest}`"),
        });
    }

    let mut imports = Vec::new();
    if let Some(next) = cur.peek_line()
        && next == "@imports"
    {
        cur.next_line();
        while let Some(imp_line) = cur.peek_line() {
            if !imp_line.starts_with("  ") {
                break;
            }
            let (imp_ln, line) = cur.next_line().unwrap();
            check_dec_limit("symbol.imports", imports.len() + 1, MAX_IMPORTS_PER_SYMBOL)?;
            let text = decode_line_text(&line[2..], imp_ln)?;
            if is_blank_or_invisible(&text) {
                return Err(DecodeError::Syntax {
                    line: imp_ln,
                    message: "symbol import line must not be blank or invisible".to_owned(),
                });
            }
            imports.push(text);
        }
        if imports.is_empty() {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: "empty @imports block (omit @imports when no imports exist)".to_owned(),
            });
        }
    }

    let mut body_preview = None;
    if let Some(next) = cur.peek_line()
        && next.starts_with("@src ")
    {
        let (src_ln, src_hdr) = cur.next_line().unwrap();
        let rest = expect_prefix(src_hdr, "@src ", src_ln)?;
        let (byte_len, trailing) = parse_usize_prefix(rest, "@src.len", src_ln)?;
        if !trailing.is_empty() {
            return Err(DecodeError::Syntax {
                line: src_ln,
                message: format!("unexpected trailing text in @src header: `{trailing}`"),
            });
        }
        let verbatim = cur.take_verbatim_bytes(byte_len, src_ln)?;
        body_preview = Some(verbatim);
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

fn parse_v1_navigation(
    cur: &mut Cursor<'_>,
    opts: &LenientOptions,
    edits: &mut LenientEdits,
) -> Result<NavFrame, DecodeError> {
    let (line_no, line) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
        context: "reading Marain-1 navigation root",
    })?;
    let rest = expect_prefix(line, "@ ", line_no)?;
    let (root, trailing) = decode_atom_prefix_excluding_lead(rest, line_no, LEAD_V1_BASE)?;
    if is_blank_or_invisible(&root) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "navigation root must not be empty".to_owned(),
        });
    }
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in navigation root: `{trailing}`"),
        });
    }

    let mut groups = Vec::new();
    let mut seen_groups = HashSet::new();
    while let Some(next) = cur.peek_line() {
        if !next.starts_with("  ") || next.starts_with("    ") {
            break;
        }
        check_dec_limit("nav.groups", groups.len() + 1, MAX_EDGE_GROUPS)?;
        let group = parse_v1_edge_group(cur, opts, edits)?;
        if !seen_groups.insert((
            group.provenance,
            group.direction,
            group.kind.clone(),
            group.unit,
        )) {
            return Err(DecodeError::InconsistentTruncation {
                line: cur.line_no(),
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

fn parse_v1_unit_name(input: &str, line: usize) -> Result<(EdgeUnit, &str), DecodeError> {
    for (kw, unit) in [
        ("sites", EdgeUnit::Sites),
        ("hits", EdgeUnit::RuntimeHits),
        ("cocommits", EdgeUnit::CoCommits),
    ] {
        if let Some(r) = input.strip_prefix(kw) {
            return Ok((unit, r));
        }
    }
    Err(DecodeError::Syntax {
        line,
        message: format!("expected edge unit (`sites`, `hits`, or `cocommits`), got `{input}`"),
    })
}

fn parse_v1_edge_group(
    cur: &mut Cursor<'_>,
    opts: &LenientOptions,
    edits: &mut LenientEdits,
) -> Result<EdgeGroup, DecodeError> {
    let (hdr_ln, line) = cur.next_line().unwrap();
    let rest = expect_prefix(line, "  ", hdr_ln)?;
    let (provenance, direction, rest) = parse_v1_nav_arrow(rest, hdr_ln, opts, edits)?;
    let rest = expect_prefix(rest, " ", hdr_ln)?;
    let (kind, rest) = decode_v1_atom_prefix(rest, hdr_ln)?;
    if is_blank_or_invisible(&kind) {
        return Err(DecodeError::Syntax {
            line: hdr_ln,
            message: "edge group kind must not be empty".to_owned(),
        });
    }

    let (capped, unit) = if let Some(v) = rest.strip_prefix(" total=") {
        let (total_peers, r) = parse_usize_prefix(v, "total_peers", hdr_ln)?;
        let r = expect_prefix(r, " ", hdr_ln)?;
        let (unit, r) = parse_v1_unit_name(r, hdr_ln)?;
        let r = expect_prefix(r, "=", hdr_ln)?;
        let (total_units, trailing) = parse_u64_prefix(r, "total_units", hdr_ln)?;
        if !trailing.is_empty() {
            return Err(DecodeError::Syntax {
                line: hdr_ln,
                message: format!("unexpected trailing text in capped group header: `{trailing}`"),
            });
        }
        (Some((total_peers, total_units)), unit)
    } else if rest.is_empty() {
        (None, EdgeUnit::Sites)
    } else if let Some(after_sp) = rest.strip_prefix(' ') {
        let (unit, trailing) = parse_v1_unit_name(after_sp, hdr_ln)?;
        if !trailing.is_empty() {
            return Err(DecodeError::Syntax {
                line: hdr_ln,
                message: format!("unexpected trailing text in uncapped group header: `{trailing}`"),
            });
        }
        (None, unit)
    } else {
        return Err(DecodeError::Syntax {
            line: hdr_ln,
            message: format!("unexpected trailing text in edge group header: `{rest}`"),
        });
    };

    let mut entries = Vec::new();
    let mut seen_targets = HashSet::new();
    while let Some(next) = cur.peek_line() {
        if !next.starts_with("    ") {
            break;
        }
        let (ln, leaf_line) = cur.next_line().unwrap();
        if leaf_line.starts_with("      ") {
            return Err(DecodeError::Syntax {
                line: ln,
                message: "6-space file-scoped grouping is not permitted in Marain-1".to_owned(),
            });
        }
        check_dec_limit("group.entries", entries.len() + 1, MAX_EDGES_PER_GROUP)?;
        let edge = parse_v1_leaf(&leaf_line[4..], ln, opts, edits)?;
        if !seen_targets.insert(edge.target.clone()) {
            return Err(DecodeError::InconsistentTruncation {
                line: ln,
                message: format!("duplicate NavEdge target `{}` in EdgeGroup", edge.target),
            });
        }
        entries.push(edge);
    }

    let displayed_peers = entries.len();
    let displayed_units = entries
        .iter()
        .try_fold(0u64, |acc, e| acc.checked_add(u64::from(e.count)))
        .ok_or_else(|| DecodeError::InconsistentTruncation {
            line: hdr_ln,
            message: "displayed_units overflowed u64".to_owned(),
        })?;

    let (total_peers, total_units) = match capped {
        None => (displayed_peers, displayed_units),
        Some((tp, tu)) => {
            if tp <= displayed_peers {
                return Err(DecodeError::InconsistentTruncation {
                    line: hdr_ln,
                    message: format!(
                        "capped group total={tp} must exceed displayed peers ({displayed_peers})"
                    ),
                });
            }
            let omitted = tp - displayed_peers;
            let min_units = displayed_units.checked_add(omitted as u64).ok_or_else(|| {
                DecodeError::InconsistentTruncation {
                    line: hdr_ln,
                    message: "minimum total_units overflowed u64".to_owned(),
                }
            })?;
            if tu < min_units {
                return Err(DecodeError::InconsistentTruncation {
                    line: hdr_ln,
                    message: format!(
                        "capped group units={tu} < displayed_units ({displayed_units}) + omitted ({omitted})"
                    ),
                });
            }
            (tp, tu)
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

fn parse_v1_leaf(
    input: &str,
    line: usize,
    opts: &LenientOptions,
    edits: &mut LenientEdits,
) -> Result<NavEdge, DecodeError> {
    let (target, mut rest) = decode_atom_prefix_excluding_lead(input, line, LEAD_V1_BASE)?;
    if is_blank_or_invisible(&target) {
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
        if c == 1 && opts.allow_v1_redundant_x1 {
            edits.record(&rest[..rest.len() - r.len()], "");
        } else if c < 2 {
            return Err(DecodeError::Syntax {
                line,
                message: format!("explicit multiplicity x{c} must be >= 2"),
            });
        }
        count = c;
        rest = r;
    }

    if let Some(after_sp) = rest.strip_prefix(' ')
        && let Some((role, r)) = parse_v1_role_prefix(after_sp)
    {
        cpg_role = Some(role);
        rest = r;
    }

    if let Some(after_sp) = rest.strip_prefix(' ')
        && after_sp.starts_with('[')
    {
        let (labels, r) = parse_taint_list_v1(after_sp, line)?;
        taint = labels;
        rest = r;
    }

    if !rest.is_empty() {
        return Err(DecodeError::Syntax {
            line,
            message: format!("unexpected trailing text on Marain-1 leaf line: `{rest}`"),
        });
    }

    Ok(NavEdge {
        target,
        count,
        cpg_role,
        taint,
    })
}

fn parse_v1_not_found(line: &str, line_no: usize) -> Result<FrameBody, DecodeError> {
    let rest = expect_prefix(line, "@not_found ", line_no)?;
    let (query, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_pin("not_found.query", &query, line_no)?;
    let (do_not_infer, trailing) = if let Some(v) = rest.strip_prefix(" do_not_infer=") {
        parse_bool_prefix(v, "do_not_infer", line_no)?
    } else {
        (true, rest)
    };
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in @not_found: `{trailing}`"),
        });
    }
    Ok(FrameBody::NotFound {
        do_not_infer,
        query,
    })
}

fn parse_v1_edit(cur: &mut Cursor<'_>) -> Result<EditFrame, DecodeError> {
    let (line_no, line) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
        context: "reading Marain-1 @edit",
    })?;
    let rest = expect_prefix(line, "@edit ", line_no)?;
    let (symbol_id, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_pin("symbol_id", &symbol_id, line_no)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (patch_kind, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_pin("patch_kind", &patch_kind, line_no)?;
    let rest = rest
        .strip_prefix(" sig=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "expected_sig_hash",
        })?;
    let (expected_sig_hash, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("expected_sig_hash", &expected_sig_hash, line_no)?;
    let rest = rest
        .strip_prefix(" body=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "expected_body_hash",
        })?;
    let (expected_body_hash, mut rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("expected_body_hash", &expected_body_hash, line_no)?;

    let mut new_sig_hash = None;
    let mut new_body_hash = None;
    if let Some(v) = rest.strip_prefix(" new_sig=") {
        let (a, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_hash_pin("new_sig_hash", &a, line_no)?;
        new_sig_hash = Some(a);
        rest = r;
    }
    if let Some(v) = rest.strip_prefix(" new_body=") {
        let (a, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_hash_pin("new_body_hash", &a, line_no)?;
        new_body_hash = Some(a);
        rest = r;
    }
    if !rest.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in @edit: `{rest}`"),
        });
    }

    let has_new = new_sig_hash.is_some() || new_body_hash.is_some();
    let sig_unchanged = new_sig_hash
        .as_deref()
        .is_none_or(|s| s == expected_sig_hash);
    let body_unchanged = new_body_hash
        .as_deref()
        .is_none_or(|b| b == expected_body_hash);
    if has_new && sig_unchanged && body_unchanged {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "@edit is a no-op self-edit (new hash pins match expected pins)".to_owned(),
        });
    }

    let cutover = if let Some(next) = cur.peek_line()
        && next.starts_with("@cutover ")
    {
        let (ln, cut_line) = cur.next_line().unwrap();
        let cut = parse_v1_cutover(cut_line, ln)?;
        if cut.symbol_id != symbol_id {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!(
                    "embedded @cutover symbol_id `{}` does not match @edit symbol_id `{symbol_id}`",
                    cut.symbol_id
                ),
            });
        }
        if cut.signature_hash != expected_sig_hash {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!(
                    "embedded @cutover signature_hash `{}` does not match @edit expected_sig_hash `{expected_sig_hash}`",
                    cut.signature_hash
                ),
            });
        }
        if cut.body_hash != expected_body_hash {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!(
                    "embedded @cutover body_hash `{}` does not match @edit expected_body_hash `{expected_body_hash}`",
                    cut.body_hash
                ),
            });
        }
        if new_body_hash.is_some() && cut.pre_hash != expected_body_hash {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!(
                    "embedded @cutover pre_hash `{}` does not match @edit expected_body_hash `{expected_body_hash}`",
                    cut.pre_hash
                ),
            });
        }
        if new_body_hash.is_none() && new_sig_hash.is_some() && cut.pre_hash != expected_sig_hash {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!(
                    "embedded @cutover pre_hash `{}` does not match @edit expected_sig_hash `{expected_sig_hash}`",
                    cut.pre_hash
                ),
            });
        }
        if new_body_hash.is_none()
            && new_sig_hash.is_none()
            && cut.pre_hash != expected_body_hash
            && cut.pre_hash != expected_sig_hash
        {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!(
                    "embedded @cutover pre_hash `{}` does not match @edit expected_body_hash `{expected_body_hash}` or expected_sig_hash `{expected_sig_hash}`",
                    cut.pre_hash
                ),
            });
        }
        if let Some(nb) = &new_body_hash
            && cut.post_hash != *nb
        {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!(
                    "embedded @cutover post_hash `{}` does not match @edit new_body_hash `{nb}`",
                    cut.post_hash
                ),
            });
        }
        if new_body_hash.is_none()
            && let Some(ns) = &new_sig_hash
            && cut.post_hash != *ns
        {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!(
                    "embedded @cutover post_hash `{}` does not match @edit new_sig_hash `{ns}`",
                    cut.post_hash
                ),
            });
        }
        Some(cut)
    } else {
        None
    };

    let payload = if let Some(next) = cur.peek_line()
        && next.starts_with("@src ")
    {
        let (src_ln, src_hdr) = cur.next_line().unwrap();
        let rest = expect_prefix(src_hdr, "@src ", src_ln)?;
        let (byte_len, trailing) = parse_usize_prefix(rest, "@src.len", src_ln)?;
        if !trailing.is_empty() {
            return Err(DecodeError::Syntax {
                line: src_ln,
                message: format!("unexpected trailing text in @src header: `{trailing}`"),
            });
        }
        Some(cur.take_verbatim_bytes(byte_len, src_ln)?)
    } else {
        None
    };

    Ok(EditFrame {
        symbol_id,
        expected_sig_hash,
        expected_body_hash,
        patch_kind,
        new_sig_hash,
        new_body_hash,
        payload,
        cutover,
    })
}

fn parse_v1_cutover(line: &str, line_no: usize) -> Result<StagedCutover, DecodeError> {
    let rest = expect_prefix(line, "@cutover ", line_no)?;
    let (staged_cutover_id, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_pin("staged_cutover_id", &staged_cutover_id, line_no)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (symbol_id, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_pin("symbol_id", &symbol_id, line_no)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (state_tok, rest) = decode_v1_atom_prefix(rest, line_no)?;
    let cutover_state = CutoverState::parse(&state_tok).ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: format!("unknown cutover state `{state_tok}`"),
    })?;

    let rest = rest
        .strip_prefix(" sig=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "signature_hash",
        })?;
    let (signature_hash, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("signature_hash", &signature_hash, line_no)?;

    let rest = rest
        .strip_prefix(" body=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "body_hash",
        })?;
    let (body_hash, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("body_hash", &body_hash, line_no)?;

    let rest = rest
        .strip_prefix(" pre=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "pre_hash",
        })?;
    let (pre_hash, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("pre_hash", &pre_hash, line_no)?;

    let rest = rest
        .strip_prefix(" post=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "post_hash",
        })?;
    let (post_hash, trailing) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("post_hash", &post_hash, line_no)?;
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in @cutover: `{trailing}`"),
        });
    }
    if pre_hash == post_hash {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "@cutover pre_hash and post_hash must differ (no-op self-cutover)".to_owned(),
        });
    }

    Ok(StagedCutover {
        staged_cutover_id,
        symbol_id,
        signature_hash,
        body_hash,
        pre_hash,
        post_hash,
        cutover_state,
    })
}

fn parse_v1_ego_ref<'a>(
    input: &'a str,
    line: usize,
    rings: &HashMap<usize, String>,
    forbid_bare_next: bool,
) -> Result<(String, &'a str), DecodeError> {
    if let Some(after_pct) = input.strip_prefix('%') {
        let (ring, rest) = parse_usize_prefix(after_pct, "ego.ring", line)?;
        if ring == 0 {
            return Err(DecodeError::Syntax {
                line,
                message: "ego ring index must be >= 1".to_owned(),
            });
        }
        let Some(id) = rings.get(&ring) else {
            return Err(DecodeError::Syntax {
                line,
                message: format!("dangling ego ring reference `%{ring}`"),
            });
        };
        Ok((id.clone(), rest))
    } else {
        let was_quoted = input.starts_with('"');
        let (atom, rest) = decode_atom_prefix_excluding_lead(input, line, LEAD_V1_BASE)?;
        if forbid_bare_next && !was_quoted && atom == "next" {
            return Err(DecodeError::Syntax {
                line,
                message: "bare `next` is reserved for attention cues; quote as `\"next\"`"
                    .to_owned(),
            });
        }
        Ok((atom, rest))
    }
}

fn parse_v1_ego_map(
    cur: &mut Cursor<'_>,
    opts: &LenientOptions,
    edits: &mut LenientEdits,
) -> Result<EgoMap, DecodeError> {
    let (hdr_ln, line) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
        context: "reading Marain-1 @ego",
    })?;
    let rest = expect_prefix(line, "@ego ", hdr_ln)?;
    let (focus, rest) = decode_atom_prefix_excluding_lead(rest, hdr_ln, LEAD_V1_BASE)?;
    require_decoded_pin("ego.focus", &focus, hdr_ln)?;
    let rest = expect_prefix(rest, " hops=", hdr_ln)?;
    let (max_hops, rest) = parse_u8_prefix(rest, "ego.hops", hdr_ln)?;
    if max_hops > MAX_EGO_HOPS {
        return Err(DecodeError::LimitExceeded {
            field: "ego.hops",
            actual: usize::from(max_hops),
            max: usize::from(MAX_EGO_HOPS),
        });
    }
    let (omitted_peers, trailing) = if let Some(v) = rest.strip_prefix(" omitted=") {
        let (o, r) = parse_usize_prefix(v, "ego.omitted", hdr_ln)?;
        if o == 0 {
            return Err(DecodeError::Syntax {
                line: hdr_ln,
                message: "ego omitted= must be >= 1 when present".to_owned(),
            });
        }
        (o, r)
    } else {
        (0, rest)
    };
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: hdr_ln,
            message: format!("unexpected trailing text in @ego header: `{trailing}`"),
        });
    }

    let mut nodes: Vec<EgoNode> = Vec::new();
    let mut node_rings: HashMap<usize, String> = HashMap::new();
    let mut seen_node_ids: HashSet<String> = HashSet::new();
    let mut focus_hop: Option<u8> = None;
    let mut edges: Vec<EgoEdge> = Vec::new();
    let mut seen_edges: HashSet<(String, String, String)> = HashSet::new();
    let mut next_hops: Vec<AttentionCue> = Vec::new();
    let mut seen_cues: HashSet<String> = HashSet::new();

    // Section 1: nodes (`  %<ring> ...`)
    while let Some(next) = cur.peek_line() {
        if !next.starts_with("  %") {
            break;
        }
        // Distinguish node line (`  %1 <id> ...`) from edge line (`  %1 => ...` / `  %1 ~> ...` / `  %1 +> ...` / `  %1 *> ...`)
        let body = &next[3..];
        let digits_len = body.bytes().take_while(u8::is_ascii_digit).count();
        let after_ring = &body[digits_len..];
        if after_ring.starts_with(" => ")
            || after_ring.starts_with(" ~> ")
            || after_ring.starts_with(" +> ")
            || after_ring.starts_with(" *> ")
            || (opts.allow_v1_provenance_aliases
                && (after_ring.starts_with(" <heur ") || after_ring.starts_with(" <exact "))
                && body[..digits_len]
                    .parse::<usize>()
                    .ok()
                    .is_some_and(|r| r != nodes.len() + 1))
        {
            break;
        }
        let (ln, node_line) = cur.next_line().unwrap();
        check_dec_limit("ego.nodes", nodes.len() + 1, MAX_EGO_NODES)?;
        let r = expect_prefix(node_line, "  %", ln)?;
        let (ring, r) = parse_usize_prefix(r, "ego.node.ring", ln)?;
        let expected_ring = nodes.len() + 1;
        if ring != expected_ring {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!(
                    "ego node ring index must be sequential 1..=256 in declaration order (expected `%{expected_ring}`, got `%{ring}`)"
                ),
            });
        }
        let r = expect_prefix(r, " ", ln)?;
        let (confidence, r) = if let Some((c, after_c)) = parse_v1_conf_prefix(r) {
            (Some(c), after_c)
        } else {
            (None, r)
        };
        let (id, r) = decode_atom_prefix_excluding_lead(r, ln, LEAD_NODE_ID)?;
        require_decoded_pin("ego.node.id", &id, ln)?;
        if !seen_node_ids.insert(id.clone()) {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("duplicate @ego node id `{id}`"),
            });
        }
        if node_rings.insert(ring, id.clone()).is_some() {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("duplicate @ego ring index `%{ring}`"),
            });
        }
        let r = expect_prefix(r, " ", ln)?;
        let (hop, mut r) = parse_u8_prefix(r, "ego.node.hop", ln)?;
        if hop > max_hops {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("ego node `{id}` hop={hop} exceeds max_hops={max_hops}"),
            });
        }
        let mut role = None;
        let mut durability = None;
        if let Some(after_sp) = r.strip_prefix(' ')
            && let Some((rl, next_r)) = parse_v1_role_prefix(after_sp)
        {
            role = Some(rl);
            r = next_r;
        }
        if let Some(after_sp) = r.strip_prefix(' ')
            && let Some((d, next_r)) = parse_v1_dur_prefix(after_sp)
            && (next_r.is_empty() || next_r.starts_with(' '))
        {
            durability = Some(d);
            r = next_r;
        }
        if !r.is_empty() {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("unexpected trailing text in Marain-1 ego node: `{r}`"),
            });
        }
        if id == focus {
            focus_hop = Some(hop);
        } else if hop == 0 {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("non-focus @ego node `{id}` must have hop >= 1, got hop=0"),
            });
        }
        nodes.push(EgoNode {
            id,
            hop,
            role,
            durability,
            confidence,
        });
    }
    match focus_hop {
        None => {
            return Err(DecodeError::Syntax {
                line: hdr_ln,
                message: format!("@ego focus `{focus}` not found in @ego nodes"),
            });
        }
        Some(hop) if hop != 0 => {
            return Err(DecodeError::Syntax {
                line: hdr_ln,
                message: format!("@ego focus `{focus}` must have hop=0, got hop={hop}"),
            });
        }
        Some(_) => {}
    }

    // Section 2: edges (`  <ref> <earrow> <ref> <kind> ...`)
    while let Some(next) = cur.peek_line() {
        if !next.starts_with("  ") || next.starts_with("  next ") {
            break;
        }
        let (ln, edge_line) = cur.next_line().unwrap();
        check_dec_limit("ego.edges", edges.len() + 1, MAX_EGO_EDGES)?;
        let r = expect_prefix(edge_line, "  ", ln)?;
        let (from, r) = parse_v1_ego_ref(r, ln, &node_rings, true)?;
        require_decoded_pin("ego.edge.from", &from, ln)?;
        let r = expect_prefix(r, " ", ln)?;
        let (provenance, r) = parse_v1_ego_arrow(r, ln, opts, edits)?;
        let r = expect_prefix(r, " ", ln)?;
        let (to, r) = parse_v1_ego_ref(r, ln, &node_rings, false)?;
        require_decoded_pin("ego.edge.to", &to, ln)?;
        let r = expect_prefix(r, " ", ln)?;
        let (kind, mut r) = decode_v1_atom_prefix(r, ln)?;
        require_decoded_pin("ego.edge.kind", &kind, ln)?;
        let mut role = None;
        let mut taint = Vec::new();
        if let Some(after_sp) = r.strip_prefix(' ')
            && let Some((rl, next_r)) = parse_v1_role_prefix(after_sp)
        {
            role = Some(rl);
            r = next_r;
        }
        if let Some(after_sp) = r.strip_prefix(' ')
            && after_sp.starts_with('[')
        {
            let (labels, next_r) = parse_taint_list_v1(after_sp, ln)?;
            taint = labels;
            r = next_r;
        }
        if !r.is_empty() {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("unexpected trailing text in Marain-1 ego edge: `{r}`"),
            });
        }
        if from == to {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("@ego self-loop edge `{from}` -> `{to}` is forbidden"),
            });
        }
        if !seen_node_ids.contains(&from) {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("@ego edge `from` node `{from}` not found in @ego nodes"),
            });
        }
        if !seen_node_ids.contains(&to) {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("@ego edge `to` node `{to}` not found in @ego nodes"),
            });
        }
        if !seen_edges.insert((from.clone(), to.clone(), kind.clone())) {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("duplicate @ego edge `{from}` -> `{to}` kind=`{kind}`"),
            });
        }
        edges.push(EgoEdge {
            from,
            to,
            kind,
            provenance,
            role,
            taint,
        });
    }

    // Section 3: attention cues (`  next <ref> <prio> <code>`)
    while let Some(next) = cur.peek_line() {
        if !next.starts_with("  next ") {
            break;
        }
        let (ln, cue_line) = cur.next_line().unwrap();
        check_dec_limit("ego.attention", next_hops.len() + 1, MAX_ATTENTION_CUES)?;
        let r = expect_prefix(cue_line, "  next ", ln)?;
        let (target, r) = parse_v1_ego_ref(r, ln, &node_rings, false)?;
        require_decoded_pin("ego.cue.target", &target, ln)?;
        let r = expect_prefix(r, " ", ln)?;
        let (priority, r) = parse_u8_prefix(r, "ego.cue.prio", ln)?;
        let r = expect_prefix(r, " ", ln)?;
        let (cue_code, trailing) = decode_v1_atom_prefix(r, ln)?;
        require_decoded_pin("ego.cue.code", &cue_code, ln)?;
        if !trailing.is_empty() {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("unexpected trailing text in Marain-1 ego cue: `{trailing}`"),
            });
        }
        if target == focus {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("@ego current-attention target `{target}` must not target focus"),
            });
        }
        if !seen_node_ids.contains(&target) {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!(
                    "@ego current-attention target `{target}` not found in @ego nodes"
                ),
            });
        }
        if !seen_cues.insert(target.clone()) {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("duplicate @ego current-attention target `{target}`"),
            });
        }
        next_hops.push(AttentionCue {
            target,
            priority,
            cue_code,
        });
    }

    {
        let mut adj: HashMap<&str, Vec<&str>> = HashMap::with_capacity(nodes.len());
        for e in &edges {
            adj.entry(e.from.as_str()).or_default().push(e.to.as_str());
            adj.entry(e.to.as_str()).or_default().push(e.from.as_str());
        }
        validate_ego_reachability(&focus, &nodes, &adj).map_err(|message| DecodeError::Syntax {
            line: hdr_ln,
            message,
        })?;
    }
    Ok(EgoMap {
        focus,
        max_hops,
        nodes,
        edges,
        next_hops,
        omitted_peers,
    })
}

fn parse_v1_slice(
    cur: &mut Cursor<'_>,
    opts: &LenientOptions,
    edits: &mut LenientEdits,
) -> Result<FederatedSlice, DecodeError> {
    let (hdr_ln, line) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
        context: "reading Marain-1 @slice",
    })?;
    let rest = expect_prefix(line, "@slice ", hdr_ln)?;
    let (slice_id, mut rest) = decode_v1_atom_prefix(rest, hdr_ln)?;
    require_decoded_pin("slice.id", &slice_id, hdr_ln)?;

    let mut durability = Durability::Durable;
    let mut confidence = Confidence::Exact;
    let mut capped_total: Option<usize> = None;

    if let Some(after_sp) = rest.strip_prefix(' ')
        && let Some((d, r)) = parse_v1_dur_prefix(after_sp)
        && (r.is_empty() || r.starts_with(' '))
    {
        durability = d;
        rest = r;
    }
    if let Some(after_sp) = rest.strip_prefix(' ')
        && let Some((c, r, alias_len)) = parse_v1_conf_prefix_opt(after_sp, opts)
        && (r.is_empty() || r.starts_with(' '))
    {
        if let Some(len) = alias_len {
            match c {
                Confidence::Heuristic => edits.record(&after_sp[..len], "~"),
                Confidence::Exact => edits.record(&rest[..1 + len], ""),
                _ => unreachable!(),
            }
        }
        confidence = c;
        rest = r;
    }
    if let Some(v) = rest.strip_prefix(" total=") {
        let (t, r) = parse_usize_prefix(v, "slice.total", hdr_ln)?;
        capped_total = Some(t);
        rest = r;
    }
    if !rest.is_empty() {
        return Err(DecodeError::Syntax {
            line: hdr_ln,
            message: format!("unexpected trailing text in Marain-1 @slice header: `{rest}`"),
        });
    }

    let mut entries = Vec::new();
    let mut seen_ids = HashSet::new();
    while let Some(next) = cur.peek_line() {
        if !next.starts_with("  ") {
            break;
        }
        let (ln, entry_line) = cur.next_line().unwrap();
        check_dec_limit("slice.entries", entries.len() + 1, MAX_SLICE_ENTRIES)?;
        let r = expect_prefix(entry_line, "  ", ln)?;
        let (repo, r) = decode_v1_file_atom_prefix(r, ln)?;
        require_decoded_pin("slice.entry.repo", &repo, ln)?;
        let r = expect_prefix(r, "::", ln)?;
        let (pkg, r) = decode_v1_file_atom_prefix(r, ln)?;
        require_decoded_pin("slice.entry.pkg", &pkg, ln)?;
        let r = expect_prefix(r, "::", ln)?;
        let (path, r) = decode_v1_file_atom_prefix(r, ln)?;
        require_decoded_pin("slice.entry.path", &path, ln)?;
        let r = expect_prefix(r, ":", ln)?;
        let (sym, r) = decode_v1_atom_prefix(r, ln)?;
        require_decoded_pin("slice.entry.sym", &sym, ln)?;
        let r = expect_prefix(r, " ", ln)?;
        let (kind, mut r) = decode_v1_atom_prefix(r, ln)?;
        require_decoded_pin("slice.entry.kind", &kind, ln)?;

        let mut entry_conf = Confidence::Exact;
        let mut role = None;
        if let Some(after_sp) = r.strip_prefix(' ')
            && let Some((c, next_r, alias_len)) = parse_v1_conf_prefix_opt(after_sp, opts)
            && (next_r.is_empty() || next_r.starts_with(' '))
        {
            if let Some(len) = alias_len {
                match c {
                    Confidence::Heuristic => edits.record(&after_sp[..len], "~"),
                    Confidence::Exact => edits.record(&r[..1 + len], ""),
                    _ => unreachable!(),
                }
            }
            entry_conf = c;
            r = next_r;
        }
        if let Some(after_sp) = r.strip_prefix(' ')
            && let Some((rl, next_r)) = parse_v1_role_prefix(after_sp)
        {
            role = Some(rl);
            r = next_r;
        }
        if !r.is_empty() {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("unexpected trailing text in Marain-1 @slice entry: `{r}`"),
            });
        }
        let id = FederatedId {
            repo,
            pkg,
            path,
            sym,
        };
        if !seen_ids.insert(id.clone()) {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!(
                    "duplicate @slice entry `{}::{}::{}:{}`",
                    id.repo, id.pkg, id.path, id.sym
                ),
            });
        }
        entries.push(SliceEntry {
            id,
            kind,
            confidence: entry_conf,
            role,
        });
    }

    let total_items = match capped_total {
        None => entries.len(),
        Some(t) => {
            if t <= entries.len() {
                return Err(DecodeError::InconsistentTruncation {
                    line: hdr_ln,
                    message: format!(
                        "capped @slice total={t} must exceed displayed entries ({})",
                        entries.len()
                    ),
                });
            }
            t
        }
    };

    Ok(FederatedSlice {
        slice_id,
        durability,
        confidence,
        total_items,
        entries,
    })
}

fn parse_v1_error(line: &str, line_no: usize) -> Result<SymbolicError, DecodeError> {
    let rest = expect_prefix(line, "@err ", line_no)?;
    let (illocution, rest) = if let Some(r) = rest.strip_prefix("! ") {
        (Illocution::Assert, r)
    } else if let Some(r) = rest.strip_prefix("? ") {
        (Illocution::Petition, r)
    } else {
        let raw = rest.split_whitespace().next().unwrap_or(rest).to_owned();
        return Err(DecodeError::InvalidIllocution { line: line_no, raw });
    };
    let (code, rest) = decode_v1_atom_prefix(rest, line_no)?;
    if !is_valid_symbolic_error_code(&code) {
        return Err(DecodeError::InvalidErrorCode {
            line: line_no,
            raw: code,
        });
    }
    let rest = expect_prefix(rest, " ", line_no)?;
    let (retryable, rest) = if let Some(r) = rest.strip_prefix("retry")
        && (r.is_empty() || r.starts_with(' '))
    {
        (true, r)
    } else if let Some(r) = rest.strip_prefix("final")
        && (r.is_empty() || r.starts_with(' '))
    {
        (false, r)
    } else {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("expected `retry` or `final` in @err, got `{rest}`"),
        });
    };
    let (subject, trailing) = if let Some(after_sp) = rest.strip_prefix(' ') {
        let (s, r) = decode_v1_atom_prefix(after_sp, line_no)?;
        require_decoded_pin("error.subject", &s, line_no)?;
        (Some(s), r)
    } else {
        (None, rest)
    };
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

pub(super) fn parse_v1_aspect(line: &str, line_no: usize) -> Result<AspectDigest, DecodeError> {
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "unescaped line separator in @aspect".to_owned(),
        });
    }
    check_dec_limit("aspect.bytes", line.len(), MAX_ASPECT_COMPACT_BYTES)?;
    let rest = expect_prefix(line, "@aspect ", line_no)?;
    let (sigils, rest) = parse_atom_list_v1(rest, "aspect.sigils", MAX_ASPECT_SIGILS, line_no)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (taint, rest) = parse_atom_list_v1(rest, "aspect.taint", MAX_ASPECT_TAINT, line_no)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (motifs, rest) = parse_atom_list_v1(rest, "aspect.motifs", MAX_ASPECT_MOTIFS, line_no)?;
    let (truncated, trailing) = if let Some(r) = rest.strip_prefix(" trunc") {
        (true, r)
    } else {
        (false, rest)
    };
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in Marain-1 @aspect: `{trailing}`"),
        });
    }
    for (field, list) in [
        ("aspect.sigils", &sigils),
        ("aspect.taint", &taint),
        ("aspect.motifs", &motifs),
    ] {
        for item in list {
            if is_blank_or_invisible(item) {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: format!("blank entry in `{field}`"),
                });
            }
        }
    }
    Ok(AspectDigest {
        sigils,
        taint,
        motifs,
        truncated,
    })
}

pub(super) fn parse_v1_strain(line: &str, line_no: usize) -> Result<Strain, DecodeError> {
    let rest = expect_prefix(line, "@strain ", line_no)?;
    let (subject, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_pin("strain.subject", &subject, line_no)?;
    check_dec_limit("strain.subject", subject.len(), MAX_TREMOR_FIELD_BYTES)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (score, rest) = parse_unit_f64_prefix(rest, "strain.score", line_no)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (trend_tok, rest) = decode_v1_atom_prefix(rest, line_no)?;
    let trend = StrainTrend::parse(&trend_tok).ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: format!("unknown strain trend `{trend_tok}`"),
    })?;
    let rest = expect_prefix(rest, " window=", line_no)?;
    let (window, rest) = parse_u32_prefix(rest, "strain.window", line_no)?;
    if window == 0 {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "strain.window must be >= 1".to_owned(),
        });
    }
    check_dec_limit("strain.window", window as usize, MAX_STRAIN_WINDOW as usize)?;
    let rest = expect_prefix(rest, " tremors=", line_no)?;
    let (tremor_count, rest) = parse_u32_prefix(rest, "strain.tremors", line_no)?;
    check_dec_limit(
        "strain.tremor_count",
        tremor_count as usize,
        MAX_STRAIN_WINDOW as usize,
    )?;
    if tremor_count > window {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!(
                "strain.tremor_count ({tremor_count}) exceeds strain.window ({window})"
            ),
        });
    }
    let (top_kind, trailing) = if let Some(v) = rest.strip_prefix(" top=") {
        let (tok, r) = decode_v1_atom_prefix(v, line_no)?;
        let kind = TremorKind::parse(&tok).ok_or_else(|| DecodeError::Syntax {
            line: line_no,
            message: format!("unknown strain top kind `{tok}`"),
        })?;
        (Some(kind), r)
    } else {
        (None, rest)
    };
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in @strain: `{trailing}`"),
        });
    }
    if tremor_count == 0 {
        if score > 0.0 {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("strain.score must be 0.0 when tremors=0, got {score}"),
            });
        }
        if trend != StrainTrend::Steady {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!(
                    "strain.trend must be steady when tremors=0, got {}",
                    trend.as_str()
                ),
            });
        }
        if top_kind.is_some() {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: "strain.top must be absent when tremors=0".to_owned(),
            });
        }
    }
    Ok(Strain {
        subject,
        score,
        trend,
        window,
        tremor_count,
        top_kind,
    })
}

fn parse_v1_scoped_tail(
    rest: &str,
    line_no: usize,
) -> Result<(String, Option<Direction>, Option<String>), DecodeError> {
    let (scope, mut rest) = decode_atom_prefix_excluding_lead(rest, line_no, LEAD_V1_BASE)?;
    require_decoded_pin("marker.scope", &scope, line_no)?;
    let mut direction = None;
    let mut kind = None;
    if let Some(after) = rest.strip_prefix(" <")
        && (after.is_empty() || after.starts_with(' '))
    {
        direction = Some(Direction::In);
        rest = after;
    } else if let Some(after) = rest.strip_prefix(" >")
        && (after.is_empty() || after.starts_with(' '))
    {
        direction = Some(Direction::Out);
        rest = after;
    }
    if let Some(after_sp) = rest.strip_prefix(' ') {
        let (k, r) = decode_atom_prefix_excluding_lead(after_sp, line_no, LEAD_ABS_KIND)?;
        require_decoded_pin("marker.kind", &k, line_no)?;
        kind = Some(k);
        rest = r;
    }
    if !rest.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in absence marker: `{rest}`"),
        });
    }
    Ok((scope, direction, kind))
}

fn parse_v1_marker(line: &str, line_no: usize) -> Result<Marker, DecodeError> {
    if let Some(rest) = line.strip_prefix("- ") {
        let (scope, direction, kind) = parse_v1_scoped_tail(rest, line_no)?;
        Ok(Marker::None {
            scope,
            direction,
            kind,
        })
    } else if let Some(rest) = line.strip_prefix("| ") {
        let (scope, direction, kind) = parse_v1_scoped_tail(rest, line_no)?;
        Ok(Marker::Unknown {
            scope,
            direction,
            kind,
        })
    } else if let Some(rest) = line.strip_prefix("_ ") {
        let (scope, direction, kind) = parse_v1_scoped_tail(rest, line_no)?;
        Ok(Marker::Unsearched {
            scope,
            direction,
            kind,
        })
    } else if let Some(rest) = line.strip_prefix("@quarantined ") {
        let (sym, mut rest) = decode_v1_atom_prefix(rest, line_no)?;
        require_decoded_pin("marker.sym", &sym, line_no)?;
        let mut sig_hash = None;
        let mut body_hash = None;
        if let Some(v) = rest.strip_prefix(" sig=") {
            let (a, r) = decode_v1_atom_prefix(v, line_no)?;
            require_decoded_hash_pin("marker.sig_hash", &a, line_no)?;
            sig_hash = Some(a);
            rest = r;
        }
        if let Some(v) = rest.strip_prefix(" body=") {
            let (a, r) = decode_v1_atom_prefix(v, line_no)?;
            require_decoded_hash_pin("marker.body_hash", &a, line_no)?;
            body_hash = Some(a);
            rest = r;
        }
        if !rest.is_empty() {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected trailing text in @quarantined: `{rest}`"),
            });
        }
        Ok(Marker::Quarantined {
            sym,
            sig_hash,
            body_hash,
        })
    } else if let Some(rest) = line.strip_prefix("@stale ") {
        let (sym, reason) = parse_v1_freeze_tail(rest, line_no)?;
        Ok(Marker::Stale { sym, reason })
    } else if let Some(rest) = line.strip_prefix("@suspended ") {
        let (sym, reason) = parse_v1_freeze_tail(rest, line_no)?;
        Ok(Marker::Suspended { sym, reason })
    } else if let Some(rest) = line.strip_prefix('#') {
        Ok(Marker::Tally(parse_v1_tally(rest, line_no)?))
    } else if let Some(rest) = line.strip_prefix("> ") {
        Ok(Marker::Hearsay(parse_v1_hearsay(rest, line_no)?))
    } else if line.starts_with("@tremor ") {
        Ok(Marker::Tremor(parse_v1_tremor(line, line_no)?))
    } else if line.starts_with("@foil ") {
        Ok(Marker::Foil(parse_v1_foil(line, line_no)?))
    } else {
        Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unknown Marain-1 marker or unexpected trailing line: `{line}`"),
        })
    }
}

fn parse_v1_freeze_tail(
    rest: &str,
    line_no: usize,
) -> Result<(String, Option<String>), DecodeError> {
    let (sym, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_pin("marker.sym", &sym, line_no)?;
    let (reason, trailing) = if let Some(v) = rest.strip_prefix(" reason=") {
        let (r_val, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_pin("marker.reason", &r_val, line_no)?;
        (Some(r_val), r)
    } else {
        (None, rest)
    };
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in freeze marker: `{trailing}`"),
        });
    }
    Ok((sym, reason))
}

fn parse_v1_tally(rest: &str, line_no: usize) -> Result<Tally, DecodeError> {
    let (tally_id, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_pin("tally.id", &tally_id, line_no)?;
    check_dec_limit("tally.id", tally_id.len(), MAX_TREMOR_FIELD_BYTES)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (kind_tok, rest) = decode_v1_atom_prefix(rest, line_no)?;
    let kind = TallyKind::parse(&kind_tok).ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: format!("unknown tally kind `{kind_tok}`"),
    })?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (subject, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_pin("tally.subject", &subject, line_no)?;
    check_dec_limit("tally.subject", subject.len(), MAX_TREMOR_FIELD_BYTES)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (digest, mut rest) = decode_v1_atom_prefix(rest, line_no)?;
    if !is_valid_tally_digest(&digest) {
        return Err(DecodeError::InvalidTallyDigest {
            line: line_no,
            raw: digest,
        });
    }
    let mut tool = None;
    let mut run_id = None;
    if let Some(v) = rest.strip_prefix(" tool=") {
        let (t, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_pin("tally.tool", &t, line_no)?;
        check_dec_limit("tally.tool", t.len(), MAX_TREMOR_FIELD_BYTES)?;
        tool = Some(t);
        rest = r;
    }
    if let Some(v) = rest.strip_prefix(" run_id=") {
        let (rid, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_pin("tally.run_id", &rid, line_no)?;
        check_dec_limit("tally.run_id", rid.len(), MAX_TREMOR_FIELD_BYTES)?;
        run_id = Some(rid);
        rest = r;
    }
    if !rest.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in tally marker: `{rest}`"),
        });
    }
    match kind {
        TallyKind::LeylineHash => {
            if tool.is_some() || run_id.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "tally kind leyline_hash must not carry `tool` or `run_id`".to_owned(),
                });
            }
        }
        TallyKind::SignedEpitaph => {
            if run_id.is_none() {
                return Err(DecodeError::MissingHashPin {
                    line: line_no,
                    field: "run_id",
                });
            }
            if tool.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "tally kind signed_epitaph must not carry `tool`".to_owned(),
                });
            }
        }
        TallyKind::ToolReceipt => {
            if tool.is_none() {
                return Err(DecodeError::MissingHashPin {
                    line: line_no,
                    field: "tool",
                });
            }
        }
    }
    Ok(Tally {
        tally_id,
        kind,
        subject,
        digest,
        tool,
        run_id,
    })
}

fn parse_v1_hearsay(rest: &str, line_no: usize) -> Result<Hearsay, DecodeError> {
    let (subject, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_pin("hearsay.subject", &subject, line_no)?;
    check_dec_limit("hearsay.subject", subject.len(), MAX_TREMOR_FIELD_BYTES)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (claim, rest) = decode_quoted_prefix(rest, line_no)?;
    require_decoded_pin("hearsay.claim", &claim, line_no)?;
    check_dec_limit("hearsay.claim", claim.len(), MAX_TREMOR_FIELD_BYTES)?;
    let (source, trailing) = if let Some(v) = rest.strip_prefix(" source=") {
        let (s, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_pin("hearsay.source", &s, line_no)?;
        check_dec_limit("hearsay.source", s.len(), MAX_TREMOR_FIELD_BYTES)?;
        (Some(s), r)
    } else {
        (None, rest)
    };
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in hearsay marker: `{trailing}`"),
        });
    }
    Ok(Hearsay {
        subject,
        claim,
        source,
    })
}

pub(super) fn parse_v1_tremor(line: &str, line_no: usize) -> Result<Tremor, DecodeError> {
    let rest = expect_prefix(line, "@tremor ", line_no)?;
    let (kind_tok, rest) = decode_v1_atom_prefix(rest, line_no)?;
    let kind = TremorKind::parse(&kind_tok).ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: format!("unknown tremor kind `{kind_tok}`"),
    })?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (subject, rest) = decode_v1_atom_prefix(rest, line_no)?;
    require_decoded_pin("tremor.subject", &subject, line_no)?;
    check_dec_limit("tremor.subject", subject.len(), MAX_TREMOR_FIELD_BYTES)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (value, mut rest) = parse_nonneg_f64_prefix(rest, "tremor.value", line_no)?;

    let mut aspect_digest = None;
    let mut run_id = None;
    let mut model = None;
    let mut baseline = None;

    if let Some(v) = rest.strip_prefix(" aspect=") {
        let (a, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_pin("tremor.aspect", &a, line_no)?;
        check_dec_limit("tremor.aspect", a.len(), MAX_ASPECT_COMPACT_BYTES)?;
        validate_canonical_aspect_digest(&a).map_err(|e| DecodeError::Syntax {
            line: line_no,
            message: format!("invalid tremor.aspect (must be canonical @aspect wire): {e}"),
        })?;
        aspect_digest = Some(a);
        rest = r;
    }
    if let Some(v) = rest.strip_prefix(" run_id=") {
        let (rid, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_pin("tremor.run_id", &rid, line_no)?;
        check_dec_limit("tremor.run_id", rid.len(), MAX_TREMOR_FIELD_BYTES)?;
        run_id = Some(rid);
        rest = r;
    }
    if let Some(v) = rest.strip_prefix(" model=") {
        let (m, r) = decode_v1_atom_prefix(v, line_no)?;
        require_decoded_pin("tremor.model", &m, line_no)?;
        check_dec_limit("tremor.model", m.len(), MAX_TREMOR_FIELD_BYTES)?;
        model = Some(m);
        rest = r;
    }
    if let Some(v) = rest.strip_prefix(" baseline=") {
        let (b, r) = parse_nonneg_f64_prefix(v, "tremor.baseline", line_no)?;
        baseline = Some(b);
        rest = r;
    }
    if !rest.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in @tremor: `{rest}`"),
        });
    }
    Ok(Tremor {
        kind,
        subject,
        value,
        aspect_digest,
        run_id,
        model,
        baseline,
    })
}

pub(super) fn parse_v1_foil(line: &str, line_no: usize) -> Result<Foil, DecodeError> {
    let rest = expect_prefix(line, "@foil ", line_no)?;
    let (foil_id, rest) = decode_v1_atom_prefix(rest, line_no)?;
    if is_blank_or_invisible(&foil_id) {
        return Err(DecodeError::InvalidFoil {
            line: line_no,
            reason: "foil_id must not be empty".to_owned(),
        });
    }
    check_dec_limit("foil.id", foil_id.len(), MAX_TREMOR_FIELD_BYTES)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (mutation_kind, rest) = decode_v1_atom_prefix(rest, line_no)?;
    if is_blank_or_invisible(&mutation_kind) {
        return Err(DecodeError::InvalidFoil {
            line: line_no,
            reason: "mutation_kind must not be empty".to_owned(),
        });
    }
    check_dec_limit("foil.kind", mutation_kind.len(), MAX_TREMOR_FIELD_BYTES)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (target_symbol, rest) = decode_v1_atom_prefix(rest, line_no)?;
    if is_blank_or_invisible(&target_symbol) {
        return Err(DecodeError::InvalidFoil {
            line: line_no,
            reason: "target_symbol must not be empty".to_owned(),
        });
    }
    check_dec_limit("foil.target", target_symbol.len(), MAX_TREMOR_FIELD_BYTES)?;
    let rest = expect_prefix(rest, " ", line_no)?;
    let (digest, trailing) = decode_v1_atom_prefix(rest, line_no)?;
    if !is_valid_tally_digest(&digest) {
        return Err(DecodeError::InvalidFoil {
            line: line_no,
            reason: invalid_hash_pin_message("foil.digest", &digest),
        });
    }
    if !trailing.is_empty() {
        return Err(DecodeError::InvalidFoil {
            line: line_no,
            reason: format!("unexpected trailing text in @foil: `{trailing}`"),
        });
    }
    Ok(Foil {
        foil_id,
        sim: true,
        target_symbol,
        mutation_kind,
        digest,
    })
}
