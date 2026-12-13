use std::fmt::Write;

use crate::atom::{
    TextSink, decode_atom_prefix, decode_file_atom_prefix, decode_line_text, is_blank_or_invisible,
    write_atom, write_atom_to, write_file_atom_to, write_line_text_to,
};
use crate::error::{DecodeError, EncodeError};
use crate::limits::{
    MAX_ASPECT_COMPACT_BYTES, MAX_ASPECT_MOTIFS, MAX_ASPECT_SIGILS, MAX_ASPECT_TAINT,
    MAX_ATTENTION_CUES, MAX_EDGE_GROUPS, MAX_EDGES_PER_GROUP, MAX_EGO_EDGES, MAX_EGO_HOPS,
    MAX_EGO_NODES, MAX_FLOAT_TOKEN_BYTES, MAX_FRAME_BYTES, MAX_IMPORTS_PER_SYMBOL, MAX_INV_CLAIMS,
    MAX_MARKER_LINE_BYTES, MAX_MARKERS, MAX_SLICE_ENTRIES, MAX_STRAIN_WINDOW, MAX_STRING_BYTES,
    MAX_SYMBOLS, MAX_TAINT_LABELS, MAX_TREMOR_FIELD_BYTES,
};
use crate::model::{
    AspectDigest, AttentionCue, Confidence, CpgRole, CutoverState, Direction, Durability,
    EdgeGroup, EdgeUnit, EditFrame, EgoEdge, EgoMap, EgoNode, FederatedId, FederatedSlice, Foil,
    Frame, FrameBody, Header, Hearsay, Illocution, LoopSignal, Marker, MatchKind, NavEdge,
    NavFrame, Provenance, SliceEntry, StagedCutover, Strain, StrainTrend, SymbolRecord,
    SymbolicError, Tally, TallyKind, Tremor, TremorKind, is_valid_hash_pin, is_valid_loop_action,
    is_valid_symbolic_error_code, is_valid_tally_digest, is_valid_version_token,
};

/// Estimate encoded text byte capacity to avoid repeated heap reallocations.
fn estimate_text_capacity(frame: &Frame) -> usize {
    let mut cap = 96 + frame.header.task.len() + frame.markers.len() * 96;
    match &frame.body {
        FrameBody::Empty => {}
        FrameBody::Symbols(symbols) => {
            for s in symbols {
                cap += 128 + s.file.len() + s.kind.len();
                if let Some(sym) = &s.symbol {
                    cap += sym.len();
                }
                if let Some(sig) = &s.signature {
                    cap += sig.len();
                }
                for imp in &s.imports {
                    cap += imp.len() + 4;
                }
                if let Some(src) = &s.body_preview {
                    cap += src.len() + 24;
                }
            }
        }
        FrameBody::Navigation(nav) => {
            cap += nav.root.len() + 32;
            for g in &nav.groups {
                cap += 64 + g.entries.len() * 64;
            }
        }
        FrameBody::NotFound { query, .. } => cap += 48 + query.len(),
        FrameBody::Edit(edit) => {
            cap += 160 + edit.symbol_id.len();
            if let Some(p) = &edit.payload {
                cap += p.len() + 24;
            }
        }
        FrameBody::Cutover(c) => cap += 160 + c.symbol_id.len(),
        FrameBody::EgoMap(ego) => {
            cap += 88 + ego.nodes.len() * 64 + ego.edges.len() * 80 + ego.next_hops.len() * 48;
        }
        FrameBody::Slice(slice) => cap += 64 + slice.entries.len() * 96,
        FrameBody::Error(_) => cap += 96,
        FrameBody::Aspect(_) => cap += MAX_ASPECT_COMPACT_BYTES + 16,
        FrameBody::Strain(st) => cap += 96 + st.subject.len(),
    }
    cap.min(MAX_FRAME_BYTES)
}

/// Validate and encode a [`Frame`] into its Marain wire representation (v0.3).
pub fn try_encode(frame: &Frame) -> Result<String, EncodeError> {
    validate_frame(frame)?;
    let mut out = String::with_capacity(estimate_text_capacity(frame));
    encode_unchecked(&mut out, frame);
    if out.len() > MAX_FRAME_BYTES {
        return Err(EncodeError::LimitExceeded {
            field: "frame.bytes",
            actual: out.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    Ok(out)
}

/// Encode a [`Frame`] in strict `orth` bijective cloister boundary mode (Pitch #6 Threat 4).
///
/// Enforces canonical Marain v0.3 framing (`@ok/0.3`), rejects unpinned `@hearsay`
/// markers, and fails closed with [`EncodeError::OrthViolation`] (`E_ORTH_VIOLATION`).
pub fn encode_orth(frame: &Frame) -> Result<String, EncodeError> {
    if frame.header.version.as_deref() != Some(crate::model::PROTOCOL_VERSION) {
        return Err(EncodeError::OrthViolation {
            reason: format!(
                "orth boundary requires protocol version {}, got {:?}",
                crate::model::PROTOCOL_VERSION,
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
    let frame = decode_inner(input, false, false).map_err(|e| DecodeError::OrthViolation {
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
            | DecodeError::InvalidFoil { line, .. } => *line,
            _ => 1,
        },
        reason: e.to_string(),
    })?;
    if frame.header.version.as_deref() != Some(crate::model::PROTOCOL_VERSION) {
        return Err(DecodeError::OrthViolation {
            line: 1,
            reason: format!(
                "orth boundary requires protocol version {}, got {:?}",
                crate::model::PROTOCOL_VERSION,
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

/// Encode a [`Frame`] into compact LLM-Text UID framing (Exp 18 target #4):
/// omits unrequested `@ok` header noise (when header has default/empty metadata)
/// and omits `sig=`/`body=`/`doc=` hashes on [`SymbolRecord`]s, while still
/// strictly enforcing Threat 4 hash pins on `@edit` and `@cutover` frames.
pub fn encode_uid(frame: &Frame) -> Result<String, EncodeError> {
    validate_frame(frame)?;
    let mut out = String::with_capacity(estimate_text_capacity(frame));
    let header_is_default = frame.header.task == "default"
        && frame.header.updated == 0
        && frame.header.inv.is_empty()
        && frame.header.quarantined.is_none()
        && frame.header.loop_signal.action == "ok"
        && frame.header.loop_signal.hit_count == 0
        && frame.header.illocution.is_none()
        && frame.header.durability.is_none()
        && frame.header.wager.is_none()
        && frame.header.version.as_deref() == Some(crate::model::PROTOCOL_VERSION);
    let body_and_markers_empty = matches!(frame.body, FrameBody::Empty) && frame.markers.is_empty();
    if !header_is_default || body_and_markers_empty {
        encode_header(&mut out, &frame.header);
    }
    let sep = |out: &mut String| {
        if !out.is_empty() {
            out.push('\n');
        }
    };
    match &frame.body {
        FrameBody::Empty => {}
        FrameBody::Symbols(symbols) => {
            for sym in symbols {
                sep(&mut out);
                encode_symbol_inner(&mut out, sym, true);
            }
        }
        FrameBody::Navigation(nav) => {
            sep(&mut out);
            encode_navigation(&mut out, nav, is_v03_explicit(&frame.header));
        }
        FrameBody::NotFound {
            do_not_infer,
            query,
        } => {
            sep(&mut out);
            let _ = write!(out, "@not_found do_not_infer={do_not_infer} query=");
            write_atom(&mut out, query);
        }
        FrameBody::Edit(edit) => {
            sep(&mut out);
            encode_edit(&mut out, edit);
        }
        FrameBody::Cutover(cut) => {
            sep(&mut out);
            encode_cutover(&mut out, cut);
        }
        FrameBody::EgoMap(ego) => {
            sep(&mut out);
            encode_ego_map(&mut out, ego);
        }
        FrameBody::Slice(slice) => {
            sep(&mut out);
            encode_slice(&mut out, slice);
        }
        FrameBody::Error(err) => {
            sep(&mut out);
            encode_error(&mut out, err);
        }
        FrameBody::Aspect(aspect) => {
            sep(&mut out);
            encode_aspect(&mut out, aspect);
        }
        FrameBody::Strain(strain) => {
            sep(&mut out);
            encode_strain(&mut out, strain);
        }
    }
    for marker in &frame.markers {
        sep(&mut out);
        encode_marker(&mut out, marker);
    }
    if out.len() > MAX_FRAME_BYTES {
        return Err(EncodeError::LimitExceeded {
            field: "frame.bytes",
            actual: out.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    Ok(out)
}

/// Encode a [`Frame`] into its Marain wire representation.
///
/// For any valid frame, `decode(&encode(&frame)) == Ok(frame)`. For legacy
/// [`EdgeGroup`] count inconsistencies, this function clamps counts to
/// consistent lower bounds so encoding never panics; use [`try_encode`] for
/// strict validation (including Threat 3/4/6 enforcement).
pub fn encode(frame: &Frame) -> String {
    let mut out = String::with_capacity(estimate_text_capacity(frame));
    encode_unchecked(&mut out, frame);
    out
}

pub(crate) fn validate_frame(frame: &Frame) -> Result<(), EncodeError> {
    if let Some(v) = &frame.header.version {
        require_nonempty_pin("header.version", v)?;
        if !is_valid_version_token(v) {
            return Err(EncodeError::OrthViolation {
                reason: format!(
                    "invalid header.version `{v}` (expected canonical major.minor[.patch] version token)"
                ),
            });
        }
    }
    require_nonempty_pin("header.task", &frame.header.task)?;
    if !is_valid_loop_action(&frame.header.loop_signal.action) {
        return Err(EncodeError::OrthViolation {
            reason: format!(
                "invalid loop_signal.action `{}` (expected ok, warn, halt, or stop)",
                frame.header.loop_signal.action
            ),
        });
    }
    check_enc_limit("header.inv", frame.header.inv.len(), MAX_INV_CLAIMS)?;
    let mut seen_inv = std::collections::HashSet::with_capacity(frame.header.inv.len());
    for claim in &frame.header.inv {
        require_nonempty_pin("header.inv", claim)?;
        if !seen_inv.insert(claim.as_str()) {
            return Err(EncodeError::OrthViolation {
                reason: format!("duplicate header.inv claim `{claim}`"),
            });
        }
    }
    check_enc_limit("markers", frame.markers.len(), MAX_MARKERS)?;
    if let Some(w) = frame.header.wager {
        validate_unit_float("header.wager", w)?;
        if frame.is_unknown_abstain() && w > 0.0 {
            return Err(EncodeError::InvalidFloat {
                field: "header.wager",
                message: "UNKNOWN / abstain frames must have zero wager (None or 0.0)".to_owned(),
            });
        }
    }
    if let Some(q) = frame.header.quarantined {
        let min_q = frame.min_quarantined_count();
        if q < min_q {
            return Err(EncodeError::OrthViolation {
                reason: format!(
                    "header.quarantined={q} undercounts {min_q} distinct quarantined symbol(s)/marker(s) in frame"
                ),
            });
        }
    }
    if let (Some(hdr_act), FrameBody::Error(err)) = (frame.header.illocution, &frame.body)
        && hdr_act != err.illocution
    {
        return Err(EncodeError::OrthViolation {
            reason: format!(
                "header.illocution ({}) contradicts @err illocution ({})",
                hdr_act.as_str(),
                err.illocution.as_str()
            ),
        });
    }

    match &frame.body {
        FrameBody::Empty => {}
        FrameBody::NotFound { query, .. } => {
            require_nonempty_pin("not_found.query", query)?;
        }
        FrameBody::Symbols(symbols) => {
            validate_symbols(symbols)?;
        }
        FrameBody::Navigation(nav) => {
            validate_navigation(nav)?;
        }
        FrameBody::Edit(edit) => {
            validate_edit(edit)?;
        }
        FrameBody::Cutover(cut) => {
            validate_cutover(cut)?;
        }
        FrameBody::EgoMap(ego) => {
            validate_ego_map(ego)?;
        }
        FrameBody::Slice(slice) => {
            validate_slice(slice)?;
        }
        FrameBody::Error(err) => {
            if !is_valid_symbolic_error_code(&err.code) {
                return Err(EncodeError::InvalidErrorCode {
                    raw: err.code.clone(),
                });
            }
            if let Some(subj) = &err.subject {
                require_nonempty_pin("error.subject", subj)?;
            }
        }
        FrameBody::Aspect(aspect) => {
            validate_aspect(aspect)?;
        }
        FrameBody::Strain(strain) => {
            validate_strain(strain)?;
        }
    }
    let mut seen_tally_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut seen_foil_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for marker in &frame.markers {
        match marker {
            Marker::None { scope, kind, .. }
            | Marker::Unknown { scope, kind, .. }
            | Marker::Unsearched { scope, kind, .. } => {
                require_nonempty_pin("marker.scope", scope)?;
                if let Some(k) = kind {
                    require_nonempty_pin("marker.kind", k)?;
                }
            }
            Marker::Quarantined {
                sym,
                sig_hash,
                body_hash,
            } => {
                require_nonempty_pin("marker.sym", sym)?;
                if let Some(s) = sig_hash {
                    require_hash_pin("marker.sig_hash", s)?;
                }
                if let Some(b) = body_hash {
                    require_hash_pin("marker.body_hash", b)?;
                }
            }
            Marker::Stale { sym, reason } | Marker::Suspended { sym, reason } => {
                require_nonempty_pin("marker.sym", sym)?;
                if let Some(r) = reason {
                    require_nonempty_pin("marker.reason", r)?;
                }
            }
            Marker::Tally(t) => {
                validate_tally(t)?;
                if !seen_tally_ids.insert(t.tally_id.as_str()) {
                    return Err(EncodeError::OrthViolation {
                        reason: format!("duplicate @tally id `{}` in frame markers", t.tally_id),
                    });
                }
            }
            Marker::Hearsay(h) => validate_hearsay(h)?,
            Marker::Tremor(t) => validate_tremor(t)?,
            Marker::Foil(f) => {
                validate_foil(f)?;
                if !seen_foil_ids.insert(f.foil_id.as_str()) {
                    return Err(EncodeError::OrthViolation {
                        reason: format!("duplicate @foil id `{}` in frame markers", f.foil_id),
                    });
                }
            }
        }
    }
    let mut raw_str_bytes: usize = 0;
    let mut str_count: usize = 0;
    check_frame_strings(frame, |s| {
        check_enc_limit("string.bytes", s.len(), MAX_STRING_BYTES)?;
        raw_str_bytes = raw_str_bytes.saturating_add(s.len());
        str_count = str_count.saturating_add(1);
        Ok(())
    })?;
    // Fast-path upper bound: every string byte expands by at most 6x (\uXXXX)
    // plus <= 160B of per-field syntax overhead. Only run the exact full-frame
    // byte-counting pass when the conservative upper bound could exceed MAX_FRAME_BYTES.
    let upper_bound = raw_str_bytes
        .saturating_mul(6)
        .saturating_add(str_count.saturating_mul(160))
        .saturating_add(frame.markers.len().saturating_mul(256))
        .saturating_add(512);
    if upper_bound > MAX_FRAME_BYTES {
        let text_bytes = canonical_text_frame_bytes(frame);
        check_enc_limit("frame.bytes", text_bytes, MAX_FRAME_BYTES)?;
        let bin_bytes = crate::binary::canonical_binary_frame_bytes(frame);
        check_enc_limit("binary.frame.bytes", bin_bytes, MAX_FRAME_BYTES)?;
    }
    Ok(())
}

pub(crate) fn validate_symbols(symbols: &[SymbolRecord]) -> Result<(), EncodeError> {
    if symbols.is_empty() {
        return Err(EncodeError::EmptySymbols);
    }
    check_enc_limit("symbols", symbols.len(), MAX_SYMBOLS)?;
    for s in symbols {
        if is_blank_or_invisible(&s.file) {
            return Err(EncodeError::InvalidSymbol {
                reason: "symbol.file must not be empty".to_owned(),
            });
        }
        if let Some(sym) = &s.symbol {
            require_nonempty_pin("symbol.symbol", sym)?;
        }
        if is_blank_or_invisible(&s.kind) {
            return Err(EncodeError::InvalidSymbol {
                reason: "symbol.kind must not be empty".to_owned(),
            });
        }
        if s.start_line == 0 {
            return Err(EncodeError::InvalidSymbol {
                reason: "symbol start_line must be >= 1 (1-based inclusive)".to_owned(),
            });
        }
        if s.start_line > s.end_line {
            return Err(EncodeError::InvalidSymbol {
                reason: format!(
                    "symbol start_line ({}) > end_line ({})",
                    s.start_line, s.end_line
                ),
            });
        }
        if let Some(sig_text) = &s.signature
            && is_blank_or_invisible(sig_text)
        {
            return Err(EncodeError::InvalidSymbol {
                reason: "symbol.signature must not be blank or invisible".to_owned(),
            });
        }
        if let Some(sig) = &s.sig_hash {
            require_hash_pin("symbol.sig_hash", sig)?;
        }
        if let Some(body) = &s.body_hash {
            require_hash_pin("symbol.body_hash", body)?;
        }
        if let Some(doc) = &s.doc_hash {
            require_hash_pin("symbol.doc_hash", doc)?;
        }
        if let Some(MatchKind::Other(other)) = &s.match_kind {
            require_nonempty_pin("symbol.match_kind", other)?;
            if matches!(other.as_str(), "name" | "sig" | "body" | "doc") {
                return Err(EncodeError::InvalidSymbol {
                    reason: format!(
                        "MatchKind::Other(\"{other}\") collides with canonical MatchKind variant"
                    ),
                });
            }
        }
        check_enc_limit("symbol.imports", s.imports.len(), MAX_IMPORTS_PER_SYMBOL)?;
        for imp in &s.imports {
            if is_blank_or_invisible(imp) {
                return Err(EncodeError::InvalidSymbol {
                    reason: "symbol.imports entry must not be blank or invisible".to_owned(),
                });
            }
        }
        if let Some(src) = &s.body_preview {
            check_enc_limit("symbol.body_preview", src.len(), MAX_STRING_BYTES)?;
        }
    }
    Ok(())
}

pub(crate) fn check_frame_strings<E>(
    frame: &Frame,
    mut check: impl FnMut(&str) -> Result<(), E>,
) -> Result<(), E> {
    if let Some(v) = &frame.header.version {
        check(v)?;
    }
    check(&frame.header.task)?;
    for c in &frame.header.inv {
        check(c)?;
    }
    check(&frame.header.loop_signal.action)?;
    match &frame.body {
        FrameBody::Empty => {}
        FrameBody::Symbols(symbols) => {
            for s in symbols {
                check(&s.file)?;
                if let Some(sym) = &s.symbol {
                    check(sym)?;
                }
                check(&s.kind)?;
                if let Some(h) = &s.sig_hash {
                    check(h)?;
                }
                if let Some(h) = &s.body_hash {
                    check(h)?;
                }
                if let Some(h) = &s.doc_hash {
                    check(h)?;
                }
                if let Some(MatchKind::Other(other)) = &s.match_kind {
                    check(other)?;
                }
                if let Some(sig) = &s.signature {
                    check(sig)?;
                }
                for imp in &s.imports {
                    check(imp)?;
                }
                if let Some(src) = &s.body_preview {
                    check(src)?;
                }
            }
        }
        FrameBody::Navigation(nav) => {
            check(&nav.root)?;
            for g in &nav.groups {
                check(&g.kind)?;
                for e in &g.entries {
                    check(&e.target)?;
                    for t in &e.taint {
                        check(t)?;
                    }
                }
            }
        }
        FrameBody::NotFound { query, .. } => check(query)?,
        FrameBody::Edit(edit) => {
            check(&edit.symbol_id)?;
            check(&edit.expected_sig_hash)?;
            check(&edit.expected_body_hash)?;
            check(&edit.patch_kind)?;
            if let Some(h) = &edit.new_sig_hash {
                check(h)?;
            }
            if let Some(h) = &edit.new_body_hash {
                check(h)?;
            }
            if let Some(c) = &edit.cutover {
                check(&c.staged_cutover_id)?;
                check(&c.symbol_id)?;
                check(&c.signature_hash)?;
                check(&c.body_hash)?;
                check(&c.pre_hash)?;
                check(&c.post_hash)?;
            }
            if let Some(p) = &edit.payload {
                check(p)?;
            }
        }
        FrameBody::Cutover(c) => {
            check(&c.staged_cutover_id)?;
            check(&c.symbol_id)?;
            check(&c.signature_hash)?;
            check(&c.body_hash)?;
            check(&c.pre_hash)?;
            check(&c.post_hash)?;
        }
        FrameBody::EgoMap(ego) => {
            check(&ego.focus)?;
            for n in &ego.nodes {
                check(&n.id)?;
            }
            for e in &ego.edges {
                check(&e.from)?;
                check(&e.to)?;
                check(&e.kind)?;
                for t in &e.taint {
                    check(t)?;
                }
            }
            for c in &ego.next_hops {
                check(&c.target)?;
                check(&c.cue_code)?;
            }
        }
        FrameBody::Slice(slice) => {
            check(&slice.slice_id)?;
            for e in &slice.entries {
                check(&e.id.repo)?;
                check(&e.id.pkg)?;
                check(&e.id.path)?;
                check(&e.id.sym)?;
                check(&e.kind)?;
            }
        }
        FrameBody::Error(err) => {
            check(&err.code)?;
            if let Some(s) = &err.subject {
                check(s)?;
            }
        }
        FrameBody::Aspect(aspect) => {
            for s in &aspect.sigils {
                check(s)?;
            }
            for t in &aspect.taint {
                check(t)?;
            }
            for m in &aspect.motifs {
                check(m)?;
            }
        }
        FrameBody::Strain(strain) => {
            check(&strain.subject)?;
        }
    }
    for marker in &frame.markers {
        match marker {
            Marker::None { scope, kind, .. }
            | Marker::Unknown { scope, kind, .. }
            | Marker::Unsearched { scope, kind, .. } => {
                check(scope)?;
                if let Some(k) = kind {
                    check(k)?;
                }
            }
            Marker::Quarantined {
                sym,
                sig_hash,
                body_hash,
            } => {
                check(sym)?;
                if let Some(h) = sig_hash {
                    check(h)?;
                }
                if let Some(h) = body_hash {
                    check(h)?;
                }
            }
            Marker::Stale { sym, reason } | Marker::Suspended { sym, reason } => {
                check(sym)?;
                if let Some(r) = reason {
                    check(r)?;
                }
            }
            Marker::Tally(t) => {
                check(&t.tally_id)?;
                check(&t.subject)?;
                check(&t.digest)?;
                if let Some(tool) = &t.tool {
                    check(tool)?;
                }
                if let Some(rid) = &t.run_id {
                    check(rid)?;
                }
            }
            Marker::Hearsay(h) => {
                check(&h.subject)?;
                check(&h.claim)?;
                if let Some(src) = &h.source {
                    check(src)?;
                }
            }
            Marker::Tremor(t) => {
                check(&t.subject)?;
                if let Some(a) = &t.aspect_digest {
                    check(a)?;
                }
                if let Some(rid) = &t.run_id {
                    check(rid)?;
                }
                if let Some(m) = &t.model {
                    check(m)?;
                }
            }
            Marker::Foil(f) => {
                check(&f.foil_id)?;
                check(&f.target_symbol)?;
                check(&f.mutation_kind)?;
                check(&f.digest)?;
            }
        }
    }
    Ok(())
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

struct MatchSink<'a> {
    expected: &'a [u8],
    pos: usize,
    matched: bool,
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

fn contains_raw_line_break(s: &str) -> bool {
    s.contains('\n') || s.contains('\r') || s.contains('\u{2028}') || s.contains('\u{2029}')
}

/// Decode a standalone compact `@aspect` wire line into an [`AspectDigest`].
pub fn decode_aspect_line(line: &str) -> Result<AspectDigest, DecodeError> {
    check_dec_limit("aspect.bytes", line.len(), MAX_ASPECT_COMPACT_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: 1,
            message: "unescaped line separator in @aspect line".to_owned(),
        });
    }
    parse_aspect(line, 1)
}

/// Validate and encode a standalone `@tremor` wire line.
pub fn encode_tremor_line(tremor: &Tremor) -> Result<String, EncodeError> {
    validate_tremor(tremor)?;
    let mut out = String::new();
    encode_tremor(&mut out, tremor);
    Ok(out)
}

/// Decode a standalone `@tremor` wire line into a [`Tremor`].
pub fn decode_tremor_line(line: &str) -> Result<Tremor, DecodeError> {
    check_dec_limit("tremor.bytes", line.len(), MAX_MARKER_LINE_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: 1,
            message: "unescaped line separator in @tremor line".to_owned(),
        });
    }
    parse_tremor(line, 1)
}

/// Validate and encode a standalone `@strain` wire line.
pub fn encode_strain_line(strain: &Strain) -> Result<String, EncodeError> {
    validate_strain(strain)?;
    let mut out = String::new();
    encode_strain(&mut out, strain);
    Ok(out)
}

/// Decode a standalone `@strain` wire line into a [`Strain`].
pub fn decode_strain_line(line: &str) -> Result<Strain, DecodeError> {
    check_dec_limit("strain.bytes", line.len(), MAX_MARKER_LINE_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: 1,
            message: "unescaped line separator in @strain line".to_owned(),
        });
    }
    parse_strain(line, 1)
}

/// Validate and encode a standalone `@foil` wire line (mandatory `sim=true`).
pub fn encode_foil_line(foil: &Foil) -> Result<String, EncodeError> {
    validate_foil(foil)?;
    let mut out = String::new();
    encode_foil(&mut out, foil);
    Ok(out)
}

/// Decode a standalone `@foil` wire line into a [`Foil`], rejecting missing/false/duplicate `sim=`.
pub fn decode_foil_line(line: &str) -> Result<Foil, DecodeError> {
    check_dec_limit("foil.bytes", line.len(), MAX_MARKER_LINE_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: 1,
            message: "unescaped line separator in @foil line".to_owned(),
        });
    }
    parse_foil(line, 1)
}

pub(crate) fn validate_foil(foil: &Foil) -> Result<(), EncodeError> {
    if !foil.sim {
        return Err(EncodeError::InvalidFoil {
            reason: "@foil requires mandatory sim=true (Pitch #7 Threat 4)".to_owned(),
        });
    }
    if is_blank_or_invisible(&foil.foil_id) {
        return Err(EncodeError::InvalidFoil {
            reason: "foil_id must not be empty".to_owned(),
        });
    }
    check_enc_limit("foil.id", foil.foil_id.len(), MAX_TREMOR_FIELD_BYTES)?;
    if is_blank_or_invisible(&foil.target_symbol) {
        return Err(EncodeError::InvalidFoil {
            reason: "target_symbol must not be empty".to_owned(),
        });
    }
    check_enc_limit(
        "foil.target",
        foil.target_symbol.len(),
        MAX_TREMOR_FIELD_BYTES,
    )?;
    if is_blank_or_invisible(&foil.mutation_kind) {
        return Err(EncodeError::InvalidFoil {
            reason: "mutation_kind must not be empty".to_owned(),
        });
    }
    check_enc_limit(
        "foil.kind",
        foil.mutation_kind.len(),
        MAX_TREMOR_FIELD_BYTES,
    )?;
    if !is_valid_tally_digest(&foil.digest) {
        return Err(EncodeError::InvalidFoil {
            reason: format!("invalid cryptographic foil digest `{}`", foil.digest),
        });
    }
    Ok(())
}

pub(crate) fn validate_unit_float(field: &'static str, v: f64) -> Result<(), EncodeError> {
    if !v.is_finite() || !(0.0..=1.0).contains(&v) || (v == 0.0 && v.is_sign_negative()) {
        return Err(EncodeError::InvalidFloat {
            field,
            message: format!("must be a finite non-negative float in [0.0, 1.0], got {v}"),
        });
    }
    Ok(())
}

pub(crate) fn validate_nonneg_float(field: &'static str, v: f64) -> Result<(), EncodeError> {
    if !v.is_finite() || v < 0.0 || (v == 0.0 && v.is_sign_negative()) {
        return Err(EncodeError::InvalidFloat {
            field,
            message: format!("must be a finite non-negative float, got {v}"),
        });
    }
    Ok(())
}

pub(crate) fn validate_canonical_aspect_digest(aspect: &str) -> Result<(), String> {
    let parsed = decode_aspect_line(aspect).map_err(|e| format!("{e}"))?;
    let canonical = encode_aspect_compact(&parsed).map_err(|e| format!("{e}"))?;
    if canonical != aspect {
        return Err(format!(
            "non-canonical @aspect encoding (expected `{canonical}`)"
        ));
    }
    Ok(())
}

pub(crate) fn validate_tremor(tremor: &Tremor) -> Result<(), EncodeError> {
    require_nonempty_pin("tremor.subject", &tremor.subject)?;
    check_enc_limit(
        "tremor.subject",
        tremor.subject.len(),
        MAX_TREMOR_FIELD_BYTES,
    )?;
    validate_nonneg_float("tremor.value", tremor.value)?;
    if let Some(aspect) = &tremor.aspect_digest {
        require_nonempty_pin("tremor.aspect", aspect)?;
        check_enc_limit("tremor.aspect", aspect.len(), MAX_ASPECT_COMPACT_BYTES)?;
        validate_canonical_aspect_digest(aspect).map_err(|e| EncodeError::OrthViolation {
            reason: format!("invalid tremor.aspect_digest (must be canonical @aspect wire): {e}"),
        })?;
    }
    if let Some(run_id) = &tremor.run_id {
        require_nonempty_pin("tremor.run_id", run_id)?;
        check_enc_limit("tremor.run_id", run_id.len(), MAX_TREMOR_FIELD_BYTES)?;
    }
    if let Some(model) = &tremor.model {
        require_nonempty_pin("tremor.model", model)?;
        check_enc_limit("tremor.model", model.len(), MAX_TREMOR_FIELD_BYTES)?;
    }
    if let Some(baseline) = tremor.baseline {
        validate_nonneg_float("tremor.baseline", baseline)?;
    }
    Ok(())
}

pub(crate) fn validate_strain(strain: &Strain) -> Result<(), EncodeError> {
    require_nonempty_pin("strain.subject", &strain.subject)?;
    check_enc_limit(
        "strain.subject",
        strain.subject.len(),
        MAX_TREMOR_FIELD_BYTES,
    )?;
    validate_unit_float("strain.score", strain.score)?;
    if strain.window == 0 {
        return Err(EncodeError::InvalidStrain {
            reason: "strain.window must be >= 1".to_owned(),
        });
    }
    check_enc_limit(
        "strain.window",
        strain.window as usize,
        MAX_STRAIN_WINDOW as usize,
    )?;
    check_enc_limit(
        "strain.tremor_count",
        strain.tremor_count as usize,
        MAX_STRAIN_WINDOW as usize,
    )?;
    if strain.tremor_count > strain.window {
        return Err(EncodeError::InvalidStrain {
            reason: format!(
                "strain.tremor_count ({}) exceeds strain.window ({})",
                strain.tremor_count, strain.window
            ),
        });
    }
    if strain.tremor_count == 0 {
        if strain.score > 0.0 {
            return Err(EncodeError::InvalidStrain {
                reason: format!(
                    "strain.score must be 0.0 when strain.tremor_count is 0, got {}",
                    strain.score
                ),
            });
        }
        if strain.top_kind.is_some() {
            return Err(EncodeError::InvalidStrain {
                reason: "strain.top_kind must be absent when strain.tremor_count is 0".to_owned(),
            });
        }
        if strain.trend != StrainTrend::Steady {
            return Err(EncodeError::InvalidStrain {
                reason: format!(
                    "strain.trend must be steady when strain.tremor_count is 0, got {}",
                    strain.trend.as_str()
                ),
            });
        }
    } else if strain.score == 0.0 {
        if strain.top_kind.is_some() {
            return Err(EncodeError::InvalidStrain {
                reason: "strain.top_kind must be absent when strain.score is 0.0".to_owned(),
            });
        }
        if strain.trend != StrainTrend::Steady {
            return Err(EncodeError::InvalidStrain {
                reason: format!(
                    "strain.trend must be steady when strain.score is 0.0, got {}",
                    strain.trend.as_str()
                ),
            });
        }
    } else if strain.top_kind.is_none() {
        return Err(EncodeError::InvalidStrain {
            reason: "strain.top_kind is required when strain.score > 0.0".to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn validate_aspect(aspect: &AspectDigest) -> Result<(), EncodeError> {
    check_enc_limit("aspect.sigils", aspect.sigils.len(), MAX_ASPECT_SIGILS)?;
    check_enc_limit("aspect.taint", aspect.taint.len(), MAX_ASPECT_TAINT)?;
    check_enc_limit("aspect.motifs", aspect.motifs.len(), MAX_ASPECT_MOTIFS)?;
    let mut seen_sigils = std::collections::HashSet::with_capacity(aspect.sigils.len());
    for s in &aspect.sigils {
        require_nonempty_pin("aspect.sigils", s)?;
        if !seen_sigils.insert(s.as_str()) {
            return Err(EncodeError::OrthViolation {
                reason: format!("duplicate aspect.sigils entry `{s}`"),
            });
        }
    }
    let mut seen_taint = std::collections::HashSet::with_capacity(aspect.taint.len());
    for t in &aspect.taint {
        require_nonempty_pin("aspect.taint", t)?;
        if !seen_taint.insert(t.as_str()) {
            return Err(EncodeError::OrthViolation {
                reason: format!("duplicate aspect.taint entry `{t}`"),
            });
        }
    }
    let mut seen_motifs = std::collections::HashSet::with_capacity(aspect.motifs.len());
    for m in &aspect.motifs {
        require_nonempty_pin("aspect.motifs", m)?;
        if !seen_motifs.insert(m.as_str()) {
            return Err(EncodeError::OrthViolation {
                reason: format!("duplicate aspect.motifs entry `{m}`"),
            });
        }
    }
    check_enc_limit(
        "aspect.bytes",
        canonical_aspect_bytes(aspect),
        MAX_ASPECT_COMPACT_BYTES,
    )?;
    Ok(())
}

pub(crate) fn validate_tally(tally: &Tally) -> Result<(), EncodeError> {
    require_nonempty_pin("tally_id", &tally.tally_id)?;
    check_enc_limit("tally.id", tally.tally_id.len(), MAX_TREMOR_FIELD_BYTES)?;
    require_nonempty_pin("subject", &tally.subject)?;
    check_enc_limit("tally.subject", tally.subject.len(), MAX_TREMOR_FIELD_BYTES)?;
    if !is_valid_tally_digest(&tally.digest) {
        return Err(EncodeError::InvalidTallyDigest {
            raw: tally.digest.clone(),
        });
    }
    if let Some(tool) = &tally.tool {
        require_nonempty_pin("tool", tool)?;
        check_enc_limit("tally.tool", tool.len(), MAX_TREMOR_FIELD_BYTES)?;
    }
    if let Some(run_id) = &tally.run_id {
        require_nonempty_pin("run_id", run_id)?;
        check_enc_limit("tally.run_id", run_id.len(), MAX_TREMOR_FIELD_BYTES)?;
    }
    match tally.kind {
        TallyKind::LeylineHash => {
            if tally.tool.is_some() || tally.run_id.is_some() {
                return Err(EncodeError::OrthViolation {
                    reason: "@tally kind=leyline_hash must not carry `tool` or `run_id`".to_owned(),
                });
            }
        }
        TallyKind::SignedEpitaph => {
            if tally.run_id.is_none() {
                return Err(EncodeError::MissingHashPin { field: "run_id" });
            }
            if tally.tool.is_some() {
                return Err(EncodeError::OrthViolation {
                    reason: "@tally kind=signed_epitaph must not carry `tool`".to_owned(),
                });
            }
        }
        TallyKind::ToolReceipt => {
            if tally.tool.is_none() {
                return Err(EncodeError::MissingHashPin { field: "tool" });
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_hearsay(hearsay: &Hearsay) -> Result<(), EncodeError> {
    require_nonempty_pin("subject", &hearsay.subject)?;
    check_enc_limit(
        "hearsay.subject",
        hearsay.subject.len(),
        MAX_TREMOR_FIELD_BYTES,
    )?;
    require_nonempty_pin("claim", &hearsay.claim)?;
    check_enc_limit("hearsay.claim", hearsay.claim.len(), MAX_TREMOR_FIELD_BYTES)?;
    if let Some(source) = &hearsay.source {
        require_nonempty_pin("source", source)?;
        check_enc_limit("hearsay.source", source.len(), MAX_TREMOR_FIELD_BYTES)?;
    }
    Ok(())
}

pub(crate) fn validate_navigation(nav: &NavFrame) -> Result<(), EncodeError> {
    require_nonempty_pin("nav.root", &nav.root)?;
    check_enc_limit("nav.groups", nav.groups.len(), MAX_EDGE_GROUPS)?;
    let mut seen_groups = std::collections::HashSet::with_capacity(nav.groups.len());
    for group in &nav.groups {
        require_nonempty_pin("group.kind", &group.kind)?;
        if !seen_groups.insert((
            group.provenance,
            group.direction,
            group.kind.as_str(),
            group.unit,
        )) {
            return Err(EncodeError::InconsistentTruncation {
                message: format!(
                    "duplicate EdgeGroup ({:?}, {:?}, `{}`, {:?})",
                    group.provenance, group.direction, group.kind, group.unit
                ),
            });
        }
        check_enc_limit("group.entries", group.entries.len(), MAX_EDGES_PER_GROUP)?;
        let mut seen_targets = std::collections::HashSet::with_capacity(group.entries.len());
        for edge in &group.entries {
            require_nonempty_pin("edge.target", &edge.target)?;
            if !seen_targets.insert(edge.target.as_str()) {
                return Err(EncodeError::InconsistentTruncation {
                    message: format!("duplicate NavEdge target `{}` in EdgeGroup", edge.target),
                });
            }
            if edge.count == 0 {
                return Err(EncodeError::ZeroMultiplicity {
                    target: edge.target.clone(),
                });
            }
            check_enc_limit("edge.taint", edge.taint.len(), MAX_TAINT_LABELS)?;
            let mut seen_taint = std::collections::HashSet::with_capacity(edge.taint.len());
            for t in &edge.taint {
                require_nonempty_pin("edge.taint", t)?;
                if !seen_taint.insert(t.as_str()) {
                    return Err(EncodeError::OrthViolation {
                        reason: format!("duplicate taint label `{t}` on NavEdge `{}`", edge.target),
                    });
                }
            }
        }
        let displayed_peers = group.entries.len();
        if group.total_peers < displayed_peers {
            return Err(EncodeError::InconsistentTruncation {
                message: format!(
                    "total_peers ({}) < displayed_peers ({displayed_peers})",
                    group.total_peers
                ),
            });
        }
        let displayed_units = group
            .entries
            .iter()
            .try_fold(0u64, |acc, e| acc.checked_add(u64::from(e.count)))
            .ok_or_else(|| EncodeError::InconsistentTruncation {
                message: "displayed_units overflowed u64".to_owned(),
            })?;
        let omitted = group.total_peers - displayed_peers;
        if omitted == 0 {
            if group.total_units != displayed_units {
                return Err(EncodeError::InconsistentTruncation {
                    message: format!(
                        "uncapped group has total_units ({}) != displayed_units ({displayed_units})",
                        group.total_units
                    ),
                });
            }
        } else {
            let min_total_units = displayed_units.checked_add(omitted as u64).ok_or_else(|| {
                EncodeError::InconsistentTruncation {
                    message: "minimum total_units overflowed u64".to_owned(),
                }
            })?;
            if group.total_units < min_total_units {
                return Err(EncodeError::InconsistentTruncation {
                    message: format!(
                        "total_units ({}) < displayed_units ({displayed_units}) + omitted ({omitted})",
                        group.total_units
                    ),
                });
            }
        }
    }
    Ok(())
}

fn require_hash_pin(field: &'static str, value: &str) -> Result<(), EncodeError> {
    require_nonempty_pin(field, value)?;
    if !is_valid_hash_pin(value) {
        return Err(EncodeError::InvalidCutover {
            reason: format!(
                "invalid hash pin for {field}: `{value}` (expected 8..=128 even lowercase hex digits or alg:hex digest)"
            ),
        });
    }
    Ok(())
}

pub(crate) fn validate_edit(edit: &EditFrame) -> Result<(), EncodeError> {
    require_nonempty_pin("symbol_id", &edit.symbol_id)?;
    require_hash_pin("expected_sig_hash", &edit.expected_sig_hash)?;
    require_hash_pin("expected_body_hash", &edit.expected_body_hash)?;
    require_nonempty_pin("patch_kind", &edit.patch_kind)?;
    if let Some(s) = &edit.new_sig_hash {
        require_hash_pin("new_sig_hash", s)?;
    }
    if let Some(b) = &edit.new_body_hash {
        require_hash_pin("new_body_hash", b)?;
    }
    let has_new = edit.new_sig_hash.is_some() || edit.new_body_hash.is_some();
    let sig_unchanged = edit
        .new_sig_hash
        .as_deref()
        .is_none_or(|s| s == edit.expected_sig_hash);
    let body_unchanged = edit
        .new_body_hash
        .as_deref()
        .is_none_or(|b| b == edit.expected_body_hash);
    if has_new && sig_unchanged && body_unchanged {
        return Err(EncodeError::InvalidCutover {
            reason: "@edit is a no-op self-edit (new hash pins match expected pins)".to_owned(),
        });
    }
    if let Some(cut) = &edit.cutover {
        validate_cutover(cut)?;
        if cut.symbol_id != edit.symbol_id {
            return Err(EncodeError::InvalidCutover {
                reason: format!(
                    "embedded @cutover symbol_id `{}` does not match @edit symbol_id `{}`",
                    cut.symbol_id, edit.symbol_id
                ),
            });
        }
        if cut.signature_hash != edit.expected_sig_hash {
            return Err(EncodeError::InvalidCutover {
                reason: format!(
                    "embedded @cutover signature_hash `{}` does not match @edit expected_sig_hash `{}`",
                    cut.signature_hash, edit.expected_sig_hash
                ),
            });
        }
        if cut.body_hash != edit.expected_body_hash {
            return Err(EncodeError::InvalidCutover {
                reason: format!(
                    "embedded @cutover body_hash `{}` does not match @edit expected_body_hash `{}`",
                    cut.body_hash, edit.expected_body_hash
                ),
            });
        }
        if edit.new_body_hash.is_some() && cut.pre_hash != edit.expected_body_hash {
            return Err(EncodeError::InvalidCutover {
                reason: format!(
                    "embedded @cutover pre_hash `{}` does not match @edit expected_body_hash `{}`",
                    cut.pre_hash, edit.expected_body_hash
                ),
            });
        }
        if edit.new_body_hash.is_none()
            && edit.new_sig_hash.is_some()
            && cut.pre_hash != edit.expected_sig_hash
        {
            return Err(EncodeError::InvalidCutover {
                reason: format!(
                    "embedded @cutover pre_hash `{}` does not match @edit expected_sig_hash `{}`",
                    cut.pre_hash, edit.expected_sig_hash
                ),
            });
        }
        if edit.new_body_hash.is_none()
            && edit.new_sig_hash.is_none()
            && cut.pre_hash != edit.expected_body_hash
            && cut.pre_hash != edit.expected_sig_hash
        {
            return Err(EncodeError::InvalidCutover {
                reason: format!(
                    "embedded @cutover pre_hash `{}` does not match @edit expected_body_hash `{}` or expected_sig_hash `{}`",
                    cut.pre_hash, edit.expected_body_hash, edit.expected_sig_hash
                ),
            });
        }
        if let Some(nb) = &edit.new_body_hash
            && cut.post_hash != *nb
        {
            return Err(EncodeError::InvalidCutover {
                reason: format!(
                    "embedded @cutover post_hash `{}` does not match @edit new_body_hash `{nb}`",
                    cut.post_hash
                ),
            });
        }
        if edit.new_body_hash.is_none()
            && let Some(ns) = &edit.new_sig_hash
            && cut.post_hash != *ns
        {
            return Err(EncodeError::InvalidCutover {
                reason: format!(
                    "embedded @cutover post_hash `{}` does not match @edit new_sig_hash `{ns}`",
                    cut.post_hash
                ),
            });
        }
    }
    if let Some(payload) = &edit.payload {
        if is_blank_or_invisible(payload) {
            return Err(EncodeError::InvalidCutover {
                reason: "@edit payload must not be empty or blank".to_owned(),
            });
        }
        check_enc_limit("edit.payload", payload.len(), MAX_STRING_BYTES)?;
    }
    if !has_new && edit.cutover.is_none() && edit.payload.is_none() {
        return Err(EncodeError::InvalidCutover {
            reason:
                "@edit must carry at least one of new_sig_hash, new_body_hash, cutover, or payload"
                    .to_owned(),
        });
    }
    Ok(())
}

pub(crate) fn validate_slice(slice: &FederatedSlice) -> Result<(), EncodeError> {
    require_nonempty_pin("slice.id", &slice.slice_id)?;
    check_enc_limit("slice.entries", slice.entries.len(), MAX_SLICE_ENTRIES)?;
    if slice.total_items < slice.entries.len() {
        return Err(EncodeError::InconsistentTruncation {
            message: format!(
                "slice total_items ({}) < displayed ({})",
                slice.total_items,
                slice.entries.len()
            ),
        });
    }
    let mut seen_ids = std::collections::HashSet::with_capacity(slice.entries.len());
    for entry in &slice.entries {
        require_nonempty_pin("slice.entry.repo", &entry.id.repo)?;
        require_nonempty_pin("slice.entry.pkg", &entry.id.pkg)?;
        require_nonempty_pin("slice.entry.path", &entry.id.path)?;
        require_nonempty_pin("slice.entry.sym", &entry.id.sym)?;
        require_nonempty_pin("slice.entry.kind", &entry.kind)?;
        if !seen_ids.insert((
            entry.id.repo.as_str(),
            entry.id.pkg.as_str(),
            entry.id.path.as_str(),
            entry.id.sym.as_str(),
        )) {
            return Err(EncodeError::InconsistentTruncation {
                message: format!(
                    "duplicate FederatedId `{}::{}::{}:{}` in @slice",
                    entry.id.repo, entry.id.pkg, entry.id.path, entry.id.sym
                ),
            });
        }
    }
    Ok(())
}

pub(crate) fn validate_cutover(cut: &StagedCutover) -> Result<(), EncodeError> {
    require_nonempty_pin("staged_cutover_id", &cut.staged_cutover_id)?;
    require_nonempty_pin("symbol_id", &cut.symbol_id)?;
    require_hash_pin("signature_hash", &cut.signature_hash)?;
    require_hash_pin("body_hash", &cut.body_hash)?;
    require_hash_pin("pre_hash", &cut.pre_hash)?;
    require_hash_pin("post_hash", &cut.post_hash)?;
    if cut.pre_hash == cut.post_hash {
        return Err(EncodeError::InvalidCutover {
            reason: format!(
                "@cutover pre_hash and post_hash must differ (`{}`)",
                cut.pre_hash
            ),
        });
    }
    Ok(())
}

#[inline]
fn push_u64<W: TextSink>(out: &mut W, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    // SAFETY: buf[i..] contains only ASCII digits '0'..='9'.
    let s = unsafe { std::str::from_utf8_unchecked(&buf[i..]) };
    out.push_str(s);
}

pub(crate) fn validate_ego_map(ego: &EgoMap) -> Result<(), EncodeError> {
    require_nonempty_pin("ego.focus", &ego.focus)?;
    if ego.max_hops == 0 || ego.max_hops > MAX_EGO_HOPS {
        return Err(EncodeError::InvalidEgoHop {
            message: format!("max_hops ({}) must be in 1..={MAX_EGO_HOPS}", ego.max_hops),
        });
    }
    check_enc_limit("ego.nodes", ego.nodes.len(), MAX_EGO_NODES)?;
    check_enc_limit("ego.edges", ego.edges.len(), MAX_EGO_EDGES)?;
    check_enc_limit("ego.next_hops", ego.next_hops.len(), MAX_ATTENTION_CUES)?;
    let mut node_ids = std::collections::HashSet::with_capacity(ego.nodes.len());
    let mut focus_hop = None;
    for n in &ego.nodes {
        require_nonempty_pin("ego.node.id", &n.id)?;
        if !node_ids.insert(n.id.as_str()) {
            return Err(EncodeError::InvalidEgoHop {
                message: format!("duplicate @ego node id `{}`", n.id),
            });
        }
        if n.hop > ego.max_hops {
            return Err(EncodeError::InvalidEgoHop {
                message: format!(
                    "node `{}` hop ({}) exceeds max_hops ({})",
                    n.id, n.hop, ego.max_hops
                ),
            });
        }
        if n.id == ego.focus {
            focus_hop = Some(n.hop);
        } else if n.hop == 0 {
            return Err(EncodeError::InvalidEgoHop {
                message: format!(
                    "non-focus @ego node `{}` must have hop >= 1, got hop=0",
                    n.id
                ),
            });
        }
    }
    match focus_hop {
        None => {
            return Err(EncodeError::InvalidEgoHop {
                message: format!("@ego focus `{}` not found in ego.nodes", ego.focus),
            });
        }
        Some(hop) if hop != 0 => {
            return Err(EncodeError::InvalidEgoHop {
                message: format!("@ego focus `{}` must have hop=0, got hop={hop}", ego.focus),
            });
        }
        Some(_) => {}
    }
    let mut seen_edges = std::collections::HashSet::with_capacity(ego.edges.len());
    let mut adj: std::collections::HashMap<&str, Vec<&str>> =
        std::collections::HashMap::with_capacity(ego.nodes.len());
    for e in &ego.edges {
        require_nonempty_pin("ego.edge.from", &e.from)?;
        require_nonempty_pin("ego.edge.to", &e.to)?;
        require_nonempty_pin("ego.edge.kind", &e.kind)?;
        if e.from == e.to {
            return Err(EncodeError::InvalidEgoHop {
                message: format!(
                    "@ego self-loop edge `{}` -> `{}` is forbidden",
                    e.from, e.to
                ),
            });
        }
        if !node_ids.contains(e.from.as_str()) {
            return Err(EncodeError::InvalidEgoHop {
                message: format!("@ego edge `from` node `{}` not found in ego.nodes", e.from),
            });
        }
        if !node_ids.contains(e.to.as_str()) {
            return Err(EncodeError::InvalidEgoHop {
                message: format!("@ego edge `to` node `{}` not found in ego.nodes", e.to),
            });
        }
        if !seen_edges.insert((e.from.as_str(), e.to.as_str(), e.kind.as_str())) {
            return Err(EncodeError::InvalidEgoHop {
                message: format!(
                    "duplicate @ego edge `{}` -> `{}` kind=`{}`",
                    e.from, e.to, e.kind
                ),
            });
        }
        adj.entry(e.from.as_str()).or_default().push(e.to.as_str());
        adj.entry(e.to.as_str()).or_default().push(e.from.as_str());
        check_enc_limit("ego.edge.taint", e.taint.len(), MAX_TAINT_LABELS)?;
        let mut seen_taint = std::collections::HashSet::with_capacity(e.taint.len());
        for t in &e.taint {
            require_nonempty_pin("ego.edge.taint", t)?;
            if !seen_taint.insert(t.as_str()) {
                return Err(EncodeError::OrthViolation {
                    reason: format!("duplicate taint label `{t}` on @ego edge"),
                });
            }
        }
    }
    validate_ego_reachability(&ego.focus, &ego.nodes, &adj)
        .map_err(|message| EncodeError::InvalidEgoHop { message })?;
    let mut seen_cues = std::collections::HashSet::with_capacity(ego.next_hops.len());
    for c in &ego.next_hops {
        require_nonempty_pin("ego.attention.target", &c.target)?;
        require_nonempty_pin("ego.attention.code", &c.cue_code)?;
        if c.target == ego.focus {
            return Err(EncodeError::InvalidEgoHop {
                message: format!(
                    "@ego current-attention target `{}` must not target focus",
                    c.target
                ),
            });
        }
        if !node_ids.contains(c.target.as_str()) {
            return Err(EncodeError::InvalidEgoHop {
                message: format!(
                    "@ego current-attention target `{}` not found in ego.nodes",
                    c.target
                ),
            });
        }
        if !seen_cues.insert(c.target.as_str()) {
            return Err(EncodeError::InvalidEgoHop {
                message: format!("duplicate @ego current-attention target `{}`", c.target),
            });
        }
    }
    Ok(())
}

pub(crate) fn validate_ego_reachability(
    focus: &str,
    nodes: &[EgoNode],
    adj: &std::collections::HashMap<&str, Vec<&str>>,
) -> Result<(), String> {
    let mut dist: std::collections::HashMap<&str, u8> =
        std::collections::HashMap::with_capacity(nodes.len());
    let mut queue = std::collections::VecDeque::new();
    dist.insert(focus, 0);
    queue.push_back(focus);
    while let Some(u) = queue.pop_front() {
        let d = dist[u];
        if let Some(nbrs) = adj.get(u) {
            for &v in nbrs {
                if !dist.contains_key(v) {
                    dist.insert(v, d.saturating_add(1));
                    queue.push_back(v);
                }
            }
        }
    }
    for n in nodes {
        match dist.get(n.id.as_str()).copied() {
            None => {
                return Err(format!(
                    "@ego node `{}` (hop={}) is unreachable from focus `{focus}`",
                    n.id, n.hop
                ));
            }
            Some(actual) if actual != n.hop => {
                return Err(format!(
                    "@ego node `{}` declares hop={} but shortest-path distance from focus `{focus}` is {actual}",
                    n.id, n.hop
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

#[inline]
fn require_nonempty_pin(field: &'static str, value: &str) -> Result<(), EncodeError> {
    if is_blank_or_invisible(value) {
        return Err(EncodeError::MissingHashPin { field });
    }
    Ok(())
}

fn check_enc_limit(field: &'static str, actual: usize, max: usize) -> Result<(), EncodeError> {
    if actual > max {
        return Err(EncodeError::LimitExceeded { field, actual, max });
    }
    Ok(())
}

fn check_dec_limit(field: &'static str, actual: usize, max: usize) -> Result<(), DecodeError> {
    if actual > max {
        return Err(DecodeError::LimitExceeded { field, actual, max });
    }
    Ok(())
}

fn is_v03_explicit(header: &Header) -> bool {
    header.version.as_deref() == Some(crate::model::PROTOCOL_VERSION)
}

fn encode_unchecked<W: TextSink>(out: &mut W, frame: &Frame) {
    let v03 = is_v03_explicit(&frame.header);
    encode_header(out, &frame.header);
    match &frame.body {
        FrameBody::Empty => {}
        FrameBody::Symbols(symbols) => {
            for sym in symbols {
                out.push('\n');
                encode_symbol(out, sym);
            }
        }
        FrameBody::Navigation(nav) => {
            out.push('\n');
            encode_navigation(out, nav, v03);
        }
        FrameBody::NotFound {
            do_not_infer,
            query,
        } => {
            let _ = write!(out, "\n@not_found do_not_infer={do_not_infer} query=");
            write_atom_to(out, query);
        }
        FrameBody::Edit(edit) => {
            out.push('\n');
            encode_edit(out, edit);
        }
        FrameBody::Cutover(cut) => {
            out.push('\n');
            encode_cutover(out, cut);
        }
        FrameBody::EgoMap(ego) => {
            out.push('\n');
            encode_ego_map(out, ego);
        }
        FrameBody::Slice(slice) => {
            out.push('\n');
            encode_slice(out, slice);
        }
        FrameBody::Error(err) => {
            out.push('\n');
            encode_error(out, err);
        }
        FrameBody::Aspect(aspect) => {
            out.push('\n');
            encode_aspect_to(out, aspect);
        }
        FrameBody::Strain(strain) => {
            out.push('\n');
            encode_strain(out, strain);
        }
    }
    for marker in &frame.markers {
        out.push('\n');
        encode_marker(out, marker);
    }
}

fn encode_header<W: TextSink>(out: &mut W, h: &Header) {
    out.push_str("@ok");
    if let Some(ver) = &h.version {
        out.push('/');
        write_atom_to(out, ver);
    }
    out.push_str(" task=");
    write_atom_to(out, &h.task);
    out.push_str(" updated=");
    push_u64(out, h.updated);
    out.push_str(" inv=[");
    for (i, claim) in h.inv.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_atom_to(out, claim);
    }
    out.push_str("] quarantined=");
    match h.quarantined {
        Some(n) => push_u64(out, n),
        None => out.push('?'),
    }
    out.push_str(" loop=");
    write_atom_to(out, &h.loop_signal.action);
    out.push('(');
    push_u64(out, h.loop_signal.hit_count);
    out.push(')');
    if let Some(act) = h.illocution {
        out.push_str(" act=");
        out.push_str(act.as_str());
    }
    if let Some(dur) = h.durability {
        out.push_str(" dur=");
        out.push_str(dur.as_str());
    }
    if let Some(wager) = h.wager {
        out.push_str(" wager=");
        out.push_str(&format_canonical_float(wager));
    }
}

fn encode_symbol<W: TextSink>(out: &mut W, s: &SymbolRecord) {
    encode_symbol_inner(out, s, false);
}

fn encode_symbol_inner<W: TextSink>(out: &mut W, s: &SymbolRecord, uid_mode: bool) {
    if s.is_primary {
        out.push_str("@sym ");
    }
    write_file_atom_to(out, &s.file);
    if let Some(sym) = &s.symbol {
        out.push(':');
        write_atom_to(out, sym);
    }
    out.push_str(" [");
    write_atom_to(out, &s.kind);
    out.push_str(" L");
    push_u64(out, u64::from(s.start_line));
    out.push('-');
    push_u64(out, u64::from(s.end_line));
    out.push(']');
    if !uid_mode {
        if let Some(sig) = &s.sig_hash {
            out.push_str(" sig=");
            write_atom_to(out, sig);
        }
        if let Some(body) = &s.body_hash {
            out.push_str(" body=");
            write_atom_to(out, body);
        }
        if let Some(doc) = &s.doc_hash {
            out.push_str(" doc=");
            write_atom_to(out, doc);
        }
    }
    if let Some(mk) = &s.match_kind {
        out.push_str(" match=");
        write_atom_to(out, mk.as_str());
    }
    if s.quarantined {
        out.push_str(" quarantined=true");
    }
    if let Some(dur) = s.durability
        && (!uid_mode || dur != Durability::Durable)
    {
        out.push_str(" dur=");
        out.push_str(dur.as_str());
    }
    if let Some(conf) = s.confidence
        && (!uid_mode || conf != Confidence::Exact)
    {
        out.push_str(" conf=");
        out.push_str(conf.as_str());
    }
    if let Some(sig_text) = &s.signature {
        out.push_str(" :: ");
        write_line_text_to(out, sig_text);
    }
    if !s.imports.is_empty() {
        let _ = write!(out, "\n@imports {}", s.imports.len());
        for imp in &s.imports {
            out.push_str("\n  ");
            write_line_text_to(out, imp);
        }
    }
    if let Some(src) = &s.body_preview {
        let _ = write!(out, "\n@src {}\n", src.len());
        out.push_str(src);
    }
}

/// Split `target` at its first single `:` (not part of `::`) into `(file, member)`.
fn split_file_scope(target: &str) -> Option<(&str, &str)> {
    let bytes = target.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            let prev_colon = i > 0 && bytes[i - 1] == b':';
            let next_colon = i + 1 < bytes.len() && bytes[i + 1] == b':';
            if !prev_colon && !next_colon {
                let file = &target[..i];
                let member = &target[i + 1..];
                if !is_blank_or_invisible(file) && !is_blank_or_invisible(member) {
                    return Some((file, member));
                }
                return None;
            }
        }
        i += 1;
    }
    None
}

fn encode_navigation<W: TextSink>(out: &mut W, nav: &NavFrame, v03_explicit: bool) {
    out.push_str("@ ");
    write_atom_to(out, &nav.root);
    for group in &nav.groups {
        out.push('\n');
        encode_edge_group(out, group, v03_explicit);
    }
}

fn encode_taint_list<W: TextSink>(out: &mut W, taint: &[String]) {
    out.push_str(" taint=[");
    for (i, label) in taint.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_atom_to(out, label);
    }
    out.push(']');
}

fn encode_leaf_attrs<W: TextSink>(out: &mut W, edge: &NavEdge) {
    let cnt = edge.count.max(1);
    if cnt > 1 {
        out.push_str(" x");
        push_u64(out, u64::from(cnt));
    }
    if let Some(role) = edge.cpg_role {
        out.push_str(" role=");
        out.push_str(role.as_str());
    }
    if !edge.taint.is_empty() {
        encode_taint_list(out, &edge.taint);
    }
}

fn encode_edge_group<W: TextSink>(out: &mut W, group: &EdgeGroup, v03_explicit: bool) {
    let displayed_peers = group.entries.len();
    let total_peers = group.total_peers.max(displayed_peers);
    let omitted = total_peers - displayed_peers;
    let displayed_units = group
        .entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(u64::from(e.count.max(1))));
    let total_units = if omitted == 0 {
        displayed_units
    } else {
        group
            .total_units
            .max(displayed_units.saturating_add(omitted as u64))
    };

    out.push_str("  ");
    if v03_explicit {
        out.push_str(group.provenance.as_label());
        out.push(' ');
        out.push_str(group.direction.word());
    } else {
        out.push_str(group.provenance.as_str());
        out.push(' ');
        out.push_str(group.direction.arrow());
    }
    out.push(' ');
    write_atom_to(out, &group.kind);
    out.push(' ');

    if omitted == 0 {
        let _ = write!(out, "{total_peers} {}={total_units}", group.unit.as_str());
    } else {
        let _ = write!(
            out,
            "total={total_peers} displayed={displayed_peers} omitted={omitted} {}={total_units}/{displayed_units}",
            group.unit.as_str()
        );
    }

    if v03_explicit {
        // Exp 18 target #1: flatten 4-space/6-space file-scoped indentation blocks
        // to explicit `file:symbol` leaves in v0.3 explicit-framing emission.
        for edge in &group.entries {
            out.push_str("\n    ");
            write_atom_to(out, &edge.target);
            encode_leaf_attrs(out, edge);
        }
        return;
    }

    // v0.2.1 legacy mode: group contiguous runs sharing the same file prefix when run length >= 2.
    let mut i = 0;
    while i < group.entries.len() {
        if let Some((file, _)) = split_file_scope(&group.entries[i].target) {
            let mut j = i + 1;
            while j < group.entries.len() {
                if split_file_scope(&group.entries[j].target).map(|(f, _)| f) == Some(file) {
                    j += 1;
                } else {
                    break;
                }
            }
            if j - i >= 2 {
                out.push_str("\n    ");
                write_atom_to(out, file);
                for edge in &group.entries[i..j] {
                    let (_, member) = split_file_scope(&edge.target).unwrap();
                    out.push_str("\n      ");
                    write_atom_to(out, member);
                    encode_leaf_attrs(out, edge);
                }
                i = j;
                continue;
            }
        }
        let edge = &group.entries[i];
        out.push_str("\n    ");
        write_atom_to(out, &edge.target);
        encode_leaf_attrs(out, edge);
        i += 1;
    }
}

fn encode_edit<W: TextSink>(out: &mut W, edit: &EditFrame) {
    out.push_str("@edit sym=");
    write_atom_to(out, &edit.symbol_id);
    out.push_str(" sig=");
    write_atom_to(out, &edit.expected_sig_hash);
    out.push_str(" body=");
    write_atom_to(out, &edit.expected_body_hash);
    out.push_str(" kind=");
    write_atom_to(out, &edit.patch_kind);
    if let Some(new_sig) = &edit.new_sig_hash {
        out.push_str(" new_sig=");
        write_atom_to(out, new_sig);
    }
    if let Some(new_body) = &edit.new_body_hash {
        out.push_str(" new_body=");
        write_atom_to(out, new_body);
    }
    if let Some(cut) = &edit.cutover {
        out.push('\n');
        encode_cutover(out, cut);
    }
    if let Some(payload) = &edit.payload {
        let _ = write!(out, "\n@src {}\n", payload.len());
        out.push_str(payload);
    }
}

fn encode_cutover<W: TextSink>(out: &mut W, cut: &StagedCutover) {
    out.push_str("@cutover id=");
    write_atom_to(out, &cut.staged_cutover_id);
    out.push_str(" sym=");
    write_atom_to(out, &cut.symbol_id);
    out.push_str(" sig=");
    write_atom_to(out, &cut.signature_hash);
    out.push_str(" body=");
    write_atom_to(out, &cut.body_hash);
    out.push_str(" pre=");
    write_atom_to(out, &cut.pre_hash);
    out.push_str(" post=");
    write_atom_to(out, &cut.post_hash);
    out.push_str(" state=");
    out.push_str(cut.cutover_state.as_str());
}

fn encode_ego_map<W: TextSink>(out: &mut W, ego: &EgoMap) {
    out.push_str("@ego focus=");
    write_atom_to(out, &ego.focus);
    let _ = write!(
        out,
        " hops={} nodes={} edges={} attention={}",
        ego.max_hops,
        ego.nodes.len(),
        ego.edges.len(),
        ego.next_hops.len()
    );
    if ego.omitted_peers > 0 {
        let _ = write!(out, " omitted_peers={}", ego.omitted_peers);
    }
    for n in &ego.nodes {
        out.push_str("\n  node ");
        write_atom_to(out, &n.id);
        let _ = write!(out, " hop={}", n.hop);
        if let Some(role) = n.role {
            out.push_str(" role=");
            out.push_str(role.as_str());
        }
        if let Some(dur) = n.durability {
            out.push_str(" dur=");
            out.push_str(dur.as_str());
        }
        if let Some(conf) = n.confidence {
            out.push_str(" conf=");
            out.push_str(conf.as_str());
        }
    }
    for e in &ego.edges {
        out.push_str("\n  edge ");
        write_atom_to(out, &e.from);
        out.push_str(" -> ");
        write_atom_to(out, &e.to);
        out.push_str(" kind=");
        write_atom_to(out, &e.kind);
        out.push_str(" prov=");
        out.push_str(e.provenance.as_label());
        if let Some(role) = e.role {
            out.push_str(" role=");
            out.push_str(role.as_str());
        }
        if !e.taint.is_empty() {
            encode_taint_list(out, &e.taint);
        }
    }
    for cue in &ego.next_hops {
        out.push_str("\n  current-attention ");
        write_atom_to(out, &cue.target);
        let _ = write!(out, " prio={} code=", cue.priority);
        write_atom_to(out, &cue.cue_code);
    }
}

fn write_federated_id<W: TextSink>(out: &mut W, id: &FederatedId) {
    write_file_atom_to(out, &id.repo);
    out.push_str("::");
    write_file_atom_to(out, &id.pkg);
    out.push_str("::");
    write_file_atom_to(out, &id.path);
    out.push(':');
    write_atom_to(out, &id.sym);
}

fn encode_slice<W: TextSink>(out: &mut W, slice: &FederatedSlice) {
    let displayed = slice.entries.len();
    let total = slice.total_items.max(displayed);
    let omitted = total - displayed;
    out.push_str("@slice id=");
    write_atom_to(out, &slice.slice_id);
    if slice.durability != Durability::Durable {
        out.push_str(" dur=");
        out.push_str(slice.durability.as_str());
    }
    if slice.confidence != Confidence::Exact {
        out.push_str(" conf=");
        out.push_str(slice.confidence.as_str());
    }
    let _ = write!(
        out,
        " total={total} displayed={displayed} omitted={omitted}"
    );
    for entry in &slice.entries {
        out.push_str("\n  ");
        write_federated_id(out, &entry.id);
        out.push_str(" kind=");
        write_atom_to(out, &entry.kind);
        if entry.confidence != Confidence::Exact {
            out.push_str(" conf=");
            out.push_str(entry.confidence.as_str());
        }
        if let Some(role) = entry.role {
            out.push_str(" role=");
            out.push_str(role.as_str());
        }
    }
}

fn encode_error<W: TextSink>(out: &mut W, err: &SymbolicError) {
    out.push_str("@err act=");
    out.push_str(err.illocution.as_str());
    out.push_str(" code=");
    write_atom_to(out, &err.code);
    if let Some(sym) = &err.subject {
        out.push_str(" sym=");
        write_atom_to(out, sym);
    }
    let _ = write!(out, " retryable={}", err.retryable);
}

fn encode_atom_list<W: TextSink>(out: &mut W, items: &[String]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_atom_to(out, item);
    }
    out.push(']');
}

pub(crate) fn encode_aspect(out: &mut String, aspect: &AspectDigest) {
    encode_aspect_to(out, aspect);
}

fn encode_aspect_to<W: TextSink>(out: &mut W, aspect: &AspectDigest) {
    out.push_str("@aspect sig=");
    encode_atom_list(out, &aspect.sigils);
    out.push_str(" taint=");
    encode_atom_list(out, &aspect.taint);
    out.push_str(" motif=");
    encode_atom_list(out, &aspect.motifs);
    if aspect.truncated {
        out.push_str(" trunc=true");
    }
}

fn encode_tally<W: TextSink>(out: &mut W, tally: &Tally) {
    out.push_str("@tally id=");
    write_atom_to(out, &tally.tally_id);
    out.push_str(" kind=");
    out.push_str(tally.kind.as_str());
    out.push_str(" subject=");
    write_atom_to(out, &tally.subject);
    out.push_str(" digest=");
    write_atom_to(out, &tally.digest);
    if let Some(tool) = &tally.tool {
        out.push_str(" tool=");
        write_atom_to(out, tool);
    }
    if let Some(run_id) = &tally.run_id {
        out.push_str(" run_id=");
        write_atom_to(out, run_id);
    }
}

fn encode_hearsay<W: TextSink>(out: &mut W, hearsay: &Hearsay) {
    out.push_str("@hearsay epistemic=hearsay subject=");
    write_atom_to(out, &hearsay.subject);
    out.push_str(" claim=");
    write_atom_to(out, &hearsay.claim);
    if let Some(source) = &hearsay.source {
        out.push_str(" source=");
        write_atom_to(out, source);
    }
}

fn encode_tremor<W: TextSink>(out: &mut W, tremor: &Tremor) {
    out.push_str("@tremor kind=");
    out.push_str(tremor.kind.as_str());
    out.push_str(" subject=");
    write_atom_to(out, &tremor.subject);
    out.push_str(" value=");
    out.push_str(&format_canonical_float(tremor.value));
    if let Some(aspect) = &tremor.aspect_digest {
        out.push_str(" aspect=");
        write_atom_to(out, aspect);
    }
    if let Some(run_id) = &tremor.run_id {
        out.push_str(" run_id=");
        write_atom_to(out, run_id);
    }
    if let Some(model) = &tremor.model {
        out.push_str(" model=");
        write_atom_to(out, model);
    }
    if let Some(baseline) = tremor.baseline {
        out.push_str(" baseline=");
        out.push_str(&format_canonical_float(baseline));
    }
}

fn encode_strain<W: TextSink>(out: &mut W, strain: &Strain) {
    out.push_str("@strain subject=");
    write_atom_to(out, &strain.subject);
    out.push_str(" score=");
    out.push_str(&format_canonical_float(strain.score));
    out.push_str(" trend=");
    out.push_str(strain.trend.as_str());
    let _ = write!(
        out,
        " window={} tremors={}",
        strain.window, strain.tremor_count
    );
    if let Some(top_kind) = strain.top_kind {
        out.push_str(" top_kind=");
        out.push_str(top_kind.as_str());
    }
}

fn encode_foil<W: TextSink>(out: &mut W, foil: &Foil) {
    out.push_str("@foil id=");
    write_atom_to(out, &foil.foil_id);
    let _ = write!(out, " sim={} target=", foil.sim);
    write_atom_to(out, &foil.target_symbol);
    out.push_str(" kind=");
    write_atom_to(out, &foil.mutation_kind);
    out.push_str(" digest=");
    write_atom_to(out, &foil.digest);
}

fn encode_marker<W: TextSink>(out: &mut W, marker: &Marker) {
    match marker {
        Marker::None {
            scope,
            direction,
            kind,
        } => {
            out.push_str("@none scope=");
            encode_scoped_tail(out, scope, *direction, kind.as_deref());
        }
        Marker::Unknown {
            scope,
            direction,
            kind,
        } => {
            out.push_str("@unknown scope=");
            encode_scoped_tail(out, scope, *direction, kind.as_deref());
        }
        Marker::Unsearched {
            scope,
            direction,
            kind,
        } => {
            out.push_str("@unsearched scope=");
            encode_scoped_tail(out, scope, *direction, kind.as_deref());
        }
        Marker::Quarantined {
            sym,
            sig_hash,
            body_hash,
        } => {
            out.push_str("@quarantined sym=");
            write_atom_to(out, sym);
            if let Some(sig) = sig_hash {
                out.push_str(" sig=");
                write_atom_to(out, sig);
            }
            if let Some(body) = body_hash {
                out.push_str(" body=");
                write_atom_to(out, body);
            }
        }
        Marker::Stale { sym, reason } => {
            out.push_str("!stale sym=");
            write_atom_to(out, sym);
            if let Some(r) = reason {
                out.push_str(" reason=");
                write_atom_to(out, r);
            }
        }
        Marker::Suspended { sym, reason } => {
            out.push_str("!suspended sym=");
            write_atom_to(out, sym);
            if let Some(r) = reason {
                out.push_str(" reason=");
                write_atom_to(out, r);
            }
        }
        Marker::Tally(tally) => encode_tally(out, tally),
        Marker::Hearsay(hearsay) => encode_hearsay(out, hearsay),
        Marker::Tremor(tremor) => encode_tremor(out, tremor),
        Marker::Foil(foil) => encode_foil(out, foil),
    }
}

fn encode_scoped_tail<W: TextSink>(
    out: &mut W,
    scope: &str,
    direction: Option<Direction>,
    kind: Option<&str>,
) {
    write_atom_to(out, scope);
    if let Some(dir) = direction {
        out.push_str(" dir=");
        out.push_str(dir.word());
    }
    if let Some(k) = kind {
        out.push_str(" kind=");
        write_atom_to(out, k);
    }
}

// ============================================================================
// Decoder
// ============================================================================

struct Cursor<'a> {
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

    fn peek_line(&self) -> Option<&'a str> {
        if self.is_eof() {
            return None;
        }
        let rest = &self.src[self.pos..];
        match rest.find('\n') {
            Some(idx) => Some(&rest[..idx]),
            None => Some(rest),
        }
    }

    fn next_line(&mut self) -> Option<(usize, &'a str)> {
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

    fn take_verbatim_bytes(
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

/// Decode a Marain wire string (v0.3 or v0.2.1/v0.1) back into a [`Frame`].
pub fn decode(input: &str) -> Result<Frame, DecodeError> {
    decode_inner(input, true, true)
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

fn decode_inner(
    input: &str,
    check_canonical_len: bool,
    allow_default_header: bool,
) -> Result<Frame, DecodeError> {
    check_dec_limit("frame.bytes", input.len(), MAX_FRAME_BYTES)?;
    let mut cur = Cursor::new(input);
    let Some(first_line) = cur.peek_line() else {
        return Err(DecodeError::UnexpectedEof {
            context: "reading header",
        });
    };
    let (line_no, header) = if allow_default_header
        && !first_line.starts_with("@ok")
        && is_headerless_uid_start(first_line)
    {
        let mut h = Header::new("default");
        h.quarantined = None;
        h.loop_signal = LoopSignal::new("ok", 0);
        (1, h)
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
            FrameBody::Navigation(parse_navigation(&mut cur)?)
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

fn expect_prefix<'a>(input: &'a str, prefix: &str, line: usize) -> Result<&'a str, DecodeError> {
    input
        .strip_prefix(prefix)
        .ok_or_else(|| DecodeError::Syntax {
            line,
            message: format!("expected `{prefix}`"),
        })
}

fn parse_u64_prefix<'a>(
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

fn parse_usize_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(usize, &'a str), DecodeError> {
    let (v, rest) = parse_u64_prefix(input, field, line)?;
    let val = usize::try_from(v).map_err(|_| DecodeError::InvalidNumber { line, field })?;
    Ok((val, rest))
}

fn parse_u32_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(u32, &'a str), DecodeError> {
    let (v, rest) = parse_u64_prefix(input, field, line)?;
    let val = u32::try_from(v).map_err(|_| DecodeError::InvalidNumber { line, field })?;
    Ok((val, rest))
}

fn parse_u8_prefix<'a>(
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

fn parse_unit_f64_prefix<'a>(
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

fn parse_nonneg_f64_prefix<'a>(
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

fn parse_bool_prefix<'a>(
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

fn parse_taint_list(input: &str, line: usize) -> Result<(Vec<String>, &str), DecodeError> {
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

fn require_decoded_pin(field: &'static str, value: &str, line: usize) -> Result<(), DecodeError> {
    if is_blank_or_invisible(value) {
        return Err(DecodeError::MissingHashPin { line, field });
    }
    Ok(())
}

fn require_decoded_hash_pin(
    field: &'static str,
    value: &str,
    line: usize,
) -> Result<(), DecodeError> {
    require_decoded_pin(field, value, line)?;
    if !is_valid_hash_pin(value) {
        return Err(DecodeError::Syntax {
            line,
            message: format!(
                "invalid hash pin for {field}: `{value}` (expected 8..=128 even lowercase hex digits or alg:hex digest)"
            ),
        });
    }
    Ok(())
}

fn parse_edit(cur: &mut Cursor<'_>) -> Result<EditFrame, DecodeError> {
    let (line_no, line) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
        context: "reading @edit",
    })?;
    let rest = expect_prefix(line, "@edit ", line_no)?;
    let rest = expect_prefix(rest, "sym=", line_no)?;
    let (symbol_id, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("symbol_id", &symbol_id, line_no)?;

    let rest = rest
        .strip_prefix(" sig=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "expected_sig_hash",
        })?;
    let (expected_sig_hash, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("expected_sig_hash", &expected_sig_hash, line_no)?;

    let rest = rest
        .strip_prefix(" body=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "expected_body_hash",
        })?;
    let (expected_body_hash, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("expected_body_hash", &expected_body_hash, line_no)?;

    let rest = expect_prefix(rest, " kind=", line_no)?;
    let (patch_kind, mut rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("patch_kind", &patch_kind, line_no)?;

    let mut new_sig_hash = None;
    let mut new_body_hash = None;
    while !rest.is_empty() {
        let after_sp = expect_prefix(rest, " ", line_no)?;
        if let Some(v) = after_sp.strip_prefix("new_sig=") {
            if new_sig_hash.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `new_sig=` attribute in @edit".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_hash_pin("new_sig_hash", &a, line_no)?;
            new_sig_hash = Some(a);
            rest = r;
        } else if let Some(v) = after_sp.strip_prefix("new_body=") {
            if new_body_hash.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `new_body=` attribute in @edit".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_hash_pin("new_body_hash", &a, line_no)?;
            new_body_hash = Some(a);
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected attribute in @edit: `{after_sp}`"),
            });
        }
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
        let cut = parse_cutover(cut_line, ln)?;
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
        let (src_line_no, src_hdr) = cur.next_line().unwrap();
        let len_str = expect_prefix(src_hdr, "@src ", src_line_no)?;
        let (byte_len, trailing) = parse_usize_prefix(len_str, "src.bytes", src_line_no)?;
        if !trailing.is_empty() {
            return Err(DecodeError::Syntax {
                line: src_line_no,
                message: format!("unexpected trailing text in @src: `{trailing}`"),
            });
        }
        let body_text = cur.take_verbatim_bytes(byte_len, src_line_no)?;
        if is_blank_or_invisible(&body_text) {
            return Err(DecodeError::Syntax {
                line: src_line_no,
                message: "@edit payload must not be empty or blank".to_owned(),
            });
        }
        Some(body_text)
    } else {
        None
    };

    if !has_new && cutover.is_none() && payload.is_none() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message:
                "@edit must carry at least one of new_sig_hash, new_body_hash, cutover, or payload"
                    .to_owned(),
        });
    }

    Ok(EditFrame {
        symbol_id,
        expected_sig_hash,
        expected_body_hash,
        patch_kind,
        new_sig_hash,
        new_body_hash,
        cutover,
        payload,
    })
}

fn parse_cutover(line: &str, line_no: usize) -> Result<StagedCutover, DecodeError> {
    let rest = expect_prefix(line, "@cutover ", line_no)?;
    let rest = expect_prefix(rest, "id=", line_no)?;
    let (staged_cutover_id, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("staged_cutover_id", &staged_cutover_id, line_no)?;

    let rest = expect_prefix(rest, " sym=", line_no)?;
    let (symbol_id, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("symbol_id", &symbol_id, line_no)?;

    let rest = rest
        .strip_prefix(" sig=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "signature_hash",
        })?;
    let (signature_hash, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("signature_hash", &signature_hash, line_no)?;

    let rest = rest
        .strip_prefix(" body=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "body_hash",
        })?;
    let (body_hash, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("body_hash", &body_hash, line_no)?;

    let rest = rest
        .strip_prefix(" pre=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "pre_hash",
        })?;
    let (pre_hash, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("pre_hash", &pre_hash, line_no)?;

    let rest = rest
        .strip_prefix(" post=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "post_hash",
        })?;
    let (post_hash, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_hash_pin("post_hash", &post_hash, line_no)?;

    let rest = expect_prefix(rest, " state=", line_no)?;
    let (state_str, trailing) = decode_atom_prefix(rest, line_no)?;
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in @cutover: `{trailing}`"),
        });
    }
    let cutover_state = CutoverState::parse(&state_str).ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: format!("unknown cutover state `{state_str}`"),
    })?;
    if pre_hash == post_hash {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("@cutover pre_hash and post_hash must differ (`{pre_hash}`)"),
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

fn parse_ego_map(cur: &mut Cursor<'_>) -> Result<EgoMap, DecodeError> {
    let (line_no, line) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
        context: "reading @ego header",
    })?;
    let rest = expect_prefix(line, "@ego focus=", line_no)?;
    let (focus, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("ego.focus", &focus, line_no)?;
    let rest = expect_prefix(rest, " hops=", line_no)?;
    let (max_hops, rest) = parse_u8_prefix(rest, "ego.hops", line_no)?;
    if max_hops == 0 || max_hops > MAX_EGO_HOPS {
        return Err(DecodeError::LimitExceeded {
            field: "ego.hops",
            actual: usize::from(max_hops),
            max: usize::from(MAX_EGO_HOPS),
        });
    }
    let rest = expect_prefix(rest, " nodes=", line_no)?;
    let (node_count, rest) = parse_usize_prefix(rest, "ego.nodes", line_no)?;
    check_dec_limit("ego.nodes", node_count, MAX_EGO_NODES)?;
    let rest = expect_prefix(rest, " edges=", line_no)?;
    let (edge_count, rest) = parse_usize_prefix(rest, "ego.edges", line_no)?;
    check_dec_limit("ego.edges", edge_count, MAX_EGO_EDGES)?;
    let rest = expect_prefix(rest, " attention=", line_no)?;
    let (attn_count, mut trailing) = parse_usize_prefix(rest, "ego.attention", line_no)?;
    check_dec_limit("ego.attention", attn_count, MAX_ATTENTION_CUES)?;
    let mut omitted_peers: Option<usize> = None;
    while !trailing.is_empty() {
        let sp = expect_prefix(trailing, " ", line_no)?;
        if let Some(v) = sp.strip_prefix("omitted_peers=") {
            if omitted_peers.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `omitted_peers=` attribute in @ego header".to_owned(),
                });
            }
            let (n, rest2) = parse_usize_prefix(v, "ego.omitted_peers", line_no)?;
            omitted_peers = Some(n);
            trailing = rest2;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected trailing text in @ego header: `{trailing}`"),
            });
        }
    }
    let omitted_peers = omitted_peers.unwrap_or(0);

    let mut nodes = Vec::with_capacity(node_count);
    let mut node_ids = std::collections::HashSet::with_capacity(node_count);
    let mut focus_hop = None;
    for _ in 0..node_count {
        let (ln, nline) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
            context: "reading @ego node",
        })?;
        let r = expect_prefix(nline, "  node ", ln)?;
        let (id, r) = decode_atom_prefix(r, ln)?;
        require_decoded_pin("ego.node.id", &id, ln)?;
        if !node_ids.insert(id.clone()) {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("duplicate @ego node id `{id}`"),
            });
        }
        let r = expect_prefix(r, " hop=", ln)?;
        let (hop, mut r) = parse_u8_prefix(r, "ego.node.hop", ln)?;
        if hop > max_hops {
            return Err(DecodeError::LimitExceeded {
                field: "ego.node.hop",
                actual: usize::from(hop),
                max: usize::from(max_hops),
            });
        }
        let mut role = None;
        let mut durability = None;
        let mut confidence = None;
        while !r.is_empty() {
            let sp = expect_prefix(r, " ", ln)?;
            if let Some(v) = sp.strip_prefix("role=") {
                if role.is_some() {
                    return Err(DecodeError::Syntax {
                        line: ln,
                        message: "duplicate `role=` attribute in @ego node".to_owned(),
                    });
                }
                let (tok, rest2) = decode_atom_prefix(v, ln)?;
                role = Some(CpgRole::parse(&tok).ok_or_else(|| DecodeError::Syntax {
                    line: ln,
                    message: format!("unknown CPG role `{tok}`"),
                })?);
                r = rest2;
            } else if let Some(v) = sp.strip_prefix("dur=") {
                if durability.is_some() {
                    return Err(DecodeError::Syntax {
                        line: ln,
                        message: "duplicate `dur=` attribute in @ego node".to_owned(),
                    });
                }
                let (tok, rest2) = decode_atom_prefix(v, ln)?;
                durability = Some(Durability::parse(&tok).ok_or_else(|| DecodeError::Syntax {
                    line: ln,
                    message: format!("unknown durability `{tok}`"),
                })?);
                r = rest2;
            } else if let Some(v) = sp.strip_prefix("conf=") {
                if confidence.is_some() {
                    return Err(DecodeError::Syntax {
                        line: ln,
                        message: "duplicate `conf=` attribute in @ego node".to_owned(),
                    });
                }
                let (tok, rest2) = decode_atom_prefix(v, ln)?;
                confidence = Some(Confidence::parse(&tok).ok_or_else(|| DecodeError::Syntax {
                    line: ln,
                    message: format!("unknown confidence `{tok}`"),
                })?);
                r = rest2;
            } else {
                return Err(DecodeError::Syntax {
                    line: ln,
                    message: format!("unexpected attribute in @ego node: `{sp}`"),
                });
            }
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
                line: line_no,
                message: format!("@ego focus `{focus}` not found in @ego nodes"),
            });
        }
        Some(hop) if hop != 0 => {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("@ego focus `{focus}` must have hop=0, got hop={hop}"),
            });
        }
        Some(_) => {}
    }

    let mut edges = Vec::with_capacity(edge_count);
    let mut seen_edges = std::collections::HashSet::with_capacity(edge_count);
    for _ in 0..edge_count {
        let (ln, eline) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
            context: "reading @ego edge",
        })?;
        let r = expect_prefix(eline, "  edge ", ln)?;
        let (from, r) = decode_atom_prefix(r, ln)?;
        require_decoded_pin("ego.edge.from", &from, ln)?;
        let r = expect_prefix(r, " -> ", ln)?;
        let (to, r) = decode_atom_prefix(r, ln)?;
        require_decoded_pin("ego.edge.to", &to, ln)?;
        let r = expect_prefix(r, " kind=", ln)?;
        let (kind, r) = decode_atom_prefix(r, ln)?;
        require_decoded_pin("ego.edge.kind", &kind, ln)?;
        if from == to {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("@ego self-loop edge `{from}` -> `{to}` is forbidden"),
            });
        }
        if !node_ids.contains(&from) {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("@ego edge `from` node `{from}` not found in @ego nodes"),
            });
        }
        if !node_ids.contains(&to) {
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
        let r = expect_prefix(r, " prov=", ln)?;
        let (prov_tok, mut r) = decode_atom_prefix(r, ln)?;
        let provenance = Provenance::parse(&prov_tok).ok_or_else(|| DecodeError::Syntax {
            line: ln,
            message: format!("unknown provenance `{prov_tok}`"),
        })?;
        let mut role = None;
        let mut taint = Vec::new();
        let mut seen_taint = false;
        while !r.is_empty() {
            let sp = expect_prefix(r, " ", ln)?;
            if let Some(v) = sp.strip_prefix("role=") {
                if role.is_some() {
                    return Err(DecodeError::Syntax {
                        line: ln,
                        message: "duplicate `role=` attribute in @ego edge".to_owned(),
                    });
                }
                let (tok, rest2) = decode_atom_prefix(v, ln)?;
                role = Some(CpgRole::parse(&tok).ok_or_else(|| DecodeError::Syntax {
                    line: ln,
                    message: format!("unknown CPG role `{tok}`"),
                })?);
                r = rest2;
            } else if let Some(v) = sp.strip_prefix("taint=") {
                if seen_taint {
                    return Err(DecodeError::Syntax {
                        line: ln,
                        message: "duplicate `taint=` attribute in @ego edge".to_owned(),
                    });
                }
                seen_taint = true;
                let (labels, rest2) = parse_taint_list(v, ln)?;
                taint = labels;
                r = rest2;
            } else {
                return Err(DecodeError::Syntax {
                    line: ln,
                    message: format!("unexpected attribute in @ego edge: `{sp}`"),
                });
            }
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

    {
        let mut adj: std::collections::HashMap<&str, Vec<&str>> =
            std::collections::HashMap::with_capacity(nodes.len());
        for e in &edges {
            adj.entry(e.from.as_str()).or_default().push(e.to.as_str());
            adj.entry(e.to.as_str()).or_default().push(e.from.as_str());
        }
        validate_ego_reachability(&focus, &nodes, &adj).map_err(|message| DecodeError::Syntax {
            line: line_no,
            message,
        })?;
    }

    let mut next_hops = Vec::with_capacity(attn_count);
    let mut seen_cues = std::collections::HashSet::with_capacity(attn_count);
    for _ in 0..attn_count {
        let (ln, cline) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
            context: "reading @ego current-attention",
        })?;
        let r = expect_prefix(cline, "  current-attention ", ln)?;
        let (target, r) = decode_atom_prefix(r, ln)?;
        require_decoded_pin("ego.attention.target", &target, ln)?;
        if target == focus {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("@ego current-attention target `{target}` must not target focus"),
            });
        }
        if !node_ids.contains(&target) {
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
        let r = expect_prefix(r, " prio=", ln)?;
        let (priority, r) = parse_u8_prefix(r, "ego.attention.prio", ln)?;
        let r = expect_prefix(r, " code=", ln)?;
        let (cue_code, trailing) = decode_atom_prefix(r, ln)?;
        require_decoded_pin("ego.attention.code", &cue_code, ln)?;
        if !trailing.is_empty() {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("unexpected trailing text in current-attention: `{trailing}`"),
            });
        }
        next_hops.push(AttentionCue {
            target,
            priority,
            cue_code,
        });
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

fn parse_federated_id(input: &str, line: usize) -> Result<(FederatedId, &str), DecodeError> {
    let (repo, r) = decode_file_atom_prefix(input, line)?;
    require_decoded_pin("slice.entry.repo", &repo, line)?;
    let r = expect_prefix(r, "::", line)?;
    let (pkg, r) = decode_file_atom_prefix(r, line)?;
    require_decoded_pin("slice.entry.pkg", &pkg, line)?;
    let r = expect_prefix(r, "::", line)?;
    let (path, r) = decode_file_atom_prefix(r, line)?;
    require_decoded_pin("slice.entry.path", &path, line)?;
    let r = expect_prefix(r, ":", line)?;
    let (sym, r) = decode_atom_prefix(r, line)?;
    require_decoded_pin("slice.entry.sym", &sym, line)?;
    Ok((
        FederatedId {
            repo,
            pkg,
            path,
            sym,
        },
        r,
    ))
}

fn parse_slice(cur: &mut Cursor<'_>) -> Result<FederatedSlice, DecodeError> {
    let (line_no, line) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
        context: "reading @slice header",
    })?;
    let mut rest = expect_prefix(line, "@slice ", line_no)?;
    let mut slice_id: Option<String> = None;
    let mut durability: Option<Durability> = None;
    let mut confidence: Option<Confidence> = None;
    let mut total_items: Option<usize> = None;
    let mut displayed: Option<usize> = None;
    let mut omitted: Option<usize> = None;
    let mut first = true;
    while !rest.is_empty() {
        let attr = if first {
            first = false;
            rest
        } else {
            expect_prefix(rest, " ", line_no)?
        };
        if let Some(v) = attr.strip_prefix("id=") {
            if slice_id.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `id=` attribute in @slice header".to_owned(),
                });
            }
            let (id, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("slice.id", &id, line_no)?;
            slice_id = Some(id);
            rest = r;
        } else if let Some(v) = attr.strip_prefix("dur=") {
            if durability.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `dur=` attribute in @slice header".to_owned(),
                });
            }
            let (dur_tok, r) = decode_atom_prefix(v, line_no)?;
            durability = Some(
                Durability::parse(&dur_tok).ok_or_else(|| DecodeError::Syntax {
                    line: line_no,
                    message: format!("unknown durability `{dur_tok}`"),
                })?,
            );
            rest = r;
        } else if let Some(v) = attr.strip_prefix("conf=") {
            if confidence.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `conf=` attribute in @slice header".to_owned(),
                });
            }
            let (conf_tok, r) = decode_atom_prefix(v, line_no)?;
            confidence = Some(
                Confidence::parse(&conf_tok).ok_or_else(|| DecodeError::Syntax {
                    line: line_no,
                    message: format!("unknown confidence `{conf_tok}`"),
                })?,
            );
            rest = r;
        } else if let Some(v) = attr.strip_prefix("total=") {
            if total_items.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `total=` attribute in @slice header".to_owned(),
                });
            }
            let (n, r) = parse_usize_prefix(v, "slice.total", line_no)?;
            total_items = Some(n);
            rest = r;
        } else if let Some(v) = attr.strip_prefix("displayed=") {
            if displayed.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `displayed=` attribute in @slice header".to_owned(),
                });
            }
            let (n, r) = parse_usize_prefix(v, "slice.displayed", line_no)?;
            check_dec_limit("slice.entries", n, MAX_SLICE_ENTRIES)?;
            displayed = Some(n);
            rest = r;
        } else if let Some(v) = attr.strip_prefix("omitted=") {
            if omitted.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `omitted=` attribute in @slice header".to_owned(),
                });
            }
            let (n, r) = parse_usize_prefix(v, "slice.omitted", line_no)?;
            omitted = Some(n);
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected attribute in @slice header: `{attr}`"),
            });
        }
    }
    let slice_id = slice_id.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing `id=` attribute in @slice header".to_owned(),
    })?;
    let total_items = total_items.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing `total=` attribute in @slice header".to_owned(),
    })?;
    let displayed = displayed.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing `displayed=` attribute in @slice header".to_owned(),
    })?;
    let omitted = omitted.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing `omitted=` attribute in @slice header".to_owned(),
    })?;
    let durability = durability.unwrap_or(Durability::Durable);
    let confidence = confidence.unwrap_or(Confidence::Exact);
    if total_items < displayed || total_items - displayed != omitted {
        return Err(DecodeError::InconsistentTruncation {
            line: line_no,
            message: format!("total={total_items}, displayed={displayed}, omitted={omitted}"),
        });
    }

    let mut entries = Vec::with_capacity(displayed);
    let mut seen_ids = std::collections::HashSet::with_capacity(displayed);
    for _ in 0..displayed {
        let (ln, iline) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
            context: "reading @slice entry",
        })?;
        let r = expect_prefix(iline, "  ", ln)?;
        let (id, r) = parse_federated_id(r, ln)?;
        let r = expect_prefix(r, " kind=", ln)?;
        let (kind, mut r) = decode_atom_prefix(r, ln)?;
        require_decoded_pin("slice.entry.kind", &kind, ln)?;
        let mut entry_conf: Option<Confidence> = None;
        let mut role: Option<CpgRole> = None;
        while !r.is_empty() {
            let sp = expect_prefix(r, " ", ln)?;
            if let Some(v) = sp.strip_prefix("conf=") {
                if entry_conf.is_some() {
                    return Err(DecodeError::Syntax {
                        line: ln,
                        message: "duplicate `conf=` attribute in @slice entry".to_owned(),
                    });
                }
                let (ec_tok, rest2) = decode_atom_prefix(v, ln)?;
                entry_conf =
                    Some(
                        Confidence::parse(&ec_tok).ok_or_else(|| DecodeError::Syntax {
                            line: ln,
                            message: format!("unknown confidence `{ec_tok}`"),
                        })?,
                    );
                r = rest2;
            } else if let Some(v) = sp.strip_prefix("role=") {
                if role.is_some() {
                    return Err(DecodeError::Syntax {
                        line: ln,
                        message: "duplicate `role=` attribute in @slice entry".to_owned(),
                    });
                }
                let (rtok, rest2) = decode_atom_prefix(v, ln)?;
                role = Some(CpgRole::parse(&rtok).ok_or_else(|| DecodeError::Syntax {
                    line: ln,
                    message: format!("unknown CPG role `{rtok}`"),
                })?);
                r = rest2;
            } else {
                return Err(DecodeError::Syntax {
                    line: ln,
                    message: format!("unexpected attribute in @slice entry: `{sp}`"),
                });
            }
        }
        if !seen_ids.insert((
            id.repo.clone(),
            id.pkg.clone(),
            id.path.clone(),
            id.sym.clone(),
        )) {
            return Err(DecodeError::InconsistentTruncation {
                line: ln,
                message: format!(
                    "duplicate FederatedId `{}::{}::{}:{}` in @slice",
                    id.repo, id.pkg, id.path, id.sym
                ),
            });
        }
        entries.push(SliceEntry {
            id,
            kind,
            confidence: entry_conf.unwrap_or(Confidence::Exact),
            role,
        });
    }

    Ok(FederatedSlice {
        slice_id,
        durability,
        confidence,
        total_items,
        entries,
    })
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

fn parse_navigation(cur: &mut Cursor<'_>) -> Result<NavFrame, DecodeError> {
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
        let group = parse_edge_group(cur, &mut expanded_bytes)?;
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

fn parse_edge_group(
    cur: &mut Cursor<'_>,
    expanded_bytes: &mut usize,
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
    let rest = expect_prefix(rest, " ", hdr_line_no)?;

    let (total_peers, expected_displayed, expected_omitted, unit, total_units, expected_disp_units) =
        if let Some(after_total) = rest.strip_prefix("total=") {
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

    if entries.len() != expected_displayed {
        return Err(DecodeError::InconsistentTruncation {
            line: hdr_line_no,
            message: format!(
                "header declared displayed={expected_displayed} (omitted={expected_omitted}) but {} entries were present",
                entries.len()
            ),
        });
    }
    let actual_disp_units = entries
        .iter()
        .try_fold(0u64, |acc, e| acc.checked_add(u64::from(e.count)))
        .ok_or_else(|| DecodeError::InconsistentTruncation {
            line: hdr_line_no,
            message: "displayed_units overflowed u64".to_owned(),
        })?;
    if actual_disp_units != expected_disp_units {
        return Err(DecodeError::InconsistentTruncation {
            line: hdr_line_no,
            message: format!(
                "header declared displayed_units={expected_disp_units} but entries sum to {actual_disp_units}"
            ),
        });
    }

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

fn parse_marker(line: &str, line_no: usize) -> Result<Marker, DecodeError> {
    if let Some(rest) = line.strip_prefix("@none ") {
        let (scope, direction, kind) = parse_scoped_marker(rest, line_no)?;
        Ok(Marker::None {
            scope,
            direction,
            kind,
        })
    } else if let Some(rest) = line.strip_prefix("@unknown ") {
        let (scope, direction, kind) = parse_scoped_marker(rest, line_no)?;
        Ok(Marker::Unknown {
            scope,
            direction,
            kind,
        })
    } else if let Some(rest) = line.strip_prefix("@unsearched ") {
        let (scope, direction, kind) = parse_scoped_marker(rest, line_no)?;
        Ok(Marker::Unsearched {
            scope,
            direction,
            kind,
        })
    } else if let Some(rest) = line.strip_prefix("@quarantined ") {
        let rest = expect_prefix(rest, "sym=", line_no)?;
        let (sym, mut rest) = decode_atom_prefix(rest, line_no)?;
        require_decoded_pin("marker.sym", &sym, line_no)?;
        let mut sig_hash = None;
        let mut body_hash = None;
        while !rest.is_empty() {
            let after_sp = expect_prefix(rest, " ", line_no)?;
            if let Some(v) = after_sp.strip_prefix("sig=") {
                if sig_hash.is_some() {
                    return Err(DecodeError::Syntax {
                        line: line_no,
                        message: "duplicate `sig=` field in @quarantined".to_owned(),
                    });
                }
                let (a, r) = decode_atom_prefix(v, line_no)?;
                require_decoded_hash_pin("marker.sig_hash", &a, line_no)?;
                sig_hash = Some(a);
                rest = r;
            } else if let Some(v) = after_sp.strip_prefix("body=") {
                if body_hash.is_some() {
                    return Err(DecodeError::Syntax {
                        line: line_no,
                        message: "duplicate `body=` field in @quarantined".to_owned(),
                    });
                }
                let (a, r) = decode_atom_prefix(v, line_no)?;
                require_decoded_hash_pin("marker.body_hash", &a, line_no)?;
                body_hash = Some(a);
                rest = r;
            } else {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: format!("unexpected field in @quarantined: `{after_sp}`"),
                });
            }
        }
        Ok(Marker::Quarantined {
            sym,
            sig_hash,
            body_hash,
        })
    } else if let Some(rest) = line.strip_prefix("!stale ") {
        let (sym, reason) = parse_freeze_marker(rest, line_no)?;
        Ok(Marker::Stale { sym, reason })
    } else if let Some(rest) = line.strip_prefix("!suspended ") {
        let (sym, reason) = parse_freeze_marker(rest, line_no)?;
        Ok(Marker::Suspended { sym, reason })
    } else if line.starts_with("@tally ") {
        Ok(Marker::Tally(parse_tally(line, line_no)?))
    } else if line.starts_with("@hearsay ") {
        Ok(Marker::Hearsay(parse_hearsay(line, line_no)?))
    } else if line.starts_with("@tremor ") {
        Ok(Marker::Tremor(parse_tremor(line, line_no)?))
    } else if line.starts_with("@foil ") {
        Ok(Marker::Foil(parse_foil(line, line_no)?))
    } else {
        Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unknown marker or unexpected trailing line: `{line}`"),
        })
    }
}

fn parse_atom_list<'a>(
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
        let (item, r) = decode_atom_prefix(rest, line)?;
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

fn parse_aspect(line: &str, line_no: usize) -> Result<AspectDigest, DecodeError> {
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "unescaped line separator in @aspect".to_owned(),
        });
    }
    check_dec_limit("aspect.bytes", line.len(), MAX_ASPECT_COMPACT_BYTES)?;
    let mut rest = expect_prefix(line, "@aspect ", line_no)?;
    let mut sigils: Option<Vec<String>> = None;
    let mut taint: Option<Vec<String>> = None;
    let mut motifs: Option<Vec<String>> = None;
    let mut truncated: Option<bool> = None;

    let mut first = true;
    while !rest.is_empty() {
        let chunk = if first {
            first = false;
            rest
        } else {
            expect_prefix(rest, " ", line_no)?
        };
        if let Some(v) = chunk.strip_prefix("sig=") {
            if sigils.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `sig=` attribute in @aspect".to_owned(),
                });
            }
            let (items, r) = parse_atom_list(v, "aspect.sigils", MAX_ASPECT_SIGILS, line_no)?;
            let mut seen = std::collections::HashSet::with_capacity(items.len());
            for s in &items {
                require_decoded_pin("aspect.sigils", s, line_no)?;
                if !seen.insert(s.as_str()) {
                    return Err(DecodeError::Syntax {
                        line: line_no,
                        message: format!("duplicate entry `{s}` in aspect.sigils"),
                    });
                }
            }
            sigils = Some(items);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("taint=") {
            if taint.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `taint=` attribute in @aspect".to_owned(),
                });
            }
            let (items, r) = parse_atom_list(v, "aspect.taint", MAX_ASPECT_TAINT, line_no)?;
            let mut seen = std::collections::HashSet::with_capacity(items.len());
            for t in &items {
                require_decoded_pin("aspect.taint", t, line_no)?;
                if !seen.insert(t.as_str()) {
                    return Err(DecodeError::Syntax {
                        line: line_no,
                        message: format!("duplicate entry `{t}` in aspect.taint"),
                    });
                }
            }
            taint = Some(items);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("motif=") {
            if motifs.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `motif=` attribute in @aspect".to_owned(),
                });
            }
            let (items, r) = parse_atom_list(v, "aspect.motifs", MAX_ASPECT_MOTIFS, line_no)?;
            let mut seen = std::collections::HashSet::with_capacity(items.len());
            for m in &items {
                require_decoded_pin("aspect.motifs", m, line_no)?;
                if !seen.insert(m.as_str()) {
                    return Err(DecodeError::Syntax {
                        line: line_no,
                        message: format!("duplicate entry `{m}` in aspect.motifs"),
                    });
                }
            }
            motifs = Some(items);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("trunc=") {
            if truncated.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `trunc=` attribute in @aspect".to_owned(),
                });
            }
            let (flag, r) = parse_bool_prefix(v, "trunc", line_no)?;
            truncated = Some(flag);
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected attribute in @aspect: `{chunk}`"),
            });
        }
    }

    let sigils = sigils.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing required `sig=` attribute in @aspect".to_owned(),
    })?;
    let taint = taint.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing required `taint=` attribute in @aspect".to_owned(),
    })?;
    let motifs = motifs.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing required `motif=` attribute in @aspect".to_owned(),
    })?;

    let aspect = AspectDigest {
        sigils,
        taint,
        motifs,
        truncated: truncated.unwrap_or(false),
    };
    check_dec_limit(
        "aspect.bytes",
        canonical_aspect_bytes(&aspect),
        MAX_ASPECT_COMPACT_BYTES,
    )?;
    Ok(aspect)
}

fn parse_tally(line: &str, line_no: usize) -> Result<Tally, DecodeError> {
    check_dec_limit("tally.bytes", line.len(), MAX_MARKER_LINE_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "unescaped line separator in @tally".to_owned(),
        });
    }
    let mut rest = expect_prefix(line, "@tally ", line_no)?;
    let mut tally_id: Option<String> = None;
    let mut kind: Option<TallyKind> = None;
    let mut subject: Option<String> = None;
    let mut digest: Option<String> = None;
    let mut tool: Option<String> = None;
    let mut run_id: Option<String> = None;

    let mut first = true;
    while !rest.is_empty() {
        let chunk = if first {
            first = false;
            rest
        } else {
            expect_prefix(rest, " ", line_no)?
        };
        if let Some(v) = chunk.strip_prefix("id=") {
            if tally_id.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `id=` attribute in @tally".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("tally_id", &a, line_no)?;
            check_dec_limit("tally.id", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            tally_id = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("kind=") {
            if kind.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `kind=` attribute in @tally".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            let k = TallyKind::parse(&a).ok_or_else(|| DecodeError::Syntax {
                line: line_no,
                message: format!(
                    "invalid @tally kind `{a}` (expected leyline_hash, signed_epitaph, or tool_receipt)"
                ),
            })?;
            kind = Some(k);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("subject=") {
            if subject.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `subject=` attribute in @tally".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("subject", &a, line_no)?;
            check_dec_limit("tally.subject", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            subject = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("digest=") {
            if digest.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `digest=` attribute in @tally".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            if !is_valid_tally_digest(&a) {
                return Err(DecodeError::InvalidTallyDigest {
                    line: line_no,
                    raw: a,
                });
            }
            digest = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("tool=") {
            if tool.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `tool=` attribute in @tally".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("tool", &a, line_no)?;
            check_dec_limit("tally.tool", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            tool = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("run_id=") {
            if run_id.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `run_id=` attribute in @tally".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("run_id", &a, line_no)?;
            check_dec_limit("tally.run_id", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            run_id = Some(a);
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected attribute in @tally: `{chunk}`"),
            });
        }
    }

    let tally_id = tally_id.ok_or(DecodeError::MissingHashPin {
        line: line_no,
        field: "tally_id",
    })?;
    let kind = kind.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing required `kind=` attribute in @tally".to_owned(),
    })?;
    let subject = subject.ok_or(DecodeError::MissingHashPin {
        line: line_no,
        field: "subject",
    })?;
    let digest = digest.ok_or(DecodeError::InvalidTallyDigest {
        line: line_no,
        raw: String::new(),
    })?;
    match kind {
        TallyKind::LeylineHash => {
            if tool.is_some() || run_id.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "@tally kind=leyline_hash must not carry `tool` or `run_id`"
                        .to_owned(),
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
                    message: "@tally kind=signed_epitaph must not carry `tool`".to_owned(),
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

fn parse_hearsay(line: &str, line_no: usize) -> Result<Hearsay, DecodeError> {
    check_dec_limit("hearsay.bytes", line.len(), MAX_MARKER_LINE_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "unescaped line separator in @hearsay".to_owned(),
        });
    }
    let mut rest = expect_prefix(line, "@hearsay ", line_no)?;
    let mut seen_epistemic = false;
    let mut subject: Option<String> = None;
    let mut claim: Option<String> = None;
    let mut source: Option<String> = None;

    let mut first = true;
    while !rest.is_empty() {
        let chunk = if first {
            first = false;
            rest
        } else {
            expect_prefix(rest, " ", line_no)?
        };
        if let Some(v) = chunk.strip_prefix("epistemic=") {
            if seen_epistemic {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `epistemic=` attribute in @hearsay".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            if a != "hearsay" {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: format!(
                        "invalid @hearsay epistemic marker `{a}` (expected `hearsay`)"
                    ),
                });
            }
            seen_epistemic = true;
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("subject=") {
            if subject.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `subject=` attribute in @hearsay".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("subject", &a, line_no)?;
            check_dec_limit("hearsay.subject", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            subject = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("claim=") {
            if claim.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `claim=` attribute in @hearsay".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("claim", &a, line_no)?;
            check_dec_limit("hearsay.claim", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            claim = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("source=") {
            if source.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `source=` attribute in @hearsay".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("source", &a, line_no)?;
            check_dec_limit("hearsay.source", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            source = Some(a);
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected attribute in @hearsay: `{chunk}`"),
            });
        }
    }

    if !seen_epistemic {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "missing required `epistemic=hearsay` attribute in @hearsay".to_owned(),
        });
    }
    let subject = subject.ok_or(DecodeError::MissingHashPin {
        line: line_no,
        field: "subject",
    })?;
    let claim = claim.ok_or(DecodeError::MissingHashPin {
        line: line_no,
        field: "claim",
    })?;

    Ok(Hearsay {
        subject,
        claim,
        source,
    })
}

fn parse_tremor(line: &str, line_no: usize) -> Result<Tremor, DecodeError> {
    check_dec_limit("tremor.bytes", line.len(), MAX_MARKER_LINE_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "unescaped line separator in @tremor".to_owned(),
        });
    }
    let mut rest = expect_prefix(line, "@tremor ", line_no)?;
    let mut kind: Option<TremorKind> = None;
    let mut subject: Option<String> = None;
    let mut value: Option<f64> = None;
    let mut aspect_digest: Option<String> = None;
    let mut run_id: Option<String> = None;
    let mut model: Option<String> = None;
    let mut baseline: Option<f64> = None;

    let mut first = true;
    while !rest.is_empty() {
        let chunk = if first {
            first = false;
            rest
        } else {
            expect_prefix(rest, " ", line_no)?
        };
        if let Some(v) = chunk.strip_prefix("kind=") {
            if kind.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `kind=` attribute in @tremor".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            let k = TremorKind::parse(&a).ok_or_else(|| DecodeError::Syntax {
                line: line_no,
                message: format!("invalid @tremor kind `{a}`"),
            })?;
            kind = Some(k);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("subject=") {
            if subject.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `subject=` attribute in @tremor".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("tremor.subject", &a, line_no)?;
            check_dec_limit("tremor.subject", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            subject = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("value=") {
            if value.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `value=` attribute in @tremor".to_owned(),
                });
            }
            let (val, r) = parse_nonneg_f64_prefix(v, "tremor.value", line_no)?;
            value = Some(val);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("aspect=") {
            if aspect_digest.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `aspect=` attribute in @tremor".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("tremor.aspect", &a, line_no)?;
            check_dec_limit("tremor.aspect", a.len(), MAX_ASPECT_COMPACT_BYTES)?;
            validate_canonical_aspect_digest(&a).map_err(|e| DecodeError::Syntax {
                line: line_no,
                message: format!("invalid @tremor aspect digest: {e}"),
            })?;
            aspect_digest = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("run_id=") {
            if run_id.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `run_id=` attribute in @tremor".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("tremor.run_id", &a, line_no)?;
            check_dec_limit("tremor.run_id", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            run_id = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("model=") {
            if model.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `model=` attribute in @tremor".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("tremor.model", &a, line_no)?;
            check_dec_limit("tremor.model", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            model = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("baseline=") {
            if baseline.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `baseline=` attribute in @tremor".to_owned(),
                });
            }
            let (val, r) = parse_nonneg_f64_prefix(v, "tremor.baseline", line_no)?;
            baseline = Some(val);
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected attribute in @tremor: `{chunk}`"),
            });
        }
    }

    let kind = kind.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing required `kind=` attribute in @tremor".to_owned(),
    })?;
    let subject = subject.ok_or(DecodeError::MissingHashPin {
        line: line_no,
        field: "tremor.subject",
    })?;
    let value = value.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing required `value=` attribute in @tremor".to_owned(),
    })?;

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

fn parse_strain(line: &str, line_no: usize) -> Result<Strain, DecodeError> {
    check_dec_limit("strain.bytes", line.len(), MAX_MARKER_LINE_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "unescaped line separator in @strain".to_owned(),
        });
    }
    let mut rest = expect_prefix(line, "@strain ", line_no)?;
    let mut subject: Option<String> = None;
    let mut score: Option<f64> = None;
    let mut trend: Option<StrainTrend> = None;
    let mut window: Option<u32> = None;
    let mut tremor_count: Option<u32> = None;
    let mut top_kind: Option<TremorKind> = None;

    let mut first = true;
    while !rest.is_empty() {
        let chunk = if first {
            first = false;
            rest
        } else {
            expect_prefix(rest, " ", line_no)?
        };
        if let Some(v) = chunk.strip_prefix("subject=") {
            if subject.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `subject=` attribute in @strain".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("strain.subject", &a, line_no)?;
            check_dec_limit("strain.subject", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            subject = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("score=") {
            if score.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `score=` attribute in @strain".to_owned(),
                });
            }
            let (val, r) = parse_unit_f64_prefix(v, "strain.score", line_no)?;
            score = Some(val);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("trend=") {
            if trend.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `trend=` attribute in @strain".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            let tr = StrainTrend::parse(&a).ok_or_else(|| DecodeError::Syntax {
                line: line_no,
                message: format!(
                    "invalid @strain trend `{a}` (expected rising, steady, or cooling)"
                ),
            })?;
            trend = Some(tr);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("window=") {
            if window.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `window=` attribute in @strain".to_owned(),
                });
            }
            let (n, r) = parse_u32_prefix(v, "strain.window", line_no)?;
            check_dec_limit("strain.window", n as usize, MAX_STRAIN_WINDOW as usize)?;
            window = Some(n);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("tremors=") {
            if tremor_count.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `tremors=` attribute in @strain".to_owned(),
                });
            }
            let (n, r) = parse_u32_prefix(v, "strain.tremor_count", line_no)?;
            check_dec_limit(
                "strain.tremor_count",
                n as usize,
                MAX_STRAIN_WINDOW as usize,
            )?;
            tremor_count = Some(n);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("top_kind=") {
            if top_kind.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `top_kind=` attribute in @strain".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            let k = TremorKind::parse(&a).ok_or_else(|| DecodeError::Syntax {
                line: line_no,
                message: format!("invalid @strain top_kind `{a}`"),
            })?;
            top_kind = Some(k);
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected attribute in @strain: `{chunk}`"),
            });
        }
    }

    let subject = subject.ok_or(DecodeError::MissingHashPin {
        line: line_no,
        field: "strain.subject",
    })?;
    let score = score.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing required `score=` attribute in @strain".to_owned(),
    })?;
    let trend = trend.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing required `trend=` attribute in @strain".to_owned(),
    })?;
    let window = window.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing required `window=` attribute in @strain".to_owned(),
    })?;
    let tremor_count = tremor_count.ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: "missing required `tremors=` attribute in @strain".to_owned(),
    })?;

    if window == 0 {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "@strain `window=` must be >= 1".to_owned(),
        });
    }
    if tremor_count > window {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("@strain `tremors=` ({tremor_count}) exceeds `window=` ({window})"),
        });
    }
    if tremor_count == 0 {
        if score > 0.0 {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("@strain `score=` must be 0.0 when `tremors=0`, got {score}"),
            });
        }
        if top_kind.is_some() {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: "@strain `top_kind=` must be absent when `tremors=0`".to_owned(),
            });
        }
        if trend != StrainTrend::Steady {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!(
                    "@strain `trend=` must be `steady` when `tremors=0`, got `{}`",
                    trend.as_str()
                ),
            });
        }
    } else if score == 0.0 {
        if top_kind.is_some() {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: "@strain `top_kind=` must be absent when `score=0.0`".to_owned(),
            });
        }
        if trend != StrainTrend::Steady {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!(
                    "@strain `trend=` must be `steady` when `score=0.0`, got `{}`",
                    trend.as_str()
                ),
            });
        }
    } else if top_kind.is_none() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "@strain `top_kind=` is required when `score > 0.0`".to_owned(),
        });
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

fn parse_foil(line: &str, line_no: usize) -> Result<Foil, DecodeError> {
    check_dec_limit("foil.bytes", line.len(), MAX_MARKER_LINE_BYTES)?;
    if contains_raw_line_break(line) {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "unescaped line separator in @foil".to_owned(),
        });
    }
    let mut rest = expect_prefix(line, "@foil ", line_no)?;
    let mut foil_id: Option<String> = None;
    let mut sim: Option<bool> = None;
    let mut target_symbol: Option<String> = None;
    let mut mutation_kind: Option<String> = None;
    let mut digest: Option<String> = None;

    let mut first = true;
    while !rest.is_empty() {
        let chunk = if first {
            first = false;
            rest
        } else {
            expect_prefix(rest, " ", line_no)?
        };
        if let Some(v) = chunk.strip_prefix("id=") {
            if foil_id.is_some() {
                return Err(DecodeError::InvalidFoil {
                    line: line_no,
                    reason: "duplicate `id=` attribute in @foil".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            if is_blank_or_invisible(&a) {
                return Err(DecodeError::InvalidFoil {
                    line: line_no,
                    reason: "empty `id=` in @foil".to_owned(),
                });
            }
            check_dec_limit("foil.id", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            foil_id = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("sim=") {
            if sim.is_some() {
                return Err(DecodeError::InvalidFoil {
                    line: line_no,
                    reason: "duplicate `sim=` attribute in @foil".to_owned(),
                });
            }
            let (flag, r) =
                parse_bool_prefix(v, "sim", line_no).map_err(|_| DecodeError::InvalidFoil {
                    line: line_no,
                    reason: "invalid `sim=` value in @foil (expected `true`)".to_owned(),
                })?;
            if !flag {
                return Err(DecodeError::InvalidFoil {
                    line: line_no,
                    reason: "@foil with `sim=false` is forbidden (Pitch #7 Threat 4)".to_owned(),
                });
            }
            sim = Some(true);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("target=") {
            if target_symbol.is_some() {
                return Err(DecodeError::InvalidFoil {
                    line: line_no,
                    reason: "duplicate `target=` attribute in @foil".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            if is_blank_or_invisible(&a) {
                return Err(DecodeError::InvalidFoil {
                    line: line_no,
                    reason: "empty `target=` in @foil".to_owned(),
                });
            }
            check_dec_limit("foil.target", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            target_symbol = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("kind=") {
            if mutation_kind.is_some() {
                return Err(DecodeError::InvalidFoil {
                    line: line_no,
                    reason: "duplicate `kind=` attribute in @foil".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            if is_blank_or_invisible(&a) {
                return Err(DecodeError::InvalidFoil {
                    line: line_no,
                    reason: "empty `kind=` in @foil".to_owned(),
                });
            }
            check_dec_limit("foil.kind", a.len(), MAX_TREMOR_FIELD_BYTES)?;
            mutation_kind = Some(a);
            rest = r;
        } else if let Some(v) = chunk.strip_prefix("digest=") {
            if digest.is_some() {
                return Err(DecodeError::InvalidFoil {
                    line: line_no,
                    reason: "duplicate `digest=` attribute in @foil".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            if !is_valid_tally_digest(&a) {
                return Err(DecodeError::InvalidFoil {
                    line: line_no,
                    reason: format!("invalid @foil cryptographic digest `{a}`"),
                });
            }
            digest = Some(a);
            rest = r;
        } else {
            return Err(DecodeError::InvalidFoil {
                line: line_no,
                reason: format!("unexpected attribute in @foil: `{chunk}`"),
            });
        }
    }

    let foil_id = foil_id.ok_or_else(|| DecodeError::InvalidFoil {
        line: line_no,
        reason: "missing required `id=` attribute in @foil".to_owned(),
    })?;
    let sim = match sim {
        Some(true) => true,
        _ => {
            return Err(DecodeError::InvalidFoil {
                line: line_no,
                reason: "missing mandatory `sim=true` attribute in @foil (Pitch #7 Threat 4)"
                    .to_owned(),
            });
        }
    };
    let target_symbol = target_symbol.ok_or_else(|| DecodeError::InvalidFoil {
        line: line_no,
        reason: "missing required `target=` attribute in @foil".to_owned(),
    })?;
    let mutation_kind = mutation_kind.ok_or_else(|| DecodeError::InvalidFoil {
        line: line_no,
        reason: "missing required `kind=` attribute in @foil".to_owned(),
    })?;
    let digest = digest.ok_or_else(|| DecodeError::InvalidFoil {
        line: line_no,
        reason: "missing required `digest=` attribute in @foil".to_owned(),
    })?;

    Ok(Foil {
        foil_id,
        sim,
        target_symbol,
        mutation_kind,
        digest,
    })
}

fn parse_scoped_marker(
    input: &str,
    line_no: usize,
) -> Result<(String, Option<Direction>, Option<String>), DecodeError> {
    let rest = expect_prefix(input, "scope=", line_no)?;
    let (scope, mut rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("marker.scope", &scope, line_no)?;
    let mut direction = None;
    let mut kind = None;
    while !rest.is_empty() {
        let after_sp = expect_prefix(rest, " ", line_no)?;
        if let Some(v) = after_sp.strip_prefix("dir=") {
            if direction.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `dir=` field in scoped marker".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            direction = Some(
                Direction::parse_word(&a).ok_or_else(|| DecodeError::Syntax {
                    line: line_no,
                    message: format!("unknown direction `{a}` (expected `in` or `out`)"),
                })?,
            );
            rest = r;
        } else if let Some(v) = after_sp.strip_prefix("kind=") {
            if kind.is_some() {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "duplicate `kind=` field in scoped marker".to_owned(),
                });
            }
            let (a, r) = decode_atom_prefix(v, line_no)?;
            require_decoded_pin("marker.kind", &a, line_no)?;
            kind = Some(a);
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected field in scoped marker: `{after_sp}`"),
            });
        }
    }
    Ok((scope, direction, kind))
}

fn parse_freeze_marker(
    input: &str,
    line_no: usize,
) -> Result<(String, Option<String>), DecodeError> {
    let rest = expect_prefix(input, "sym=", line_no)?;
    let (sym, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("marker.sym", &sym, line_no)?;
    if rest.is_empty() {
        return Ok((sym, None));
    }
    let rest = expect_prefix(rest, " reason=", line_no)?;
    let (reason, trailing) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("marker.reason", &reason, line_no)?;
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in freeze marker: `{trailing}`"),
        });
    }
    Ok((sym, Some(reason)))
}
