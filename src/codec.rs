use std::fmt::Write;

use crate::atom::{
    decode_atom_prefix, decode_file_atom_prefix, decode_line_text, write_atom, write_file_atom,
    write_line_text,
};
use crate::error::{DecodeError, EncodeError};
use crate::limits::{
    MAX_ATTENTION_CUES, MAX_EDGE_GROUPS, MAX_EDGES_PER_GROUP, MAX_EGO_EDGES, MAX_EGO_HOPS,
    MAX_EGO_NODES, MAX_FRAME_BYTES, MAX_IMPORTS_PER_SYMBOL, MAX_INV_CLAIMS, MAX_MARKERS,
    MAX_SLICE_ENTRIES, MAX_STRING_BYTES, MAX_SYMBOLS, MAX_TAINT_LABELS,
};
use crate::model::{
    AttentionCue, Confidence, CpgRole, CutoverState, Direction, Durability, EdgeGroup, EdgeUnit,
    EditFrame, EgoEdge, EgoMap, EgoNode, FederatedId, FederatedSlice, Frame, FrameBody, Header,
    Illocution, LoopSignal, Marker, MatchKind, NavEdge, NavFrame, Provenance, SliceEntry,
    StagedCutover, SymbolRecord, SymbolicError, is_valid_symbolic_error_code,
};

/// Validate and encode a [`Frame`] into its Marain wire representation (v0.3).
pub fn try_encode(frame: &Frame) -> Result<String, EncodeError> {
    validate_frame(frame)?;
    let mut out = String::new();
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

/// Encode a [`Frame`] into compact LLM-Text UID framing (Exp 18 target #4):
/// omits unrequested `@ok` header noise (when header has default/empty metadata)
/// and omits `sig=`/`body=`/`doc=` hashes on [`SymbolRecord`]s, while still
/// strictly enforcing Threat 4 hash pins on `@edit` and `@cutover` frames.
pub fn encode_uid(frame: &Frame) -> Result<String, EncodeError> {
    validate_frame(frame)?;
    let mut out = String::new();
    let header_is_default = frame.header.updated == 0
        && frame.header.inv.is_empty()
        && frame.header.quarantined == Some(0)
        && frame.header.loop_signal.action == "ok"
        && frame.header.illocution.is_none()
        && frame.header.durability.is_none();
    if !header_is_default {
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
                let mut trimmed = sym.clone();
                trimmed.sig_hash = None;
                trimmed.body_hash = None;
                trimmed.doc_hash = None;
                encode_symbol(&mut out, &trimmed);
            }
        }
        FrameBody::Navigation(nav) => {
            sep(&mut out);
            encode_navigation(&mut out, nav, true);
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
    let mut out = String::new();
    encode_unchecked(&mut out, frame);
    out
}

pub(crate) fn validate_frame(frame: &Frame) -> Result<(), EncodeError> {
    check_enc_limit("header.inv", frame.header.inv.len(), MAX_INV_CLAIMS)?;
    check_enc_limit("markers", frame.markers.len(), MAX_MARKERS)?;

    match &frame.body {
        FrameBody::Empty | FrameBody::NotFound { .. } => {}
        FrameBody::Symbols(symbols) => {
            if symbols.is_empty() {
                return Err(EncodeError::EmptySymbols);
            }
            check_enc_limit("symbols", symbols.len(), MAX_SYMBOLS)?;
            for s in symbols {
                check_enc_limit("symbol.imports", s.imports.len(), MAX_IMPORTS_PER_SYMBOL)?;
                if let Some(src) = &s.body_preview {
                    check_enc_limit("symbol.body_preview", src.len(), MAX_STRING_BYTES)?;
                }
            }
        }
        FrameBody::Navigation(nav) => {
            check_enc_limit("nav.groups", nav.groups.len(), MAX_EDGE_GROUPS)?;
            for group in &nav.groups {
                check_enc_limit("group.entries", group.entries.len(), MAX_EDGES_PER_GROUP)?;
                for edge in &group.entries {
                    if edge.count == 0 {
                        return Err(EncodeError::ZeroMultiplicity {
                            target: edge.target.clone(),
                        });
                    }
                    check_enc_limit("edge.taint", edge.taint.len(), MAX_TAINT_LABELS)?;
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
                } else if group.total_units < displayed_units {
                    return Err(EncodeError::InconsistentTruncation {
                        message: format!(
                            "total_units ({}) < displayed_units ({displayed_units})",
                            group.total_units
                        ),
                    });
                }
            }
        }
        FrameBody::Edit(edit) => {
            require_nonempty_pin("symbol_id", &edit.symbol_id)?;
            require_nonempty_pin("expected_sig_hash", &edit.expected_sig_hash)?;
            require_nonempty_pin("expected_body_hash", &edit.expected_body_hash)?;
            if let Some(s) = &edit.new_sig_hash {
                require_nonempty_pin("new_sig_hash", s)?;
            }
            if let Some(b) = &edit.new_body_hash {
                require_nonempty_pin("new_body_hash", b)?;
            }
            if let Some(cut) = &edit.cutover {
                validate_cutover(cut)?;
            }
            if let Some(payload) = &edit.payload {
                check_enc_limit("edit.payload", payload.len(), MAX_STRING_BYTES)?;
            }
        }
        FrameBody::Cutover(cut) => {
            validate_cutover(cut)?;
        }
        FrameBody::EgoMap(ego) => {
            if ego.max_hops == 0 || ego.max_hops > MAX_EGO_HOPS {
                return Err(EncodeError::InvalidEgoHop {
                    message: format!(
                        "max_hops ({}) must be in 1..={MAX_EGO_HOPS}",
                        ego.max_hops
                    ),
                });
            }
            check_enc_limit("ego.nodes", ego.nodes.len(), MAX_EGO_NODES)?;
            check_enc_limit("ego.edges", ego.edges.len(), MAX_EGO_EDGES)?;
            check_enc_limit("ego.next_hops", ego.next_hops.len(), MAX_ATTENTION_CUES)?;
            for n in &ego.nodes {
                if n.hop > ego.max_hops {
                    return Err(EncodeError::InvalidEgoHop {
                        message: format!(
                            "node `{}` hop ({}) exceeds max_hops ({})",
                            n.id, n.hop, ego.max_hops
                        ),
                    });
                }
            }
            for e in &ego.edges {
                check_enc_limit("ego.edge.taint", e.taint.len(), MAX_TAINT_LABELS)?;
            }
        }
        FrameBody::Slice(slice) => {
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
        }
        FrameBody::Error(err) => {
            if !is_valid_symbolic_error_code(&err.code) {
                return Err(EncodeError::InvalidErrorCode {
                    raw: err.code.clone(),
                });
            }
        }
    }
    Ok(())
}

fn validate_cutover(cut: &StagedCutover) -> Result<(), EncodeError> {
    require_nonempty_pin("staged_cutover_id", &cut.staged_cutover_id)?;
    require_nonempty_pin("symbol_id", &cut.symbol_id)?;
    require_nonempty_pin("signature_hash", &cut.signature_hash)?;
    require_nonempty_pin("body_hash", &cut.body_hash)?;
    require_nonempty_pin("pre_hash", &cut.pre_hash)?;
    require_nonempty_pin("post_hash", &cut.post_hash)?;
    Ok(())
}

fn require_nonempty_pin(field: &'static str, value: &str) -> Result<(), EncodeError> {
    if value.trim().is_empty() {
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
    header.version.as_deref() != Some("0.2.1")
}

fn encode_unchecked(out: &mut String, frame: &Frame) {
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
            write_atom(out, query);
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
    }
    for marker in &frame.markers {
        out.push('\n');
        encode_marker(out, marker);
    }
}

fn encode_header(out: &mut String, h: &Header) {
    out.push_str("@ok");
    if let Some(ver) = &h.version {
        out.push('/');
        write_atom(out, ver);
    }
    out.push_str(" task=");
    write_atom(out, &h.task);
    let _ = write!(out, " updated={} inv=[", h.updated);
    for (i, claim) in h.inv.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_atom(out, claim);
    }
    out.push_str("] quarantined=");
    match h.quarantined {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push('?'),
    }
    out.push_str(" loop=");
    write_atom(out, &h.loop_signal.action);
    let _ = write!(out, "({})", h.loop_signal.hit_count);
    if let Some(act) = h.illocution {
        out.push_str(" act=");
        out.push_str(act.as_str());
    }
    if let Some(dur) = h.durability {
        out.push_str(" dur=");
        out.push_str(dur.as_str());
    }
}

fn encode_symbol(out: &mut String, s: &SymbolRecord) {
    if s.is_primary {
        out.push_str("@sym ");
    }
    write_file_atom(out, &s.file);
    if let Some(sym) = &s.symbol {
        out.push(':');
        write_atom(out, sym);
    }
    out.push_str(" [");
    write_atom(out, &s.kind);
    let _ = write!(out, " L{}-{}]", s.start_line, s.end_line);
    if let Some(sig) = &s.sig_hash {
        out.push_str(" sig=");
        write_atom(out, sig);
    }
    if let Some(body) = &s.body_hash {
        out.push_str(" body=");
        write_atom(out, body);
    }
    if let Some(doc) = &s.doc_hash {
        out.push_str(" doc=");
        write_atom(out, doc);
    }
    if let Some(mk) = &s.match_kind {
        out.push_str(" match=");
        write_atom(out, mk.as_str());
    }
    if s.quarantined {
        out.push_str(" quarantined=true");
    }
    if let Some(dur) = s.durability {
        out.push_str(" dur=");
        out.push_str(dur.as_str());
    }
    if let Some(conf) = s.confidence {
        out.push_str(" conf=");
        out.push_str(conf.as_str());
    }
    if let Some(sig_text) = &s.signature {
        out.push_str(" :: ");
        write_line_text(out, sig_text);
    }
    if !s.imports.is_empty() {
        let _ = write!(out, "\n@imports {}", s.imports.len());
        for imp in &s.imports {
            out.push_str("\n  ");
            write_line_text(out, imp);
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
                if !file.is_empty() && !member.is_empty() {
                    return Some((file, member));
                }
                return None;
            }
        }
        i += 1;
    }
    None
}

fn encode_navigation(out: &mut String, nav: &NavFrame, v03_explicit: bool) {
    out.push_str("@ ");
    write_atom(out, &nav.root);
    for group in &nav.groups {
        out.push('\n');
        encode_edge_group(out, group, v03_explicit);
    }
}

fn encode_taint_list(out: &mut String, taint: &[String]) {
    out.push_str(" taint=[");
    for (i, label) in taint.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_atom(out, label);
    }
    out.push(']');
}

fn encode_leaf_attrs(out: &mut String, edge: &NavEdge) {
    let cnt = edge.count.max(1);
    if cnt > 1 {
        let _ = write!(out, " x{cnt}");
    }
    if let Some(role) = edge.cpg_role {
        out.push_str(" role=");
        out.push_str(role.as_str());
    }
    if !edge.taint.is_empty() {
        encode_taint_list(out, &edge.taint);
    }
}

fn encode_edge_group(out: &mut String, group: &EdgeGroup, v03_explicit: bool) {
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
        group.total_units.max(displayed_units)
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
    write_atom(out, &group.kind);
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
            write_atom(out, &edge.target);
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
                write_atom(out, file);
                for edge in &group.entries[i..j] {
                    let (_, member) = split_file_scope(&edge.target).unwrap();
                    out.push_str("\n      ");
                    write_atom(out, member);
                    encode_leaf_attrs(out, edge);
                }
                i = j;
                continue;
            }
        }
        let edge = &group.entries[i];
        out.push_str("\n    ");
        write_atom(out, &edge.target);
        encode_leaf_attrs(out, edge);
        i += 1;
    }
}

fn encode_edit(out: &mut String, edit: &EditFrame) {
    out.push_str("@edit sym=");
    write_atom(out, &edit.symbol_id);
    out.push_str(" sig=");
    write_atom(out, &edit.expected_sig_hash);
    out.push_str(" body=");
    write_atom(out, &edit.expected_body_hash);
    out.push_str(" kind=");
    write_atom(out, &edit.patch_kind);
    if let Some(new_sig) = &edit.new_sig_hash {
        out.push_str(" new_sig=");
        write_atom(out, new_sig);
    }
    if let Some(new_body) = &edit.new_body_hash {
        out.push_str(" new_body=");
        write_atom(out, new_body);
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

fn encode_cutover(out: &mut String, cut: &StagedCutover) {
    out.push_str("@cutover id=");
    write_atom(out, &cut.staged_cutover_id);
    out.push_str(" sym=");
    write_atom(out, &cut.symbol_id);
    out.push_str(" sig=");
    write_atom(out, &cut.signature_hash);
    out.push_str(" body=");
    write_atom(out, &cut.body_hash);
    out.push_str(" pre=");
    write_atom(out, &cut.pre_hash);
    out.push_str(" post=");
    write_atom(out, &cut.post_hash);
    out.push_str(" state=");
    out.push_str(cut.cutover_state.as_str());
}

fn encode_ego_map(out: &mut String, ego: &EgoMap) {
    out.push_str("@ego focus=");
    write_atom(out, &ego.focus);
    let _ = write!(
        out,
        " hops={} nodes={} edges={} attention={}",
        ego.max_hops,
        ego.nodes.len(),
        ego.edges.len(),
        ego.next_hops.len()
    );
    for n in &ego.nodes {
        out.push_str("\n  node ");
        write_atom(out, &n.id);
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
        write_atom(out, &e.from);
        out.push_str(" -> ");
        write_atom(out, &e.to);
        out.push_str(" kind=");
        write_atom(out, &e.kind);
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
        write_atom(out, &cue.target);
        let _ = write!(out, " prio={} code=", cue.priority);
        write_atom(out, &cue.cue_code);
    }
}

fn write_federated_id(out: &mut String, id: &FederatedId) {
    write_file_atom(out, &id.repo);
    out.push_str("::");
    write_file_atom(out, &id.pkg);
    out.push_str("::");
    write_file_atom(out, &id.path);
    out.push(':');
    write_atom(out, &id.sym);
}

fn encode_slice(out: &mut String, slice: &FederatedSlice) {
    let displayed = slice.entries.len();
    let total = slice.total_items.max(displayed);
    let omitted = total - displayed;
    out.push_str("@slice id=");
    write_atom(out, &slice.slice_id);
    out.push_str(" dur=");
    out.push_str(slice.durability.as_str());
    out.push_str(" conf=");
    out.push_str(slice.confidence.as_str());
    let _ = write!(out, " total={total} displayed={displayed} omitted={omitted}");
    for entry in &slice.entries {
        out.push_str("\n  ");
        write_federated_id(out, &entry.id);
        out.push_str(" kind=");
        write_atom(out, &entry.kind);
        out.push_str(" conf=");
        out.push_str(entry.confidence.as_str());
        if let Some(role) = entry.role {
            out.push_str(" role=");
            out.push_str(role.as_str());
        }
    }
}

fn encode_error(out: &mut String, err: &SymbolicError) {
    out.push_str("@err act=");
    out.push_str(err.illocution.as_str());
    out.push_str(" code=");
    write_atom(out, &err.code);
    if let Some(sym) = &err.subject {
        out.push_str(" sym=");
        write_atom(out, sym);
    }
    let _ = write!(out, " retryable={}", err.retryable);
}

fn encode_marker(out: &mut String, marker: &Marker) {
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
            write_atom(out, sym);
            if let Some(sig) = sig_hash {
                out.push_str(" sig=");
                write_atom(out, sig);
            }
            if let Some(body) = body_hash {
                out.push_str(" body=");
                write_atom(out, body);
            }
        }
        Marker::Stale { sym, reason } => {
            out.push_str("!stale sym=");
            write_atom(out, sym);
            if let Some(r) = reason {
                out.push_str(" reason=");
                write_atom(out, r);
            }
        }
        Marker::Suspended { sym, reason } => {
            out.push_str("!suspended sym=");
            write_atom(out, sym);
            if let Some(r) = reason {
                out.push_str(" reason=");
                write_atom(out, r);
            }
        }
    }
}

fn encode_scoped_tail(
    out: &mut String,
    scope: &str,
    direction: Option<Direction>,
    kind: Option<&str>,
) {
    write_atom(out, scope);
    if let Some(dir) = direction {
        out.push_str(" dir=");
        out.push_str(dir.word());
    }
    if let Some(k) = kind {
        out.push_str(" kind=");
        write_atom(out, k);
    }
}

// ============================================================================
// Decoder
// ============================================================================

struct Cursor<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> Cursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            line: 0,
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
                Some((self.line, s))
            }
            None => {
                self.pos = self.src.len();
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
        if !self.is_eof() {
            if self.src.as_bytes()[self.pos] == b'\n' {
                self.pos += 1;
                self.line += 1;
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
    check_dec_limit("frame.bytes", input.len(), MAX_FRAME_BYTES)?;
    let mut cur = Cursor::new(input);
    let Some((line_no, header_line)) = cur.next_line() else {
        return Err(DecodeError::UnexpectedEof {
            context: "reading header",
        });
    };
    let header = parse_header(header_line, line_no)?;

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

    let mut markers = Vec::new();
    while let Some((ln, line)) = cur.next_line() {
        check_dec_limit("markers", markers.len() + 1, MAX_MARKERS)?;
        markers.push(parse_marker(line, ln)?);
    }

    Ok(Frame {
        header,
        body,
        markers,
    })
}

fn is_marker_line(line: &str) -> bool {
    line.starts_with("@none ")
        || line.starts_with("@unknown ")
        || line.starts_with("@unsearched ")
        || line.starts_with("@quarantined ")
        || line.starts_with("!stale ")
        || line.starts_with("!suspended ")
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
    if end == 0 {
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
    if let Some(after_close) = rest.strip_prefix(']') {
        return Ok((labels, after_close));
    }
    loop {
        check_dec_limit("taint", labels.len() + 1, MAX_TAINT_LABELS)?;
        let (lbl, r) = decode_atom_prefix(rest, line)?;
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
        (Some(v), r)
    } else {
        (None, rest)
    };
    let rest = expect_prefix(rest, " task=", line_no)?;
    let (task, rest) = decode_atom_prefix(rest, line_no)?;
    let rest = expect_prefix(rest, " updated=", line_no)?;
    let (updated, rest) = parse_u64_prefix(rest, "updated", line_no)?;
    let mut rest = expect_prefix(rest, " inv=[", line_no)?;
    let mut inv = Vec::new();
    if let Some(after_close) = rest.strip_prefix(']') {
        rest = after_close;
    } else {
        loop {
            check_dec_limit("header.inv", inv.len() + 1, MAX_INV_CLAIMS)?;
            let (claim, r) = decode_atom_prefix(rest, line_no)?;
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
    } else {
        (None, rest)
    };
    let rest = expect_prefix(rest, " loop=", line_no)?;
    let (action, rest) = decode_atom_prefix(rest, line_no)?;
    let rest = expect_prefix(rest, "(", line_no)?;
    let (hit_count, rest) = parse_u64_prefix(rest, "loop.hit_count", line_no)?;
    let mut rest = expect_prefix(rest, ")", line_no)?;

    let mut illocution = None;
    let mut durability = None;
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
    })
}

fn parse_not_found(line: &str, line_no: usize) -> Result<FrameBody, DecodeError> {
    let rest = expect_prefix(line, "@not_found do_not_infer=", line_no)?;
    let (do_not_infer, rest) = parse_bool_prefix(rest, "do_not_infer", line_no)?;
    let rest = expect_prefix(rest, " query=", line_no)?;
    let (query, rest) = decode_atom_prefix(rest, line_no)?;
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
    if value.trim().is_empty() {
        return Err(DecodeError::MissingHashPin { line, field });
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
    require_decoded_pin("expected_sig_hash", &expected_sig_hash, line_no)?;

    let rest = rest
        .strip_prefix(" body=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "expected_body_hash",
        })?;
    let (expected_body_hash, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("expected_body_hash", &expected_body_hash, line_no)?;

    let rest = expect_prefix(rest, " kind=", line_no)?;
    let (patch_kind, mut rest) = decode_atom_prefix(rest, line_no)?;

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
            require_decoded_pin("new_sig_hash", &a, line_no)?;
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
            require_decoded_pin("new_body_hash", &a, line_no)?;
            new_body_hash = Some(a);
            rest = r;
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected attribute in @edit: `{after_sp}`"),
            });
        }
    }

    let cutover = if let Some(next) = cur.peek_line()
        && next.starts_with("@cutover ")
    {
        let (ln, cut_line) = cur.next_line().unwrap();
        Some(parse_cutover(cut_line, ln)?)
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
        Some(cur.take_verbatim_bytes(byte_len, src_line_no)?)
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
    require_decoded_pin("signature_hash", &signature_hash, line_no)?;

    let rest = rest
        .strip_prefix(" body=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "body_hash",
        })?;
    let (body_hash, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("body_hash", &body_hash, line_no)?;

    let rest = rest
        .strip_prefix(" pre=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "pre_hash",
        })?;
    let (pre_hash, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("pre_hash", &pre_hash, line_no)?;

    let rest = rest
        .strip_prefix(" post=")
        .ok_or(DecodeError::MissingHashPin {
            line: line_no,
            field: "post_hash",
        })?;
    let (post_hash, rest) = decode_atom_prefix(rest, line_no)?;
    require_decoded_pin("post_hash", &post_hash, line_no)?;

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
    let (attn_count, trailing) = parse_usize_prefix(rest, "ego.attention", line_no)?;
    check_dec_limit("ego.attention", attn_count, MAX_ATTENTION_CUES)?;
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in @ego header: `{trailing}`"),
        });
    }

    let mut nodes = Vec::with_capacity(node_count);
    for _ in 0..node_count {
        let (ln, nline) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
            context: "reading @ego node",
        })?;
        let r = expect_prefix(nline, "  node ", ln)?;
        let (id, r) = decode_atom_prefix(r, ln)?;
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
        nodes.push(EgoNode {
            id,
            hop,
            role,
            durability,
            confidence,
        });
    }

    let mut edges = Vec::with_capacity(edge_count);
    for _ in 0..edge_count {
        let (ln, eline) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
            context: "reading @ego edge",
        })?;
        let r = expect_prefix(eline, "  edge ", ln)?;
        let (from, r) = decode_atom_prefix(r, ln)?;
        let r = expect_prefix(r, " -> ", ln)?;
        let (to, r) = decode_atom_prefix(r, ln)?;
        let r = expect_prefix(r, " kind=", ln)?;
        let (kind, r) = decode_atom_prefix(r, ln)?;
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

    let mut next_hops = Vec::with_capacity(attn_count);
    for _ in 0..attn_count {
        let (ln, cline) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
            context: "reading @ego current-attention",
        })?;
        let r = expect_prefix(cline, "  current-attention ", ln)?;
        let (target, r) = decode_atom_prefix(r, ln)?;
        let r = expect_prefix(r, " prio=", ln)?;
        let (priority, r) = parse_u8_prefix(r, "ego.attention.prio", ln)?;
        let r = expect_prefix(r, " code=", ln)?;
        let (cue_code, trailing) = decode_atom_prefix(r, ln)?;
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
    })
}

fn parse_federated_id(input: &str, line: usize) -> Result<(FederatedId, &str), DecodeError> {
    let (repo, r) = decode_file_atom_prefix(input, line)?;
    let r = expect_prefix(r, "::", line)?;
    let (pkg, r) = decode_file_atom_prefix(r, line)?;
    let r = expect_prefix(r, "::", line)?;
    let (path, r) = decode_file_atom_prefix(r, line)?;
    let r = expect_prefix(r, ":", line)?;
    let (sym, r) = decode_atom_prefix(r, line)?;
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
    let rest = expect_prefix(line, "@slice id=", line_no)?;
    let (slice_id, rest) = decode_atom_prefix(rest, line_no)?;
    let rest = expect_prefix(rest, " dur=", line_no)?;
    let (dur_tok, rest) = decode_atom_prefix(rest, line_no)?;
    let durability = Durability::parse(&dur_tok).ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: format!("unknown durability `{dur_tok}`"),
    })?;
    let rest = expect_prefix(rest, " conf=", line_no)?;
    let (conf_tok, rest) = decode_atom_prefix(rest, line_no)?;
    let confidence = Confidence::parse(&conf_tok).ok_or_else(|| DecodeError::Syntax {
        line: line_no,
        message: format!("unknown confidence `{conf_tok}`"),
    })?;
    let rest = expect_prefix(rest, " total=", line_no)?;
    let (total_items, rest) = parse_usize_prefix(rest, "slice.total", line_no)?;
    let rest = expect_prefix(rest, " displayed=", line_no)?;
    let (displayed, rest) = parse_usize_prefix(rest, "slice.displayed", line_no)?;
    check_dec_limit("slice.entries", displayed, MAX_SLICE_ENTRIES)?;
    let rest = expect_prefix(rest, " omitted=", line_no)?;
    let (omitted, trailing) = parse_usize_prefix(rest, "slice.omitted", line_no)?;
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in @slice header: `{trailing}`"),
        });
    }
    if total_items < displayed || total_items - displayed != omitted {
        return Err(DecodeError::InconsistentTruncation {
            line: line_no,
            message: format!("total={total_items}, displayed={displayed}, omitted={omitted}"),
        });
    }

    let mut entries = Vec::with_capacity(displayed);
    for _ in 0..displayed {
        let (ln, iline) = cur.next_line().ok_or(DecodeError::UnexpectedEof {
            context: "reading @slice entry",
        })?;
        let r = expect_prefix(iline, "  ", ln)?;
        let (id, r) = parse_federated_id(r, ln)?;
        let r = expect_prefix(r, " kind=", ln)?;
        let (kind, r) = decode_atom_prefix(r, ln)?;
        let r = expect_prefix(r, " conf=", ln)?;
        let (ec_tok, mut r) = decode_atom_prefix(r, ln)?;
        let entry_conf = Confidence::parse(&ec_tok).ok_or_else(|| DecodeError::Syntax {
            line: ln,
            message: format!("unknown confidence `{ec_tok}`"),
        })?;
        let mut role = None;
        if !r.is_empty() {
            let sp = expect_prefix(r, " role=", ln)?;
            let (rtok, rest2) = decode_atom_prefix(sp, ln)?;
            role = Some(CpgRole::parse(&rtok).ok_or_else(|| DecodeError::Syntax {
                line: ln,
                message: format!("unknown CPG role `{rtok}`"),
            })?);
            r = rest2;
        }
        if !r.is_empty() {
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("unexpected trailing text in @slice entry: `{r}`"),
            });
        }
        entries.push(SliceEntry {
            id,
            kind,
            confidence: entry_conf,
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
    let (symbol, rest) = if let Some(after_colon) = rest.strip_prefix(':') {
        let (sym, r) = decode_atom_prefix(after_colon, line_no)?;
        (Some(sym), r)
    } else {
        (None, rest)
    };
    let rest = expect_prefix(rest, " [", line_no)?;
    let (kind, rest) = decode_atom_prefix(rest, line_no)?;
    let rest = expect_prefix(rest, " L", line_no)?;
    let (start_line, rest) = parse_u32_prefix(rest, "start_line", line_no)?;
    let rest = expect_prefix(rest, "-", line_no)?;
    let (end_line, rest) = parse_u32_prefix(rest, "end_line", line_no)?;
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
            signature = Some(decode_line_text(sig_text, line_no)?);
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
        check_dec_limit("symbol.imports", count, MAX_IMPORTS_PER_SYMBOL)?;
        for _ in 0..count {
            let Some((ln, imp_line)) = cur.next_line() else {
                return Err(DecodeError::UnexpectedEof {
                    context: "reading @imports entries",
                });
            };
            let body = expect_prefix(imp_line, "  ", ln)?;
            imports.push(decode_line_text(body, ln)?);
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
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in navigation root: `{trailing}`"),
        });
    }

    let mut groups = Vec::new();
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
        groups.push(parse_edge_group(cur)?);
    }

    Ok(NavFrame { root, groups })
}

fn parse_edge_group(cur: &mut Cursor<'_>) -> Result<EdgeGroup, DecodeError> {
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
            if total_u < disp_u {
                return Err(DecodeError::InconsistentTruncation {
                    line: hdr_line_no,
                    message: format!("total_units={total_u} < displayed_units={disp_u}"),
                });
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
            entries.push(NavEdge {
                target: format!("{parent}:{member}"),
                count,
                cpg_role,
                taint,
            });
        } else if next.starts_with("    ") {
            let (ln, line) = cur.next_line().unwrap();
            let has_children = cur.peek_line().is_some_and(|l| l.starts_with("      "));
            if has_children {
                let (parent, trailing) = decode_atom_prefix(&line[4..], ln)?;
                if !trailing.is_empty() {
                    return Err(DecodeError::Syntax {
                        line: ln,
                        message: format!(
                            "unexpected trailing text on file scope line: `{trailing}`"
                        ),
                    });
                }
                current_parent = Some(parent);
            } else {
                current_parent = None;
                check_dec_limit("group.entries", entries.len() + 1, MAX_EDGES_PER_GROUP)?;
                let (target, count, cpg_role, taint) = parse_leaf(&line[4..], ln)?;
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
    } else {
        Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unknown marker or unexpected trailing line: `{line}`"),
        })
    }
}

fn parse_scoped_marker(
    input: &str,
    line_no: usize,
) -> Result<(String, Option<Direction>, Option<String>), DecodeError> {
    let rest = expect_prefix(input, "scope=", line_no)?;
    let (scope, mut rest) = decode_atom_prefix(rest, line_no)?;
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
    if rest.is_empty() {
        return Ok((sym, None));
    }
    let rest = expect_prefix(rest, " reason=", line_no)?;
    let (reason, trailing) = decode_atom_prefix(rest, line_no)?;
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in freeze marker: `{trailing}`"),
        });
    }
    Ok((sym, Some(reason)))
}
