//! Marain v0.1–v0.3 text frame, body, and marker encoders.

use std::fmt::Write;

use crate::atom::{
    TextSink, is_blank_or_invisible, write_atom, write_atom_to, write_file_atom_to,
    write_line_text_to,
};
use crate::error::EncodeError;
use crate::limits::{MAX_ASPECT_COMPACT_BYTES, MAX_FRAME_BYTES};
use crate::model::{
    AspectDigest, Confidence, Direction, Durability, EdgeGroup, EditFrame, EgoMap, FederatedId,
    FederatedSlice, Foil, Frame, FrameBody, Header, Hearsay, Marker, NavEdge, NavFrame,
    StagedCutover, Strain, SymbolRecord, SymbolicError, Tally, Tremor,
};

use super::orth::format_canonical_float;
use super::validate::validate_frame;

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

/// Encode a [`Frame`] into compact LLM-Text UID framing (Exp 18 target #4):
/// omits unrequested `@ok` header noise (when header has default/empty metadata)
/// and omits `sig=`/`body=`/`doc=` hashes on [`SymbolRecord`]s, while still
/// strictly enforcing Threat 4 hash pins on `@edit` and `@cutover` frames.
///
/// Headerless UID framing is a v0.3 form. Marain-1 (`@1.0`) frames have no headerless
/// variant, so they are emitted in full canonical Marain-1 form (same as [`try_encode`]).
pub fn encode_uid(frame: &Frame) -> Result<String, EncodeError> {
    if crate::model::is_marain1_version(frame.header.version.as_deref()) {
        return try_encode(frame);
    }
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
        && frame.header.version.as_deref() == Some(crate::model::HEADERLESS_UID_VERSION);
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

fn is_v03_explicit(header: &Header) -> bool {
    header.version.as_deref() == Some(crate::model::V03_VERSION)
}

pub(super) fn encode_unchecked<W: TextSink>(out: &mut W, frame: &Frame) {
    if crate::model::is_marain1_version(frame.header.version.as_deref()) {
        super::v1_encode::encode_v1_unchecked(out, frame);
        return;
    }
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

pub(super) fn encode_aspect_to<W: TextSink>(out: &mut W, aspect: &AspectDigest) {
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

pub(super) fn encode_tremor<W: TextSink>(out: &mut W, tremor: &Tremor) {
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

pub(super) fn encode_strain<W: TextSink>(out: &mut W, strain: &Strain) {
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

pub(super) fn encode_foil<W: TextSink>(out: &mut W, foil: &Foil) {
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
