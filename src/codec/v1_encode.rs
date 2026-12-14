//! Marain-1 (v1.0, A6 "sigil rings") canonical text encoder.

use std::collections::HashMap;

use crate::atom::{
    TextSink, write_atom_excluding_lead, write_atom_excluding_lead_and_reserved, write_atom_to,
    write_file_atom_excluding_lead, write_file_atom_to, write_line_text_to, write_quoted_to,
};
use crate::model::{
    AspectDigest, Confidence, Direction, Durability, EdgeGroup, EdgeUnit, EditFrame, EgoMap,
    FederatedId, FederatedSlice, Foil, Frame, FrameBody, Header, Hearsay, Illocution, Marker,
    NavEdge, NavFrame, Provenance, StagedCutover, Strain, SymbolRecord, SymbolicError, Tally,
    Tremor,
};

use super::orth::format_canonical_float;

/// Disallowed leading ASCII bytes for top-level bare `sym.file` atoms in Marain-1.
pub(super) const LEAD_TOP_FILE: &[u8] = b"#>-|_?*";
/// Disallowed leading ASCII bytes for header task, nav root, leaf target, and absence scope.
pub(super) const LEAD_SIGIL_ATOM: &[u8] = b"?*";
/// Disallowed leading ASCII bytes for `@ego` `node.id` atoms (confidence strokes + ring prefix).
pub(super) const LEAD_NODE_ID: &[u8] = b"=~+*%";
/// Disallowed leading ASCII bytes for `@ego` focus and edge/cue atom endpoints (ring prefix).
pub(super) const LEAD_EGO_REF: &[u8] = b"%";
/// Reserved bare words for `@ego` edge `from` endpoint (cue prefix).
pub(super) const RESERVED_EGO_FROM: &[&str] = &["next"];
/// Disallowed leading ASCII bytes for absence marker `kind` (direction sigils).
pub(super) const LEAD_ABS_KIND: &[u8] = b"<>";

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

#[inline]
fn stance_sigil(act: Illocution) -> &'static str {
    match act {
        Illocution::Assert => "!",
        Illocution::Petition => "?",
    }
}

#[inline]
fn dur_sigil(dur: Durability) -> &'static str {
    match dur {
        Durability::Volatile => "^volatile",
        Durability::Normal => "^normal",
        Durability::Durable => "^durable",
    }
}

#[inline]
fn conf_sigil(conf: Confidence) -> &'static str {
    match conf {
        Confidence::Exact => "=",
        Confidence::Heuristic => "~",
        Confidence::Dynamic => "+",
        Confidence::Unknown => "*",
    }
}

#[inline]
fn nav_arrow(prov: Provenance, dir: Direction) -> &'static str {
    match (prov, dir) {
        (Provenance::StaticExact, Direction::In) => "<=",
        (Provenance::StaticHeuristic, Direction::In) => "<~",
        (Provenance::Dynamic, Direction::In) => "<+",
        (Provenance::Unknown, Direction::In) => "<*",
        (Provenance::StaticExact, Direction::Out) => "=>",
        (Provenance::StaticHeuristic, Direction::Out) => "~>",
        (Provenance::Dynamic, Direction::Out) => "+>",
        (Provenance::Unknown, Direction::Out) => "*>",
    }
}

#[inline]
fn ego_arrow(prov: Provenance) -> &'static str {
    match prov {
        Provenance::StaticExact => "=>",
        Provenance::StaticHeuristic => "~>",
        Provenance::Dynamic => "+>",
        Provenance::Unknown => "*>",
    }
}

#[inline]
fn dir_sigil(dir: Direction) -> &'static str {
    match dir {
        Direction::In => "<",
        Direction::Out => ">",
    }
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

pub(super) fn encode_v1_unchecked<W: TextSink>(out: &mut W, frame: &Frame) {
    encode_v1_header(out, &frame.header);
    match &frame.body {
        FrameBody::Empty => {}
        FrameBody::Symbols(symbols) => {
            for sym in symbols {
                out.push('\n');
                encode_v1_symbol(out, sym);
            }
        }
        FrameBody::Navigation(nav) => {
            out.push('\n');
            encode_v1_navigation(out, nav);
        }
        FrameBody::NotFound {
            do_not_infer,
            query,
        } => {
            out.push_str("\n@not_found ");
            write_atom_to(out, query);
            if !*do_not_infer {
                out.push_str(" do_not_infer=false");
            }
        }
        FrameBody::Edit(edit) => {
            out.push('\n');
            encode_v1_edit(out, edit);
        }
        FrameBody::Cutover(cut) => {
            out.push('\n');
            encode_v1_cutover(out, cut);
        }
        FrameBody::EgoMap(ego) => {
            out.push('\n');
            encode_v1_ego_map(out, ego);
        }
        FrameBody::Slice(slice) => {
            out.push('\n');
            encode_v1_slice(out, slice);
        }
        FrameBody::Error(err) => {
            out.push('\n');
            encode_v1_error(out, err);
        }
        FrameBody::Aspect(aspect) => {
            out.push('\n');
            encode_v1_aspect_to(out, aspect);
        }
        FrameBody::Strain(strain) => {
            out.push('\n');
            encode_v1_strain(out, strain);
        }
    }
    for marker in &frame.markers {
        out.push('\n');
        encode_v1_marker(out, marker);
    }
}

fn encode_v1_header<W: TextSink>(out: &mut W, h: &Header) {
    out.push_str("@1.0 ");
    write_atom_excluding_lead(out, &h.task, LEAD_SIGIL_ATOM);
    if let Some(act) = h.illocution {
        out.push(' ');
        out.push_str(stance_sigil(act));
    }
    if let Some(wager) = h.wager {
        out.push(' ');
        out.push_str(&format_canonical_float(wager));
    }
    if let Some(dur) = h.durability {
        out.push(' ');
        out.push_str(dur_sigil(dur));
    }
    match h.quarantined {
        Some(0) => {}
        Some(n) => {
            out.push_str(" quarantined=");
            push_u64(out, n);
        }
        None => {
            out.push_str(" quarantined=*");
        }
    }
    if h.loop_signal.action != "ok" || h.loop_signal.hit_count != 1 {
        out.push_str(" loop=");
        write_atom_to(out, &h.loop_signal.action);
        out.push('(');
        push_u64(out, h.loop_signal.hit_count);
        out.push(')');
    }
    if h.updated != 0 {
        out.push_str(" updated=");
        push_u64(out, h.updated);
    }
    if !h.inv.is_empty() {
        out.push_str(" inv=");
        encode_atom_list(out, &h.inv);
    }
}

fn encode_v1_symbol<W: TextSink>(out: &mut W, s: &SymbolRecord) {
    if s.is_primary {
        out.push_str("@sym ");
    }
    write_file_atom_excluding_lead(out, &s.file, LEAD_TOP_FILE);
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
    if let Some(mk) = &s.match_kind {
        out.push_str(" match=");
        write_atom_to(out, mk.as_str());
    }
    if s.quarantined {
        out.push_str(" quarantined");
    }
    if let Some(dur) = s.durability {
        out.push(' ');
        out.push_str(dur_sigil(dur));
    }
    if let Some(conf) = s.confidence {
        out.push(' ');
        out.push_str(conf_sigil(conf));
    }
    if let Some(sig_text) = &s.signature {
        out.push_str(" :: ");
        write_line_text_to(out, sig_text);
    }
    if !s.imports.is_empty() {
        out.push_str("\n@imports");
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

fn encode_v1_navigation<W: TextSink>(out: &mut W, nav: &NavFrame) {
    out.push_str("@ ");
    write_atom_excluding_lead(out, &nav.root, LEAD_SIGIL_ATOM);
    for group in &nav.groups {
        out.push('\n');
        encode_v1_edge_group(out, group);
    }
}

fn encode_v1_edge_group<W: TextSink>(out: &mut W, group: &EdgeGroup) {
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
    out.push_str(nav_arrow(group.provenance, group.direction));
    out.push(' ');
    write_atom_to(out, &group.kind);
    if omitted == 0 {
        if group.unit != EdgeUnit::Sites {
            out.push(' ');
            out.push_str(group.unit.as_str());
        }
    } else {
        let _ = write!(
            out,
            " total={total_peers} {}={total_units}",
            group.unit.as_str()
        );
    }

    for edge in &group.entries {
        out.push_str("\n    ");
        encode_v1_leaf(out, edge);
    }
}

fn encode_v1_leaf<W: TextSink>(out: &mut W, edge: &NavEdge) {
    write_atom_excluding_lead(out, &edge.target, LEAD_SIGIL_ATOM);
    let cnt = edge.count.max(1);
    if cnt > 1 {
        out.push_str(" x");
        push_u64(out, u64::from(cnt));
    }
    if let Some(role) = edge.cpg_role {
        out.push(' ');
        out.push_str(role.as_str());
    }
    if !edge.taint.is_empty() {
        out.push(' ');
        encode_atom_list(out, &edge.taint);
    }
}

fn encode_v1_edit<W: TextSink>(out: &mut W, edit: &EditFrame) {
    out.push_str("@edit ");
    write_atom_to(out, &edit.symbol_id);
    out.push(' ');
    write_atom_to(out, &edit.patch_kind);
    out.push_str(" sig=");
    write_atom_to(out, &edit.expected_sig_hash);
    out.push_str(" body=");
    write_atom_to(out, &edit.expected_body_hash);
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
        encode_v1_cutover(out, cut);
    }
    if let Some(payload) = &edit.payload {
        let _ = write!(out, "\n@src {}\n", payload.len());
        out.push_str(payload);
    }
}

fn encode_v1_cutover<W: TextSink>(out: &mut W, cut: &StagedCutover) {
    out.push_str("@cutover ");
    write_atom_to(out, &cut.staged_cutover_id);
    out.push(' ');
    write_atom_to(out, &cut.symbol_id);
    out.push(' ');
    out.push_str(cut.cutover_state.as_str());
    out.push_str(" sig=");
    write_atom_to(out, &cut.signature_hash);
    out.push_str(" body=");
    write_atom_to(out, &cut.body_hash);
    out.push_str(" pre=");
    write_atom_to(out, &cut.pre_hash);
    out.push_str(" post=");
    write_atom_to(out, &cut.post_hash);
}

fn encode_v1_ego_map<W: TextSink>(out: &mut W, ego: &EgoMap) {
    out.push_str("@ego ");
    write_atom_excluding_lead(out, &ego.focus, LEAD_EGO_REF);
    let _ = write!(out, " hops={}", ego.max_hops);
    if ego.omitted_peers > 0 {
        let _ = write!(out, " omitted={}", ego.omitted_peers);
    }

    let mut rings: HashMap<&str, usize> = HashMap::with_capacity(ego.nodes.len());
    for (idx, n) in ego.nodes.iter().enumerate() {
        let ring = idx + 1;
        rings.entry(n.id.as_str()).or_insert(ring);
        out.push_str("\n  %");
        push_u64(out, ring as u64);
        out.push(' ');
        if let Some(conf) = n.confidence {
            out.push_str(conf_sigil(conf));
        }
        write_atom_excluding_lead(out, &n.id, LEAD_NODE_ID);
        out.push(' ');
        push_u64(out, u64::from(n.hop));
        if let Some(role) = n.role {
            out.push(' ');
            out.push_str(role.as_str());
        }
        if let Some(dur) = n.durability {
            out.push(' ');
            out.push_str(dur_sigil(dur));
        }
    }

    for e in &ego.edges {
        out.push_str("\n  ");
        if let Some(&r) = rings.get(e.from.as_str()) {
            out.push('%');
            push_u64(out, r as u64);
        } else {
            write_atom_excluding_lead_and_reserved(out, &e.from, LEAD_EGO_REF, RESERVED_EGO_FROM);
        }
        out.push(' ');
        out.push_str(ego_arrow(e.provenance));
        out.push(' ');
        if let Some(&r) = rings.get(e.to.as_str()) {
            out.push('%');
            push_u64(out, r as u64);
        } else {
            write_atom_excluding_lead(out, &e.to, LEAD_EGO_REF);
        }
        out.push(' ');
        write_atom_to(out, &e.kind);
        if let Some(role) = e.role {
            out.push(' ');
            out.push_str(role.as_str());
        }
        if !e.taint.is_empty() {
            out.push(' ');
            encode_atom_list(out, &e.taint);
        }
    }

    for cue in &ego.next_hops {
        out.push_str("\n  next ");
        if let Some(&r) = rings.get(cue.target.as_str()) {
            out.push('%');
            push_u64(out, r as u64);
        } else {
            write_atom_excluding_lead(out, &cue.target, LEAD_EGO_REF);
        }
        out.push(' ');
        push_u64(out, u64::from(cue.priority));
        out.push(' ');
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

fn encode_v1_slice<W: TextSink>(out: &mut W, slice: &FederatedSlice) {
    let displayed = slice.entries.len();
    let total = slice.total_items.max(displayed);
    out.push_str("@slice ");
    write_atom_to(out, &slice.slice_id);
    if slice.durability != Durability::Durable {
        out.push(' ');
        out.push_str(dur_sigil(slice.durability));
    }
    if slice.confidence != Confidence::Exact {
        out.push(' ');
        out.push_str(conf_sigil(slice.confidence));
    }
    if total > displayed {
        let _ = write!(out, " total={total}");
    }
    for entry in &slice.entries {
        out.push_str("\n  ");
        write_federated_id(out, &entry.id);
        out.push(' ');
        write_atom_to(out, &entry.kind);
        if entry.confidence != Confidence::Exact {
            out.push(' ');
            out.push_str(conf_sigil(entry.confidence));
        }
        if let Some(role) = entry.role {
            out.push(' ');
            out.push_str(role.as_str());
        }
    }
}

fn encode_v1_error<W: TextSink>(out: &mut W, err: &SymbolicError) {
    out.push_str("@err ");
    out.push_str(stance_sigil(err.illocution));
    out.push(' ');
    write_atom_to(out, &err.code);
    out.push(' ');
    out.push_str(if err.retryable { "retry" } else { "final" });
    if let Some(sym) = &err.subject {
        out.push(' ');
        write_atom_to(out, sym);
    }
}

pub(super) fn encode_v1_aspect_to<W: TextSink>(out: &mut W, aspect: &AspectDigest) {
    out.push_str("@aspect ");
    encode_atom_list(out, &aspect.sigils);
    out.push(' ');
    encode_atom_list(out, &aspect.taint);
    out.push(' ');
    encode_atom_list(out, &aspect.motifs);
    if aspect.truncated {
        out.push_str(" trunc");
    }
}

fn encode_v1_strain<W: TextSink>(out: &mut W, strain: &Strain) {
    out.push_str("@strain ");
    write_atom_to(out, &strain.subject);
    out.push(' ');
    out.push_str(&format_canonical_float(strain.score));
    out.push(' ');
    out.push_str(strain.trend.as_str());
    let _ = write!(
        out,
        " window={} tremors={}",
        strain.window, strain.tremor_count
    );
    if let Some(top_kind) = strain.top_kind {
        out.push_str(" top=");
        out.push_str(top_kind.as_str());
    }
}

fn encode_v1_tally<W: TextSink>(out: &mut W, tally: &Tally) {
    out.push('#');
    write_atom_to(out, &tally.tally_id);
    out.push(' ');
    out.push_str(tally.kind.as_str());
    out.push(' ');
    write_atom_to(out, &tally.subject);
    out.push(' ');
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

fn encode_v1_hearsay<W: TextSink>(out: &mut W, hearsay: &Hearsay) {
    out.push_str("> ");
    write_atom_to(out, &hearsay.subject);
    out.push(' ');
    write_quoted_to(out, &hearsay.claim);
    if let Some(source) = &hearsay.source {
        out.push_str(" source=");
        write_atom_to(out, source);
    }
}

fn encode_v1_tremor<W: TextSink>(out: &mut W, tremor: &Tremor) {
    out.push_str("@tremor ");
    out.push_str(tremor.kind.as_str());
    out.push(' ');
    write_atom_to(out, &tremor.subject);
    out.push(' ');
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

fn encode_v1_foil<W: TextSink>(out: &mut W, foil: &Foil) {
    out.push_str("@foil ");
    write_atom_to(out, &foil.foil_id);
    out.push(' ');
    write_atom_to(out, &foil.mutation_kind);
    out.push(' ');
    write_atom_to(out, &foil.target_symbol);
    out.push(' ');
    write_atom_to(out, &foil.digest);
}

fn encode_v1_scoped_tail<W: TextSink>(
    out: &mut W,
    scope: &str,
    direction: Option<Direction>,
    kind: Option<&str>,
) {
    write_atom_excluding_lead(out, scope, LEAD_SIGIL_ATOM);
    if let Some(dir) = direction {
        out.push(' ');
        out.push_str(dir_sigil(dir));
    }
    if let Some(k) = kind {
        out.push(' ');
        write_atom_excluding_lead(out, k, LEAD_ABS_KIND);
    }
}

fn encode_v1_marker<W: TextSink>(out: &mut W, marker: &Marker) {
    match marker {
        Marker::None {
            scope,
            direction,
            kind,
        } => {
            out.push_str("- ");
            encode_v1_scoped_tail(out, scope, *direction, kind.as_deref());
        }
        Marker::Unknown {
            scope,
            direction,
            kind,
        } => {
            out.push_str("| ");
            encode_v1_scoped_tail(out, scope, *direction, kind.as_deref());
        }
        Marker::Unsearched {
            scope,
            direction,
            kind,
        } => {
            out.push_str("_ ");
            encode_v1_scoped_tail(out, scope, *direction, kind.as_deref());
        }
        Marker::Quarantined {
            sym,
            sig_hash,
            body_hash,
        } => {
            out.push_str("@quarantined ");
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
            out.push_str("@stale ");
            write_atom_to(out, sym);
            if let Some(r) = reason {
                out.push_str(" reason=");
                write_atom_to(out, r);
            }
        }
        Marker::Suspended { sym, reason } => {
            out.push_str("@suspended ");
            write_atom_to(out, sym);
            if let Some(r) = reason {
                out.push_str(" reason=");
                write_atom_to(out, r);
            }
        }
        Marker::Tally(tally) => encode_v1_tally(out, tally),
        Marker::Hearsay(hearsay) => encode_v1_hearsay(out, hearsay),
        Marker::Tremor(tremor) => encode_v1_tremor(out, tremor),
        Marker::Foil(foil) => encode_v1_foil(out, foil),
    }
}
