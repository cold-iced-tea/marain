//! Scry display-primitive projection adapter (Substrate D).
//!
//! Projects canonical Marain [`Frame`] IR directly into deterministic,
//! structured Scry UI/DOM display primitives without re-parsing text wire lines.

use crate::atom::is_blank_or_invisible;
use crate::codec::{
    canonical_text_frame_bytes, check_frame_strings, format_canonical_float, validate_aspect,
    validate_cutover, validate_edit, validate_ego_map, validate_foil, validate_frame,
    validate_hearsay, validate_navigation, validate_slice, validate_strain, validate_symbols,
    validate_tally, validate_tremor,
};
use crate::error::EncodeError;
use crate::limits::{MAX_FRAME_BYTES, MAX_INV_CLAIMS, MAX_MARKERS, MAX_STRING_BYTES};
use crate::model::{
    Confidence, CpgRole, CutoverState, Direction, Durability, EdgeUnit, FederatedId, Frame,
    FrameBody, Illocution, Marker, Provenance, StrainTrend, TallyKind, TremorKind,
    is_valid_loop_action, is_valid_symbolic_error_code, is_valid_version_token,
};

/// A deterministic Scry display projection derived from a canonical [`Frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScryProjection {
    pub task: String,
    pub illocution: Option<Illocution>,
    pub durability: Option<Durability>,
    /// Calibrated confidence stake (`header.wager`) quantized to basis points `[0, 10_000]`.
    pub wager_bps: Option<u16>,
    pub primitives: Vec<ScryPrimitive>,
}

/// Individual display primitives consumable by Scry DOM/UI renderers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScryPrimitive {
    Banner {
        task: String,
        updated: u64,
        invalidated_count: usize,
        quarantined: Option<u64>,
        loop_action: String,
        loop_hits: u64,
        wager_bps: Option<u16>,
    },
    NodeCard {
        id: String,
        kind: String,
        span: (u32, u32),
        quarantined: bool,
        durability: Option<Durability>,
        confidence: Option<Confidence>,
    },
    EgoSummary {
        focus: String,
        max_hops: u8,
        displayed_nodes: usize,
        displayed_edges: usize,
        omitted_peers: usize,
    },
    EgoNodeCard {
        id: String,
        hop: u8,
        role: Option<CpgRole>,
        durability: Option<Durability>,
        confidence: Option<Confidence>,
    },
    NavGroupSummary {
        root: String,
        provenance: Provenance,
        direction: Direction,
        kind: String,
        unit: EdgeUnit,
        displayed_peers: usize,
        total_peers: usize,
        omitted_peers: usize,
        total_units: u64,
    },
    EdgeRow {
        from: String,
        to: String,
        kind: String,
        count: u32,
        cpg_role: Option<CpgRole>,
        taint_count: usize,
    },
    EditBadge {
        symbol_id: String,
        patch_kind: String,
        expected_sig_hash: String,
        expected_body_hash: String,
        new_sig_hash: Option<String>,
        new_body_hash: Option<String>,
        has_payload: bool,
    },
    CutoverBadge {
        staged_cutover_id: String,
        symbol_id: String,
        state: CutoverState,
        pre_hash: String,
        post_hash: String,
    },
    AttentionPin {
        focus: String,
        target: String,
        priority: u8,
        cue_code: String,
    },
    SliceSummary {
        slice_id: String,
        durability: Durability,
        confidence: Confidence,
        displayed: usize,
        total: usize,
    },
    SliceEntryRow {
        slice_id: String,
        id: FederatedId,
        kind: String,
        confidence: Confidence,
        role: Option<CpgRole>,
    },
    AlertChip {
        illocution: Option<Illocution>,
        code: String,
        subject: Option<String>,
        retryable: bool,
        do_not_infer: bool,
    },
    AspectSummary {
        sigil_count: usize,
        taint_count: usize,
        motif_count: usize,
        truncated: bool,
    },
    StrainBadge {
        subject: String,
        score_bps: u16,
        trend: StrainTrend,
        window: u32,
        tremor_count: u32,
        top_kind: Option<TremorKind>,
    },
    TallyBadge {
        tally_id: String,
        kind: TallyKind,
        subject: String,
        digest: String,
        tool: Option<String>,
        run_id: Option<String>,
    },
    FoilBadge {
        foil_id: String,
        sim: bool,
        target_symbol: String,
        mutation_kind: String,
        digest: String,
    },
    TremorBadge {
        kind: TremorKind,
        subject: String,
        value: String,
        baseline: Option<String>,
        aspect_digest: Option<String>,
        run_id: Option<String>,
        model: Option<String>,
    },
    QuarantinedBadge {
        sym: String,
        sig_hash: Option<String>,
        body_hash: Option<String>,
    },
    HearsayBadge {
        subject: String,
        claim: String,
        source: Option<String>,
    },
    StaleBadge {
        sym: String,
        reason: Option<String>,
    },
    SuspendedBadge {
        sym: String,
        reason: Option<String>,
    },
    MarkerTag {
        tag: &'static str,
        target: String,
        direction: Option<Direction>,
        kind: Option<String>,
    },
}

/// Validate a canonical [`Frame`] fail-closed and project it into Scry display primitives.
///
/// Rejects frames violating Marain invariants (including non-zero wager on `@unknown`
/// abstain frames, out-of-range/non-finite `header.wager`, and non-finite or out-of-range
/// `strain.score`) with [`EncodeError`].
pub fn try_project_to_scry(frame: &Frame) -> Result<ScryProjection, EncodeError> {
    validate_frame(frame)?;
    Ok(project_to_scry(frame))
}

const MAX_ALERT_SUBJECT_BYTES: usize = 256;

fn find_st_or_bel_end(bytes: &[u8], start: usize, allow_bel: bool) -> Option<usize> {
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if allow_bel && b == 0x07 {
            return Some(i + 1);
        }
        if b == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
            return Some(i + 2);
        }
        // 8-bit ST (U+009C -> UTF-8 0xC2 0x9C)
        if b == 0xc2 && i + 1 < bytes.len() && bytes[i + 1] == 0x9c {
            return Some(i + 2);
        }
        i += 1;
    }
    None
}

fn find_csi_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i < bytes.len() && (0x30..=0x3f).contains(&bytes[i]) {
        i += 1;
    }
    while i < bytes.len() && (0x20..=0x2f).contains(&bytes[i]) {
        i += 1;
    }
    if i < bytes.len() && (0x40..=0x7e).contains(&bytes[i]) {
        Some(i + 1)
    } else {
        None
    }
}

fn sanitize_display_text(s: &str) -> String {
    if s.chars()
        .all(|c| !c.is_control() && !crate::atom::is_invisible_or_bidi_format(c))
    {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == 0x1b {
            if i + 1 < bytes.len() {
                match bytes[i + 1] {
                    b'[' => {
                        if let Some(end) = find_csi_end(bytes, i + 2) {
                            i = end;
                            continue;
                        }
                    }
                    b']' => {
                        if let Some(end) = find_st_or_bel_end(bytes, i + 2, true) {
                            i = end;
                            continue;
                        }
                    }
                    b'P' | b'X' | b'^' | b'_' => {
                        if let Some(end) = find_st_or_bel_end(bytes, i + 2, false) {
                            i = end;
                            continue;
                        }
                    }
                    b'(' | b')' | b'*' | b'+' | b'-' | b'.' | b'/'
                        if i + 2 < bytes.len() && (0x20..=0x7e).contains(&bytes[i + 2]) =>
                    {
                        i += 3;
                        continue;
                    }
                    _ => {}
                }
            }
            i += 1;
            continue;
        }
        // 8-bit C1 CSI/OSC/DCS/SOS/PM/APC (UTF-8: 0xC2 0x90..=0x9F)
        if b == 0xc2 && i + 1 < bytes.len() {
            match bytes[i + 1] {
                0x9b => {
                    if let Some(end) = find_csi_end(bytes, i + 2) {
                        i = end;
                        continue;
                    }
                    i += 2;
                    continue;
                }
                0x9d => {
                    if let Some(end) = find_st_or_bel_end(bytes, i + 2, true) {
                        i = end;
                        continue;
                    }
                    i += 2;
                    continue;
                }
                0x90 | 0x98 | 0x9e | 0x9f => {
                    if let Some(end) = find_st_or_bel_end(bytes, i + 2, false) {
                        i = end;
                        continue;
                    }
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        let ch = s[i..].chars().next().unwrap();
        if !ch.is_control() && !crate::atom::is_invisible_or_bidi_format(ch) {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    out
}

fn sanitize_federated_id(id: &FederatedId) -> FederatedId {
    FederatedId {
        repo: sanitize_display_text(&id.repo),
        pkg: sanitize_display_text(&id.pkg),
        path: sanitize_display_text(&id.path),
        sym: sanitize_display_text(&id.sym),
    }
}

fn safe_subject(s: &str) -> Option<String> {
    if is_blank_or_invisible(s) || s.len() > MAX_STRING_BYTES {
        return None;
    }
    let sanitized = sanitize_display_text(s);
    if is_blank_or_invisible(&sanitized) {
        return None;
    }
    if sanitized.len() <= MAX_ALERT_SUBJECT_BYTES {
        Some(sanitized)
    } else {
        let mut end = MAX_ALERT_SUBJECT_BYTES;
        while end > 0 && !sanitized.is_char_boundary(end) {
            end -= 1;
        }
        Some(sanitized[..end].to_owned())
    }
}

fn escape_node_card_part(s: &str) -> String {
    if !s.contains(['%', ':']) {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            ':' => out.push_str("%3A"),
            _ => out.push(ch),
        }
    }
    out
}

fn push_fail_closed_alert(
    primitives: &mut Vec<ScryPrimitive>,
    projection_illocution: &mut Option<Illocution>,
    fail_closed: &mut bool,
    code: &str,
    subject: Option<String>,
) {
    *fail_closed = true;
    *projection_illocution = Some(Illocution::Petition);
    primitives.push(ScryPrimitive::AlertChip {
        illocution: Some(Illocution::Petition),
        code: code.to_owned(),
        subject: subject.and_then(|s| safe_subject(&s)),
        retryable: false,
        do_not_infer: true,
    });
}

/// Project a canonical [`Frame`] into Scry display primitives.
///
/// Enforces the `UNKNOWN = 0` actuarial invariant via [`Frame::effective_wager`] so
/// abstaining/`@unknown` frames always project `wager_bps = Some(0)`. Invalid
/// out-of-range/non-finite `header.wager` values and non-finite/out-of-range
/// `strain.score` values are flagged with fail-closed `AlertChip` primitives rather
/// than silently clamped into fabricated basis points.
pub fn project_to_scry(frame: &Frame) -> ScryProjection {
    let is_neg_zero = |w: f64| w == 0.0 && w.is_sign_negative();
    let mut invalid_wager_raw: Option<String> = None;
    let wager_bps = if frame.is_unknown_abstain() {
        if let Some(w) = frame.header.wager
            && (!w.is_finite() || !(0.0..=1.0).contains(&w) || w > 0.0 || is_neg_zero(w))
        {
            invalid_wager_raw = Some(format!("{w}"));
        }
        Some((frame.effective_wager() * 10_000.0).round() as u16)
    } else {
        match frame.header.wager {
            None => None,
            Some(w) if w.is_finite() && (0.0..=1.0).contains(&w) && !is_neg_zero(w) => {
                let eff = frame.effective_wager();
                let bps = if eff > 0.0 {
                    ((eff * 10_000.0).round() as u16).max(1)
                } else {
                    0
                };
                Some(bps)
            }
            Some(w) => {
                invalid_wager_raw = Some(format!("{w}"));
                None
            }
        }
    };

    let quarantine_contradiction = frame
        .header
        .quarantined
        .is_some_and(|q| q < frame.min_quarantined_count());
    let illocution_contradiction = frame.has_illocution_contradiction();
    let invalid_loop_action = !is_valid_loop_action(&frame.header.loop_signal.action);
    let sanitized_task = sanitize_display_text(&frame.header.task);
    let task_is_invalid = is_blank_or_invisible(&frame.header.task)
        || frame.header.task.len() > MAX_STRING_BYTES
        || is_blank_or_invisible(&sanitized_task);
    let mut seen_inv = std::collections::HashSet::with_capacity(frame.header.inv.len());
    let mut dup_inv = false;
    let mut bad_inv_item = false;
    for c in &frame.header.inv {
        if is_blank_or_invisible(c)
            || c.len() > MAX_STRING_BYTES
            || is_blank_or_invisible(&sanitize_display_text(c))
        {
            bad_inv_item = true;
        } else if !seen_inv.insert(c.as_str()) {
            dup_inv = true;
        }
    }
    let invalid_header = task_is_invalid
        || frame
            .header
            .version
            .as_deref()
            .is_some_and(|v| !is_valid_version_token(v))
        || frame.header.inv.len() > MAX_INV_CLAIMS
        || bad_inv_item
        || dup_inv;
    let banner_task = if task_is_invalid {
        "<invalid>".to_owned()
    } else {
        sanitized_task
    };
    let task_subject = safe_subject(&frame.header.task);
    let mut banner_seen_inv = std::collections::HashSet::new();
    let banner_invalidated_count = frame
        .header
        .inv
        .iter()
        .take(MAX_INV_CLAIMS)
        .filter(|c| !is_blank_or_invisible(c) && !is_blank_or_invisible(&sanitize_display_text(c)))
        .filter(|c| banner_seen_inv.insert(c.as_str()))
        .count();
    let mut fail_closed = illocution_contradiction;
    let mut projection_illocution = if illocution_contradiction {
        Some(Illocution::Petition)
    } else {
        frame.header.illocution
    };
    let banner_quarantined = if quarantine_contradiction {
        None
    } else {
        frame.header.quarantined
    };
    let banner_loop_action = if invalid_loop_action {
        "halt".to_owned()
    } else {
        frame.header.loop_signal.action.clone()
    };

    let mut primitives = vec![ScryPrimitive::Banner {
        task: banner_task.clone(),
        updated: frame.header.updated,
        invalidated_count: banner_invalidated_count,
        quarantined: banner_quarantined,
        loop_action: banner_loop_action,
        loop_hits: frame.header.loop_signal.hit_count,
        wager_bps,
    }];
    if invalid_header {
        push_fail_closed_alert(
            &mut primitives,
            &mut projection_illocution,
            &mut fail_closed,
            "E_INVALID_HEADER",
            None,
        );
    }
    if invalid_loop_action {
        push_fail_closed_alert(
            &mut primitives,
            &mut projection_illocution,
            &mut fail_closed,
            "E_INVALID_LOOP_ACTION",
            task_subject.clone(),
        );
    }
    if quarantine_contradiction {
        push_fail_closed_alert(
            &mut primitives,
            &mut projection_illocution,
            &mut fail_closed,
            "E_QUARANTINE_CONTRADICTION",
            task_subject.clone(),
        );
    }
    if illocution_contradiction {
        push_fail_closed_alert(
            &mut primitives,
            &mut projection_illocution,
            &mut fail_closed,
            "E_ILLOCUTION_CONTRADICTION",
            task_subject.clone(),
        );
    }
    if let Some(raw_wager) = invalid_wager_raw {
        push_fail_closed_alert(
            &mut primitives,
            &mut projection_illocution,
            &mut fail_closed,
            "E_INVALID_WAGER",
            Some(raw_wager),
        );
    }

    let mut raw_str_bytes: usize = 0;
    let mut str_count: usize = 0;
    let string_limit_exceeded = check_frame_strings(frame, |s| {
        if s.len() > MAX_STRING_BYTES {
            return Err(());
        }
        raw_str_bytes = raw_str_bytes.saturating_add(s.len());
        str_count = str_count.saturating_add(1);
        Ok(())
    })
    .is_err();
    let upper_bound = raw_str_bytes
        .saturating_mul(6)
        .saturating_add(str_count.saturating_mul(160))
        .saturating_add(frame.markers.len().saturating_mul(256))
        .saturating_add(512);
    let frame_limit_exceeded = string_limit_exceeded
        || raw_str_bytes > MAX_FRAME_BYTES
        || crate::binary::canonical_binary_frame_bytes(frame) > MAX_FRAME_BYTES
        || ((upper_bound > MAX_FRAME_BYTES || frame.markers.len() > MAX_MARKERS)
            && canonical_text_frame_bytes(frame) > MAX_FRAME_BYTES);
    if frame_limit_exceeded {
        push_fail_closed_alert(
            &mut primitives,
            &mut projection_illocution,
            &mut fail_closed,
            "E_LIMIT_EXCEEDED",
            task_subject,
        );
        return ScryProjection {
            task: banner_task,
            illocution: projection_illocution,
            durability: frame.header.durability,
            wager_bps,
            primitives,
        };
    }

    match &frame.body {
        FrameBody::Empty => {}
        FrameBody::Symbols(syms) => {
            if validate_symbols(syms).is_ok() {
                for s in syms {
                    let clean_file = sanitize_display_text(&s.file);
                    let id = match &s.symbol {
                        Some(sym) => format!(
                            "{}:{}",
                            escape_node_card_part(&clean_file),
                            escape_node_card_part(&sanitize_display_text(sym))
                        ),
                        None => escape_node_card_part(&clean_file),
                    };
                    primitives.push(ScryPrimitive::NodeCard {
                        id,
                        kind: sanitize_display_text(&s.kind),
                        span: (s.start_line, s.end_line),
                        quarantined: s.quarantined,
                        durability: s.durability,
                        confidence: s.confidence,
                    });
                }
            } else {
                push_fail_closed_alert(
                    &mut primitives,
                    &mut projection_illocution,
                    &mut fail_closed,
                    "E_INVALID_SYMBOLS",
                    task_subject.clone(),
                );
            }
        }
        FrameBody::Navigation(nav) => {
            if validate_navigation(nav).is_ok() {
                let clean_root = sanitize_display_text(&nav.root);
                for g in &nav.groups {
                    let clean_kind = sanitize_display_text(&g.kind);
                    primitives.push(ScryPrimitive::NavGroupSummary {
                        root: clean_root.clone(),
                        provenance: g.provenance,
                        direction: g.direction,
                        kind: clean_kind.clone(),
                        unit: g.unit,
                        displayed_peers: g.displayed_peers(),
                        total_peers: g.total_peers,
                        omitted_peers: g.omitted_peers(),
                        total_units: g.total_units,
                    });
                    for e in &g.entries {
                        let clean_target = sanitize_display_text(&e.target);
                        let (from, to) = match g.direction {
                            Direction::In => (clean_target, clean_root.clone()),
                            Direction::Out => (clean_root.clone(), clean_target),
                        };
                        primitives.push(ScryPrimitive::EdgeRow {
                            from,
                            to,
                            kind: clean_kind.clone(),
                            count: e.count,
                            cpg_role: e.cpg_role,
                            taint_count: e.taint.len(),
                        });
                    }
                }
            } else {
                push_fail_closed_alert(
                    &mut primitives,
                    &mut projection_illocution,
                    &mut fail_closed,
                    "E_INVALID_NAV",
                    safe_subject(&nav.root),
                );
            }
        }
        FrameBody::NotFound {
            do_not_infer,
            query,
        } => {
            if is_blank_or_invisible(query) {
                push_fail_closed_alert(
                    &mut primitives,
                    &mut projection_illocution,
                    &mut fail_closed,
                    "E_INVALID_NOT_FOUND",
                    None,
                );
            } else {
                if matches!(projection_illocution, Some(Illocution::Assert)) {
                    projection_illocution = Some(Illocution::Petition);
                }
                primitives.push(ScryPrimitive::AlertChip {
                    illocution: projection_illocution,
                    code: "E_NOT_FOUND".to_owned(),
                    subject: safe_subject(query),
                    retryable: false,
                    do_not_infer: *do_not_infer || fail_closed,
                });
            }
        }
        FrameBody::Edit(edit) => {
            if validate_edit(edit).is_ok() {
                primitives.push(ScryPrimitive::EditBadge {
                    symbol_id: sanitize_display_text(&edit.symbol_id),
                    patch_kind: sanitize_display_text(&edit.patch_kind),
                    expected_sig_hash: sanitize_display_text(&edit.expected_sig_hash),
                    expected_body_hash: sanitize_display_text(&edit.expected_body_hash),
                    new_sig_hash: edit.new_sig_hash.as_deref().map(sanitize_display_text),
                    new_body_hash: edit.new_body_hash.as_deref().map(sanitize_display_text),
                    has_payload: edit.payload.is_some(),
                });
                if let Some(cut) = &edit.cutover {
                    primitives.push(ScryPrimitive::CutoverBadge {
                        staged_cutover_id: sanitize_display_text(&cut.staged_cutover_id),
                        symbol_id: sanitize_display_text(&cut.symbol_id),
                        state: cut.cutover_state,
                        pre_hash: sanitize_display_text(&cut.pre_hash),
                        post_hash: sanitize_display_text(&cut.post_hash),
                    });
                }
            } else {
                push_fail_closed_alert(
                    &mut primitives,
                    &mut projection_illocution,
                    &mut fail_closed,
                    "E_INVALID_EDIT",
                    safe_subject(&edit.symbol_id),
                );
            }
        }
        FrameBody::Cutover(cut) => {
            if validate_cutover(cut).is_ok() {
                primitives.push(ScryPrimitive::CutoverBadge {
                    staged_cutover_id: sanitize_display_text(&cut.staged_cutover_id),
                    symbol_id: sanitize_display_text(&cut.symbol_id),
                    state: cut.cutover_state,
                    pre_hash: sanitize_display_text(&cut.pre_hash),
                    post_hash: sanitize_display_text(&cut.post_hash),
                });
            } else {
                push_fail_closed_alert(
                    &mut primitives,
                    &mut projection_illocution,
                    &mut fail_closed,
                    "E_INVALID_CUTOVER",
                    safe_subject(&cut.symbol_id),
                );
            }
        }
        FrameBody::EgoMap(ego) => {
            if validate_ego_map(ego).is_ok() {
                let clean_focus = sanitize_display_text(&ego.focus);
                primitives.push(ScryPrimitive::EgoSummary {
                    focus: clean_focus.clone(),
                    max_hops: ego.max_hops,
                    displayed_nodes: ego.nodes.len(),
                    displayed_edges: ego.edges.len(),
                    omitted_peers: ego.omitted_peers,
                });
                for node in &ego.nodes {
                    primitives.push(ScryPrimitive::EgoNodeCard {
                        id: sanitize_display_text(&node.id),
                        hop: node.hop,
                        role: node.role,
                        durability: node.durability,
                        confidence: node.confidence,
                    });
                }
                for e in &ego.edges {
                    primitives.push(ScryPrimitive::EdgeRow {
                        from: sanitize_display_text(&e.from),
                        to: sanitize_display_text(&e.to),
                        kind: sanitize_display_text(&e.kind),
                        count: 1,
                        cpg_role: e.role,
                        taint_count: e.taint.len(),
                    });
                }
                for cue in &ego.next_hops {
                    primitives.push(ScryPrimitive::AttentionPin {
                        focus: clean_focus.clone(),
                        target: sanitize_display_text(&cue.target),
                        priority: cue.priority,
                        cue_code: sanitize_display_text(&cue.cue_code),
                    });
                }
            } else {
                push_fail_closed_alert(
                    &mut primitives,
                    &mut projection_illocution,
                    &mut fail_closed,
                    "E_INVALID_EGO",
                    safe_subject(&ego.focus),
                );
            }
        }
        FrameBody::Slice(slice) => {
            if validate_slice(slice).is_ok() {
                let clean_slice_id = sanitize_display_text(&slice.slice_id);
                primitives.push(ScryPrimitive::SliceSummary {
                    slice_id: clean_slice_id.clone(),
                    durability: slice.durability,
                    confidence: slice.confidence,
                    displayed: slice.entries.len(),
                    total: slice.total_items,
                });
                for entry in &slice.entries {
                    primitives.push(ScryPrimitive::SliceEntryRow {
                        slice_id: clean_slice_id.clone(),
                        id: sanitize_federated_id(&entry.id),
                        kind: sanitize_display_text(&entry.kind),
                        confidence: entry.confidence,
                        role: entry.role,
                    });
                }
            } else {
                push_fail_closed_alert(
                    &mut primitives,
                    &mut projection_illocution,
                    &mut fail_closed,
                    "E_INVALID_SLICE",
                    safe_subject(&slice.slice_id),
                );
            }
        }
        FrameBody::Error(err) => {
            let valid_subject = err
                .subject
                .as_deref()
                .is_none_or(|s| !is_blank_or_invisible(s));
            if is_valid_symbolic_error_code(&err.code) && valid_subject {
                let downgraded = illocution_contradiction || fail_closed;
                primitives.push(ScryPrimitive::AlertChip {
                    illocution: if downgraded {
                        Some(Illocution::Petition)
                    } else {
                        Some(err.illocution)
                    },
                    code: err.code.clone(),
                    subject: err.subject.as_deref().and_then(safe_subject),
                    retryable: err.retryable,
                    do_not_infer: downgraded,
                });
            } else {
                push_fail_closed_alert(
                    &mut primitives,
                    &mut projection_illocution,
                    &mut fail_closed,
                    "E_INVALID_ERROR_CODE",
                    None,
                );
            }
        }
        FrameBody::Aspect(aspect) => {
            if validate_aspect(aspect).is_ok() {
                primitives.push(ScryPrimitive::AspectSummary {
                    sigil_count: aspect.sigils.len(),
                    taint_count: aspect.taint.len(),
                    motif_count: aspect.motifs.len(),
                    truncated: aspect.truncated,
                });
            } else {
                push_fail_closed_alert(
                    &mut primitives,
                    &mut projection_illocution,
                    &mut fail_closed,
                    "E_INVALID_ASPECT",
                    task_subject.clone(),
                );
            }
        }
        FrameBody::Strain(strain) => {
            if validate_strain(strain).is_ok() {
                let bps = if strain.score > 0.0 {
                    ((strain.score * 10_000.0).round() as u16).max(1)
                } else {
                    0
                };
                primitives.push(ScryPrimitive::StrainBadge {
                    subject: sanitize_display_text(&strain.subject),
                    score_bps: bps,
                    trend: strain.trend,
                    window: strain.window,
                    tremor_count: strain.tremor_count,
                    top_kind: strain.top_kind,
                });
            } else {
                push_fail_closed_alert(
                    &mut primitives,
                    &mut projection_illocution,
                    &mut fail_closed,
                    "E_INVALID_STRAIN",
                    safe_subject(&strain.subject),
                );
            }
        }
    }

    if frame.markers.len() > MAX_MARKERS {
        push_fail_closed_alert(
            &mut primitives,
            &mut projection_illocution,
            &mut fail_closed,
            "E_TOO_MANY_MARKERS",
            task_subject.clone(),
        );
    }

    let mut seen_tally_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut seen_foil_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for m in frame.markers.iter().take(MAX_MARKERS) {
        match m {
            Marker::Tally(t) => {
                if validate_tally(t).is_ok() && seen_tally_ids.insert(t.tally_id.as_str()) {
                    primitives.push(ScryPrimitive::TallyBadge {
                        tally_id: sanitize_display_text(&t.tally_id),
                        kind: t.kind,
                        subject: sanitize_display_text(&t.subject),
                        digest: sanitize_display_text(&t.digest),
                        tool: t.tool.as_deref().map(sanitize_display_text),
                        run_id: t.run_id.as_deref().map(sanitize_display_text),
                    });
                } else {
                    push_fail_closed_alert(
                        &mut primitives,
                        &mut projection_illocution,
                        &mut fail_closed,
                        "E_INVALID_TALLY",
                        safe_subject(&t.tally_id),
                    );
                }
            }
            Marker::Foil(f) => {
                if validate_foil(f).is_ok() && seen_foil_ids.insert(f.foil_id.as_str()) {
                    primitives.push(ScryPrimitive::FoilBadge {
                        foil_id: sanitize_display_text(&f.foil_id),
                        sim: f.sim,
                        target_symbol: sanitize_display_text(&f.target_symbol),
                        mutation_kind: sanitize_display_text(&f.mutation_kind),
                        digest: sanitize_display_text(&f.digest),
                    });
                } else {
                    push_fail_closed_alert(
                        &mut primitives,
                        &mut projection_illocution,
                        &mut fail_closed,
                        "E_FORGED_FOIL",
                        safe_subject(&f.foil_id),
                    );
                }
            }
            Marker::Tremor(t) => {
                if validate_tremor(t).is_ok() {
                    primitives.push(ScryPrimitive::TremorBadge {
                        kind: t.kind,
                        subject: sanitize_display_text(&t.subject),
                        value: format_canonical_float(t.value),
                        baseline: t.baseline.map(format_canonical_float),
                        aspect_digest: t.aspect_digest.as_deref().map(sanitize_display_text),
                        run_id: t.run_id.as_deref().map(sanitize_display_text),
                        model: t.model.as_deref().map(sanitize_display_text),
                    });
                } else {
                    push_fail_closed_alert(
                        &mut primitives,
                        &mut projection_illocution,
                        &mut fail_closed,
                        "E_INVALID_TREMOR",
                        safe_subject(&t.subject),
                    );
                }
            }
            Marker::Quarantined {
                sym,
                sig_hash,
                body_hash,
            } => {
                let valid = !is_blank_or_invisible(sym)
                    && sig_hash
                        .as_deref()
                        .is_none_or(crate::model::is_valid_hash_pin)
                    && body_hash
                        .as_deref()
                        .is_none_or(crate::model::is_valid_hash_pin);
                if valid {
                    primitives.push(ScryPrimitive::QuarantinedBadge {
                        sym: sanitize_display_text(sym),
                        sig_hash: sig_hash.as_deref().map(sanitize_display_text),
                        body_hash: body_hash.as_deref().map(sanitize_display_text),
                    });
                } else {
                    push_fail_closed_alert(
                        &mut primitives,
                        &mut projection_illocution,
                        &mut fail_closed,
                        "E_INVALID_MARKER",
                        None,
                    );
                }
            }
            Marker::Hearsay(h) => {
                if validate_hearsay(h).is_ok() {
                    primitives.push(ScryPrimitive::HearsayBadge {
                        subject: sanitize_display_text(&h.subject),
                        claim: sanitize_display_text(&h.claim),
                        source: h.source.as_deref().map(sanitize_display_text),
                    });
                } else {
                    push_fail_closed_alert(
                        &mut primitives,
                        &mut projection_illocution,
                        &mut fail_closed,
                        "E_INVALID_HEARSAY",
                        None,
                    );
                }
            }
            Marker::Stale { sym, reason } => {
                let valid = !is_blank_or_invisible(sym)
                    && reason.as_deref().is_none_or(|r| !is_blank_or_invisible(r));
                if valid {
                    primitives.push(ScryPrimitive::StaleBadge {
                        sym: sanitize_display_text(sym),
                        reason: reason.as_deref().map(sanitize_display_text),
                    });
                } else {
                    push_fail_closed_alert(
                        &mut primitives,
                        &mut projection_illocution,
                        &mut fail_closed,
                        "E_INVALID_MARKER",
                        None,
                    );
                }
            }
            Marker::Suspended { sym, reason } => {
                let valid = !is_blank_or_invisible(sym)
                    && reason.as_deref().is_none_or(|r| !is_blank_or_invisible(r));
                if valid {
                    primitives.push(ScryPrimitive::SuspendedBadge {
                        sym: sanitize_display_text(sym),
                        reason: reason.as_deref().map(sanitize_display_text),
                    });
                } else {
                    push_fail_closed_alert(
                        &mut primitives,
                        &mut projection_illocution,
                        &mut fail_closed,
                        "E_INVALID_MARKER",
                        None,
                    );
                }
            }
            other => {
                let (tag, scope, direction, kind) = match other {
                    Marker::None {
                        scope,
                        direction,
                        kind,
                    } => ("none", scope, *direction, kind),
                    Marker::Unknown {
                        scope,
                        direction,
                        kind,
                    } => ("unknown", scope, *direction, kind),
                    Marker::Unsearched {
                        scope,
                        direction,
                        kind,
                    } => ("unsearched", scope, *direction, kind),
                    Marker::Tally(_)
                    | Marker::Foil(_)
                    | Marker::Tremor(_)
                    | Marker::Quarantined { .. }
                    | Marker::Hearsay(_)
                    | Marker::Stale { .. }
                    | Marker::Suspended { .. } => unreachable!(),
                };
                let valid = !is_blank_or_invisible(scope)
                    && kind.as_deref().is_none_or(|k| !is_blank_or_invisible(k));
                if valid {
                    primitives.push(ScryPrimitive::MarkerTag {
                        tag,
                        target: sanitize_display_text(scope),
                        direction,
                        kind: kind.as_deref().map(sanitize_display_text),
                    });
                } else {
                    push_fail_closed_alert(
                        &mut primitives,
                        &mut projection_illocution,
                        &mut fail_closed,
                        "E_INVALID_MARKER",
                        None,
                    );
                }
            }
        }
    }

    if fail_closed {
        for primitive in &mut primitives {
            if let ScryPrimitive::AlertChip {
                illocution,
                do_not_infer,
                ..
            } = primitive
            {
                *illocution = Some(Illocution::Petition);
                *do_not_infer = true;
            }
        }
    }

    ScryProjection {
        task: banner_task,
        illocution: projection_illocution,
        durability: frame.header.durability,
        wager_bps,
        primitives,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Header;

    #[test]
    fn whet_r30_unknown_zero_wager_not_flagged_invalid() {
        // Kills foil-marain-fbd76622 (`w > 0.0` -> `w >= 0.0` on @unknown abstain frame).
        let frame = Frame {
            header: Header::new("r30-unknown-wager").with_wager(0.0),
            body: FrameBody::Empty,
            markers: vec![Marker::Unknown {
                scope: "src/lib.rs".into(),
                direction: None,
                kind: None,
            }],
        };
        let proj = project_to_scry(&frame);
        assert_eq!(proj.wager_bps, Some(0));
        assert!(
            !proj.primitives.iter().any(|p| matches!(
                p,
                ScryPrimitive::AlertChip { code, .. } if code == "E_INVALID_WAGER"
            )),
            "wager=Some(0.0) on @unknown must not emit E_INVALID_WAGER: {proj:?}"
        );
    }

    #[test]
    fn whet_r30_exact_quarantined_count_not_contradiction() {
        // Kills foil-marain-3729406c (`q < frame.min_quarantined_count()` -> `<=`).
        let mut clean_header = Header::new("r30-clean");
        clean_header.quarantined = Some(0);
        let clean = Frame {
            header: clean_header,
            body: FrameBody::Empty,
            markers: vec![],
        };
        let clean_proj = project_to_scry(&clean);
        assert!(
            !clean_proj.primitives.iter().any(|p| matches!(
                p,
                ScryPrimitive::AlertChip { code, .. } if code == "E_QUARANTINE_CONTRADICTION"
            )),
            "quarantined=Some(0) with 0 markers must not be a contradiction"
        );
        assert!(matches!(
            clean_proj.primitives.first(),
            Some(ScryPrimitive::Banner {
                quarantined: Some(0),
                ..
            })
        ));

        let mut exact_header = Header::new("r30-exact-q");
        exact_header.quarantined = Some(1);
        let exact = Frame {
            header: exact_header,
            body: FrameBody::Empty,
            markers: vec![Marker::Quarantined {
                sym: "src/lib.rs:foo".into(),
                sig_hash: None,
                body_hash: None,
            }],
        };
        let exact_proj = project_to_scry(&exact);
        assert!(
            !exact_proj.primitives.iter().any(|p| matches!(
                p,
                ScryPrimitive::AlertChip { code, .. } if code == "E_QUARANTINE_CONTRADICTION"
            )),
            "quarantined=Some(1) with 1 marker must not be a contradiction"
        );
        assert!(matches!(
            exact_proj.primitives.first(),
            Some(ScryPrimitive::Banner {
                quarantined: Some(1),
                ..
            })
        ));
    }

    #[test]
    fn whet_r32_safe_subject_accepts_exact_max_string_bytes() {
        // Kills foil-marain-fac39755 (`s.len() <= MAX_STRING_BYTES` -> `<` / `>` -> `>=`).
        let exact = "a".repeat(MAX_STRING_BYTES);
        let got = safe_subject(&exact).expect("subject of exact MAX_STRING_BYTES must be accepted");
        assert_eq!(got.len(), MAX_ALERT_SUBJECT_BYTES);
        let over = "a".repeat(MAX_STRING_BYTES + 1);
        assert!(
            safe_subject(&over).is_none(),
            "subject exceeding MAX_STRING_BYTES must be rejected"
        );
    }

    #[test]
    fn whet_r32_negative_zero_wager_rejected_in_scry() {
        // Kills foil-marain-34b03d10 (`w == 0.0 && w.is_sign_negative()` -> `w != 0.0 && ...`).
        let non_abstain = Frame {
            header: Header::new("r32-neg-zero").with_wager(-0.0),
            body: FrameBody::Empty,
            markers: vec![],
        };
        let proj = project_to_scry(&non_abstain);
        assert_eq!(proj.wager_bps, None);
        assert!(
            proj.primitives.iter().any(|p| matches!(
                p,
                ScryPrimitive::AlertChip { code, .. } if code == "E_INVALID_WAGER"
            )),
            "wager=Some(-0.0) must emit E_INVALID_WAGER: {proj:?}"
        );

        let abstain = Frame {
            header: Header::new("r32-neg-zero-abstain").with_wager(-0.0),
            body: FrameBody::Empty,
            markers: vec![Marker::Unknown {
                scope: "src/lib.rs".into(),
                direction: None,
                kind: None,
            }],
        };
        let abstain_proj = project_to_scry(&abstain);
        assert!(
            abstain_proj.primitives.iter().any(|p| matches!(
                p,
                ScryPrimitive::AlertChip { code, .. } if code == "E_INVALID_WAGER"
            )),
            "wager=Some(-0.0) on @unknown must emit E_INVALID_WAGER: {abstain_proj:?}"
        );
    }

    #[test]
    fn whet_r34_safe_subject_strips_control_and_invisible_chars() {
        // Kills foil-marain-f66277a3 (`!c.is_control() && !is_invisible_or_bidi_format(c)` -> `||`).
        assert_eq!(
            safe_subject("a\nb\u{200B}c"),
            Some("abc".to_owned()),
            "safe_subject must strip both control and invisible/BiDi characters"
        );
    }

    #[test]
    fn bb_r24_0002_positive_sub_half_bps_wager_never_collides_with_zero() {
        let frame = Frame {
            header: Header::new("r24-tiny-wager").with_wager(0.00001),
            body: FrameBody::Empty,
            markers: vec![],
        };
        let proj = project_to_scry(&frame);
        assert_eq!(
            proj.wager_bps,
            Some(1),
            "positive sub-0.00005 wager must clamp to >= 1 bps instead of colliding with UNKNOWN=0"
        );

        let zero_frame = Frame {
            header: Header::new("r24-zero-wager").with_wager(0.0),
            body: FrameBody::Empty,
            markers: vec![],
        };
        assert_eq!(project_to_scry(&zero_frame).wager_bps, Some(0));
    }

    #[test]
    fn bb_r24_0002_sanitizes_control_and_bidi_in_banner_and_primitives() {
        use crate::model::{Hearsay, SymbolRecord};

        let frame = Frame {
            header: Header::new("task\x1b[31m\u{202E}evil"),
            body: FrameBody::Symbols(vec![SymbolRecord::new(
                "src/\u{202E}lib.rs",
                Some("fn_\x1bname".to_owned()),
                "fn\x07",
                1,
                2,
            )]),
            markers: vec![Marker::Hearsay(Hearsay {
                subject: "sub\u{202E}j".to_owned(),
                claim: "cl\x1baim".to_owned(),
                source: Some("src\x00x".to_owned()),
            })],
        };
        let proj = project_to_scry(&frame);
        assert_eq!(proj.task, "taskevil");
        assert!(matches!(
            &proj.primitives[0],
            ScryPrimitive::Banner { task, .. } if task == "taskevil"
        ));
        assert!(proj.primitives.iter().any(|p| matches!(
            p,
            ScryPrimitive::NodeCard { id, kind, .. }
                if id == "src/lib.rs:fn_name" && kind == "fn"
        )));
        assert!(proj.primitives.iter().any(|p| matches!(
            p,
            ScryPrimitive::HearsayBadge { subject, claim, source }
                if subject == "subj" && claim == "claim" && source.as_deref() == Some("srcx")
        )));
    }

    #[test]
    fn bb_r24_0002_binary_frame_cap_enforced_in_project_to_scry() {
        use crate::model::{EdgeGroup, NavEdge, NavFrame};

        // Construct a grouped NavFrame whose canonical text representation is small
        // (<= MAX_FRAME_BYTES) while its MRN3 binary representation exceeds MAX_FRAME_BYTES.
        // Each NavEdge in binary takes >= 16 bytes even for a 1-byte target; 300_000 entries
        // exceeds 4 MiB in binary while text is ~900 KiB.
        let entries: Vec<NavEdge> = (0..300_000).map(|_| NavEdge::new("a", 1)).collect();
        let frame = Frame {
            header: Header::new("r24-bin-cap"),
            body: FrameBody::Navigation(NavFrame {
                root: "r".to_owned(),
                groups: vec![EdgeGroup {
                    provenance: Provenance::StaticExact,
                    direction: Direction::Out,
                    kind: "call".to_owned(),
                    unit: EdgeUnit::Sites,
                    total_peers: entries.len(),
                    total_units: entries.len() as u64,
                    entries,
                }],
            }),
            markers: vec![],
        };
        assert!(
            canonical_text_frame_bytes(&frame) <= MAX_FRAME_BYTES,
            "fixture must stay under text cap"
        );
        assert!(
            crate::binary::canonical_binary_frame_bytes(&frame) > MAX_FRAME_BYTES,
            "fixture must exceed binary cap"
        );
        let proj = project_to_scry(&frame);
        assert_eq!(proj.illocution, Some(Illocution::Petition));
        assert!(
            proj.primitives.iter().any(|p| matches!(
                p,
                ScryPrimitive::AlertChip {
                    code,
                    do_not_infer: true,
                    illocution: Some(Illocution::Petition),
                    ..
                } if code == "E_LIMIT_EXCEEDED"
            )),
            "project_to_scry must emit fail-closed E_LIMIT_EXCEEDED when binary cap exceeded: {proj:?}"
        );
    }

    #[test]
    fn bb_r24_0002_body_alert_chips_downgraded_when_later_marker_fails_closed() {
        use crate::model::{Foil, SymbolicError};

        let forged_foil = Marker::Foil(Foil {
            foil_id: "foil-1".to_owned(),
            sim: false,
            target_symbol: "lib.rs:foo".to_owned(),
            mutation_kind: "eq_to_ne".to_owned(),
            digest: "a".repeat(64),
        });

        let err_frame = Frame {
            header: Header::new("r24-err-downgrade").with_illocution(Illocution::Assert),
            body: FrameBody::Error(SymbolicError {
                illocution: Illocution::Assert,
                code: "E_TEST_FAILURE".to_owned(),
                subject: Some("src/lib.rs".to_owned()),
                retryable: false,
            }),
            markers: vec![forged_foil.clone()],
        };
        let err_proj = project_to_scry(&err_frame);
        assert_eq!(err_proj.illocution, Some(Illocution::Petition));
        for p in &err_proj.primitives {
            if let ScryPrimitive::AlertChip {
                illocution,
                do_not_infer,
                ..
            } = p
            {
                assert_eq!(*illocution, Some(Illocution::Petition));
                assert!(*do_not_infer);
            }
        }

        let nf_frame = Frame {
            header: Header::new("r24-nf-downgrade"),
            body: FrameBody::NotFound {
                do_not_infer: false,
                query: "missing_sym".to_owned(),
            },
            markers: vec![forged_foil],
        };
        let nf_proj = project_to_scry(&nf_frame);
        assert_eq!(nf_proj.illocution, Some(Illocution::Petition));
        for p in &nf_proj.primitives {
            if let ScryPrimitive::AlertChip {
                illocution,
                do_not_infer,
                ..
            } = p
            {
                assert_eq!(*illocution, Some(Illocution::Petition));
                assert!(*do_not_infer);
            }
        }
    }

    #[test]
    fn bb_r24_0001_control_only_task_fails_closed_in_scry_and_validate() {
        let frame = Frame {
            header: Header::new("\x1b"),
            body: FrameBody::Empty,
            markers: vec![],
        };
        assert!(validate_frame(&frame).is_err());
        let proj = project_to_scry(&frame);
        assert_eq!(proj.task, "<invalid>");
        assert!(proj.primitives.iter().any(|p| matches!(
            p,
            ScryPrimitive::AlertChip { code, .. } if code == "E_INVALID_HEADER"
        )));
    }

    #[test]
    fn regression_bb_r25_0015_scry_header_version_dup_inv_control_task_and_ansi_strip() {
        // 1. Prose header.version ("ASSERT safe") must emit E_INVALID_HEADER and downgrade to PETITION.
        let mut bad_ver = Frame {
            header: Header::new("t-ver").with_illocution(Illocution::Assert),
            body: FrameBody::Empty,
            markers: vec![],
        };
        bad_ver.header.version = Some("ASSERT safe".to_owned());
        let p_ver = project_to_scry(&bad_ver);
        assert_eq!(p_ver.illocution, Some(Illocution::Petition));
        assert!(p_ver.primitives.iter().any(|p| matches!(
            p,
            ScryPrimitive::AlertChip {
                code,
                illocution: Some(Illocution::Petition),
                do_not_infer: true,
                ..
            } if code == "E_INVALID_HEADER"
        )));

        // 2. Duplicate header.inv claims must emit E_INVALID_HEADER, downgrade to PETITION,
        //    and not inflate Banner.invalidated_count.
        let mut dup_inv = Frame {
            header: Header::new("t-dup").with_illocution(Illocution::Assert),
            body: FrameBody::Empty,
            markers: vec![],
        };
        dup_inv.header.inv = vec!["c1".to_owned(), "c1".to_owned(), "c1".to_owned()];
        let p_dup = project_to_scry(&dup_inv);
        assert_eq!(p_dup.illocution, Some(Illocution::Petition));
        assert!(matches!(
            &p_dup.primitives[0],
            ScryPrimitive::Banner {
                invalidated_count: 1,
                ..
            }
        ));
        assert!(p_dup.primitives.iter().any(|p| matches!(
            p,
            ScryPrimitive::AlertChip { code, .. } if code == "E_INVALID_HEADER"
        )));

        // 3. Control-only and ANSI-only header.task must emit E_INVALID_HEADER + PETITION.
        for bad_task in [
            "\u{001b}\n",
            "\u{001b}[31m\u{001b}[0m",
            "\u{001b}]0;title\u{0007}",
        ] {
            let f = Frame {
                header: Header::new(bad_task).with_illocution(Illocution::Assert),
                body: FrameBody::Empty,
                markers: vec![],
            };
            let proj = project_to_scry(&f);
            assert_eq!(proj.task, "<invalid>");
            assert_eq!(proj.illocution, Some(Illocution::Petition));
            assert!(
                proj.primitives.iter().any(|p| matches!(
                    p,
                    ScryPrimitive::AlertChip { code, .. } if code == "E_INVALID_HEADER"
                )),
                "control/ANSI-only task {bad_task:?} must emit E_INVALID_HEADER"
            );
        }

        // 4. ANSI CSI/OSC/DCS payloads must be stripped completely (not just ESC byte),
        //    while unterminated OSC must not erase trailing plain text.
        assert_eq!(sanitize_display_text("\u{001b}[31mFAKE\u{001b}[0m"), "FAKE");
        assert_eq!(
            sanitize_display_text("\u{001b}]8;;https://evil\u{0007}click"),
            "click"
        );
        assert_eq!(
            sanitize_display_text("\u{001b}]8;;https://evil\u{001b}\\click"),
            "click"
        );
        assert_eq!(sanitize_display_text("\u{001b}P1$r0m\u{001b}\\ok"), "ok");
        assert_eq!(
            sanitize_display_text("keep \u{001b}]unterminated safe"),
            "keep ]unterminated safe"
        );
    }

    #[test]
    fn whet_r38_ansi_scanner_end_boundaries() {
        // Kills foil-marain-a906afd0 (`return Some(i + 1)` -> `Some(i + 0)`).
        assert_eq!(find_st_or_bel_end(b"title\x07ok", 0, true), Some(6));

        // Kills foil-marain-19d1e3bc (`i + 1 < bytes.len()` -> `<=` on trailing ESC).
        assert_eq!(find_st_or_bel_end(b"title\x1b", 0, true), None);

        // Kills foil-marain-01a635d8 (`i + 1 < bytes.len()` -> `<=` on trailing 0xC2).
        assert_eq!(find_st_or_bel_end(b"title\xc2", 0, false), None);

        // Kills foil-marain-4d79dd2b (`i < bytes.len()` -> `<=` in CSI param loop).
        assert_eq!(find_csi_end(b"31", 0), None);
        assert_eq!(sanitize_display_text("\x1b[31"), "[31");

        // Kills foil-marain-7402583d (`i < bytes.len()` -> `<=` in CSI intermediate loop).
        assert_eq!(find_csi_end(b"31 ", 0), None);
        assert_eq!(sanitize_display_text("\x1b[31 "), "[31 ");
    }
}
