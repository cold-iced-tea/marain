//! Binary MRN3 [`FrameBody`] decoder.

use crate::atom::is_blank_or_invisible;
use crate::codec::{canonical_aspect_bytes, validate_ego_reachability};
use crate::error::DecodeError;
use crate::limits::{
    MAX_ASPECT_COMPACT_BYTES, MAX_ASPECT_MOTIFS, MAX_ASPECT_SIGILS, MAX_ASPECT_TAINT,
    MAX_ATTENTION_CUES, MAX_EDGE_GROUPS, MAX_EDGES_PER_GROUP, MAX_EGO_EDGES, MAX_EGO_HOPS,
    MAX_EGO_NODES, MAX_IMPORTS_PER_SYMBOL, MAX_SLICE_ENTRIES, MAX_STRAIN_WINDOW, MAX_SYMBOLS,
    MAX_TAINT_LABELS, MAX_TREMOR_FIELD_BYTES,
};
use crate::model::{
    AspectDigest, AttentionCue, EdgeGroup, EditFrame, EgoEdge, EgoMap, EgoNode, FederatedId,
    FederatedSlice, FrameBody, MatchKind, NavEdge, NavFrame, SliceEntry, Strain, StrainTrend,
    SymbolRecord, SymbolicError, is_valid_symbolic_error_code,
};

use super::decode::{Reader, decode_opt_u8, read_cutover, require_binary_hash_pin};
use super::{
    confidence_from_u8, cpg_role_from_u8, direction_from_u8, durability_from_u8, edge_unit_from_u8,
    illocution_from_u8, provenance_from_u8, strain_trend_from_u8, tremor_kind_from_u8,
};

pub(super) fn read_body(r: &mut Reader<'_>) -> Result<FrameBody, DecodeError> {
    let tag_off = r.pos;
    match r.read_u8()? {
        0 => Ok(FrameBody::Empty),
        1 => {
            let count_off = r.pos;
            let count = r.read_bounded_len("symbols", MAX_SYMBOLS)?;
            if count == 0 {
                return Err(DecodeError::InvalidBinary {
                    offset: count_off,
                    message: "body tag 1 (Symbols) cannot have count 0 (use tag 0 for Empty)"
                        .to_owned(),
                });
            }
            let mut syms = Vec::with_capacity(count);
            for _ in 0..count {
                let is_primary = r.read_bool()?;
                let file_off = r.pos;
                let file = r.read_str()?;
                if is_blank_or_invisible(&file) {
                    return Err(DecodeError::InvalidBinary {
                        offset: file_off,
                        message: "symbol.file must not be empty".to_owned(),
                    });
                }
                let symbol = r.read_opt_str()?;
                if let Some(sym) = &symbol
                    && is_blank_or_invisible(sym)
                {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "symbol.symbol",
                    });
                }
                let kind_off = r.pos;
                let kind = r.read_str()?;
                if is_blank_or_invisible(&kind) {
                    return Err(DecodeError::InvalidBinary {
                        offset: kind_off,
                        message: "symbol.kind must not be empty".to_owned(),
                    });
                }
                let span_off = r.pos;
                let start_line = r.read_u32()?;
                let end_line = r.read_u32()?;
                if start_line == 0 {
                    return Err(DecodeError::InvalidBinary {
                        offset: span_off,
                        message: "symbol start_line must be >= 1 (1-based inclusive)".to_owned(),
                    });
                }
                if start_line > end_line {
                    return Err(DecodeError::InvalidBinary {
                        offset: span_off,
                        message: format!(
                            "symbol start_line ({start_line}) > end_line ({end_line})"
                        ),
                    });
                }
                let sig_off = r.pos;
                let sig_hash = r.read_opt_str()?;
                if let Some(sig) = &sig_hash {
                    require_binary_hash_pin("symbol.sig_hash", sig, sig_off)?;
                }
                let body_off = r.pos;
                let body_hash = r.read_opt_str()?;
                if let Some(body) = &body_hash {
                    require_binary_hash_pin("symbol.body_hash", body, body_off)?;
                }
                let doc_off = r.pos;
                let doc_hash = r.read_opt_str()?;
                if let Some(doc) = &doc_hash {
                    require_binary_hash_pin("symbol.doc_hash", doc, doc_off)?;
                }
                let mk_off = r.pos;
                let match_kind = match r.read_u8()? {
                    0 => None,
                    1 => Some(MatchKind::Name),
                    2 => Some(MatchKind::Signature),
                    3 => Some(MatchKind::Body),
                    4 => Some(MatchKind::Doc),
                    5 => {
                        let s = r.read_str()?;
                        if is_blank_or_invisible(&s) {
                            return Err(DecodeError::MissingHashPin {
                                line: 0,
                                field: "symbol.match_kind",
                            });
                        }
                        if matches!(s.as_str(), "name" | "sig" | "body" | "doc") {
                            return Err(DecodeError::InvalidBinary {
                                offset: mk_off,
                                message: format!(
                                    "reserved match_kind `{s}` must use canonical tag 1..=4, not tag 5"
                                ),
                            });
                        }
                        Some(MatchKind::Other(s))
                    }
                    other => {
                        return Err(DecodeError::InvalidBinary {
                            offset: mk_off,
                            message: format!("unknown match_kind tag {other}"),
                        });
                    }
                };
                let quarantined = r.read_bool()?;
                let durability = decode_opt_u8(r, durability_from_u8)?;
                let confidence = decode_opt_u8(r, confidence_from_u8)?;
                let sig_off = r.pos;
                let signature = r.read_opt_str()?;
                if let Some(sig_text) = &signature
                    && is_blank_or_invisible(sig_text)
                {
                    return Err(DecodeError::InvalidBinary {
                        offset: sig_off,
                        message: "symbol.signature must not be blank or invisible".to_owned(),
                    });
                }
                let imp_count = r.read_bounded_len("symbol.imports", MAX_IMPORTS_PER_SYMBOL)?;
                let mut imports = Vec::with_capacity(imp_count);
                for _ in 0..imp_count {
                    let imp_off = r.pos;
                    let imp = r.read_str()?;
                    if is_blank_or_invisible(&imp) {
                        return Err(DecodeError::InvalidBinary {
                            offset: imp_off,
                            message: "symbol.imports entry must not be blank or invisible"
                                .to_owned(),
                        });
                    }
                    imports.push(imp);
                }
                let body_preview = r.read_opt_str()?;
                syms.push(SymbolRecord {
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
                });
            }
            Ok(FrameBody::Symbols(syms))
        }
        2 => {
            let root = r.read_str()?;
            if is_blank_or_invisible(&root) {
                return Err(DecodeError::Syntax {
                    line: 0,
                    message: "nav.root must not be empty".to_owned(),
                });
            }
            let g_count = r.read_bounded_len("nav.groups", MAX_EDGE_GROUPS)?;
            let mut groups = Vec::with_capacity(g_count);
            let mut seen_groups = std::collections::HashSet::with_capacity(g_count);
            for _ in 0..g_count {
                let off = r.pos;
                let provenance = provenance_from_u8(r.read_u8()?, off)?;
                let off = r.pos;
                let direction = direction_from_u8(r.read_u8()?, off)?;
                let kind = r.read_str()?;
                if is_blank_or_invisible(&kind) {
                    return Err(DecodeError::Syntax {
                        line: 0,
                        message: "group.kind must not be empty".to_owned(),
                    });
                }
                let off = r.pos;
                let unit = edge_unit_from_u8(r.read_u8()?, off)?;
                if !seen_groups.insert((provenance, direction, kind.clone(), unit)) {
                    return Err(DecodeError::InconsistentTruncation {
                        line: 0,
                        message: format!(
                            "duplicate EdgeGroup ({provenance:?}, {direction:?}, `{kind}`, {unit:?})"
                        ),
                    });
                }
                let total_peers =
                    usize::try_from(r.read_u64()?).map_err(|_| DecodeError::InvalidNumber {
                        line: 0,
                        field: "total_peers",
                    })?;
                let total_units = r.read_u64()?;
                let e_count = r.read_bounded_len("group.entries", MAX_EDGES_PER_GROUP)?;
                let mut entries = Vec::with_capacity(e_count);
                let mut seen_targets = std::collections::HashSet::with_capacity(e_count);
                for _ in 0..e_count {
                    let target = r.read_str()?;
                    if is_blank_or_invisible(&target) {
                        return Err(DecodeError::Syntax {
                            line: 0,
                            message: "edge.target must not be empty".to_owned(),
                        });
                    }
                    if !seen_targets.insert(target.clone()) {
                        return Err(DecodeError::InconsistentTruncation {
                            line: 0,
                            message: format!("duplicate NavEdge target `{target}` in EdgeGroup"),
                        });
                    }
                    let count = r.read_u32()?;
                    if count == 0 {
                        return Err(DecodeError::Syntax {
                            line: 0,
                            message: "edge count must be >= 1".to_owned(),
                        });
                    }
                    let cpg_role = decode_opt_u8(r, cpg_role_from_u8)?;
                    let t_count = r.read_bounded_len("edge.taint", MAX_TAINT_LABELS)?;
                    let mut taint = Vec::with_capacity(t_count);
                    let mut seen_taint = std::collections::HashSet::with_capacity(t_count);
                    for _ in 0..t_count {
                        let lbl = r.read_str()?;
                        if is_blank_or_invisible(&lbl) {
                            return Err(DecodeError::Syntax {
                                line: 0,
                                message: "edge.taint label must not be empty".to_owned(),
                            });
                        }
                        if !seen_taint.insert(lbl.clone()) {
                            return Err(DecodeError::Syntax {
                                line: 0,
                                message: format!("duplicate taint label `{lbl}`"),
                            });
                        }
                        taint.push(lbl);
                    }
                    entries.push(NavEdge {
                        target,
                        count,
                        cpg_role,
                        taint,
                    });
                }
                if total_peers < entries.len() {
                    return Err(DecodeError::InconsistentTruncation {
                        line: 0,
                        message: format!(
                            "total_peers ({total_peers}) < displayed ({})",
                            entries.len()
                        ),
                    });
                }
                let disp_units = entries
                    .iter()
                    .try_fold(0u64, |acc, e| acc.checked_add(u64::from(e.count)))
                    .ok_or_else(|| DecodeError::InconsistentTruncation {
                        line: 0,
                        message: "displayed_units overflowed u64".to_owned(),
                    })?;
                let omitted = total_peers - entries.len();
                if omitted == 0 {
                    if total_units != disp_units {
                        return Err(DecodeError::InconsistentTruncation {
                            line: 0,
                            message: format!(
                                "total_units ({total_units}) inconsistent with displayed_units ({disp_units})"
                            ),
                        });
                    }
                } else {
                    let min_total_units =
                        disp_units.checked_add(omitted as u64).ok_or_else(|| {
                            DecodeError::InconsistentTruncation {
                                line: 0,
                                message: "minimum total_units overflowed u64".to_owned(),
                            }
                        })?;
                    if total_units < min_total_units {
                        return Err(DecodeError::InconsistentTruncation {
                            line: 0,
                            message: format!(
                                "total_units ({total_units}) < displayed_units ({disp_units}) + omitted ({omitted})"
                            ),
                        });
                    }
                }
                groups.push(EdgeGroup {
                    provenance,
                    direction,
                    kind,
                    unit,
                    total_peers,
                    total_units,
                    entries,
                });
            }
            Ok(FrameBody::Navigation(NavFrame { root, groups }))
        }
        3 => {
            let do_not_infer = r.read_bool()?;
            let query = r.read_str()?;
            if is_blank_or_invisible(&query) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "not_found.query",
                });
            }
            Ok(FrameBody::NotFound {
                do_not_infer,
                query,
            })
        }
        4 => {
            let symbol_id = r.read_str()?;
            if is_blank_or_invisible(&symbol_id) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "symbol_id",
                });
            }
            let sig_off = r.pos;
            let expected_sig_hash = r.read_str()?;
            require_binary_hash_pin("expected_sig_hash", &expected_sig_hash, sig_off)?;
            let body_off = r.pos;
            let expected_body_hash = r.read_str()?;
            require_binary_hash_pin("expected_body_hash", &expected_body_hash, body_off)?;
            let patch_kind = r.read_str()?;
            if is_blank_or_invisible(&patch_kind) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "patch_kind",
                });
            }
            let nsig_off = r.pos;
            let new_sig_hash = r.read_opt_str()?;
            if let Some(s) = new_sig_hash.as_deref() {
                require_binary_hash_pin("new_sig_hash", s, nsig_off)?;
            }
            let nbody_off = r.pos;
            let new_body_hash = r.read_opt_str()?;
            if let Some(b) = new_body_hash.as_deref() {
                require_binary_hash_pin("new_body_hash", b, nbody_off)?;
            }
            let has_new = new_sig_hash.is_some() || new_body_hash.is_some();
            let sig_unchanged = new_sig_hash
                .as_deref()
                .is_none_or(|s| s == expected_sig_hash);
            let body_unchanged = new_body_hash
                .as_deref()
                .is_none_or(|b| b == expected_body_hash);
            if has_new && sig_unchanged && body_unchanged {
                return Err(DecodeError::InvalidBinary {
                    offset: tag_off,
                    message: "@edit is a no-op self-edit (new hash pins match expected pins)"
                        .to_owned(),
                });
            }
            let cutover = match r.read_u8()? {
                0 => None,
                1 => {
                    let cut = read_cutover(r)?;
                    if cut.symbol_id != symbol_id {
                        return Err(DecodeError::InvalidBinary {
                            offset: tag_off,
                            message: format!(
                                "embedded @cutover symbol_id `{}` does not match @edit symbol_id `{symbol_id}`",
                                cut.symbol_id
                            ),
                        });
                    }
                    if cut.signature_hash != expected_sig_hash {
                        return Err(DecodeError::InvalidBinary {
                            offset: tag_off,
                            message: format!(
                                "embedded @cutover signature_hash `{}` does not match @edit expected_sig_hash `{expected_sig_hash}`",
                                cut.signature_hash
                            ),
                        });
                    }
                    if cut.body_hash != expected_body_hash {
                        return Err(DecodeError::InvalidBinary {
                            offset: tag_off,
                            message: format!(
                                "embedded @cutover body_hash `{}` does not match @edit expected_body_hash `{expected_body_hash}`",
                                cut.body_hash
                            ),
                        });
                    }
                    if new_body_hash.is_some() && cut.pre_hash != expected_body_hash {
                        return Err(DecodeError::InvalidBinary {
                            offset: tag_off,
                            message: format!(
                                "embedded @cutover pre_hash `{}` does not match @edit expected_body_hash `{expected_body_hash}`",
                                cut.pre_hash
                            ),
                        });
                    }
                    if new_body_hash.is_none()
                        && new_sig_hash.is_some()
                        && cut.pre_hash != expected_sig_hash
                    {
                        return Err(DecodeError::InvalidBinary {
                            offset: tag_off,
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
                        return Err(DecodeError::InvalidBinary {
                            offset: tag_off,
                            message: format!(
                                "embedded @cutover pre_hash `{}` does not match @edit expected_body_hash `{expected_body_hash}` or expected_sig_hash `{expected_sig_hash}`",
                                cut.pre_hash
                            ),
                        });
                    }
                    if let Some(nb) = &new_body_hash
                        && cut.post_hash != *nb
                    {
                        return Err(DecodeError::InvalidBinary {
                            offset: tag_off,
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
                        return Err(DecodeError::InvalidBinary {
                            offset: tag_off,
                            message: format!(
                                "embedded @cutover post_hash `{}` does not match @edit new_sig_hash `{ns}`",
                                cut.post_hash
                            ),
                        });
                    }
                    Some(cut)
                }
                other => {
                    return Err(DecodeError::InvalidBinary {
                        offset: r.pos.saturating_sub(1),
                        message: format!("invalid cutover Option tag {other}"),
                    });
                }
            };
            let pay_off = r.pos;
            let payload = r.read_opt_str()?;
            if payload.as_deref().is_some_and(is_blank_or_invisible) {
                return Err(DecodeError::InvalidBinary {
                    offset: pay_off,
                    message: "@edit payload must not be empty or blank".to_owned(),
                });
            }
            if !has_new && cutover.is_none() && payload.is_none() {
                return Err(DecodeError::InvalidBinary {
                    offset: tag_off,
                    message: "@edit must carry at least one of new_sig_hash, new_body_hash, cutover, or payload"
                        .to_owned(),
                });
            }
            Ok(FrameBody::Edit(EditFrame {
                symbol_id,
                expected_sig_hash,
                expected_body_hash,
                patch_kind,
                new_sig_hash,
                new_body_hash,
                cutover,
                payload,
            }))
        }
        5 => Ok(FrameBody::Cutover(read_cutover(r)?)),
        6 => {
            let focus = r.read_str()?;
            if is_blank_or_invisible(&focus) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "ego.focus",
                });
            }
            let max_hops = r.read_u8()?;
            if max_hops == 0 || max_hops > MAX_EGO_HOPS {
                return Err(DecodeError::LimitExceeded {
                    field: "ego.hops",
                    actual: usize::from(max_hops),
                    max: usize::from(MAX_EGO_HOPS),
                });
            }
            let n_count = r.read_bounded_len("ego.nodes", MAX_EGO_NODES)?;
            let mut nodes = Vec::with_capacity(n_count);
            let mut node_ids = std::collections::HashSet::with_capacity(n_count);
            let mut focus_hop = None;
            for _ in 0..n_count {
                let id = r.read_str()?;
                if is_blank_or_invisible(&id) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "ego.node.id",
                    });
                }
                if !node_ids.insert(id.clone()) {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!("duplicate @ego node id `{id}`"),
                    });
                }
                let hop = r.read_u8()?;
                if hop > max_hops {
                    return Err(DecodeError::LimitExceeded {
                        field: "ego.node.hop",
                        actual: usize::from(hop),
                        max: usize::from(max_hops),
                    });
                }
                let role = decode_opt_u8(r, cpg_role_from_u8)?;
                let durability = decode_opt_u8(r, durability_from_u8)?;
                let confidence = decode_opt_u8(r, confidence_from_u8)?;
                if id == focus {
                    focus_hop = Some(hop);
                } else if hop == 0 {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!(
                            "non-focus @ego node `{id}` must have hop >= 1, got hop=0"
                        ),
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
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!("@ego focus `{focus}` not found in ego.nodes"),
                    });
                }
                Some(hop) if hop != 0 => {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!("@ego focus `{focus}` must have hop=0, got hop={hop}"),
                    });
                }
                Some(_) => {}
            }
            let e_count = r.read_bounded_len("ego.edges", MAX_EGO_EDGES)?;
            let mut edges = Vec::with_capacity(e_count);
            let mut seen_edges = std::collections::HashSet::with_capacity(e_count);
            for _ in 0..e_count {
                let from = r.read_str()?;
                if is_blank_or_invisible(&from) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "ego.edge.from",
                    });
                }
                let to = r.read_str()?;
                if is_blank_or_invisible(&to) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "ego.edge.to",
                    });
                }
                let kind = r.read_str()?;
                if is_blank_or_invisible(&kind) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "ego.edge.kind",
                    });
                }
                if from == to {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!("@ego self-loop edge `{from}` -> `{to}` is forbidden"),
                    });
                }
                if !node_ids.contains(&from) {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!("@ego edge `from` node `{from}` not found in ego.nodes"),
                    });
                }
                if !node_ids.contains(&to) {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!("@ego edge `to` node `{to}` not found in ego.nodes"),
                    });
                }
                if !seen_edges.insert((from.clone(), to.clone(), kind.clone())) {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!("duplicate @ego edge `{from}` -> `{to}` kind=`{kind}`"),
                    });
                }
                let off = r.pos;
                let provenance = provenance_from_u8(r.read_u8()?, off)?;
                let role = decode_opt_u8(r, cpg_role_from_u8)?;
                let t_count = r.read_bounded_len("ego.edge.taint", MAX_TAINT_LABELS)?;
                let mut taint = Vec::with_capacity(t_count);
                let mut seen_taint = std::collections::HashSet::with_capacity(t_count);
                for _ in 0..t_count {
                    let lbl = r.read_str()?;
                    if is_blank_or_invisible(&lbl) {
                        return Err(DecodeError::Syntax {
                            line: 0,
                            message: "ego.edge.taint label must not be empty".to_owned(),
                        });
                    }
                    if !seen_taint.insert(lbl.clone()) {
                        return Err(DecodeError::Syntax {
                            line: 0,
                            message: format!("duplicate taint label `{lbl}`"),
                        });
                    }
                    taint.push(lbl);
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
                validate_ego_reachability(&focus, &nodes, &adj).map_err(|message| {
                    DecodeError::InvalidBinary {
                        offset: tag_off,
                        message,
                    }
                })?;
            }
            let c_count = r.read_bounded_len("ego.attention", MAX_ATTENTION_CUES)?;
            let mut next_hops = Vec::with_capacity(c_count);
            let mut seen_cues = std::collections::HashSet::with_capacity(c_count);
            for _ in 0..c_count {
                let target = r.read_str()?;
                if is_blank_or_invisible(&target) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "ego.attention.target",
                    });
                }
                if target == focus {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!(
                            "@ego current-attention target `{target}` must not target focus"
                        ),
                    });
                }
                if !node_ids.contains(&target) {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!(
                            "@ego current-attention target `{target}` not found in ego.nodes"
                        ),
                    });
                }
                if !seen_cues.insert(target.clone()) {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!("duplicate @ego current-attention target `{target}`"),
                    });
                }
                let priority = r.read_u8()?;
                let cue_code = r.read_str()?;
                if is_blank_or_invisible(&cue_code) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "ego.attention.code",
                    });
                }
                next_hops.push(AttentionCue {
                    target,
                    priority,
                    cue_code,
                });
            }
            let omitted_peers =
                usize::try_from(r.read_u64()?).map_err(|_| DecodeError::InvalidNumber {
                    line: 0,
                    field: "ego.omitted_peers",
                })?;
            Ok(FrameBody::EgoMap(EgoMap {
                focus,
                max_hops,
                nodes,
                edges,
                next_hops,
                omitted_peers,
            }))
        }
        7 => {
            let slice_id = r.read_str()?;
            if is_blank_or_invisible(&slice_id) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "slice.id",
                });
            }
            let off = r.pos;
            let durability = durability_from_u8(r.read_u8()?, off)?;
            let off = r.pos;
            let confidence = confidence_from_u8(r.read_u8()?, off)?;
            let total_items =
                usize::try_from(r.read_u64()?).map_err(|_| DecodeError::InvalidNumber {
                    line: 0,
                    field: "slice.total_items",
                })?;
            let e_count = r.read_bounded_len("slice.entries", MAX_SLICE_ENTRIES)?;
            if total_items < e_count {
                return Err(DecodeError::InconsistentTruncation {
                    line: 0,
                    message: format!("slice total_items ({total_items}) < displayed ({e_count})"),
                });
            }
            let mut entries = Vec::with_capacity(e_count);
            let mut seen_ids = std::collections::HashSet::with_capacity(e_count);
            for _ in 0..e_count {
                let repo = r.read_str()?;
                if is_blank_or_invisible(&repo) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "slice.entry.repo",
                    });
                }
                let pkg = r.read_str()?;
                if is_blank_or_invisible(&pkg) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "slice.entry.pkg",
                    });
                }
                let path = r.read_str()?;
                if is_blank_or_invisible(&path) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "slice.entry.path",
                    });
                }
                let sym = r.read_str()?;
                if is_blank_or_invisible(&sym) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "slice.entry.sym",
                    });
                }
                if !seen_ids.insert((repo.clone(), pkg.clone(), path.clone(), sym.clone())) {
                    return Err(DecodeError::InconsistentTruncation {
                        line: 0,
                        message: format!(
                            "duplicate FederatedId `{repo}::{pkg}::{path}:{sym}` in @slice"
                        ),
                    });
                }
                let kind = r.read_str()?;
                if is_blank_or_invisible(&kind) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "slice.entry.kind",
                    });
                }
                let off = r.pos;
                let entry_conf = confidence_from_u8(r.read_u8()?, off)?;
                let role = decode_opt_u8(r, cpg_role_from_u8)?;
                entries.push(SliceEntry {
                    id: FederatedId {
                        repo,
                        pkg,
                        path,
                        sym,
                    },
                    kind,
                    confidence: entry_conf,
                    role,
                });
            }
            Ok(FrameBody::Slice(FederatedSlice {
                slice_id,
                durability,
                confidence,
                total_items,
                entries,
            }))
        }
        8 => {
            let off = r.pos;
            let illocution = illocution_from_u8(r.read_u8()?, off)?;
            let code = r.read_str()?;
            if !is_valid_symbolic_error_code(&code) {
                return Err(DecodeError::InvalidErrorCode { line: 0, raw: code });
            }
            let subject = r.read_opt_str()?;
            if let Some(subj) = &subject
                && is_blank_or_invisible(subj)
            {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "error.subject",
                });
            }
            let retryable = r.read_bool()?;
            Ok(FrameBody::Error(SymbolicError {
                illocution,
                code,
                subject,
                retryable,
            }))
        }
        9 => {
            let s_count = r.read_bounded_len("aspect.sigils", MAX_ASPECT_SIGILS)?;
            let mut sigils = Vec::with_capacity(s_count);
            let mut seen_sigils = std::collections::HashSet::with_capacity(s_count);
            for _ in 0..s_count {
                let s = r.read_str()?;
                if is_blank_or_invisible(&s) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "aspect.sigils",
                    });
                }
                if !seen_sigils.insert(s.clone()) {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!("duplicate entry `{s}` in aspect.sigils"),
                    });
                }
                sigils.push(s);
            }
            let t_count = r.read_bounded_len("aspect.taint", MAX_ASPECT_TAINT)?;
            let mut taint = Vec::with_capacity(t_count);
            let mut seen_taint = std::collections::HashSet::with_capacity(t_count);
            for _ in 0..t_count {
                let t = r.read_str()?;
                if is_blank_or_invisible(&t) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "aspect.taint",
                    });
                }
                if !seen_taint.insert(t.clone()) {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!("duplicate entry `{t}` in aspect.taint"),
                    });
                }
                taint.push(t);
            }
            let m_count = r.read_bounded_len("aspect.motifs", MAX_ASPECT_MOTIFS)?;
            let mut motifs = Vec::with_capacity(m_count);
            let mut seen_motifs = std::collections::HashSet::with_capacity(m_count);
            for _ in 0..m_count {
                let m = r.read_str()?;
                if is_blank_or_invisible(&m) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "aspect.motifs",
                    });
                }
                if !seen_motifs.insert(m.clone()) {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!("duplicate entry `{m}` in aspect.motifs"),
                    });
                }
                motifs.push(m);
            }
            let truncated = r.read_bool()?;
            let aspect = AspectDigest {
                sigils,
                taint,
                motifs,
                truncated,
            };
            let aspect_bytes = canonical_aspect_bytes(&aspect);
            if aspect_bytes > MAX_ASPECT_COMPACT_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "aspect.bytes",
                    actual: aspect_bytes,
                    max: MAX_ASPECT_COMPACT_BYTES,
                });
            }
            Ok(FrameBody::Aspect(aspect))
        }
        10 => {
            let subject = r.read_str()?;
            if is_blank_or_invisible(&subject) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "strain.subject",
                });
            }
            if subject.len() > MAX_TREMOR_FIELD_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "strain.subject",
                    actual: subject.len(),
                    max: MAX_TREMOR_FIELD_BYTES,
                });
            }
            let score = r.read_unit_f64("strain.score")?;
            let tr_off = r.pos;
            let trend = strain_trend_from_u8(r.read_u8()?, tr_off)?;
            let window = r.read_u32()?;
            if window == 0 {
                return Err(DecodeError::InvalidBinary {
                    offset: tag_off,
                    message: "strain.window must be >= 1".to_owned(),
                });
            }
            if window > MAX_STRAIN_WINDOW {
                return Err(DecodeError::LimitExceeded {
                    field: "strain.window",
                    actual: window as usize,
                    max: MAX_STRAIN_WINDOW as usize,
                });
            }
            let tremor_count = r.read_u32()?;
            if tremor_count > MAX_STRAIN_WINDOW {
                return Err(DecodeError::LimitExceeded {
                    field: "strain.tremor_count",
                    actual: tremor_count as usize,
                    max: MAX_STRAIN_WINDOW as usize,
                });
            }
            if tremor_count > window {
                return Err(DecodeError::InvalidBinary {
                    offset: tag_off,
                    message: format!(
                        "strain.tremor_count ({tremor_count}) exceeds strain.window ({window})"
                    ),
                });
            }
            let top_kind = decode_opt_u8(r, tremor_kind_from_u8)?;
            if tremor_count == 0 {
                if score > 0.0 {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!(
                            "strain.score must be 0.0 when strain.tremor_count is 0, got {score}"
                        ),
                    });
                }
                if top_kind.is_some() {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: "strain.top_kind must be absent when strain.tremor_count is 0"
                            .to_owned(),
                    });
                }
                if trend != StrainTrend::Steady {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!(
                            "strain.trend must be steady when strain.tremor_count is 0, got {}",
                            trend.as_str()
                        ),
                    });
                }
            } else if score == 0.0 {
                if top_kind.is_some() {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: "strain.top_kind must be absent when strain.score is 0.0"
                            .to_owned(),
                    });
                }
                if trend != StrainTrend::Steady {
                    return Err(DecodeError::InvalidBinary {
                        offset: tag_off,
                        message: format!(
                            "strain.trend must be steady when strain.score is 0.0, got {}",
                            trend.as_str()
                        ),
                    });
                }
            } else if top_kind.is_none() {
                return Err(DecodeError::InvalidBinary {
                    offset: tag_off,
                    message: "strain.top_kind is required when strain.score > 0.0".to_owned(),
                });
            }
            Ok(FrameBody::Strain(Strain {
                subject,
                score,
                trend,
                window,
                tremor_count,
                top_kind,
            }))
        }
        other => Err(DecodeError::InvalidBinary {
            offset: tag_off,
            message: format!("unknown FrameBody tag {other}"),
        }),
    }
}
