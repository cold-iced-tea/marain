//! Graph and mutation body decoders (`@edit`, `@cutover`, `@ego`, `@slice`).

use crate::atom::{decode_atom_prefix, decode_file_atom_prefix, is_blank_or_invisible};
use crate::error::DecodeError;
use crate::limits::{
    MAX_ATTENTION_CUES, MAX_EGO_EDGES, MAX_EGO_HOPS, MAX_EGO_NODES, MAX_SLICE_ENTRIES,
};
use crate::model::{
    AttentionCue, Confidence, CpgRole, CutoverState, Durability, EditFrame, EgoEdge, EgoMap,
    EgoNode, FederatedId, FederatedSlice, Provenance, SliceEntry, StagedCutover,
};

use super::check_dec_limit;
use super::decode::{
    Cursor, expect_prefix, parse_taint_list, parse_u8_prefix, parse_usize_prefix,
    require_decoded_hash_pin, require_decoded_pin,
};
use super::validate::validate_ego_reachability;

pub(super) fn parse_edit(cur: &mut Cursor<'_>) -> Result<EditFrame, DecodeError> {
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

pub(super) fn parse_cutover(line: &str, line_no: usize) -> Result<StagedCutover, DecodeError> {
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

pub(super) fn parse_ego_map(cur: &mut Cursor<'_>) -> Result<EgoMap, DecodeError> {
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

pub(super) fn parse_slice(cur: &mut Cursor<'_>) -> Result<FederatedSlice, DecodeError> {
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
