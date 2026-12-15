//! Strict frame and marker validation for Marain v0.1–v0.3 encoders.

use crate::atom::is_blank_or_invisible;
use crate::error::EncodeError;
use crate::limits::{
    MAX_ASPECT_COMPACT_BYTES, MAX_ASPECT_MOTIFS, MAX_ASPECT_SIGILS, MAX_ASPECT_TAINT,
    MAX_ATTENTION_CUES, MAX_EDGE_GROUPS, MAX_EDGES_PER_GROUP, MAX_EGO_EDGES, MAX_EGO_HOPS,
    MAX_EGO_NODES, MAX_FRAME_BYTES, MAX_IMPORTS_PER_SYMBOL, MAX_INV_CLAIMS, MAX_MARKERS,
    MAX_SLICE_ENTRIES, MAX_STRAIN_WINDOW, MAX_STRING_BYTES, MAX_SYMBOLS, MAX_TAINT_LABELS,
    MAX_TREMOR_FIELD_BYTES,
};
use crate::model::{
    AspectDigest, EditFrame, EgoMap, EgoNode, FederatedSlice, Foil, Frame, FrameBody, Hearsay,
    Marker, MatchKind, NavFrame, StagedCutover, Strain, StrainTrend, SymbolRecord, Tally,
    TallyKind, Tremor, is_valid_hash_pin, is_valid_loop_action, is_valid_symbolic_error_code,
    is_valid_tally_digest, is_valid_version_token,
};

use super::orth::{
    canonical_aspect_bytes, canonical_text_frame_bytes, decode_aspect_line, encode_aspect_compact,
};
use super::{check_enc_limit, invalid_hash_pin_message};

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
        if !crate::model::is_supported_version(v) {
            return Err(EncodeError::OrthViolation {
                reason: format!(
                    "unsupported header.version `{v}` (expected 0.1, 0.2, 0.2.1, 0.3 or 1.0)"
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
            reason: invalid_hash_pin_message(field, value),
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
