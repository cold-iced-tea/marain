//! Marker and v0.3 epistemic line decoders (`@none`, `@partial`, `@truncated`,
//! `@unverified`, `@quarantined`, `@aspect`, `@tally`, `@hearsay`, `@tremor`,
//! `@strain`, `@foil`, `@freeze`).

use crate::atom::{decode_atom_prefix, is_blank_or_invisible};
use crate::error::DecodeError;
use crate::limits::{
    MAX_ASPECT_COMPACT_BYTES, MAX_ASPECT_MOTIFS, MAX_ASPECT_SIGILS, MAX_ASPECT_TAINT,
    MAX_MARKER_LINE_BYTES, MAX_STRAIN_WINDOW, MAX_TREMOR_FIELD_BYTES,
};
use crate::model::{
    AspectDigest, Direction, Foil, Hearsay, Marker, Strain, StrainTrend, Tally, TallyKind, Tremor,
    TremorKind, is_valid_tally_digest,
};

use super::check_dec_limit;
use super::decode::{
    expect_prefix, parse_bool_prefix, parse_nonneg_f64_prefix, parse_u32_prefix,
    parse_unit_f64_prefix, require_decoded_hash_pin, require_decoded_pin,
};
use super::orth::{canonical_aspect_bytes, contains_raw_line_break};
use super::validate::validate_canonical_aspect_digest;

pub(super) fn parse_marker(line: &str, line_no: usize) -> Result<Marker, DecodeError> {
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

pub(super) fn parse_aspect(line: &str, line_no: usize) -> Result<AspectDigest, DecodeError> {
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

pub(super) fn parse_tremor(line: &str, line_no: usize) -> Result<Tremor, DecodeError> {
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

pub(super) fn parse_strain(line: &str, line_no: usize) -> Result<Strain, DecodeError> {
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

pub(super) fn parse_foil(line: &str, line_no: usize) -> Result<Foil, DecodeError> {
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
