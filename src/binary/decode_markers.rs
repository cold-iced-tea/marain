//! Binary MRN3 [`Marker`] decoder.

use crate::atom::is_blank_or_invisible;
use crate::error::DecodeError;
use crate::limits::{MAX_ASPECT_COMPACT_BYTES, MAX_TREMOR_FIELD_BYTES};
use crate::model::{Foil, Hearsay, Marker, Tally, TallyKind, Tremor, is_valid_tally_digest};

use super::decode::{Reader, decode_opt_u8, require_binary_hash_pin};
use super::{direction_from_u8, tally_kind_from_u8, tremor_kind_from_u8};

pub(super) fn read_marker(r: &mut Reader<'_>) -> Result<Marker, DecodeError> {
    let off = r.pos;
    let tag = r.read_u8()?;
    match tag {
        1..=3 => {
            let scope = r.read_str()?;
            if is_blank_or_invisible(&scope) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "marker.scope",
                });
            }
            let direction = decode_opt_u8(r, direction_from_u8)?;
            let kind = r.read_opt_str()?;
            if kind.as_deref().is_some_and(is_blank_or_invisible) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "marker.kind",
                });
            }
            Ok(match tag {
                1 => Marker::None {
                    scope,
                    direction,
                    kind,
                },
                2 => Marker::Unknown {
                    scope,
                    direction,
                    kind,
                },
                _ => Marker::Unsearched {
                    scope,
                    direction,
                    kind,
                },
            })
        }
        4 => {
            let sym = r.read_str()?;
            if is_blank_or_invisible(&sym) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "marker.sym",
                });
            }
            let sig_off = r.pos;
            let sig_hash = r.read_opt_str()?;
            if let Some(sig) = &sig_hash {
                require_binary_hash_pin("marker.sig_hash", sig, sig_off)?;
            }
            let body_off = r.pos;
            let body_hash = r.read_opt_str()?;
            if let Some(body) = &body_hash {
                require_binary_hash_pin("marker.body_hash", body, body_off)?;
            }
            Ok(Marker::Quarantined {
                sym,
                sig_hash,
                body_hash,
            })
        }
        5 | 6 => {
            let sym = r.read_str()?;
            if is_blank_or_invisible(&sym) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "marker.sym",
                });
            }
            let reason = r.read_opt_str()?;
            if reason.as_deref().is_some_and(is_blank_or_invisible) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "marker.reason",
                });
            }
            Ok(if tag == 5 {
                Marker::Stale { sym, reason }
            } else {
                Marker::Suspended { sym, reason }
            })
        }
        7 => {
            let tally_id = r.read_str()?;
            if is_blank_or_invisible(&tally_id) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "tally_id",
                });
            }
            if tally_id.len() > MAX_TREMOR_FIELD_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "tally.id",
                    actual: tally_id.len(),
                    max: MAX_TREMOR_FIELD_BYTES,
                });
            }
            let k_off = r.pos;
            let kind = tally_kind_from_u8(r.read_u8()?, k_off)?;
            let subject = r.read_str()?;
            if is_blank_or_invisible(&subject) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "subject",
                });
            }
            if subject.len() > MAX_TREMOR_FIELD_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "tally.subject",
                    actual: subject.len(),
                    max: MAX_TREMOR_FIELD_BYTES,
                });
            }
            let digest = r.read_str()?;
            if !is_valid_tally_digest(&digest) {
                return Err(DecodeError::InvalidTallyDigest {
                    line: 0,
                    raw: digest,
                });
            }
            let tool = r.read_opt_str()?;
            if let Some(t) = &tool {
                if is_blank_or_invisible(t) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "tool",
                    });
                }
                if t.len() > MAX_TREMOR_FIELD_BYTES {
                    return Err(DecodeError::LimitExceeded {
                        field: "tally.tool",
                        actual: t.len(),
                        max: MAX_TREMOR_FIELD_BYTES,
                    });
                }
            }
            let run_id = r.read_opt_str()?;
            if let Some(rid) = &run_id {
                if is_blank_or_invisible(rid) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "run_id",
                    });
                }
                if rid.len() > MAX_TREMOR_FIELD_BYTES {
                    return Err(DecodeError::LimitExceeded {
                        field: "tally.run_id",
                        actual: rid.len(),
                        max: MAX_TREMOR_FIELD_BYTES,
                    });
                }
            }
            match kind {
                TallyKind::LeylineHash => {
                    if tool.is_some() || run_id.is_some() {
                        return Err(DecodeError::InvalidBinary {
                            offset: off,
                            message: "@tally kind=leyline_hash must not carry `tool` or `run_id`"
                                .to_owned(),
                        });
                    }
                }
                TallyKind::SignedEpitaph => {
                    if run_id.is_none() {
                        return Err(DecodeError::MissingHashPin {
                            line: 0,
                            field: "run_id",
                        });
                    }
                    if tool.is_some() {
                        return Err(DecodeError::InvalidBinary {
                            offset: off,
                            message: "@tally kind=signed_epitaph must not carry `tool`".to_owned(),
                        });
                    }
                }
                TallyKind::ToolReceipt => {
                    if tool.is_none() {
                        return Err(DecodeError::MissingHashPin {
                            line: 0,
                            field: "tool",
                        });
                    }
                }
            }
            Ok(Marker::Tally(Tally {
                tally_id,
                kind,
                subject,
                digest,
                tool,
                run_id,
            }))
        }
        8 => {
            let subject = r.read_str()?;
            if is_blank_or_invisible(&subject) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "subject",
                });
            }
            if subject.len() > MAX_TREMOR_FIELD_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "hearsay.subject",
                    actual: subject.len(),
                    max: MAX_TREMOR_FIELD_BYTES,
                });
            }
            let claim = r.read_str()?;
            if is_blank_or_invisible(&claim) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "claim",
                });
            }
            if claim.len() > MAX_TREMOR_FIELD_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "hearsay.claim",
                    actual: claim.len(),
                    max: MAX_TREMOR_FIELD_BYTES,
                });
            }
            let source = r.read_opt_str()?;
            if let Some(src) = &source {
                if is_blank_or_invisible(src) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "source",
                    });
                }
                if src.len() > MAX_TREMOR_FIELD_BYTES {
                    return Err(DecodeError::LimitExceeded {
                        field: "hearsay.source",
                        actual: src.len(),
                        max: MAX_TREMOR_FIELD_BYTES,
                    });
                }
            }
            Ok(Marker::Hearsay(Hearsay {
                subject,
                claim,
                source,
            }))
        }
        9 => {
            let k_off = r.pos;
            let kind = tremor_kind_from_u8(r.read_u8()?, k_off)?;
            let subject = r.read_str()?;
            if is_blank_or_invisible(&subject) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "tremor.subject",
                });
            }
            if subject.len() > MAX_TREMOR_FIELD_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "tremor.subject",
                    actual: subject.len(),
                    max: MAX_TREMOR_FIELD_BYTES,
                });
            }
            let value = r.read_nonneg_f64("tremor.value")?;
            let aspect_off = r.pos;
            let aspect_digest = r.read_opt_str()?;
            if let Some(a) = &aspect_digest {
                if is_blank_or_invisible(a) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "tremor.aspect",
                    });
                }
                if a.len() > MAX_ASPECT_COMPACT_BYTES {
                    return Err(DecodeError::LimitExceeded {
                        field: "tremor.aspect",
                        actual: a.len(),
                        max: MAX_ASPECT_COMPACT_BYTES,
                    });
                }
                crate::codec::validate_canonical_aspect_digest(a).map_err(|e| {
                    DecodeError::InvalidBinary {
                        offset: aspect_off,
                        message: format!("invalid tremor.aspect_digest: {e}"),
                    }
                })?;
            }
            let run_id = r.read_opt_str()?;
            if let Some(rid) = &run_id {
                if is_blank_or_invisible(rid) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "tremor.run_id",
                    });
                }
                if rid.len() > MAX_TREMOR_FIELD_BYTES {
                    return Err(DecodeError::LimitExceeded {
                        field: "tremor.run_id",
                        actual: rid.len(),
                        max: MAX_TREMOR_FIELD_BYTES,
                    });
                }
            }
            let model = r.read_opt_str()?;
            if let Some(m) = &model {
                if is_blank_or_invisible(m) {
                    return Err(DecodeError::MissingHashPin {
                        line: 0,
                        field: "tremor.model",
                    });
                }
                if m.len() > MAX_TREMOR_FIELD_BYTES {
                    return Err(DecodeError::LimitExceeded {
                        field: "tremor.model",
                        actual: m.len(),
                        max: MAX_TREMOR_FIELD_BYTES,
                    });
                }
            }
            let baseline = r.read_opt_nonneg_f64("tremor.baseline")?;
            Ok(Marker::Tremor(Tremor {
                kind,
                subject,
                value,
                aspect_digest,
                run_id,
                model,
                baseline,
            }))
        }
        10 => {
            let foil_id = r.read_str()?;
            if is_blank_or_invisible(&foil_id) {
                return Err(DecodeError::InvalidFoil {
                    line: 0,
                    reason: "empty foil_id in binary @foil".to_owned(),
                });
            }
            if foil_id.len() > MAX_TREMOR_FIELD_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "foil.id",
                    actual: foil_id.len(),
                    max: MAX_TREMOR_FIELD_BYTES,
                });
            }
            let sim = r.read_bool().map_err(|_| DecodeError::InvalidFoil {
                line: 0,
                reason: "invalid sim bool tag in binary @foil".to_owned(),
            })?;
            if !sim {
                return Err(DecodeError::InvalidFoil {
                    line: 0,
                    reason: "binary @foil with sim=false is forbidden (Pitch #7 Threat 4)"
                        .to_owned(),
                });
            }
            let target_symbol = r.read_str()?;
            if is_blank_or_invisible(&target_symbol) {
                return Err(DecodeError::InvalidFoil {
                    line: 0,
                    reason: "empty target_symbol in binary @foil".to_owned(),
                });
            }
            if target_symbol.len() > MAX_TREMOR_FIELD_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "foil.target",
                    actual: target_symbol.len(),
                    max: MAX_TREMOR_FIELD_BYTES,
                });
            }
            let mutation_kind = r.read_str()?;
            if is_blank_or_invisible(&mutation_kind) {
                return Err(DecodeError::InvalidFoil {
                    line: 0,
                    reason: "empty mutation_kind in binary @foil".to_owned(),
                });
            }
            if mutation_kind.len() > MAX_TREMOR_FIELD_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "foil.kind",
                    actual: mutation_kind.len(),
                    max: MAX_TREMOR_FIELD_BYTES,
                });
            }
            let digest = r.read_str()?;
            if !is_valid_tally_digest(&digest) {
                return Err(DecodeError::InvalidFoil {
                    line: 0,
                    reason: format!("invalid cryptographic digest `{digest}` in binary @foil"),
                });
            }
            Ok(Marker::Foil(Foil {
                foil_id,
                sim,
                target_symbol,
                mutation_kind,
                digest,
            }))
        }
        other => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown Marker tag {other}"),
        }),
    }
}
