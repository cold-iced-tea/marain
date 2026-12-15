//! Binary MRN3 frame decoder, bounded reader, header/cutover decoders, and hash-pin check.

use crate::atom::is_blank_or_invisible;
use crate::codec::{canonical_text_frame_bytes, invalid_hash_pin_message};
use crate::error::DecodeError;
use crate::limits::{MAX_FRAME_BYTES, MAX_INV_CLAIMS, MAX_MARKERS, MAX_STRING_BYTES};
use crate::model::{
    Frame, FrameBody, Header, LoopSignal, Marker, StagedCutover, is_valid_hash_pin,
    is_valid_loop_action, is_valid_version_token,
};

use super::decode_body::read_body;
use super::decode_markers::read_marker;
use super::{
    BINARY_MAGIC, BINARY_VERSION, cutover_state_from_u8, durability_from_u8, illocution_from_u8,
};

/// Decode a deterministic binary IPC payload into a canonical [`Frame`].
pub fn decode_binary(bytes: &[u8]) -> Result<Frame, DecodeError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(DecodeError::LimitExceeded {
            field: "binary.frame.bytes",
            actual: bytes.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut r = Reader { bytes, pos: 0 };
    let magic = r.take_bytes(4)?;
    if magic != BINARY_MAGIC {
        return Err(DecodeError::InvalidBinary {
            offset: 0,
            message: "invalid binary magic (expected MRN3)".to_owned(),
        });
    }
    let ver = r.read_u8()?;
    if ver != BINARY_VERSION {
        return Err(DecodeError::InvalidBinary {
            offset: 4,
            message: format!("unsupported binary version {ver} (expected {BINARY_VERSION})"),
        });
    }

    let header = read_header(&mut r)?;
    let body = read_body(&mut r)?;

    let m_count = r.read_bounded_len("markers", MAX_MARKERS)?;
    let mut markers = Vec::with_capacity(m_count);
    let mut seen_tally_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_foil_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    for _ in 0..m_count {
        let m_off = r.pos;
        let marker = read_marker(&mut r)?;
        match &marker {
            Marker::Tally(t) if !seen_tally_ids.insert(t.tally_id.clone()) => {
                return Err(DecodeError::InvalidBinary {
                    offset: m_off,
                    message: format!("duplicate @tally id `{}` in frame markers", t.tally_id),
                });
            }
            Marker::Foil(f) if !seen_foil_ids.insert(f.foil_id.clone()) => {
                return Err(DecodeError::InvalidBinary {
                    offset: m_off,
                    message: format!("duplicate @foil id `{}` in frame markers", f.foil_id),
                });
            }
            _ => {}
        }
        markers.push(marker);
    }

    if r.remaining() != 0 {
        return Err(DecodeError::InvalidBinary {
            offset: r.pos,
            message: format!("{} trailing bytes after frame", r.remaining()),
        });
    }

    let frame = Frame {
        header,
        body,
        markers,
    };
    if frame.is_unknown_abstain() && frame.header.wager.is_some_and(|w| w > 0.0) {
        return Err(DecodeError::InvalidFloat {
            line: 0,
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
            return Err(DecodeError::InvalidBinary {
                offset: 0,
                message: format!(
                    "header.quarantined={q} undercounts {min_q} distinct quarantined symbol(s)/marker(s) in frame"
                ),
            });
        }
    }
    if let (Some(hdr_act), FrameBody::Error(err)) = (frame.header.illocution, &frame.body)
        && hdr_act != err.illocution
    {
        return Err(DecodeError::InvalidBinary {
            offset: 0,
            message: format!(
                "header.illocution ({}) contradicts @err illocution ({})",
                hdr_act.as_str(),
                err.illocution.as_str()
            ),
        });
    }
    // Every MRN3 binary byte expands by strictly less than 16x in canonical text,
    // so only frames above MAX_FRAME_BYTES / 16 can possibly exceed MAX_FRAME_BYTES.
    if bytes.len() > MAX_FRAME_BYTES / 16 {
        let text_bytes = canonical_text_frame_bytes(&frame);
        if text_bytes > MAX_FRAME_BYTES {
            return Err(DecodeError::LimitExceeded {
                field: "frame.bytes",
                actual: text_bytes,
                max: MAX_FRAME_BYTES,
            });
        }
    }
    Ok(frame)
}

pub(super) struct Reader<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) pos: usize,
}

impl<'a> Reader<'a> {
    #[inline(always)]
    pub(super) fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    #[inline(always)]
    pub(super) fn take_bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::UnexpectedEof {
            context: "reading binary slice",
        })?;
        if end > self.bytes.len() {
            return Err(DecodeError::UnexpectedEof {
                context: "reading binary slice",
            });
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline(always)]
    pub(super) fn read_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take_bytes(1)?[0])
    }

    #[inline(always)]
    pub(super) fn read_bool(&mut self) -> Result<bool, DecodeError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(DecodeError::InvalidBinary {
                offset: self.pos.saturating_sub(1),
                message: format!("invalid bool tag {other}"),
            }),
        }
    }

    #[inline(always)]
    pub(super) fn read_u32(&mut self) -> Result<u32, DecodeError> {
        let b = self.take_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline(always)]
    pub(super) fn read_u64(&mut self) -> Result<u64, DecodeError> {
        let b = self.take_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub(super) fn read_finite_f64(&mut self, field: &'static str) -> Result<f64, DecodeError> {
        let b = self.take_bytes(8)?;
        let v = f64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        if !v.is_finite() || (v == 0.0 && v.is_sign_negative()) {
            return Err(DecodeError::InvalidFloat {
                line: 0,
                field,
                raw: if v == 0.0 && v.is_sign_negative() {
                    "-0.0 (non-canonical negative zero)".to_owned()
                } else {
                    format!("{v}")
                },
            });
        }
        Ok(v)
    }

    pub(super) fn read_unit_f64(&mut self, field: &'static str) -> Result<f64, DecodeError> {
        let v = self.read_finite_f64(field)?;
        if !(0.0..=1.0).contains(&v) {
            return Err(DecodeError::InvalidFloat {
                line: 0,
                field,
                raw: format!("{v}"),
            });
        }
        Ok(v)
    }

    pub(super) fn read_nonneg_f64(&mut self, field: &'static str) -> Result<f64, DecodeError> {
        let v = self.read_finite_f64(field)?;
        if v < 0.0 {
            return Err(DecodeError::InvalidFloat {
                line: 0,
                field,
                raw: format!("{v}"),
            });
        }
        Ok(v)
    }

    pub(super) fn read_opt_unit_f64(
        &mut self,
        field: &'static str,
    ) -> Result<Option<f64>, DecodeError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_unit_f64(field)?)),
            other => Err(DecodeError::InvalidBinary {
                offset: self.pos.saturating_sub(1),
                message: format!("invalid Option tag {other}"),
            }),
        }
    }

    pub(super) fn read_opt_nonneg_f64(
        &mut self,
        field: &'static str,
    ) -> Result<Option<f64>, DecodeError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_nonneg_f64(field)?)),
            other => Err(DecodeError::InvalidBinary {
                offset: self.pos.saturating_sub(1),
                message: format!("invalid Option tag {other}"),
            }),
        }
    }

    pub(super) fn read_bounded_len(
        &mut self,
        field: &'static str,
        max: usize,
    ) -> Result<usize, DecodeError> {
        let raw = self.read_u32()? as usize;
        if raw > max {
            return Err(DecodeError::LimitExceeded {
                field,
                actual: raw,
                max,
            });
        }
        if raw > self.remaining() {
            return Err(DecodeError::UnexpectedEof { context: field });
        }
        Ok(raw)
    }

    pub(super) fn read_str(&mut self) -> Result<String, DecodeError> {
        let len = self.read_bounded_len("string.bytes", MAX_STRING_BYTES)?;
        let start = self.pos;
        let slice = self.take_bytes(len)?;
        std::str::from_utf8(slice)
            .map(str::to_owned)
            .map_err(|e| DecodeError::InvalidBinary {
                offset: start,
                message: format!("invalid UTF-8: {e}"),
            })
    }

    pub(super) fn read_opt_str(&mut self) -> Result<Option<String>, DecodeError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_str()?)),
            other => Err(DecodeError::InvalidBinary {
                offset: self.pos.saturating_sub(1),
                message: format!("invalid Option tag {other}"),
            }),
        }
    }
}

pub(super) fn decode_opt_u8<T>(
    r: &mut Reader<'_>,
    f: impl FnOnce(u8, usize) -> Result<T, DecodeError>,
) -> Result<Option<T>, DecodeError> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => {
            let off = r.pos;
            let b = r.read_u8()?;
            Ok(Some(f(b, off)?))
        }
        other => Err(DecodeError::InvalidBinary {
            offset: r.pos.saturating_sub(1),
            message: format!("invalid Option tag {other}"),
        }),
    }
}

fn read_header(r: &mut Reader<'_>) -> Result<Header, DecodeError> {
    let version = r.read_opt_str()?;
    if let Some(v) = version.as_deref() {
        if is_blank_or_invisible(v) {
            return Err(DecodeError::Syntax {
                line: 0,
                message: "header.version must not be empty".to_owned(),
            });
        }
        if !is_valid_version_token(v) {
            return Err(DecodeError::Syntax {
                line: 0,
                message: format!(
                    "invalid header.version `{v}` (expected canonical major.minor[.patch] version token)"
                ),
            });
        }
        if !crate::model::is_supported_version(v) {
            return Err(DecodeError::UnsupportedVersion {
                line: 0,
                version: v.to_owned(),
            });
        }
    }
    let task = r.read_str()?;
    if is_blank_or_invisible(&task) {
        return Err(DecodeError::Syntax {
            line: 0,
            message: "header.task must not be empty".to_owned(),
        });
    }
    let updated = r.read_u64()?;
    let inv_len = r.read_bounded_len("header.inv", MAX_INV_CLAIMS)?;
    let mut inv = Vec::with_capacity(inv_len);
    let mut seen_inv = std::collections::HashSet::with_capacity(inv_len);
    for _ in 0..inv_len {
        let claim = r.read_str()?;
        if is_blank_or_invisible(&claim) {
            return Err(DecodeError::Syntax {
                line: 0,
                message: "header.inv claim must not be empty".to_owned(),
            });
        }
        if !seen_inv.insert(claim.clone()) {
            return Err(DecodeError::Syntax {
                line: 0,
                message: format!("duplicate header.inv claim `{claim}`"),
            });
        }
        inv.push(claim);
    }
    let quarantined = match r.read_u8()? {
        0 => None,
        1 => Some(r.read_u64()?),
        other => {
            return Err(DecodeError::InvalidBinary {
                offset: r.pos.saturating_sub(1),
                message: format!("invalid quarantined Option tag {other}"),
            });
        }
    };
    let action = r.read_str()?;
    if !is_valid_loop_action(&action) {
        return Err(DecodeError::Syntax {
            line: 0,
            message: format!(
                "invalid loop_signal.action `{action}` (expected ok, warn, halt, or stop)"
            ),
        });
    }
    let hit_count = r.read_u64()?;
    let illocution = decode_opt_u8(r, illocution_from_u8)?;
    let durability = decode_opt_u8(r, durability_from_u8)?;
    let wager = r.read_opt_unit_f64("header.wager")?;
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

pub(super) fn require_binary_hash_pin(
    field: &'static str,
    value: &str,
    offset: usize,
) -> Result<(), DecodeError> {
    if is_blank_or_invisible(value) {
        return Err(DecodeError::MissingHashPin { line: 0, field });
    }
    if !is_valid_hash_pin(value) {
        return Err(DecodeError::InvalidBinary {
            offset,
            message: invalid_hash_pin_message(field, value),
        });
    }
    Ok(())
}

pub(super) fn read_cutover(r: &mut Reader<'_>) -> Result<StagedCutover, DecodeError> {
    let staged_cutover_id = r.read_str()?;
    if is_blank_or_invisible(&staged_cutover_id) {
        return Err(DecodeError::MissingHashPin {
            line: 0,
            field: "staged_cutover_id",
        });
    }
    let symbol_id = r.read_str()?;
    if is_blank_or_invisible(&symbol_id) {
        return Err(DecodeError::MissingHashPin {
            line: 0,
            field: "symbol_id",
        });
    }
    let sig_off = r.pos;
    let signature_hash = r.read_str()?;
    require_binary_hash_pin("signature_hash", &signature_hash, sig_off)?;
    let body_off = r.pos;
    let body_hash = r.read_str()?;
    require_binary_hash_pin("body_hash", &body_hash, body_off)?;
    let pre_off = r.pos;
    let pre_hash = r.read_str()?;
    require_binary_hash_pin("pre_hash", &pre_hash, pre_off)?;
    let post_off = r.pos;
    let post_hash = r.read_str()?;
    require_binary_hash_pin("post_hash", &post_hash, post_off)?;
    let off = r.pos;
    let cutover_state = cutover_state_from_u8(r.read_u8()?, off)?;
    if pre_hash == post_hash {
        return Err(DecodeError::InvalidBinary {
            offset: off,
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
