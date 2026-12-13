//! Deterministic, zero-dependency binary IPC codec (Substrate C) for Marain v0.3.
//!
//! Enforces strict bounded allocation caps before allocating any buffer or
//! collection (Threat 6), validates hash pins (Threat 4), and rejects
//! non-symbolic error codes or ambiguous illocution tags (Threat 3).

use crate::atom::is_blank_or_invisible;
use crate::codec::{
    canonical_aspect_bytes, canonical_text_frame_bytes, validate_ego_reachability, validate_frame,
};
use crate::error::{DecodeError, EncodeError};
use crate::limits::{
    MAX_ASPECT_COMPACT_BYTES, MAX_ASPECT_MOTIFS, MAX_ASPECT_SIGILS, MAX_ASPECT_TAINT,
    MAX_ATTENTION_CUES, MAX_EDGE_GROUPS, MAX_EDGES_PER_GROUP, MAX_EGO_EDGES, MAX_EGO_HOPS,
    MAX_EGO_NODES, MAX_FRAME_BYTES, MAX_IMPORTS_PER_SYMBOL, MAX_INV_CLAIMS, MAX_MARKERS,
    MAX_SLICE_ENTRIES, MAX_STRAIN_WINDOW, MAX_STRING_BYTES, MAX_SYMBOLS, MAX_TAINT_LABELS,
    MAX_TREMOR_FIELD_BYTES,
};
use crate::model::{
    AspectDigest, AttentionCue, Confidence, CpgRole, CutoverState, Direction, Durability,
    EdgeGroup, EdgeUnit, EditFrame, EgoEdge, EgoMap, EgoNode, FederatedId, FederatedSlice, Foil,
    Frame, FrameBody, Header, Hearsay, Illocution, LoopSignal, Marker, MatchKind, NavEdge,
    NavFrame, Provenance, SliceEntry, StagedCutover, Strain, StrainTrend, SymbolRecord,
    SymbolicError, Tally, TallyKind, Tremor, TremorKind, is_valid_hash_pin, is_valid_loop_action,
    is_valid_symbolic_error_code, is_valid_tally_digest, is_valid_version_token,
};

/// Binary IPC frame magic bytes (`MRN3`).
pub const BINARY_MAGIC: [u8; 4] = *b"MRN3";
/// Binary IPC format version byte.
pub const BINARY_VERSION: u8 = 3;

fn estimate_binary_capacity(frame: &Frame) -> usize {
    let mut cap = 64 + frame.header.task.len() + frame.markers.len() * 64;
    match &frame.body {
        FrameBody::Empty => {}
        FrameBody::Symbols(symbols) => {
            for s in symbols {
                cap += 64 + s.file.len() + s.kind.len();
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
                    cap += src.len() + 8;
                }
            }
        }
        FrameBody::Navigation(nav) => {
            cap += nav.root.len() + 16;
            for g in &nav.groups {
                cap += 32 + g.entries.len() * 48;
            }
        }
        FrameBody::NotFound { query, .. } => cap += 16 + query.len(),
        FrameBody::Edit(edit) => {
            cap += 128 + edit.symbol_id.len();
            if let Some(p) = &edit.payload {
                cap += p.len() + 8;
            }
        }
        FrameBody::Cutover(c) => cap += 128 + c.symbol_id.len(),
        FrameBody::EgoMap(ego) => {
            cap += 40 + ego.nodes.len() * 48 + ego.edges.len() * 64 + ego.next_hops.len() * 32;
        }
        FrameBody::Slice(slice) => cap += 48 + slice.entries.len() * 64,
        FrameBody::Error(_) => cap += 48,
        FrameBody::Aspect(_) => cap += MAX_ASPECT_COMPACT_BYTES,
        FrameBody::Strain(st) => cap += 48 + st.subject.len(),
    }
    cap.min(MAX_FRAME_BYTES)
}

/// Compute the exact MRN3 binary wire byte length of `frame` without allocating.
pub(crate) fn canonical_binary_frame_bytes(frame: &Frame) -> usize {
    let mut w = Writer { buf: BinCounter(0) };
    w.buf.extend_bytes(&BINARY_MAGIC);
    w.push_u8(BINARY_VERSION);
    let _ = write_header(&mut w, &frame.header);
    let _ = write_body(&mut w, &frame.body);
    w.push_u32(frame.markers.len() as u32);
    for m in &frame.markers {
        let _ = write_marker(&mut w, m);
    }
    w.buf.0
}

/// Validate and encode a [`Frame`] into deterministic binary IPC bytes.
pub fn encode_binary(frame: &Frame) -> Result<Vec<u8>, EncodeError> {
    validate_frame(frame)?;
    let mut w = Writer {
        buf: Vec::with_capacity(estimate_binary_capacity(frame)),
    };
    w.buf.extend_from_slice(&BINARY_MAGIC);
    w.push_u8(BINARY_VERSION);

    write_header(&mut w, &frame.header)?;
    write_body(&mut w, &frame.body)?;

    w.push_u32(frame.markers.len() as u32);
    for m in &frame.markers {
        write_marker(&mut w, m)?;
    }

    if w.buf.len() > MAX_FRAME_BYTES {
        return Err(EncodeError::LimitExceeded {
            field: "binary.frame.bytes",
            actual: w.buf.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    if w.buf.len() > MAX_FRAME_BYTES / 16 {
        let text_bytes = canonical_text_frame_bytes(frame);
        if text_bytes > MAX_FRAME_BYTES {
            return Err(EncodeError::LimitExceeded {
                field: "frame.bytes",
                actual: text_bytes,
                max: MAX_FRAME_BYTES,
            });
        }
    }
    Ok(w.buf)
}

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

trait BinSink {
    fn push_byte(&mut self, b: u8);
    fn extend_bytes(&mut self, slice: &[u8]);
}

impl BinSink for Vec<u8> {
    #[inline]
    fn push_byte(&mut self, b: u8) {
        self.push(b);
    }

    #[inline]
    fn extend_bytes(&mut self, slice: &[u8]) {
        self.extend_from_slice(slice);
    }
}

struct BinCounter(usize);

impl BinSink for BinCounter {
    #[inline]
    fn push_byte(&mut self, _b: u8) {
        self.0 = self.0.saturating_add(1);
    }

    #[inline]
    fn extend_bytes(&mut self, slice: &[u8]) {
        self.0 = self.0.saturating_add(slice.len());
    }
}

struct Writer<S: BinSink = Vec<u8>> {
    buf: S,
}

impl<S: BinSink> Writer<S> {
    fn push_u8(&mut self, v: u8) {
        self.buf.push_byte(v);
    }

    fn push_bool(&mut self, v: bool) {
        self.buf.push_byte(u8::from(v));
    }

    fn push_u32(&mut self, v: u32) {
        self.buf.extend_bytes(&v.to_le_bytes());
    }

    fn push_u64(&mut self, v: u64) {
        self.buf.extend_bytes(&v.to_le_bytes());
    }

    fn push_f64(&mut self, v: f64) {
        let norm = if v == 0.0 { 0.0 } else { v };
        self.buf.extend_bytes(&norm.to_le_bytes());
    }

    fn push_opt_f64(&mut self, v: Option<f64>) {
        match v {
            None => self.push_u8(0),
            Some(x) => {
                self.push_u8(1);
                self.push_f64(x);
            }
        }
    }

    fn push_str(&mut self, s: &str) -> Result<(), EncodeError> {
        if s.len() > MAX_STRING_BYTES {
            return Err(EncodeError::LimitExceeded {
                field: "string.bytes",
                actual: s.len(),
                max: MAX_STRING_BYTES,
            });
        }
        self.push_u32(s.len() as u32);
        self.buf.extend_bytes(s.as_bytes());
        Ok(())
    }

    fn push_opt_str(&mut self, s: Option<&str>) -> Result<(), EncodeError> {
        match s {
            None => {
                self.push_u8(0);
                Ok(())
            }
            Some(v) => {
                self.push_u8(1);
                self.push_str(v)
            }
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[inline(always)]
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    #[inline(always)]
    fn take_bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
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
    fn read_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take_bytes(1)?[0])
    }

    #[inline(always)]
    fn read_bool(&mut self) -> Result<bool, DecodeError> {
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
    fn read_u32(&mut self) -> Result<u32, DecodeError> {
        let b = self.take_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline(always)]
    fn read_u64(&mut self) -> Result<u64, DecodeError> {
        let b = self.take_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_finite_f64(&mut self, field: &'static str) -> Result<f64, DecodeError> {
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

    fn read_unit_f64(&mut self, field: &'static str) -> Result<f64, DecodeError> {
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

    fn read_nonneg_f64(&mut self, field: &'static str) -> Result<f64, DecodeError> {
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

    fn read_opt_unit_f64(&mut self, field: &'static str) -> Result<Option<f64>, DecodeError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_unit_f64(field)?)),
            other => Err(DecodeError::InvalidBinary {
                offset: self.pos.saturating_sub(1),
                message: format!("invalid Option tag {other}"),
            }),
        }
    }

    fn read_opt_nonneg_f64(&mut self, field: &'static str) -> Result<Option<f64>, DecodeError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_nonneg_f64(field)?)),
            other => Err(DecodeError::InvalidBinary {
                offset: self.pos.saturating_sub(1),
                message: format!("invalid Option tag {other}"),
            }),
        }
    }

    fn read_bounded_len(&mut self, field: &'static str, max: usize) -> Result<usize, DecodeError> {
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

    fn read_str(&mut self) -> Result<String, DecodeError> {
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

    fn read_opt_str(&mut self) -> Result<Option<String>, DecodeError> {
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

fn encode_opt_u8<S: BinSink, T>(w: &mut Writer<S>, v: Option<T>, f: impl FnOnce(T) -> u8) {
    match v {
        None => w.push_u8(0),
        Some(x) => {
            w.push_u8(1);
            w.push_u8(f(x));
        }
    }
}

fn decode_opt_u8<T>(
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

fn illocution_to_u8(a: Illocution) -> u8 {
    match a {
        Illocution::Assert => 1,
        Illocution::Petition => 2,
    }
}

fn illocution_from_u8(b: u8, off: usize) -> Result<Illocution, DecodeError> {
    match b {
        1 => Ok(Illocution::Assert),
        2 => Ok(Illocution::Petition),
        _ => Err(DecodeError::InvalidIllocution {
            line: 0,
            raw: format!("binary_tag({b})@{off}"),
        }),
    }
}

fn durability_to_u8(d: Durability) -> u8 {
    match d {
        Durability::Volatile => 1,
        Durability::Normal => 2,
        Durability::Durable => 3,
    }
}

fn durability_from_u8(b: u8, off: usize) -> Result<Durability, DecodeError> {
    match b {
        1 => Ok(Durability::Volatile),
        2 => Ok(Durability::Normal),
        3 => Ok(Durability::Durable),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown durability tag {b}"),
        }),
    }
}

fn confidence_to_u8(c: Confidence) -> u8 {
    match c {
        Confidence::Exact => 1,
        Confidence::Heuristic => 2,
        Confidence::Dynamic => 3,
        Confidence::Unknown => 4,
    }
}

fn confidence_from_u8(b: u8, off: usize) -> Result<Confidence, DecodeError> {
    match b {
        1 => Ok(Confidence::Exact),
        2 => Ok(Confidence::Heuristic),
        3 => Ok(Confidence::Dynamic),
        4 => Ok(Confidence::Unknown),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown confidence tag {b}"),
        }),
    }
}

fn cpg_role_to_u8(r: CpgRole) -> u8 {
    match r {
        CpgRole::Source => 1,
        CpgRole::Transform => 2,
        CpgRole::Guard => 3,
        CpgRole::Sink => 4,
    }
}

fn cpg_role_from_u8(b: u8, off: usize) -> Result<CpgRole, DecodeError> {
    match b {
        1 => Ok(CpgRole::Source),
        2 => Ok(CpgRole::Transform),
        3 => Ok(CpgRole::Guard),
        4 => Ok(CpgRole::Sink),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown CPG role tag {b}"),
        }),
    }
}

fn provenance_to_u8(p: Provenance) -> u8 {
    match p {
        Provenance::StaticExact => 1,
        Provenance::StaticHeuristic => 2,
        Provenance::Dynamic => 3,
        Provenance::Unknown => 4,
    }
}

fn provenance_from_u8(b: u8, off: usize) -> Result<Provenance, DecodeError> {
    match b {
        1 => Ok(Provenance::StaticExact),
        2 => Ok(Provenance::StaticHeuristic),
        3 => Ok(Provenance::Dynamic),
        4 => Ok(Provenance::Unknown),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown provenance tag {b}"),
        }),
    }
}

fn direction_to_u8(d: Direction) -> u8 {
    match d {
        Direction::In => 1,
        Direction::Out => 2,
    }
}

fn direction_from_u8(b: u8, off: usize) -> Result<Direction, DecodeError> {
    match b {
        1 => Ok(Direction::In),
        2 => Ok(Direction::Out),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown direction tag {b}"),
        }),
    }
}

fn edge_unit_to_u8(u: EdgeUnit) -> u8 {
    match u {
        EdgeUnit::Sites => 1,
        EdgeUnit::RuntimeHits => 2,
        EdgeUnit::CoCommits => 3,
    }
}

fn edge_unit_from_u8(b: u8, off: usize) -> Result<EdgeUnit, DecodeError> {
    match b {
        1 => Ok(EdgeUnit::Sites),
        2 => Ok(EdgeUnit::RuntimeHits),
        3 => Ok(EdgeUnit::CoCommits),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown edge unit tag {b}"),
        }),
    }
}

fn cutover_state_to_u8(s: CutoverState) -> u8 {
    match s {
        CutoverState::Pending => 1,
        CutoverState::Staged => 2,
        CutoverState::Committed => 3,
        CutoverState::Aborted => 4,
        CutoverState::RolledBack => 5,
    }
}

fn cutover_state_from_u8(b: u8, off: usize) -> Result<CutoverState, DecodeError> {
    match b {
        1 => Ok(CutoverState::Pending),
        2 => Ok(CutoverState::Staged),
        3 => Ok(CutoverState::Committed),
        4 => Ok(CutoverState::Aborted),
        5 => Ok(CutoverState::RolledBack),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown cutover state tag {b}"),
        }),
    }
}

fn tally_kind_to_u8(k: TallyKind) -> u8 {
    match k {
        TallyKind::LeylineHash => 1,
        TallyKind::SignedEpitaph => 2,
        TallyKind::ToolReceipt => 3,
    }
}

fn tally_kind_from_u8(b: u8, off: usize) -> Result<TallyKind, DecodeError> {
    match b {
        1 => Ok(TallyKind::LeylineHash),
        2 => Ok(TallyKind::SignedEpitaph),
        3 => Ok(TallyKind::ToolReceipt),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown tally kind tag {b}"),
        }),
    }
}

fn tremor_kind_to_u8(k: TremorKind) -> u8 {
    match k {
        TremorKind::ManaNearCeiling => 1,
        TremorKind::RetryPressure => 2,
        TremorKind::RecoveredAbstain => 3,
        TremorKind::CloseInquestSplit => 4,
        TremorKind::SurprisalVariance => 5,
    }
}

fn tremor_kind_from_u8(b: u8, off: usize) -> Result<TremorKind, DecodeError> {
    match b {
        1 => Ok(TremorKind::ManaNearCeiling),
        2 => Ok(TremorKind::RetryPressure),
        3 => Ok(TremorKind::RecoveredAbstain),
        4 => Ok(TremorKind::CloseInquestSplit),
        5 => Ok(TremorKind::SurprisalVariance),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown tremor kind tag {b}"),
        }),
    }
}

fn strain_trend_to_u8(t: StrainTrend) -> u8 {
    match t {
        StrainTrend::Rising => 1,
        StrainTrend::Steady => 2,
        StrainTrend::Cooling => 3,
    }
}

fn strain_trend_from_u8(b: u8, off: usize) -> Result<StrainTrend, DecodeError> {
    match b {
        1 => Ok(StrainTrend::Rising),
        2 => Ok(StrainTrend::Steady),
        3 => Ok(StrainTrend::Cooling),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown strain trend tag {b}"),
        }),
    }
}

fn write_header<S: BinSink>(w: &mut Writer<S>, h: &Header) -> Result<(), EncodeError> {
    w.push_opt_str(h.version.as_deref())?;
    w.push_str(&h.task)?;
    w.push_u64(h.updated);
    w.push_u32(h.inv.len() as u32);
    for c in &h.inv {
        w.push_str(c)?;
    }
    match h.quarantined {
        None => w.push_u8(0),
        Some(n) => {
            w.push_u8(1);
            w.push_u64(n);
        }
    }
    w.push_str(&h.loop_signal.action)?;
    w.push_u64(h.loop_signal.hit_count);
    encode_opt_u8(w, h.illocution, illocution_to_u8);
    encode_opt_u8(w, h.durability, durability_to_u8);
    w.push_opt_f64(h.wager);
    Ok(())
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

fn write_cutover<S: BinSink>(w: &mut Writer<S>, c: &StagedCutover) -> Result<(), EncodeError> {
    w.push_str(&c.staged_cutover_id)?;
    w.push_str(&c.symbol_id)?;
    w.push_str(&c.signature_hash)?;
    w.push_str(&c.body_hash)?;
    w.push_str(&c.pre_hash)?;
    w.push_str(&c.post_hash)?;
    w.push_u8(cutover_state_to_u8(c.cutover_state));
    Ok(())
}

fn require_binary_hash_pin(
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
            message: format!(
                "invalid hash pin for {field}: `{value}` (expected 8..=128 even lowercase hex digits or alg:hex digest)"
            ),
        });
    }
    Ok(())
}

fn read_cutover(r: &mut Reader<'_>) -> Result<StagedCutover, DecodeError> {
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

fn write_body<S: BinSink>(w: &mut Writer<S>, body: &FrameBody) -> Result<(), EncodeError> {
    match body {
        FrameBody::Empty => w.push_u8(0),
        FrameBody::Symbols(syms) => {
            w.push_u8(1);
            w.push_u32(syms.len() as u32);
            for s in syms {
                w.push_bool(s.is_primary);
                w.push_str(&s.file)?;
                w.push_opt_str(s.symbol.as_deref())?;
                w.push_str(&s.kind)?;
                w.push_u32(s.start_line);
                w.push_u32(s.end_line);
                w.push_opt_str(s.sig_hash.as_deref())?;
                w.push_opt_str(s.body_hash.as_deref())?;
                w.push_opt_str(s.doc_hash.as_deref())?;
                match &s.match_kind {
                    None => w.push_u8(0),
                    Some(MatchKind::Name) => w.push_u8(1),
                    Some(MatchKind::Signature) => w.push_u8(2),
                    Some(MatchKind::Body) => w.push_u8(3),
                    Some(MatchKind::Doc) => w.push_u8(4),
                    Some(MatchKind::Other(other)) => {
                        if matches!(other.as_str(), "name" | "sig" | "body" | "doc") {
                            return Err(EncodeError::InvalidSymbol {
                                reason: format!(
                                    "MatchKind::Other(\"{other}\") collides with canonical MatchKind variant"
                                ),
                            });
                        }
                        w.push_u8(5);
                        w.push_str(other)?;
                    }
                }
                w.push_bool(s.quarantined);
                encode_opt_u8(w, s.durability, durability_to_u8);
                encode_opt_u8(w, s.confidence, confidence_to_u8);
                w.push_opt_str(s.signature.as_deref())?;
                w.push_u32(s.imports.len() as u32);
                for imp in &s.imports {
                    w.push_str(imp)?;
                }
                w.push_opt_str(s.body_preview.as_deref())?;
            }
        }
        FrameBody::Navigation(nav) => {
            w.push_u8(2);
            w.push_str(&nav.root)?;
            w.push_u32(nav.groups.len() as u32);
            for g in &nav.groups {
                w.push_u8(provenance_to_u8(g.provenance));
                w.push_u8(direction_to_u8(g.direction));
                w.push_str(&g.kind)?;
                w.push_u8(edge_unit_to_u8(g.unit));
                w.push_u64(g.total_peers as u64);
                w.push_u64(g.total_units);
                w.push_u32(g.entries.len() as u32);
                for e in &g.entries {
                    w.push_str(&e.target)?;
                    w.push_u32(e.count);
                    encode_opt_u8(w, e.cpg_role, cpg_role_to_u8);
                    w.push_u32(e.taint.len() as u32);
                    for t in &e.taint {
                        w.push_str(t)?;
                    }
                }
            }
        }
        FrameBody::NotFound {
            do_not_infer,
            query,
        } => {
            w.push_u8(3);
            w.push_bool(*do_not_infer);
            w.push_str(query)?;
        }
        FrameBody::Edit(edit) => {
            w.push_u8(4);
            w.push_str(&edit.symbol_id)?;
            w.push_str(&edit.expected_sig_hash)?;
            w.push_str(&edit.expected_body_hash)?;
            w.push_str(&edit.patch_kind)?;
            w.push_opt_str(edit.new_sig_hash.as_deref())?;
            w.push_opt_str(edit.new_body_hash.as_deref())?;
            match &edit.cutover {
                None => w.push_u8(0),
                Some(c) => {
                    w.push_u8(1);
                    write_cutover(w, c)?;
                }
            }
            w.push_opt_str(edit.payload.as_deref())?;
        }
        FrameBody::Cutover(cut) => {
            w.push_u8(5);
            write_cutover(w, cut)?;
        }
        FrameBody::EgoMap(ego) => {
            w.push_u8(6);
            w.push_str(&ego.focus)?;
            w.push_u8(ego.max_hops);
            w.push_u32(ego.nodes.len() as u32);
            for n in &ego.nodes {
                w.push_str(&n.id)?;
                w.push_u8(n.hop);
                encode_opt_u8(w, n.role, cpg_role_to_u8);
                encode_opt_u8(w, n.durability, durability_to_u8);
                encode_opt_u8(w, n.confidence, confidence_to_u8);
            }
            w.push_u32(ego.edges.len() as u32);
            for e in &ego.edges {
                w.push_str(&e.from)?;
                w.push_str(&e.to)?;
                w.push_str(&e.kind)?;
                w.push_u8(provenance_to_u8(e.provenance));
                encode_opt_u8(w, e.role, cpg_role_to_u8);
                w.push_u32(e.taint.len() as u32);
                for t in &e.taint {
                    w.push_str(t)?;
                }
            }
            w.push_u32(ego.next_hops.len() as u32);
            for c in &ego.next_hops {
                w.push_str(&c.target)?;
                w.push_u8(c.priority);
                w.push_str(&c.cue_code)?;
            }
            w.push_u64(ego.omitted_peers as u64);
        }
        FrameBody::Slice(slice) => {
            w.push_u8(7);
            w.push_str(&slice.slice_id)?;
            w.push_u8(durability_to_u8(slice.durability));
            w.push_u8(confidence_to_u8(slice.confidence));
            w.push_u64(slice.total_items as u64);
            w.push_u32(slice.entries.len() as u32);
            for e in &slice.entries {
                w.push_str(&e.id.repo)?;
                w.push_str(&e.id.pkg)?;
                w.push_str(&e.id.path)?;
                w.push_str(&e.id.sym)?;
                w.push_str(&e.kind)?;
                w.push_u8(confidence_to_u8(e.confidence));
                encode_opt_u8(w, e.role, cpg_role_to_u8);
            }
        }
        FrameBody::Error(err) => {
            w.push_u8(8);
            w.push_u8(illocution_to_u8(err.illocution));
            w.push_str(&err.code)?;
            w.push_opt_str(err.subject.as_deref())?;
            w.push_bool(err.retryable);
        }
        FrameBody::Aspect(aspect) => {
            w.push_u8(9);
            w.push_u32(aspect.sigils.len() as u32);
            for s in &aspect.sigils {
                w.push_str(s)?;
            }
            w.push_u32(aspect.taint.len() as u32);
            for t in &aspect.taint {
                w.push_str(t)?;
            }
            w.push_u32(aspect.motifs.len() as u32);
            for m in &aspect.motifs {
                w.push_str(m)?;
            }
            w.push_bool(aspect.truncated);
        }
        FrameBody::Strain(strain) => {
            w.push_u8(10);
            w.push_str(&strain.subject)?;
            w.push_f64(strain.score);
            w.push_u8(strain_trend_to_u8(strain.trend));
            w.push_u32(strain.window);
            w.push_u32(strain.tremor_count);
            encode_opt_u8(w, strain.top_kind, tremor_kind_to_u8);
        }
    }
    Ok(())
}

fn read_body(r: &mut Reader<'_>) -> Result<FrameBody, DecodeError> {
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

fn write_marker<S: BinSink>(w: &mut Writer<S>, m: &Marker) -> Result<(), EncodeError> {
    match m {
        Marker::None {
            scope,
            direction,
            kind,
        } => {
            w.push_u8(1);
            w.push_str(scope)?;
            encode_opt_u8(w, *direction, direction_to_u8);
            w.push_opt_str(kind.as_deref())?;
        }
        Marker::Unknown {
            scope,
            direction,
            kind,
        } => {
            w.push_u8(2);
            w.push_str(scope)?;
            encode_opt_u8(w, *direction, direction_to_u8);
            w.push_opt_str(kind.as_deref())?;
        }
        Marker::Unsearched {
            scope,
            direction,
            kind,
        } => {
            w.push_u8(3);
            w.push_str(scope)?;
            encode_opt_u8(w, *direction, direction_to_u8);
            w.push_opt_str(kind.as_deref())?;
        }
        Marker::Quarantined {
            sym,
            sig_hash,
            body_hash,
        } => {
            w.push_u8(4);
            w.push_str(sym)?;
            w.push_opt_str(sig_hash.as_deref())?;
            w.push_opt_str(body_hash.as_deref())?;
        }
        Marker::Stale { sym, reason } => {
            w.push_u8(5);
            w.push_str(sym)?;
            w.push_opt_str(reason.as_deref())?;
        }
        Marker::Suspended { sym, reason } => {
            w.push_u8(6);
            w.push_str(sym)?;
            w.push_opt_str(reason.as_deref())?;
        }
        Marker::Tally(t) => {
            w.push_u8(7);
            w.push_str(&t.tally_id)?;
            w.push_u8(tally_kind_to_u8(t.kind));
            w.push_str(&t.subject)?;
            w.push_str(&t.digest)?;
            w.push_opt_str(t.tool.as_deref())?;
            w.push_opt_str(t.run_id.as_deref())?;
        }
        Marker::Hearsay(h) => {
            w.push_u8(8);
            w.push_str(&h.subject)?;
            w.push_str(&h.claim)?;
            w.push_opt_str(h.source.as_deref())?;
        }
        Marker::Tremor(t) => {
            w.push_u8(9);
            w.push_u8(tremor_kind_to_u8(t.kind));
            w.push_str(&t.subject)?;
            w.push_f64(t.value);
            w.push_opt_str(t.aspect_digest.as_deref())?;
            w.push_opt_str(t.run_id.as_deref())?;
            w.push_opt_str(t.model.as_deref())?;
            w.push_opt_f64(t.baseline);
        }
        Marker::Foil(f) => {
            w.push_u8(10);
            w.push_str(&f.foil_id)?;
            w.push_bool(f.sim);
            w.push_str(&f.target_symbol)?;
            w.push_str(&f.mutation_kind)?;
            w.push_str(&f.digest)?;
        }
    }
    Ok(())
}

fn read_marker(r: &mut Reader<'_>) -> Result<Marker, DecodeError> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whet_r30_encode_binary_exact_max_frame_bytes_succeeds() {
        // Kills foil-marain-dffc52d3 (`w.buf.len() > MAX_FRAME_BYTES` -> `>=`).
        let mut syms: Vec<SymbolRecord> = Vec::new();
        for _ in 0..3 {
            let mut s = SymbolRecord::new("a", None, "b", 1, 1);
            s.body_preview = Some("x".repeat(MAX_STRING_BYTES));
            syms.push(s);
        }
        for _ in 0..3200 {
            syms.push(SymbolRecord::new("a", None, "b", 1, 1));
        }
        let mut probe = SymbolRecord::new("a", None, "b", 1, 1);
        probe.body_preview = Some(String::new());
        syms.push(probe);
        let mut frame = Frame {
            header: Header::new("r30-exact-max"),
            body: FrameBody::Symbols(syms),
            markers: vec![],
        };
        let base_len = encode_binary(&frame).unwrap().len();
        let pad = MAX_FRAME_BYTES - base_len;
        assert!(pad <= MAX_STRING_BYTES);
        if let FrameBody::Symbols(ref mut list) = frame.body {
            list.last_mut().unwrap().body_preview = Some("z".repeat(pad));
        }
        let raw = encode_binary(&frame).expect("exact MAX_FRAME_BYTES binary frame must succeed");
        assert_eq!(raw.len(), MAX_FRAME_BYTES);
        assert_eq!(decode_binary(&raw).unwrap(), frame);
    }

    #[test]
    fn whet_r34_encode_binary_exact_max_text_bytes_and_zero_wager_abstain_decode() {
        // Kills foil-marain-adc45599 (`text_bytes > MAX_FRAME_BYTES` -> `>=`):
        // Construct a frame with canonical_text_frame_bytes == MAX_FRAME_BYTES and
        // binary len > MAX_FRAME_BYTES / 16 (<= MAX_FRAME_BYTES).
        let mut syms: Vec<SymbolRecord> = Vec::new();
        let expander = SymbolRecord::new("a", Some("\"".repeat(1024)), "b", 1, 1);
        syms.push(expander);
        loop {
            let candidate = Frame {
                header: Header::new("r34-exact-text-max"),
                body: FrameBody::Symbols(syms.clone()),
                markers: vec![],
            };
            let rem = MAX_FRAME_BYTES.saturating_sub(canonical_text_frame_bytes(&candidate));
            if rem <= MAX_STRING_BYTES {
                break;
            }
            let mut s = SymbolRecord::new("a", None, "b", 1, 1);
            s.body_preview = Some("x".repeat(MAX_STRING_BYTES));
            syms.push(s);
        }
        let mut probe = SymbolRecord::new("a", None, "b", 1, 1);
        probe.body_preview = Some("z".to_owned());
        syms.push(probe);
        let mut frame = Frame {
            header: Header::new("r34-exact-text-max"),
            body: FrameBody::Symbols(syms),
            markers: vec![],
        };
        let base_text = canonical_text_frame_bytes(&frame);
        let pad = MAX_FRAME_BYTES - base_text;
        assert!(pad < MAX_STRING_BYTES);
        if let FrameBody::Symbols(ref mut list) = frame.body {
            list.last_mut().unwrap().body_preview = Some("z".repeat(1 + pad));
        }
        let cur_text = canonical_text_frame_bytes(&frame);
        if cur_text != MAX_FRAME_BYTES
            && let FrameBody::Symbols(ref mut list) = frame.body
        {
            let target_len = (1 + pad) + MAX_FRAME_BYTES - cur_text;
            list.last_mut().unwrap().body_preview = Some("z".repeat(target_len));
        }
        assert_eq!(canonical_text_frame_bytes(&frame), MAX_FRAME_BYTES);
        let raw = encode_binary(&frame)
            .expect("frame with exact MAX_FRAME_BYTES canonical text size must encode");
        assert!(raw.len() > MAX_FRAME_BYTES / 16);
        assert!(raw.len() <= MAX_FRAME_BYTES);

        // Kills foil-marain-0ce21000 (`w > 0.0` -> `w >= 0.0` in decode_binary):
        let abstain = Frame {
            header: Header::new("r34-abstain-zero-wager").with_wager(0.0),
            body: FrameBody::Empty,
            markers: vec![Marker::Unknown {
                scope: "src/lib.rs".into(),
                direction: None,
                kind: None,
            }],
        };
        let abstain_raw = encode_binary(&abstain).expect("abstain with wager=0.0 must encode");
        assert_eq!(
            decode_binary(&abstain_raw).expect("abstain with wager=0.0 must decode"),
            abstain
        );
    }

    #[test]
    fn whet_r38_binary_illocution_max_text_and_f64_boundaries() {
        // Kills foil-marain-1af52af1 (`hdr_act != err.illocution` -> `==` in decode_binary).
        let err_match = Frame {
            header: Header::new("r38-err-match").with_illocution(Illocution::Petition),
            body: FrameBody::Error(SymbolicError {
                illocution: Illocution::Petition,
                code: "E_TEST".into(),
                subject: None,
                retryable: false,
            }),
            markers: vec![],
        };
        let err_raw = encode_binary(&err_match).expect("matching error illocution must encode");
        assert_eq!(
            decode_binary(&err_raw).expect("matching error illocution must decode"),
            err_match
        );

        // Kills foil-marain-e2d05e55 (`if v == 0.0 { 0.0 } else { v }` -> `v != 0.0` in push_f64).
        let weighted = Frame {
            header: Header::new("r38-wager-nonzero").with_wager(0.75),
            body: FrameBody::Empty,
            markers: vec![],
        };
        let weighted_raw = encode_binary(&weighted).expect("non-zero wager frame must encode");
        let weighted_dec = decode_binary(&weighted_raw).expect("non-zero wager frame must decode");
        assert_eq!(weighted_dec.header.wager, Some(0.75));

        // Kills foil-marain-b165e278 (`if text_bytes > MAX_FRAME_BYTES` -> `>=` in decode_binary).
        let mut syms: Vec<SymbolRecord> = Vec::new();
        let expander = SymbolRecord::new("a", Some("\"".repeat(1024)), "b", 1, 1);
        syms.push(expander);
        loop {
            let candidate = Frame {
                header: Header::new("r38-exact-text-decode"),
                body: FrameBody::Symbols(syms.clone()),
                markers: vec![],
            };
            let rem = MAX_FRAME_BYTES.saturating_sub(canonical_text_frame_bytes(&candidate));
            if rem <= MAX_STRING_BYTES {
                break;
            }
            let mut s = SymbolRecord::new("a", None, "b", 1, 1);
            s.body_preview = Some("x".repeat(MAX_STRING_BYTES));
            syms.push(s);
        }
        let mut probe = SymbolRecord::new("a", None, "b", 1, 1);
        probe.body_preview = Some("z".to_owned());
        syms.push(probe);
        let mut frame = Frame {
            header: Header::new("r38-exact-text-decode"),
            body: FrameBody::Symbols(syms),
            markers: vec![],
        };
        let base_text = canonical_text_frame_bytes(&frame);
        let pad = MAX_FRAME_BYTES - base_text;
        if let FrameBody::Symbols(ref mut list) = frame.body {
            list.last_mut().unwrap().body_preview = Some("z".repeat(1 + pad));
        }
        let cur_text = canonical_text_frame_bytes(&frame);
        if cur_text != MAX_FRAME_BYTES
            && let FrameBody::Symbols(ref mut list) = frame.body
        {
            let target_len = (1 + pad) + MAX_FRAME_BYTES - cur_text;
            list.last_mut().unwrap().body_preview = Some("z".repeat(target_len));
        }
        assert_eq!(canonical_text_frame_bytes(&frame), MAX_FRAME_BYTES);
        let raw = encode_binary(&frame)
            .expect("frame with exact MAX_FRAME_BYTES canonical text size must encode");
        assert!(raw.len() > MAX_FRAME_BYTES / 16);
        let decoded = decode_binary(&raw)
            .expect("frame with exact MAX_FRAME_BYTES canonical text size must decode");
        assert_eq!(decoded, frame);
    }
}
