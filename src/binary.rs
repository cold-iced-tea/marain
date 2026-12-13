//! Deterministic, zero-dependency binary IPC codec (Substrate C) for Marain v0.3.
//!
//! Enforces strict bounded allocation caps before allocating any buffer or
//! collection (Threat 6), validates hash pins (Threat 4), and rejects
//! non-symbolic error codes or ambiguous illocution tags (Threat 3).

use crate::codec::validate_frame;
use crate::error::{DecodeError, EncodeError};
use crate::limits::{
    MAX_ATTENTION_CUES, MAX_EDGE_GROUPS, MAX_EDGES_PER_GROUP, MAX_EGO_EDGES, MAX_EGO_HOPS,
    MAX_EGO_NODES, MAX_FRAME_BYTES, MAX_IMPORTS_PER_SYMBOL, MAX_INV_CLAIMS, MAX_MARKERS,
    MAX_SLICE_ENTRIES, MAX_STRING_BYTES, MAX_SYMBOLS, MAX_TAINT_LABELS,
};
use crate::model::{
    AttentionCue, Confidence, CpgRole, CutoverState, Direction, Durability, EdgeGroup, EdgeUnit,
    EditFrame, EgoEdge, EgoMap, EgoNode, FederatedId, FederatedSlice, Frame, FrameBody, Header,
    Illocution, LoopSignal, Marker, MatchKind, NavEdge, NavFrame, Provenance, SliceEntry,
    StagedCutover, SymbolRecord, SymbolicError, is_valid_symbolic_error_code,
};

/// Binary IPC frame magic bytes (`MRN3`).
pub const BINARY_MAGIC: [u8; 4] = *b"MRN3";
/// Binary IPC format version byte.
pub const BINARY_VERSION: u8 = 3;

/// Validate and encode a [`Frame`] into deterministic binary IPC bytes.
pub fn encode_binary(frame: &Frame) -> Result<Vec<u8>, EncodeError> {
    validate_frame(frame)?;
    let mut w = Writer { buf: Vec::new() };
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
    for _ in 0..m_count {
        markers.push(read_marker(&mut r)?);
    }

    if r.remaining() != 0 {
        return Err(DecodeError::InvalidBinary {
            offset: r.pos,
            message: format!("{} trailing bytes after frame", r.remaining()),
        });
    }

    Ok(Frame {
        header,
        body,
        markers,
    })
}

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn push_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    fn push_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn push_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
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
        self.buf.extend_from_slice(s.as_bytes());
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
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take_bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(DecodeError::UnexpectedEof {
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

    fn read_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take_bytes(1)?[0])
    }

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

    fn read_u32(&mut self) -> Result<u32, DecodeError> {
        let b = self.take_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, DecodeError> {
        let b = self.take_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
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

fn encode_opt_u8<T>(w: &mut Writer, v: Option<T>, f: impl FnOnce(T) -> u8) {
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

fn write_header(w: &mut Writer, h: &Header) -> Result<(), EncodeError> {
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
    Ok(())
}

fn read_header(r: &mut Reader<'_>) -> Result<Header, DecodeError> {
    let version = r.read_opt_str()?;
    let task = r.read_str()?;
    let updated = r.read_u64()?;
    let inv_len = r.read_bounded_len("header.inv", MAX_INV_CLAIMS)?;
    let mut inv = Vec::with_capacity(inv_len);
    for _ in 0..inv_len {
        inv.push(r.read_str()?);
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
    let hit_count = r.read_u64()?;
    let illocution = decode_opt_u8(r, illocution_from_u8)?;
    let durability = decode_opt_u8(r, durability_from_u8)?;
    Ok(Header {
        version,
        task,
        updated,
        inv,
        quarantined,
        loop_signal: LoopSignal { action, hit_count },
        illocution,
        durability,
    })
}

fn write_cutover(w: &mut Writer, c: &StagedCutover) -> Result<(), EncodeError> {
    w.push_str(&c.staged_cutover_id)?;
    w.push_str(&c.symbol_id)?;
    w.push_str(&c.signature_hash)?;
    w.push_str(&c.body_hash)?;
    w.push_str(&c.pre_hash)?;
    w.push_str(&c.post_hash)?;
    w.push_u8(cutover_state_to_u8(c.cutover_state));
    Ok(())
}

fn read_cutover(r: &mut Reader<'_>) -> Result<StagedCutover, DecodeError> {
    let staged_cutover_id = r.read_str()?;
    if staged_cutover_id.trim().is_empty() {
        return Err(DecodeError::MissingHashPin {
            line: 0,
            field: "staged_cutover_id",
        });
    }
    let symbol_id = r.read_str()?;
    if symbol_id.trim().is_empty() {
        return Err(DecodeError::MissingHashPin {
            line: 0,
            field: "symbol_id",
        });
    }
    let signature_hash = r.read_str()?;
    if signature_hash.trim().is_empty() {
        return Err(DecodeError::MissingHashPin {
            line: 0,
            field: "signature_hash",
        });
    }
    let body_hash = r.read_str()?;
    if body_hash.trim().is_empty() {
        return Err(DecodeError::MissingHashPin {
            line: 0,
            field: "body_hash",
        });
    }
    let pre_hash = r.read_str()?;
    if pre_hash.trim().is_empty() {
        return Err(DecodeError::MissingHashPin {
            line: 0,
            field: "pre_hash",
        });
    }
    let post_hash = r.read_str()?;
    if post_hash.trim().is_empty() {
        return Err(DecodeError::MissingHashPin {
            line: 0,
            field: "post_hash",
        });
    }
    let off = r.pos;
    let cutover_state = cutover_state_from_u8(r.read_u8()?, off)?;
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

fn write_body(w: &mut Writer, body: &FrameBody) -> Result<(), EncodeError> {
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
                let file = r.read_str()?;
                let symbol = r.read_opt_str()?;
                let kind = r.read_str()?;
                let start_line = r.read_u32()?;
                let end_line = r.read_u32()?;
                let sig_hash = r.read_opt_str()?;
                let body_hash = r.read_opt_str()?;
                let doc_hash = r.read_opt_str()?;
                let mk_off = r.pos;
                let match_kind = match r.read_u8()? {
                    0 => None,
                    1 => Some(MatchKind::Name),
                    2 => Some(MatchKind::Signature),
                    3 => Some(MatchKind::Body),
                    4 => Some(MatchKind::Doc),
                    5 => Some(MatchKind::Other(r.read_str()?)),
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
                let signature = r.read_opt_str()?;
                let imp_count = r.read_bounded_len("symbol.imports", MAX_IMPORTS_PER_SYMBOL)?;
                let mut imports = Vec::with_capacity(imp_count);
                for _ in 0..imp_count {
                    imports.push(r.read_str()?);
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
            let g_count = r.read_bounded_len("nav.groups", MAX_EDGE_GROUPS)?;
            let mut groups = Vec::with_capacity(g_count);
            for _ in 0..g_count {
                let off = r.pos;
                let provenance = provenance_from_u8(r.read_u8()?, off)?;
                let off = r.pos;
                let direction = direction_from_u8(r.read_u8()?, off)?;
                let kind = r.read_str()?;
                let off = r.pos;
                let unit = edge_unit_from_u8(r.read_u8()?, off)?;
                let total_peers =
                    usize::try_from(r.read_u64()?).map_err(|_| DecodeError::InvalidNumber {
                        line: 0,
                        field: "total_peers",
                    })?;
                let total_units = r.read_u64()?;
                let e_count = r.read_bounded_len("group.entries", MAX_EDGES_PER_GROUP)?;
                let mut entries = Vec::with_capacity(e_count);
                for _ in 0..e_count {
                    let target = r.read_str()?;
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
                    for _ in 0..t_count {
                        taint.push(r.read_str()?);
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
                if (total_peers == entries.len() && total_units != disp_units)
                    || total_units < disp_units
                {
                    return Err(DecodeError::InconsistentTruncation {
                        line: 0,
                        message: format!(
                            "total_units ({total_units}) inconsistent with displayed_units ({disp_units})"
                        ),
                    });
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
            Ok(FrameBody::NotFound {
                do_not_infer,
                query,
            })
        }
        4 => {
            let symbol_id = r.read_str()?;
            if symbol_id.trim().is_empty() {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "symbol_id",
                });
            }
            let expected_sig_hash = r.read_str()?;
            if expected_sig_hash.trim().is_empty() {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "expected_sig_hash",
                });
            }
            let expected_body_hash = r.read_str()?;
            if expected_body_hash.trim().is_empty() {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "expected_body_hash",
                });
            }
            let patch_kind = r.read_str()?;
            let new_sig_hash = r.read_opt_str()?;
            if new_sig_hash.as_deref().is_some_and(|s| s.trim().is_empty()) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "new_sig_hash",
                });
            }
            let new_body_hash = r.read_opt_str()?;
            if new_body_hash.as_deref().is_some_and(|s| s.trim().is_empty()) {
                return Err(DecodeError::MissingHashPin {
                    line: 0,
                    field: "new_body_hash",
                });
            }
            let cutover = match r.read_u8()? {
                0 => None,
                1 => Some(read_cutover(r)?),
                other => {
                    return Err(DecodeError::InvalidBinary {
                        offset: r.pos.saturating_sub(1),
                        message: format!("invalid cutover Option tag {other}"),
                    });
                }
            };
            let payload = r.read_opt_str()?;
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
            for _ in 0..n_count {
                let id = r.read_str()?;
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
                nodes.push(EgoNode {
                    id,
                    hop,
                    role,
                    durability,
                    confidence,
                });
            }
            let e_count = r.read_bounded_len("ego.edges", MAX_EGO_EDGES)?;
            let mut edges = Vec::with_capacity(e_count);
            for _ in 0..e_count {
                let from = r.read_str()?;
                let to = r.read_str()?;
                let kind = r.read_str()?;
                let off = r.pos;
                let provenance = provenance_from_u8(r.read_u8()?, off)?;
                let role = decode_opt_u8(r, cpg_role_from_u8)?;
                let t_count = r.read_bounded_len("ego.edge.taint", MAX_TAINT_LABELS)?;
                let mut taint = Vec::with_capacity(t_count);
                for _ in 0..t_count {
                    taint.push(r.read_str()?);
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
            let c_count = r.read_bounded_len("ego.attention", MAX_ATTENTION_CUES)?;
            let mut next_hops = Vec::with_capacity(c_count);
            for _ in 0..c_count {
                let target = r.read_str()?;
                let priority = r.read_u8()?;
                let cue_code = r.read_str()?;
                next_hops.push(AttentionCue {
                    target,
                    priority,
                    cue_code,
                });
            }
            Ok(FrameBody::EgoMap(EgoMap {
                focus,
                max_hops,
                nodes,
                edges,
                next_hops,
            }))
        }
        7 => {
            let slice_id = r.read_str()?;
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
            for _ in 0..e_count {
                let repo = r.read_str()?;
                let pkg = r.read_str()?;
                let path = r.read_str()?;
                let sym = r.read_str()?;
                let kind = r.read_str()?;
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
            let retryable = r.read_bool()?;
            Ok(FrameBody::Error(SymbolicError {
                illocution,
                code,
                subject,
                retryable,
            }))
        }
        other => Err(DecodeError::InvalidBinary {
            offset: tag_off,
            message: format!("unknown FrameBody tag {other}"),
        }),
    }
}

fn write_marker(w: &mut Writer, m: &Marker) -> Result<(), EncodeError> {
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
    }
    Ok(())
}

fn read_marker(r: &mut Reader<'_>) -> Result<Marker, DecodeError> {
    let off = r.pos;
    match r.read_u8()? {
        1 => Ok(Marker::None {
            scope: r.read_str()?,
            direction: decode_opt_u8(r, direction_from_u8)?,
            kind: r.read_opt_str()?,
        }),
        2 => Ok(Marker::Unknown {
            scope: r.read_str()?,
            direction: decode_opt_u8(r, direction_from_u8)?,
            kind: r.read_opt_str()?,
        }),
        3 => Ok(Marker::Unsearched {
            scope: r.read_str()?,
            direction: decode_opt_u8(r, direction_from_u8)?,
            kind: r.read_opt_str()?,
        }),
        4 => Ok(Marker::Quarantined {
            sym: r.read_str()?,
            sig_hash: r.read_opt_str()?,
            body_hash: r.read_opt_str()?,
        }),
        5 => Ok(Marker::Stale {
            sym: r.read_str()?,
            reason: r.read_opt_str()?,
        }),
        6 => Ok(Marker::Suspended {
            sym: r.read_str()?,
            reason: r.read_opt_str()?,
        }),
        other => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown Marker tag {other}"),
        }),
    }
}
