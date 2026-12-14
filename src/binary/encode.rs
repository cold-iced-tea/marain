//! Binary MRN3 frame encoder, byte-counting sink, and writer primitives.

use crate::codec::{canonical_text_frame_bytes, validate_frame};
use crate::error::EncodeError;
use crate::limits::{MAX_ASPECT_COMPACT_BYTES, MAX_FRAME_BYTES, MAX_STRING_BYTES};
use crate::model::{Frame, FrameBody, Header, Marker, MatchKind, StagedCutover};

use super::{
    BINARY_MAGIC, BINARY_VERSION, confidence_to_u8, cpg_role_to_u8, cutover_state_to_u8,
    direction_to_u8, durability_to_u8, edge_unit_to_u8, illocution_to_u8, provenance_to_u8,
    strain_trend_to_u8, tally_kind_to_u8, tremor_kind_to_u8,
};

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

fn encode_opt_u8<S: BinSink, T>(w: &mut Writer<S>, v: Option<T>, f: impl FnOnce(T) -> u8) {
    match v {
        None => w.push_u8(0),
        Some(x) => {
            w.push_u8(1);
            w.push_u8(f(x));
        }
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
