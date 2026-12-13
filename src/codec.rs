use std::fmt::Write;

use crate::atom::{
    decode_atom_prefix, decode_file_atom_prefix, decode_line_text, write_atom, write_file_atom,
    write_line_text,
};
use crate::error::{DecodeError, EncodeError};
use crate::model::{
    Direction, EdgeGroup, EdgeUnit, Frame, FrameBody, Header, LoopSignal, Marker, MatchKind,
    NavEdge, NavFrame, Provenance, SymbolRecord,
};

/// Validate and encode a [`Frame`] into its Marain v0.2.1 wire representation.
pub fn try_encode(frame: &Frame) -> Result<String, EncodeError> {
    validate_frame(frame)?;
    let mut out = String::new();
    encode_unchecked(&mut out, frame);
    Ok(out)
}

/// Encode a [`Frame`] into its Marain v0.2.1 wire representation.
///
/// For any valid frame, `decode(&encode(&frame)) == Ok(frame)`. If an
/// [`EdgeGroup`] has inconsistent counts (`total_peers < entries.len()`,
/// `total_units < displayed_units`, or `edge.count == 0`), this function clamps
/// them to consistent lower bounds so encoding never panics; use [`try_encode`]
/// if you want strict validation errors.
pub fn encode(frame: &Frame) -> String {
    let mut out = String::new();
    encode_unchecked(&mut out, frame);
    out
}

fn validate_frame(frame: &Frame) -> Result<(), EncodeError> {
    if let FrameBody::Navigation(nav) = &frame.body {
        for group in &nav.groups {
            for edge in &group.entries {
                if edge.count == 0 {
                    return Err(EncodeError::ZeroMultiplicity {
                        target: edge.target.clone(),
                    });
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
            } else if group.total_units < displayed_units {
                return Err(EncodeError::InconsistentTruncation {
                    message: format!(
                        "total_units ({}) < displayed_units ({displayed_units})",
                        group.total_units
                    ),
                });
            }
        }
    }
    Ok(())
}

fn encode_unchecked(out: &mut String, frame: &Frame) {
    encode_header(out, &frame.header);
    match &frame.body {
        FrameBody::Empty => {}
        FrameBody::Symbols(symbols) => {
            for sym in symbols {
                out.push('\n');
                encode_symbol(out, sym);
            }
        }
        FrameBody::Navigation(nav) => {
            out.push('\n');
            encode_navigation(out, nav);
        }
        FrameBody::NotFound {
            do_not_infer,
            query,
        } => {
            let _ = write!(out, "\n@not_found do_not_infer={do_not_infer} query=");
            write_atom(out, query);
        }
    }
    for marker in &frame.markers {
        out.push('\n');
        encode_marker(out, marker);
    }
}

fn encode_header(out: &mut String, h: &Header) {
    out.push_str("@ok");
    if let Some(ver) = &h.version {
        out.push('/');
        write_atom(out, ver);
    }
    out.push_str(" task=");
    write_atom(out, &h.task);
    let _ = write!(out, " updated={} inv=[", h.updated);
    for (i, claim) in h.inv.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_atom(out, claim);
    }
    out.push_str("] quarantined=");
    match h.quarantined {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push('?'),
    }
    out.push_str(" loop=");
    write_atom(out, &h.loop_signal.action);
    let _ = write!(out, "({})", h.loop_signal.hit_count);
}

fn encode_symbol(out: &mut String, s: &SymbolRecord) {
    if s.is_primary {
        out.push_str("@sym ");
    }
    write_file_atom(out, &s.file);
    if let Some(sym) = &s.symbol {
        out.push(':');
        write_atom(out, sym);
    }
    out.push_str(" [");
    write_atom(out, &s.kind);
    let _ = write!(out, " L{}-{}]", s.start_line, s.end_line);
    if let Some(sig) = &s.sig_hash {
        out.push_str(" sig=");
        write_atom(out, sig);
    }
    if let Some(body) = &s.body_hash {
        out.push_str(" body=");
        write_atom(out, body);
    }
    if let Some(doc) = &s.doc_hash {
        out.push_str(" doc=");
        write_atom(out, doc);
    }
    if let Some(mk) = &s.match_kind {
        out.push_str(" match=");
        write_atom(out, mk.as_str());
    }
    if s.quarantined {
        out.push_str(" quarantined=true");
    }
    if let Some(sig_text) = &s.signature {
        out.push_str(" :: ");
        write_line_text(out, sig_text);
    }
    if !s.imports.is_empty() {
        let _ = write!(out, "\n@imports {}", s.imports.len());
        for imp in &s.imports {
            out.push_str("\n  ");
            write_line_text(out, imp);
        }
    }
    if let Some(src) = &s.body_preview {
        let _ = write!(out, "\n@src {}\n", src.len());
        out.push_str(src);
    }
}

/// Split `target` at its first single `:` (not part of `::`) into `(file, member)`.
fn split_file_scope(target: &str) -> Option<(&str, &str)> {
    let bytes = target.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            let prev_colon = i > 0 && bytes[i - 1] == b':';
            let next_colon = i + 1 < bytes.len() && bytes[i + 1] == b':';
            if !prev_colon && !next_colon {
                let file = &target[..i];
                let member = &target[i + 1..];
                if !file.is_empty() && !member.is_empty() {
                    return Some((file, member));
                }
                return None;
            }
        }
        i += 1;
    }
    None
}

fn encode_navigation(out: &mut String, nav: &NavFrame) {
    out.push_str("@ ");
    write_atom(out, &nav.root);
    for group in &nav.groups {
        out.push('\n');
        encode_edge_group(out, group);
    }
}

fn encode_edge_group(out: &mut String, group: &EdgeGroup) {
    let displayed_peers = group.entries.len();
    let total_peers = group.total_peers.max(displayed_peers);
    let omitted = total_peers - displayed_peers;
    let displayed_units = group
        .entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(u64::from(e.count.max(1))));
    let total_units = if omitted == 0 {
        displayed_units
    } else {
        group.total_units.max(displayed_units)
    };

    out.push_str("  ");
    out.push_str(group.provenance.as_str());
    out.push(' ');
    out.push_str(group.direction.arrow());
    out.push(' ');
    write_atom(out, &group.kind);
    out.push(' ');

    if omitted == 0 {
        let _ = write!(out, "{total_peers} {}={total_units}", group.unit.as_str());
    } else {
        let _ = write!(
            out,
            "total={total_peers} displayed={displayed_peers} omitted={omitted} {}={total_units}/{displayed_units}",
            group.unit.as_str()
        );
    }

    // Group contiguous runs sharing the same file prefix when run length >= 2.
    let mut i = 0;
    while i < group.entries.len() {
        if let Some((file, _)) = split_file_scope(&group.entries[i].target) {
            let mut j = i + 1;
            while j < group.entries.len() {
                if split_file_scope(&group.entries[j].target).map(|(f, _)| f) == Some(file) {
                    j += 1;
                } else {
                    break;
                }
            }
            if j - i >= 2 {
                out.push_str("\n    ");
                write_atom(out, file);
                for edge in &group.entries[i..j] {
                    let (_, member) = split_file_scope(&edge.target).unwrap();
                    out.push_str("\n      ");
                    write_atom(out, member);
                    let cnt = edge.count.max(1);
                    if cnt > 1 {
                        let _ = write!(out, " x{cnt}");
                    }
                }
                i = j;
                continue;
            }
        }
        let edge = &group.entries[i];
        out.push_str("\n    ");
        write_atom(out, &edge.target);
        let cnt = edge.count.max(1);
        if cnt > 1 {
            let _ = write!(out, " x{cnt}");
        }
        i += 1;
    }
}

fn encode_marker(out: &mut String, marker: &Marker) {
    match marker {
        Marker::None {
            scope,
            direction,
            kind,
        } => {
            out.push_str("@none scope=");
            encode_scoped_tail(out, scope, *direction, kind.as_deref());
        }
        Marker::Unknown {
            scope,
            direction,
            kind,
        } => {
            out.push_str("@unknown scope=");
            encode_scoped_tail(out, scope, *direction, kind.as_deref());
        }
        Marker::Unsearched {
            scope,
            direction,
            kind,
        } => {
            out.push_str("@unsearched scope=");
            encode_scoped_tail(out, scope, *direction, kind.as_deref());
        }
        Marker::Quarantined {
            sym,
            sig_hash,
            body_hash,
        } => {
            out.push_str("@quarantined sym=");
            write_atom(out, sym);
            if let Some(sig) = sig_hash {
                out.push_str(" sig=");
                write_atom(out, sig);
            }
            if let Some(body) = body_hash {
                out.push_str(" body=");
                write_atom(out, body);
            }
        }
        Marker::Stale { sym, reason } => {
            out.push_str("!stale sym=");
            write_atom(out, sym);
            if let Some(r) = reason {
                out.push_str(" reason=");
                write_atom(out, r);
            }
        }
        Marker::Suspended { sym, reason } => {
            out.push_str("!suspended sym=");
            write_atom(out, sym);
            if let Some(r) = reason {
                out.push_str(" reason=");
                write_atom(out, r);
            }
        }
    }
}

fn encode_scoped_tail(
    out: &mut String,
    scope: &str,
    direction: Option<Direction>,
    kind: Option<&str>,
) {
    write_atom(out, scope);
    if let Some(dir) = direction {
        out.push_str(" dir=");
        out.push_str(dir.word());
    }
    if let Some(k) = kind {
        out.push_str(" kind=");
        write_atom(out, k);
    }
}

// ============================================================================
// Decoder
// ============================================================================

struct Cursor<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> Cursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            line: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek_line(&self) -> Option<&'a str> {
        if self.is_eof() {
            return None;
        }
        let rest = &self.src[self.pos..];
        match rest.find('\n') {
            Some(idx) => Some(&rest[..idx]),
            None => Some(rest),
        }
    }

    fn next_line(&mut self) -> Option<(usize, &'a str)> {
        if self.is_eof() {
            return None;
        }
        self.line += 1;
        let rest = &self.src[self.pos..];
        match rest.find('\n') {
            Some(idx) => {
                let s = &rest[..idx];
                self.pos += idx + 1;
                Some((self.line, s))
            }
            None => {
                self.pos = self.src.len();
                Some((self.line, rest))
            }
        }
    }

    fn take_verbatim_bytes(
        &mut self,
        len: usize,
        header_line: usize,
    ) -> Result<String, DecodeError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(DecodeError::InvalidSourceSpan {
                line: header_line,
                expected_bytes: len,
            })?;
        if end > self.src.len() || !self.src.is_char_boundary(end) {
            return Err(DecodeError::InvalidSourceSpan {
                line: header_line,
                expected_bytes: len,
            });
        }
        let slice = &self.src[self.pos..end];
        self.line += slice.bytes().filter(|&b| b == b'\n').count();
        self.pos = end;
        if !self.is_eof() {
            if self.src.as_bytes()[self.pos] == b'\n' {
                self.pos += 1;
                self.line += 1;
            } else {
                return Err(DecodeError::Syntax {
                    line: self.line + 1,
                    message: "expected newline after @src payload".to_owned(),
                });
            }
        }
        Ok(slice.to_owned())
    }
}

/// Decode a Marain v0.2.1 wire string back into a [`Frame`].
pub fn decode(input: &str) -> Result<Frame, DecodeError> {
    let mut cur = Cursor::new(input);
    let Some((line_no, header_line)) = cur.next_line() else {
        return Err(DecodeError::UnexpectedEof {
            context: "reading header",
        });
    };
    let header = parse_header(header_line, line_no)?;

    let body = if let Some(first) = cur.peek_line() {
        if is_marker_line(first) {
            FrameBody::Empty
        } else if first.starts_with("@not_found ") {
            let (ln, line) = cur.next_line().unwrap();
            parse_not_found(line, ln)?
        } else if first.starts_with("@ ") {
            FrameBody::Navigation(parse_navigation(&mut cur)?)
        } else {
            let mut symbols = Vec::new();
            while let Some(next) = cur.peek_line() {
                if is_marker_line(next) {
                    break;
                }
                symbols.push(parse_symbol(&mut cur)?);
            }
            FrameBody::Symbols(symbols)
        }
    } else {
        FrameBody::Empty
    };

    let mut markers = Vec::new();
    while let Some((ln, line)) = cur.next_line() {
        markers.push(parse_marker(line, ln)?);
    }

    Ok(Frame {
        header,
        body,
        markers,
    })
}

fn is_marker_line(line: &str) -> bool {
    line.starts_with("@none ")
        || line.starts_with("@unknown ")
        || line.starts_with("@unsearched ")
        || line.starts_with("@quarantined ")
        || line.starts_with("!stale ")
        || line.starts_with("!suspended ")
}

fn expect_prefix<'a>(input: &'a str, prefix: &str, line: usize) -> Result<&'a str, DecodeError> {
    input
        .strip_prefix(prefix)
        .ok_or_else(|| DecodeError::Syntax {
            line,
            message: format!("expected `{prefix}`"),
        })
}

fn parse_u64_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(u64, &'a str), DecodeError> {
    let end = input.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        return Err(DecodeError::InvalidNumber { line, field });
    }
    let val = input[..end]
        .parse::<u64>()
        .map_err(|_| DecodeError::InvalidNumber { line, field })?;
    Ok((val, &input[end..]))
}

fn parse_usize_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(usize, &'a str), DecodeError> {
    let (v, rest) = parse_u64_prefix(input, field, line)?;
    let val = usize::try_from(v).map_err(|_| DecodeError::InvalidNumber { line, field })?;
    Ok((val, rest))
}

fn parse_u32_prefix<'a>(
    input: &'a str,
    field: &'static str,
    line: usize,
) -> Result<(u32, &'a str), DecodeError> {
    let (v, rest) = parse_u64_prefix(input, field, line)?;
    let val = u32::try_from(v).map_err(|_| DecodeError::InvalidNumber { line, field })?;
    Ok((val, rest))
}

fn parse_header(line: &str, line_no: usize) -> Result<Header, DecodeError> {
    let rest = expect_prefix(line, "@ok", line_no)?;
    let (version, rest) = if let Some(after_slash) = rest.strip_prefix('/') {
        let (v, r) = decode_atom_prefix(after_slash, line_no)?;
        (Some(v), r)
    } else {
        (None, rest)
    };
    let rest = expect_prefix(rest, " task=", line_no)?;
    let (task, rest) = decode_atom_prefix(rest, line_no)?;
    let rest = expect_prefix(rest, " updated=", line_no)?;
    let (updated, rest) = parse_u64_prefix(rest, "updated", line_no)?;
    let mut rest = expect_prefix(rest, " inv=[", line_no)?;
    let mut inv = Vec::new();
    if let Some(after_close) = rest.strip_prefix(']') {
        rest = after_close;
    } else {
        loop {
            let (claim, r) = decode_atom_prefix(rest, line_no)?;
            inv.push(claim);
            if let Some(after_comma) = r.strip_prefix(',') {
                rest = after_comma;
            } else if let Some(after_close) = r.strip_prefix(']') {
                rest = after_close;
                break;
            } else {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "expected `,` or `]` in inv list".to_owned(),
                });
            }
        }
    }
    let (quarantined, rest) = if let Some(after_q_key) = rest.strip_prefix(" quarantined=") {
        if let Some(after_q) = after_q_key.strip_prefix('?') {
            (None, after_q)
        } else {
            let (n, r) = parse_u64_prefix(after_q_key, "quarantined", line_no)?;
            (Some(n), r)
        }
    } else {
        (None, rest)
    };
    let rest = expect_prefix(rest, " loop=", line_no)?;
    let (action, rest) = decode_atom_prefix(rest, line_no)?;
    let rest = expect_prefix(rest, "(", line_no)?;
    let (hit_count, rest) = parse_u64_prefix(rest, "loop.hit_count", line_no)?;
    let rest = expect_prefix(rest, ")", line_no)?;
    if !rest.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in header: `{rest}`"),
        });
    }
    Ok(Header {
        version,
        task,
        updated,
        inv,
        quarantined,
        loop_signal: LoopSignal { action, hit_count },
    })
}

fn parse_not_found(line: &str, line_no: usize) -> Result<FrameBody, DecodeError> {
    let rest = expect_prefix(line, "@not_found do_not_infer=", line_no)?;
    let (do_not_infer, rest) = if let Some(r) = rest.strip_prefix("true") {
        (true, r)
    } else if let Some(r) = rest.strip_prefix("false") {
        (false, r)
    } else {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: "expected `true` or `false` for do_not_infer".to_owned(),
        });
    };
    let rest = expect_prefix(rest, " query=", line_no)?;
    let (query, rest) = decode_atom_prefix(rest, line_no)?;
    if !rest.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in @not_found: `{rest}`"),
        });
    }
    Ok(FrameBody::NotFound {
        do_not_infer,
        query,
    })
}

fn parse_symbol(cur: &mut Cursor<'_>) -> Result<SymbolRecord, DecodeError> {
    let Some((line_no, line)) = cur.next_line() else {
        return Err(DecodeError::UnexpectedEof {
            context: "reading symbol record",
        });
    };
    let (is_primary, rest) = if let Some(r) = line.strip_prefix("@sym ") {
        (true, r)
    } else {
        (false, line)
    };
    let (file, rest) = decode_file_atom_prefix(rest, line_no)?;
    let (symbol, rest) = if let Some(after_colon) = rest.strip_prefix(':') {
        let (sym, r) = decode_atom_prefix(after_colon, line_no)?;
        (Some(sym), r)
    } else {
        (None, rest)
    };
    let rest = expect_prefix(rest, " [", line_no)?;
    let (kind, rest) = decode_atom_prefix(rest, line_no)?;
    let rest = expect_prefix(rest, " L", line_no)?;
    let (start_line, rest) = parse_u32_prefix(rest, "start_line", line_no)?;
    let rest = expect_prefix(rest, "-", line_no)?;
    let (end_line, rest) = parse_u32_prefix(rest, "end_line", line_no)?;
    let mut rest = expect_prefix(rest, "]", line_no)?;

    let mut sig_hash = None;
    let mut body_hash = None;
    let mut doc_hash = None;
    let mut match_kind = None;
    let mut quarantined = false;
    let mut signature = None;

    while !rest.is_empty() {
        if let Some(sig_text) = rest.strip_prefix(" :: ") {
            signature = Some(decode_line_text(sig_text, line_no)?);
            break;
        }
        let after_space = expect_prefix(rest, " ", line_no)?;
        if let Some(v) = after_space.strip_prefix("sig=") {
            let (atom, r) = decode_atom_prefix(v, line_no)?;
            sig_hash = Some(atom);
            rest = r;
        } else if let Some(v) = after_space.strip_prefix("body=") {
            let (atom, r) = decode_atom_prefix(v, line_no)?;
            body_hash = Some(atom);
            rest = r;
        } else if let Some(v) = after_space.strip_prefix("doc=") {
            let (atom, r) = decode_atom_prefix(v, line_no)?;
            doc_hash = Some(atom);
            rest = r;
        } else if let Some(v) = after_space.strip_prefix("match=") {
            let (atom, r) = decode_atom_prefix(v, line_no)?;
            match_kind = Some(MatchKind::from_atom(atom));
            rest = r;
        } else if let Some(v) = after_space.strip_prefix("quarantined=") {
            if let Some(r) = v.strip_prefix("true") {
                quarantined = true;
                rest = r;
            } else if let Some(r) = v.strip_prefix("false") {
                quarantined = false;
                rest = r;
            } else {
                return Err(DecodeError::Syntax {
                    line: line_no,
                    message: "expected `true` or `false` for symbol quarantined attribute"
                        .to_owned(),
                });
            }
        } else {
            return Err(DecodeError::Syntax {
                line: line_no,
                message: format!("unexpected attribute in symbol record: `{after_space}`"),
            });
        }
    }

    let mut imports = Vec::new();
    if let Some(next) = cur.peek_line()
        && next.starts_with("@imports ")
    {
        let (imp_line_no, imp_hdr) = cur.next_line().unwrap();
        let count_str = expect_prefix(imp_hdr, "@imports ", imp_line_no)?;
        let (count, trailing) = parse_usize_prefix(count_str, "imports.count", imp_line_no)?;
        if !trailing.is_empty() {
            return Err(DecodeError::Syntax {
                line: imp_line_no,
                message: format!("unexpected trailing text in @imports: `{trailing}`"),
            });
        }
        for _ in 0..count {
            let Some((ln, imp_line)) = cur.next_line() else {
                return Err(DecodeError::UnexpectedEof {
                    context: "reading @imports entries",
                });
            };
            let body = expect_prefix(imp_line, "  ", ln)?;
            imports.push(decode_line_text(body, ln)?);
        }
    }

    let mut body_preview = None;
    if let Some(next) = cur.peek_line()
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
        body_preview = Some(cur.take_verbatim_bytes(byte_len, src_line_no)?);
    }

    Ok(SymbolRecord {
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
        signature,
        imports,
        body_preview,
    })
}

fn parse_navigation(cur: &mut Cursor<'_>) -> Result<NavFrame, DecodeError> {
    let Some((line_no, root_line)) = cur.next_line() else {
        return Err(DecodeError::UnexpectedEof {
            context: "reading navigation root",
        });
    };
    let rest = expect_prefix(root_line, "@ ", line_no)?;
    let (root, trailing) = decode_atom_prefix(rest, line_no)?;
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in navigation root: `{trailing}`"),
        });
    }

    let mut groups = Vec::new();
    while let Some(next) = cur.peek_line() {
        if is_marker_line(next) {
            break;
        }
        if !next.starts_with("  ") || next.starts_with("    ") {
            let (ln, bad) = cur.next_line().unwrap();
            return Err(DecodeError::Syntax {
                line: ln,
                message: format!("expected 2-space indented edge group header, got `{bad}`"),
            });
        }
        groups.push(parse_edge_group(cur)?);
    }

    Ok(NavFrame { root, groups })
}

fn parse_edge_group(cur: &mut Cursor<'_>) -> Result<EdgeGroup, DecodeError> {
    let (hdr_line_no, hdr) = cur.next_line().unwrap();
    let rest = expect_prefix(hdr, "  ", hdr_line_no)?;
    let mut parts = rest.splitn(2, ' ');
    let prov_tok = parts.next().unwrap_or("");
    let rest = parts.next().ok_or_else(|| DecodeError::Syntax {
        line: hdr_line_no,
        message: "missing direction in edge group header".to_owned(),
    })?;
    let provenance = Provenance::parse(prov_tok).ok_or_else(|| DecodeError::Syntax {
        line: hdr_line_no,
        message: format!("unknown provenance `{prov_tok}`"),
    })?;

    let mut parts = rest.splitn(2, ' ');
    let dir_tok = parts.next().unwrap_or("");
    let rest = parts.next().ok_or_else(|| DecodeError::Syntax {
        line: hdr_line_no,
        message: "missing kind in edge group header".to_owned(),
    })?;
    let direction = Direction::parse_arrow(dir_tok).ok_or_else(|| DecodeError::Syntax {
        line: hdr_line_no,
        message: format!("unknown direction `{dir_tok}`"),
    })?;

    let (kind, rest) = decode_atom_prefix(rest, hdr_line_no)?;
    let rest = expect_prefix(rest, " ", hdr_line_no)?;

    let (total_peers, expected_displayed, expected_omitted, unit, total_units, expected_disp_units) =
        if let Some(after_total) = rest.strip_prefix("total=") {
            let (total_peers, r) = parse_usize_prefix(after_total, "total", hdr_line_no)?;
            let r = expect_prefix(r, " displayed=", hdr_line_no)?;
            let (displayed, r) = parse_usize_prefix(r, "displayed", hdr_line_no)?;
            let r = expect_prefix(r, " omitted=", hdr_line_no)?;
            let (omitted, r) = parse_usize_prefix(r, "omitted", hdr_line_no)?;
            let r = expect_prefix(r, " ", hdr_line_no)?;
            let (unit_str, r) = parse_unit_name(r, hdr_line_no)?;
            let unit = EdgeUnit::parse(unit_str).ok_or_else(|| DecodeError::Syntax {
                line: hdr_line_no,
                message: format!("unknown edge unit `{unit_str}`"),
            })?;
            let r = expect_prefix(r, "=", hdr_line_no)?;
            let (total_u, r) = parse_u64_prefix(r, "total_units", hdr_line_no)?;
            let r = expect_prefix(r, "/", hdr_line_no)?;
            let (disp_u, r) = parse_u64_prefix(r, "displayed_units", hdr_line_no)?;
            if !r.is_empty() {
                return Err(DecodeError::Syntax {
                    line: hdr_line_no,
                    message: format!("unexpected trailing text in edge group header: `{r}`"),
                });
            }
            if total_peers < displayed || total_peers - displayed != omitted {
                return Err(DecodeError::InconsistentTruncation {
                    line: hdr_line_no,
                    message: format!(
                        "total={total_peers}, displayed={displayed}, omitted={omitted}"
                    ),
                });
            }
            if total_u < disp_u {
                return Err(DecodeError::InconsistentTruncation {
                    line: hdr_line_no,
                    message: format!("total_units={total_u} < displayed_units={disp_u}"),
                });
            }
            (total_peers, displayed, omitted, unit, total_u, disp_u)
        } else {
            let (total_peers, r) = parse_usize_prefix(rest, "peers", hdr_line_no)?;
            let r = expect_prefix(r, " ", hdr_line_no)?;
            let (unit_str, r) = parse_unit_name(r, hdr_line_no)?;
            let unit = EdgeUnit::parse(unit_str).ok_or_else(|| DecodeError::Syntax {
                line: hdr_line_no,
                message: format!("unknown edge unit `{unit_str}`"),
            })?;
            let r = expect_prefix(r, "=", hdr_line_no)?;
            let (total_u, r) = parse_u64_prefix(r, "total_units", hdr_line_no)?;
            if !r.is_empty() {
                return Err(DecodeError::Syntax {
                    line: hdr_line_no,
                    message: format!("unexpected trailing text in edge group header: `{r}`"),
                });
            }
            (total_peers, total_peers, 0, unit, total_u, total_u)
        };

    // Parse 4-space and 6-space leaf/scope lines belonging to this group.
    let mut entries = Vec::new();
    let mut current_parent: Option<String> = None;

    while let Some(next) = cur.peek_line() {
        if next.starts_with("      ") {
            let (ln, line) = cur.next_line().unwrap();
            let Some(parent) = &current_parent else {
                return Err(DecodeError::Syntax {
                    line: ln,
                    message: "6-space indented leaf without preceding 4-space file scope"
                        .to_owned(),
                });
            };
            let (member, count) = parse_leaf(&line[6..], ln)?;
            entries.push(NavEdge {
                target: format!("{parent}:{member}"),
                count,
            });
        } else if next.starts_with("    ") {
            let (ln, line) = cur.next_line().unwrap();
            let has_children = cur.peek_line().is_some_and(|l| l.starts_with("      "));
            if has_children {
                let (parent, trailing) = decode_atom_prefix(&line[4..], ln)?;
                if !trailing.is_empty() {
                    return Err(DecodeError::Syntax {
                        line: ln,
                        message: format!(
                            "unexpected trailing text on file scope line: `{trailing}`"
                        ),
                    });
                }
                current_parent = Some(parent);
            } else {
                current_parent = None;
                let (target, count) = parse_leaf(&line[4..], ln)?;
                entries.push(NavEdge { target, count });
            }
        } else {
            break;
        }
    }

    if entries.len() != expected_displayed {
        return Err(DecodeError::InconsistentTruncation {
            line: hdr_line_no,
            message: format!(
                "header declared displayed={expected_displayed} (omitted={expected_omitted}) but {} entries were present",
                entries.len()
            ),
        });
    }
    let actual_disp_units = entries
        .iter()
        .try_fold(0u64, |acc, e| acc.checked_add(u64::from(e.count)))
        .ok_or_else(|| DecodeError::InconsistentTruncation {
            line: hdr_line_no,
            message: "displayed_units overflowed u64".to_owned(),
        })?;
    if actual_disp_units != expected_disp_units {
        return Err(DecodeError::InconsistentTruncation {
            line: hdr_line_no,
            message: format!(
                "header declared displayed_units={expected_disp_units} but entries sum to {actual_disp_units}"
            ),
        });
    }

    Ok(EdgeGroup {
        provenance,
        direction,
        kind,
        unit,
        total_peers,
        total_units,
        entries,
    })
}

fn parse_unit_name(input: &str, line: usize) -> Result<(&str, &str), DecodeError> {
    let end = input.bytes().take_while(u8::is_ascii_alphabetic).count();
    if end == 0 {
        return Err(DecodeError::Syntax {
            line,
            message: "expected edge unit name".to_owned(),
        });
    }
    Ok((&input[..end], &input[end..]))
}

fn parse_leaf(input: &str, line: usize) -> Result<(String, u32), DecodeError> {
    let (name, rest) = decode_atom_prefix(input, line)?;
    if rest.is_empty() {
        Ok((name, 1))
    } else if let Some(after_x) = rest.strip_prefix(" x") {
        let (count, trailing) = parse_u32_prefix(after_x, "multiplicity", line)?;
        if !trailing.is_empty() {
            return Err(DecodeError::Syntax {
                line,
                message: format!("unexpected trailing text after multiplicity: `{trailing}`"),
            });
        }
        if count < 2 {
            return Err(DecodeError::Syntax {
                line,
                message: format!("explicit multiplicity x{count} must be >= 2"),
            });
        }
        Ok((name, count))
    } else {
        Err(DecodeError::Syntax {
            line,
            message: format!("unexpected trailing text on leaf line: `{rest}`"),
        })
    }
}

fn parse_marker(line: &str, line_no: usize) -> Result<Marker, DecodeError> {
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
        let mut sig_hash = None;
        let mut body_hash = None;
        while !rest.is_empty() {
            let after_sp = expect_prefix(rest, " ", line_no)?;
            if let Some(v) = after_sp.strip_prefix("sig=") {
                let (a, r) = decode_atom_prefix(v, line_no)?;
                sig_hash = Some(a);
                rest = r;
            } else if let Some(v) = after_sp.strip_prefix("body=") {
                let (a, r) = decode_atom_prefix(v, line_no)?;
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
    } else {
        Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unknown marker or unexpected trailing line: `{line}`"),
        })
    }
}

fn parse_scoped_marker(
    input: &str,
    line_no: usize,
) -> Result<(String, Option<Direction>, Option<String>), DecodeError> {
    let rest = expect_prefix(input, "scope=", line_no)?;
    let (scope, mut rest) = decode_atom_prefix(rest, line_no)?;
    let mut direction = None;
    let mut kind = None;
    while !rest.is_empty() {
        let after_sp = expect_prefix(rest, " ", line_no)?;
        if let Some(v) = after_sp.strip_prefix("dir=") {
            let (a, r) = decode_atom_prefix(v, line_no)?;
            direction = Some(
                Direction::parse_word(&a).ok_or_else(|| DecodeError::Syntax {
                    line: line_no,
                    message: format!("unknown direction `{a}` (expected `in` or `out`)"),
                })?,
            );
            rest = r;
        } else if let Some(v) = after_sp.strip_prefix("kind=") {
            let (a, r) = decode_atom_prefix(v, line_no)?;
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
    if rest.is_empty() {
        return Ok((sym, None));
    }
    let rest = expect_prefix(rest, " reason=", line_no)?;
    let (reason, trailing) = decode_atom_prefix(rest, line_no)?;
    if !trailing.is_empty() {
        return Err(DecodeError::Syntax {
            line: line_no,
            message: format!("unexpected trailing text in freeze marker: `{trailing}`"),
        });
    }
    Ok((sym, Some(reason)))
}
