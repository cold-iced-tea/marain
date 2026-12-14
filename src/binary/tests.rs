use super::*;
use crate::codec::canonical_text_frame_bytes;
use crate::limits::{MAX_FRAME_BYTES, MAX_STRING_BYTES};
use crate::model::{Frame, FrameBody, Header, Illocution, Marker, SymbolRecord, SymbolicError};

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
