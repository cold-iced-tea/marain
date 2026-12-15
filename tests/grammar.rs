use marain::{
    DecodeError, Direction, EdgeGroup, EdgeUnit, EncodeError, Frame, FrameBody, Header, LoopSignal,
    Marker, MatchKind, NavEdge, NavFrame, Provenance, SymbolRecord, decode, decode_atom, encode,
    encode_atom, try_encode,
};

#[test]
fn header_variants_and_unverified_quarantine() {
    let f = Frame {
        header: Header {
            version: Some("0.2.1".into()),
            task: "pair task".into(),
            updated: 3,
            inv: vec!["c1".into(), "c,2".into(), "c[3]".into()],
            quarantined: None,
            loop_signal: LoopSignal::new("warn", 2),
            illocution: None,
            durability: None,
            wager: None,
        },
        body: FrameBody::Empty,
        markers: vec![],
    };
    let wire = encode(&f);
    assert_eq!(
        wire,
        r#"@ok/0.2.1 task="pair task" updated=3 inv=[c1,"c,2","c[3]"] quarantined=? loop=warn(2)"#
    );
    assert_eq!(decode(&wire).unwrap(), f);

    // Versionless header with verified 0 quarantine
    let f2 = Frame {
        header: Header {
            version: None,
            task: "r7".into(),
            updated: 0,
            inv: vec![],
            quarantined: Some(0),
            loop_signal: LoopSignal::new("ok", 1),
            illocution: None,
            durability: None,
            wager: None,
        },
        body: FrameBody::Empty,
        markers: vec![],
    };
    let wire2 = encode(&f2);
    assert_eq!(
        wire2,
        "@ok task=r7 updated=0 inv=[] quarantined=0 loop=ok(1)"
    );
    assert_eq!(decode(&wire2).unwrap(), f2);

    // v0.1 / Leyline header without `quarantined=` decodes cleanly as None
    let v01_wire = "@ok task=r7 updated=1 inv=[c1] loop=warn(2)";
    let v01 = decode(v01_wire).unwrap();
    assert_eq!(v01.header.version, None);
    assert_eq!(v01.header.task, "r7");
    assert_eq!(v01.header.updated, 1);
    assert_eq!(v01.header.inv, vec!["c1".to_owned()]);
    assert_eq!(v01.header.quarantined, None);
    assert_eq!(v01.header.loop_signal, LoopSignal::new("warn", 2));
}

#[test]
fn atom_escaping_and_surrogate_pairs() {
    let cases = [
        ("", r#""""#),
        ("simple_id:foo::bar#2", "simple_id:foo::bar#2"),
        ("has space", r#""has space""#),
        ("a\"b\\c", r#""a\"b\\c""#),
        ("line1\nline2\r\t\0", r#""line1\nline2\r\t\u0000""#),
        ("sep\u{2028}para\u{2029}", r#""sep\u2028para\u2029""#),
        ("a,b[c](d)", r#""a,b[c](d)""#),
        ("ñ⚙🚲", "ñ⚙🚲"),
    ];
    for (raw, expected) in cases {
        let encoded = encode_atom(raw);
        assert_eq!(encoded, expected, "encoding {raw:?}");
        assert_eq!(decode_atom(&encoded).unwrap(), raw, "decoding {encoded}");
    }
    // JSON surrogate pair decoding for U+1F6B2 (🚲)
    assert_eq!(decode_atom(r#""\uD83D\uDEB2""#).unwrap(), "🚲");
}

#[test]
fn symbol_records_read_and_find_with_body_match_and_verbatim_src() {
    let mut header = Header::v03("r7");
    header.quarantined = Some(1);
    let f = Frame {
        header,
        body: FrameBody::Symbols(vec![
            SymbolRecord {
                is_primary: true,
                file: "src/auth.rs".into(),
                symbol: Some("Session::verify".into()),
                kind: "method".into(),
                start_line: 10,
                end_line: 24,
                sig_hash: Some("abcdef01".into()),
                body_hash: Some("12345678".into()),
                doc_hash: Some("feedface".into()),
                match_kind: Some(MatchKind::Body),
                quarantined: false,
                durability: None,
                confidence: None,
                signature: Some("pub fn verify(&self, tok: &str) -> bool".into()),
                imports: vec![
                    "use crate::crypto;".into(),
                    "\"quoted\" import\nwith newline".into(),
                ],
                body_preview: Some(
                    "pub fn verify(&self, tok: &str) -> bool {\n    // @sym fake\n    true\n}\n"
                        .into(),
                ),
            },
            SymbolRecord {
                is_primary: false,
                file: "src/a:b.rs".into(),
                symbol: Some("edge::case".into()),
                kind: "function".into(),
                start_line: 1,
                end_line: 3,
                sig_hash: Some("00112233".into()),
                body_hash: None,
                doc_hash: None,
                match_kind: Some(MatchKind::Signature),
                quarantined: true,
                durability: None,
                confidence: None,
                signature: Some("\"starts_with_quote\"".into()),
                imports: vec![],
                body_preview: Some(String::new()),
            },
            SymbolRecord::new("src/readme.md", None, "file", 1, 42),
        ]),
        markers: vec![],
    };

    let wire = try_encode(&f).unwrap();
    assert!(wire.contains("@sym src/auth.rs:Session::verify [method L10-24] sig=abcdef01 body=12345678 doc=feedface match=body :: pub fn verify(&self, tok: &str) -> bool"));
    assert!(wire.contains("\"src/a:b.rs\":edge::case [function L1-3] sig=00112233 match=sig quarantined=true :: \"\\\"starts_with_quote\\\"\""));
    assert!(wire.contains("\nsrc/readme.md [file L1-42]"));
    assert_eq!(decode(&wire).unwrap(), f);
}

#[test]
fn grouped_navigation_multiplicity_and_truncation() {
    let mut header = Header::v021("nav1");
    header.quarantined = Some(1);
    let f = Frame {
        header,
        body: FrameBody::Navigation(NavFrame {
            root: "src/auth.rs:verify".into(),
            groups: vec![
                EdgeGroup {
                    provenance: Provenance::StaticExact,
                    direction: Direction::In,
                    kind: "CALLS".into(),
                    unit: EdgeUnit::Sites,
                    total_peers: 39,
                    total_units: 45,
                    entries: vec![
                        NavEdge::new("src/api.rs:login", 2),
                        NavEdge::new("src/api.rs:refresh", 1),
                        NavEdge::new("extern::read", 3),
                        NavEdge::new("src/solo.rs:check", 1),
                    ],
                },
                EdgeGroup {
                    provenance: Provenance::Dynamic,
                    direction: Direction::Out,
                    kind: "CALLS".into(),
                    unit: EdgeUnit::RuntimeHits,
                    total_peers: 1,
                    total_units: 12,
                    entries: vec![NavEdge::new("src/crypto.rs:hmac", 12)],
                },
                EdgeGroup {
                    provenance: Provenance::StaticHeuristic,
                    direction: Direction::In,
                    kind: "COCOMMIT".into(),
                    unit: EdgeUnit::CoCommits,
                    total_peers: 1,
                    total_units: 5,
                    entries: vec![NavEdge::new("src/token.rs:parse", 5)],
                },
            ],
        }),
        markers: vec![
            Marker::Quarantined {
                sym: "src/broken.rs:bad".into(),
                sig_hash: Some("deadbeef".into()),
                body_hash: None,
            },
            Marker::None {
                scope: "tests".into(),
                direction: Some(Direction::In),
                kind: Some("TESTS".into()),
            },
            Marker::Unknown {
                scope: "dynamic_cov".into(),
                direction: None,
                kind: None,
            },
            Marker::Unsearched {
                scope: "vendor".into(),
                direction: Some(Direction::Out),
                kind: Some("IMPORTS".into()),
            },
            Marker::Stale {
                sym: "src/old.rs:f".into(),
                reason: Some("hash_mismatch".into()),
            },
            Marker::Suspended {
                sym: "src/editing.rs:g".into(),
                reason: Some("DIRTY_SUSPENDED".into()),
            },
        ],
    };

    let wire = try_encode(&f).unwrap();
    assert!(wire.contains("  = <- CALLS total=39 displayed=4 omitted=35 sites=45/7"));
    assert!(wire.contains("    src/api.rs\n      login x2\n      refresh"));
    assert!(wire.contains("    extern::read x3"));
    assert!(wire.contains("  + -> CALLS 1 hits=12"));
    assert!(wire.contains("  ~ <- COCOMMIT 1 cocommits=5"));
    assert!(wire.contains("!stale sym=src/old.rs:f reason=hash_mismatch"));
    assert!(wire.contains("!suspended sym=src/editing.rs:g reason=DIRTY_SUSPENDED"));
    assert_eq!(decode(&wire).unwrap(), f);
}

#[test]
fn not_found_body_and_trailing_quarantine() {
    let mut header = Header::v03("miss1");
    header.quarantined = Some(1);
    let f = Frame {
        header,
        body: FrameBody::NotFound {
            do_not_infer: true,
            query: "x\"\n@src".into(),
        },
        markers: vec![Marker::Quarantined {
            sym: "a.py:f".into(),
            sig_hash: None,
            body_hash: None,
        }],
    };
    let wire = encode(&f);
    assert!(wire.contains(r#"@not_found do_not_infer=true query="x\"\n@src""#));
    assert_eq!(decode(&wire).unwrap(), f);
}

#[test]
fn decode_error_paths() {
    // Empty input
    assert!(matches!(decode(""), Err(DecodeError::UnexpectedEof { .. })));

    // Missing header prefix
    assert!(matches!(
        decode("not_a_header"),
        Err(DecodeError::Syntax { line: 1, .. })
    ));

    // Inconsistent truncation: total=3 displayed=25 omitted=0
    let bad_trunc = "\
@ok/0.2.1 task=t updated=0 inv=[] quarantined=0 loop=ok(1)
@ a.rs:f
  = <- CALLS total=3 displayed=25 omitted=0 sites=25/25";
    assert!(matches!(
        decode(bad_trunc),
        Err(DecodeError::InconsistentTruncation { .. })
    ));

    // Displayed count mismatch with actual entries
    let bad_count = "\
@ok/0.2.1 task=t updated=0 inv=[] quarantined=0 loop=ok(1)
@ a.rs:f
  = <- CALLS 2 sites=2
    b.rs:g";
    assert!(matches!(
        decode(bad_count),
        Err(DecodeError::InconsistentTruncation { .. })
    ));

    // Multiplicity x1 is forbidden (unmarked means 1)
    let bad_mult = "\
@ok/0.2.1 task=t updated=0 inv=[] quarantined=0 loop=ok(1)
@ a.rs:f
  = <- CALLS 1 sites=1
    b.rs:g x1";
    assert!(matches!(decode(bad_mult), Err(DecodeError::Syntax { .. })));

    // @unknown without scope=
    let bad_unknown = "\
@ok/0.2.1 task=t updated=0 inv=[] quarantined=0 loop=ok(1)
@unknown dir=in";
    assert!(matches!(
        decode(bad_unknown),
        Err(DecodeError::Syntax { .. })
    ));

    // Truncated @src byte span
    let bad_src = "\
@ok/0.2.1 task=t updated=0 inv=[] quarantined=0 loop=ok(1)
a.rs:f [function L1-2]
@src 999
short";
    assert!(matches!(
        decode(bad_src),
        Err(DecodeError::InvalidSourceSpan { .. })
    ));

    // Invalid atom escapes
    assert!(matches!(
        decode_atom("\"unterminated"),
        Err(DecodeError::InvalidAtom { .. })
    ));
    assert!(matches!(
        decode_atom("\"\\q\""),
        Err(DecodeError::InvalidAtom { .. })
    ));
    assert!(matches!(
        decode_atom("\"\\uD800\""),
        Err(DecodeError::InvalidAtom { .. })
    ));
}

#[test]
fn try_encode_validation_errors() {
    let zero_mult = Frame {
        header: Header::v03("e1"),
        body: FrameBody::Navigation(NavFrame {
            root: "a.rs:f".into(),
            groups: vec![EdgeGroup {
                provenance: Provenance::StaticExact,
                direction: Direction::In,
                kind: "CALLS".into(),
                unit: EdgeUnit::Sites,
                total_peers: 1,
                total_units: 1,
                entries: vec![NavEdge::new("b.rs:g", 0)],
            }],
        }),
        markers: vec![],
    };
    assert!(matches!(
        try_encode(&zero_mult),
        Err(EncodeError::ZeroMultiplicity { .. })
    ));

    let bad_total = Frame {
        header: Header::v03("e2"),
        body: FrameBody::Navigation(NavFrame {
            root: "a.rs:f".into(),
            groups: vec![EdgeGroup {
                provenance: Provenance::StaticExact,
                direction: Direction::In,
                kind: "CALLS".into(),
                unit: EdgeUnit::Sites,
                total_peers: 1,
                total_units: 2,
                entries: vec![NavEdge::new("b.rs:g", 1), NavEdge::new("c.rs:h", 1)],
            }],
        }),
        markers: vec![],
    };
    assert!(matches!(
        try_encode(&bad_total),
        Err(EncodeError::InconsistentTruncation { .. })
    ));

    // Regression: uncapped group (omitted == 0) with total_units != displayed_units
    let uncapped_mismatch = Frame {
        header: Header::v021("e3"),
        body: FrameBody::Navigation(NavFrame {
            root: "a.rs:f".into(),
            groups: vec![EdgeGroup {
                provenance: Provenance::StaticExact,
                direction: Direction::In,
                kind: "CALLS".into(),
                unit: EdgeUnit::Sites,
                total_peers: 2,
                total_units: 5,
                entries: vec![NavEdge::new("b.rs:g", 2), NavEdge::new("c.rs:h", 1)],
            }],
        }),
        markers: vec![],
    };
    assert!(matches!(
        try_encode(&uncapped_mismatch),
        Err(EncodeError::InconsistentTruncation { .. })
    ));
    // Infallible encode clamps total_units to displayed_units (3) so decode always succeeds
    let clamped_wire = encode(&uncapped_mismatch);
    assert!(clamped_wire.contains("  = <- CALLS 2 sites=3"));
    let decoded = decode(&clamped_wire).unwrap();
    if let FrameBody::Navigation(nav) = decoded.body {
        assert_eq!(nav.groups[0].total_units, 3);
    } else {
        panic!("expected navigation body");
    }
}

#[test]
fn error_line_number_after_src_block() {
    // Line 1: header
    // Line 2: symbol
    // Line 3: @src 5
    // Line 4: hello
    // Line 5: @unknown dir=in   <-- missing scope=, error must report line 5
    let wire_single = "@ok/0.2.1 task=t updated=0 inv=[] quarantined=0 loop=ok(1)\n\
a.rs:f [function L1-1]\n\
@src 5\n\
hello\n\
@unknown dir=in";
    assert!(matches!(
        decode(wire_single),
        Err(DecodeError::Syntax { line: 5, .. })
    ));

    // Line 1: header
    // Line 2: symbol
    // Line 3: @src 11
    // Line 4: line1
    // Line 5: line2
    // Line 6: @unknown dir=in   <-- error must report line 6
    let wire_multi = "@ok/0.2.1 task=t updated=0 inv=[] quarantined=0 loop=ok(1)\n\
a.rs:f [function L1-2]\n\
@src 11\n\
line1\n\
line2\n\
@unknown dir=in";
    assert!(matches!(
        decode(wire_multi),
        Err(DecodeError::Syntax { line: 6, .. })
    ));
}
