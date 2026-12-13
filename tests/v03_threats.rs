use marain::{
    AttentionCue, BINARY_MAGIC, BINARY_VERSION, Confidence, CpgRole, CutoverState, DecodeError,
    Direction, Durability, EdgeGroup, EdgeUnit, EditFrame, EgoEdge, EgoMap, EgoNode, EncodeError,
    FederatedId, FederatedSlice, Frame, FrameBody, Header, Illocution, NavEdge, NavFrame,
    Provenance, ScryPrimitive, SliceEntry, StagedCutover, SymbolicError, decode, decode_binary,
    encode_binary, project_to_scry, try_encode,
};

#[test]
fn threat1_v021_backward_compat_and_v03_binary_parity() {
    // v0.2.1 wire frame decodes cleanly in v0.3 decoder
    let v021_wire = "\
@ok/0.2.1 task=legacy updated=2 inv=[c1] quarantined=1 loop=ok(3)
@ src/auth.rs:verify
  = <- CALLS 2 sites=3
    src/api.rs
      login x2
      refresh
!stale sym=src/auth.rs:verify reason=hash_mismatch";
    let decoded = decode(v021_wire).expect("v0.2.1 wire must decode cleanly");
    assert_eq!(decoded.header.version.as_deref(), Some("0.2.1"));
    assert_eq!(decoded.header.illocution, None);
    assert_eq!(decoded.header.durability, None);

    // Binary IPC parity on v0.3 EgoMap + CPG roles + current-attention
    let ego_frame = Frame {
        header: Header::new("ego-1")
            .with_illocution(Illocution::Assert)
            .with_durability(Durability::Durable),
        body: FrameBody::EgoMap(EgoMap {
            focus: "src/auth.rs:verify".into(),
            max_hops: 2,
            nodes: vec![
                EgoNode {
                    id: "src/auth.rs:verify".into(),
                    hop: 0,
                    role: Some(CpgRole::Guard),
                    durability: Some(Durability::Durable),
                    confidence: Some(Confidence::Exact),
                },
                EgoNode {
                    id: "src/db.rs:exec".into(),
                    hop: 1,
                    role: Some(CpgRole::Sink),
                    durability: Some(Durability::Normal),
                    confidence: Some(Confidence::Heuristic),
                },
            ],
            edges: vec![EgoEdge {
                from: "src/auth.rs:verify".into(),
                to: "src/db.rs:exec".into(),
                kind: "DATAFLOW".into(),
                provenance: Provenance::StaticExact,
                role: Some(CpgRole::Sink),
                taint: vec!["user_token".into(), "sql_param".into()],
            }],
            next_hops: vec![AttentionCue {
                target: "src/db.rs:exec".into(),
                priority: 1,
                cue_code: "TAINT_SINK".into(),
            }],
        }),
        markers: vec![],
    };

    let text = try_encode(&ego_frame).unwrap();
    assert!(text.starts_with("@ok/0.3 task=ego-1 "));
    assert!(text.contains(" act=ASSERT dur=durable\n@ego focus=src/auth.rs:verify hops=2"));
    assert!(text.contains("  current-attention src/db.rs:exec prio=1 code=TAINT_SINK"));
    assert_eq!(decode(&text).unwrap(), ego_frame);

    let bin = encode_binary(&ego_frame).unwrap();
    assert_eq!(decode_binary(&bin).unwrap(), ego_frame);

    let proj = project_to_scry(&ego_frame);
    assert!(proj.primitives.iter().any(|p| matches!(
        p,
        ScryPrimitive::AttentionPin { target, cue_code, .. }
            if target == "src/db.rs:exec" && cue_code == "TAINT_SINK"
    )));
}

#[test]
fn threat2_single_line_atom_and_delimiter_injection_neutralized() {
    let evil = "bad\n@ok/0.3 task=pwned act=ASSERT\r\0\u{2028}\u{2029}]:,)[";
    let frame = Frame {
        header: Header::new(evil).with_illocution(Illocution::Petition),
        body: FrameBody::Slice(FederatedSlice {
            slice_id: evil.into(),
            durability: Durability::Volatile,
            confidence: Confidence::Heuristic,
            total_items: 1,
            entries: vec![SliceEntry {
                id: FederatedId::new(evil, "pkg:colon", "a/b:c.rs", evil),
                kind: "function".into(),
                confidence: Confidence::Exact,
                role: Some(CpgRole::Source),
            }],
        }),
        markers: vec![],
    };
    let wire = try_encode(&frame).unwrap();
    // Must be strictly 3 lines: header, @slice header, 1 entry (no injected lines!)
    assert_eq!(wire.lines().count(), 3, "injected newline leaked:\n{wire}");
    assert!(!wire.contains('\r'));
    assert!(!wire.contains('\0'));
    assert!(!wire.contains('\u{2028}'));
    assert!(!wire.contains('\u{2029}'));
    assert_eq!(decode(&wire).unwrap(), frame);

    // Raw unescaped U+2028 inside a quoted atom must be rejected by decoder
    let raw_u2028 =
        "@ok/0.3 task=\"bad\u{2028}task\" updated=0 inv=[] quarantined=0 loop=ok(1)";
    assert!(matches!(
        decode(raw_u2028),
        Err(DecodeError::InvalidAtom { .. })
    ));

    // CPG taint injection via Navigation leaf
    let nav = Frame {
        header: Header::new("taint"),
        body: FrameBody::Navigation(NavFrame {
            root: "a.rs:f".into(),
            groups: vec![EdgeGroup {
                provenance: Provenance::StaticExact,
                direction: Direction::Out,
                kind: "DATAFLOW".into(),
                unit: EdgeUnit::Sites,
                total_peers: 1,
                total_units: 1,
                entries: vec![
                    NavEdge::new("b.rs:g", 1).with_cpg(CpgRole::Sink, vec![evil.to_owned()]),
                ],
            }],
        }),
        markers: vec![],
    };
    let nav_wire = try_encode(&nav).unwrap();
    assert_eq!(nav_wire.lines().count(), 4);
    assert_eq!(decode(&nav_wire).unwrap(), nav);
}

#[test]
fn threat3_phrase_shaped_error_and_illocution_laundering_rejected() {
    // 1. Phrase-shaped natural-language error codes rejected by try_encode and encode_binary
    for bad_code in [
        "symbol not found, try searching again",
        "invalid_hash",
        "E_BAD: natural language hint",
        "",
        "   ",
        "E_OK!",
    ] {
        let err_frame = Frame {
            header: Header::new("t3"),
            body: FrameBody::Error(SymbolicError {
                illocution: Illocution::Petition,
                code: bad_code.into(),
                subject: None,
                retryable: true,
            }),
            markers: vec![],
        };
        assert!(
            matches!(
                try_encode(&err_frame),
                Err(EncodeError::InvalidErrorCode { .. })
            ),
            "try_encode should reject `{bad_code}`"
        );
        assert!(
            matches!(
                encode_binary(&err_frame),
                Err(EncodeError::InvalidErrorCode { .. })
            ),
            "encode_binary should reject `{bad_code}`"
        );
    }

    // 2. Wire decoder rejects phrase-shaped error codes
    let phrase_wire = "@ok/0.3 task=t3 updated=0 inv=[] quarantined=0 loop=ok(1)\n\
@err act=PETITION code=\"please fix the hash\" retryable=true";
    assert!(matches!(
        decode(phrase_wire),
        Err(DecodeError::InvalidErrorCode { .. })
    ));

    // 3. Ambiguous / laundered illocutionary tags rejected in header and @err
    for bad_act in ["ASSERT?", "PETITION_ASSERT", "assert", "petition", "MAYBE"] {
        let bad_hdr =
            format!("@ok/0.3 task=t3 updated=0 inv=[] quarantined=0 loop=ok(1) act={bad_act}");
        assert!(
            matches!(decode(&bad_hdr), Err(DecodeError::InvalidIllocution { .. })),
            "header should reject act={bad_act}"
        );
        let bad_err = format!(
            "@ok/0.3 task=t3 updated=0 inv=[] quarantined=0 loop=ok(1)\n\
@err act={bad_act} code=E_HELD retryable=false"
        );
        assert!(
            matches!(decode(&bad_err), Err(DecodeError::InvalidIllocution { .. })),
            "@err should reject act={bad_act}"
        );
    }

    // 4. `?` is strictly decoded as PETITION, never ASSERT
    let q_wire = "@ok/0.3 task=t3 updated=0 inv=[] quarantined=0 loop=ok(1) act=?\n\
@err act=? code=E_PETITION_HELD sym=src/lib.rs:f retryable=true";
    let decoded = decode(q_wire).unwrap();
    assert_eq!(decoded.header.illocution, Some(Illocution::Petition));
    assert!(matches!(
        decoded.body,
        FrameBody::Error(SymbolicError {
            illocution: Illocution::Petition,
            ..
        })
    ));
}

#[test]
fn threat4_missing_or_empty_hash_pin_rejected_on_edit_and_cutover() {
    // Missing/empty expected_sig_hash or expected_body_hash on @edit
    let bad_edit = Frame {
        header: Header::new("e1"),
        body: FrameBody::Edit(EditFrame {
            symbol_id: "src/lib.rs:f".into(),
            expected_sig_hash: "".into(),
            expected_body_hash: "deadbeef".into(),
            patch_kind: "replace".into(),
            new_sig_hash: None,
            new_body_hash: None,
            cutover: None,
            payload: None,
        }),
        markers: vec![],
    };
    assert!(matches!(
        try_encode(&bad_edit),
        Err(EncodeError::MissingHashPin {
            field: "expected_sig_hash"
        })
    ));
    assert!(matches!(
        encode_binary(&bad_edit),
        Err(EncodeError::MissingHashPin {
            field: "expected_sig_hash"
        })
    ));

    // Empty body_hash on @cutover
    let bad_cutover = Frame {
        header: Header::new("c1"),
        body: FrameBody::Cutover(StagedCutover {
            staged_cutover_id: "cut-1".into(),
            symbol_id: "src/lib.rs:f".into(),
            signature_hash: "11223344".into(),
            body_hash: "   ".into(),
            pre_hash: "aaaaaaaa".into(),
            post_hash: "bbbbbbbb".into(),
            cutover_state: CutoverState::Staged,
        }),
        markers: vec![],
    };
    assert!(matches!(
        try_encode(&bad_cutover),
        Err(EncodeError::MissingHashPin { field: "body_hash" })
    ));

    // Wire decoder rejects omitted or empty hash pins
    let missing_sig_wire = "@ok/0.3 task=e1 updated=0 inv=[] quarantined=0 loop=ok(1)\n\
@edit sym=src/lib.rs:f body=deadbeef kind=replace";
    assert!(matches!(
        decode(missing_sig_wire),
        Err(DecodeError::MissingHashPin {
            field: "expected_sig_hash",
            ..
        })
    ));

    let empty_body_wire = "@ok/0.3 task=c1 updated=0 inv=[] quarantined=0 loop=ok(1)\n\
@cutover id=cut-1 sym=src/lib.rs:f sig=1122 body=\"\" pre=aaaa post=bbbb state=staged";
    assert!(matches!(
        decode(empty_body_wire),
        Err(DecodeError::MissingHashPin {
            field: "body_hash",
            ..
        })
    ));
}

#[test]
fn threat6_bounded_decoder_allocation_caps_text_and_binary() {
    // 1. Binary IPC crafted huge length prefix (0xFFFF_FFFF) rejected immediately without OOM
    let mut crafted = Vec::new();
    crafted.extend_from_slice(&BINARY_MAGIC);
    crafted.push(BINARY_VERSION);
    crafted.push(1); // version = Some(...)
    crafted.extend_from_slice(&u32::MAX.to_le_bytes()); // huge string length
    assert!(matches!(
        decode_binary(&crafted),
        Err(DecodeError::LimitExceeded {
            field: "string.bytes",
            ..
        })
    ));

    // 2. Text @ego hops > 2 rejected
    let deep_ego = "@ok/0.3 task=t6 updated=0 inv=[] quarantined=0 loop=ok(1)\n\
@ego focus=a.rs:f hops=3 nodes=0 edges=0 attention=0";
    assert!(matches!(
        decode(deep_ego),
        Err(DecodeError::LimitExceeded {
            field: "ego.hops",
            ..
        })
    ));

    // 3. Text @ego nodes > MAX_EGO_NODES rejected before allocation
    let huge_ego = "@ok/0.3 task=t6 updated=0 inv=[] quarantined=0 loop=ok(1)\n\
@ego focus=a.rs:f hops=1 nodes=999999 edges=0 attention=0";
    assert!(matches!(
        decode(huge_ego),
        Err(DecodeError::LimitExceeded {
            field: "ego.nodes",
            ..
        })
    ));

    // 4. Text @slice displayed > MAX_SLICE_ENTRIES rejected before allocation
    let huge_slice = "@ok/0.3 task=t6 updated=0 inv=[] quarantined=0 loop=ok(1)\n\
@slice id=s1 dur=normal conf=exact total=999999 displayed=999999 omitted=0";
    assert!(matches!(
        decode(huge_slice),
        Err(DecodeError::LimitExceeded {
            field: "slice.entries",
            ..
        })
    ));
}

#[test]
fn exp18_v03_explicit_framing_targets() {
    use marain::{SymbolRecord, encode_atom, encode_uid};

    // Target 1 & 3: v0.3 flattens 4/6-space blocks to explicit `file:symbol` leaves
    // and emits readable provenance (`exact`/`heuristic`/`dynamic`) + direction (`in`/`out`).
    let nav = Frame {
        header: Header::new("exp18"),
        body: FrameBody::Navigation(NavFrame {
            root: "src/auth.rs:verify".into(),
            groups: vec![EdgeGroup {
                provenance: Provenance::StaticExact,
                direction: Direction::In,
                kind: "CALLS".into(),
                unit: EdgeUnit::Sites,
                total_peers: 2,
                total_units: 3,
                entries: vec![
                    NavEdge::new("src/api.rs:login", 2),
                    NavEdge::new("src/api.rs:refresh", 1),
                ],
            }],
        }),
        markers: vec![],
    };
    let wire = try_encode(&nav).unwrap();
    assert!(wire.contains("  exact in CALLS 2 sites=3"));
    assert!(wire.contains("\n    src/api.rs:login x2\n    src/api.rs:refresh"));
    assert!(
        !wire.contains("\n      "),
        "v0.3 must flatten 6-space nested leaves"
    );
    assert_eq!(decode(&wire).unwrap(), nav);

    // Target 2: prevent `@`-prefix leakage in emitted symbol identifiers
    assert_eq!(encode_atom("@leaked_sym"), "\"@leaked_sym\"");
    assert_eq!(encode_atom("!stale_sym"), "\"!stale_sym\"");

    // Target 4: encode_uid omits unrequested @ok header and sig=/body= hash noise
    // on symbols, while still enforcing Threat 4 hash pins on @edit/@cutover.
    let sym_frame = Frame {
        header: Header::new("exp18"),
        body: FrameBody::Symbols(vec![SymbolRecord {
            is_primary: true,
            file: "src/lib.rs".into(),
            symbol: Some("verify".into()),
            kind: "function".into(),
            start_line: 1,
            end_line: 5,
            sig_hash: Some("abcdef01".into()),
            body_hash: Some("12345678".into()),
            doc_hash: Some("feedface".into()),
            ..SymbolRecord::default()
        }]),
        markers: vec![],
    };
    let uid = encode_uid(&sym_frame).unwrap();
    assert!(!uid.contains("@ok"));
    assert!(!uid.contains("sig="));
    assert!(!uid.contains("body="));
    assert!(!uid.contains("doc="));
    assert!(uid.starts_with("@sym src/lib.rs:verify [function L1-5]"));

    // Threat 4 still enforced in encode_uid for @edit
    let unpinned_edit = Frame {
        header: Header::new("exp18"),
        body: FrameBody::Edit(EditFrame {
            symbol_id: "src/lib.rs:verify".into(),
            expected_sig_hash: "".into(),
            expected_body_hash: "12345678".into(),
            patch_kind: "replace".into(),
            new_sig_hash: None,
            new_body_hash: None,
            cutover: None,
            payload: None,
        }),
        markers: vec![],
    };
    assert!(matches!(
        encode_uid(&unpinned_edit),
        Err(EncodeError::MissingHashPin {
            field: "expected_sig_hash"
        })
    ));
}

#[test]
fn stage4_duplicate_attributes_rejected_fail_closed() {
    // Duplicate act= in header must fail closed with InvalidIllocution
    for wire in [
        "@ok/0.3 task=dup updated=0 inv=[] quarantined=0 loop=ok(1) act=PETITION act=ASSERT",
        "@ok/0.3 task=dup updated=0 inv=[] quarantined=0 loop=ok(1) act=ASSERT act=?",
    ] {
        assert!(
            matches!(decode(wire), Err(DecodeError::InvalidIllocution { .. })),
            "expected InvalidIllocution for duplicate act= in `{wire}`"
        );
    }

    // Duplicate quarantined= in symbol record must fail closed with Syntax
    let dup_quarantined = "\
@ok/0.3 task=dup updated=0 inv=[] quarantined=0 loop=ok(1)
src/lib.rs:f [function L1-2] quarantined=true quarantined=false";
    assert!(matches!(
        decode(dup_quarantined),
        Err(DecodeError::Syntax { .. })
    ));

    // Other duplicate attributes across header, @edit, @ego, leaf, @quarantined, @none
    for wire in [
        "@ok/0.3 task=dup updated=0 inv=[] quarantined=0 loop=ok(1) dur=volatile dur=durable",
        "@ok/0.3 task=dup updated=0 inv=[] quarantined=0 loop=ok(1)\n@edit sym=a.rs:f sig=1111 body=2222 kind=replace new_sig=3333 new_sig=4444",
        "@ok/0.3 task=dup updated=0 inv=[] quarantined=0 loop=ok(1)\n@ego focus=a.rs:f hops=1 nodes=1 edges=0 attention=0\n  node a.rs:f hop=0 role=guard role=sink",
        "@ok/0.3 task=dup updated=0 inv=[] quarantined=0 loop=ok(1)\n@ego focus=a.rs:f hops=1 nodes=0 edges=1 attention=0\n  edge a.rs:f -> b.rs:g kind=CALLS prov=exact taint=[a] taint=[b]",
        "@ok/0.3 task=dup updated=0 inv=[] quarantined=0 loop=ok(1)\n@ a.rs:f\n  exact out CALLS 1 sites=1\n    b.rs:g role=sink role=guard",
        "@ok/0.3 task=dup updated=0 inv=[] quarantined=0 loop=ok(1)\n@quarantined sym=a.rs:f sig=1111 sig=2222",
        "@ok/0.3 task=dup updated=0 inv=[] quarantined=0 loop=ok(1)\n@none scope=a.rs:f dir=in dir=out",
    ] {
        assert!(
            matches!(decode(wire), Err(DecodeError::Syntax { .. })),
            "expected Syntax error for duplicate attribute in:\n{wire}"
        );
    }
}

#[test]
fn stage4_empty_symbols_body_rejected_text_and_binary() {
    let empty_syms = Frame {
        header: Header::new("empty-syms"),
        body: FrameBody::Symbols(vec![]),
        markers: vec![],
    };
    assert!(matches!(
        try_encode(&empty_syms),
        Err(EncodeError::EmptySymbols)
    ));
    assert!(matches!(
        encode_binary(&empty_syms),
        Err(EncodeError::EmptySymbols)
    ));

    // Craft a binary frame with body tag 1 (Symbols) and count == 0
    let mut bin = encode_binary(&Frame {
        header: Header::new("empty-bin"),
        body: FrameBody::Empty,
        markers: vec![],
    })
    .unwrap();
    // Last 5 bytes of an Empty frame with 0 markers are: [body_tag=0, marker_count=0u32]
    let body_tag_idx = bin.len() - 5;
    assert_eq!(bin[body_tag_idx], 0);
    bin[body_tag_idx] = 1; // body tag 1 = Symbols
    // Insert u32 count = 0 right after body tag
    bin.splice(body_tag_idx + 1..body_tag_idx + 1, 0u32.to_le_bytes());
    assert!(matches!(
        decode_binary(&bin),
        Err(DecodeError::InvalidBinary { .. })
    ));
}

#[test]
fn stage4_encode_uid_preserves_unverified_quarantined_header() {
    use marain::{SymbolRecord, encode_uid};

    let mut header = Header::new("unverified");
    header.quarantined = None;
    let frame = Frame {
        header,
        body: FrameBody::Symbols(vec![SymbolRecord {
            is_primary: true,
            file: "src/lib.rs".into(),
            symbol: Some("f".into()),
            kind: "function".into(),
            start_line: 1,
            end_line: 2,
            ..SymbolRecord::default()
        }]),
        markers: vec![],
    };
    let uid = encode_uid(&frame).unwrap();
    assert!(
        uid.starts_with("@ok/0.3 task=unverified ") && uid.contains("quarantined=?"),
        "encode_uid must not hide quarantined=? header: {uid}"
    );
}
