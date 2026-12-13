//! Round 2 `whet` mutation-killing regression tests (25 marain `test_gap_lapse` mutants)
//! plus Bandit Bob R1 regressions (`marain-wave3-bb-r1-0001`, `marain-wave3-bb-r1-0002`).

use marain::{
    AspectDigest, CutoverState, DecodeError, Direction, EdgeGroup, EdgeUnit, EditFrame,
    EncodeError, Foil, Frame, FrameBody, Header, Hearsay, Illocution, LoopSignal, Marker,
    MatchKind, NavEdge, NavFrame, Provenance, StagedCutover, Strain, StrainTrend, SymbolRecord,
    Tally, TallyKind, Tremor, TremorKind, atom::decode_atom, atom::decode_line_text, decode,
    decode_aspect_line, decode_binary, decode_orth, encode_binary, encode_foil_line, encode_orth,
    encode_uid, fit_aspect_budget, format_canonical_float, limits::MAX_ASPECT_COMPACT_BYTES,
    try_encode,
};

fn replace_sentinel_with_spaces(bytes: &[u8], sentinel: &[u8]) -> Vec<u8> {
    let pos = bytes
        .windows(sentinel.len())
        .position(|w| w == sentinel)
        .unwrap_or_else(|| {
            panic!(
                "sentinel {:?} not found in encoded binary",
                std::str::from_utf8(sentinel)
            )
        });
    let mut out = bytes.to_vec();
    for b in &mut out[pos..pos + sentinel.len()] {
        *b = b' ';
    }
    out
}

fn find_sentinel(bytes: &[u8], sentinel: &[u8]) -> usize {
    bytes
        .windows(sentinel.len())
        .position(|w| w == sentinel)
        .unwrap_or_else(|| {
            panic!(
                "sentinel {:?} not found in encoded binary",
                std::str::from_utf8(sentinel)
            )
        })
}

fn base_header() -> Header {
    let mut h = Header::new("whet-task");
    h.quarantined = Some(0);
    h.loop_signal = LoopSignal::new("ok", 1);
    h.illocution = Some(Illocution::Assert);
    h
}

#[test]
fn bandit_bob_r1_unknown_abstain_with_other_marker_forbids_wager() {
    // marain-wave3-bb-r1-0001: @unknown paired with @tally must still reject wager > 0.0
    // across decode, decode_orth, try_encode, encode_binary, and decode_binary.
    let wire = "@ok/0.3 task=cli updated=0 inv=[] quarantined=0 loop=ok(1) act=ASSERT wager=0.99\n\
                @unknown scope=a\n\
                @tally id=t1 kind=tool_receipt subject=a digest=sha256:0123456789abcdef tool=leyline";
    assert!(matches!(
        decode(wire),
        Err(DecodeError::InvalidFloat {
            field: "header.wager",
            ..
        })
    ));
    assert!(decode_orth(wire).is_err());

    let mut frame = Frame {
        header: base_header(),
        body: FrameBody::Empty,
        markers: vec![
            Marker::Unknown {
                scope: "a".into(),
                direction: None,
                kind: None,
            },
            Marker::Tally(Tally {
                tally_id: "t1".into(),
                kind: TallyKind::ToolReceipt,
                subject: "a".into(),
                digest: "sha256:0123456789abcdef".into(),
                tool: Some("leyline".into()),
                run_id: None,
            }),
        ],
    };
    frame.header.wager = Some(0.99);
    assert!(frame.is_unknown_abstain());
    assert_eq!(frame.effective_wager(), 0.0);
    assert!(try_encode(&frame).is_err());
    assert!(encode_binary(&frame).is_err());

    // Also verify decode_binary rejects a crafted MRN3 payload with wager=0.99 + @unknown + @tally.
    let mut valid = frame.clone();
    valid.header.wager = Some(0.0);
    let mut raw = encode_binary(&valid).unwrap();
    // Locate the 0.0f64 bytes right after the wager Option::Some tag (1) before body tag (0).
    let zero_bytes = 0.0_f64.to_le_bytes();
    let wager_pos = raw
        .windows(9)
        .rposition(|w| w[0] == 1 && w[1..9] == zero_bytes)
        .expect("wager f64 not found");
    raw[wager_pos + 1..wager_pos + 9].copy_from_slice(&0.99_f64.to_le_bytes());
    assert!(matches!(
        decode_binary(&raw),
        Err(DecodeError::InvalidFloat {
            field: "header.wager",
            ..
        })
    ));

    // marain-wave3-bb-r1-0002: encode_orth/decode_orth bijection preserves CRLF & U+2028 inside @src.
    let mut sym = SymbolRecord::new("src/crlf.rs", Some("real".into()), "function", 1, 3);
    sym.body_preview =
        Some("pub fn real() -> i32 {\r\n    // \u{2028}sep\r\n    1\r\n}\r\n".into());
    let crlf_frame = Frame {
        header: base_header(),
        body: FrameBody::Symbols(vec![sym]),
        markers: Vec::new(),
    };
    let orth = encode_orth(&crlf_frame).unwrap();
    assert_eq!(decode_orth(&orth).unwrap(), crlf_frame);
}

#[test]
fn whet_atom_trailing_characters_rejected() {
    // Kills foil-marain-da10050e (src/atom.rs:108)
    assert!(matches!(
        decode_atom("alpha trailing"),
        Err(DecodeError::InvalidAtom { line: 1, .. })
    ));
    assert!(matches!(
        decode_atom("\"alpha\"trailing"),
        Err(DecodeError::InvalidAtom { line: 1, .. })
    ));
    assert_eq!(decode_atom("alpha").unwrap(), "alpha");

    // Kills foil-marain-041465d5 (src/atom.rs:159)
    assert!(matches!(
        decode_line_text("\"quoted\" trailing", 7),
        Err(DecodeError::InvalidAtom { line: 7, .. })
    ));
    assert_eq!(decode_line_text("\"quoted\"", 7).unwrap(), "quoted");
}

#[test]
fn whet_binary_invalid_tag_offsets_exact() {
    // 1. Kills foil-marain-f8f7ce9b (read_opt_str invalid Option tag offset)
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::Empty,
            markers: Vec::new(),
        };
        let mut bytes = encode_binary(&frame).unwrap();
        // Byte 5 is header.version Option tag (0 or 1) immediately after MRN3 (4) + version (1).
        let tag_idx = 5;
        bytes[tag_idx] = 2;
        assert!(matches!(
            decode_binary(&bytes),
            Err(DecodeError::InvalidBinary { offset, .. }) if offset == tag_idx
        ));
    }

    // 2. Kills foil-marain-9856b470 (read_header quarantined Option tag offset)
    // 3. Kills foil-marain-d612c66c (decode_opt_u8 illocution Option tag offset)
    // 4. Kills foil-marain-f2c42142 (read_opt_unit_f64 wager Option tag offset)
    {
        let mut header = Header::new("TASK_TAG_1");
        header.version = None;
        header.updated = 0;
        header.inv = Vec::new();
        header.quarantined = Some(0);
        header.loop_signal = LoopSignal::new("warn", 1);
        header.illocution = Some(Illocution::Assert);
        header.durability = None;
        header.wager = Some(0.5);
        let frame = Frame {
            header,
            body: FrameBody::Empty,
            markers: Vec::new(),
        };
        let base = encode_binary(&frame).unwrap();
        let task_pos = find_sentinel(&base, b"TASK_TAG_1");
        // After task ("TASK_TAG_1", 10 bytes): updated (8) + inv_len (4) => quarantined tag.
        let quar_tag_idx = task_pos + 10 + 8 + 4;
        assert_eq!(base[quar_tag_idx], 1);
        let mut bad_quar = base.clone();
        bad_quar[quar_tag_idx] = 2;
        assert!(matches!(
            decode_binary(&bad_quar),
            Err(DecodeError::InvalidBinary { offset, .. }) if offset == quar_tag_idx
        ));

        // After quarantined (1 tag + 8 bytes u64): loop action len (4) + "warn" (4) + hit_count (8) => illocution Option tag.
        let illoc_tag_idx = quar_tag_idx + 1 + 8 + 4 + 4 + 8;
        assert_eq!(base[illoc_tag_idx], 1);
        let mut bad_illoc = base.clone();
        bad_illoc[illoc_tag_idx] = 2;
        assert!(matches!(
            decode_binary(&bad_illoc),
            Err(DecodeError::InvalidBinary { offset, .. }) if offset == illoc_tag_idx
        ));

        // After illocution (1 tag + 1 val) + durability (1 tag = 0) => wager Option tag.
        let wager_tag_idx = illoc_tag_idx + 2 + 1;
        assert_eq!(base[wager_tag_idx], 1);
        let mut bad_wager = base.clone();
        bad_wager[wager_tag_idx] = 2;
        assert!(matches!(
            decode_binary(&bad_wager),
            Err(DecodeError::InvalidBinary { offset, .. }) if offset == wager_tag_idx
        ));
    }

    // 5. Kills foil-marain-e97325b6 (read_bool invalid bool tag offset)
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::NotFound {
                do_not_infer: true,
                query: "NF_QUERY_1".into(),
            },
            markers: Vec::new(),
        };
        let mut bytes = encode_binary(&frame).unwrap();
        let q_pos = find_sentinel(&bytes, b"NF_QUERY_1");
        // Immediately before u32 query len (4 bytes) is the bool byte `do_not_infer`.
        let bool_idx = q_pos - 4 - 1;
        assert_eq!(bytes[bool_idx], 1);
        bytes[bool_idx] = 2;
        assert!(matches!(
            decode_binary(&bytes),
            Err(DecodeError::InvalidBinary { offset, .. }) if offset == bool_idx
        ));
    }

    // 6. Kills foil-marain-721aae01 (read_opt_nonneg_f64 tremor.baseline Option tag offset)
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::Empty,
            markers: vec![Marker::Tremor(Tremor {
                kind: TremorKind::ManaNearCeiling,
                subject: "TRM_SUBJ_1".into(),
                value: 0.5,
                aspect_digest: None,
                run_id: None,
                model: Some("MOD_NAME_1".into()),
                baseline: Some(0.1),
            })],
        };
        let mut bytes = encode_binary(&frame).unwrap();
        let mod_pos = find_sentinel(&bytes, b"MOD_NAME_1");
        // Immediately after model string ("MOD_NAME_1", 10 bytes) is baseline Option tag.
        let base_tag_idx = mod_pos + 10;
        assert_eq!(bytes[base_tag_idx], 1);
        bytes[base_tag_idx] = 2;
        assert!(matches!(
            decode_binary(&bytes),
            Err(DecodeError::InvalidBinary { offset, .. }) if offset == base_tag_idx
        ));
    }

    // 7. Kills foil-marain-a5f7db91 (read_body Edit cutover Option tag offset)
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::Edit(EditFrame {
                symbol_id: "src/lib.rs:f".into(),
                expected_sig_hash: "a1112345".into(),
                expected_body_hash: "b1112345".into(),
                patch_kind: "replace".into(),
                new_sig_hash: None,
                new_body_hash: Some("deadbeef01".into()),
                cutover: None,
                payload: None,
            }),
            markers: Vec::new(),
        };
        let mut bytes = encode_binary(&frame).unwrap();
        let nb_pos = find_sentinel(&bytes, b"deadbeef01");
        // Immediately after new_body_hash ("deadbeef01", 10 bytes) is cutover Option tag.
        let cut_tag_idx = nb_pos + 10;
        assert_eq!(bytes[cut_tag_idx], 0);
        bytes[cut_tag_idx] = 2;
        assert!(matches!(
            decode_binary(&bytes),
            Err(DecodeError::InvalidBinary { offset, .. }) if offset == cut_tag_idx
        ));
    }
}

#[test]
fn whet_binary_empty_whitespace_fields_rejected() {
    // Kills 6 StagedCutover mutants:
    // foil-marain-8e8ebf88, foil-marain-788e4387, foil-marain-8d4309c2,
    // foil-marain-76b829ee, foil-marain-b3868ed2, foil-marain-e22e1783
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::Cutover(StagedCutover {
                staged_cutover_id: "CUTOVER_1".into(),
                symbol_id: "SYM_CUT_1".into(),
                signature_hash: "1111aaaa".into(),
                body_hash: "2222bbbb".into(),
                pre_hash: "3333cccc".into(),
                post_hash: "4444dddd".into(),
                cutover_state: CutoverState::Staged,
            }),
            markers: Vec::new(),
        };
        let encoded = encode_binary(&frame).unwrap();
        for (sentinel, expected_field) in [
            (&b"CUTOVER_1"[..], "staged_cutover_id"),
            (&b"SYM_CUT_1"[..], "symbol_id"),
            (&b"1111aaaa"[..], "signature_hash"),
            (&b"2222bbbb"[..], "body_hash"),
            (&b"3333cccc"[..], "pre_hash"),
            (&b"4444dddd"[..], "post_hash"),
        ] {
            let mutated = replace_sentinel_with_spaces(&encoded, sentinel);
            assert!(
                matches!(
                    decode_binary(&mutated),
                    Err(DecodeError::MissingHashPin { line: 0, field }) if field == expected_field
                ),
                "expected MissingHashPin({expected_field}) for blank cutover field"
            );
        }
    }

    // Kills 5 EditFrame mutants:
    // foil-marain-873166a4, foil-marain-4a63cd9c, foil-marain-b58994e2,
    // foil-marain-14db5cdc, foil-marain-46507fb8
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::Edit(EditFrame {
                symbol_id: "SYM_EDT_1".into(),
                expected_sig_hash: "5555aaaa".into(),
                expected_body_hash: "6666bbbb".into(),
                patch_kind: "replace".into(),
                new_sig_hash: Some("7777cccc".into()),
                new_body_hash: Some("8888dddd".into()),
                cutover: None,
                payload: Some("fn f() {}".into()),
            }),
            markers: Vec::new(),
        };
        let encoded = encode_binary(&frame).unwrap();
        for (sentinel, expected_field) in [
            (&b"SYM_EDT_1"[..], "symbol_id"),
            (&b"5555aaaa"[..], "expected_sig_hash"),
            (&b"6666bbbb"[..], "expected_body_hash"),
            (&b"7777cccc"[..], "new_sig_hash"),
            (&b"8888dddd"[..], "new_body_hash"),
        ] {
            let mutated = replace_sentinel_with_spaces(&encoded, sentinel);
            assert!(
                matches!(
                    decode_binary(&mutated),
                    Err(DecodeError::MissingHashPin { line: 0, field }) if field == expected_field
                ),
                "expected MissingHashPin({expected_field}) for blank edit field"
            );
        }
    }

    // Kills foil-marain-16cc0574 (Strain subject)
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::Strain(Strain {
                subject: "STR_SUB_1".into(),
                score: 0.25,
                trend: StrainTrend::Steady,
                window: 10,
                tremor_count: 1,
                top_kind: Some(TremorKind::ManaNearCeiling),
            }),
            markers: Vec::new(),
        };
        let encoded = encode_binary(&frame).unwrap();
        let mutated = replace_sentinel_with_spaces(&encoded, b"STR_SUB_1");
        assert!(matches!(
            decode_binary(&mutated),
            Err(DecodeError::MissingHashPin {
                line: 0,
                field: "strain.subject"
            })
        ));
    }

    // Kills foil-marain-c6e445c2 (Tally tally_id) and foil-marain-3ea50ec4 (Tally subject)
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::Empty,
            markers: vec![Marker::Tally(Tally {
                tally_id: "TLY_ID__1".into(),
                kind: TallyKind::ToolReceipt,
                subject: "TLY_SUB_1".into(),
                digest: "sha256:0123456789abcdef".into(),
                tool: Some("leyline".into()),
                run_id: Some("run-1".into()),
            })],
        };
        let encoded = encode_binary(&frame).unwrap();
        for (sentinel, expected_field) in [
            (&b"TLY_ID__1"[..], "tally_id"),
            (&b"TLY_SUB_1"[..], "subject"),
        ] {
            let mutated = replace_sentinel_with_spaces(&encoded, sentinel);
            assert!(matches!(
                decode_binary(&mutated),
                Err(DecodeError::MissingHashPin { line: 0, field }) if field == expected_field
            ));
        }
    }

    // Kills foil-marain-ba416576 (Hearsay subject) and foil-marain-a5033770 (Hearsay claim)
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::Empty,
            markers: vec![Marker::Hearsay(Hearsay {
                subject: "HSY_SUB_1".into(),
                claim: "HSY_CLM_1".into(),
                source: Some("peer".into()),
            })],
        };
        let encoded = encode_binary(&frame).unwrap();
        for (sentinel, expected_field) in
            [(&b"HSY_SUB_1"[..], "subject"), (&b"HSY_CLM_1"[..], "claim")]
        {
            let mutated = replace_sentinel_with_spaces(&encoded, sentinel);
            assert!(matches!(
                decode_binary(&mutated),
                Err(DecodeError::MissingHashPin { line: 0, field }) if field == expected_field
            ));
        }
    }
}

#[test]
fn bandit_bob_r2_match_kind_reserved_other_bijection() {
    let make_frame = |mk: MatchKind| Frame {
        header: base_header(),
        body: FrameBody::Symbols(vec![SymbolRecord {
            is_primary: false,
            file: "src/lib.rs".into(),
            symbol: Some("alpha".into()),
            kind: "function".into(),
            start_line: 1,
            end_line: 3,
            match_kind: Some(mk),
            ..Default::default()
        }]),
        markers: Vec::new(),
    };

    // 1. Reserved canonical names in MatchKind::Other must be rejected fail-closed across text,
    //    orth, and MRN3 binary so encode/decode remains a strict bijection (bb-r18-0015).
    for (raw, canonical) in [
        ("name", MatchKind::Name),
        ("sig", MatchKind::Signature),
        ("body", MatchKind::Body),
        ("doc", MatchKind::Doc),
    ] {
        let frame_other = make_frame(MatchKind::Other(raw.to_owned()));
        let frame_canon = make_frame(canonical.clone());

        assert!(
            matches!(
                try_encode(&frame_other),
                Err(EncodeError::InvalidSymbol { .. })
            ),
            "try_encode must reject MatchKind::Other({raw:?})"
        );
        assert!(
            matches!(
                encode_orth(&frame_other),
                Err(EncodeError::OrthViolation { .. })
            ),
            "encode_orth must reject MatchKind::Other({raw:?})"
        );
        assert!(
            matches!(
                encode_binary(&frame_other),
                Err(EncodeError::InvalidSymbol { .. })
            ),
            "encode_binary must reject MatchKind::Other({raw:?})"
        );

        let bin_canon = encode_binary(&frame_canon).unwrap();
        let text_canon = try_encode(&frame_canon).unwrap();
        assert_eq!(decode(&text_canon).unwrap(), frame_canon);
        assert_eq!(decode_orth(&text_canon).unwrap(), frame_canon);
        assert_eq!(decode_binary(&bin_canon).unwrap(), frame_canon);

        // 2. Crafted MRN3 payload using tag 5 + reserved atom must be rejected fail-closed.
        let placeholder = "z".repeat(raw.len());
        let mut crafted =
            encode_binary(&make_frame(MatchKind::Other(placeholder.clone()))).unwrap();
        let pos = find_sentinel(&crafted, placeholder.as_bytes());
        assert_eq!(
            crafted[pos - 5],
            5,
            "expected match_kind tag 5 before u32 len"
        );
        crafted[pos..pos + raw.len()].copy_from_slice(raw.as_bytes());
        assert!(
            matches!(
                decode_binary(&crafted),
                Err(DecodeError::InvalidBinary { offset, .. }) if offset == pos - 5
            ),
            "decode_binary must reject tag 5 with reserved match_kind `{raw}`"
        );
    }

    // 3. Non-reserved MatchKind::Other still round-trips identically across text and binary.
    let custom_frame = make_frame(MatchKind::Other("custom_origin".into()));
    let custom_bin = encode_binary(&custom_frame).unwrap();
    let custom_text = try_encode(&custom_frame).unwrap();
    assert_eq!(decode_binary(&custom_bin).unwrap(), custom_frame);
    assert_eq!(decode(&custom_text).unwrap(), custom_frame);
}

#[test]
fn whet_r4_atom_and_binary_empty_field_guards() {
    // Kills foil-marain-de8d3ec3 (src/atom.rs:169): unquoted control chars and U+2028/U+2029 rejected
    assert!(matches!(
        decode_line_text("alpha\x07beta", 3),
        Err(DecodeError::InvalidAtom { line: 3, .. })
    ));
    assert!(matches!(
        decode_line_text("alpha\nbeta", 4),
        Err(DecodeError::InvalidAtom { line: 4, .. })
    ));
    assert!(matches!(
        decode_line_text("alpha\u{2028}beta", 5),
        Err(DecodeError::InvalidAtom { line: 5, .. })
    ));
    assert!(matches!(
        decode_line_text("alpha\u{2029}beta", 6),
        Err(DecodeError::InvalidAtom { line: 6, .. })
    ));

    // Kills foil-marain-4409d763 (src/binary.rs:1537): whitespace tally subject rejected
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::Empty,
            markers: vec![Marker::Tally(Tally {
                tally_id: "t1".into(),
                kind: TallyKind::ToolReceipt,
                subject: "TALLY_SUBJ".into(),
                digest: "sha256:0123456789abcdef".into(),
                tool: Some("leyline".into()),
                run_id: None,
            })],
        };
        let raw = encode_binary(&frame).unwrap();
        let mutated = replace_sentinel_with_spaces(&raw, b"TALLY_SUBJ");
        assert!(matches!(
            decode_binary(&mutated),
            Err(DecodeError::MissingHashPin {
                field: "subject",
                ..
            })
        ));
    }

    // Kills foil-marain-c502c7de, foil-marain-968d3288, foil-marain-9e21c13a (src/binary.rs)
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::Empty,
            markers: vec![Marker::Tremor(Tremor {
                kind: TremorKind::ManaNearCeiling,
                subject: "trm_subj".into(),
                value: 0.75,
                aspect_digest: Some("@aspect sig=[fn:TRM_ASPECT] taint=[] motif=[]".into()),
                run_id: Some("TRM_RUN_ID".into()),
                model: Some("TRM_MODEL1".into()),
                baseline: Some(0.25),
            })],
        };
        let raw = encode_binary(&frame).unwrap();

        let bad_aspect =
            replace_sentinel_with_spaces(&raw, b"@aspect sig=[fn:TRM_ASPECT] taint=[] motif=[]");
        assert!(matches!(
            decode_binary(&bad_aspect),
            Err(DecodeError::MissingHashPin {
                field: "tremor.aspect",
                ..
            })
        ));

        let bad_run = replace_sentinel_with_spaces(&raw, b"TRM_RUN_ID");
        assert!(matches!(
            decode_binary(&bad_run),
            Err(DecodeError::MissingHashPin {
                field: "tremor.run_id",
                ..
            })
        ));

        let bad_model = replace_sentinel_with_spaces(&raw, b"TRM_MODEL1");
        assert!(matches!(
            decode_binary(&bad_model),
            Err(DecodeError::MissingHashPin {
                field: "tremor.model",
                ..
            })
        ));
    }

    // Kills foil-marain-8a22ef92, foil-marain-17b41202 (src/binary.rs)
    {
        let frame = Frame {
            header: base_header(),
            body: FrameBody::Empty,
            markers: vec![Marker::Foil(Foil {
                foil_id: "foil-1".into(),
                target_symbol: "FOIL_TARGET".into(),
                mutation_kind: "FOIL_MUTKND".into(),
                sim: true,
                digest: "sha256:0123456789abcdef".into(),
            })],
        };
        let raw = encode_binary(&frame).unwrap();

        let bad_target = replace_sentinel_with_spaces(&raw, b"FOIL_TARGET");
        assert!(matches!(
            decode_binary(&bad_target),
            Err(DecodeError::InvalidFoil { .. })
        ));

        let bad_kind = replace_sentinel_with_spaces(&raw, b"FOIL_MUTKND");
        assert!(matches!(
            decode_binary(&bad_kind),
            Err(DecodeError::InvalidFoil { .. })
        ));
    }
}

#[test]
fn whet_r4_codec_foil_orth_uid_and_truncation_guards() {
    // Kills foil-marain-eb791881, foil-marain-f9fe6040, foil-marain-e43a911f (src/codec.rs)
    let base_foil = Foil {
        foil_id: "f1".into(),
        target_symbol: "src/lib.rs:run".into(),
        mutation_kind: "eq_to_ne".into(),
        sim: true,
        digest: "sha256:0123456789abcdef".into(),
    };
    let mut bad_id = base_foil.clone();
    bad_id.foil_id = "   ".into();
    assert!(matches!(
        encode_foil_line(&bad_id),
        Err(EncodeError::InvalidFoil { .. })
    ));

    let mut bad_target = base_foil.clone();
    bad_target.target_symbol = "  \t ".into();
    assert!(matches!(
        encode_foil_line(&bad_target),
        Err(EncodeError::InvalidFoil { .. })
    ));

    let mut bad_kind = base_foil.clone();
    bad_kind.mutation_kind = "   ".into();
    assert!(matches!(
        encode_foil_line(&bad_kind),
        Err(EncodeError::InvalidFoil { .. })
    ));

    // Kills foil-marain-7dc37de9 (src/codec.rs:75): decode_orth("") specific OrthViolation
    assert!(matches!(
        decode_orth(""),
        Err(DecodeError::OrthViolation { line: 1, ref reason }) if reason.contains("empty input")
    ));

    // Kills foil-marain-1b39660c (src/codec.rs:127): non-canonical wire encoding reason text
    let non_canon = "@ok/0.3 task=\"t\" updated=0 inv=[] quarantined=0 loop=ok(1) act=ASSERT";
    assert!(matches!(
        decode_orth(non_canon),
        Err(DecodeError::OrthViolation { line: 1, ref reason }) if reason.contains("!= s")
    ));

    // Kills foil-marain-4695ffeb (src/codec.rs:151): encode_uid newline separator between lines
    let mut uid_header = Header::new("default");
    uid_header.quarantined = None;
    uid_header.loop_signal = LoopSignal::new("ok", 0);
    let uid_frame = Frame {
        header: uid_header,
        body: FrameBody::Symbols(vec![
            SymbolRecord::new("src/a.rs", Some("f1".into()), "function", 1, 2),
            SymbolRecord::new("src/b.rs", Some("f2".into()), "function", 3, 4),
        ]),
        markers: Vec::new(),
    };
    let uid_out = encode_uid(&uid_frame).unwrap();
    assert_eq!(
        uid_out.lines().count(),
        2,
        "encode_uid must separate symbols with newline: {uid_out}"
    );

    // Kills foil-marain-ec3c5a7e (src/codec.rs:300): InconsistentTruncation message contains `!= displayed_units`
    let bad_nav = Frame {
        header: base_header(),
        body: FrameBody::Navigation(NavFrame {
            root: "src/lib.rs:root".into(),
            groups: vec![EdgeGroup {
                provenance: Provenance::StaticExact,
                direction: Direction::Out,
                kind: "CALLS".into(),
                unit: EdgeUnit::Sites,
                total_peers: 1,
                total_units: 5,
                entries: vec![NavEdge::new("src/a.rs:f", 1)],
            }],
        }),
        markers: Vec::new(),
    };
    assert!(matches!(
        try_encode(&bad_nav),
        Err(EncodeError::InconsistentTruncation { ref message }) if message.contains("!= displayed_units")
    ));
}

#[test]
fn whet_r4_codec_aspect_float_linebreak_and_file_scope() {
    // Kills foil-marain-15290c91 (src/codec.rs:428): sigils-only aspect exceeding budget must trim sigils
    {
        let mut aspect = AspectDigest {
            sigils: (0..12)
                .map(|i| format!("very_long_sigil_name_{i:02}"))
                .collect(),
            taint: Vec::new(),
            motifs: Vec::new(),
            truncated: false,
        };
        fit_aspect_budget(&mut aspect, MAX_ASPECT_COMPACT_BYTES);
        let wire = marain::encode_aspect_compact(&aspect).unwrap();
        assert!(wire.len() <= MAX_ASPECT_COMPACT_BYTES);
        assert!(
            aspect.sigils.len() < 12,
            "sigils-only aspect must be trimmed"
        );
    }

    // Kills foil-marain-180483a2 (src/codec.rs:431): s_len == 1, m_len == 0, t_len > 1 preserves the single sigil
    {
        let mut aspect = AspectDigest {
            sigils: vec!["keep_sigil".into()],
            taint: (0..8)
                .map(|i| format!("taint_label_{i:02}_padding"))
                .collect(),
            motifs: Vec::new(),
            truncated: false,
        };
        fit_aspect_budget(&mut aspect, MAX_ASPECT_COMPACT_BYTES);
        assert_eq!(
            aspect.sigils.len(),
            1,
            "balanced truncation must trim taint (len > 1) before dropping the last sigil"
        );
    }

    // Kills foil-marain-834d95a5 (src/codec.rs:433): s_len == 0, m_len == 1, t_len == 1 drops taint before motif
    {
        let mut aspect = AspectDigest {
            sigils: Vec::new(),
            taint: vec!["x".repeat(80)],
            motifs: vec!["y".repeat(60)],
            truncated: false,
        };
        fit_aspect_budget(&mut aspect, MAX_ASPECT_COMPACT_BYTES);
        assert_eq!(
            aspect.motifs.len(),
            1,
            "balanced truncation with s_len=0, m_len=1, t_len=1 must drop taint before motif"
        );
        assert!(aspect.taint.is_empty());
    }

    // Kills foil-marain-2047e69f (src/codec.rs:462): 1-decimal float pads to 2 decimals
    assert_eq!(format_canonical_float(1.5), "1.50");
    assert_eq!(format_canonical_float(0.1), "0.10");

    // Kills foil-marain-3913250f (src/codec.rs:474): standalone \n alone and \r alone rejected
    assert!(matches!(
        decode_aspect_line("@aspect sigils=[\"a\nb\"]"),
        Err(DecodeError::Syntax { ref message, .. }) if message.contains("unescaped line separator")
    ));
    assert!(matches!(
        decode_aspect_line("@aspect sigils=[\"a\rb\"]"),
        Err(DecodeError::Syntax { ref message, .. }) if message.contains("unescaped line separator")
    ));

    // Kills foil-marain-30a45341 (src/codec.rs:883): `::` must not split as file scope in v0.2.1 mode
    {
        let mut h = Header::new("v021-scope");
        h.version = Some("0.2.1".into());
        h.quarantined = Some(0);
        h.loop_signal = LoopSignal::new("ok", 1);
        let frame = Frame {
            header: h,
            body: FrameBody::Navigation(NavFrame {
                root: "src/lib.rs:root".into(),
                groups: vec![EdgeGroup {
                    provenance: Provenance::StaticExact,
                    direction: Direction::Out,
                    kind: "CALLS".into(),
                    unit: EdgeUnit::Sites,
                    total_peers: 2,
                    total_units: 2,
                    entries: vec![NavEdge::new("pkg::alpha", 1), NavEdge::new("pkg::beta", 1)],
                }],
            }),
            markers: Vec::new(),
        };
        let wire = try_encode(&frame).unwrap();
        assert!(
            !wire.contains("\n      "),
            "double-colon targets must not be grouped as file scope: {wire}"
        );
        assert!(wire.contains("\n    pkg::alpha"));
        assert!(wire.contains("\n    pkg::beta"));
    }

    // Kills foil-marain-aaab60d5 (src/codec.rs:886): leading `:` with empty file must not group in v0.2.1 mode
    {
        let mut h = Header::new("v021-empty-file");
        h.version = Some("0.2.1".into());
        h.quarantined = Some(0);
        h.loop_signal = LoopSignal::new("ok", 1);
        let frame = Frame {
            header: h,
            body: FrameBody::Navigation(NavFrame {
                root: "src/lib.rs:root".into(),
                groups: vec![EdgeGroup {
                    provenance: Provenance::StaticExact,
                    direction: Direction::Out,
                    kind: "CALLS".into(),
                    unit: EdgeUnit::Sites,
                    total_peers: 2,
                    total_units: 2,
                    entries: vec![NavEdge::new(":alpha", 1), NavEdge::new(":beta", 1)],
                }],
            }),
            markers: Vec::new(),
        };
        let wire = try_encode(&frame).unwrap();
        assert!(
            !wire.contains("\n      "),
            "empty-file targets must not be grouped as file scope: {wire}"
        );
        assert!(wire.contains("\n    :alpha"));
        assert!(wire.contains("\n    :beta"));
    }
}

/// Tycho Phase 18 Whet survivor kills in `src/codec.rs` (8/8 killed):
/// - foil-marain-21ee9f99 (`@strain window=` error message `>= 1`)
/// - foil-marain-f84965a1 (`parse_atom_list` `items.len() + 1` cap)
/// - foil-marain-2f1b3094 (4-space leaf `entries.len() + 1` cap)
/// - foil-marain-b3139ba9 (6-space leaf `entries.len() + 1` cap)
/// - foil-marain-0ee0dec1 (capped group `total_units < displayed_units + omitted` message)
/// - foil-marain-c01edfdd (uncapped group `total_units != displayed_units` message)
/// - foil-marain-36b5e73a (`nav.groups` `groups.len() + 1` cap)
/// - foil-marain-22f7aef1 (`parse_navigation` 2-space group indent check `!starts_with("  ") || starts_with("    ")`)
#[test]
fn r15_whet_r18_codec_survivor_kills() {
    use marain::limits::{MAX_ASPECT_SIGILS, MAX_EDGE_GROUPS, MAX_EDGES_PER_GROUP};

    // 1. Kills foil-marain-21ee9f99 (`>= 1` vs `> 1` in @strain window=0 error message)
    {
        let wire = "@ok/0.3 task=t updated=0 inv=[] quarantined=0 loop=ok(1)\n\
                    @strain subject=src/lib.rs score=0.10 trend=steady window=0 tremors=0";
        match decode(wire) {
            Err(DecodeError::Syntax { message, .. }) => {
                assert!(
                    message.contains(">= 1"),
                    "expected `>= 1` in @strain window=0 error, got: {message}"
                );
            }
            other => panic!("expected Syntax error for window=0, got: {other:?}"),
        }
    }

    // 2. Kills foil-marain-f84965a1 (`items.len() + 1` vs `+ 0` in parse_atom_list)
    {
        let too_many = vec!["a"; MAX_ASPECT_SIGILS + 1].join(",");
        let wire = format!(
            "@ok/0.3 task=t updated=0 inv=[] quarantined=0 loop=ok(1)\n\
             @aspect sig=[{too_many}] taint=[] motif=[]"
        );
        assert!(
            matches!(
                decode(&wire),
                Err(DecodeError::LimitExceeded {
                    field: "aspect.sigils",
                    actual,
                    max,
                }) if actual == MAX_ASPECT_SIGILS + 1 && max == MAX_ASPECT_SIGILS
            ),
            "parse_atom_list must reject MAX_ASPECT_SIGILS + 1 items"
        );
    }

    // 3. Kills foil-marain-2f1b3094 (4-space flat leaf `entries.len() + 1` vs `+ 0`)
    {
        let mut wire = format!(
            "@ok/0.3 task=t updated=0 inv=[] quarantined=0 loop=ok(1)\n@ src/lib.rs:root\n  exact out CALLS {MAX_EDGES_PER_GROUP} sites={MAX_EDGES_PER_GROUP}\n"
        );
        for i in 0..=MAX_EDGES_PER_GROUP {
            wire.push_str(&format!("    a{i}\n"));
        }
        assert!(
            matches!(
                decode(wire.trim_end_matches('\n')),
                Err(DecodeError::LimitExceeded {
                    field: "group.entries",
                    actual,
                    max,
                }) if actual == MAX_EDGES_PER_GROUP + 1 && max == MAX_EDGES_PER_GROUP
            ),
            "4-space flat leaves must enforce MAX_EDGES_PER_GROUP via entries.len() + 1"
        );
    }

    // 4. Kills foil-marain-b3139ba9 (6-space grouped leaf `entries.len() + 1` vs `+ 0`)
    {
        let mut wire = format!(
            "@ok/0.3 task=t updated=0 inv=[] quarantined=0 loop=ok(1)\n@ src/lib.rs:root\n  exact out CALLS {MAX_EDGES_PER_GROUP} sites={MAX_EDGES_PER_GROUP}\n    src/a.rs\n"
        );
        for i in 0..=MAX_EDGES_PER_GROUP {
            wire.push_str(&format!("      a{i}\n"));
        }
        assert!(
            matches!(
                decode(wire.trim_end_matches('\n')),
                Err(DecodeError::LimitExceeded {
                    field: "group.entries",
                    actual,
                    max,
                }) if actual == MAX_EDGES_PER_GROUP + 1 && max == MAX_EDGES_PER_GROUP
            ),
            "6-space grouped leaves must enforce MAX_EDGES_PER_GROUP via entries.len() + 1"
        );
    }

    // 5. Kills foil-marain-0ee0dec1 (`< displayed_units=` vs `<= displayed_units=`)
    {
        let wire = "@ok/0.3 task=t updated=0 inv=[] quarantined=0 loop=ok(1)\n@ src/lib.rs:root\n  exact out CALLS total=3 displayed=1 omitted=2 sites=2/1\n    src/a.rs:f";
        match decode(wire) {
            Err(DecodeError::InconsistentTruncation { message, .. }) => {
                assert!(
                    message.contains(" < displayed_units="),
                    "expected ` < displayed_units=` in truncation error, got: {message}"
                );
            }
            other => panic!("expected InconsistentTruncation, got: {other:?}"),
        }
    }

    // 6. Kills foil-marain-c01edfdd (`!= displayed_units=` vs `== displayed_units=`)
    {
        let wire = "@ok/0.3 task=t updated=0 inv=[] quarantined=0 loop=ok(1)\n@ src/lib.rs:root\n  exact out CALLS total=1 displayed=1 omitted=0 sites=2/1\n    src/a.rs:f";
        match decode(wire) {
            Err(DecodeError::InconsistentTruncation { message, .. }) => {
                assert!(
                    message.contains(" != displayed_units="),
                    "expected ` != displayed_units=` in uncapped error, got: {message}"
                );
            }
            other => panic!("expected InconsistentTruncation, got: {other:?}"),
        }
    }

    // 7. Kills foil-marain-36b5e73a (`groups.len() + 1` vs `+ 0` in parse_navigation)
    {
        let mut wire = String::from(
            "@ok/0.3 task=t updated=0 inv=[] quarantined=0 loop=ok(1)\n@ src/lib.rs:root\n",
        );
        for i in 0..=MAX_EDGE_GROUPS {
            wire.push_str(&format!("  exact out CALLS{i} 0 sites=0\n"));
        }
        assert!(
            matches!(
                decode(wire.trim_end_matches('\n')),
                Err(DecodeError::LimitExceeded {
                    field: "nav.groups",
                    actual,
                    max,
                }) if actual == MAX_EDGE_GROUPS + 1 && max == MAX_EDGE_GROUPS
            ),
            "parse_navigation must enforce MAX_EDGE_GROUPS via groups.len() + 1"
        );
    }

    // 8. Kills foil-marain-22f7aef1 (`!starts_with("  ") || starts_with("    ")` vs `&&`)
    {
        for bad_group in ["    four_space_group", "zero_space_group"] {
            let wire = format!(
                "@ok/0.3 task=t updated=0 inv=[] quarantined=0 loop=ok(1)\n@ src/lib.rs:root\n{bad_group}"
            );
            match decode(&wire) {
                Err(DecodeError::Syntax { message, .. }) => {
                    assert!(
                        message.contains("expected 2-space indented edge group header"),
                        "expected 2-space indent syntax error for `{bad_group}`, got: {message}"
                    );
                }
                other => panic!("expected Syntax error for `{bad_group}`, got: {other:?}"),
            }
        }
    }
}

/// Kills all 6 killable Tycho Phase 27 marain mutants:
/// - foil-marain-cd67449c (src/scry.rs: w > 0.0 -> w >= 0.0 on @unknown wager=Some(0.0))
/// - foil-marain-93588946 (src/model.rs: effective_wager is_finite && range -> ||)
/// - foil-marain-c9aef211 (src/atom.rs: ASCII_UNQUOTED_ATOM i < 0x7f -> i <= 0x7f)
/// - foil-marain-597c61f4 (src/binary.rs: w.buf.len() > MAX_FRAME_BYTES -> >=)
/// - foil-marain-638028d3 (src/atom.rs: is_unquoted_atom_char code < 128 -> <= 128)
/// - foil-marain-53d9794d (src/model.rs: is_valid_symbolic_error_code len <= MAX_ERROR_CODE_LEN -> <)
#[test]
fn tycho_p27_whet_survivor_kills() {
    use marain::atom::is_unquoted_atom_char;
    use marain::limits::{MAX_ERROR_CODE_LEN, MAX_FRAME_BYTES, MAX_STRING_BYTES};
    use marain::{ScryPrimitive, is_valid_symbolic_error_code, project_to_scry};

    // 1. Kills foil-marain-cd67449c: @unknown frame with wager=Some(0.0) must NOT emit E_INVALID_WAGER.
    let unk_zero = Frame {
        header: Header::new("p27-wager").with_wager(0.0),
        body: FrameBody::Empty,
        markers: vec![Marker::Unknown {
            scope: "src/a.rs".into(),
            direction: None,
            kind: None,
        }],
    };
    let proj = project_to_scry(&unk_zero);
    assert_eq!(proj.wager_bps, Some(0));
    assert!(
        !proj.primitives.iter().any(|p| matches!(
            p,
            ScryPrimitive::AlertChip { code, .. } if code == "E_INVALID_WAGER"
        )),
        "wager=Some(0.0) on @unknown must not emit E_INVALID_WAGER: {proj:?}"
    );

    // 2. Kills foil-marain-93588946: out-of-range finite wager must yield effective_wager() == 0.0.
    let over_wager = Frame {
        header: Header::new("p27-over").with_wager(2.0),
        body: FrameBody::Empty,
        markers: vec![],
    };
    assert_eq!(over_wager.effective_wager(), 0.0);
    let neg_wager = Frame {
        header: Header::new("p27-neg").with_wager(-0.5),
        body: FrameBody::Empty,
        markers: vec![],
    };
    assert_eq!(neg_wager.effective_wager(), 0.0);

    // 3. Kills foil-marain-c9aef211 (0x7f DEL) and foil-marain-638028d3 (0x80 PAD).
    assert!(
        !is_unquoted_atom_char('\x7f'),
        "ASCII DEL (0x7f) must not be allowed in unquoted atoms"
    );
    assert!(
        !is_unquoted_atom_char('\u{0080}'),
        "U+0080 (code == 128) must not index into 128-entry ASCII table or be unquoted"
    );

    // 4. Kills foil-marain-53d9794d: exact MAX_ERROR_CODE_LEN (64 bytes) error code must be valid.
    let exact_err_code = format!("E_{}", "A".repeat(MAX_ERROR_CODE_LEN - 2));
    assert_eq!(exact_err_code.len(), MAX_ERROR_CODE_LEN);
    assert!(
        is_valid_symbolic_error_code(&exact_err_code),
        "exact MAX_ERROR_CODE_LEN symbolic error code must be accepted"
    );

    // 5. Kills foil-marain-597c61f4: exact MAX_FRAME_BYTES MRN3 binary frame with text_bytes <= MAX_FRAME_BYTES.
    // Minimal SymbolRecord takes 33 bytes in MRN3 binary vs 11 bytes in text, so 4x ~1MiB previews
    // plus minimal SymbolRecords let binary hit MAX_FRAME_BYTES while canonical text stays strictly below it.
    let mut syms: Vec<SymbolRecord> = Vec::new();
    for _ in 0..3 {
        let mut s = SymbolRecord::new("a", None, "b", 1, 1);
        s.body_preview = Some("x".repeat(MAX_STRING_BYTES));
        syms.push(s);
    }
    // Add 3200 minimal symbols (3200 * 33 = 105,600 B binary vs 3200 * 11 = 35,200 B text).
    for _ in 0..3200 {
        syms.push(SymbolRecord::new("a", None, "b", 1, 1));
    }
    // Add a 4th preview symbol sized so the total binary length is EXACTLY MAX_FRAME_BYTES.
    let mut probe_sym = SymbolRecord::new("a", None, "b", 1, 1);
    probe_sym.body_preview = Some(String::new());
    syms.push(probe_sym);
    let mut frame = Frame {
        header: Header::new("p27-exact"),
        body: FrameBody::Symbols(syms),
        markers: vec![],
    };
    let base_len = encode_binary(&frame).unwrap().len();
    let pad = MAX_FRAME_BYTES - base_len;
    assert!(
        pad <= MAX_STRING_BYTES,
        "remaining pad {pad} must fit within MAX_STRING_BYTES"
    );
    if let FrameBody::Symbols(ref mut list) = frame.body {
        list.last_mut().unwrap().body_preview = Some("z".repeat(pad));
    }
    let exact_bin = encode_binary(&frame).expect("exact MAX_FRAME_BYTES binary frame must succeed");
    assert_eq!(exact_bin.len(), MAX_FRAME_BYTES);
    assert_eq!(decode_binary(&exact_bin).unwrap(), frame);
}
