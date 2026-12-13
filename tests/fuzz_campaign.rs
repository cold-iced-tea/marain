use marain::{
    AspectDigest, Confidence, CutoverState, Direction, Durability, EdgeGroup, EdgeUnit, EditFrame,
    EgoEdge, EgoMap, EgoNode, FederatedId, FederatedSlice, Foil, Frame, FrameBody, Header, Hearsay,
    Illocution, Marker, MatchKind, NavEdge, NavFrame, Provenance, SliceEntry, StagedCutover,
    Strain, StrainTrend, SymbolRecord, SymbolicError, Tally, TallyKind, Tremor, TremorKind, decode,
    decode_aspect_line, decode_binary, decode_foil_line, decode_orth, decode_strain_line,
    decode_tremor_line, encode_binary, encode_orth, try_encode,
};

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_usize(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
    fn next_byte(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }
}

fn sample_frames() -> Vec<Frame> {
    vec![
        Frame {
            header: Header::new("t1")
                .with_illocution(Illocution::Assert)
                .with_wager(0.75),
            body: FrameBody::Symbols(vec![SymbolRecord {
                is_primary: true,
                symbol: Some("src/lib.rs:foo".into()),
                kind: "function".into(),
                file: "src/lib.rs".into(),
                start_line: 1,
                end_line: 3,
                signature: Some("pub fn foo()".into()),
                sig_hash: Some("a1b2c3d4".into()),
                body_hash: Some("e5f6a7b8".into()),
                doc_hash: Some("01234567".into()),
                quarantined: false,
                match_kind: Some(MatchKind::Body),
                durability: Some(Durability::Normal),
                confidence: Some(Confidence::Exact),
                imports: vec!["use std::io;".into()],
                body_preview: Some("pub fn foo() {\r\n    let x = 1;\r\n}".into()),
            }]),
            markers: vec![
                Marker::Tally(Tally {
                    tally_id: "t-1".into(),
                    kind: TallyKind::LeylineHash,
                    subject: "src/lib.rs:foo".into(),
                    digest: "blake3:0123456789abcdef".into(),
                    tool: None,
                    run_id: None,
                }),
                Marker::Foil(Foil {
                    foil_id: "f-1".into(),
                    sim: true,
                    target_symbol: "src/lib.rs:foo".into(),
                    mutation_kind: "flip".into(),
                    digest: "blake3:fedcba9876543210".into(),
                }),
                Marker::Tremor(Tremor {
                    kind: TremorKind::RetryPressure,
                    subject: "src/lib.rs:foo".into(),
                    value: 0.25,
                    aspect_digest: None,
                    run_id: Some("r1".into()),
                    model: Some("m1".into()),
                    baseline: Some(0.1),
                }),
            ],
        },
        Frame {
            header: Header::new("t2").with_illocution(Illocution::Petition),
            body: FrameBody::Aspect(AspectDigest {
                sigils: vec!["fn:foo".into()],
                taint: vec!["guard".into()],
                motifs: vec!["01234567".into()],
                truncated: false,
            }),
            markers: vec![],
        },
        Frame {
            header: Header::new("t3"),
            body: FrameBody::Strain(Strain {
                subject: "src/lib.rs:foo".into(),
                score: 0.42,
                trend: StrainTrend::Rising,
                window: 20,
                tremor_count: 3,
                top_kind: Some(TremorKind::ManaNearCeiling),
            }),
            markers: vec![],
        },
        Frame {
            header: Header::new("t4"),
            body: FrameBody::Edit(EditFrame {
                symbol_id: "src/lib.rs:foo".into(),
                expected_sig_hash: "aaaa1111".into(),
                expected_body_hash: "bbbb2222".into(),
                patch_kind: "replace".into(),
                new_sig_hash: Some("cccc3333".into()),
                new_body_hash: Some("dddd4444".into()),
                cutover: Some(StagedCutover {
                    staged_cutover_id: "s1".into(),
                    symbol_id: "src/lib.rs:foo".into(),
                    signature_hash: "aaaa1111".into(),
                    body_hash: "bbbb2222".into(),
                    pre_hash: "bbbb2222".into(),
                    post_hash: "dddd4444".into(),
                    cutover_state: CutoverState::Staged,
                }),
                payload: Some("line1\r\nline2\u{2028}line3".into()),
            }),
            markers: vec![],
        },
        Frame {
            header: Header::new("t5"),
            body: FrameBody::Navigation(NavFrame {
                root: "src/lib.rs:foo".into(),
                groups: vec![EdgeGroup {
                    direction: Direction::Out,
                    kind: "CALLS".into(),
                    provenance: Provenance::StaticExact,
                    total_peers: 1,
                    total_units: 2,
                    unit: EdgeUnit::Sites,
                    entries: vec![NavEdge {
                        target: "src/lib.rs:bar".into(),
                        count: 2,
                        cpg_role: None,
                        taint: vec!["guard".into()],
                    }],
                }],
            }),
            markers: vec![],
        },
        Frame {
            header: Header::new("t6"),
            body: FrameBody::EgoMap(EgoMap {
                focus: "src/lib.rs:foo".into(),
                max_hops: 2,
                nodes: vec![
                    EgoNode {
                        id: "src/lib.rs:foo".into(),
                        hop: 0,
                        role: None,
                        durability: Some(Durability::Normal),
                        confidence: Some(Confidence::Exact),
                    },
                    EgoNode {
                        id: "src/lib.rs:bar".into(),
                        hop: 1,
                        role: None,
                        durability: Some(Durability::Normal),
                        confidence: Some(Confidence::Exact),
                    },
                ],
                edges: vec![EgoEdge {
                    from: "src/lib.rs:foo".into(),
                    to: "src/lib.rs:bar".into(),
                    kind: "CALLS".into(),
                    provenance: Provenance::StaticExact,
                    role: None,
                    taint: vec![],
                }],
                next_hops: vec![],
                omitted_peers: 0,
            }),
            markers: vec![],
        },
        Frame {
            header: Header::new("t7"),
            body: FrameBody::Slice(FederatedSlice {
                slice_id: "sl-1".into(),
                durability: Durability::Normal,
                confidence: Confidence::Exact,
                total_items: 1,
                entries: vec![SliceEntry {
                    id: FederatedId::new("repo", "pkg", "src/lib.rs", "foo"),
                    kind: "function".into(),
                    confidence: Confidence::Exact,
                    role: None,
                }],
            }),
            markers: vec![],
        },
        Frame {
            header: Header::new("t8"),
            body: FrameBody::Error(SymbolicError {
                illocution: Illocution::Assert,
                code: "E_NOT_FOUND".into(),
                subject: Some("src/lib.rs:foo".into()),
                retryable: false,
            }),
            markers: vec![Marker::Hearsay(Hearsay {
                subject: "src/lib.rs".into(),
                claim: "maybe".into(),
                source: Some("bot".into()),
            })],
        },
    ]
}

#[test]
fn fuzz_10000_binary_and_text_invariants() {
    let mut rng = Rng(0x5eed_cafe_beef_1234);
    let seeds = sample_frames();
    let seed_bins: Vec<Vec<u8>> = seeds
        .iter()
        .map(|f| encode_binary(f).expect("seed binary encode"))
        .collect();
    let seed_texts: Vec<String> = seeds
        .iter()
        .map(|f| try_encode(f).expect("seed text encode"))
        .collect();

    let mut binary_parity_failures = Vec::new();
    let mut text_parity_failures = Vec::new();
    let mut orth_asymmetry_failures = Vec::new();

    // 0. Check orth bijective invariant on all non-hearsay seeds (including CRLF/@src!)
    for (idx, f) in seeds.iter().enumerate() {
        if let Ok(wire) = encode_orth(f)
            && let Err(e) = decode_orth(&wire)
        {
            orth_asymmetry_failures.push(format!(
                "seed[{idx}]: encode_orth succeeded but decode_orth failed: {e}"
            ));
        }
    }

    // 1. 6,000 mutated binary inputs
    for i in 0..6_000 {
        let buf = if i % 4 == 0 {
            let len = rng.next_usize(128);
            let mut b = Vec::with_capacity(len + 5);
            if i % 8 == 0 {
                b.extend_from_slice(b"MRN3\x03");
            }
            for _ in 0..len {
                b.push(rng.next_byte());
            }
            b
        } else {
            let mut b = seed_bins[rng.next_usize(seed_bins.len())].clone();
            let mutations = 1 + rng.next_usize(4);
            for _ in 0..mutations {
                match rng.next_usize(5) {
                    0 if !b.is_empty() => {
                        let p = rng.next_usize(b.len());
                        b[p] ^= 1u8 << rng.next_usize(8);
                    }
                    1 if !b.is_empty() => {
                        let p = rng.next_usize(b.len());
                        b[p] = rng.next_byte();
                    }
                    2 if b.len() > 5 => {
                        let new_len = rng.next_usize(b.len());
                        b.truncate(new_len);
                    }
                    3 => {
                        b.push(rng.next_byte());
                    }
                    _ if b.len() >= 14 => {
                        let p = 5 + rng.next_usize(b.len() - 13);
                        match rng.next_usize(4) {
                            0 => b[p..p + 8].copy_from_slice(&f64::NAN.to_le_bytes()),
                            1 => b[p..p + 8].copy_from_slice(&f64::INFINITY.to_le_bytes()),
                            2 => b[p..p + 8].copy_from_slice(&(-0.0f64).to_le_bytes()),
                            _ => b[p..p + 4].copy_from_slice(&u32::MAX.to_le_bytes()),
                        }
                    }
                    _ => {}
                }
            }
            b
        };
        if let Ok(frame) = decode_binary(&buf) {
            if let Err(e) = encode_binary(&frame)
                && binary_parity_failures.len() < 10
            {
                binary_parity_failures.push(format!(
                    "iter={i}: decode_binary Ok but encode_binary Err({e}) for {frame:?}"
                ));
            }
            if let Err(e) = try_encode(&frame)
                && binary_parity_failures.len() < 10
            {
                binary_parity_failures.push(format!(
                    "iter={i}: decode_binary Ok but try_encode Err({e}) for {frame:?}"
                ));
            }
        }
    }

    // 2. 6,000 mutated text inputs
    let hostile_tokens = [
        "\r",
        "\n",
        "\r\n",
        "\0",
        "\x01",
        "\x1f",
        "\x7f",
        "\u{0085}",
        "\u{2028}",
        "\u{2029}",
        " wager=0.5",
        " wager=-0.0",
        " wager=NaN",
        " wager=1e-5",
        " sim=false",
        " sim=true",
        " digest=blake3:0123456789abcdef",
        " score=-0.0",
        " value=-0.0",
        " bytes=999999999",
        " bytes=0",
        " \"unterminated",
        " \\uD800",
        " []",
        " [a,b]",
        " @hearsay ",
        " @foil ",
    ];
    for i in 0..6_000 {
        let base = &seed_texts[rng.next_usize(seed_texts.len())];
        let mut s = base.clone();
        let mutations = 1 + rng.next_usize(3);
        for _ in 0..mutations {
            let tok = hostile_tokens[rng.next_usize(hostile_tokens.len())];
            let char_offsets: Vec<usize> = s.char_indices().map(|(idx, _)| idx).collect();
            if char_offsets.is_empty() {
                s.push_str(tok);
            } else {
                let pos = char_offsets[rng.next_usize(char_offsets.len())];
                match rng.next_usize(3) {
                    0 => s.insert_str(pos, tok),
                    1 => {
                        s.truncate(pos);
                        s.push_str(tok);
                    }
                    _ => {
                        let end = char_offsets[rng.next_usize(char_offsets.len())];
                        if pos < end {
                            s.replace_range(pos..end, tok);
                        }
                    }
                }
            }
        }
        let _ = decode_orth(&s);
        let _ = decode_aspect_line(&s);
        let _ = decode_tremor_line(&s);
        let _ = decode_strain_line(&s);
        let _ = decode_foil_line(&s);
        if let Ok(frame) = decode(&s) {
            if let Err(e) = try_encode(&frame)
                && text_parity_failures.len() < 10
            {
                text_parity_failures.push(format!(
                    "iter={i}: decode Ok but try_encode Err({e})\ninput={s:?}"
                ));
            }
            if let Err(e) = encode_binary(&frame)
                && text_parity_failures.len() < 10
            {
                text_parity_failures.push(format!(
                    "iter={i}: decode Ok but encode_binary Err({e})\ninput={s:?}"
                ));
            }
        }
    }

    // 3. Check float canonicalization & negative zero edge cases
    let mut float_failures = Vec::new();
    for f in [
        -0.0f64, 0.0, 1e-10, 1e-5, 0.0001, 0.5, 0.9999999, 1.0, 1e-300,
    ] {
        let frame = Frame {
            header: Header::new("flt").with_wager(f),
            body: FrameBody::Empty,
            markers: vec![],
        };
        if let Ok(wire) = encode_orth(&frame)
            && let Err(e) = decode_orth(&wire)
        {
            float_failures.push(format!("wager={f:?}: wire={wire:?} decode_orth err={e}"));
        }
    }

    assert!(
        orth_asymmetry_failures.is_empty()
            && binary_parity_failures.is_empty()
            && text_parity_failures.is_empty()
            && float_failures.is_empty(),
        "FUZZ FINDINGS:\north_asymmetry={orth_asymmetry_failures:#?}\nbinary_parity={binary_parity_failures:#?}\ntext_parity={text_parity_failures:#?}\nfloat_failures={float_failures:#?}"
    );
}

#[test]
fn fuzz_targeted_marain_edge_cases() {
    let mut findings = Vec::new();

    // 1. Duplicate attributes across all v0.3 directives
    let dup_cases = [
        "@ok/0.3 task=a task=b updated=0 inv=[] quarantined=0 loop=ok(1)",
        "@ok/0.3 task=a updated=0 updated=1 inv=[] quarantined=0 loop=ok(1)",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1) wager=0.2 wager=0.3",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@tally id=t1 id=t2 kind=leyline_hash subject=a digest=blake3:0123456789abcdef",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@tally id=t1 kind=leyline_hash subject=a digest=blake3:0123456789abcdef tool=a tool=b",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@hearsay subject=a subject=b claim=c",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@hearsay subject=a claim=c source=x source=y",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@tremor kind=retry_pressure subject=a value=0.1 baseline=0.0 baseline=0.1",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@tremor kind=retry_pressure subject=a value=0.1 model=m1 model=m2",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@strain subject=a score=0.1 trend=rising window=10 tremors=0 top=retry_pressure top=mana_near_ceiling",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@foil id=f1 id=f2 sim=true target=a:b kind=flip digest=blake3:0123456789abcdef",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@foil id=f1 sim=true target=a:b target=c:d kind=flip digest=blake3:0123456789abcdef",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@aspect sig=[a] sig=[b] taint=[] motif=[]",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@aspect sig=[a] taint=[] motif=[] trunc=true trunc=false",
    ];
    for case in dup_cases {
        if let Ok(f) = decode(case) {
            findings.push(format!("DUPLICATE_ATTR_ACCEPTED: {case:?} -> {f:?}"));
        }
    }

    // 2. Negative zero in decode vs decode_orth
    let neg_zero_cases = [
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1) wager=-0.0",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@strain subject=a score=-0.0 trend=rising window=10 tremors=0",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@tremor kind=retry_pressure subject=a value=-0.0",
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@tremor kind=retry_pressure subject=a value=0.1 baseline=-0.0",
    ];
    for case in neg_zero_cases {
        if decode_orth(case).is_ok() {
            findings.push(format!("NEG_ZERO_ORTH_ACCEPTED: {case:?}"));
        }
    }

    // 3. Binary decode: check whitespace-only foil_id, empty tally_id, invalid strain window=0
    {
        let f = Frame {
            header: Header::new("bin"),
            body: FrameBody::Empty,
            markers: vec![Marker::Foil(Foil {
                foil_id: "foil-1".into(),
                sim: true,
                target_symbol: "a.rs:f".into(),
                mutation_kind: "flip".into(),
                digest: "blake3:0123456789abcdef".into(),
            })],
        };
        let mut bin = encode_binary(&f).unwrap();
        let pos = bin.windows(6).position(|w| w == b"foil-1").unwrap();
        bin[pos..pos + 6].copy_from_slice(b"      ");
        if let Ok(decoded) = decode_binary(&bin)
            && (encode_binary(&decoded).is_err() || try_encode(&decoded).is_err())
        {
            findings.push(format!("BIN_WHITESPACE_FOIL_ID_BYPASS: {decoded:?}"));
        }
    }
    {
        let f = Frame {
            header: Header::new("bin"),
            body: FrameBody::Strain(Strain {
                subject: "a.rs:f".into(),
                score: 0.5,
                trend: StrainTrend::Rising,
                window: 10,
                tremor_count: 1,
                top_kind: Some(TremorKind::ManaNearCeiling),
            }),
            markers: vec![],
        };
        let mut bin = encode_binary(&f).unwrap();
        // Flip window=10 (u32 le) to 0
        let needle = 10u32.to_le_bytes();
        let pos = bin.windows(4).rposition(|w| w == needle).unwrap();
        bin[pos..pos + 4].copy_from_slice(&0u32.to_le_bytes());
        if let Ok(decoded) = decode_binary(&bin)
            && (encode_binary(&decoded).is_err() || try_encode(&decoded).is_err())
        {
            findings.push(format!("BIN_ZERO_STRAIN_WINDOW_BYPASS: {decoded:?}"));
        }
    }

    // 4. Standalone decoders: duplicate attrs & control chars
    let standalone_bad = [
        ("aspect", "@aspect sig=[a] sig=[b] taint=[] motif=[]"),
        ("aspect", "@aspect sig=[a] taint=[] motif=[]\x00"),
        (
            "tremor",
            "@tremor kind=retry_pressure subject=a value=0.1 run=r1 run=r2",
        ),
        (
            "strain",
            "@strain subject=a score=0.1 trend=rising window=10 window=20 tremors=0",
        ),
        (
            "foil",
            "@foil id=f1 sim=true target=a:b kind=flip digest=blake3:0123456789abcdef kind=flip2",
        ),
    ];
    for (kind, line) in standalone_bad {
        let ok = match kind {
            "aspect" => decode_aspect_line(line).is_ok(),
            "tremor" => decode_tremor_line(line).is_ok(),
            "strain" => decode_strain_line(line).is_ok(),
            "foil" => decode_foil_line(line).is_ok(),
            _ => false,
        };
        if ok {
            findings.push(format!("STANDALONE_ACCEPTED({kind}): {line:?}"));
        }
    }

    // 5. Text decode: @aspect with >150B compact line
    let huge_aspect = format!(
        "@ok/0.3 task=a updated=0 inv=[] quarantined=0 loop=ok(1)\n@aspect sig=[{},{},{},{},{},{},{},{}] taint=[source,transform,guard,sink] motif=[01234567,89abcdef,01234567,89abcdef]",
        "fn:aaaaaaaaaaaaaaaaaaaa",
        "fn:bbbbbbbbbbbbbbbbbbbb",
        "fn:cccccccccccccccccccc",
        "fn:dddddddddddddddddddd",
        "fn:eeeeeeeeeeeeeeeeeeee",
        "fn:ffffffffffffffffffff",
        "fn:gggggggggggggggggggg",
        "fn:hhhhhhhhhhhhhhhhhhhh",
    );
    if let Ok(f) = decode(&huge_aspect)
        && try_encode(&f).is_err()
    {
        findings.push(format!(
            "HUGE_ASPECT_TEXT_DECODE_BYPASS: len={}",
            huge_aspect.len()
        ));
    }

    assert!(
        findings.is_empty(),
        "TARGETED MARAIN FINDINGS:\n{findings:#?}"
    );
}

#[test]
fn r10_fuzz_ego_slice_markers_uid_bijection() {
    use marain::{
        AttentionCue, CpgRole, LoopSignal, encode_uid,
        limits::{MAX_FRAME_BYTES, MAX_STRING_BYTES},
    };

    let mut findings = Vec::new();

    let tricky_strings = [
        "normal_id",
        "src/lib.rs:foo",
        "a::b::c:d",
        "@directive_like",
        "!bang_like",
        "with space",
        "with\"quote\\slash",
        "with:colon::double",
        "with -> arrow",
        "with[bracket,comma](paren)",
        "bidi_\u{202e}rtl_\u{2066}lri",
        "zwsp_\u{200b}_bom_\u{feff}",
        "ctrl_\0_\x01_\x1f_\x7f_end",
        "lines_\r\n_\n_\r_\u{0085}_\u{2028}_\u{2029}_end",
        "nbsp_\u{00a0}_tab_\t_end",
    ];

    let check_bijection = |label: &str, frame: &Frame, findings: &mut Vec<String>| {
        let txt_res = try_encode(frame);
        let bin_res = encode_binary(frame);
        let uid_res = encode_uid(frame);
        let orth_res = encode_orth(frame);

        match (&txt_res, &bin_res) {
            (Ok(txt), Ok(bin)) => {
                match decode(txt) {
                    Ok(d_txt) => {
                        if d_txt != *frame {
                            findings.push(format!("{label}: text roundtrip mismatch"));
                        }
                    }
                    Err(e) => findings.push(format!(
                        "{label}: try_encode Ok but decode Err({e}) wire={txt:?}"
                    )),
                }
                match decode_binary(bin) {
                    Ok(d_bin) => {
                        if d_bin != *frame {
                            findings.push(format!("{label}: binary roundtrip mismatch"));
                        }
                    }
                    Err(e) => findings.push(format!(
                        "{label}: encode_binary Ok but decode_binary Err({e})"
                    )),
                }
                // Truncated MRN3 prefix fuzz (sample all lengths for <= 256B, else boundary + stride)
                let step = if bin.len() <= 256 {
                    1
                } else {
                    (bin.len() / 64).max(1)
                };
                for cut in (0..bin.len()).step_by(step) {
                    if let Ok(trunc_f) = decode_binary(&bin[..cut]) {
                        findings.push(format!(
                            "{label}: truncated MRN3 at {cut}/{} decoded Ok: {trunc_f:?}",
                            bin.len()
                        ));
                        break;
                    }
                }
                if bin.len() > 1 && decode_binary(&bin[..bin.len() - 1]).is_ok() {
                    findings.push(format!("{label}: truncated MRN3 at len-1 decoded Ok"));
                }
            }
            (Ok(_), Err(e)) => {
                findings.push(format!("{label}: try_encode Ok but encode_binary Err({e})"))
            }
            (Err(e), Ok(_)) => {
                findings.push(format!("{label}: encode_binary Ok but try_encode Err({e})"))
            }
            (Err(_), Err(_)) => {}
        }

        if let Ok(orth_wire) = &orth_res {
            match decode_orth(orth_wire) {
                Ok(d_orth) => {
                    if d_orth != *frame {
                        findings.push(format!("{label}: orth roundtrip mismatch"));
                    }
                    if let Ok(bin) = encode_binary(&d_orth) {
                        match decode_binary(&bin) {
                            Ok(d_bin) if d_bin == d_orth => {}
                            Ok(_) => findings.push(format!("{label}: orth->bin mismatch")),
                            Err(e) => findings.push(format!("{label}: orth->bin decode Err({e})")),
                        }
                    } else {
                        findings.push(format!("{label}: orth Ok but encode_binary Err"));
                    }
                }
                Err(e) => findings.push(format!(
                    "{label}: encode_orth Ok but decode_orth Err({e}) wire={orth_wire:?}"
                )),
            }
        }

        if let Ok(uid_wire) = &uid_res {
            if uid_wire.is_empty() {
                findings.push(format!("{label}: encode_uid returned empty string"));
            }
        } else if txt_res.is_ok() {
            findings.push(format!(
                "{label}: try_encode Ok but encode_uid Err({:?})",
                uid_res.err()
            ));
        }
    };

    // 1. @ego bijection across all tricky strings
    for (i, s) in tricky_strings.iter().enumerate() {
        let n1 = (*s).to_owned();
        let n2 = format!("n2_{s}");
        let frame = Frame {
            header: Header::new(format!("ego_{i}")),
            body: FrameBody::EgoMap(EgoMap {
                focus: n1.clone(),
                max_hops: 2,
                nodes: vec![
                    EgoNode {
                        id: n1.clone(),
                        hop: 0,
                        role: Some(CpgRole::Source),
                        durability: Some(Durability::Durable),
                        confidence: Some(Confidence::Exact),
                    },
                    EgoNode {
                        id: n2.clone(),
                        hop: 2,
                        role: Some(CpgRole::Sink),
                        durability: Some(Durability::Volatile),
                        confidence: Some(Confidence::Heuristic),
                    },
                ],
                edges: vec![EgoEdge {
                    from: n1.clone(),
                    to: n2.clone(),
                    kind: (*s).to_owned(),
                    provenance: Provenance::StaticExact,
                    role: Some(CpgRole::Transform),
                    taint: vec![(*s).to_owned(), "guard".to_owned()],
                }],
                next_hops: vec![AttentionCue {
                    target: n1.clone(),
                    priority: 7,
                    cue_code: (*s).to_owned(),
                }],
                omitted_peers: 0,
            }),
            markers: vec![],
        };
        check_bijection(&format!("ego[{i}]"), &frame, &mut findings);
    }

    // 2. @slice bijection across all tricky strings
    for (i, s) in tricky_strings.iter().enumerate() {
        let frame = Frame {
            header: Header::new(format!("slice_{i}")),
            body: FrameBody::Slice(FederatedSlice {
                slice_id: (*s).to_owned(),
                durability: Durability::Normal,
                confidence: Confidence::Heuristic,
                total_items: 5,
                entries: vec![SliceEntry {
                    id: FederatedId::new(*s, *s, *s, *s),
                    kind: (*s).to_owned(),
                    confidence: Confidence::Dynamic,
                    role: Some(CpgRole::Guard),
                }],
            }),
            markers: vec![],
        };
        check_bijection(&format!("slice[{i}]"), &frame, &mut findings);
    }

    // 3. Markers (including duplicate markers and tricky strings)
    for (i, s) in tricky_strings.iter().enumerate() {
        let m_none = Marker::None {
            scope: (*s).to_owned(),
            kind: Some((*s).to_owned()),
            direction: None,
        };
        let m_unk = Marker::Unknown {
            scope: (*s).to_owned(),
            kind: Some((*s).to_owned()),
            direction: Some(Direction::Out),
        };
        let m_unsearched = Marker::Unsearched {
            scope: (*s).to_owned(),
            kind: Some((*s).to_owned()),
            direction: Some(Direction::In),
        };
        let m_quar = Marker::Quarantined {
            sym: (*s).to_owned(),
            sig_hash: Some((*s).to_owned()),
            body_hash: Some((*s).to_owned()),
        };
        let m_stale = Marker::Stale {
            sym: (*s).to_owned(),
            reason: Some((*s).to_owned()),
        };
        let m_susp = Marker::Suspended {
            sym: (*s).to_owned(),
            reason: Some((*s).to_owned()),
        };
        let frame = Frame {
            header: Header::new(format!("mk_{i}")),
            body: FrameBody::Empty,
            markers: vec![
                m_none.clone(),
                m_none,
                m_unk.clone(),
                m_unk,
                m_unsearched,
                m_quar.clone(),
                m_quar,
                m_stale,
                m_susp,
            ],
        };
        check_bijection(&format!("markers[{i}]"), &frame, &mut findings);
    }

    // 4. encode_uid edge cases: empty/huge UIDs, default headers, v0.2.1, control chars
    {
        // Default header + default task + Empty body
        let mut h = Header::new("default");
        h.quarantined = Some(0);
        h.loop_signal = LoopSignal {
            action: "ok".into(),
            hit_count: 0,
        };
        let f_empty_task = Frame {
            header: h.clone(),
            body: FrameBody::Empty,
            markers: vec![],
        };
        check_bijection("uid_empty_task_empty_body", &f_empty_task, &mut findings);

        // Huge task up to MAX_STRING_BYTES
        let f_huge_ok = Frame {
            header: Header::new("x".repeat(MAX_STRING_BYTES)),
            body: FrameBody::Empty,
            markers: vec![],
        };
        check_bijection("uid_max_string_task", &f_huge_ok, &mut findings);

        // Over MAX_STRING_BYTES must fail in both try_encode, encode_uid, encode_binary
        let f_huge_over = Frame {
            header: Header::new("x".repeat(MAX_STRING_BYTES + 1)),
            body: FrameBody::Empty,
            markers: vec![],
        };
        if try_encode(&f_huge_over).is_ok()
            || encode_uid(&f_huge_over).is_ok()
            || encode_binary(&f_huge_over).is_ok()
        {
            findings.push("uid_over_max_string: accepted string > MAX_STRING_BYTES".to_owned());
        }

        // Control chars expanding near MAX_FRAME_BYTES in encode_binary vs try_encode
        let ctrl_str = "\0".repeat(MAX_STRING_BYTES);
        let f_ctrl_expand = Frame {
            header: Header::new("expand"),
            body: FrameBody::NotFound {
                do_not_infer: true,
                query: ctrl_str,
            },
            markers: vec![],
        };
        check_bijection("ctrl_expand_max_str", &f_ctrl_expand, &mut findings);
        const { assert!(MAX_FRAME_BYTES > MAX_STRING_BYTES) };
    }

    // 5. Empty/whitespace fields in non-@ego/@slice bodies (SymbolRecord, NavFrame, Error, NotFound, Header, Tremor, Tally, Hearsay)
    {
        let mut f_sym_empty_opt = Frame {
            header: Header::new("t"),
            body: FrameBody::Symbols(vec![SymbolRecord {
                is_primary: true,
                symbol: Some("".into()),
                kind: "fn".into(),
                file: "a.rs".into(),
                start_line: 1,
                end_line: 1,
                signature: Some("".into()),
                sig_hash: Some("".into()),
                body_hash: Some("".into()),
                doc_hash: Some("".into()),
                quarantined: false,
                match_kind: Some(MatchKind::Other("".into())),
                durability: None,
                confidence: None,
                imports: vec!["".into()],
                body_preview: Some("".into()),
            }]),
            markers: vec![],
        };
        check_bijection("sym_empty_opts", &f_sym_empty_opt, &mut findings);

        f_sym_empty_opt.header.version = Some("".into());
        check_bijection("header_empty_version", &f_sym_empty_opt, &mut findings);

        let f_nav_empty = Frame {
            header: Header::new("t"),
            body: FrameBody::Navigation(NavFrame {
                root: "".into(),
                groups: vec![EdgeGroup {
                    direction: Direction::Out,
                    kind: "".into(),
                    provenance: Provenance::StaticExact,
                    total_peers: 1,
                    total_units: 1,
                    unit: EdgeUnit::Sites,
                    entries: vec![NavEdge {
                        target: "".into(),
                        count: 1,
                        cpg_role: None,
                        taint: vec!["".into()],
                    }],
                }],
            }),
            markers: vec![],
        };
        check_bijection("nav_empty_fields", &f_nav_empty, &mut findings);
    }

    assert!(
        findings.is_empty(),
        "R10 MARAIN FUZZ FINDINGS:\n{findings:#?}"
    );
}

#[test]
#[ignore]
fn bench_marain_hot_paths() {
    use marain::encode_uid;
    use std::time::Instant;

    let body_src = "pub fn handle_request(req: &str) -> Result<usize, &'static str> {\n    if req.is_empty() { return Err(\"empty\"); }\n    Ok(req.len())\n}\n".repeat(12);
    let symbols: Vec<SymbolRecord> = (0..10)
        .map(|i| SymbolRecord {
            is_primary: i == 0,
            symbol: Some(format!("crates/core/src/mod_{i}.rs:handle_request_{i}")),
            kind: "function".into(),
            file: format!("crates/core/src/mod_{i}.rs"),
            start_line: 1 + i * 10,
            end_line: 9 + i * 10,
            signature: Some(format!(
                "pub fn handle_request_{i}(req: &str) -> Result<usize, &'static str>"
            )),
            sig_hash: Some("a1b2c3d4e5f60718".into()),
            body_hash: Some("1807f6e5d4c3b2a1".into()),
            doc_hash: Some("0123456789abcdef".into()),
            quarantined: false,
            match_kind: Some(MatchKind::Body),
            durability: Some(Durability::Durable),
            confidence: Some(Confidence::Exact),
            imports: vec!["use std::io;".into(), "use std::fmt;".into()],
            body_preview: Some(body_src.clone()),
        })
        .collect();
    let frame = Frame {
        header: Header::new("bench-task")
            .with_illocution(Illocution::Assert)
            .with_wager(0.85),
        body: FrameBody::Symbols(symbols),
        markers: vec![Marker::Tremor(Tremor {
            kind: TremorKind::RetryPressure,
            subject: "crates/core/src/mod_0.rs:handle_request_0".into(),
            value: 0.42,
            aspect_digest: None,
            run_id: Some("run-1".into()),
            model: Some("m1".into()),
            baseline: Some(0.10),
        })],
    };

    let iters = 10_000usize;
    let wire = try_encode(&frame).unwrap();
    let bin = encode_binary(&frame).unwrap();

    let t0 = Instant::now();
    let mut bytes = 0usize;
    for _ in 0..iters {
        bytes += try_encode(&frame).unwrap().len();
    }
    let d_try_enc = t0.elapsed();

    let t1 = Instant::now();
    for _ in 0..iters {
        bytes += encode_uid(&frame).unwrap().len();
    }
    let d_uid_enc = t1.elapsed();

    let t2 = Instant::now();
    for _ in 0..iters {
        bytes += encode_binary(&frame).unwrap().len();
    }
    let _d_bin_enc = t2.elapsed();

    let t3 = Instant::now();
    for _ in 0..iters {
        let f = decode(&wire).unwrap();
        bytes += f.markers.len();
    }
    let d_txt_dec = t3.elapsed();

    let mut orth_enc_runs = Vec::with_capacity(10);
    let mut bin_enc_runs = Vec::with_capacity(10);
    let mut orth_runs = Vec::with_capacity(10);
    let mut bin_runs = Vec::with_capacity(10);
    let orth_wire = encode_orth(&frame).unwrap();
    let fnv64 = |data: &[u8]| -> u64 {
        let mut h = 0xcbf29ce484222325u64;
        for &b in data {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    };
    for _ in 0..10 {
        let teo = Instant::now();
        for _ in 0..iters {
            bytes += encode_orth(&frame).unwrap().len();
        }
        orth_enc_runs.push(teo.elapsed().as_secs_f64() * 1000.0);

        let teb = Instant::now();
        for _ in 0..iters {
            bytes += encode_binary(&frame).unwrap().len();
        }
        bin_enc_runs.push(teb.elapsed().as_secs_f64() * 1000.0);

        let to = Instant::now();
        for _ in 0..iters {
            let f = decode_orth(&wire).unwrap();
            bytes += f.markers.len();
        }
        orth_runs.push(to.elapsed().as_secs_f64() * 1000.0);

        let tb = Instant::now();
        for _ in 0..iters {
            let f = decode_binary(&bin).unwrap();
            bytes += f.markers.len();
        }
        bin_runs.push(tb.elapsed().as_secs_f64() * 1000.0);
    }
    orth_enc_runs.sort_by(|a, b| a.total_cmp(b));
    bin_enc_runs.sort_by(|a, b| a.total_cmp(b));
    orth_runs.sort_by(|a, b| a.total_cmp(b));
    bin_runs.sort_by(|a, b| a.total_cmp(b));
    let orth_enc_med_ms = (orth_enc_runs[4] + orth_enc_runs[5]) / 2.0;
    let bin_enc_med_ms = (bin_enc_runs[4] + bin_enc_runs[5]) / 2.0;
    let orth_med_ms = (orth_runs[4] + orth_runs[5]) / 2.0;
    let bin_med_ms = (bin_runs[4] + bin_runs[5]) / 2.0;

    eprintln!(
        "MARAIN_BENCH iters={iters} sink={bytes} try_encode_ms={:.2} encode_uid_ms={:.2} encode_orth_med10_ms={:.2} encode_binary_med10_ms={:.2} decode_ms={:.2} decode_orth_med10_ms={:.2} decode_binary_med10_ms={:.2} orth_len={} orth_fnv64={:016x} bin_len={} bin_fnv64={:016x}",
        d_try_enc.as_secs_f64() * 1000.0,
        d_uid_enc.as_secs_f64() * 1000.0,
        orth_enc_med_ms,
        bin_enc_med_ms,
        d_txt_dec.as_secs_f64() * 1000.0,
        orth_med_ms,
        bin_med_ms,
        orth_wire.len(),
        fnv64(orth_wire.as_bytes()),
        bin.len(),
        fnv64(&bin),
    );
}
