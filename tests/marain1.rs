//! Marain-1 (v1.0, A6 "sigil rings") permanent acceptance test suite:
//! - Full 135-frame study corpus (121 real + 14 coverage) byte-for-byte round-trip
//!   and verdict parity (decode_orth, Biba integrity, sink flows, abstain, wager)
//! - Deterministic hostile-atom fuzzing (0 failures)
//! - Version dispatch (@1.0 vs @2.0/@1.7 unsupported vs @ok/0.3), rollout defaults,
//!   no-alias-layer isolation, and dangling %ring rejection

use marain::atom::decode_quoted_prefix;
use marain::{
    Confidence, DecodeError, Direction, EdgeGroup, EdgeUnit, EgoEdge, EgoMap, EgoNode, Frame,
    FrameBody, Header, Illocution, IntegritySink, MARAIN1_VERSION, Marker, NavEdge, NavFrame,
    Provenance, V03_VERSION, check_frame_integrity, classify_frame_integrity, decode,
    decode_binary, decode_orth, encode, encode_binary, encode_orth, try_encode,
};

const CORPUS_JSONL: &str = include_str!("fixtures/marain1/corpus.jsonl");
const COVERAGE_JSONL: &str = include_str!("fixtures/marain1/coverage.jsonl");

/// Minimal zero-dependency JSONL extractor for `"id"` and `"wire"` fields.
fn extract_json_string_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let idx = line.find(&needle)?;
    let rest = line[idx + needle.len()..].trim_start();
    let (val, _) = decode_quoted_prefix(rest, 1).ok()?;
    Some(val)
}

fn load_corpus() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for src in [CORPUS_JSONL, COVERAGE_JSONL] {
        for line in src.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let id = extract_json_string_field(line, "id").expect("fixture id");
            let wire = extract_json_string_field(line, "wire").expect("fixture wire");
            out.push((id, wire));
        }
    }
    out
}

fn physical_lines_outside_src(wire: &str, frame: &Frame) -> usize {
    let src_newlines = match &frame.body {
        FrameBody::Symbols(syms) => syms
            .iter()
            .filter_map(|s| s.body_preview.as_deref())
            .map(|s| s.bytes().filter(|&b| b == b'\n').count())
            .sum::<usize>(),
        FrameBody::Edit(edit) => edit
            .payload
            .as_deref()
            .map_or(0, |s| s.bytes().filter(|&b| b == b'\n').count()),
        _ => 0,
    };
    wire.bytes().filter(|&b| b == b'\n').count() - src_newlines
}

#[test]
fn marain1_corpus_roundtrip_and_verdict_parity() {
    let records = load_corpus();
    assert_eq!(records.len(), 135, "expected 121 real + 14 coverage frames");

    let all_sinks = [
        IntegritySink::AssertClaim,
        IntegritySink::OrthBoundary,
        IntegritySink::VowVerdict,
        IntegritySink::ToolDispatchArgs,
        IntegritySink::CutoverAction,
    ];

    for (id, v03_wire) in &records {
        let frame_v03 = decode(v03_wire)
            .unwrap_or_else(|e| panic!("fixture {id}: v0.3 decode failed: {e}\n{v03_wire}"));

        let mut frame_v1 = frame_v03.clone();
        frame_v1.header.version = Some(MARAIN1_VERSION.to_owned());

        let v1_wire = try_encode(&frame_v1)
            .unwrap_or_else(|e| panic!("fixture {id}: Marain-1 try_encode failed: {e}"));
        assert!(
            v1_wire.starts_with("@1.0 "),
            "fixture {id}: Marain-1 wire must start with `@1.0 `, got: {v1_wire}"
        );

        let decoded_v1 = decode(&v1_wire)
            .unwrap_or_else(|e| panic!("fixture {id}: Marain-1 decode failed: {e}\n{v1_wire}"));
        assert_eq!(
            decoded_v1, frame_v1,
            "fixture {id}: Marain-1 IR round-trip mismatch"
        );

        let reencoded_v1 = try_encode(&decoded_v1)
            .unwrap_or_else(|e| panic!("fixture {id}: Marain-1 re-encode failed: {e}"));
        assert_eq!(
            reencoded_v1, v1_wire,
            "fixture {id}: Marain-1 byte-for-byte round-trip mismatch"
        );

        // Binary IPC parity
        let bin = encode_binary(&decoded_v1).expect("binary encode");
        assert_eq!(decode_binary(&bin).expect("binary decode"), decoded_v1);

        // decode_orth parity: compare on all canonical v0.3 frames
        let v03_is_03 = frame_v03.header.version.as_deref() == Some(V03_VERSION);
        let v1_orth = decode_orth(&v1_wire);
        if v03_is_03 {
            let v03_orth = decode_orth(v03_wire);
            assert_eq!(
                v03_orth.is_ok(),
                v1_orth.is_ok(),
                "fixture {id}: decode_orth parity mismatch (v0.3={v03_orth:?}, v1.0={v1_orth:?})"
            );
            if let Ok(orth_frame) = v1_orth {
                assert_eq!(orth_frame, frame_v1);
                assert_eq!(encode_orth(&orth_frame).unwrap(), v1_wire);
            }
        } else {
            let has_hearsay = frame_v1
                .markers
                .iter()
                .any(|m| matches!(m, Marker::Hearsay(_)));
            assert_eq!(
                v1_orth.is_ok(),
                !has_hearsay,
                "fixture {id}: legacy->v1 orth"
            );
        }

        // Biba integrity & effective integrity parity
        let env_v03 = classify_frame_integrity(&frame_v03);
        let env_v1 = classify_frame_integrity(&decoded_v1);
        assert_eq!(
            env_v03.integrity, env_v1.integrity,
            "fixture {id}: Biba integrity level mismatch"
        );
        assert_eq!(
            env_v03.grade, env_v1.grade,
            "fixture {id}: EpistemicGrade mismatch"
        );
        assert_eq!(
            env_v03.effective_integrity(),
            env_v1.effective_integrity(),
            "fixture {id}: effective_integrity mismatch"
        );

        // Sink flow parity across all 5 Biba sinks
        for sink in all_sinks {
            assert_eq!(
                check_frame_integrity(&frame_v03, sink).is_ok(),
                check_frame_integrity(&decoded_v1, sink).is_ok(),
                "fixture {id}: sink {sink:?} flow parity mismatch"
            );
        }

        // Abstain, wager, illocution contradiction, and quarantine evidence parity
        assert_eq!(
            frame_v03.is_unknown_abstain(),
            decoded_v1.is_unknown_abstain(),
            "fixture {id}: is_unknown_abstain mismatch"
        );
        assert_eq!(
            frame_v03.effective_wager().to_bits(),
            decoded_v1.effective_wager().to_bits(),
            "fixture {id}: effective_wager mismatch"
        );
        assert_eq!(
            frame_v03.has_illocution_contradiction(),
            decoded_v1.has_illocution_contradiction(),
            "fixture {id}: has_illocution_contradiction mismatch"
        );
        assert_eq!(
            frame_v03.has_quarantined_evidence(),
            decoded_v1.has_quarantined_evidence(),
            "fixture {id}: has_quarantined_evidence mismatch"
        );
    }
}

const HOSTILE_ATOMS: &[&str] = &[
    "#x",
    ">x",
    "-x",
    "|x",
    "_init_",
    "?",
    "!x",
    "^durable",
    "=x",
    "~x",
    "+x",
    "*x",
    "*",
    "|",
    "<CALLS",
    ">CALLS",
    "=>",
    "~>",
    "+>",
    "*>",
    "<=",
    "<*",
    "%1",
    "node",
    "next",
    "in",
    "out",
    "assert",
    "petition",
    "!",
    "?x",
    "a b",
    "x\n@1.0 pwn ! 1.0",
    "x\n@ok/0.3 task=pwn act=ASSERT wager=1.00",
    "\"q",
    "retry",
    "final",
    "source",
    "x2",
    "-",
    "~",
    "durable",
    "exact",
    "sites",
    "total=3",
    "[a]",
    "e\u{2028}f",
    "\u{202e}evil",
    "C:\\x",
    "a,b",
    "(x)",
    " lead",
    "@ok",
    "@1.0",
    "!stale",
    "::",
    "a:b:c",
    "0.3",
    "1.0",
    "a.b",
    ";x",
    "$x",
    "&x",
];

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn check_mutated_roundtrip(m: &Frame, base_lines: usize, label: &str) {
    let Ok(wire) = try_encode(m) else {
        // Hostile value violated an IR invariant (e.g. non-symbolic error code or invalid hash pin).
        return;
    };
    let decoded = decode(&wire)
        .unwrap_or_else(|e| panic!("hostile fuzz decode failed ({label}): {e}\nwire:\n{wire}"));
    assert_eq!(
        decoded, *m,
        "hostile fuzz IR mismatch ({label})\nwire:\n{wire}"
    );
    let reenc = try_encode(&decoded)
        .unwrap_or_else(|e| panic!("hostile fuzz re-encode failed ({label}): {e}"));
    assert_eq!(
        reenc, wire,
        "hostile fuzz canonical byte mismatch ({label})"
    );
    let lines = physical_lines_outside_src(&wire, &decoded);
    assert_eq!(
        lines, base_lines,
        "hostile fuzz line-count injection ({label}): expected {base_lines}, got {lines}\nwire:\n{wire}"
    );
}

fn run_hostile_atom_fuzz(max_hostile_per_slot: usize) -> usize {
    let records = load_corpus();
    let mut rng: u64 = 0x5EED_CAFE_1234_5678;
    let mut cases = 0usize;

    for (id, v03_wire) in &records {
        let mut frame = decode(v03_wire).unwrap();
        frame.header.version = Some(MARAIN1_VERSION.to_owned());
        let base_wire = try_encode(&frame).unwrap();
        let base_lines = physical_lines_outside_src(&base_wire, &frame);

        let sample_hostile = |rng: &mut u64| -> Vec<&'static str> {
            if max_hostile_per_slot >= HOSTILE_ATOMS.len() {
                HOSTILE_ATOMS.to_vec()
            } else {
                let mut v = Vec::with_capacity(max_hostile_per_slot);
                for _ in 0..max_hostile_per_slot {
                    let idx = (xorshift64(rng) as usize) % HOSTILE_ATOMS.len();
                    v.push(HOSTILE_ATOMS[idx]);
                }
                v
            }
        };

        // 1. Header task
        for h in sample_hostile(&mut rng) {
            let mut m = frame.clone();
            m.header.task = h.to_owned();
            check_mutated_roundtrip(&m, base_lines, &format!("{id}:header.task={h:?}"));
            cases += 1;
        }

        // 2. Body fields
        match &frame.body {
            FrameBody::Symbols(syms) => {
                if !syms.is_empty() {
                    for h in sample_hostile(&mut rng) {
                        let mut m = frame.clone();
                        if let FrameBody::Symbols(ref mut s) = m.body {
                            s[0].file = h.to_owned();
                        }
                        check_mutated_roundtrip(&m, base_lines, &format!("{id}:sym.file={h:?}"));
                        cases += 1;

                        let mut m2 = frame.clone();
                        if let FrameBody::Symbols(ref mut s) = m2.body
                            && s[0].signature.is_some()
                        {
                            s[0].signature = Some(h.to_owned());
                            check_mutated_roundtrip(
                                &m2,
                                base_lines,
                                &format!("{id}:sym.sig={h:?}"),
                            );
                            cases += 1;
                        }
                    }
                }
            }
            FrameBody::Navigation(nav) => {
                for h in sample_hostile(&mut rng) {
                    let mut m = frame.clone();
                    if let FrameBody::Navigation(ref mut n) = m.body {
                        n.root = h.to_owned();
                    }
                    check_mutated_roundtrip(&m, base_lines, &format!("{id}:nav.root={h:?}"));
                    cases += 1;

                    if !nav.groups.is_empty() && !nav.groups[0].entries.is_empty() {
                        let mut m2 = frame.clone();
                        if let FrameBody::Navigation(ref mut n) = m2.body {
                            n.groups[0].entries[0].target = h.to_owned();
                        }
                        check_mutated_roundtrip(&m2, base_lines, &format!("{id}:nav.target={h:?}"));
                        cases += 1;
                    }
                }
            }
            FrameBody::NotFound { .. } => {
                for h in sample_hostile(&mut rng) {
                    let mut m = frame.clone();
                    if let FrameBody::NotFound { ref mut query, .. } = m.body {
                        *query = h.to_owned();
                    }
                    check_mutated_roundtrip(&m, base_lines, &format!("{id}:not_found={h:?}"));
                    cases += 1;
                }
            }
            FrameBody::EgoMap(ego) => {
                if !ego.nodes.is_empty() {
                    for h in sample_hostile(&mut rng) {
                        let mut m = frame.clone();
                        if let FrameBody::EgoMap(ref mut e) = m.body {
                            let old = e.nodes[0].id.clone();
                            let new_id = h.to_owned();
                            if e.focus == old {
                                e.focus = new_id.clone();
                            }
                            e.nodes[0].id = new_id.clone();
                            for edge in &mut e.edges {
                                if edge.from == old {
                                    edge.from = new_id.clone();
                                }
                                if edge.to == old {
                                    edge.to = new_id.clone();
                                }
                            }
                            for cue in &mut e.next_hops {
                                if cue.target == old {
                                    cue.target = new_id.clone();
                                }
                            }
                        }
                        check_mutated_roundtrip(&m, base_lines, &format!("{id}:ego.node={h:?}"));
                        cases += 1;
                    }
                }
            }
            FrameBody::Slice(sl) => {
                if !sl.entries.is_empty() {
                    for h in sample_hostile(&mut rng) {
                        let mut m = frame.clone();
                        if let FrameBody::Slice(ref mut s) = m.body {
                            s.entries[0].id.sym = h.to_owned();
                        }
                        check_mutated_roundtrip(&m, base_lines, &format!("{id}:slice.sym={h:?}"));
                        cases += 1;
                    }
                }
            }
            FrameBody::Strain(_) => {
                for h in sample_hostile(&mut rng) {
                    let mut m = frame.clone();
                    if let FrameBody::Strain(ref mut st) = m.body {
                        st.subject = h.to_owned();
                    }
                    check_mutated_roundtrip(&m, base_lines, &format!("{id}:strain.subj={h:?}"));
                    cases += 1;
                }
            }
            _ => {}
        }

        // 3. Markers
        if !frame.markers.is_empty() {
            for h in sample_hostile(&mut rng) {
                let mut m = frame.clone();
                match &mut m.markers[0] {
                    Marker::None { scope, kind, .. }
                    | Marker::Unknown { scope, kind, .. }
                    | Marker::Unsearched { scope, kind, .. } => {
                        *scope = h.to_owned();
                        if kind.is_some() {
                            *kind = Some(h.to_owned());
                        }
                    }
                    Marker::Hearsay(hs) => {
                        hs.claim = h.to_owned();
                    }
                    Marker::Stale { sym, .. } | Marker::Suspended { sym, .. } => {
                        *sym = h.to_owned();
                    }
                    Marker::Tally(t) => {
                        t.subject = h.to_owned();
                    }
                    Marker::Tremor(t) => {
                        t.subject = h.to_owned();
                    }
                    _ => continue,
                }
                check_mutated_roundtrip(&m, base_lines, &format!("{id}:marker0={h:?}"));
                cases += 1;
            }
        }
    }
    cases
}

#[test]
fn marain1_hostile_atom_fuzz_default() {
    let cases = run_hostile_atom_fuzz(8);
    assert!(cases >= 2000, "expected >= 2000 fuzz cases, ran {cases}");
}

#[test]
#[ignore]
fn marain1_hostile_atom_fuzz_exhaustive() {
    let cases = run_hostile_atom_fuzz(HOSTILE_ATOMS.len());
    assert!(
        cases >= 15000,
        "expected >= 15000 exhaustive fuzz cases, ran {cases}"
    );
}

#[test]
fn marain1_version_dispatch_and_unsupported_versions() {
    // @2.0, @1.7, @1.1, @0.3 (without @ok/) AND @ok/1.0, @ok/1.7, @ok/2.0 must fail with UnsupportedVersion
    for (wire, expected_ver) in [
        ("@2.0 task-a !", "2.0"),
        ("@1.7 task-b ?", "1.7"),
        ("@1.1 task-c", "1.1"),
        ("@0.3 task-d", "0.3"),
        ("@99.0.1 task-e", "99.0.1"),
        (
            "@ok/1.0 task=a updated=0 inv=[] quarantined=0 loop=ok(1)",
            "1.0",
        ),
        (
            "@ok/1.7 task=a updated=0 inv=[] quarantined=0 loop=ok(1)",
            "1.7",
        ),
        (
            "@ok/2.0 task=a updated=0 inv=[] quarantined=0 loop=ok(1)",
            "2.0",
        ),
    ] {
        let err = decode(wire).expect_err(&format!("expected UnsupportedVersion for `{wire}`"));
        assert_eq!(
            err,
            DecodeError::UnsupportedVersion {
                line: 1,
                version: expected_ver.to_owned(),
            },
            "wrong error for `{wire}`"
        );
        assert!(
            decode_orth(wire).is_err(),
            "decode_orth must reject `{wire}`"
        );
    }

    // Default rule: Header::new emits Marain-1 (@1.0); v0.3 is explicit via Header::v03;
    // None stays legacy unversioned @ok.
    let f_default = Frame {
        header: Header::new("t1"),
        body: FrameBody::Empty,
        markers: vec![],
    };
    let w_default = try_encode(&f_default).unwrap();
    assert_eq!(w_default, "@1.0 t1");
    assert_eq!(decode(&w_default).unwrap(), f_default);

    let f_v03 = Frame {
        header: Header::v03("t1"),
        body: FrameBody::Empty,
        markers: vec![],
    };
    let w_v03 = try_encode(&f_v03).unwrap();
    assert_eq!(
        w_v03,
        "@ok/0.3 task=t1 updated=0 inv=[] quarantined=0 loop=ok(1)"
    );
    assert_eq!(decode(&w_v03).unwrap(), f_v03);

    let mut f_none = f_v03.clone();
    f_none.header.version = None;
    let w_none = try_encode(&f_none).unwrap();
    assert!(w_none.starts_with("@ok task=t1 "));
    assert_eq!(decode(&w_none).unwrap(), f_none);

    let f_v1 = Frame {
        header: Header::v1("t1"),
        body: FrameBody::Empty,
        markers: vec![],
    };
    let w_v1 = try_encode(&f_v1).unwrap();
    assert_eq!(w_v1, "@1.0 t1");
    assert_eq!(decode(&w_v1).unwrap(), f_v1);
    assert_eq!(decode_orth(&w_v1).unwrap(), f_v1);
}

#[test]
fn marain1_no_alias_layer() {
    // v0.3 constructs must be rejected inside @1.0 frames
    for bad in [
        "@1.0 task=t1 updated=0 inv=[] quarantined=0 loop=ok(1)",
        "@1.0 t1 act=ASSERT",
        "@1.0 t1 quarantined=?",
        "@1.0 t1\n@none scope=src/a.rs",
        "@1.0 t1\n@unknown scope=src/a.rs",
        "@1.0 t1\n!stale sym=src/a.rs:f",
        "@1.0 t1\n@tally id=t1 kind=leyline_hash subject=a digest=0123456789abcdef",
        "@1.0 t1\n@hearsay epistemic=hearsay subject=a claim=\"hi\"",
        "@1.0 t1\n@ src/a.rs:f\n  exact in CALLS 1 sites=1\n    src/b.rs:g",
        "@1.0 t1\n@ego src/a.rs:f hops=1 nodes=1 edges=0 attention=0\n  node src/a.rs:f hop=0",
    ] {
        assert!(
            decode(bad).is_err(),
            "Marain-1 decoder must reject v0.3 alias syntax: `{bad}`"
        );
    }

    // Marain-1 sigils must be rejected inside @ok/0.3 frames
    for bad in [
        "@ok/0.3 task=t1 updated=0 inv=[] quarantined=0 loop=ok(1)\n- src/a.rs",
        "@ok/0.3 task=t1 updated=0 inv=[] quarantined=0 loop=ok(1)\n| src/a.rs",
        "@ok/0.3 task=t1 updated=0 inv=[] quarantined=0 loop=ok(1)\n_ src/a.rs",
        "@ok/0.3 task=t1 updated=0 inv=[] quarantined=0 loop=ok(1)\n#t1 leyline_hash a 0123456789abcdef",
        "@ok/0.3 task=t1 updated=0 inv=[] quarantined=0 loop=ok(1)\n> a \"hello\"",
    ] {
        assert!(
            decode(bad).is_err(),
            "v0.3 decoder must reject Marain-1 sigils: `{bad}`"
        );
    }
}

#[test]
fn marain1_dangling_and_invalid_ego_rings_rejected() {
    // Dangling %99 in edge `from`
    let bad_from = "@1.0 h1 !\n@ego a.rs:f hops=1\n  %1 a.rs:f 0\n  %99 => %1 CALLS";
    assert!(decode(bad_from).is_err());

    // Dangling %2 in edge `to`
    let bad_to = "@1.0 h1 !\n@ego a.rs:f hops=1\n  %1 a.rs:f 0\n  %1 => %2 CALLS";
    assert!(decode(bad_to).is_err());

    // Dangling %5 in attention cue
    let bad_cue = "@1.0 h1 !\n@ego a.rs:f hops=1\n  %1 a.rs:f 0\n  next %5 1 CHECK";
    assert!(decode(bad_cue).is_err());

    // Ring %0 forbidden
    let bad_zero = "@1.0 h1 !\n@ego a.rs:f hops=1\n  %0 a.rs:f 0";
    assert!(decode(bad_zero).is_err());

    // Duplicate ring %1 forbidden
    let bad_dup = "@1.0 h1 !\n@ego a.rs:f hops=1\n  %1 a.rs:f 0\n  %1 b.rs:g 1";
    assert!(decode(bad_dup).is_err());

    // Out-of-order and out-of-range rings rejected by decode() and decode_orth()
    for bad_ring in [
        "@1.0 h1 !\n@ego a.rs:f hops=1\n  %2 a.rs:f 0",
        "@1.0 h1 !\n@ego a.rs:f hops=1\n  %1 a.rs:f 0\n  %3 b.rs:g 1\n  %1 => %3 CALLS",
        "@1.0 h1 !\n@ego a.rs:f hops=1\n  %2 b.rs:g 1\n  %1 a.rs:f 0\n  %1 => %2 CALLS",
        "@1.0 h1 !\n@ego a.rs:f hops=1\n  %257 a.rs:f 0",
        "@1.0 h1 !\n@ego a.rs:f hops=1\n  %300 a.rs:f 0",
    ] {
        assert!(decode(bad_ring).is_err(), "decode must reject: {bad_ring}");
        assert!(
            decode_orth(bad_ring).is_err(),
            "decode_orth must reject: {bad_ring}"
        );
    }

    // Valid ego with ring labels round-trips cleanly
    let valid_ego = Frame {
        header: Header {
            illocution: Some(Illocution::Assert),
            ..Header::v1("h1")
        },
        body: FrameBody::EgoMap(EgoMap {
            focus: "a.rs:f".into(),
            max_hops: 1,
            nodes: vec![
                EgoNode {
                    id: "a.rs:f".into(),
                    hop: 0,
                    role: None,
                    durability: None,
                    confidence: Some(Confidence::Exact),
                },
                EgoNode {
                    id: "b.rs:g".into(),
                    hop: 1,
                    role: None,
                    durability: None,
                    confidence: Some(Confidence::Unknown),
                },
            ],
            edges: vec![EgoEdge {
                from: "b.rs:g".into(),
                to: "a.rs:f".into(),
                kind: "CALLS".into(),
                provenance: Provenance::Unknown,
                role: None,
                taint: vec![],
            }],
            next_hops: vec![],
            omitted_peers: 0,
        }),
        markers: vec![],
    };
    let wire = try_encode(&valid_ego).unwrap();
    assert!(wire.contains("  %1 =a.rs:f 0"));
    assert!(wire.contains("  %2 *b.rs:g 1"));
    assert!(wire.contains("  %2 *> %1 CALLS"));
    assert_eq!(decode_orth(&wire).unwrap(), valid_ego);
}

#[test]
fn marain1_sigil_disambiguation_and_quarantined_star() {
    let frame = Frame {
        header: Header {
            quarantined: None,
            illocution: Some(Illocution::Petition),
            ..Header::v1("q1")
        },
        body: FrameBody::Navigation(NavFrame {
            root: "src/a.rs:f".into(),
            groups: vec![EdgeGroup {
                provenance: Provenance::Unknown,
                direction: Direction::In,
                kind: "CALLS".into(),
                unit: EdgeUnit::Sites,
                total_peers: 1,
                total_units: 1,
                entries: vec![NavEdge::new("src/b.rs:g", 1)],
            }],
        }),
        markers: vec![
            Marker::Unknown {
                scope: "src/a.rs:f".into(),
                direction: Some(Direction::Out),
                kind: Some("CALLS".into()),
            },
            Marker::None {
                scope: "src/a.rs:f".into(),
                direction: None,
                kind: None,
            },
            Marker::Unsearched {
                scope: "src/a.rs:f".into(),
                direction: Some(Direction::In),
                kind: Some("TESTS".into()),
            },
        ],
    };

    let wire = encode(&frame);
    assert!(wire.starts_with("@1.0 q1 ? quarantined=*"));
    assert!(wire.contains("\n  <* CALLS\n    src/b.rs:g"));
    assert!(wire.contains("\n| src/a.rs:f > CALLS"));
    assert!(wire.contains("\n- src/a.rs:f"));
    assert!(wire.contains("\n_ src/a.rs:f < TESTS"));
    assert_eq!(decode_orth(&wire).unwrap(), frame);
    assert!(frame.is_unknown_abstain());
}

#[test]
fn marain1_stage3_bandit_bob_regressions() {
    // MEDIUM 2: decode() must reject all non-canonical @1.0 inputs (floats, defaults, over-quoted, rings)
    for non_canon in [
        // Non-canonical floats on header wager
        "@1.0 a ! 0.5",
        "@1.0 a ! 0",
        "@1.0 a ! 0.500",
        "@1.0 a ! 1e-4",
        "@1.0 a ! 0.00001",
        "@1.0 a ! 1E-5",
        "@1.0 a ! 1.0e0",
        "@1.0 a ! 4.9e-324",
        "@1.0 a ! 0.993989481592007873",
        // Non-canonical floats on @tremor value / baseline
        "@1.0 a\n@tremor retry_pressure s 1000000000000000",
        "@1.0 a\n@tremor retry_pressure s 3.00 baseline=1",
        // Explicit header defaults
        "@1.0 a quarantined=0",
        "@1.0 a loop=ok(1)",
        "@1.0 a updated=0",
        "@1.0 a inv=[]",
        // Over-quoted atoms
        "@1.0 a\n\"b\" [fn L1-2]",
        "@1.0 a\n#t1 tool_receipt a sha256:0123456789abcdef tool=\"cargo-test\"",
        "@1.0 a\n@ego \"b\" hops=0\n  %1 b 0",
        "@1.0 a\n@ \"b\"",
        "@1.0 a\nb [fn L1-2]\n@imports\n  \"use std::fmt;\"",
    ] {
        let err = decode(non_canon).expect_err(&format!(
            "decode() must reject non-canonical @1.0: `{non_canon}`"
        ));
        assert!(
            matches!(err, DecodeError::Syntax { .. }),
            "expected Syntax error for `{non_canon}`, got {err:?}"
        );
    }

    // MEDIUM 3: "%" cannot lead unquoted @ego focus or node-id atoms
    for bad_pct in [
        "@1.0 a\n@ego b hops=1\n  %1 b 0\n  %2 %1 1\n  %1 => %2 CALLS",
        "@1.0 a\n@ego %1 hops=1\n  %1 %1 0",
    ] {
        assert!(
            decode(bad_pct).is_err(),
            "unquoted % in ego focus/node-id must fail: `{bad_pct}`"
        );
        assert!(
            decode_orth(bad_pct).is_err(),
            "decode_orth must reject unquoted % in ego focus/node-id: `{bad_pct}`"
        );
    }
    // Round-trip when %1 IS legitimately a symbol name: encoder quotes it cleanly
    let pct_ego = Frame {
        header: Header::v1("a"),
        body: FrameBody::EgoMap(EgoMap {
            focus: "%1".into(),
            max_hops: 1,
            nodes: vec![
                EgoNode {
                    id: "%1".into(),
                    hop: 0,
                    role: None,
                    durability: None,
                    confidence: None,
                },
                EgoNode {
                    id: "%2".into(),
                    hop: 1,
                    role: None,
                    durability: None,
                    confidence: None,
                },
            ],
            edges: vec![EgoEdge {
                from: "%1".into(),
                to: "%2".into(),
                kind: "CALLS".into(),
                provenance: Provenance::StaticExact,
                role: None,
                taint: vec![],
            }],
            next_hops: vec![],
            omitted_peers: 0,
        }),
        markers: vec![],
    };
    let pct_wire = try_encode(&pct_ego).unwrap();
    assert!(pct_wire.contains("@ego \"%1\" hops=1"));
    assert!(pct_wire.contains("  %1 \"%1\" 0"));
    assert!(pct_wire.contains("  %2 \"%2\" 1"));
    assert_eq!(decode_orth(&pct_wire).unwrap(), pct_ego);

    // LOW 4: leading "?" or "*" unquoted rejected in task, nav-focus, leaf, top-level file, absence scope
    for bad_sigil in [
        "@1.0 ?a",
        "@1.0 *a",
        "@1.0 a\n@ ?b",
        "@1.0 a\n@ *b",
        "@1.0 a\n@ r\n  <= CALLS\n    *c source",
        "@1.0 a\n@ r\n  <= CALLS\n    ?c source",
        "@1.0 a\n?b [fn L1-2]",
        "@1.0 a\n*b [fn L1-2]",
        "@1.0 a\n- *b",
        "@1.0 a\n- ?b",
    ] {
        assert!(
            decode(bad_sigil).is_err(),
            "unquoted ?/* sigil-led atom must be rejected: `{bad_sigil}`"
        );
    }
    // Quoted versions round-trip cleanly and encoder quotes them
    let sigil_frame = Frame {
        header: Header::v1("?a"),
        body: FrameBody::Navigation(NavFrame {
            root: "*b".into(),
            groups: vec![EdgeGroup {
                provenance: Provenance::StaticExact,
                direction: Direction::In,
                kind: "CALLS".into(),
                unit: EdgeUnit::Sites,
                total_peers: 1,
                total_units: 1,
                entries: vec![NavEdge::new("*c", 1)],
            }],
        }),
        markers: vec![Marker::None {
            scope: "*b".into(),
            direction: None,
            kind: None,
        }],
    };
    let sigil_wire = try_encode(&sigil_frame).unwrap();
    assert_eq!(
        sigil_wire,
        "@1.0 \"?a\"\n@ \"*b\"\n  <= CALLS\n    \"*c\"\n- \"*b\""
    );
    assert_eq!(decode_orth(&sigil_wire).unwrap(), sigil_frame);

    // Shared ?*% lead-exclusion set across ALL Marain-1 subject/scope/kind/file/focus slots
    for bad_shared in [
        "@1.0 a\n@not_found ?x",
        "@1.0 a\n@not_found %1",
        "@1.0 a\n@stale *x",
        "@1.0 a\n#t1 tool_receipt ?x sha256:0123456789abcdef tool=t",
        "@1.0 a\n@strain ?x 0.50 rising window=10 tremors=1 top=retry_pressure",
        "@1.0 a\n@tremor retry_pressure ?x 1.00",
        "@1.0 a\n@slice ?q",
        "@1.0 a\n@slice s1\n  ?f::g::h:i j",
        "@1.0 a\n@edit ?x replace sig=0123456789abcdef body=fedcba9876543210 new_body=1111111111111111",
        "@1.0 a\n@ego b hops=1\n  %1 b 0\n  %2 c 1\n  %1 => %2 ?CALLS",
        "@1.0 a\n@ego b hops=1\n  %1 b 0\n  %2 c 1\n  %1 => %2 CALLS\n  next %2 1 ?X",
        "@1.0 a\n@ r\n  <= CALLS\n    %1",
        "@1.0 a\n%1 [fn L1-2]",
        "@1.0 a\n@ego *s.py hops=1\n  %1 \"*s.py\" 0",
    ] {
        assert!(
            decode(bad_shared).is_err(),
            "shared ?*% lead exclusion must reject unquoted: `{bad_shared}`"
        );
        assert!(
            decode_orth(bad_shared).is_err(),
            "decode_orth must reject unquoted: `{bad_shared}`"
        );
    }
    // Quoted counterparts round-trip cleanly through decode_orth
    for good_quoted in [
        "@1.0 a\n@not_found \"?x\"",
        "@1.0 a\n@not_found \"%1\"",
        "@1.0 a\n@stale \"*x\"",
        "@1.0 a\n#t1 tool_receipt \"?x\" sha256:0123456789abcdef tool=t",
        "@1.0 a\n@strain \"?x\" 0.50 rising window=10 tremors=1 top=retry_pressure",
        "@1.0 a\n@tremor retry_pressure \"?x\" 1.00",
        "@1.0 a\n@slice \"?q\"",
        "@1.0 a\n@slice s1\n  \"?f\"::g::h:i j",
        "@1.0 a\n@edit \"?x\" replace sig=0123456789abcdef body=fedcba9876543210 new_body=1111111111111111",
        "@1.0 a\n@ego b hops=1\n  %1 b 0\n  %2 c 1\n  %1 => %2 \"?CALLS\"",
        "@1.0 a\n@ego b hops=1\n  %1 b 0\n  %2 c 1\n  %1 => %2 CALLS\n  next %2 1 \"?X\"",
        "@1.0 a\n@ r\n  <= CALLS\n    \"%1\"",
        "@1.0 a\n\"%1\" [fn L1-2]",
        "@1.0 a\n@ego \"*s.py\" hops=1\n  %1 \"*s.py\" 0",
    ] {
        let f = decode_orth(good_quoted)
            .unwrap_or_else(|e| panic!("quoted form must pass decode_orth: `{good_quoted}`: {e}"));
        assert_eq!(encode_orth(&f).unwrap(), good_quoted);
    }
}
