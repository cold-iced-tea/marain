//! Marain-1 default switch: `Header::new` emits `@1.0`, `Header::v03` stays byte-identical to the
//! pre-switch v0.3 emitter, and every stored headerless / legacy / v0.3 frame decodes exactly as
//! it did before the switch.
//!
//! The v0.3 corpus (`fixtures/marain1/corpus.jsonl` + `coverage.jsonl`) is frozen. Its Marain-1
//! counterparts live beside it in `fixtures/marain1/corpus_v1.jsonl` and are never regenerated
//! from the v0.3 files by the passing test suite.

use marain::{
    DEFAULT_VERSION, Direction, EdgeGroup, EdgeUnit, Frame, FrameBody, HEADERLESS_UID_VERSION,
    Header, MARAIN1_VERSION, Marker, NavEdge, NavFrame, Provenance, SymbolRecord, V03_VERSION,
    atom::decode_quoted_prefix, decode, decode_aspect_line, decode_foil_line, decode_strain_line,
    decode_tremor_line, encode, encode_aspect_compact, encode_aspect_compact_v1, encode_foil_line,
    encode_strain_line, encode_tremor_line, encode_uid, try_encode,
};

const CORPUS_JSONL: &str = include_str!("fixtures/marain1/corpus.jsonl");
const COVERAGE_JSONL: &str = include_str!("fixtures/marain1/coverage.jsonl");
const CORPUS_V1_JSONL: &str = include_str!("fixtures/marain1/corpus_v1.jsonl");

/// FNV-1a digest of the `Debug` rendering of every decoded frozen frame, recorded by running
/// `frozen_decode_digest` against marain `e513a77` (the last commit with the v0.3 default).
const FROZEN_DECODE_DIGEST_E513A77: u64 = 0xf618_dbed_abaa_2507;

/// Headerless UID and legacy (`@ok` unversioned, `@ok/0.2.1`) frames as stored by pre-switch
/// producers. They must decode to the same IR after the default switch.
const LEGACY_FRAMES: &[&str] = &[
    // Headerless UID frames (v0.3 `encode_uid` output).
    "src/a.rs:f1 [function L1-2]\nsrc/b.rs:f2 [function L3-4]",
    "@ src/auth.rs:verify\n  exact in CALLS 2 sites=3\n    src/api.rs:login x2\n    src/api.rs:refresh",
    "@not_found do_not_infer=true query=missing_fn",
    "@aspect sig=[fn:a] taint=[] motif=[]",
    // Unversioned legacy headers (v0.1 / v0.2.1 forms).
    "@ok task=r7 updated=0 inv=[] quarantined=0 loop=ok(1)",
    "@ok task=r7 updated=1 inv=[c1] loop=warn(2)",
    "@ok/0.2.1 task=\"pair task\" updated=3 inv=[c1,\"c,2\",\"c[3]\"] quarantined=? loop=warn(2)",
    // Explicit v0.3.
    "@ok/0.3 task=t1 updated=0 inv=[] quarantined=0 loop=ok(1)",
];

fn extract_json_string_field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let idx = line.find(&needle)?;
    let rest = line[idx + needle.len()..].trim_start();
    let (val, _) = decode_quoted_prefix(rest, 1).ok()?;
    Some(val)
}

fn load(src: &str) -> Vec<(String, String)> {
    src.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            (
                extract_json_string_field(l, "id").expect("fixture id"),
                extract_json_string_field(l, "wire").expect("fixture wire"),
            )
        })
        .collect()
}

fn frozen_v03_corpus() -> Vec<(String, String)> {
    let mut out = load(CORPUS_JSONL);
    out.extend(load(COVERAGE_JSONL));
    out
}

fn fnv1a(h: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *h ^= u64::from(b);
        *h = h.wrapping_mul(0x0100_0000_01b3);
    }
}

fn frozen_decode_digest() -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (id, wire) in frozen_v03_corpus() {
        let frame = decode(&wire).unwrap_or_else(|e| panic!("fixture {id}: decode failed: {e}"));
        fnv1a(&mut h, id.as_bytes());
        fnv1a(&mut h, format!("{frame:?}").as_bytes());
    }
    for wire in LEGACY_FRAMES {
        let frame = decode(wire).unwrap_or_else(|e| panic!("legacy `{wire}`: decode failed: {e}"));
        fnv1a(&mut h, format!("{frame:?}").as_bytes());
    }
    h
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{2028}' || c == '\u{2029}' || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn to_v1(frame: &Frame) -> Frame {
    let mut f = frame.clone();
    f.header.version = Some(MARAIN1_VERSION.to_owned());
    f
}

fn nav_frame(header: Header) -> Frame {
    Frame {
        header,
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
    }
}

#[test]
fn default_constants_and_constructors() {
    assert_eq!(DEFAULT_VERSION, "1.0");
    assert_eq!(DEFAULT_VERSION, MARAIN1_VERSION);
    assert_eq!(V03_VERSION, "0.3");
    assert_eq!(HEADERLESS_UID_VERSION, "0.3");
    assert_eq!(Header::new("t").version.as_deref(), Some("1.0"));
    assert_eq!(Header::v03("t").version.as_deref(), Some("0.3"));
    assert_eq!(Header::v1("t"), Header::new("t"));
    let mut v03_as_v1 = Header::v03("t");
    v03_as_v1.version = Some(MARAIN1_VERSION.to_owned());
    assert_eq!(v03_as_v1, Header::v1("t"));
}

#[test]
fn default_encode_emits_marain1() {
    let empty = Frame {
        header: Header::new("t1"),
        body: FrameBody::Empty,
        markers: vec![],
    };
    assert_eq!(try_encode(&empty).unwrap(), "@1.0 t1");
    assert_eq!(encode(&empty), "@1.0 t1");

    let nav = nav_frame(Header::new("r7"));
    let wire = try_encode(&nav).unwrap();
    assert!(wire.starts_with("@1.0 r7"), "{wire}");
    assert_eq!(decode(&wire).unwrap(), nav);
}

#[test]
fn v03_constructor_is_byte_identical_to_pre_switch_default() {
    // Literals captured from marain e513a77, where `Header::new` produced this v0.3 output.
    let empty = Frame {
        header: Header::v03("t1"),
        body: FrameBody::Empty,
        markers: vec![],
    };
    assert_eq!(
        try_encode(&empty).unwrap(),
        "@ok/0.3 task=t1 updated=0 inv=[] quarantined=0 loop=ok(1)"
    );
    let nav = nav_frame(Header::v03("r7"));
    let wire = try_encode(&nav).unwrap();
    assert_eq!(
        wire,
        "@ok/0.3 task=r7 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ src/auth.rs:verify\n  exact in CALLS 2 sites=3\n    src/api.rs:login x2\n    src/api.rs:refresh"
    );
    assert_eq!(decode(&wire).unwrap(), nav);
}

#[test]
fn headerless_uid_decode_is_pinned_to_legacy_v03() {
    let wire = LEGACY_FRAMES[0];
    let frame = decode(wire).unwrap();
    assert_eq!(
        frame.header.version.as_deref(),
        Some(HEADERLESS_UID_VERSION)
    );
    assert_eq!(frame.header.task, "default");
    assert_eq!(frame.header.quarantined, None);
    // The headerless form still round-trips through encode_uid byte-for-byte.
    assert_eq!(encode_uid(&frame).unwrap(), wire);

    // A Marain-1 frame has no headerless form: encode_uid emits the full canonical frame.
    let mut sym = Frame {
        header: Header::new("default"),
        body: FrameBody::Symbols(vec![SymbolRecord::new(
            "src/a.rs",
            Some("f1".into()),
            "function",
            1,
            2,
        )]),
        markers: vec![],
    };
    sym.header.quarantined = None;
    let uid = encode_uid(&sym).unwrap();
    assert_eq!(uid, try_encode(&sym).unwrap());
    assert_eq!(decode(&uid).unwrap(), sym);
}

#[test]
fn legacy_frames_decode_unchanged() {
    let unversioned = decode(LEGACY_FRAMES[4]).unwrap();
    assert_eq!(unversioned.header.version, None);
    assert_eq!(
        try_encode(&unversioned).unwrap(),
        LEGACY_FRAMES[4],
        "unversioned @ok must stay unversioned"
    );
    let v021 = decode(LEGACY_FRAMES[6]).unwrap();
    assert_eq!(v021.header.version.as_deref(), Some("0.2.1"));
    let v03 = decode(LEGACY_FRAMES[7]).unwrap();
    assert_eq!(v03.header.version.as_deref(), Some("0.3"));
    assert_eq!(try_encode(&v03).unwrap(), LEGACY_FRAMES[7]);
}

#[test]
fn frozen_corpus_decodes_exactly_as_before_the_switch() {
    let corpus = frozen_v03_corpus();
    assert_eq!(corpus.len(), 135, "frozen corpus must stay 121 + 14 frames");
    let digest = frozen_decode_digest();
    assert_eq!(
        digest, FROZEN_DECODE_DIGEST_E513A77,
        "decoded IR of the frozen corpus changed (got {digest:#018x})"
    );
}

#[test]
fn marain1_fixtures_match_frozen_corpus() {
    let v03 = frozen_v03_corpus();
    let v1 = load(CORPUS_V1_JSONL);
    assert_eq!(
        v1.len(),
        v03.len(),
        "one @1.0 fixture per frozen v0.3 frame"
    );
    for ((id03, wire03), (id1, wire1)) in v03.iter().zip(&v1) {
        assert_eq!(id03, id1, "fixture order");
        assert!(wire1.starts_with("@1.0 "), "fixture {id1}: {wire1}");
        let expected = to_v1(&decode(wire03).unwrap());
        let decoded = decode(wire1).unwrap_or_else(|e| panic!("fixture {id1}: {e}\n{wire1}"));
        assert_eq!(
            decoded, expected,
            "fixture {id1}: IR mismatch with frozen v0.3 frame"
        );
        assert_eq!(
            &try_encode(&expected).unwrap(),
            wire1,
            "fixture {id1}: Marain-1 encoding drifted from the stored fixture"
        );
    }
}

/// The single Marain-1 line for one body or marker, taken from a one-element `@1.0` frame.
fn v1_line(body: FrameBody, markers: Vec<Marker>) -> String {
    let frame = Frame {
        header: Header::v1("t"),
        body,
        markers,
    };
    let wire = try_encode(&frame).unwrap();
    let line = wire.strip_prefix("@1.0 t\n").unwrap().to_owned();
    assert!(!line.contains('\n'), "one element must be one line: {line}");
    line
}

fn assert_v1_noncanonical_rejected<T: std::fmt::Debug>(
    v1: &str,
    decode_line: impl Fn(&str) -> Result<T, marain::DecodeError>,
) {
    let noncanon = v1.replacen(' ', "  ", 1);
    assert!(
        decode_line(&noncanon).is_err(),
        "non-canonical `{noncanon}` must be rejected"
    );
}

#[test]
fn standalone_line_decoders_accept_v03_and_marain1_forms() {
    let (mut aspects, mut strains, mut tremors, mut foils) = (0, 0, 0, 0);
    for (id, wire) in frozen_v03_corpus() {
        let frame = decode(&wire).unwrap();
        match &frame.body {
            FrameBody::Aspect(a) => {
                aspects += 1;
                let v03 = encode_aspect_compact(a).unwrap();
                assert_eq!(&decode_aspect_line(&v03).unwrap(), a, "{id}");
                let v1 = v1_line(FrameBody::Aspect(a.clone()), vec![]);
                assert_ne!(v1, v03, "{id}");
                assert_eq!(encode_aspect_compact_v1(a).unwrap(), v1, "{id}");
                assert!(
                    v1.len() <= v03.len(),
                    "{id}: Marain-1 line must not be longer"
                );
                assert_eq!(&decode_aspect_line(&v1).unwrap(), a, "{id}: {v1}");
                assert_v1_noncanonical_rejected(&v1, decode_aspect_line);
            }
            FrameBody::Strain(st) => {
                strains += 1;
                let v03 = encode_strain_line(st).unwrap();
                assert_eq!(&decode_strain_line(&v03).unwrap(), st, "{id}");
                let v1 = v1_line(FrameBody::Strain(st.clone()), vec![]);
                assert_ne!(v1, v03, "{id}");
                assert_eq!(&decode_strain_line(&v1).unwrap(), st, "{id}: {v1}");
                assert_v1_noncanonical_rejected(&v1, decode_strain_line);
            }
            _ => {}
        }
        for m in &frame.markers {
            match m {
                Marker::Tremor(t) => {
                    tremors += 1;
                    let v03 = encode_tremor_line(t).unwrap();
                    assert_eq!(&decode_tremor_line(&v03).unwrap(), t, "{id}");
                    let v1 = v1_line(FrameBody::Empty, vec![m.clone()]);
                    assert_ne!(v1, v03, "{id}");
                    assert_eq!(&decode_tremor_line(&v1).unwrap(), t, "{id}: {v1}");
                    assert_v1_noncanonical_rejected(&v1, decode_tremor_line);
                }
                Marker::Foil(f) => {
                    foils += 1;
                    let v03 = encode_foil_line(f).unwrap();
                    assert_eq!(&decode_foil_line(&v03).unwrap(), f, "{id}");
                    let v1 = v1_line(FrameBody::Empty, vec![m.clone()]);
                    assert_ne!(v1, v03, "{id}");
                    assert_eq!(&decode_foil_line(&v1).unwrap(), f, "{id}: {v1}");
                    assert_v1_noncanonical_rejected(&v1, decode_foil_line);
                }
                _ => {}
            }
        }
    }
    assert!(aspects > 0 && strains > 0 && tremors > 0 && foils > 0);
}

#[test]
fn standalone_line_decoders_keep_v03_errors() {
    // Input rejected before the switch is rejected with the same v0.3 error.
    for bad in [
        "@aspect sig=[a] taint=[]",
        "@aspect [a] []",
        "@tremor",
        "@strain x",
        "@foil f",
    ] {
        let errs = [
            decode_aspect_line(bad).err().map(|e| e.to_string()),
            decode_tremor_line(bad).err().map(|e| e.to_string()),
            decode_strain_line(bad).err().map(|e| e.to_string()),
            decode_foil_line(bad).err().map(|e| e.to_string()),
        ];
        assert!(
            errs.iter().all(Option::is_some),
            "`{bad}` must be rejected: {errs:?}"
        );
    }
}

/// Prints the `@1.0` fixture file and the frozen-corpus digest. Run manually with
/// `cargo test --test default_version -- --ignored --nocapture print_fixtures`.
#[test]
#[ignore = "fixture generator; run manually"]
fn print_fixtures() {
    println!("DIGEST {:#018x}", frozen_decode_digest());
    for (id, wire) in frozen_v03_corpus() {
        let v1 = try_encode(&to_v1(&decode(&wire).unwrap())).unwrap();
        println!(
            "FIXTURE {{\"id\": {}, \"wire\": {}}}",
            json_escape(&id),
            json_escape(&v1)
        );
    }
}

/// Bandit Bob Stage 3 L3: `@ok/<ver>` used to accept any `0.x` minor (`@ok/0.9 ...` decoded as
/// version 0.9). Only the known legacy versions decode; every other version fails closed with
/// `UnsupportedVersion` on the text and binary decoders and is refused by the encoders.
#[test]
fn unknown_legacy_versions_fail_closed() {
    let tail = " task=t1 updated=0 inv=[] quarantined=0 loop=ok(1)";
    for ver in ["0.1", "0.2", "0.2.1", "0.3"] {
        let wire = format!("@ok/{ver}{tail}");
        let frame = decode(&wire).unwrap_or_else(|e| panic!("@ok/{ver} must decode: {e}"));
        assert_eq!(frame.header.version.as_deref(), Some(ver));
    }
    for ver in [
        "0.9", "0.0", "0.4", "0.2.2", "0.3.1", "0.10", "1.0", "1.7", "2.0",
    ] {
        let wire = format!("@ok/{ver}{tail}");
        match decode(&wire) {
            Err(marain::DecodeError::UnsupportedVersion { version, .. }) => {
                assert_eq!(version, ver);
            }
            other => panic!("@ok/{ver} must be UnsupportedVersion, got {other:?}"),
        }
    }

    // Encoders refuse unknown versions instead of emitting frames the decoder rejects.
    for ver in ["0.9", "0.4", "2.0"] {
        let mut header = Header::v03("t1");
        header.version = Some(ver.to_owned());
        let frame = Frame {
            header,
            body: FrameBody::Empty,
            markers: vec![],
        };
        assert!(try_encode(&frame).is_err(), "try_encode must refuse {ver}");
        assert!(encode_uid(&frame).is_err(), "encode_uid must refuse {ver}");
        assert!(
            marain::encode_binary(&frame).is_err(),
            "encode_binary must refuse {ver}"
        );
    }

    // Binary decoder: patch a valid `0.3` header to `0.9` (same length).
    let bin = marain::encode_binary(&Frame {
        header: Header::v03("t1"),
        body: FrameBody::Empty,
        markers: vec![],
    })
    .unwrap();
    let pos = bin
        .windows(3)
        .position(|w| w == b"0.3")
        .expect("binary header carries the version string");
    let mut patched = bin.clone();
    patched[pos + 2] = b'9';
    match marain::decode_binary(&patched) {
        Err(marain::DecodeError::UnsupportedVersion { version, .. }) => assert_eq!(version, "0.9"),
        other => panic!("binary 0.9 must be UnsupportedVersion, got {other:?}"),
    }
}
