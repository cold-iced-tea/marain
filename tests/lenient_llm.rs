//! Integration tests for Marain-1 Asymmetric I/O (lenient LLM-writer ingest).
//!
//! Verifies:
//! - v0.3 group leaf-count lookahead normalization (omitted/mismatched counts, huge untrusted counts)
//! - Marain-1 (`@1.0`) redundant `x1` leaf count normalization
//! - Marain-1 (`@1.0`) explicit lexical provenance aliases (`<heur` / `<exact`)
//! - Zero regression on strict `decode` / `decode_orth`
//! - Asymmetric round-trip invariant: `decode(&try_encode(&parse_llm(s)?)?) == parse_llm(s)?`
//! - Cross-version isolation, token boundaries, identifier/string preservation, and `LenientOptions` toggles.

use marain::{
    Confidence, CpgRole, DecodeError, Direction, EdgeUnit, Frame, FrameBody, LenientOptions,
    Provenance, decode, decode_orth, parse_llm, parse_llm_with_options, try_encode,
};

fn assert_asymmetric_roundtrip(input: &str) -> Frame {
    // Every lenient-only test input must be rejected by strict decode and strict options.
    assert!(
        decode(input).is_err(),
        "strict decode must reject lenient-only input:\n{input}"
    );
    assert!(
        decode_orth(input).is_err(),
        "strict decode_orth must reject lenient-only input:\n{input}"
    );
    assert!(
        parse_llm_with_options(input, &LenientOptions::strict()).is_err(),
        "LenientOptions::strict() must reject lenient-only input:\n{input}"
    );

    let frame =
        parse_llm(input).unwrap_or_else(|e| panic!("parse_llm failed on:\n{input}\nerr: {e}"));
    let canonical = try_encode(&frame)
        .unwrap_or_else(|e| panic!("try_encode failed after parse_llm on:\n{input}\nerr: {e}"));
    let strict_decoded = decode(&canonical).unwrap_or_else(|e| {
        panic!("strict decode failed on re-encoded frame:\n{canonical}\nerr: {e}")
    });
    assert_eq!(
        strict_decoded, frame,
        "asymmetric round-trip mismatch for:\n{input}\ncanonical:\n{canonical}"
    );
    frame
}

// ============================================================================
// 1. v0.3 group leaf-count lookahead normalization
// ============================================================================

#[test]
fn v03_omitted_and_mismatched_group_counts_normalize_and_roundtrip() {
    let omitted_all = "\
@ok/0.3 task=r7 updated=1 inv=[] quarantined=0 loop=ok(1)
@ src/auth.rs:verify
  exact in CALLS
    src/api.rs:login x2 role=source
    src/api.rs:refresh";
    let frame = assert_asymmetric_roundtrip(omitted_all);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups.len(), 1);
    assert_eq!(nav.groups[0].unit, EdgeUnit::Sites);
    assert_eq!(nav.groups[0].total_peers, 2);
    assert_eq!(nav.groups[0].total_units, 3);
    assert_eq!(nav.groups[0].entries.len(), 2);

    // Omitted peer count, unit only (`hits`)
    let unit_only = "\
@ok/0.3 task=r7 updated=1 inv=[] quarantined=0 loop=ok(1)
@ src/auth.rs:verify
  dynamic in CALLS hits
    src/api.rs:login x3";
    let frame = assert_asymmetric_roundtrip(unit_only);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].unit, EdgeUnit::RuntimeHits);
    assert_eq!(nav.groups[0].total_peers, 1);
    assert_eq!(nav.groups[0].total_units, 3);

    // Omitted peer count with unit=mismatched_units
    let unit_eq_mismatched = "\
@ok/0.3 task=r7 updated=1 inv=[] quarantined=0 loop=ok(1)
@ src/auth.rs:verify
  exact out CALLS cocommits=99
    src/db.rs:query x2
    src/db.rs:commit";
    let frame = assert_asymmetric_roundtrip(unit_eq_mismatched);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].unit, EdgeUnit::CoCommits);
    assert_eq!(nav.groups[0].total_peers, 2);
    assert_eq!(nav.groups[0].total_units, 3);

    // Declared peer count too high and too low, with and without unit
    let too_high = "\
@ok/0.3 task=r7 updated=1 inv=[] quarantined=0 loop=ok(1)
@ src/auth.rs:verify
  exact in CALLS 9 sites=42
    src/api.rs:login x2
    src/api.rs:refresh";
    let frame = assert_asymmetric_roundtrip(too_high);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].total_peers, 2);
    assert_eq!(nav.groups[0].total_units, 3);

    let too_low = "\
@ok/0.3 task=r7 updated=1 inv=[] quarantined=0 loop=ok(1)
@ src/auth.rs:verify
  exact in CALLS 1 sites=1
    src/api.rs:login x2
    src/api.rs:refresh";
    let frame = assert_asymmetric_roundtrip(too_low);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].total_peers, 2);
    assert_eq!(nav.groups[0].total_units, 3);

    // Peer count only (unit omitted) & peer count + unit (without =units)
    let count_only = "\
@ok/0.3 task=r7 updated=1 inv=[] quarantined=0 loop=ok(1)
@ src/auth.rs:verify
  exact in CALLS 5
    src/api.rs:login";
    let frame = assert_asymmetric_roundtrip(count_only);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].total_peers, 1);
    assert_eq!(nav.groups[0].total_units, 1);
    assert_eq!(nav.groups[0].unit, EdgeUnit::Sites);

    let count_and_unit = "\
@ok/0.3 task=r7 updated=1 inv=[] quarantined=0 loop=ok(1)
@ src/auth.rs:verify
  exact in CALLS 5 hits
    src/api.rs:login x4";
    let frame = assert_asymmetric_roundtrip(count_and_unit);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].total_peers, 1);
    assert_eq!(nav.groups[0].total_units, 4);
    assert_eq!(nav.groups[0].unit, EdgeUnit::RuntimeHits);
}

#[test]
fn v03_multi_group_nested_file_scope_empty_groups_and_headerless_uid() {
    // Multi-group with empty group (omitted & mismatched), nested 4-space/6-space file scope, and marker
    let multi = "\
@ok/0.3 task=r8 updated=2 inv=[] quarantined=0 loop=ok(1)
@ src/auth.rs:verify
  exact in CALLS
  heuristic in CALLS 5 sites=10
  exact out CALLS 99 sites=99
    src/db.rs
      query x2
      commit
@none scope=src/auth.rs:verify dir=out kind=READS";
    let frame = assert_asymmetric_roundtrip(multi);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups.len(), 3);
    assert_eq!(nav.groups[0].total_peers, 0);
    assert_eq!(nav.groups[0].total_units, 0);
    assert!(nav.groups[0].entries.is_empty());
    assert_eq!(nav.groups[1].total_peers, 0);
    assert_eq!(nav.groups[1].total_units, 0);
    assert!(nav.groups[1].entries.is_empty());
    assert_eq!(nav.groups[2].total_peers, 2);
    assert_eq!(nav.groups[2].total_units, 3);
    assert_eq!(nav.groups[2].entries[0].target, "src/db.rs:query");
    assert_eq!(nav.groups[2].entries[1].target, "src/db.rs:commit");
    assert_eq!(frame.markers.len(), 1);

    // Headerless UID v0.3 frame
    let headerless = "\
@ src/auth.rs:verify
  exact in CALLS
    src/api.rs:login";
    let frame = assert_asymmetric_roundtrip(headerless);
    assert_eq!(frame.header.version.as_deref(), Some("0.3"));
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].total_peers, 1);
    assert_eq!(nav.groups[0].total_units, 1);

    // Capped group with mismatched displayed/total counts
    let capped = "\
@ok/0.3 task=r8 updated=0 inv=[] quarantined=0 loop=ok(1)
@ src/auth.rs:verify
  exact in CALLS total=10 displayed=5 omitted=3 sites=20/8
    src/api.rs:login x2
    src/api.rs:refresh";
    let frame = assert_asymmetric_roundtrip(capped);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    // 2 actual + 3 omitted = 5 total_peers; total_units = max(20, 3 + 3) = 20
    assert_eq!(nav.groups[0].total_peers, 5);
    assert_eq!(nav.groups[0].total_units, 20);
    assert_eq!(nav.groups[0].entries.len(), 2);
}

#[test]
fn v03_huge_declared_counts_do_not_oom_and_normalize_to_actual() {
    let huge_dec = "\
@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)
@ src/auth.rs:verify
  exact in CALLS 999999999999 sites=999999999999
    src/api.rs:login";
    let frame = assert_asymmetric_roundtrip(huge_dec);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].total_peers, 1);
    assert_eq!(nav.groups[0].total_units, 1);

    let u64_max = format!(
        "@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)\n\
         @ src/auth.rs:verify\n  \
         exact in CALLS {} sites={}\n    \
         src/api.rs:login",
        u64::MAX,
        u64::MAX
    );
    let frame = assert_asymmetric_roundtrip(&u64_max);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].total_peers, 1);
    assert_eq!(nav.groups[0].total_units, 1);

    // Capped with u64::MAX omitted overflows actual + omitted -> falls back cleanly to actual=1
    let capped_u64_max = format!(
        "@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)\n\
         @ src/auth.rs:verify\n  \
         exact in CALLS total={} displayed={} omitted={} sites={}/{}\n    \
         src/api.rs:login",
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX
    );
    let frame = assert_asymmetric_roundtrip(&capped_u64_max);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].total_peers, 1);
    assert_eq!(nav.groups[0].total_units, 1);
}

#[test]
fn v03_rejects_non_numeric_junk_and_enforces_actual_leaf_limits() {
    for bad in [
        "@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ a\n  exact in CALLS foo sites=1\n    b",
        "@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ a\n  exact in CALLS 2x sites=1\n    b",
        "@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ a\n  exact in CALLS -1 sites=1\n    b",
        "@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ a\n  exact in CALLS 01 sites=1\n    b",
        "@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ a\n  exact in CALLS 1 sites=abc\n    b",
        "@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ a\n  exact in CALLS sites=01\n    b",
        "@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ a\n  exact in CALLS total=abc displayed=1 omitted=0 sites=1/1\n    b",
        "@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ a\n  exact in CALLS 1 sites=1 trailing\n    b",
    ] {
        assert!(
            parse_llm(bad).is_err(),
            "parse_llm must reject malformed v0.3 group header:\n{bad}"
        );
    }

    // Actual leaves still enforce MAX_EDGES_PER_GROUP even when declared count is omitted.
    let mut too_many = String::from(
        "@ok/0.3 task=r9 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ root\n  exact in CALLS",
    );
    for i in 0..=marain::limits::MAX_EDGES_PER_GROUP {
        too_many.push_str(&format!("\n    leaf_{i}"));
    }
    let err = parse_llm(&too_many).unwrap_err();
    assert!(
        matches!(
            err,
            DecodeError::LimitExceeded {
                field: "group.entries",
                ..
            }
        ),
        "expected LimitExceeded on group.entries, got {err:?}"
    );
}

// ============================================================================
// 2. Marain-1 (@1.0) redundant x1 normalization
// ============================================================================

#[test]
fn v1_redundant_x1_normalizes_and_roundtrips() {
    let input = "\
@1.0 r7
@ src/auth.rs:verify
  <= CALLS
    src/api.rs:login x2 source [user]
    src/api.rs:refresh x1
    src/api.rs:logout x1 guard [session]";
    let frame = assert_asymmetric_roundtrip(input);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].total_peers, 3);
    assert_eq!(nav.groups[0].total_units, 4);
    assert_eq!(nav.groups[0].entries[0].count, 2);
    assert_eq!(nav.groups[0].entries[1].count, 1);
    assert_eq!(nav.groups[0].entries[2].count, 1);
    assert_eq!(nav.groups[0].entries[2].cpg_role, Some(CpgRole::Guard));
    assert_eq!(nav.groups[0].entries[2].taint, vec!["session"]);

    // Canonical re-encode must omit x1
    let canonical = try_encode(&frame).unwrap();
    assert!(
        !canonical.contains(" x1"),
        "canonical output must omit x1:\n{canonical}"
    );
}

#[test]
fn v1_x1_rejects_malformed_multiplicities_and_preserves_identifiers() {
    for bad in [
        "@1.0 r7\n@ root\n  <= CALLS\n    a x0",
        "@1.0 r7\n@ root\n  <= CALLS\n    a x01",
        "@1.0 r7\n@ root\n  <= CALLS\n    a x-1",
        "@1.0 r7\n@ root\n  <= CALLS\n    a x+1",
        "@1.0 r7\n@ root\n  <= CALLS\n    a x1x1",
        "@1.0 r7\n@ root\n  <= CALLS\n    a x1 x1",
        "@1.0 r7\n@ root\n  <= CALLS\n    a  x1",
        "@1.0 r7\n@ root\n  <= CALLS\n    a x 1",
        "@1.0 r7\n@ root\n  <= CALLS\n    a x1source",
        "@1.0 r7\n@ root\n  <= CALLS\n    a x99999999999999",
    ] {
        assert!(
            parse_llm(bad).is_err(),
            "parse_llm must reject malformed multiplicity:\n{bad}"
        );
    }

    // Identifiers and quoted strings containing x1 are preserved intact (and already valid in strict decode too).
    let valid_ids = "\
@1.0 r7
@ root
  <= CALLS
    foo_x1
    matrix1
    \"foo x1\"";
    let strict = decode(valid_ids).unwrap();
    let lenient = parse_llm(valid_ids).unwrap();
    assert_eq!(strict, lenient);
    let FrameBody::Navigation(nav) = &lenient.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].entries[0].target, "foo_x1");
    assert_eq!(nav.groups[0].entries[1].target, "matrix1");
    assert_eq!(nav.groups[0].entries[2].target, "foo x1");

    // Quoted string with x1 AND actual redundant x1 multiplicity on the same leaf
    let quoted_with_x1 = "\
@1.0 r7
@ root
  <= CALLS
    \"foo x1\" x1";
    let frame = assert_asymmetric_roundtrip(quoted_with_x1);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups[0].entries[0].target, "foo x1");
    assert_eq!(nav.groups[0].entries[0].count, 1);
}

// ============================================================================
// 3. Marain-1 (@1.0) explicit lexical provenance aliases (<heur / <exact)
// ============================================================================

#[test]
fn v1_provenance_aliases_in_nav_combined_with_x1() {
    let input = "\
@1.0 r7
@ src/auth.rs:verify
  <heur CALLS
    src/api.rs:login x1
    src/api.rs:refresh x2
  <exact CALLS
    src/api.rs:audit x1";
    let frame = assert_asymmetric_roundtrip(input);
    let FrameBody::Navigation(nav) = &frame.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.groups.len(), 2);
    // <heur MUST map to StaticHeuristic, NEVER inflate to StaticExact
    assert_eq!(nav.groups[0].provenance, Provenance::StaticHeuristic);
    assert_eq!(nav.groups[0].direction, Direction::In);
    assert_eq!(nav.groups[0].entries[0].count, 1);
    assert_eq!(nav.groups[0].entries[1].count, 2);
    // <exact MUST map to StaticExact
    assert_eq!(nav.groups[1].provenance, Provenance::StaticExact);
    assert_eq!(nav.groups[1].direction, Direction::In);
    assert_eq!(nav.groups[1].entries[0].count, 1);

    let canonical = try_encode(&frame).unwrap();
    assert!(canonical.contains("  <~ CALLS"));
    assert!(canonical.contains("  <= CALLS"));
    assert!(!canonical.contains("<heur"));
    assert!(!canonical.contains("<exact"));
    assert!(!canonical.contains(" x1"));
}

#[test]
fn v1_provenance_aliases_in_ego_symbols_and_slice() {
    // @ego edges with <heur and <exact, plus a bare node literally named `<heur`
    let ego = "\
@1.0 r7
@ego <heur hops=1
  %1 <heur 0
  %2 helper 1
  %1 <heur %2 CALLS
  %2 <exact %1 RETURNS";
    let frame = assert_asymmetric_roundtrip(ego);
    let FrameBody::EgoMap(map) = &frame.body else {
        panic!("expected ego map");
    };
    assert_eq!(map.focus, "<heur");
    assert_eq!(map.nodes[0].id, "<heur");
    assert_eq!(map.edges[0].provenance, Provenance::StaticHeuristic);
    assert_eq!(map.edges[1].provenance, Provenance::StaticExact);

    // Symbol records with <heur and <exact
    let syms = "\
@1.0 r7
@sym src/a.rs:f [fn L1-5] <heur :: fn f()
src/b.rs:g [fn L10-20] <exact";
    let frame = assert_asymmetric_roundtrip(syms);
    let FrameBody::Symbols(recs) = &frame.body else {
        panic!("expected symbols");
    };
    assert_eq!(recs[0].confidence, Some(Confidence::Heuristic));
    assert_eq!(recs[0].signature.as_deref(), Some("fn f()"));
    assert_eq!(recs[1].confidence, Some(Confidence::Exact));

    // @slice header and entries with <heur and <exact
    let slice = "\
@1.0 r7
@slice s1 <heur
  r::p::f.rs:a fn <heur source
  r::p::f.rs:b fn <exact sink";
    let frame = assert_asymmetric_roundtrip(slice);
    let FrameBody::Slice(s) = &frame.body else {
        panic!("expected slice");
    };
    assert_eq!(s.confidence, Confidence::Heuristic);
    assert_eq!(s.entries[0].confidence, Confidence::Heuristic);
    assert_eq!(s.entries[1].confidence, Confidence::Exact);

    let slice_exact_hdr = "\
@1.0 r7
@slice s2 <exact
  r::p::f.rs:a fn";
    let frame = assert_asymmetric_roundtrip(slice_exact_hdr);
    let FrameBody::Slice(s) = &frame.body else {
        panic!("expected slice");
    };
    assert_eq!(s.confidence, Confidence::Exact);
}

#[test]
fn v1_provenance_aliases_enforce_boundaries_and_preserve_strings() {
    for bad in [
        "@1.0 r7\n@ root\n  <heuristic CALLS\n    a",
        "@1.0 r7\n@ root\n  <exact2 CALLS\n    a",
        "@1.0 r7\n@ root\n  <exactx CALLS\n    a",
        "@1.0 r7\n@ root\n  <HEUR CALLS\n    a",
        "@1.0 r7\n@ root\n  <EXACT CALLS\n    a",
        "@1.0 r7\n@ root\n  <heur= CALLS\n    a",
        "@1.0 r7\n@ root\n  <exact= CALLS\n    a",
        "@1.0 r7\n@ root\n  <? CALLS\n    a",
        "@1.0 r7\n@sym src/a.rs:f [fn L1-5] <heuristic",
        "@1.0 r7\n@sym src/a.rs:f [fn L1-5] <exact2",
        "@1.0 r7\n@sym src/a.rs:f [fn L1-5] <HEUR",
        "@1.0 r7\n@sym src/a.rs:f [fn L1-5] <EXACT",
        "@1.0 r7\n@slice s1 <heuristic\n  r::p::f:a fn",
        "@1.0 r7\n@ego m hops=1\n  %1 m 0\n  %2 h 1\n  %1 <heuristic %2 CALLS",
    ] {
        assert!(
            parse_llm(bad).is_err(),
            "parse_llm must reject invalid provenance alias token:\n{bad}"
        );
    }

    // Quoted strings and identifiers containing <heur or <exact must NOT be corrupted
    let preserved = "\
@1.0 r7
@ <heur
  <* CALLS
    <exact
    \"<heur value\"
    \"<exact value\"
    foo_<heur_bar";
    let strict = decode(preserved).unwrap();
    let lenient = parse_llm(preserved).unwrap();
    assert_eq!(strict, lenient);
    let FrameBody::Navigation(nav) = &lenient.body else {
        panic!("expected navigation");
    };
    assert_eq!(nav.root, "<heur");
    // Unknown provenance `<*` must NEVER be silently upgraded
    assert_eq!(nav.groups[0].provenance, Provenance::Unknown);
    assert_eq!(nav.groups[0].entries[0].target, "<exact");
    assert_eq!(nav.groups[0].entries[1].target, "<heur value");
    assert_eq!(nav.groups[0].entries[2].target, "<exact value");
    assert_eq!(nav.groups[0].entries[3].target, "foo_<heur_bar");
}

// ============================================================================
// 4. Cross-version isolation, canonicality & security invariants
// ============================================================================

#[test]
fn cross_version_isolation_and_version_gates() {
    // v0.3 rejects A6 `x1`, `<heur`, `<exact` even under parse_llm
    for bad_v03 in [
        "@ok/0.3 task=r7 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ root\n  exact in CALLS 1 sites=1\n    a x1",
        "@ok/0.3 task=r7 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ root\n  <heur in CALLS 1 sites=1\n    a",
        "@ok/0.3 task=r7 updated=0 inv=[] quarantined=0 loop=ok(1)\n@ root\n  <exact in CALLS 1 sites=1\n    a",
    ] {
        assert!(
            parse_llm(bad_v03).is_err(),
            "v0.3 must reject A6 lenient constructs:\n{bad_v03}"
        );
    }

    // A6 (@1.0) rejects v0.3 group count syntax even under parse_llm
    let bad_v1 = "@1.0 r7\n@ root\n  <= CALLS 1 sites=1\n    a";
    assert!(parse_llm(bad_v1).is_err());

    // Non-canonical Marain-1 encodings outside the 2 explicit A6 rules are STILL rejected
    // even when a lenient rule also fires in the same frame!
    for bad_noncanon in [
        "@1.0 r7 0.500\n@ root\n  <heur CALLS\n    a x1",
        "@1.0 r7 updated=0\n@ root\n  <heur CALLS\n    a x1",
        "@1.0 \"r7\"\n@ root\n  <heur CALLS\n    a x1",
    ] {
        assert!(
            parse_llm(bad_noncanon).is_err(),
            "lenient mode must still reject unrelated non-canonical Marain-1:\n{bad_noncanon}"
        );
    }

    // Version boundary integrity unchanged under parse_llm
    assert!(matches!(
        parse_llm("@2.0 r7"),
        Err(DecodeError::UnsupportedVersion { .. })
    ));
    assert!(matches!(
        parse_llm("@ok/1.0 task=r7 updated=0 inv=[] quarantined=0 loop=ok(1)"),
        Err(DecodeError::UnsupportedVersion { .. })
    ));

    // Epistemic / wager guard unchanged under parse_llm (UNKNOWN/abstain with positive wager rejected)
    let bad_wager = "@1.0 r7 0.5\n@ root\n  <* CALLS\n    a x1";
    assert!(matches!(
        parse_llm(bad_wager),
        Err(DecodeError::InvalidFloat {
            field: "header.wager",
            ..
        })
    ));
}

#[test]
fn lenient_options_individual_toggles() {
    let v03_omitted = "\
@ok/0.3 task=r7 updated=0 inv=[] quarantined=0 loop=ok(1)
@ root
  exact in CALLS
    a";
    let v1_x1 = "\
@1.0 r7
@ root
  <= CALLS
    a x1";
    let v1_alias = "\
@1.0 r7
@ root
  <heur CALLS
    a";

    let no_v03 = LenientOptions {
        normalize_v03_group_counts: false,
        ..LenientOptions::default()
    };
    assert!(parse_llm_with_options(v03_omitted, &no_v03).is_err());
    assert!(parse_llm_with_options(v1_x1, &no_v03).is_ok());
    assert!(parse_llm_with_options(v1_alias, &no_v03).is_ok());

    let no_x1 = LenientOptions {
        allow_v1_redundant_x1: false,
        ..LenientOptions::default()
    };
    assert!(parse_llm_with_options(v03_omitted, &no_x1).is_ok());
    assert!(parse_llm_with_options(v1_x1, &no_x1).is_err());
    assert!(parse_llm_with_options(v1_alias, &no_x1).is_ok());

    let no_alias = LenientOptions {
        allow_v1_provenance_aliases: false,
        ..LenientOptions::default()
    };
    assert!(parse_llm_with_options(v03_omitted, &no_alias).is_ok());
    assert!(parse_llm_with_options(v1_x1, &no_alias).is_ok());
    assert!(parse_llm_with_options(v1_alias, &no_alias).is_err());
}
