# Wire Versions, Migration, and Lenient LLM Ingest

This document covers how Marain selects wire versions, preserves backward
decoding for older frames, and handles opt-in lenient parsing of LLM-authored
drafts.

## Default Wire Version (`@1.0`)

Marain-1 (`@1.0`, A6 "sigil rings") is the default output format.
`Header::new(task)` sets `version = Some(DEFAULT_VERSION)` (`"1.0"` in
[src/model.rs](../src/model.rs)), so `try_encode` and `encode` emit `@1.0 ...`
frames by default.

### Explicit v0.3 (`@ok/0.3`)

To emit the older keyword-based v0.3 syntax, construct the header with
`Header::v03(task)` or set `header.version = Some(V03_VERSION.into())`. Output
is byte-identical to the v0.3 emitter before the switch. Consumers such as
Leyline expose this choice via `--format marain-v03` or
`LEYLINE_MARAIN_FORMAT=marain-v03`.

Example v0.3 frame:

```rust
use marain::{
    CpgRole, Direction, Durability, EdgeGroup, EdgeUnit, Frame, FrameBody,
    Header, Illocution, LoopSignal, NavEdge, NavFrame, Provenance,
    decode, try_encode,
};

let frame = Frame {
    header: Header {
        version: Some("0.3".into()),
        task: "r7".into(),
        updated: 1,
        inv: vec!["c1".into()],
        quarantined: Some(0),
        loop_signal: LoopSignal::new("ok", 1),
        illocution: Some(Illocution::Assert),
        durability: Some(Durability::Durable),
        wager: None,
    },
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
                NavEdge::new("src/api.rs:login", 2).with_cpg(CpgRole::Source, vec![]),
                NavEdge::new("src/api.rs:refresh", 1).with_cpg(CpgRole::Source, vec![]),
            ],
        }],
    }),
    markers: vec![],
};

let wire = try_encode(&frame).expect("valid v0.3 frame");
assert_eq!(decode(&wire).expect("reversible decode"), frame);
```

Wire output:

```text
@ok/0.3 task=r7 updated=1 inv=[c1] quarantined=0 loop=ok(1) act=ASSERT dur=durable
@ src/auth.rs:verify
  exact in CALLS 2 sites=3
    src/api.rs:login x2 role=source
    src/api.rs:refresh role=source
```

### Legacy Headers and Version Dispatch

- **Legacy unversioned header**: `header.version = None` still encodes the
  unversioned `@ok task=...` header and decodes back to `None`.
- **Known legacy versions**: `@ok/<ver>` accepts only `0.1`, `0.2`, `0.2.1`, and
  `0.3` (`LEGACY_VERSIONS` in [src/model.rs](../src/model.rs)). Any other `0.x`
  version (such as `@ok/0.9`) fails closed with
  `DecodeError::UnsupportedVersion`.
- **Marain-1 dispatch**: only `@1.0` selects the Marain-1 decoder. Any other
  `@<major>...` with `major >= 1` fails closed with `UnsupportedVersion`. Frames
  are decoded whole from a length-delimited carrier.
- **Headerless UID frames (`encode_uid`)**: for legacy v0.3 frames,
  `encode_uid` omits the `@ok/0.3` header only when the header matches the
  frozen UID defaults (`task="default"`, `updated=0`, `inv=[]`,
  `quarantined=None`, `loop=ok(0)`, no `act`/`dur`/`wager`,
  `version=Some("0.3")`) and the frame has a non-empty body or at least one
  marker ([src/codec/encode.rs](../src/codec/encode.rs)). It also omits
  `sig=`/`body=`/`doc=` hashes on `SymbolRecord`s, so `encode_uid` is not
  lossless for hashed symbols; use `try_encode` or `encode_binary` for exact
  frame round-trips. A headerless UID frame decodes with
  `version = Some(HEADERLESS_UID_VERSION)` (`"0.3"`), frozen independently of
  `DEFAULT_VERSION`. Because Marain-1 has no headerless form, `encode_uid`
  delegates to `try_encode` and emits `@1.0` frames in full.
- **Standalone line codecs**: `encode_aspect_compact`, `encode_foil_line`,
  `encode_strain_line`, and `encode_tremor_line` continue to emit the v0.3 line
  form; `encode_aspect_compact_v1` emits the compact `@aspect` line in Marain-1
  form. The matching line decoders (`decode_aspect_line`, `decode_foil_line`,
  `decode_strain_line`, `decode_tremor_line`) accept both the v0.3 and canonical
  Marain-1 line forms, trying v0.3 first so previously accepted lines decode
  unchanged.
- **Removed constant**: `PROTOCOL_VERSION` was removed with no alias. Use
  `V03_VERSION` for `"0.3"` and `DEFAULT_VERSION` for the default (`"1.0"`).
- **Rollback**: point `DEFAULT_VERSION` in [src/model.rs](../src/model.rs) back
  at `V03_VERSION`. No data migration step is needed because stored frames carry
  their own version.

## Asymmetric I/O (Lenient LLM-Writer Ingest)

For valid frames, deterministic Rust emission (`try_encode`, or `encode`
without validation) produces canonical wire output. On decode, `decode`
enforces exact canonicality on Marain-1 (`@1.0`) frames while remaining lenient on legacy `@ok[/...]` frames (for example,
normalizing `act=?` to `PETITION`, which re-encodes as `act=PETITION`);
`decode_orth` enforces byte-for-byte canonicality across both `@1.0` and
`@ok/0.3` and rejects aliases such as `act=?` as well as legacy
`0.1`/`0.2`/`0.2.1` frames. For untrusted or LLM-authored drafts, opt in
explicitly with `parse_llm` or `parse_llm_with_options` (`LenientOptions`),
which normalize three mechanical writer traps before canonical re-emission
(`decode(&try_encode(&frame)?) == Ok(frame)`):

- **v0.3 group leaf-count lookahead**: accepts omitted or mismatched v0.3
  edge-group peer/unit counts and computes them from actual parsed leaves
  without pre-allocating from untrusted counts (`@1.0` unaffected).
- **Marain-1 (`@1.0`) redundant `x1`**: accepts `x1` on single-call navigation
  leaves and normalizes to canonical count `1` (v0.3 unaffected).
- **Marain-1 (`@1.0`) lexical provenance aliases**: accepts `<heur` (heuristic
  `<~` / `~>` / `~`) and `<exact` (exact `<=` / `=>` / `=`) in A6 ring positions
  with exact token boundaries (v0.3 unaffected).
