# marain

**Marain** is a zero-dependency, strictly reversible, token-efficient wire
grammar and deterministic binary IPC codec for agent tool responses, shared
across **Leyline**, **Summonr**, and **Scry**.

## Why Marain?

JSON tool payloads repeat structural keys on every symbol and graph edge,
burning context budget and hiding epistemic state (quarantined files, parse
freezes, unsearched layers, or truncated caller lists). Marain v0.3.0 replaces
repetitive JSON envelopes with a compact, line-oriented grammar (and a matching
`MRN3` binary IPC format) that remains 100% bijective
(`decode(&try_encode(&frame)?) == Ok(frame)` and
`decode_binary(&encode_binary(&frame)?) == Ok(frame)`).

### Measured Token Savings (v0.2.1 Offline Review)

Measured across 2,672 clean targets in five Python repositories (targets with
2–25 incoming `CALLS` edges) and MCP replay benchmarks:

- **vs. JSON (`find` / `read`)**: **73.93%** median token savings on `find` and
  **43.68%** on `read` (`o200k_base`, including the explicit quarantine header).
- **Navigation grouping vs. Marain v0.1**:
  - Proposed navigation with root marker, counts, sites, distinct callers:
    **22.95%** (`o200k_base`) / **20.27%** (`cl100k_base`)
  - Counts only on groups with repeats: **26.67%** (`o200k_base`) / **23.97%** (`cl100k_base`)
  - Multiplicity on repeated callers only (`login x2`): **26.86%** (`o200k_base`) / **24.24%** (`cl100k_base`)

## Quickstart

```rust
use marain::{
    CpgRole, Direction, Durability, EdgeGroup, EdgeUnit, Frame, FrameBody,
    Header, Illocution, LoopSignal, NavEdge, NavFrame, Provenance,
    decode, decode_binary, encode_binary, try_encode,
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

let wire = try_encode(&frame).expect("valid frame");
assert_eq!(decode(&wire).expect("reversible decode"), frame);

let bytes = encode_binary(&frame).expect("valid binary IPC frame");
assert_eq!(decode_binary(&bytes).expect("reversible binary decode"), frame);
```

Wire output (v0.3 explicit framing):

```text
@ok/0.3 task=r7 updated=1 inv=[c1] quarantined=0 loop=ok(1) act=ASSERT dur=durable
@ src/auth.rs:verify
  exact in CALLS 2 sites=3
    src/api.rs:login x2 role=source
    src/api.rs:refresh role=source
```

## Features

- **Zero runtime dependencies**: pure Rust (`std` only, edition 2024).
- **Explicit v0.3 framing & v0.2.1 backward compatibility**: flattened
  `file:symbol` leaves, readable provenance (`exact`/`heuristic`/`dynamic`) and
  direction (`in`/`out`), compact `encode_uid` mode, and full decoding of
  v0.2.1 and v0.1 wire frames.
- **Illocutionary & epistemic tags**: strict `act=ASSERT|PETITION` (with `?`
  normalized fail-closed to `PETITION`), `dur=volatile|normal|durable`,
  `conf=exact|heuristic|dynamic|unknown`, and explicit `@not_found`, scoped
  `@none` / `@unknown` / `@unsearched`, `@quarantined`, `!stale`, and
  `!suspended` markers.
- **v0.3 structured frames**: `@edit` / `@cutover` with mandatory non-empty
  hash pins, `@ego` bounded k-hop maps with CPG roles, taint labels, and
  `current-attention` cues, `@slice` federated slices (omitting default
  `dur=durable`/`conf=exact` while preserving bijective decode), symbolic `@err`
  frames (rejecting phrase-shaped error prose), `@aspect` (compact surface digest,
  hard-capped at `<= 150 B` with deterministic truncation), `@tally`
  (hash-pinned primary evidence), `@hearsay` (`epistemic=hearsay`, unpinned
  secondary prose claim strictly separated from `@tally`), `@tremor` (near-miss
  precursor tag on a passing run with optional per-model baseline `mu_0`),
  `@strain` (rolling precursor stress score in `[0.0, 1.0]` with trend
  `rising | steady | cooling`), optional calibrated `wager=<f>` (calibrated
  confidence stake in `[0.0, 1.0]`, where `UNKNOWN` / abstain carries zero wager
  and zero forfeit cost), and `@foil` (AST-forged synthetic defect mutant
  carrying unforgeable simulation marker `sim=true`).
- **Deterministic binary IPC (`MRN3`) & Scry projection**: `encode_binary` /
  `decode_binary` with strict pre-allocation resource caps and `project_to_scry`
  for structured graph projection.
- **Reversible atom escaping & fail-closed decoding**: untrusted paths,
  Unicode, quotes, newlines, and control characters round-trip without
  ambiguity; duplicate attributes and inconsistent truncation counts are
  rejected fail-closed.
- **Strict `orth` cloister boundary (`orth` = strict bijective wire boundary)**:
  `encode_orth` / `decode_orth` enforce canonical v0.3 wire format across
  cloister walls, rejecting loose prose, unpinned `@hearsay`, duplicate
  attributes, or non-canonical re-encodings with `E_ORTH_VIOLATION`.
- **Provenance & integrity algebra**: exact `K`-relation semirings
  (`EpistemicGrade` over confidence/durability/evidence/quarantine/taint, and
  `WhyHowPoly`, the absorptive `PosBool[X]` provenance polynomial answering "does
  this claim survive if X is invalidated?") plus a Biba integrity lattice
  (`IntegrityLevel`, `IntegritySink`, `IntegrityEnvelope`) with robust
  declassification (`EndorsementProof`), failing closed with
  `E_INTEGRITY_VIOLATION`. IR-level only: no wire or binary changes.
- **Decision-theoretic calibration**: `ThresholdBrierRule` (strictly proper
  scoring of `wager=` with a zero-forfeit abstention floor), `EValueMonitor`
  (anytime-valid e-value martingale and e-CUSUM over `@tremor`, projected into a
  wire-valid `@strain`), and `ConformalRiskGate` (finite-sample conformal risk
  control for auto-settle vs. escalate). IR-level only: no wire or binary changes.
- **Marain-1 (v1.0, A6 "sigil rings")**: compact sigil-and-ring surface notation
  (`@1.0 <task> ...`) with frame-local `%n` ego rings, ~30% fewer tokens than
  v0.3 (~54% on `@ego`), and zero alias layer. **Rollout rule**: v0.3 remains
  the default emitter (`header.version = None` or `Some("0.3")`); emitting
  Marain-1 is opt-in via `header.version = Some("1.0")` (`Header::v1(task)`).
  Decoder-enforceable grammar and prompt card ship in
  [grammar/marain-1.gbnf](grammar/marain-1.gbnf) and
  [grammar/marain-1-syntax-card.txt](grammar/marain-1-syntax-card.txt).
- **MSRV**: Rust 1.88 (edition 2024).
- **Formal specification**: see [SPEC.md](SPEC.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
