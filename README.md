# marain

**Marain** is a zero-dependency, strictly reversible, token-efficient wire
grammar for agent tool responses, shared across **Leyline**, **Summonr**, and
**Scry**.

## Why Marain?

JSON tool payloads repeat structural keys on every symbol and graph edge,
burning context budget and hiding epistemic state (quarantined files, parse
freezes, unsearched layers, or truncated caller lists). Marain v0.2.1 replaces
repetitive JSON envelopes with a compact, line-oriented grammar that remains
100% bijective (`decode(&encode(&frame)) == Ok(frame)`).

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
    Direction, EdgeGroup, EdgeUnit, Frame, FrameBody, Header, LoopSignal,
    NavEdge, NavFrame, Provenance, decode, encode,
};

let frame = Frame {
    header: Header {
        version: Some("0.2.1".into()),
        task: "r7".into(),
        updated: 1,
        inv: vec!["c1".into()],
        quarantined: Some(0),
        loop_signal: LoopSignal::new("ok", 1),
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
                NavEdge::new("src/api.rs:login", 2),
                NavEdge::new("src/api.rs:refresh", 1),
            ],
        }],
    }),
    markers: vec![],
};

let wire = encode(&frame);
let parsed = decode(&wire).expect("reversible decode");
assert_eq!(parsed, frame);
```

Wire output:

```text
@ok/0.2.1 task=r7 updated=1 inv=[c1] quarantined=0 loop=ok(1)
@ src/auth.rs:verify
  = <- CALLS 2 sites=3
    src/api.rs
      login x2
      refresh
```

## Features

- **Zero runtime dependencies**: pure Rust (`std` only, edition 2024).
- **Reversible atom escaping**: untrusted paths, Unicode, quotes, newlines, and
  control characters round-trip without ambiguity.
- **Explicit epistemic markers**: `@not_found`, scoped `@none` / `@unknown` /
  `@unsearched`, `@quarantined`, `!stale` (invalidation), and `!suspended`
  (recoverable parse freeze).
- **Verified truncation arithmetic**: `try_encode` and `decode` strictly reject
  inconsistent `total`/`displayed`/`omitted` and unit counts (including uncapped
  groups where `total_units != displayed_units`), while infallible `encode`
  clamps inconsistent counts to valid bounds so it never emits an undecodable
  frame.
- **v0.1/Leyline header compatibility**: `decode` accepts headers without
  `quarantined=` (decoding as `None`), while `encode` always emits explicit
  `quarantined=<n|?>`.
- **MSRV**: Rust 1.88 (edition 2024).
- **Formal specification**: see [SPEC.md](SPEC.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
