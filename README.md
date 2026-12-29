# marain

Marain is a compact, structured message format — implemented as a Rust library —
for the answers that software tools send to AI coding assistants.

When a code-search tool replies to an AI assistant in standard JSON, it repeats
the same labels on every line and often leaves out what could not be checked.
Marain replaces that boilerplate with short, line-by-line text (plus a matching
binary format for tool-to-tool messaging). Its standard text and binary codecs
are reversible — encoding a valid message and decoding it back reproduces the
exact same data — and give tools explicit labels for uncertainty like unsearched
areas, unreadable files, or unverified claims. Marain only labels what a tool
says it checked; it does not inspect code or verify claims itself.

## A Small Example

Suppose a code tool answers the question: *"What calls `verify` in `src/auth.rs`?"*

In Marain, that answer is five lines:

```text
@1.0 r7 !
@ src/auth.rs:verify
  <= CALLS
    src/api.rs:login x2
    src/api.rs:refresh
```

Reading it top to bottom:

- `@1.0 r7 !` — Marain format `1.0`, task `r7`, and `!` indicating a direct
  assertion rather than a tentative petition.
- `@ src/auth.rs:verify` — the function being inspected.
- `<= CALLS` — incoming (`<`) exact (`=`) call links.
- `src/api.rs:login x2` and `src/api.rs:refresh` — `login` calls it twice, and
  `refresh` calls it once.

When a tool reports that part of a codebase was not searched or a file failed to
parse, Marain gives it explicit markers (`_`, `|`, `@quarantined`, `@not_found`)
so a reader or model can distinguish "not checked" from "not found."

## Status and Current Version

Working Rust library, actively used by Kash's other tools, and not yet published
on crates.io. Crate `0.3.0` (`Cargo.toml`) emits the **Marain-1 (`@1.0`)** wire
format by default (`DEFAULT_VERSION` in `src/model.rs`), alongside the `MRN3`
binary IPC format (`src/binary/mod.rs`), opt-in `@ok/0.3` emission, and backward
decoding for `0.1`, `0.2`, `0.2.1`, and `0.3` frames.

In Cybernetics Lab tests, wrapping code-review diffs in a two-line `@ok/0.3`
prompt header (while still asking for a JSON verdict) did not beat a
plain-English prompt on a small local model (`qwen2.5-coder:7b`): 128 of 240
exact verdicts against 135 of 240, a null difference (`p = 0.1435` across 159
input clusters;
[exp56r_deleaked.json](https://github.com/cold-iced-tea/cybernetics-lab/blob/master/benchmarks/results/exp56r_deleaked.json)).
When the same model had to write experimental `@ok/0.3`-header text variants
without grammar constraints, it made parse errors on nearly every turn — only 2
of 192 lexical-arrow outputs and 6 of 192 A6-arrow outputs parsed
([exp73_stage1_telephone_retraction.json](https://github.com/cold-iced-tea/cybernetics-lab/blob/master/benchmarks/results/exp73_stage1_telephone_retraction.json)).
What this repository does show Marain working well for is the software side:
deterministic, reversible text and `MRN3` binary round-trips with hard size
caps ([src/limits.rs](src/limits.rs)), explicit wire labels separating
digest-tagged records from hearsay and unsearched gaps, and a machine-readable
grammar ([grammar/marain-1.gbnf](grammar/marain-1.gbnf)) plus opt-in
`parse_llm` cleanup when models write text.

## Install

Requires Rust `1.88` or newer (edition `2024`, zero runtime dependencies; see
[Cargo.toml](Cargo.toml)). Add it from Git:

```toml
[dependencies]
marain = { git = "https://github.com/cold-iced-tea/marain" }
```

## First Run

Clone the repository and run the doc-test (or `cargo test --locked` for the full
suite):

```sh
git clone https://github.com/cold-iced-tea/marain.git
cd marain
cargo test --locked --doc
```

Output:

```text
   Doc-tests marain

running 1 test
test src/lib.rs - (line 23) ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

Building and round-tripping the example frame above in Rust:

```rust
use marain::{
    Direction, EdgeGroup, EdgeUnit, Frame, FrameBody, Header, Illocution,
    NavEdge, NavFrame, Provenance, decode, decode_binary, encode_binary,
    try_encode,
};

let frame = Frame {
    header: Header::new("r7").with_illocution(Illocution::Assert),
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

let wire = try_encode(&frame).expect("valid frame");
assert_eq!(decode(&wire).expect("reversible decode"), frame);

let bytes = encode_binary(&frame).expect("valid binary IPC frame");
assert_eq!(decode_binary(&bytes).expect("reversible binary decode"), frame);
```

## What It Includes

- **Reversible text and binary codecs**: canonical Marain-1 (`@1.0`) text wire
  codec, deterministic `MRN3` binary IPC codec with hard pre-allocation caps
  ([src/limits.rs](src/limits.rs)), strict `orth` cloister boundary
  (`encode_orth` / `decode_orth`), and opt-in lenient ingest (`parse_llm`) for
  LLM-authored drafts.
- **Structured code and evidence frames**: symbol records, grouped navigation,
  bounded `@ego` neighborhood maps with frame-local `%n` rings, hash-tagged
  `@edit` / `@cutover` frames, federated `@slice` views, symbolic `@err`,
  budget-capped `@aspect` digests, digest-tagged `@tally` vs. `@hearsay` labels,
  and `@tremor` / `@strain` / `@foil` markers.
- **IR-level provenance, integrity, and calibration**: exact `K`-relation
  semirings (`EpistemicGrade`, `WhyHowPoly`), a Biba integrity lattice with
  endorsement checks (`IntegrityEnvelope`), and decision-theoretic calibration
  (`ThresholdBrierRule`, `EValueMonitor`, `ConformalRiskGate`), plus Scry
  display-primitive projection (`project_to_scry`).

## How It Fits with Kash's Other Projects

- **[Leyline](https://github.com/cold-iced-tea/leyline)** — live symbol graphs
  for Rust and Python with incremental SQLite indexing, claim verification, and
  MCP tools; encodes its tool responses using Marain.
- **[Summonr](https://github.com/cold-iced-tea/summonr)** — constrains and runs
  AI processes; exchanges structured tool outputs and evidence frames in Marain.
- **[Scry](https://github.com/cold-iced-tea/scry)** — native Rust + GPUI 3D/4D
  visualization engine for codebases, Lean 4 proofs, and execution traces;
  Marain's `scry` module ([src/scry.rs](src/scry.rs)) projects frames into Scry
  display primitives.
- **Marain** (this repository) — the shared wire grammar, binary IPC codec, and
  epistemic/integrity IR connecting those tools.
- **[Cybernetics Lab](https://github.com/cold-iced-tea/cybernetics-lab)** —
  empirical benchmarks, assays, and lab notebooks for Summonr, Scry, and
  Leyline.

## Documentation

- [docs/versions-and-migration.md](docs/versions-and-migration.md) — wire
  versions (`@1.0`, `@ok/0.3`, legacy decoding), `encode_uid`, standalone line
  codecs, rollback, and lenient LLM ingest (`parse_llm`).
- [docs/capabilities.md](docs/capabilities.md) — full breakdown of frame bodies,
  epistemic markers, `orth` boundary, provenance algebra, integrity lattice, and
  calibration.
- [SPEC.md](SPEC.md) — formal Marain-1 wire grammar specification, canonical
  rules, limits, and mathematical definitions.
- [grammar/marain-1.gbnf](grammar/marain-1.gbnf) — machine-readable GBNF grammar
  for decoder-constrained generation.
- [grammar/marain-1-syntax-card.txt](grammar/marain-1-syntax-card.txt) — compact
  syntax reference card for language models.
- [CHANGELOG.md](CHANGELOG.md) — unreleased changes and migration notes.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
