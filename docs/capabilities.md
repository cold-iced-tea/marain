# Capabilities and Architecture

This page summarizes the wire constructs, codecs, and IR-level algebraic layers
implemented in `marain`. For exact grammar rules and formulas, see
[SPEC.md](../SPEC.md).

## Wire Codecs and Safety Guarantees

- **Zero runtime dependencies**: pure Rust (`std` only, edition `2024`, MSRV
  `1.88`; see [Cargo.toml](../Cargo.toml)).
- **Bijective round-trip**: for every valid `Frame`,
  `decode(&try_encode(&frame)?) == Ok(frame)` and
  `decode_binary(&encode_binary(&frame)?) == Ok(frame)`.
- **Reversible atom escaping and fail-closed decoding**: untrusted paths,
  Unicode, quotes, newlines, and control or invisible/BiDi formatting characters
  round-trip without ambiguity ([src/atom.rs](../src/atom.rs)); duplicate
  attributes and inconsistent truncation counts fail closed.
- **Deterministic binary IPC (`MRN3`)**: `encode_binary` and `decode_binary`
  ([src/binary/mod.rs](../src/binary/mod.rs)) enforce hard pre-allocation
  resource caps ([src/limits.rs](../src/limits.rs)) before allocating buffers or
  collections.
- **Scry display projection**: `project_to_scry` and `try_project_to_scry`
  ([src/scry.rs](../src/scry.rs)) project frames into sanitized display
  primitives for Scry.
- **Strict `orth` cloister boundary**: `encode_orth` and `decode_orth`
  ([src/codec/orth.rs](../src/codec/orth.rs)) enforce canonical Marain-1
  (`@1.0`) or v0.3 (`@ok/0.3`) framing across cloister walls, rejecting loose
  prose, unpinned `@hearsay`, legacy `0.1`/`0.2`/`0.2.1` envelopes, duplicate
  attributes, or non-canonical re-encodings with `E_ORTH_VIOLATION`.

## Frame Bodies and Epistemic Markers

- **Illocutionary and epistemic tags**: strict `ASSERT` (`!`) vs. `PETITION`
  (`?`), durability (`volatile` / `normal` / `durable`), confidence/provenance
  (`exact` / `heuristic` / `dynamic` / `unknown`), and explicit `@not_found`,
  scoped none / unknown / unsearched markers (`-` / `|` / `_` in Marain-1;
  `@none` / `@unknown` / `@unsearched` in v0.3), `@quarantined`, `@stale`
  (`!stale`), and `@suspended` (`!suspended`).
- **Symbols and grouped navigation**: `SymbolRecord` lists (with optional
  `@imports` and byte-counted verbatim `@src` spans) and `NavFrame` grouped
  caller/callee edges with multiplicity (`x2`, etc.), CPG roles, taint labels,
  and consistent truncation counts.
- **Hash-pinned edits and cutovers**: `@edit` and `@cutover` frames requiring
  non-empty cryptographic hash pins.
- **Ego maps and federated slices**: `@ego` bounded k-hop maps (`1..=2` hops;
  `MAX_EGO_HOPS` in [src/limits.rs](../src/limits.rs)) with frame-local `%n`
  node rings in Marain-1, CPG roles, taint labels, and `next` /
  `current-attention` cues; `@slice` federated cross-repo slices.
- **Errors and digests**: symbolic `@err` frames (rejecting phrase-shaped error
  prose) and `@aspect` compact surface digests hard-capped at `<= 150` bytes
  (`MAX_ASPECT_COMPACT_BYTES` in [src/limits.rs](../src/limits.rs)) with
  deterministic truncation (`fit_aspect_budget`).
- **Primary evidence vs. hearsay**: `#<id>` / `@tally` carries hash-pinned
  primary evidence (`leyline_hash`, `signed_epitaph`, `tool_receipt`), strictly
  separated from unpinned secondary prose claims in `>` / `@hearsay`.
- **Precursors, calibration, and synthetic foils**:
  - `@tremor` — near-miss precursor tag on a passing run with optional baseline.
  - `@strain` — rolling precursor stress score in `[0.0, 1.0]` with trend
    `rising`, `steady`, or `cooling`.
  - `wager` — optional calibrated confidence stake in `[0.0, 1.0]`, where
    `UNKNOWN` / abstain frames must carry zero wager.
  - `@foil` — AST-forged synthetic defect mutant requiring mandatory simulation
    isolation (`sim=true`).

## IR-Level Algebra and Calibration

These layers operate purely on the in-memory `Frame` IR and add no wire or
binary syntax:

- **Provenance semirings** ([src/semiring.rs](../src/semiring.rs)): exact
  `K`-relation semirings — `EpistemicGrade` (combining confidence, durability,
  evidence basis, quarantine status, and taint) and `WhyHowPoly` (the absorptive
  `PosBool[X]` provenance polynomial answering whether a claim survives
  invalidation of a given set of atoms).
- **Biba integrity lattice** ([src/integrity.rs](../src/integrity.rs)):
  `IntegrityLevel` (`untrusted_prose < code_comment < repo_code < owner_policy < compiler_ast`),
  `IntegritySink`, and `IntegrityEnvelope` with structural endorsement checks
  (`EndorsementProof`), failing closed with `E_INTEGRITY_VIOLATION`.
- **Decision-theoretic calibration** ([src/calibration.rs](../src/calibration.rs)):
  `ThresholdBrierRule` (strictly proper scoring of `wager` with a zero-forfeit
  abstention floor), `EValueMonitor` (anytime-valid e-value martingale and
  e-CUSUM over `@tremor`, projecting to a wire-valid `@strain`), and
  `ConformalRiskGate` / `split_conformal_quantile` (finite-sample conformal risk
  control for auto-settle vs. escalate).
