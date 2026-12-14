# Marain v0.3 Wire Grammar Specification

Marain is a line-oriented, strictly reversible, token-efficient wire grammar for
structured agent tool responses across **Leyline**, **Summonr**, and **Scry**.
v0.3 preserves full backward decoding for v0.2.1 and v0.1 frames while adding
hash-pinned `@edit`/`@cutover`, CPG `role`/`taint`, diagrammatic `@ego` maps
with `current-attention` next-hop cues, durability/confidence tiers, federated
SCIP-style `@slice` frames, unified illocutionary `ASSERT`/`PETITION` (`?`)
tags with strictly symbolic `@err` codes, deterministic binary IPC (`MRN3`),
and Exp 18 explicit-framing emission (flattened `file:symbol` leaves, readable
`exact`/`heuristic`/`dynamic`/`unknown` + `in`/`out` labels, quoted `@`/`!`
leading atoms, and `encode_uid` hash-noise omission).

## Design Guarantees

1. **Bijective round-trip**: For every valid `Frame`, `decode(&try_encode(&frame)?) == Ok(frame)`
   and `decode(&encode(&frame)) == Ok(frame)`.
2. **Single-line atom safety**: Untrusted identifiers, paths, and queries cannot
   inject newlines, control characters, `U+2028`/`U+2029`, or grammar delimiters.
3. **Explicit epistemic state**: Missing targets (`@not_found`), empty scoped
   queries (`@none`), unverified/unknown layers (`@unknown`), unsearched layers
   (`@unsearched`), quarantined symbols (`@quarantined` or inline `quarantined=true`),
   known invalidation (`!stale`), and recoverable parse freezes (`!suspended`)
   are distinct wire constructs.
4. **Consistent truncation arithmetic**: Capped navigation groups always enforce
   `total_peers >= displayed_peers`, `omitted == total_peers - displayed_peers`,
   and `total_units >= displayed_units`. Uncapped groups (`omitted == 0`) enforce
   `total_units == displayed_units`. `try_encode` rejects violations; `encode`
   clamps counts to consistent bounds so it never emits an undecodable frame.
5. **Explicit quarantine accounting**: `quarantined=?` distinguishes unverified
   quarantine state from verified `quarantined=0`. On decode, `quarantined=` is
   optional for backward compatibility with v0.1/Leyline headers (decoded as
   `None`).

## Formal Grammar (EBNF)

```ebnf
frame           = header [ LF body ] { LF marker } ;

header          = "@ok" [ "/" atom ]
                  " task=" atom
                  " updated=" uint
                  " inv=[" [ atom { "," atom } ] "]"
                  [ " quarantined=" ( uint | "?" ) ]
                  " loop=" atom "(" uint ")" ;

body            = symbol_list
                | navigation
                | not_found ;

(* --- Symbols (find / read) --- *)

symbol_list     = symbol_record { LF symbol_record } ;

symbol_record   = [ "@sym " ] file_atom [ ":" atom ]
                  " [" atom " L" uint "-" uint "]"
                  [ " sig=" atom ]
                  [ " body=" atom ]
                  [ " doc=" atom ]
                  [ " match=" match_kind ]
                  [ " quarantined=" bool ]
                  [ " :: " line_text ]
                  [ LF "@imports " uint { LF "  " line_text } ]
                  [ LF "@src " uint LF verbatim_bytes ] ;
                  (* "@src " uint gives the exact UTF-8 byte length of verbatim_bytes *)

match_kind      = "name" | "sig" | "body" | "doc" | atom ;

(* --- Grouped Navigation (deps) --- *)

navigation      = "@ " atom { LF edge_group } ;

edge_group      = "  " provenance " " direction " " atom " " group_counts
                  { LF ( scoped_block | unscoped_leaf ) } ;

provenance      = "="      (* static_exact *)
                | "~"      (* static_heuristic *)
                | "+"      (* dynamic / runtime observed *)
                | "?" ;    (* unknown *)

direction       = "<-"     (* incoming *)
                | "->" ;   (* outgoing *)

group_counts    = uncapped_counts | capped_counts ;

uncapped_counts = uint " " unit_name "=" uint ;

capped_counts   = "total=" uint " displayed=" uint " omitted=" uint
                  " " unit_name "=" uint "/" uint ;

unit_name       = "sites" | "hits" | "cocommits" ;

scoped_block    = "    " atom LF "      " leaf { LF "      " leaf } ;
unscoped_leaf   = "    " leaf ;

leaf            = atom [ " x" uint_gt_1 ] ;

(* --- Absence, Quarantine & Freeze Markers --- *)

not_found       = "@not_found do_not_infer=" bool " query=" atom ;

marker          = "@none scope=" atom [ " dir=" dir_name ] [ " kind=" atom ]
                | "@unknown scope=" atom [ " dir=" dir_name ] [ " kind=" atom ]
                | "@unsearched scope=" atom [ " dir=" dir_name ] [ " kind=" atom ]
                | "@quarantined sym=" atom [ " sig=" atom ] [ " body=" atom ]
                | "!stale sym=" atom [ " reason=" atom ]
                | "!suspended sym=" atom [ " reason=" atom ] ;

dir_name        = "in" | "out" ;

(* --- Lexical Rules --- *)

atom            = unquoted_atom | quoted_string ;
file_atom       = unquoted_file_atom | quoted_string ;
line_text       = unquoted_line | quoted_string ;

unquoted_atom   = 1*atom_char ;
atom_char       = (* printable UTF-8 scalar, not whitespace, not control,
                     not U+2028, not U+2029,
                     not '"', '\', '[', ']', '(', ')', ',' *) ;

unquoted_file_atom = 1*file_atom_char ;
file_atom_char  = (* atom_char excluding ':' *) ;

unquoted_line   = (* UTF-8 string not starting with '"' and containing no
                     control chars, U+2028, or U+2029 *) ;

quoted_string   = '"' { escaped_char | safe_char } '"' ;
escaped_char    = '\"' | '\\' | '\/' | '\n' | '\r' | '\t' | '\b' | '\f'
                | '\u' 4HEXDIG
                | '\u' HIGH_SURROGATE '\u' LOW_SURROGATE ;

uint            = 1*DIGIT ;
uint_gt_1       = (* integer >= 2 *) ;
bool            = "true" | "false" ;
```

## File-Scoped Grouping Rule

Inside an `edge_group`, contiguous entries sharing the same single-colon file
prefix `file:member` (where `file` is non-empty, `member` is non-empty, and the
split is at the first single `:` not part of `::`) are emitted as a 4-space
`file` header followed by 6-space `member [xN]` leaves whenever two or more
contiguous entries share that prefix. Decoding reconstructs `file + ":" + member`
losslessly in original order.
## Provenance & Integrity Algebra (Wave 4)

An IR-level algebraic layer over the canonical semantic IR. It adds **no** text or
binary wire syntax: every existing v0.3 / v0.2.1 / v0.1 frame, `MRN3` frame, and
`orth` boundary is unchanged.

### `Semiring` (`K`-relations)

`(K, ⊕, ⊗, 0, 1)` with `⊕` = parallel aggregation over alternate derivation paths,
`⊗` = series composition along one path, `0` = no derivation (identity of `⊕`,
annihilator of `⊗`), `1` = exact primary fact (identity of `⊗`). Both instances below
are commutative, idempotent, absorptive, and satisfy left and right distributivity
exactly. The natural order is `a ≤ b ⇔ a ⊕ b = b`; `⊕` and `⊗` are monotone in it.

### `EpistemicGrade`

`EpistemicGrade = Zero | Present(PathGrade)`. `PathGrade` is a product of five
distributive lattices; `⊕` is the join and `⊗` the meet, componentwise:

| component     | order (weak → strong)                   | `⊕`      | `⊗`      |
|---------------|-----------------------------------------|----------|----------|
| `confidence`  | `unknown < dynamic < heuristic < exact` | max      | min      |
| `durability`  | `volatile < normal < durable`           | max      | min      |
| `evidence`    | `hearsay < tally`                       | max      | min      |
| `quarantined` | `true < false`                          | `a ∧ b`  | `a ∨ b`  |
| `taint`       | reverse set inclusion                   | `S ∩ T`  | `S ∪ T`  |

`Zero` is an adjoined bottom: `Zero ⊕ x = x`, `Zero ⊗ x = Zero`.
`1 = Present(exact, durable, tally, quarantined=false, taint={})`.
One `@hearsay` (or quarantined, or tainted) hop degrades a chain; an independent
clean path restores it. The algebra never truncates `taint`; `validate`, `try_plus`,
and `try_times` enforce `MAX_TAINT_LABELS` and fail closed with `E_LIMIT_EXCEEDED`.

Bridges: `Provenance::to_confidence`, and `epistemic_grade()` on `EgoEdge`, `EgoNode`,
`EdgeGroup`, `SymbolRecord`, `FederatedSlice`, `Tally` (`1` iff its digest is valid,
else the hearsay grade), and `Hearsay` (`unknown`, `volatile`, `hearsay`).

### `WhyHowPoly` (`PosBool[X]`)

The absorptive positive-boolean provenance polynomial over provenance atoms `X`,
stored as its canonical minimal antichain of prime implicants
(`BTreeSet<BTreeSet<String>>`; inner set = conjunction, outer set = disjunction):

- `0 = {}`, `1 = {{}}`, `atom(x) = {{x}}`.
- `p ⊕ q` = union of conjunctions, then absorption (`S1 ⊆ S2` drops `S2`).
- `p ⊗ q` = pairwise union of conjunctions, then absorption.

The form is canonical, so `==` is logical equivalence and cyclic derivations converge
by absorption. Queries: `evaluate(is_alive)`, `survives_invalidation(invalidated)`
(some conjunction is disjoint from `invalidated`), `without(invalidated)`,
`minimal_supports()`, `minimal_cut_witnesses()` (minimal hitting sets, computed as the
lattice dual `⊗_T ⊕_{x∈T} atom(x)`), and `eval_in(valuation)` (the homomorphism into
any distributive-lattice semiring, e.g. `EpistemicGrade`).

`try_atom`, `try_from_terms`, `try_plus`, `try_times`, and `minimal_cut_witnesses` are
resource-capped and fail closed with `E_LIMIT_EXCEEDED`: `MAX_WHY_TERMS` (1024)
conjunctions, `MAX_WHY_FACTORS` (64) atoms per conjunction, `MAX_WHY_PAIRWISE` (65536)
pairwise expansions checked before allocation, `MAX_WHY_ATOM_BYTES` (512). Caps apply
after absorption and never truncate.

### `IntegrityLevel` (Biba lattice)

A strict total lattice, `join` = max, `meet` = min, `dominates(r)` ⇔ `self ≥ r`:

```text
untrusted_prose < code_comment < repo_code < owner_policy < compiler_ast
```

| `IntegritySink`      | `min_integrity` |
|----------------------|-----------------|
| `assert_claim`       | `repo_code`     |
| `orth_boundary`      | `repo_code`     |
| `vow_verdict`        | `owner_policy`  |
| `tool_dispatch_args` | `owner_policy`  |
| `cutover_action`     | `compiler_ast`  |

`cutover_action` admits data iff it is intrinsically `compiler_ast` and unendorsed,
or intrinsically `≥ owner_policy` and validly endorsed to `compiler_ast` (which
requires `policy_authority = compiler_ast`, a hash-pinned deterministic verifier).

**Robust declassification.** An `EndorsementProof { verifier_id, evidence_hash,
endorsed_from, endorsed_to, policy_authority }` is valid iff `verifier_id` is a
symbolic identifier (`[A-Za-z0-9][A-Za-z0-9_.:/-]*`, ≤ 128 bytes), `evidence_hash` is
a valid hash pin (≥ 8 even lowercase hex digits, or `alg:hex`), and

```text
endorsed_to > endorsed_from
policy_authority ≥ owner_policy
policy_authority > endorsed_from
policy_authority ≥ endorsed_to
```

so no level endorses itself and low-integrity data never authors its own
declassification. The proof is validated structurally; authenticating its issuer is
the host's duty (`check_flow_verified`), and proofs are never parsed from the wire.

**`IntegrityEnvelope<T>`** = `{ payload, integrity, grade, endorsement }`.

- `derive_from(other, combined)`: `integrity = self.integrity ⊓ other.integrity`,
  `grade = self.grade ⊗ other.grade`, endorsement cleared.
- `effective_integrity()`: error if `grade` is `Zero` or quarantined; with an
  endorsement, error unless it is valid and `endorsed_from == integrity`, else
  `endorsed_to`; without one, `untrusted_prose` if `grade` is hearsay-backed, else
  `integrity`.
- `check_flow(sink)`: succeeds iff the effective integrity dominates
  `sink.min_integrity()` (and the `cutover_action` source rule holds).

**Frames.** `classify_frame_integrity_from(frame, source)` yields
`integrity = source ⊓ ceiling`: `untrusted_prose` for any `@hearsay` or `@foil`
marker, any `@tally` with an invalid digest, an `@edit` / `@cutover` with a missing or
malformed pin, or a header/`@err` `act=` contradiction; `code_comment` for
`act=PETITION`; otherwise unrestricted. The grade is quarantined when the header count
is `?` or non-zero or the frame carries quarantined evidence.
`classify_frame_integrity` / `check_frame_integrity` use `source = repo_code`.

### `E_INTEGRITY_VIOLATION`

Every failed `check_flow` / `check_frame_integrity` returns
`MarainError::IntegrityViolation { sink, required, actual, reason }`, whose symbolic
code is `E_INTEGRITY_VIOLATION`. Sibling codes: `E_INVALID_ENDORSEMENT`
(`EndorsementProof::validate`), `E_LIMIT_EXCEEDED`, `E_INVALID_PROVENANCE_ATOM`.

## Decision-Theoretic Calibration (Wave 4)

An IR-level mathematical layer behind the existing `wager=`, `@tremor`, and `@strain`
primitives (`src/calibration.rs`). It adds **no** text or binary wire syntax. Every
entry point validates its inputs and fails closed with
`MarainError::InvalidCalibration { field, reason }`, symbolic code
`E_INVALID_CALIBRATION`.

### `ThresholdBrierRule` (scoring `wager=<f>`)

For a risk threshold `tau` strictly in `(0, 1)`, the action space is
`{Abstain} ∪ { Assert{wager: p} : p ∈ (tau, 1] }` and, for outcome `y ∈ {0, 1}`:

```text
S_tau(Abstain, y) = 0
S_tau(p, y)       = ((p - tau)^2 + 2 (p - tau) (y - p)) / (1 - tau)^2
```

This is the Savage representation of `g(p) = (p - tau)^2 / (1 - tau)^2`. With true
probability `q`, `E_q[S_tau(p, Y)] = (p - tau)(2q - p - tau) / (1 - tau)^2`, hence:

1. `S_tau(1, 1) = 1`, `S_tau(1, 0) = -(1 + tau) / (1 - tau)`, `S_tau(Abstain, ·) = 0`.
2. **Strict propriety / anti-cowardice.** If `q > tau`, the expectation is uniquely
   maximized at `p = q` with value `(q - tau)^2 / (1 - tau)^2 > 0`.
3. **Anti-hallucination.** If `q <= tau`, every `p ∈ (tau, 1]` has strictly negative
   expectation; abstaining is the unique optimum.

`Assert` with `p <= tau` is outside the action space (the formula would reward a
confident wrong assertion there). `score` rejects it; `score_demoting` scores it as
`Abstain` (`0.0`) for consumers that need a total function.

Reference vectors (binary64; a mirror must evaluate
`((p - tau) * (p - tau) + 2.0 * (p - tau) * (y - p)) / ((1.0 - tau) * (1.0 - tau))`
in this operation order to be bit-identical; all values hold to `1e-12`):

| `tau`  | `wager` | score if correct | score if incorrect |
|--------|---------|------------------|--------------------|
| `0.5`  | `0.8`   | `0.84`           | `-1.56`            |
| `0.75` | `0.9`   | `0.84`           | `-3.96`            |
| `0.9`  | `0.95`  | `0.75`           | `-9.25`            |
| `0.25` | `0.6`   | `161/225`        | `-119/225`         |
| `0.5`  | `1.0`   | `1.0`            | `-3.0`             |
| `0.9`  | `1.0`   | `1.0`            | `-19.0`            |

`score_header_wager(header, outcome_correct, rule)` maps a header to an action:
`wager` absent or `0.0` → `Abstain`; non-finite or outside `[0, 1]` → error; a positive
wager on an abstaining header (`act=PETITION` or non-zero `quarantined`) → error;
otherwise `Assert`. `score_frame_wager` widens the abstention test to
`Frame::is_unknown_abstain`.

### `EValueMonitor` (`@tremor` → `@strain`)

Tests the null `E[x_t | F_{t-1}] <= mu0` for observations `x_t ∈ [0, 1]`, with
`mu0, alpha` strictly in `(0, 1)`. Each step uses a **predictable** bet `lambda_t`
(chosen from `x_1 … x_{t-1}` only) with `0 <= lambda_t < 1 / mu0`:

```text
E_t          = 1 + lambda_t (x_t - mu0)                  > 0,  E[E_t | F_{t-1}] <= 1 under H0
log_wealth_t = log_wealth_{t-1} + ln E_t                 (test martingale)
log_r_t      = max(0, log_r_{t-1}) + ln E_t              (e-CUSUM, floor R = 1)
```

- `BettingStrategy::Fixed { lambda }`, or `Adaptive(AdaptiveBet { max_lambda, smoothing })`
  with `lambda_t = clamp((m_{t-1} - mu0) / (mu0 (1 - mu0)), 0, max_lambda)` and
  `m_t = (1 - smoothing) m_{t-1} + smoothing x_t`, `m_0 = mu0`.
- The safe bound is `lambda < 1 / mu0` (worst case `x_t = 0`); it is the binding
  constraint for every `mu0`, including `mu0 > 1/2`.
- **Martingale alarm** `log_wealth >= ln(1 / alpha)`: by Ville's inequality the
  probability of ever alarming under H0 is `<= alpha` (anytime-valid).
- **e-CUSUM alarm** `log_r >= ln(1 / alpha)`: a change-point detector whose null
  guarantee is an average run length `>= 1 / alpha`, not a level; it cannot be masked
  by a long clean streak. Pathwise `log_r_t >= log_wealth_t`.

`observe_tremor(observed, tremor)` feeds `x = 1.0 / 0.0` and tallies `tremor.kind`.
`to_strain()` yields a `Strain` that always satisfies the `@strain` encoder invariants:

```text
score        = clamp(1 - exp(-max(log_r, 0)), 0, 1)       (0 at R = 1; 1 - alpha at R = 1/alpha)
trend        = rising if E_last > 1 + 1e-12, cooling if E_last < 1 - 1e-12, else steady
               (forced to steady when score = 0)
window       = clamp(observations, 1, MAX_STRAIN_WINDOW)
tremor_count = min(count of x > 0, window)
top_kind     = most frequent observed TremorKind, else the fallback kind; absent when score = 0
```

### `ConformalRiskGate` and `split_conformal_quantile`

A case auto-settles iff `confidence >= lambda` (incurring `loss ∈ [0, B]`), else it is
escalated to a held outcome (incurring `0`). With
`R_n(lambda) = (1/n) Σ loss_i · [confidence_i >= lambda]`:

```text
lambda_hat = inf { lambda : n/(n+1) · R_n(lambda) + B/(n+1) <= alpha }
```

Under exchangeability of calibration and test cases, the expected loss of the gated
test case is `<= alpha` for any distribution. `calibrate` returns the smallest
feasible candidate among the sorted unique calibration confidences (ties settle
together), else `+inf`; `decide` returns `AutoSettle` iff `confidence >= threshold`.
**Fail closed:** `n = 0`, `B / (n + 1) > alpha`, or no feasible candidate gives
`threshold = +inf` and every decision is `EscalateToHeld`. `decide` rejects `NaN`
and `±inf`.

`split_conformal_quantile(scores, alpha)` returns the `k`-th smallest score with
`k = ceil((n + 1)(1 - alpha))`, or `+inf` when `n = 0` or `k > n`; coverage of an
exchangeable test score is then `>= 1 - alpha`.
