# Marain-1 (v1.0) Wire Grammar Specification

Marain is a line-oriented, strictly reversible, token-efficient wire grammar for
structured agent tool responses across **Leyline**, **Summonr**, and **Scry**.
**Marain-1 (`@1.0`)** adopts the **A6 "sigil rings"** surface notation while
keeping the canonical semantic IR, deterministic binary IPC (`MRN3`), Wave 4
provenance/integrity algebra, and decision-theoretic calibration unchanged.

Marain-1 preserves full backward decoding for legacy **v0.3**, **v0.2.1**, and
**v0.1** frames (`@ok[/<ver>] ...`) with **no alias layer**: each frame is
decoded strictly under the grammar selected by its header line.

Shipped machine-readable grammar and model prompt reference:

- GBNF (decoder-enforceable): [`grammar/marain-1.gbnf`](grammar/marain-1.gbnf)
- Model syntax card: [`grammar/marain-1-syntax-card.txt`](grammar/marain-1-syntax-card.txt)

> **Status: Adopted — Marain-1 (v1.0) Surface Notation**
>
> 1. **Single-meaning sigils**:
>    - `?` = `PETITION` stance (paired with `!` = `ASSERT`).
>    - `*` = unknown (provenance/confidence stroke `<*`, `*>`, `*<node_id>`, `*`,
>      and header `quarantined=*`).
>    - `|` = unknown-layer absence marker (`| <scope>[ <|>] [<kind>]`).
> 2. **Derived counts**:
>    - **Omitted** on uncapped navigation groups (`n`, `sites=M`), `@ego`
>      (`nodes=`, `edges=`, `attention=`), `@slice` (`displayed=`, `omitted=`),
>      and `@imports` (`N`).
>    - **Retained** on capped groups (`total=<total> <unit>=<units>`) and capped
>      slices (`total=<total>`), where the true total cannot be recomputed from
>      the displayed lines.
> 3. **Carrier framing rule**: A Marain-1 frame MUST be decoded only as one
>    complete unit from a carrier that delimits its length (such as an MCP JSON
>    string or length-prefixed stdio framing). No consumer may split Marain-1
>    frames by line or stream them line by line.
> 4. **Default rule**: Marain-1 (`@1.0`) is the default emitter.
>    `Header::new` sets `version = Some(DEFAULT_VERSION)` (`"1.0"`). v0.3 stays
>    available explicitly: `Header::v03` / `Some(V03_VERSION)` encodes
>    `@ok/0.3`, byte-identical to the pre-switch v0.3 emitter, and `None` still
>    encodes the legacy unversioned `@ok` header. Decoding is unchanged. A
>    headerless UID frame decodes with `Some(HEADERLESS_UID_VERSION)`
>    (`"0.3"`), frozen independently of the default. Rollback is pointing
>    `DEFAULT_VERSION` back at `V03_VERSION`; there is no data step.

## Design Guarantees

1. **Bijective round-trip**: For every valid `Frame` with `version = Some("1.0")`,
   `decode(&try_encode(&frame)?) == Ok(frame)` and `decode(&encode(&frame)) == Ok(frame)`.
   Legacy v0.3 / v0.2.1 / v0.1 frames decode into the same `Frame` IR.
2. **Single-line atom safety**: Untrusted identifiers, paths, and queries cannot
   inject newlines, control characters, `U+2028`/`U+2029`, invisible/BiDi
   formatting characters, grammar delimiters, or line-start/slot sigils.
3. **Explicit epistemic state**: Missing targets (`@not_found`), empty scoped
   queries (`-`), unverified/unknown layers (`|`), unsearched layers (`_`),
   quarantined symbols (`@quarantined` or inline `quarantined`), known
   invalidation (`@stale`), recoverable parse freezes (`@suspended`),
   cryptographic tallies (`#<id>`), and untrusted prose (`>`) are distinct wire
   constructs.
4. **Consistent truncation arithmetic**: Capped navigation groups enforce
   `total_peers > displayed_peers` and `total_units >= displayed_units + (total_peers - displayed_peers)`.
   Uncapped groups have `total_peers == displayed_peers` and
   `total_units == displayed_units` (recomputed on decode). Capped slices enforce
   `total_items > displayed`. `try_encode` rejects violations; `encode` clamps
   counts to consistent bounds so it never emits an undecodable frame.
5. **Explicit quarantine accounting**: `quarantined=*` (v0.3: `quarantined=?`)
   distinguishes unverified quarantine state (`None`) from verified
   `quarantined=0` (`Some(0)`, silent default in Marain-1). A frame carrying
   quarantined evidence must never claim `quarantined < min_quarantined_count()`.
6. **Orthogonal cloister boundary (`--orth`)**: `encode_orth` and `decode_orth`
   enforce canonical framing for `@1.0` (Marain-1 A6) and `@ok/0.3` (v0.3),
   reject `@hearsay` (`>`) markers, reject legacy v0.1/v0.2.1 envelopes and
   unsupported versions, and verify byte-for-byte canonicality
   (`encode_orth(decode_orth(s)) == s`), failing closed with `E_ORTH_VIOLATION`.

## Version Header & Decoder Dispatch

The first line of every wire frame selects the decoder unambiguously without an
alias layer:

| First-line prefix | Selected decoder | Notes |
|---|---|---|
| `@1.0 ` | **Marain-1 (A6)** | Only `@1.0` selects the A6 decoder; future minor versions must be listed explicitly. |
| `@<major>.<minor>[.<patch>]` (any other `major >= 1`, e.g. `@2.0`, `@1.7`) | **Rejected (`UnsupportedVersion`)** | Fails closed with `DecodeError::UnsupportedVersion` and never reaches the A6 decoder. |
| `@ok ` or `@ok/<ver> ` with `<ver>` in `0.1`, `0.2`, `0.2.1`, `0.3` | **Legacy v0.1 / v0.2 / v0.2.1 / v0.3** | Existing v0.1–v0.3 decoder. `@ok/0.3` remains valid under `decode_orth`; v0.1/v0.2/v0.2.1 are rejected by `decode_orth`. |
| `@ok/<ver> ` with any other `<ver>` (e.g. `@ok/0.9`, `@ok/0.4`, `@ok/1.0`) | **Rejected (`UnsupportedVersion`)** | Only the versions listed above are known. The binary decoder applies the same list (plus `1.0`), and the encoders refuse any other `header.version`. |
| Headerless UID body/marker (`encode_uid` only) | **Explicit-framing UID** | Allowed by `decode()` when `allow_default_header` is enabled; rejected by `decode_orth()`. |

**No alias layer**:
- A Marain-1 (`@1.0`) frame MUST NOT contain v0.3 keywords or sigils (e.g.
  `task=`, `act=ASSERT`, `exact in CALLS`, `node `, `edge `, `current-attention `,
  `@none `, `@unknown `, `@unsearched `, `@tally `, `@hearsay `, `!stale `,
  `!suspended `, `role=`, `taint=`).
- A legacy `@ok/...` frame MUST NOT contain Marain-1 sigils (`<=`, `%1`, `#id`,
  `> `, `- `, `| `, `_ `, `^durable`, `@stale`, `@suspended`).
- Mixing syntax across versions is a hard `DecodeError::Syntax`.

## Canonical Form Rules

### Whitespace and Line Endings

- Line separator is a single ASCII LF (`0x0A`, `\n`). CR (`\r`), CRLF, `U+2028`,
  and `U+2029` are forbidden outside JSON-escaped quoted strings and `@src`
  verbatim payloads.
- **No trailing LF at EOF** and **no blank lines** between header, body, or
  markers.
- Tokens on a line are separated by a **single ASCII space (`0x20`)**. Tabs,
  multiple consecutive spaces, and trailing spaces are forbidden.
- Child indentation uses exact ASCII spaces:
  - 2 spaces (`  `): `@imports` entries, navigation `edge_group` lines, `@ego`
    `node` / `edge` / `cue` lines, `@slice` entries.
  - 4 spaces (`    `): navigation `leaf` lines (flattened `file:member` targets;
    6-space file-scoped grouping is legacy v0.2.1 only and is not emitted in
    Marain-1).
- List literals (`[a,b,c]`) contain **no spaces** after commas or inside brackets.

### Numbers (Integers and Floats)

- **Unsigned integers (`uint`)**: Base-10 ASCII digits only: `"0"` or
  `[1-9][0-9]*`. Leading `+`, leading zeros (`01`), underscores (`1_000`), and
  non-decimal radices (`0x10`, `0o7`, `0b10`) are **forbidden**.
  - `uint_ge_1` (`[1-9][0-9]*`): `sym.start_line`, `sym.end_line`, `ego.node.ring`,
    `strain.window`, `group.total`, `group.units` (capped), `slice.total`,
    `ego.omitted`.
  - `uint_ge_2` (`>= 2`): navigation leaf multiplicity `x<count>`.
- **Floating-point numbers (`ufloat`)**: Used for `header.wager` (`[0.0, 1.0]`),
  `strain.score` (`[0.0, 1.0]`), `tremor.value` (`>= 0.0`), and
  `tremor.baseline` (`>= 0.0`).
  - **Accepted syntax**: Non-negative finite decimal or scientific notation
    `( "0" | [1-9][0-9]* ) ( "." [0-9]+ )? ( [eE] [+-]? [0-9]+ )?`, at most
    `MAX_FLOAT_TOKEN_BYTES` (64) bytes.
  - **Rejected**: Negative numbers (`-0.5`), signed zero (`-0.0`), leading `+`
    (`+0.5`), leading zeros (`00.5`), bare decimal points (`.5`, `5.`), non-decimal
    radices (`0x1p0`), `NaN`, `inf`, `-inf`, `Infinity`, and non-zero mantissas
    that underflow binary64 to `0.0` (e.g. `1e-999`).
  - **Canonical emission (`format_canonical_float`)**:
    1. `0.0` → `"0.00"`.
    2. Values outside `[1e-4, 1e15)` → lowercase Rust scientific notation
       (`{v:e}`, e.g. `1e-5`, `1.5e16`).
    3. Values in `[1e-4, 1e15)`: format to 4 decimal places (`{v:.4}`). If
       round-tripping to `f64` is exact, trim trailing zeros while keeping at
       least 2 decimal places (e.g. `0.92`, `3.00`, `0.125`). Otherwise emit
       shortest exact Rust decimal (`{v}`) if `<= 24` bytes, else `{v:e}`.

### Empty and Zero Counts

| Construct | Empty / zero rule in Marain-1 |
|---|---|
| `Header` defaults | `updated=0`, `inv=[]`, `quarantined=Some(0)`, `loop=ok(1)` are **omitted** in canonical form. Non-default values are emitted explicitly (`quarantined=*` for `None`, `quarantined=N` for `N > 0`, `loop=ok(0)` when `hit_count == 0`, `updated=N` for `N > 0`, `inv=[...]` when non-empty). |
| `FrameBody::Empty` | Header line only (followed by optional markers). |
| `FrameBody::Symbols([])` | **Forbidden** (`EncodeError::EmptySymbols`). Must contain `>= 1` symbol. |
| `SymbolRecord.imports` | Empty `vec![]` omits `@imports` entirely. Non-empty emits `@imports` followed by 2-space lines (at least 1). |
| `NavFrame.groups` | Empty `vec![]` emits `@ <root>` with no child lines. |
| `EdgeGroup` (uncapped) | `total_peers == entries.len()` and `total_units == sum(e.count)`. Emits `  <arrow> <kind>` (omitting default unit `sites`; emitting ` hits` or ` cocommits` if non-default). An empty uncapped group (`0` entries) has no leaf lines. |
| `EdgeGroup` (capped) | `total_peers > entries.len()`. Always emits `  <arrow> <kind> total=<total_peers> <unit>=<total_units>` (explicit unit even when `sites`). On decode, `displayed_peers = entries.len()`, `omitted = total_peers - displayed_peers`, `displayed_units = sum(e.count)`. |
| `NavEdge.count` | `0` is **forbidden** (`ZeroMultiplicity`). `1` omits `x1`. `>= 2` emits ` x<count>`. |
| `EgoMap` | Must include the focus node at hop `0`; empty `edges`/`next_hops` emit no edge/cue lines (`omitted=<N>` omitted when `0`). |
| `FederatedSlice` | Uncapped (`total_items == entries.len()`) omits `total=`. Capped (`total_items > entries.len()`) emits ` total=<total_items>`. Defaults `^durable` and `=` are omitted. |
| `AspectDigest` | Empty lists always emit `[]` (`@aspect [] [] []`). `trunc` omitted unless `truncated == true`. |
| `Strain` | `window >= 1` always required. When `tremor_count == 0`, `score` MUST be `0.00`, `trend` MUST be `steady`, and `top=` MUST be omitted. |
| `Foil` | `sim=true` is mandatory and implied by `@foil`; `sim=false` is **forbidden** (`InvalidFoil`). |

### Lexical Safety and Quoting

Marain-1 uses Marain's base atom lexer plus slot-specific leading-character
quoting so untrusted values can never masquerade as sigils or keywords:

1. **Base Marain-1 unquoted atom**: Non-empty UTF-8 containing no ASCII
   whitespace, C0/C1 control characters (`<= 0x1F`, `0x7F..=0x9F`),
   `U+2028`/`U+2029`, invisible/BiDi format characters
   (`is_invisible_or_bidi_format`), or delimiters ``"``, `\`, `[`, `]`, `(`,
   `)`, `,`; and **not starting with** `@`, `!`, `?`, `*`, or `%` (the shared
   Marain-1 lead-exclusion set).
2. **File atom (`file_atom`)**: Base Marain-1 atom also excluding `:` anywhere.
3. **Top-level symbol `file` (`file_atom_top`)**: Base `file_atom` also
   excluding leading `#`, `>`, `-`, `|`, `_` (top-level marker sigils).
4. **Ego node `id` (`atom_node`)**: Base Marain-1 atom also excluding leading
   `=`, `~`, `+` (the remaining confidence strokes; `*` and `%` are already
   excluded by the base set).
5. **Ego edge / cue endpoint (`atom_ref`)**: Declared nodes are referenced by
   1-based sequential ring index `%<ring>` (`%1`, `%2`, ..., `%N` in node
   declaration order, `1 <= N <= 256`; out-of-order, duplicate, or dangling
   ring indices are rejected on decode). Undeclared atom endpoints use the base
   Marain-1 atom rule (which excludes leading `%`), and an edge `from` atom
   MUST NOT be the bare keyword `next` (must be quoted as `"next"`).
6. **Absence marker `kind` (`atom_abs_kind`)**: Base Marain-1 atom also
   excluding leading `<` or `>` (direction sigils).
7. **Hearsay claim**: Always emitted as a JSON-quoted string (`qstr`), never
   bare.
8. **Single-line text (`line_text`, used for `signature` and `imp`)**: Unquoted
   if non-empty, not starting with `"`, and containing no control or
   invisible/BiDi characters; otherwise JSON-quoted (`qstr`).
9. **JSON quoting (`qstr`)**: Standard RFC 8259 string escapes (`\"`, `\\`,
   `\/`, `\n`, `\r`, `\t`, `\b`, `\f`, `\uXXXX` with UTF-16 surrogate pairs for
   non-BMP control/invisible chars). Control and invisible/BiDi characters are
   always escaped.
10. **Strict canonical decode**: `decode()` on `@1.0` frames enforces exact
    canonicality (`encode(&frame) == input`), rejecting non-canonical floats,
    explicit silent defaults, over-quoted atoms, and out-of-order rings. Legacy
    `@ok[/...]` decoding remains lenient (returning `DecodeError::Syntax` for
    empty or malformed `@ok/<ver>` tokens and `DecodeError::UnsupportedVersion`
    for syntactically valid `major.minor[.patch]` versions outside `0.1`,
    `0.2`, `0.2.1`, and `0.3`). For untrusted or LLM-authored drafts, opt in
    explicitly with `parse_llm` or `parse_llm_with_options` (`LenientOptions`).

## Formal Grammar (Marain-1 EBNF)

```ebnf
frame           = header [ LF body ] { LF marker } ;

(* --- Header --- *)

header          = "@1.0 " atom
                  [ " " stance ]
                  [ " " ufloat ]
                  [ " " dur ]
                  [ " quarantined=" ( uint | "*" ) ]
                  [ " loop=" loop_action "(" uint ")" ]
                  [ " updated=" uint ]
                  [ " inv=" alist ] ;

stance          = "!" | "?" ;                                   (* ASSERT | PETITION *)
dur             = "^volatile" | "^normal" | "^durable" ;
conf            = "=" | "~" | "+" | "*" ;                       (* exact | heuristic | dynamic | unknown *)
role            = "source" | "transform" | "guard" | "sink" ;
loop_action     = "ok" | "warn" | "halt" | "stop" ;

body            = symbol_list
                | navigation
                | not_found
                | edit_frame
                | cutover_frame
                | ego_map
                | federated_slice
                | symbolic_error
                | aspect_digest
                | strain_summary ;

(* --- Symbols (find / read) --- *)

symbol_list     = symbol_record { LF symbol_record } ;

symbol_record   = [ "@sym " ] file_atom_top [ ":" atom ]
                  " [" atom " L" uint_ge_1 "-" uint_ge_1 "]"
                  [ " sig=" atom ]
                  [ " body=" atom ]
                  [ " doc=" atom ]
                  [ " match=" atom ]
                  [ " quarantined" ]
                  [ " " dur ]
                  [ " " conf ]
                  [ " :: " line_text ]
                  [ LF "@imports" { LF "  " line_text } ]
                  [ LF "@src " uint LF verbatim_bytes ] ;
                  (* "@src " uint gives the exact UTF-8 byte length of verbatim_bytes *)

(* --- Grouped Navigation (deps) --- *)

navigation      = "@ " atom { LF edge_group } ;

edge_group      = "  " nav_arrow " " atom
                  ( [ " " unit_name ]
                  | " total=" uint_ge_1 " " unit_name "=" uint_ge_1 )
                  { LF "    " leaf } ;

nav_arrow       = "<=" | "<~" | "<+" | "<*"                     (* incoming: exact, heuristic, dynamic, unknown *)
                | "=>" | "~>" | "+>" | "*>" ;                   (* outgoing: exact, heuristic, dynamic, unknown *)
unit_name       = "sites" | "hits" | "cocommits" ;

leaf            = atom [ " x" uint_ge_2 ] [ " " role ] [ " " alist ] ;

(* --- Not Found --- *)

not_found       = "@not_found " atom [ " do_not_infer=" bool ] ; (* default do_not_infer=true omitted *)

(* --- Hash-Pinned Edit & Staged Cutover --- *)

edit_frame      = "@edit " atom " " atom
                  " sig=" atom " body=" atom
                  [ " new_sig=" atom ] [ " new_body=" atom ]
                  [ LF cutover_frame ]
                  [ LF "@src " uint LF verbatim_bytes ] ;

cutover_frame   = "@cutover " atom " " atom " " cutover_state
                  " sig=" atom " body=" atom " pre=" atom " post=" atom ;

cutover_state   = "pending" | "staged" | "committed" | "aborted" | "rolled_back" ;

(* --- Ego Neighborhood Map (with frame-local %ring labels) --- *)

ego_map         = "@ego " atom " hops=" ( "1" | "2" ) [ " omitted=" uint_ge_1 ]
                  LF "  " ego_node { LF "  " ego_node }
                  { LF "  " ego_edge }
                  { LF "  " ego_cue } ;
                  (* Checked encoders, legacy text, and binary decoders require hops in 1..=2;
                     Marain-1 text decoders currently enforce only hops <= 2 and accept a focus-only hops=0 map. *)

ego_node        = "%" uint_ge_1 " " [ conf ] atom_node " " uint
                  [ " " role ] [ " " dur ] ;

ego_ref         = "%" uint_ge_1 | atom_ref ;
ego_arrow       = "=>" | "~>" | "+>" | "*>" ;

ego_edge        = ego_ref " " ego_arrow " " ego_ref " " atom
                  [ " " role ] [ " " alist ] ;

ego_cue         = "next " ego_ref " " uint " " atom ;

(* --- Federated SCIP Slice --- *)

federated_slice = "@slice " atom [ " " dur ] [ " " conf ] [ " total=" uint_ge_1 ]
                  { LF "  " slice_entry } ;

slice_entry     = file_atom "::" file_atom "::" file_atom ":" atom
                  " " atom [ " " conf ] [ " " role ] ;

(* --- Symbolic Error, Aspect, Strain --- *)

symbolic_error  = "@err " stance " " atom " " ( "retry" | "final" ) [ " " atom ] ;

aspect_digest   = "@aspect " alist " " alist " " alist [ " trunc" ] ;

strain_summary  = "@strain " atom " " ufloat " " ( "rising" | "cooling" | "steady" )
                  " window=" uint_ge_1 " tremors=" uint [ " top=" tremor_kind ] ;

tremor_kind     = "mana_near_ceiling" | "retry_pressure" | "recovered_abstain"
                | "close_inquest_split" | "surprisal_variance" ;

(* --- Markers --- *)

marker          = "- " atom [ " " ( "<" | ">" ) ] [ " " atom_abs_kind ]     (* Marker::None *)
                | "| " atom [ " " ( "<" | ">" ) ] [ " " atom_abs_kind ]     (* Marker::Unknown *)
                | "_ " atom [ " " ( "<" | ">" ) ] [ " " atom_abs_kind ]     (* Marker::Unsearched *)
                | "@quarantined " atom [ " sig=" atom ] [ " body=" atom ]
                | "@stale " atom [ " reason=" atom ]
                | "@suspended " atom [ " reason=" atom ]
                | "#" atom " " tally_kind " " atom " " atom
                  [ " tool=" atom ] [ " run_id=" atom ]
                | "> " atom " " qstr [ " source=" atom ]                    (* Marker::Hearsay *)
                | "@tremor " tremor_kind " " atom " " ufloat
                  [ " aspect=" atom ] [ " run_id=" atom ]
                  [ " model=" atom ] [ " baseline=" ufloat ]
                | "@foil " atom " " atom " " atom " " atom ;                (* sim=true mandatory *)

tally_kind      = "leyline_hash" | "signed_epitaph" | "tool_receipt" ;

(* --- Lexical Primitives --- *)

alist           = "[" [ atom { "," atom } ] "]" ;
uint            = "0" | [1-9] { DIGIT } ;
uint_ge_1       = [1-9] { DIGIT } ;
uint_ge_2       = [2-9] | [1-9] 1*DIGIT ;
ufloat          = uint [ "." 1*DIGIT ] [ ( "e" | "E" ) [ "+" | "-" ] 1*DIGIT ] ;
bool            = "true" | "false" ;
```

## Legacy v0.1 / v0.2.1 / v0.3 Backward Decoding

`decode()` continues to accept all valid v0.1, v0.2.1, and v0.3 frames whose
header starts with `@ok ` or `@ok/<ver> `:

- v0.3 explicit framing (`@ok/0.3 task=... updated=... inv=[...] quarantined=... loop=...`),
  keyword attributes (`act=`, `dur=`, `wager=`, `role=`, `taint=`), explicit
  group/ego/slice/imports counts, `@none`/`@unknown`/`@unsearched`/`@tally`/`@hearsay`,
  `!stale`/`!suspended`, and `@foil ... sim=true`.
- v0.1 / v0.2.1 legacy navigation symbols (`=`, `~`, `+`, `?` with `<-`/`->`)
  and 4-space/6-space **file-scoped grouping** (contiguous `file:member` leaves
  reconstructed as `file + ":" + member` in original order).
- Standalone line decoders (`decode_aspect_line`, `decode_tremor_line`,
  `decode_strain_line`, `decode_foil_line`) accept both Marain-1 and v0.3 line
  forms; the existing standalone encoders (`encode_aspect_compact`,
  `encode_tremor_line`, `encode_strain_line`, `encode_foil_line`) emit the v0.3
  line form, which stored digests (for example Leyline writ and tremor stores)
  depend on, while `encode_aspect_compact_v1` emits the compact `@aspect` line
  in Marain-1 form.

## Line, Field, and Frame Size Limits

Both text and binary codecs enforce hard resource bounds (`src/limits.rs`) and
fail closed with `E_LIMIT_EXCEEDED`:

| Constant | Limit | Scope |
|---|---|---|
| `MAX_FRAME_BYTES` | 4 MiB (4,194,304 B) | Total wire frame (text or binary) |
| `MAX_STRING_BYTES` | 1 MiB (1,048,576 B) | Any single string, atom, or `@src` payload |
| `MAX_ASPECT_COMPACT_BYTES` | 150 B | Compact `@aspect` line (hard budget) |
| `MAX_MARKER_LINE_BYTES` | 16 KiB (16,384 B) | Standalone `@tremor`, `@strain`, or `@foil` line |
| `MAX_FLOAT_TOKEN_BYTES` | 64 B | Any float wire token |
| `MAX_TREMOR_FIELD_BYTES` | 512 B | `@tremor`, `@strain`, `@tally`, `@hearsay`, `@foil` text fields |
| `MAX_ERROR_CODE_LEN` | 64 B | `@err` symbolic code |
| `MIN_TALLY_DIGEST_HEX` / `MAX_TALLY_DIGEST_LEN` | 16 hex / 135 B | `@tally` / `@foil` cryptographic digest |
| `MAX_INV_CLAIMS` | 1,024 | Header `inv=` list |
| `MAX_SYMBOLS` | 4,096 | Symbol records per frame |
| `MAX_IMPORTS_PER_SYMBOL` | 512 | `@imports` entries per symbol |
| `MAX_EDGE_GROUPS` | 256 | Navigation edge groups |
| `MAX_EDGES_PER_GROUP` | 4,096 | Displayed leaves per edge group |
| `MAX_TAINT_LABELS` | 32 | Taint list per edge / leaf |
| `MAX_EGO_HOPS` | 2 | `@ego` hop radius (`1..=2` in checked encoders, legacy text, and binary decoders; Marain-1 text decoders currently enforce only `<= 2`; focus node is hop `0`) |
| `MAX_EGO_NODES` | 256 | `@ego` nodes (and `%ring` range `1..=256`) |
| `MAX_EGO_EDGES` | 512 | `@ego` edges |
| `MAX_ATTENTION_CUES` | 32 | `@ego` `next` cues |
| `MAX_SLICE_ENTRIES` | 1,024 | `@slice` displayed entries |
| `MAX_MARKERS` | 1,024 | Trailing markers per frame |
| `MAX_ASPECT_SIGILS` / `_TAINT` / `_MOTIFS` | 32 each | Lists in `@aspect` |
| `MAX_STRAIN_WINDOW` | 10,000 | `@strain` `window` and `tremors` |
| `MAX_WHY_TERMS` / `_FACTORS` / `_PAIRWISE` / `_ATOM_BYTES` | 1,024 / 64 / 65,536 / 512 | `WhyHowPoly` IR caps |
| `MAX_VERIFIER_ID_BYTES` | 128 B | `EndorsementProof.verifier_id` |

## Provenance & Integrity Algebra (Wave 4)

An IR-level algebraic layer over the canonical semantic IR. It adds **no** text or
binary wire syntax: every existing `@1.0` / v0.3 / v0.2.1 / v0.1 frame, `MRN3`
frame, and `orth` boundary is unchanged.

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
`act=PETITION`; otherwise unrestricted. The grade is quarantined when `header.quarantined`
is `None` (`*` in Marain-1, `?` in v0.3) or non-zero, or when the frame carries
quarantined evidence.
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
