# Marain v0.2.1 Wire Grammar Specification

Marain is a line-oriented, strictly reversible, token-efficient wire grammar for
structured agent tool responses across **Leyline**, **Summonr**, and **Scry**.

## Design Guarantees

1. **Bijective round-trip**: For every valid `Frame`, `decode(&encode(&frame)) == Ok(frame)`.
2. **Single-line atom safety**: Untrusted identifiers, paths, and queries cannot
   inject newlines, control characters, or grammar delimiters.
3. **Explicit epistemic state**: Missing targets (`@not_found`), empty scoped
   queries (`@none`), unverified/unknown layers (`@unknown`), unsearched layers
   (`@unsearched`), quarantined symbols (`@quarantined`), known invalidation
   (`!stale`), and recoverable parse freezes (`!suspended`) are distinct wire
   constructs.
4. **Consistent truncation arithmetic**: Capped navigation groups always enforce
   `total_peers >= displayed_peers`, `omitted == total_peers - displayed_peers`,
   and `total_units >= displayed_units`.
5. **Explicit quarantine accounting**: `quarantined=?` distinguishes unverified
   quarantine state from verified `quarantined=0`.

## Formal Grammar (EBNF)

```ebnf
frame           = header LF [ body ] { LF marker } ;

header          = "@ok" [ "/" atom ]
                  " task=" atom
                  " updated=" uint
                  " inv=[" [ atom { "," atom } ] "]"
                  " quarantined=" ( uint | "?" )
                  " loop=" atom "(" uint ")" ;

body            = symbol_list
                | navigation
                | not_found ;

(* --- Symbols (find / read) --- *)

symbol_list     = symbol_record { LF symbol_record } ;

symbol_record   = [ "@sym " ] file_atom ":" atom
                  " [" atom " L" uint "-" uint "]"
                  [ " sig=" atom ]
                  [ " body=" atom ]
                  [ " doc=" atom ]
                  [ " match=" match_kind ]
                  [ " :: " line_text ]
                  [ LF "@imports " uint { LF "  " line_text } ]
                  [ LF "@src " uint LF verbatim_bytes ] ;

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
                     not '"', '\', '[', ']', '(', ')', ',' *) ;

unquoted_file_atom = 1*file_atom_char ;
file_atom_char  = (* atom_char excluding ':' *) ;

unquoted_line   = (* UTF-8 string not starting with '"' and containing no LF, CR,
                     control chars, U+2028, or U+2029 *) ;

quoted_string   = '"' { escaped_char | safe_char } '"' ;
escaped_char    = '\"' | '\\' | '\n' | '\r' | '\t' | '\b' | '\f' | '\u' 4HEXDIG ;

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
