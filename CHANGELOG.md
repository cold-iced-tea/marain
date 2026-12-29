# Changelog

## Unreleased

### Changed

- **Marain-1 (`@1.0`) is now the default wire version.**
  - `Header::new` builds a header with `version = Some(DEFAULT_VERSION)`
    (`"1.0"`), so the default encode path emits `@1.0 ...`.
  - v0.3 stays available explicitly through `Header::v03` (or
    `Some(V03_VERSION)`), and its output is byte-identical to the previous
    default.
  - `version = None` still encodes the legacy unversioned `@ok` header.
  - Leyline exposes the explicit choice as `--format marain-v03` or
    `LEYLINE_MARAIN_FORMAT=marain-v03`.
- `encode_uid` emits a Marain-1 frame in full, because Marain-1 has no
  headerless form. v0.3 frames keep their headerless UID form.

- The standalone line decoders (`decode_aspect_line`, `decode_tremor_line`,
  `decode_strain_line`, `decode_foil_line`) now also accept the canonical
  Marain-1 line form. SPEC.md already said they did, but the code accepted only
  the v0.3 form. The v0.3 parse runs first, so every line accepted before
  decodes exactly as it did, with the same errors for rejected input. A
  Marain-1 line is accepted only if it re-encodes byte-for-byte. Consumers that
  store digests, such as Leyline's writ and tremor stores, can now compare
  decoded values across versions.

- **Unknown `@ok/<ver>` versions fail closed.** `@ok/` used to accept any `0.x`
  minor (`@ok/0.9 ...` decoded as version `0.9`). The text decoder now accepts
  only `0.1`, `0.2`, `0.2.1` and `0.3` after `@ok/`, and returns
  `UnsupportedVersion` for anything else. The binary decoder uses the same list
  plus `1.0`, and `try_encode`, `encode_uid` and `encode_binary` refuse any other
  `header.version`, so no encoder emits a frame the decoder rejects. No frozen
  corpus, stored frame or `LEGACY_FRAMES` entry uses another version. The seeded
  round-trip generator now draws its legacy versions from the known list.

### Added

- `parse_llm`, `parse_llm_with_options`, and `LenientOptions`: explicit opt-in
  lenient LLM-writer ingest normalizing v0.3 group leaf-count lookahead,
  Marain-1 redundant `x1` leaves, and Marain-1 `<heur` / `<exact` provenance
  aliases before canonical re-emission (strict `decode` / `decode_orth`
  unchanged).
- `Header::v03`, `V03_VERSION`, `DEFAULT_VERSION` and `HEADERLESS_UID_VERSION`.
- `encode_aspect_compact_v1`: the standalone compact `@aspect` line in the canonical
  Marain-1 form (`@aspect [..] [..] [..]`), never longer than the v0.3 form.
  `encode_aspect_compact` keeps emitting the v0.3 line.
- `tests/fixtures/marain1/corpus_v1.jsonl`: `@1.0` fixtures beside the frozen
  v0.3 corpus (135 frames, one per frozen frame).
- `tests/default_version.rs`: default and explicit-v0.3 encode checks, frozen
  headerless and legacy decode checks, and a decode digest of the frozen corpus
  pinned to the value marain `e513a77` produces.

### Removed

- `PROTOCOL_VERSION`, with no alias. Use `V03_VERSION` for the v0.3 token and
  `DEFAULT_VERSION` for the default. Decode behavior does not depend on the
  name.

### Unchanged

- Decoding of every v0.1, v0.2.1, v0.3 and `@1.0` frame. A headerless UID frame
  still decodes as `"0.3"` (`HEADERLESS_UID_VERSION`), frozen independently of
  the default.
- Version dispatch: only `@1.0` selects Marain-1, any other major >= 1 is
  `UnsupportedVersion`, `@ok/` accepts only `0.1`, `0.2`, `0.2.1`, and `0.3`,
  and frames are decoded whole.
- Existing standalone line encoders (`encode_aspect_compact`,
  `encode_tremor_line`, `encode_strain_line`, `encode_foil_line`) still emit
  the v0.3 line form.

### Rollback

Point `DEFAULT_VERSION` back at `V03_VERSION`. No data step is needed.
