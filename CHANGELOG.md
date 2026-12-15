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

### Added

- `Header::v03`, `V03_VERSION`, `DEFAULT_VERSION` and `HEADERLESS_UID_VERSION`.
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
  `UnsupportedVersion`, `@ok/` accepts only 0.x, and frames are decoded whole.
- Standalone line encoders still emit the v0.3 line form.

### Rollback

Point `DEFAULT_VERSION` back at `V03_VERSION`. No data step is needed.
