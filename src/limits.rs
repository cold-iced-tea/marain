//! Hard resource bounds enforced by both text and binary decoders (and encoders)
//! to prevent unbounded allocation from untrusted wire payloads.

/// Maximum total byte size of a single wire frame (text or binary).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum byte length of any single string/atom/source payload.
pub const MAX_STRING_BYTES: usize = 1024 * 1024;
/// Maximum invalidated claim IDs in a frame header.
pub const MAX_INV_CLAIMS: usize = 1024;
/// Maximum symbol records in a single frame.
pub const MAX_SYMBOLS: usize = 4096;
/// Maximum import lines per symbol record.
pub const MAX_IMPORTS_PER_SYMBOL: usize = 512;
/// Maximum edge groups in a navigation frame.
pub const MAX_EDGE_GROUPS: usize = 256;
/// Maximum displayed edges in a single edge group.
pub const MAX_EDGES_PER_GROUP: usize = 4096;
/// Maximum taint labels on a single edge.
pub const MAX_TAINT_LABELS: usize = 32;
/// Maximum hop radius for an `@ego` neighborhood map (1-2 hops).
pub const MAX_EGO_HOPS: u8 = 2;
/// Maximum nodes in an `@ego` neighborhood map.
pub const MAX_EGO_NODES: usize = 256;
/// Maximum edges in an `@ego` neighborhood map.
pub const MAX_EGO_EDGES: usize = 512;
/// Maximum `current-attention` next-hop cues in an `@ego` map.
pub const MAX_ATTENTION_CUES: usize = 32;
/// Maximum displayed entries in a federated `@slice`.
pub const MAX_SLICE_ENTRIES: usize = 1024;
/// Maximum trailing markers in a frame.
pub const MAX_MARKERS: usize = 1024;
/// Maximum symbolic error code length in bytes.
pub const MAX_ERROR_CODE_LEN: usize = 64;
/// Hard compact wire byte cap for an `@aspect` structural surface digest (50-150 B budget).
pub const MAX_ASPECT_COMPACT_BYTES: usize = 150;
/// Maximum symbol sigils in an `@aspect` digest.
pub const MAX_ASPECT_SIGILS: usize = 32;
/// Maximum CPG taint tags in an `@aspect` digest.
pub const MAX_ASPECT_TAINT: usize = 32;
/// Maximum AST motif hashes in an `@aspect` digest.
pub const MAX_ASPECT_MOTIFS: usize = 32;
/// Minimum lowercase hex length for a cryptographic `@tally` / `@foil` digest payload.
pub const MIN_TALLY_DIGEST_HEX: usize = 16;
/// Maximum byte length for a `@tally` digest string (`sha512:` + 128 hex chars = 135 bytes).
pub const MAX_TALLY_DIGEST_LEN: usize = 135;
/// Maximum byte length for a `@tremor` or `@strain` identifier/subject field.
pub const MAX_TREMOR_FIELD_BYTES: usize = 512;
/// Maximum rolling window size / tremor count for a `@strain` summary.
pub const MAX_STRAIN_WINDOW: u32 = 10_000;
/// Maximum byte length of a standalone `@tremor`, `@strain`, or `@foil` wire line.
pub const MAX_MARKER_LINE_BYTES: usize = 16 * 1024;
/// Maximum byte length of a single float wire token.
pub const MAX_FLOAT_TOKEN_BYTES: usize = 64;
/// Maximum conjunctions (prime implicants) in a checked [`crate::WhyHowPoly`].
pub const MAX_WHY_TERMS: usize = 1024;
/// Maximum atoms (factors) in a single conjunction of a checked [`crate::WhyHowPoly`].
pub const MAX_WHY_FACTORS: usize = 64;
/// Maximum pairwise conjunctions a checked `WhyHowPoly::try_times` may expand before
/// absorption (`|a| * |b|`); bounds work and allocation on pathological dense graphs.
pub const MAX_WHY_PAIRWISE: usize = 65_536;
/// Maximum byte length of a checked provenance atom identifier.
pub const MAX_WHY_ATOM_BYTES: usize = 512;
/// Maximum byte length of an `EndorsementProof` verifier identifier.
pub const MAX_VERIFIER_ID_BYTES: usize = 128;
