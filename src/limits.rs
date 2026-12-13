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
