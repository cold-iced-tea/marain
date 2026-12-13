//! **Marain v0.3** — a zero-dependency, strictly reversible, token-efficient
//! transmission-first 3-substrate wire protocol shared across Leyline, Summonr, and Scry.
//!
//! # Substrates
//! 1. **Canonical Semantic IR** ([`model`], [`limits`], [`error`])
//! 2. **LLM-Text UID Wire Codec** ([`codec`], [`atom`]) — `@ok/0.3` with full v0.2.1 backward decoding
//! 3. **Deterministic Zero-Dep Binary IPC Codec** ([`binary`]) — bounded allocation, IR-exact round-trip
//! 4. **Scry Display-Primitive Projection Adapter** ([`scry`])
//!
//! # Round-trip guarantee
//!
//! For every valid [`Frame`], `decode(&try_encode(&frame)?) == Ok(frame)` and
//! `decode_binary(&encode_binary(&frame)?) == Ok(frame)`.
//!
//! ```
//! use marain::{
//!     Direction, EdgeGroup, EdgeUnit, Frame, FrameBody, Header, NavEdge, NavFrame, Provenance,
//!     decode, decode_binary, encode, encode_binary,
//! };
//!
//! let frame = Frame {
//!     header: Header::new("r7"),
//!     body: FrameBody::Navigation(NavFrame {
//!         root: "src/auth.rs:verify".into(),
//!         groups: vec![EdgeGroup {
//!             provenance: Provenance::StaticExact,
//!             direction: Direction::In,
//!             kind: "CALLS".into(),
//!             unit: EdgeUnit::Sites,
//!             total_peers: 2,
//!             total_units: 3,
//!             entries: vec![
//!                 NavEdge::new("src/api.rs:login", 2),
//!                 NavEdge::new("src/api.rs:refresh", 1),
//!             ],
//!         }],
//!     }),
//!     markers: vec![],
//! };
//! let wire = encode(&frame);
//! assert_eq!(decode(&wire).unwrap(), frame);
//! let bin = encode_binary(&frame).unwrap();
//! assert_eq!(decode_binary(&bin).unwrap(), frame);
//! ```

pub mod atom;
pub mod binary;
pub mod codec;
pub mod error;
pub mod limits;
pub mod model;
pub mod scry;

pub use atom::{decode_atom, encode_atom};
pub use binary::{BINARY_MAGIC, BINARY_VERSION, decode_binary, encode_binary};
pub use codec::{
    decode, decode_aspect_line, decode_foil_line, decode_orth, decode_strain_line,
    decode_tremor_line, encode, encode_aspect_compact, encode_foil_line, encode_orth,
    encode_strain_line, encode_tremor_line, encode_uid, fit_aspect_budget, format_canonical_float,
    try_encode,
};
pub use error::{DecodeError, E_ORTH_VIOLATION, EncodeError};
pub use model::{
    AspectDigest, AttentionCue, Confidence, CpgRole, CutoverState, Direction, Durability,
    EdgeGroup, EdgeUnit, EditFrame, EgoEdge, EgoMap, EgoNode, FederatedId, FederatedSlice, Foil,
    Frame, FrameBody, Header, Hearsay, Illocution, LoopSignal, Marker, MatchKind, NavEdge,
    NavFrame, PROTOCOL_VERSION, Provenance, SliceEntry, StagedCutover, Strain, StrainTrend,
    SymbolRecord, SymbolicError, Tally, TallyKind, Tremor, TremorKind, is_valid_loop_action,
    is_valid_symbolic_error_code, is_valid_tally_digest,
};
pub use scry::{ScryPrimitive, ScryProjection, project_to_scry, try_project_to_scry};
