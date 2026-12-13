//! **Marain v0.2.1** — a zero-dependency, strictly reversible, token-efficient
//! agent wire grammar shared across Leyline, Summonr, and Scry.
//!
//! # Round-trip guarantee
//!
//! For every valid [`Frame`], `decode(&encode(&frame)) == Ok(frame)`.
//!
//! ```
//! use marain::{
//!     Direction, EdgeGroup, EdgeUnit, Frame, FrameBody, Header, NavEdge, NavFrame, Provenance,
//!     decode, encode,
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
//! ```

pub mod atom;
pub mod codec;
pub mod error;
pub mod model;

pub use atom::{decode_atom, encode_atom};
pub use codec::{decode, encode, try_encode};
pub use error::{DecodeError, EncodeError};
pub use model::{
    Direction, EdgeGroup, EdgeUnit, Frame, FrameBody, Header, LoopSignal, Marker, MatchKind,
    NavEdge, NavFrame, PROTOCOL_VERSION, Provenance, SymbolRecord,
};
