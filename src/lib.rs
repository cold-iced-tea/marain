//! **Marain v0.3** — a zero-dependency, strictly reversible, token-efficient
//! transmission-first 3-substrate wire protocol shared across Leyline, Summonr, and Scry.
//!
//! # Substrates
//! 1. **Canonical Semantic IR** ([`model`], [`limits`], [`error`])
//! 2. **LLM-Text UID Wire Codec** ([`codec`], [`atom`]) — Marain-1 `@1.0` by default, explicit `@ok/0.3`, with full v0.2.1 backward decoding
//! 3. **Deterministic Zero-Dep Binary IPC Codec** ([`binary`]) — bounded allocation, IR-exact round-trip
//! 4. **Scry Display-Primitive Projection Adapter** ([`scry`])
//! 5. **Provenance & Integrity Algebra** ([`semiring`], [`integrity`]) — exact `K`-relation
//!    semirings ([`EpistemicGrade`], [`WhyHowPoly`]) and a Biba integrity lattice with
//!    robust declassification ([`IntegrityEnvelope`], `E_INTEGRITY_VIOLATION`). Pure IR-level
//!    algebra: it adds no wire or binary syntax.
//! 6. **Decision-Theoretic Calibration** ([`calibration`]) — the mathematical engine behind
//!    `Header.wager`, `@tremor`, and `@strain`: a strictly proper threshold-shifted Brier
//!    rule with zero-forfeit abstention, anytime-valid e-value martingales with e-CUSUM,
//!    and conformal risk control. It adds no wire or binary syntax.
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
pub mod calibration;
pub mod codec;
pub mod error;
pub mod integrity;
pub mod limits;
pub mod model;
pub mod scry;
pub mod semiring;

pub use atom::{decode_atom, encode_atom};
pub use binary::{BINARY_MAGIC, BINARY_VERSION, decode_binary, encode_binary};
pub use calibration::{
    AdaptiveBet, BettingStrategy, ConformalRiskGate, ConformalSample, EValueMonitor, EValueStep,
    GateDecision, ThresholdBrierRule, WagerAction, score_frame_wager, score_header_wager,
    split_conformal_quantile,
};
pub use codec::{
    LenientOptions, decode, decode_aspect_line, decode_foil_line, decode_orth, decode_strain_line,
    decode_tremor_line, encode, encode_aspect_compact, encode_aspect_compact_v1, encode_foil_line,
    encode_orth, encode_strain_line, encode_tremor_line, encode_uid, fit_aspect_budget,
    format_canonical_float, parse_llm, parse_llm_with_options, try_encode,
};
pub use error::{
    DecodeError, E_INTEGRITY_VIOLATION, E_INVALID_CALIBRATION, E_INVALID_ENDORSEMENT,
    E_INVALID_PROVENANCE_ATOM, E_LIMIT_EXCEEDED, E_ORTH_VIOLATION, EncodeError, MarainError,
};
pub use integrity::{
    EndorsementProof, IntegrityEnvelope, IntegrityLevel, IntegritySink, check_frame_integrity,
    check_frame_integrity_from, classify_frame_integrity, classify_frame_integrity_from,
    is_valid_verifier_id,
};
pub use model::{
    AspectDigest, AttentionCue, Confidence, CpgRole, CutoverState, DEFAULT_VERSION, Direction,
    Durability, EdgeGroup, EdgeUnit, EditFrame, EgoEdge, EgoMap, EgoNode, FederatedId,
    FederatedSlice, Foil, Frame, FrameBody, HEADERLESS_UID_VERSION, Header, Hearsay, Illocution,
    LoopSignal, MARAIN1_VERSION, Marker, MatchKind, NavEdge, NavFrame, Provenance, SliceEntry,
    StagedCutover, Strain, StrainTrend, SymbolRecord, SymbolicError, Tally, TallyKind, Tremor,
    TremorKind, V03_VERSION, is_valid_loop_action, is_valid_symbolic_error_code,
    is_valid_tally_digest,
};
pub use scry::{ScryPrimitive, ScryProjection, project_to_scry, try_project_to_scry};
pub use semiring::{EpistemicGrade, EvidenceBasis, PathGrade, Semiring, WhyHowPoly, natural_le};
