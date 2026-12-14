//! Biba integrity lattice with robust declassification (endorsement).
//!
//! Biba's strict integrity model is the dual of confidentiality: information may only
//! flow **down** the integrity order. Low-integrity data (prose, comments, `@hearsay`)
//! must never influence a high-integrity sink (asserting a claim, crossing an `orth`
//! boundary, deciding a vow verdict, supplying tool-dispatch arguments, or performing a
//! cutover).
//!
//! * [`IntegrityLevel`] — the total lattice
//!   `UntrustedProse < CodeComment < RepoCode < OwnerPolicy < CompilerAst`.
//! * [`IntegritySink`] — the minimum level each sensitive operation requires.
//! * [`EndorsementProof`] — a robust-declassification witness: the only way to raise
//!   integrity, and only on the authority of a strictly higher level.
//! * [`IntegrityEnvelope`] — a payload tagged with its integrity, its
//!   [`EpistemicGrade`], and an optional endorsement; [`IntegrityEnvelope::check_flow`]
//!   enforces noninterference and fails closed with `E_INTEGRITY_VIOLATION`.
//! * [`classify_frame_integrity`] / [`check_frame_integrity`] — the same check applied
//!   directly to a [`Frame`].
//!
//! # Trust boundary
//!
//! This module validates the **structure** of an endorsement (shape of the verifier
//! id, hash pin, and the level arithmetic). It cannot authenticate that a proof was
//! really issued by the named verifier: an [`EndorsementProof`] must be constructed
//! by trusted host code, never parsed from model- or repository-authored text. Hosts
//! that keep a registry of pinned verifiers should use
//! [`IntegrityEnvelope::check_flow_verified`].

use crate::error::MarainError;
use crate::limits::MAX_VERIFIER_ID_BYTES;
use crate::model::{
    Confidence, EditFrame, Frame, FrameBody, Illocution, Marker, StagedCutover, is_valid_hash_pin,
    is_valid_tally_digest,
};
use crate::semiring::{EpistemicGrade, EvidenceBasis, PathGrade, Semiring};

/// Biba integrity level: a strict total lattice, ascending in trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntegrityLevel {
    /// Free-form natural language of unknown origin: chat text, web content, `@hearsay`.
    UntrustedProse,
    /// Text embedded in repository files that the compiler ignores: comments, docs.
    CodeComment,
    /// Repository source and structured facts derived from it by an index.
    RepoCode,
    /// Policy stated by the repository owner / operator through a trusted channel.
    OwnerPolicy,
    /// Output of a deterministic, hash-pinned verifier (compiler, AST, type checker).
    CompilerAst,
}

impl IntegrityLevel {
    /// Every level, ascending.
    pub const ALL: [Self; 5] = [
        Self::UntrustedProse,
        Self::CodeComment,
        Self::RepoCode,
        Self::OwnerPolicy,
        Self::CompilerAst,
    ];

    /// Lattice join `⊔` (the higher level).
    pub fn join(self, other: Self) -> Self {
        self.max(other)
    }

    /// Lattice meet `⊓` (the lower level).
    pub fn meet(self, other: Self) -> Self {
        self.min(other)
    }

    /// True iff `self >= required`.
    pub fn dominates(self, required: Self) -> bool {
        self >= required
    }

    /// Canonical symbolic name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UntrustedProse => "untrusted_prose",
            Self::CodeComment => "code_comment",
            Self::RepoCode => "repo_code",
            Self::OwnerPolicy => "owner_policy",
            Self::CompilerAst => "compiler_ast",
        }
    }

    /// Parse a canonical symbolic name (exact match only).
    pub fn parse_level(s: &str) -> Option<Self> {
        match s {
            "untrusted_prose" => Some(Self::UntrustedProse),
            "code_comment" => Some(Self::CodeComment),
            "repo_code" => Some(Self::RepoCode),
            "owner_policy" => Some(Self::OwnerPolicy),
            "compiler_ast" => Some(Self::CompilerAst),
            _ => None,
        }
    }
}

/// A sensitive operation, with the minimum integrity its inputs must carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntegritySink {
    /// Asserting a claim as fact (`act=ASSERT`). Requires `RepoCode`.
    AssertClaim,
    /// Crossing a strict `orth` cloister boundary. Requires `RepoCode`.
    OrthBoundary,
    /// Deciding a vow verdict. Requires `OwnerPolicy`.
    VowVerdict,
    /// Supplying arguments to a tool dispatch. Requires `OwnerPolicy`.
    ToolDispatchArgs,
    /// Performing a staged cutover. Requires `CompilerAst`; see
    /// [`IntegritySink::min_endorsable_source`] for the endorsed `OwnerPolicy` path.
    CutoverAction,
}

impl IntegritySink {
    /// Every sink.
    pub const ALL: [Self; 5] = [
        Self::AssertClaim,
        Self::OrthBoundary,
        Self::VowVerdict,
        Self::ToolDispatchArgs,
        Self::CutoverAction,
    ];

    /// Minimum **effective** integrity required to flow into this sink.
    pub const fn min_integrity(self) -> IntegrityLevel {
        match self {
            Self::AssertClaim | Self::OrthBoundary => IntegrityLevel::RepoCode,
            Self::VowVerdict | Self::ToolDispatchArgs => IntegrityLevel::OwnerPolicy,
            Self::CutoverAction => IntegrityLevel::CompilerAst,
        }
    }

    /// Minimum **intrinsic** integrity that endorsed data must already have to enter
    /// this sink.
    ///
    /// `CutoverAction` policy, exactly: data is admitted iff either
    ///
    /// 1. it is intrinsically `CompilerAst` and carries no endorsement, or
    /// 2. it is intrinsically at least `OwnerPolicy` **and** carries a valid
    ///    [`EndorsementProof`] to `CompilerAst` — which the robust-declassification
    ///    invariant only permits with `policy_authority == CompilerAst`, i.e. issued
    ///    by a hash-pinned deterministic verifier.
    ///
    /// Data intrinsically below `OwnerPolicy` can never reach a cutover, endorsed or
    /// not. Every other sink accepts any intrinsic level once validly endorsed.
    pub const fn min_endorsable_source(self) -> IntegrityLevel {
        match self {
            Self::CutoverAction => IntegrityLevel::OwnerPolicy,
            _ => IntegrityLevel::UntrustedProse,
        }
    }

    /// Canonical symbolic name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AssertClaim => "assert_claim",
            Self::OrthBoundary => "orth_boundary",
            Self::VowVerdict => "vow_verdict",
            Self::ToolDispatchArgs => "tool_dispatch_args",
            Self::CutoverAction => "cutover_action",
        }
    }

    /// Parse a canonical symbolic name (exact match only).
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|sink| sink.as_str() == s)
    }
}

/// True iff `s` is a strictly symbolic verifier identifier: 1..=`MAX_VERIFIER_ID_BYTES`
/// bytes, starting with an ASCII alphanumeric, drawn only from `A-Z a-z 0-9 _ - . : /`.
/// Whitespace, control characters, non-ASCII, and natural-language prose are rejected.
pub fn is_valid_verifier_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_VERIFIER_ID_BYTES
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
}

/// Robust-declassification witness: evidence that a verifier, acting on sufficient
/// policy authority, endorsed data from `endorsed_from` up to `endorsed_to`.
///
/// **Robust declassification invariant** ([`EndorsementProof::validate`]):
///
/// 1. `verifier_id` satisfies [`is_valid_verifier_id`];
/// 2. `evidence_hash` is a valid hash pin (`>= 8` even lowercase hex digits, or a
///    prefixed `alg:hex` digest — the `@edit` / `@cutover` / `@tally` pin rules);
/// 3. `endorsed_to > endorsed_from` (an endorsement only ever raises integrity);
/// 4. `policy_authority >= OwnerPolicy`;
/// 5. `policy_authority > endorsed_from` (strictly: no level endorses itself);
/// 6. `policy_authority >= endorsed_to` (authority cannot grant more than it holds).
///
/// Consequently low-integrity data (`UntrustedProse`, `CodeComment`, `@hearsay`) can
/// never author its own declassification rule, and only a `CompilerAst` authority (a
/// deterministic verifier) can endorse anything to `CompilerAst`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EndorsementProof {
    pub verifier_id: String,
    pub evidence_hash: String,
    pub endorsed_from: IntegrityLevel,
    pub endorsed_to: IntegrityLevel,
    pub policy_authority: IntegrityLevel,
}

impl EndorsementProof {
    /// Construct and validate a proof, failing closed with `E_INVALID_ENDORSEMENT`.
    pub fn new(
        verifier_id: impl Into<String>,
        evidence_hash: impl Into<String>,
        endorsed_from: IntegrityLevel,
        endorsed_to: IntegrityLevel,
        policy_authority: IntegrityLevel,
    ) -> Result<Self, MarainError> {
        let proof = Self {
            verifier_id: verifier_id.into(),
            evidence_hash: evidence_hash.into(),
            endorsed_from,
            endorsed_to,
            policy_authority,
        };
        proof.validate()?;
        Ok(proof)
    }

    /// Check the robust declassification invariant (fields are public, so every
    /// consumer re-validates; a proof is never trusted merely for existing).
    pub fn validate(&self) -> Result<(), MarainError> {
        let fail = |reason: &str| {
            Err(MarainError::InvalidEndorsement {
                reason: reason.to_owned(),
            })
        };
        if !is_valid_verifier_id(&self.verifier_id) {
            return fail("verifier_id is not a symbolic verifier identifier");
        }
        if !is_valid_hash_pin(&self.evidence_hash) {
            return fail("evidence_hash is not a valid hash pin");
        }
        if self.endorsed_to <= self.endorsed_from {
            return fail("endorsed_to must be strictly above endorsed_from");
        }
        if self.policy_authority < IntegrityLevel::OwnerPolicy {
            return fail("policy_authority must be at least owner_policy");
        }
        if self.policy_authority <= self.endorsed_from {
            return fail("policy_authority must strictly dominate endorsed_from");
        }
        if self.policy_authority < self.endorsed_to {
            return fail("policy_authority must dominate endorsed_to");
        }
        Ok(())
    }

    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }
}

/// A payload tagged with its Biba integrity, epistemic grade, and optional endorsement.
#[derive(Debug, Clone, PartialEq)]
pub struct IntegrityEnvelope<T> {
    pub payload: T,
    /// Intrinsic integrity of the payload's origin.
    pub integrity: IntegrityLevel,
    pub grade: EpistemicGrade,
    pub endorsement: Option<EndorsementProof>,
}

impl<T> IntegrityEnvelope<T> {
    /// An unendorsed envelope.
    pub fn new(payload: T, integrity: IntegrityLevel, grade: EpistemicGrade) -> Self {
        Self {
            payload,
            integrity,
            grade,
            endorsement: None,
        }
    }

    /// Attach an endorsement. It is validated lazily and fail-closed by
    /// [`IntegrityEnvelope::effective_integrity`], never trusted on attachment.
    pub fn with_endorsement(mut self, proof: EndorsementProof) -> Self {
        self.endorsement = Some(proof);
        self
    }

    /// Transform the payload, preserving integrity, grade, and endorsement. Use only
    /// for transformations that introduce no other input; otherwise use
    /// [`IntegrityEnvelope::derive_from`].
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> IntegrityEnvelope<U> {
        IntegrityEnvelope {
            payload: f(self.payload),
            integrity: self.integrity,
            grade: self.grade,
            endorsement: self.endorsement,
        }
    }

    /// Derive a value from this envelope **and** `other` (Biba no-read-down).
    ///
    /// The result's intrinsic integrity is the meet of both inputs' intrinsic
    /// integrities, its grade is their series composition `⊗`, and any prior
    /// endorsement is cleared: an endorsement vouches for one specific datum and does
    /// not transfer to anything computed from it.
    pub fn derive_from<U, V>(
        &self,
        other: &IntegrityEnvelope<U>,
        combined: V,
    ) -> IntegrityEnvelope<V> {
        IntegrityEnvelope {
            payload: combined,
            integrity: self.integrity.meet(other.integrity),
            grade: self.grade.times(&other.grade),
            endorsement: None,
        }
    }

    fn violation(
        &self,
        sink: Option<IntegritySink>,
        actual: IntegrityLevel,
        reason: impl Into<String>,
    ) -> MarainError {
        MarainError::IntegrityViolation {
            sink,
            required: sink.map(IntegritySink::min_integrity),
            actual,
            reason: reason.into(),
        }
    }

    fn effective_for(&self, sink: Option<IntegritySink>) -> Result<IntegrityLevel, MarainError> {
        if self.grade.is_zero() {
            return Err(self.violation(sink, self.integrity, "grade is zero (no derivation)"));
        }
        if self.grade.is_quarantined() {
            return Err(self.violation(sink, self.integrity, "grade is quarantined"));
        }
        match &self.endorsement {
            Some(proof) => {
                if let Err(e) = proof.validate() {
                    return Err(self.violation(sink, self.integrity, e.to_string()));
                }
                if proof.endorsed_from != self.integrity {
                    return Err(self.violation(
                        sink,
                        self.integrity,
                        "endorsement endorsed_from does not match envelope integrity",
                    ));
                }
                Ok(proof.endorsed_to)
            }
            None if self.grade.is_hearsay() => Ok(IntegrityLevel::UntrustedProse),
            None => Ok(self.integrity),
        }
    }

    /// The integrity this envelope may be treated as, validated fail-closed:
    ///
    /// * a `Zero` or quarantined grade is an error — no endorsement can lift it;
    /// * with an endorsement: the proof must satisfy
    ///   [`EndorsementProof::validate`] and its `endorsed_from` must equal the
    ///   envelope's intrinsic `integrity`, yielding `endorsed_to`; any defect is an
    ///   error (an invalid proof never silently falls back to the intrinsic level);
    /// * without one: a `Hearsay`-backed grade is capped at `UntrustedProse`;
    ///   otherwise the intrinsic `integrity`.
    pub fn effective_integrity(&self) -> Result<IntegrityLevel, MarainError> {
        self.effective_for(None)
    }

    /// Enforce strict Biba noninterference for a flow into `sink`.
    ///
    /// Succeeds iff [`IntegrityEnvelope::effective_integrity`] succeeds and dominates
    /// [`IntegritySink::min_integrity`], and — when endorsed — the intrinsic integrity
    /// dominates [`IntegritySink::min_endorsable_source`]. Otherwise fails closed with
    /// [`MarainError::IntegrityViolation`] (`E_INTEGRITY_VIOLATION`).
    pub fn check_flow(&self, sink: IntegritySink) -> Result<(), MarainError> {
        let effective = self.effective_for(Some(sink))?;
        if !effective.dominates(sink.min_integrity()) {
            return Err(self.violation(
                Some(sink),
                effective,
                "effective integrity does not dominate the sink requirement",
            ));
        }
        if self.endorsement.is_some() && !self.integrity.dominates(sink.min_endorsable_source()) {
            return Err(self.violation(
                Some(sink),
                self.integrity,
                "intrinsic integrity is below the sink's minimum endorsable source",
            ));
        }
        Ok(())
    }

    /// [`IntegrityEnvelope::check_flow`], additionally requiring any attached
    /// endorsement to be accepted by the host's `verify` callback (e.g. a lookup of
    /// `verifier_id` / `evidence_hash` in a registry of pinned deterministic verifiers).
    pub fn check_flow_verified(
        &self,
        sink: IntegritySink,
        verify: impl Fn(&EndorsementProof) -> bool,
    ) -> Result<(), MarainError> {
        if let Some(proof) = &self.endorsement
            && !verify(proof)
        {
            return Err(self.violation(
                Some(sink),
                self.integrity,
                "endorsement rejected by host verifier registry",
            ));
        }
        self.check_flow(sink)
    }
}

fn edit_is_pinned(edit: &EditFrame) -> bool {
    is_valid_hash_pin(&edit.expected_sig_hash)
        && is_valid_hash_pin(&edit.expected_body_hash)
        && edit.new_sig_hash.as_deref().is_none_or(is_valid_hash_pin)
        && edit.new_body_hash.as_deref().is_none_or(is_valid_hash_pin)
        && edit.cutover.as_ref().is_none_or(cutover_is_pinned)
}

fn cutover_is_pinned(cutover: &StagedCutover) -> bool {
    is_valid_hash_pin(&cutover.signature_hash)
        && is_valid_hash_pin(&cutover.body_hash)
        && is_valid_hash_pin(&cutover.pre_hash)
        && is_valid_hash_pin(&cutover.post_hash)
}

/// Structural integrity ceiling of a frame: the highest level its own content allows,
/// whatever its source claims. `CompilerAst` means "no structural restriction".
fn frame_integrity_ceiling(frame: &Frame) -> IntegrityLevel {
    let mut ceiling = IntegrityLevel::CompilerAst;
    for marker in &frame.markers {
        let cap = match marker {
            Marker::Hearsay(_) | Marker::Foil(_) => Some(IntegrityLevel::UntrustedProse),
            Marker::Tally(tally) if !is_valid_tally_digest(&tally.digest) => {
                Some(IntegrityLevel::UntrustedProse)
            }
            _ => None,
        };
        if let Some(cap) = cap {
            ceiling = ceiling.meet(cap);
        }
    }
    let unpinned = match &frame.body {
        FrameBody::Edit(edit) => !edit_is_pinned(edit),
        FrameBody::Cutover(cutover) => !cutover_is_pinned(cutover),
        _ => false,
    };
    if unpinned || frame.has_illocution_contradiction() {
        ceiling = ceiling.meet(IntegrityLevel::UntrustedProse);
    }
    let petition = frame.header.illocution == Some(Illocution::Petition)
        || matches!(&frame.body, FrameBody::Error(err) if err.illocution == Illocution::Petition);
    if petition {
        ceiling = ceiling.meet(IntegrityLevel::CodeComment);
    }
    ceiling
}

fn frame_grade(frame: &Frame) -> EpistemicGrade {
    let hearsay = frame
        .markers
        .iter()
        .any(|m| matches!(m, Marker::Hearsay(_)));
    let quarantined = frame.header.quarantined != Some(0) || frame.has_quarantined_evidence();
    EpistemicGrade::Present(
        PathGrade::new(
            if frame.is_unknown_abstain() {
                Confidence::Unknown
            } else {
                Confidence::Exact
            },
            frame.header.effective_durability(),
            if hearsay {
                EvidenceBasis::Hearsay
            } else {
                EvidenceBasis::Tally
            },
        )
        .with_quarantined(quarantined),
    )
}

/// Classify a frame produced by a source of intrinsic integrity `source`.
///
/// The envelope's integrity is `source ⊓ ceiling`, where the structural ceiling is:
///
/// | frame content                                                        | ceiling          |
/// |----------------------------------------------------------------------|------------------|
/// | any `@hearsay` marker                                                | `UntrustedProse` |
/// | any `@foil` marker (synthetic `sim=true` mutant, or forged)          | `UntrustedProse` |
/// | any `@tally` marker with an invalid digest                           | `UntrustedProse` |
/// | `@edit` / `@cutover` body with a missing or malformed hash pin       | `UntrustedProse` |
/// | header `act=` contradicting the `@err` body `act=`                   | `UntrustedProse` |
/// | `act=PETITION` (header or `@err` body)                               | `CodeComment`    |
/// | otherwise (`act=ASSERT` or omitted)                                  | unrestricted     |
///
/// The envelope's grade is quarantined when the header's `quarantined` count is
/// unverified (`?`) or non-zero, or the frame carries quarantined symbols /
/// `@quarantined` markers — such a frame fails closed at every sink. Its evidence
/// basis is `Hearsay` iff a `@hearsay` marker is present, its confidence `Unknown` iff
/// [`Frame::is_unknown_abstain`], and its durability the header's effective tier.
///
/// The envelope never carries an endorsement: a frame cannot endorse itself.
pub fn classify_frame_integrity_from(
    frame: &Frame,
    source: IntegrityLevel,
) -> IntegrityEnvelope<()> {
    IntegrityEnvelope::new(
        (),
        source.meet(frame_integrity_ceiling(frame)),
        frame_grade(frame),
    )
}

/// [`classify_frame_integrity_from`] with the default source `RepoCode`: a frame is, at
/// best, a structured fact derived from repository code. Nothing on the wire can lift a
/// frame to `OwnerPolicy` or `CompilerAst`; that takes a host-asserted source level or
/// an [`EndorsementProof`].
pub fn classify_frame_integrity(frame: &Frame) -> IntegrityEnvelope<()> {
    classify_frame_integrity_from(frame, IntegrityLevel::RepoCode)
}

/// Enforce Biba noninterference on a frame from a source of integrity `source`.
pub fn check_frame_integrity_from(
    frame: &Frame,
    source: IntegrityLevel,
    sink: IntegritySink,
) -> Result<(), MarainError> {
    classify_frame_integrity_from(frame, source).check_flow(sink)
}

/// Enforce Biba noninterference on a frame from the default `RepoCode` source.
///
/// A clean `act=ASSERT` (or act-less) frame therefore reaches `AssertClaim` and
/// `OrthBoundary`, and never `VowVerdict`, `ToolDispatchArgs`, or `CutoverAction`.
pub fn check_frame_integrity(frame: &Frame, sink: IntegritySink) -> Result<(), MarainError> {
    check_frame_integrity_from(frame, IntegrityLevel::RepoCode, sink)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Header;

    #[test]
    fn level_names_round_trip_and_reject_near_misses() {
        for level in IntegrityLevel::ALL {
            assert_eq!(IntegrityLevel::parse_level(level.as_str()), Some(level));
        }
        for sink in IntegritySink::ALL {
            assert_eq!(IntegritySink::parse(sink.as_str()), Some(sink));
        }
        for bad in ["", "RepoCode", "repo_code ", "compiler", "owner policy"] {
            assert_eq!(IntegrityLevel::parse_level(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn verifier_id_is_strictly_symbolic() {
        for ok in ["rustc", "leyline/ast-verify:1.2", "a", "V_9-x.y"] {
            assert!(is_valid_verifier_id(ok), "{ok:?}");
        }
        let long = "a".repeat(MAX_VERIFIER_ID_BYTES + 1);
        for bad in [
            "",
            " rustc",
            "the owner said so",
            "rustc\n",
            "-rustc",
            "rüstc",
            "a\u{200b}b",
            long.as_str(),
        ] {
            assert!(!is_valid_verifier_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn clean_frame_reaches_only_repo_code_sinks() {
        let frame = Frame {
            header: Header::new("t").with_illocution(Illocution::Assert),
            body: FrameBody::Empty,
            markers: vec![],
        };
        assert!(check_frame_integrity(&frame, IntegritySink::AssertClaim).is_ok());
        assert!(check_frame_integrity(&frame, IntegritySink::OrthBoundary).is_ok());
        for sink in [
            IntegritySink::VowVerdict,
            IntegritySink::ToolDispatchArgs,
            IntegritySink::CutoverAction,
        ] {
            assert_eq!(
                check_frame_integrity(&frame, sink).unwrap_err().code(),
                crate::E_INTEGRITY_VIOLATION
            );
        }
    }
}
