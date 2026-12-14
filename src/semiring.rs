//! Provenance & epistemic semirings (`K`-relations) over Marain's core metadata.
//!
//! A commutative semiring `(K, ⊕, ⊗, 0, 1)` annotates facts so that derived facts carry
//! an exact algebraic account of *how* they were derived (Green, Karvounarakis & Tannen,
//! "Provenance Semirings"):
//!
//! * `⊕` ([`Semiring::plus`]) aggregates **parallel** evidence across alternate derivation paths.
//! * `⊗` ([`Semiring::times`]) composes evidence **in series** along a multi-hop path.
//! * `0` ([`Semiring::zero`]) is "no derivation": the identity of `⊕` and annihilator of `⊗`.
//! * `1` ([`Semiring::one`]) is an exact, durable, untainted primary fact: the identity of `⊗`.
//!
//! Two instances are provided:
//!
//! * [`EpistemicGrade`] — the grade of a fact (confidence, durability, evidence basis,
//!   quarantine, taint). A bounded distributive lattice, so it is a commutative,
//!   idempotent semiring in which both distributive laws hold exactly.
//! * [`WhyHowPoly`] — the absorptive positive-boolean provenance polynomial `PosBool[X]`,
//!   stored as its canonical minimal antichain of prime implicants. It answers
//!   "if `X` is invalidated, does the claim survive via an alternate path?" exactly.
//!
//! The algebra is IR-level only: it introduces no wire or binary syntax.

use std::collections::BTreeSet;

use crate::error::MarainError;
use crate::limits::{
    MAX_TAINT_LABELS, MAX_WHY_ATOM_BYTES, MAX_WHY_FACTORS, MAX_WHY_PAIRWISE, MAX_WHY_TERMS,
};
use crate::model::{
    Confidence, Durability, EdgeGroup, EgoEdge, EgoNode, FederatedSlice, Hearsay, Provenance,
    SymbolRecord, Tally, is_valid_tally_digest,
};

/// A commutative semiring `(K, ⊕, ⊗, 0, 1)`.
///
/// Implementations must satisfy, for all `a`, `b`, `c`:
///
/// 1. `a ⊕ b == b ⊕ a` and `a ⊗ b == b ⊗ a` (commutativity)
/// 2. `(a ⊕ b) ⊕ c == a ⊕ (b ⊕ c)` and `(a ⊗ b) ⊗ c == a ⊗ (b ⊗ c)` (associativity)
/// 3. `0 ⊕ a == a` (additive identity)
/// 4. `1 ⊗ a == a` (multiplicative identity)
/// 5. `0 ⊗ a == 0` (annihilation)
/// 6. `a ⊗ (b ⊕ c) == (a ⊗ b) ⊕ (a ⊗ c)` and `(b ⊕ c) ⊗ a == (b ⊗ a) ⊕ (c ⊗ a)`
///    (left and right distributivity)
///
/// Both instances in this module are additionally **idempotent** (`a ⊕ a == a`), which
/// makes [`natural_le`] a partial order under which `⊕` and `⊗` are monotone.
pub trait Semiring: Clone + PartialEq {
    /// Additive identity / "no derivation path"; multiplicative annihilator.
    fn zero() -> Self;
    /// Multiplicative identity / exact, durable, untainted primary fact.
    fn one() -> Self;
    /// `⊕`: parallel evidence aggregation across alternate derivation paths.
    fn plus(&self, other: &Self) -> Self;
    /// `⊗`: series composition along a multi-hop path.
    fn times(&self, other: &Self) -> Self;

    /// `⊕`-fold of `iter`, starting from [`Semiring::zero`].
    fn sum<I: IntoIterator<Item = Self>>(iter: I) -> Self {
        iter.into_iter().fold(Self::zero(), |acc, x| acc.plus(&x))
    }

    /// `⊗`-fold of `iter`, starting from [`Semiring::one`].
    fn product<I: IntoIterator<Item = Self>>(iter: I) -> Self {
        iter.into_iter().fold(Self::one(), |acc, x| acc.times(&x))
    }
}

/// Natural order of an idempotent semiring: `a ≤ b` iff `a ⊕ b == b`.
///
/// For [`EpistemicGrade`] this reads "`b` is at least as trustworthy as `a`"; for
/// [`WhyHowPoly`] it reads "`a` implies `b`".
pub fn natural_le<S: Semiring>(a: &S, b: &S) -> bool {
    a.plus(b) == *b
}

/// The boolean semiring `(bool, ∨, ∧, false, true)`: plain reachability.
impl Semiring for bool {
    fn zero() -> Self {
        false
    }

    fn one() -> Self {
        true
    }

    fn plus(&self, other: &Self) -> Self {
        *self || *other
    }

    fn times(&self, other: &Self) -> Self {
        *self && *other
    }
}

/// Evidence basis of a derivation: hash-pinned primary evidence or unpinned prose.
///
/// Ordered `Hearsay < Tally`. `⊕` takes the stronger basis, `⊗` the weaker: one
/// `@hearsay` hop downgrades a whole chain to `Hearsay`, while an independent `@tally`
/// path restores `Tally`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceBasis {
    /// Unpinned secondary prose claim (`@hearsay`).
    Hearsay,
    /// Hash-pinned primary evidence (`@tally`) or a structural index fact.
    Tally,
}

impl EvidenceBasis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hearsay => "hearsay",
            Self::Tally => "tally",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "hearsay" => Some(Self::Hearsay),
            "tally" => Some(Self::Tally),
            _ => None,
        }
    }
}

/// Strength rank of a confidence tier: `Exact > Heuristic > Dynamic > Unknown`.
const fn confidence_rank(c: Confidence) -> u8 {
    match c {
        Confidence::Unknown => 0,
        Confidence::Dynamic => 1,
        Confidence::Heuristic => 2,
        Confidence::Exact => 3,
    }
}

/// Strength rank of a durability tier: `Durable > Normal > Volatile`.
const fn durability_rank(d: Durability) -> u8 {
    match d {
        Durability::Volatile => 0,
        Durability::Normal => 1,
        Durability::Durable => 2,
    }
}

fn stronger_confidence(a: Confidence, b: Confidence) -> Confidence {
    if confidence_rank(a) >= confidence_rank(b) {
        a
    } else {
        b
    }
}

fn weaker_confidence(a: Confidence, b: Confidence) -> Confidence {
    if confidence_rank(a) <= confidence_rank(b) {
        a
    } else {
        b
    }
}

fn stronger_durability(a: Durability, b: Durability) -> Durability {
    if durability_rank(a) >= durability_rank(b) {
        a
    } else {
        b
    }
}

fn weaker_durability(a: Durability, b: Durability) -> Durability {
    if durability_rank(a) <= durability_rank(b) {
        a
    } else {
        b
    }
}

/// The grade of a single existing derivation path.
///
/// `PathGrade` is the product of five distributive lattices, ordered by trustworthiness:
///
/// | component     | order (weak → strong)                       | `⊕` (join) | `⊗` (meet) |
/// |---------------|---------------------------------------------|------------|------------|
/// | `confidence`  | `Unknown < Dynamic < Heuristic < Exact`     | stronger   | weaker     |
/// | `durability`  | `Volatile < Normal < Durable`               | stronger   | weaker     |
/// | `evidence`    | `Hearsay < Tally`                           | stronger   | weaker     |
/// | `quarantined` | `true < false`                              | `a && b`   | `a \|\| b` |
/// | `taint`       | reverse inclusion (`S ≤ T` iff `S ⊇ T`)     | `S ∩ T`    | `S ∪ T`    |
///
/// A product of distributive lattices is a distributive lattice, so [`PathGrade::join`]
/// and [`PathGrade::meet`] are commutative, associative, idempotent, absorptive, and
/// distribute over each other in both directions.
///
/// The operations are **unchecked and exact**: the taint set is never truncated, because
/// capping a union would break associativity and distributivity. Resource bounds are
/// enforced separately by [`PathGrade::validate`] and the checked
/// [`EpistemicGrade::try_plus`] / [`EpistemicGrade::try_times`], which fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PathGrade {
    pub confidence: Confidence,
    pub durability: Durability,
    pub evidence: EvidenceBasis,
    pub quarantined: bool,
    /// Taint labels in deterministic canonical (sorted, deduplicated) order.
    pub taint: BTreeSet<String>,
}

impl PathGrade {
    /// The top grade: exact, durable, tally-backed, unquarantined, untainted.
    pub const fn exact() -> Self {
        Self::new(Confidence::Exact, Durability::Durable, EvidenceBasis::Tally)
    }

    /// An unquarantined, untainted grade with the given tiers.
    pub const fn new(
        confidence: Confidence,
        durability: Durability,
        evidence: EvidenceBasis,
    ) -> Self {
        Self {
            confidence,
            durability,
            evidence,
            quarantined: false,
            taint: BTreeSet::new(),
        }
    }

    /// Builder helper to set the quarantine flag.
    pub fn with_quarantined(mut self, quarantined: bool) -> Self {
        self.quarantined = quarantined;
        self
    }

    /// Builder helper to replace the taint label set.
    pub fn with_taint<I, S>(mut self, taint: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.taint = taint.into_iter().map(Into::into).collect();
        self
    }

    /// Lattice join (`⊕` on existing paths): the best of two alternate derivations.
    pub fn join(&self, other: &Self) -> Self {
        Self {
            confidence: stronger_confidence(self.confidence, other.confidence),
            durability: stronger_durability(self.durability, other.durability),
            evidence: self.evidence.max(other.evidence),
            quarantined: self.quarantined && other.quarantined,
            taint: self.taint.intersection(&other.taint).cloned().collect(),
        }
    }

    /// Lattice meet (`⊗` on existing paths): the weakest link of a series composition.
    pub fn meet(&self, other: &Self) -> Self {
        Self {
            confidence: weaker_confidence(self.confidence, other.confidence),
            durability: weaker_durability(self.durability, other.durability),
            evidence: self.evidence.min(other.evidence),
            quarantined: self.quarantined || other.quarantined,
            taint: self.taint.union(&other.taint).cloned().collect(),
        }
    }

    /// Fail closed unless the taint set fits [`MAX_TAINT_LABELS`].
    pub fn validate(&self) -> Result<(), MarainError> {
        if self.taint.len() > MAX_TAINT_LABELS {
            return Err(MarainError::LimitExceeded {
                field: "grade.taint",
                actual: self.taint.len(),
                max: MAX_TAINT_LABELS,
            });
        }
        Ok(())
    }
}

/// Epistemic grade semiring: [`PathGrade`] with an adjoined exact zero.
///
/// `Zero` ("no derivation path") is a fresh bottom element below every [`PathGrade`], so
/// it is the exact additive identity (`Zero ⊕ x == x`) and exact multiplicative
/// annihilator (`Zero ⊗ x == Zero`). Adjoining a bottom to a distributive lattice keeps
/// it distributive, hence `EpistemicGrade` is a commutative idempotent semiring with
/// `⊕ = join`, `⊗ = meet`, `0 = Zero`, and `1 = Present(PathGrade::exact())`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EpistemicGrade {
    /// No derivation path exists.
    Zero,
    /// At least one derivation path exists, with this aggregate grade.
    Present(PathGrade),
}

impl EpistemicGrade {
    /// An unquarantined, untainted present grade with the given tiers.
    pub const fn present(
        confidence: Confidence,
        durability: Durability,
        evidence: EvidenceBasis,
    ) -> Self {
        Self::Present(PathGrade::new(confidence, durability, evidence))
    }

    /// The aggregate path grade, or `None` for [`EpistemicGrade::Zero`].
    pub const fn path(&self) -> Option<&PathGrade> {
        match self {
            Self::Zero => None,
            Self::Present(p) => Some(p),
        }
    }

    pub const fn is_zero(&self) -> bool {
        matches!(self, Self::Zero)
    }

    /// True when a derivation exists but every alternate path is quarantined.
    pub const fn is_quarantined(&self) -> bool {
        matches!(self, Self::Present(p) if p.quarantined)
    }

    /// True when a derivation exists and rests only on unpinned `@hearsay` prose.
    pub const fn is_hearsay(&self) -> bool {
        matches!(self, Self::Present(p) if matches!(p.evidence, EvidenceBasis::Hearsay))
    }

    /// True when a derivation exists and is not quarantined.
    pub const fn is_admissible(&self) -> bool {
        matches!(self, Self::Present(p) if !p.quarantined)
    }

    /// Fail closed unless the grade fits the taint cap ([`PathGrade::validate`]).
    pub fn validate(&self) -> Result<(), MarainError> {
        match self {
            Self::Zero => Ok(()),
            Self::Present(p) => p.validate(),
        }
    }

    /// Checked `⊕`: the exact [`Semiring::plus`] result, or `E_LIMIT_EXCEEDED` if it
    /// breaches the taint cap. Never truncates.
    pub fn try_plus(&self, other: &Self) -> Result<Self, MarainError> {
        let out = self.plus(other);
        out.validate()?;
        Ok(out)
    }

    /// Checked `⊗`: the exact [`Semiring::times`] result, or `E_LIMIT_EXCEEDED` if it
    /// breaches the taint cap. Never truncates.
    pub fn try_times(&self, other: &Self) -> Result<Self, MarainError> {
        let out = self.times(other);
        out.validate()?;
        Ok(out)
    }
}

impl From<PathGrade> for EpistemicGrade {
    fn from(path: PathGrade) -> Self {
        Self::Present(path)
    }
}

impl Semiring for EpistemicGrade {
    fn zero() -> Self {
        Self::Zero
    }

    fn one() -> Self {
        Self::Present(PathGrade::exact())
    }

    fn plus(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Zero, x) | (x, Self::Zero) => x.clone(),
            (Self::Present(a), Self::Present(b)) => Self::Present(a.join(b)),
        }
    }

    fn times(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Zero, _) | (_, Self::Zero) => Self::Zero,
            (Self::Present(a), Self::Present(b)) => Self::Present(a.meet(b)),
        }
    }
}

/// One conjunction of provenance atoms (a supporting set).
type Conjunction = BTreeSet<String>;

/// Reduce `candidates` to their minimal antichain under `⊆`, failing closed as soon as
/// the surviving antichain exceeds `max_terms` or a surviving conjunction exceeds
/// `max_factors`.
///
/// Candidates are visited in ascending size order, so a kept conjunction can never be
/// absorbed by a later one: the kept list only grows, which makes the early exit exact.
fn minimize_capped(
    mut candidates: Vec<Conjunction>,
    max_terms: usize,
    max_factors: usize,
) -> Result<BTreeSet<Conjunction>, MarainError> {
    candidates.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    candidates.dedup();
    let mut kept: Vec<Conjunction> = Vec::new();
    for cand in candidates {
        if kept.iter().any(|k| k.is_subset(&cand)) {
            continue;
        }
        if cand.len() > max_factors {
            return Err(MarainError::LimitExceeded {
                field: "why.factors",
                actual: cand.len(),
                max: max_factors,
            });
        }
        if kept.len() >= max_terms {
            return Err(MarainError::LimitExceeded {
                field: "why.terms",
                actual: kept.len() + 1,
                max: max_terms,
            });
        }
        kept.push(cand);
    }
    Ok(kept.into_iter().collect())
}

fn minimize(candidates: Vec<Conjunction>) -> BTreeSet<Conjunction> {
    match minimize_capped(candidates, usize::MAX, usize::MAX) {
        Ok(terms) => terms,
        Err(_) => unreachable!("uncapped minimization cannot exceed a limit"),
    }
}

/// Absorptive positive-boolean provenance polynomial `PosBool[X]`.
///
/// A monotone boolean function over provenance atoms `X` (file, symbol, edge, or claim
/// identifiers), stored as its unique canonical form: the minimal antichain of prime
/// implicants. Each inner set is a conjunction of atoms (a *minimal supporting set*);
/// the outer set is their disjunction.
///
/// * `zero()` = `{}` — the empty disjunction: false, no proof.
/// * `one()` = `{{}}` — one empty conjunction: true, an unconditional axiom.
/// * `atom(x)` = `{{x}}`.
/// * `⊕` = union of conjunctions, then absorption (`S1 ⊆ S2` drops `S2`).
/// * `⊗` = pairwise union of conjunctions, then absorption.
///
/// Because the stored form is canonical, structural equality (`==`) is exactly logical
/// equivalence, and all commutative idempotent semiring laws (plus absorption
/// `a ⊕ (a ⊗ b) == a`) hold identically. Cyclic derivations therefore converge: a path
/// that re-enters a cycle only yields supersets of an existing conjunction, which are
/// absorbed.
///
/// [`Semiring::plus`] / [`Semiring::times`] are exact and unbounded; untrusted or dense
/// inputs must go through [`WhyHowPoly::try_plus`] / [`WhyHowPoly::try_times`], which
/// fail closed on the `limits.rs` caps instead of exhausting memory.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct WhyHowPoly {
    terms: BTreeSet<Conjunction>,
}

impl WhyHowPoly {
    /// The single-atom polynomial `{{id}}` (unchecked).
    pub fn atom(id: impl Into<String>) -> Self {
        Self {
            terms: BTreeSet::from([BTreeSet::from([id.into()])]),
        }
    }

    /// Checked single-atom constructor: rejects empty, oversized
    /// (`> MAX_WHY_ATOM_BYTES`), or control-character-bearing identifiers.
    pub fn try_atom(id: impl Into<String>) -> Result<Self, MarainError> {
        let id = id.into();
        validate_atom(&id)?;
        Ok(Self::atom(id))
    }

    /// Build from arbitrary conjunctions, minimizing to the canonical antichain (unchecked).
    pub fn from_terms<I, T, S>(terms: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            terms: minimize(collect_terms(terms)),
        }
    }

    /// Checked [`WhyHowPoly::from_terms`]: validates every atom and enforces
    /// `MAX_WHY_PAIRWISE` on the raw input size plus `MAX_WHY_TERMS` / `MAX_WHY_FACTORS`
    /// on the minimized result.
    pub fn try_from_terms<I, T, S>(terms: I) -> Result<Self, MarainError>
    where
        I: IntoIterator<Item = T>,
        T: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut raw: Vec<Conjunction> = Vec::new();
        for term in terms {
            if raw.len() >= MAX_WHY_PAIRWISE {
                return Err(MarainError::LimitExceeded {
                    field: "why.pairwise",
                    actual: raw.len() + 1,
                    max: MAX_WHY_PAIRWISE,
                });
            }
            let mut conj = Conjunction::new();
            for atom in term {
                let atom = atom.into();
                validate_atom(&atom)?;
                conj.insert(atom);
            }
            raw.push(conj);
        }
        Ok(Self {
            terms: minimize_capped(raw, MAX_WHY_TERMS, MAX_WHY_FACTORS)?,
        })
    }

    /// The canonical minimal antichain of conjunctions.
    pub fn terms(&self) -> &BTreeSet<BTreeSet<String>> {
        &self.terms
    }

    /// Number of prime implicants.
    pub fn term_count(&self) -> usize {
        self.terms.len()
    }

    /// True for `zero()` (no proof).
    pub fn is_zero(&self) -> bool {
        self.terms.is_empty()
    }

    /// True for `one()` (unconditionally true).
    pub fn is_one(&self) -> bool {
        self.terms.len() == 1 && self.terms.iter().all(BTreeSet::is_empty)
    }

    /// Every atom the polynomial mentions, in canonical order.
    pub fn atoms(&self) -> BTreeSet<&str> {
        self.terms
            .iter()
            .flat_map(|t| t.iter().map(String::as_str))
            .collect()
    }

    /// Fail closed unless the polynomial fits `MAX_WHY_TERMS` / `MAX_WHY_FACTORS`.
    pub fn validate(&self) -> Result<(), MarainError> {
        if self.terms.len() > MAX_WHY_TERMS {
            return Err(MarainError::LimitExceeded {
                field: "why.terms",
                actual: self.terms.len(),
                max: MAX_WHY_TERMS,
            });
        }
        if let Some(worst) = self.terms.iter().map(BTreeSet::len).max()
            && worst > MAX_WHY_FACTORS
        {
            return Err(MarainError::LimitExceeded {
                field: "why.factors",
                actual: worst,
                max: MAX_WHY_FACTORS,
            });
        }
        Ok(())
    }

    /// Checked `⊕`: the exact [`Semiring::plus`] result, or `E_LIMIT_EXCEEDED` when it
    /// would exceed `MAX_WHY_TERMS` conjunctions or `MAX_WHY_FACTORS` atoms per conjunction.
    pub fn try_plus(&self, other: &Self) -> Result<Self, MarainError> {
        let raw: Vec<Conjunction> = self.terms.union(&other.terms).cloned().collect();
        Ok(Self {
            terms: minimize_capped(raw, MAX_WHY_TERMS, MAX_WHY_FACTORS)?,
        })
    }

    /// Checked `⊗`: the exact [`Semiring::times`] result, or `E_LIMIT_EXCEEDED`.
    ///
    /// Fails before allocating when the pairwise expansion `|self| * |other|` exceeds
    /// `MAX_WHY_PAIRWISE`, and afterwards when the minimized result exceeds
    /// `MAX_WHY_TERMS` conjunctions or `MAX_WHY_FACTORS` atoms per conjunction.
    pub fn try_times(&self, other: &Self) -> Result<Self, MarainError> {
        let pairs = self.terms.len().saturating_mul(other.terms.len());
        if pairs > MAX_WHY_PAIRWISE {
            return Err(MarainError::LimitExceeded {
                field: "why.pairwise",
                actual: pairs,
                max: MAX_WHY_PAIRWISE,
            });
        }
        Ok(Self {
            terms: minimize_capped(
                pairwise_unions(&self.terms, &other.terms),
                MAX_WHY_TERMS,
                MAX_WHY_FACTORS,
            )?,
        })
    }

    /// Evaluate under a liveness valuation: true iff some conjunction has every atom alive.
    ///
    /// This is the semiring homomorphism `PosBool[X] → bool` induced by `is_alive`.
    pub fn evaluate(&self, is_alive: impl Fn(&str) -> bool) -> bool {
        self.terms
            .iter()
            .any(|term| term.iter().all(|atom| is_alive(atom)))
    }

    /// True iff the claim still holds after every atom in `invalidated` is deleted,
    /// changed, or quarantined — i.e. some supporting set avoids `invalidated` entirely.
    pub fn survives_invalidation(&self, invalidated: &BTreeSet<String>) -> bool {
        self.terms.iter().any(|term| term.is_disjoint(invalidated))
    }

    /// The residual polynomial after invalidating `invalidated`: every conjunction that
    /// mentions an invalidated atom is dropped (substituting `0` for those atoms).
    pub fn without(&self, invalidated: &BTreeSet<String>) -> Self {
        Self {
            terms: self
                .terms
                .iter()
                .filter(|term| term.is_disjoint(invalidated))
                .cloned()
                .collect(),
        }
    }

    /// The minimal supporting sets: each is an irredundant set of atoms that suffices,
    /// on its own, to derive the claim. This is the canonical antichain itself.
    pub fn minimal_supports(&self) -> BTreeSet<BTreeSet<String>> {
        self.terms.clone()
    }

    /// The minimal cut witnesses: each is an irredundant set of atoms whose joint
    /// invalidation defeats **every** supporting set (a minimal hitting set).
    ///
    /// Computed exactly as the lattice dual `⊗_{T ∈ terms} (⊕_{x ∈ T} atom(x))` under
    /// the checked caps, failing closed with `E_LIMIT_EXCEEDED` on blow-up.
    ///
    /// * `zero()` yields `{{}}`: the claim is already unsupported, the empty cut suffices.
    /// * `one()` yields `{}`: an unconditional claim has no cut.
    /// * A singleton witness `{x}` marks `x` as a bridge (single point of failure).
    pub fn minimal_cut_witnesses(&self) -> Result<BTreeSet<BTreeSet<String>>, MarainError> {
        let mut dual = Self::one();
        for term in &self.terms {
            let clause = Self {
                terms: term.iter().map(|x| BTreeSet::from([x.clone()])).collect(),
            };
            dual = dual.try_times(&clause)?;
        }
        Ok(dual.terms)
    }

    /// Evaluate in an arbitrary target semiring: `⊕_{T ∈ terms} ⊗_{x ∈ T} valuation(x)`.
    ///
    /// When `S` is a bounded distributive lattice (as [`EpistemicGrade`] and `bool`
    /// are), this is the unique semiring homomorphism extending `valuation`, so e.g. the
    /// aggregate [`EpistemicGrade`] of a claim can be read off its provenance polynomial.
    pub fn eval_in<S: Semiring>(&self, valuation: impl Fn(&str) -> S) -> S {
        S::sum(
            self.terms
                .iter()
                .map(|term| S::product(term.iter().map(|atom| valuation(atom)))),
        )
    }
}

fn validate_atom(id: &str) -> Result<(), MarainError> {
    if id.is_empty() {
        return Err(MarainError::InvalidProvenanceAtom {
            reason: "provenance atom must not be empty".to_owned(),
        });
    }
    if id.len() > MAX_WHY_ATOM_BYTES {
        return Err(MarainError::LimitExceeded {
            field: "why.atom_bytes",
            actual: id.len(),
            max: MAX_WHY_ATOM_BYTES,
        });
    }
    if id
        .chars()
        .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}')
    {
        return Err(MarainError::InvalidProvenanceAtom {
            reason: "provenance atom must not contain control characters".to_owned(),
        });
    }
    Ok(())
}

fn collect_terms<I, T, S>(terms: I) -> Vec<Conjunction>
where
    I: IntoIterator<Item = T>,
    T: IntoIterator<Item = S>,
    S: Into<String>,
{
    terms
        .into_iter()
        .map(|t| t.into_iter().map(Into::into).collect())
        .collect()
}

fn pairwise_unions(a: &BTreeSet<Conjunction>, b: &BTreeSet<Conjunction>) -> Vec<Conjunction> {
    let mut out = Vec::with_capacity(a.len().saturating_mul(b.len()));
    for x in a {
        for y in b {
            out.push(x.union(y).cloned().collect());
        }
    }
    out
}

impl Semiring for WhyHowPoly {
    fn zero() -> Self {
        Self {
            terms: BTreeSet::new(),
        }
    }

    fn one() -> Self {
        Self {
            terms: BTreeSet::from([BTreeSet::new()]),
        }
    }

    fn plus(&self, other: &Self) -> Self {
        Self {
            terms: minimize(self.terms.union(&other.terms).cloned().collect()),
        }
    }

    fn times(&self, other: &Self) -> Self {
        Self {
            terms: minimize(pairwise_unions(&self.terms, &other.terms)),
        }
    }
}

// --- Bridges from the canonical semantic IR ---------------------------------------------

impl Provenance {
    /// The confidence tier an evidential provenance prefix denotes
    /// (`=` exact, `~` heuristic, `+` dynamic, `?` unknown).
    pub const fn to_confidence(self) -> Confidence {
        match self {
            Self::StaticExact => Confidence::Exact,
            Self::StaticHeuristic => Confidence::Heuristic,
            Self::Dynamic => Confidence::Dynamic,
            Self::Unknown => Confidence::Unknown,
        }
    }
}

impl EgoEdge {
    /// Grade of one hop along this edge: confidence from its provenance, taint from its
    /// CPG taint labels; durable and tally-backed (a structural index fact).
    pub fn epistemic_grade(&self) -> EpistemicGrade {
        EpistemicGrade::Present(
            PathGrade::new(
                self.provenance.to_confidence(),
                Durability::Durable,
                EvidenceBasis::Tally,
            )
            .with_taint(self.taint.iter().cloned()),
        )
    }
}

impl EgoNode {
    /// Grade of this node from its effective confidence and durability tiers.
    pub fn epistemic_grade(&self) -> EpistemicGrade {
        EpistemicGrade::present(
            self.effective_confidence(),
            self.effective_durability(),
            EvidenceBasis::Tally,
        )
    }
}

impl EdgeGroup {
    /// Grade of every edge in this group: confidence from the group provenance.
    pub fn epistemic_grade(&self) -> EpistemicGrade {
        EpistemicGrade::present(
            self.provenance.to_confidence(),
            Durability::Durable,
            EvidenceBasis::Tally,
        )
    }
}

impl SymbolRecord {
    /// Grade of this record from its effective tiers and inline `quarantined` flag.
    pub fn epistemic_grade(&self) -> EpistemicGrade {
        EpistemicGrade::Present(
            PathGrade::new(
                self.effective_confidence(),
                self.effective_durability(),
                EvidenceBasis::Tally,
            )
            .with_quarantined(self.quarantined),
        )
    }
}

impl FederatedSlice {
    /// Grade of this slice from its declared durability and confidence tiers.
    pub fn epistemic_grade(&self) -> EpistemicGrade {
        EpistemicGrade::present(self.confidence, self.durability, EvidenceBasis::Tally)
    }
}

impl Tally {
    /// Grade of this `@tally`: the multiplicative identity when its digest is a valid
    /// hash pin. A forged or malformed digest fails closed to the hearsay grade.
    pub fn epistemic_grade(&self) -> EpistemicGrade {
        if is_valid_tally_digest(&self.digest) {
            EpistemicGrade::one()
        } else {
            hearsay_grade()
        }
    }
}

impl Hearsay {
    /// Grade of an unpinned `@hearsay` prose claim: unknown confidence, volatile,
    /// hearsay-backed. Composing it in series downgrades the whole chain to `Hearsay`.
    pub fn epistemic_grade(&self) -> EpistemicGrade {
        hearsay_grade()
    }
}

fn hearsay_grade() -> EpistemicGrade {
    EpistemicGrade::present(
        Confidence::Unknown,
        Durability::Volatile,
        EvidenceBasis::Hearsay,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poly(terms: &[&[&str]]) -> WhyHowPoly {
        WhyHowPoly::from_terms(terms.iter().map(|t| t.iter().copied()))
    }

    #[test]
    fn absorption_keeps_minimal_antichain() {
        let p = poly(&[&["a", "b"], &["a"], &["a", "b", "c"], &["d", "e"]]);
        assert_eq!(p, poly(&[&["a"], &["d", "e"]]));
        assert_eq!(p.term_count(), 2);
    }

    #[test]
    fn zero_and_one_are_distinct_canonical_forms() {
        assert!(WhyHowPoly::zero().is_zero());
        assert!(WhyHowPoly::one().is_one());
        assert_ne!(WhyHowPoly::zero(), WhyHowPoly::one());
        assert_eq!(poly(&[&["a"], &[]]), WhyHowPoly::one());
    }

    #[test]
    fn cut_witnesses_are_minimal_hitting_sets() {
        let p = poly(&[&["a", "b"], &["c"]]);
        let cuts = p.minimal_cut_witnesses().unwrap();
        assert_eq!(cuts, poly(&[&["a", "c"], &["b", "c"]]).minimal_supports());
        assert_eq!(
            WhyHowPoly::zero().minimal_cut_witnesses().unwrap(),
            WhyHowPoly::one().minimal_supports()
        );
        assert!(
            WhyHowPoly::one()
                .minimal_cut_witnesses()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn try_atom_rejects_malformed_identifiers() {
        assert!(WhyHowPoly::try_atom("src/a.rs:f").is_ok());
        assert_eq!(
            WhyHowPoly::try_atom("").unwrap_err().code(),
            crate::E_INVALID_PROVENANCE_ATOM
        );
        assert_eq!(
            WhyHowPoly::try_atom("a\nb").unwrap_err().code(),
            crate::E_INVALID_PROVENANCE_ATOM
        );
        assert_eq!(
            WhyHowPoly::try_atom("x".repeat(MAX_WHY_ATOM_BYTES + 1))
                .unwrap_err()
                .code(),
            crate::E_LIMIT_EXCEEDED
        );
    }

    #[test]
    fn grade_taint_cap_is_checked_not_truncating() {
        let big = |prefix: &str| {
            EpistemicGrade::Present(
                PathGrade::exact()
                    .with_taint((0..MAX_TAINT_LABELS).map(|i| format!("{prefix}{i}"))),
            )
        };
        let (a, b) = (big("a"), big("b"));
        assert!(a.validate().is_ok());
        assert_eq!(a.try_times(&b).unwrap_err().code(), crate::E_LIMIT_EXCEEDED);
        assert_eq!(
            a.times(&b).path().unwrap().taint.len(),
            2 * MAX_TAINT_LABELS
        );
        assert_eq!(a.try_plus(&b).unwrap().path().unwrap().taint.len(), 0);
    }
}
