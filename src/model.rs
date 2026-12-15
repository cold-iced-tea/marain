use crate::limits::{MAX_ERROR_CODE_LEN, MAX_TALLY_DIGEST_LEN, MIN_TALLY_DIGEST_HEX};

/// Marain v0.3 wire protocol version token (explicit `@ok/0.3` framing, opt-in via [`Header::v03`]).
pub const V03_VERSION: &str = "0.3";

/// Marain-1 (A6 "sigil rings") wire protocol version token (`@1.0`).
pub const MARAIN1_VERSION: &str = "1.0";

/// Wire protocol version emitted by the default constructor [`Header::new`] (Marain-1).
///
/// Rolling back the default means pointing this at [`V03_VERSION`]; no data step is needed
/// because every version stays decodable.
pub const DEFAULT_VERSION: &str = MARAIN1_VERSION;

/// Version assigned on decode to a headerless UID frame (one that starts directly with a body
/// line, as emitted by [`crate::encode_uid`]). Headerless UID framing is a v0.3 form, so this is
/// frozen at `"0.3"` and is deliberately independent of [`DEFAULT_VERSION`]: stored and corpus
/// frames must keep decoding exactly as they did before the default changed.
pub const HEADERLESS_UID_VERSION: &str = "0.3";

/// Header versions the legacy `@ok/<ver>` decoder accepts. Any other `0.x` (for example
/// `@ok/0.9`) fails closed with `DecodeError::UnsupportedVersion`.
pub(crate) const LEGACY_VERSIONS: &[&str] = &["0.1", "0.2", "0.2.1", V03_VERSION];

/// Returns true iff `version` is a known legacy (`@ok/<ver>`) header version.
#[inline]
pub(crate) fn is_legacy_version(version: &str) -> bool {
    LEGACY_VERSIONS.contains(&version)
}

/// Returns true iff `version` is a header version this crate can encode and decode:
/// a known legacy version or Marain-1 (`"1.0"`).
#[inline]
pub(crate) fn is_supported_version(version: &str) -> bool {
    version == MARAIN1_VERSION || is_legacy_version(version)
}

/// Returns true iff `version` selects the Marain-1 (A6) surface notation (`"1.0"`).
#[inline]
pub(crate) fn is_marain1_version(version: Option<&str>) -> bool {
    version == Some(MARAIN1_VERSION)
}

/// A complete Marain wire frame (v0.3 canonical semantic IR, backward-compatible with v0.2.1).
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub header: Header,
    pub body: FrameBody,
    pub markers: Vec<Marker>,
}

impl Frame {
    /// Returns true when the frame represents an explicit `UNKNOWN` / abstain / quarantined /
    /// unsearched / stale / suspended / unfathomed response (zero-wager invariant: Pitch #5 Threat 4).
    pub fn is_unknown_abstain(&self) -> bool {
        if self.header.quarantined.is_some_and(|q| q > 0) {
            return true;
        }
        if self.header.illocution == Some(Illocution::Petition) {
            return true;
        }
        if self.markers.iter().any(|m| {
            matches!(
                m,
                Marker::Unknown { .. }
                    | Marker::Unsearched { .. }
                    | Marker::Quarantined { .. }
                    | Marker::Stale { .. }
                    | Marker::Suspended { .. }
                    | Marker::Hearsay(_)
            )
        }) {
            return true;
        }
        match &self.body {
            FrameBody::Error(err) => {
                err.illocution == Illocution::Petition
                    || matches!(
                        err.code.as_str(),
                        "UNKNOWN"
                            | "E_UNKNOWN"
                            | "E_ABSTAIN"
                            | "E_UNFATHOMED"
                            | "E_QUARANTINED"
                            | "E_STALE"
                            | "E_SUSPENDED"
                            | "E_NOT_FOUND"
                            | "E_UNSEARCHED"
                    )
            }
            FrameBody::Symbols(syms) => syms
                .iter()
                .any(|s| s.quarantined || s.confidence == Some(Confidence::Unknown)),
            FrameBody::Navigation(nav) => nav
                .groups
                .iter()
                .any(|g| g.provenance == Provenance::Unknown),
            FrameBody::NotFound { .. } => true,
            FrameBody::EgoMap(ego) => {
                ego.nodes
                    .iter()
                    .any(|n| n.confidence == Some(Confidence::Unknown))
                    || ego
                        .edges
                        .iter()
                        .any(|e| e.provenance == Provenance::Unknown)
            }
            FrameBody::Slice(slice) => {
                slice.confidence == Confidence::Unknown
                    || slice
                        .entries
                        .iter()
                        .any(|e| e.confidence == Confidence::Unknown)
            }
            _ => false,
        }
    }

    /// Returns true when `header.illocution` contradicts `FrameBody::Error.illocution`
    /// (Threat 3 strict ASSERT vs PETITION separation).
    pub fn has_illocution_contradiction(&self) -> bool {
        matches!(
            (self.header.illocution, &self.body),
            (Some(hdr), FrameBody::Error(err)) if hdr != err.illocution
        )
    }

    /// Minimum number of distinct quarantined symbols/markers present in the frame.
    ///
    /// A frame with quarantined evidence must never claim `header.quarantined == Some(n)`
    /// with `n < self.min_quarantined_count()`.
    pub fn min_quarantined_count(&self) -> u64 {
        use std::borrow::Cow;
        use std::collections::HashSet;

        let mut symbol_keys: HashSet<(&str, Option<&str>)> = HashSet::new();
        let mut symbol_wire_ids: HashSet<Cow<'_, str>> = HashSet::new();
        if let FrameBody::Symbols(syms) = &self.body {
            for s in syms {
                if s.quarantined {
                    symbol_keys.insert((s.file.as_str(), s.symbol.as_deref()));
                    let wire = match &s.symbol {
                        Some(sym) => Cow::Owned(format!("{}:{sym}", s.file)),
                        None => Cow::Borrowed(s.file.as_str()),
                    };
                    symbol_wire_ids.insert(wire);
                }
            }
        }
        let mut extra_markers: HashSet<&str> = HashSet::new();
        for m in &self.markers {
            if let Marker::Quarantined { sym, .. } = m
                && !symbol_wire_ids.contains(sym.as_str())
            {
                extra_markers.insert(sym.as_str());
            }
        }
        (symbol_keys.len() + extra_markers.len()) as u64
    }

    /// Returns true when the frame carries any quarantined symbol or `@quarantined` marker.
    ///
    /// A frame with quarantined evidence must never claim `header.quarantined == Some(0)`.
    pub fn has_quarantined_evidence(&self) -> bool {
        self.min_quarantined_count() > 0
    }

    /// Effective calibrated confidence stake (`wager`) in `[0.0, 1.0]`.
    ///
    /// Always returns `0.0` when omitted or when the frame represents `UNKNOWN` / abstain.
    pub fn effective_wager(&self) -> f64 {
        if self.is_unknown_abstain() {
            return 0.0;
        }
        match self.header.wager {
            Some(w) if w.is_finite() && (0.0..=1.0).contains(&w) => {
                if w == 0.0 {
                    0.0
                } else {
                    w
                }
            }
            _ => 0.0,
        }
    }
}

/// Unified illocutionary act tag (`ASSERT` vs `PETITION` / `?`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Illocution {
    /// Verified claim / factual assertion (`ASSERT`).
    Assert,
    /// Held, unverified, or escalation request (`PETITION` / `?`).
    Petition,
}

impl Illocution {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Assert => "ASSERT",
            Self::Petition => "PETITION",
        }
    }

    /// Strict parser rejecting ambiguous or lowercase tags.
    pub fn parse_strict(s: &str) -> Option<Self> {
        match s {
            "ASSERT" => Some(Self::Assert),
            "PETITION" | "?" => Some(Self::Petition),
            _ => None,
        }
    }
}

/// Explicit durability tier for frames, symbols, slices, and ego nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Durability {
    /// Transient / in-flight state (`volatile`).
    Volatile,
    /// Standard working state (`normal`).
    Normal,
    /// Anchored / committed / persistent state (`durable`).
    Durable,
}

impl Durability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Volatile => "volatile",
            Self::Normal => "normal",
            Self::Durable => "durable",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "volatile" => Some(Self::Volatile),
            "normal" => Some(Self::Normal),
            "durable" => Some(Self::Durable),
            _ => None,
        }
    }
}

/// Progressive confidence tier for symbols, slices, and ego nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Confidence {
    Exact,
    Heuristic,
    Dynamic,
    Unknown,
}

impl Confidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Heuristic => "heuristic",
            Self::Dynamic => "dynamic",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "exact" => Some(Self::Exact),
            "heuristic" => Some(Self::Heuristic),
            "dynamic" => Some(Self::Dynamic),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Typed CPG causal/dataflow semantic-case role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CpgRole {
    Source,
    Transform,
    Guard,
    Sink,
}

impl CpgRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Transform => "transform",
            Self::Guard => "guard",
            Self::Sink => "sink",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "source" => Some(Self::Source),
            "transform" => Some(Self::Transform),
            "guard" => Some(Self::Guard),
            "sink" => Some(Self::Sink),
            _ => None,
        }
    }
}

/// Unison-style staged cutover lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CutoverState {
    Pending,
    Staged,
    Committed,
    Aborted,
    RolledBack,
}

impl CutoverState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Staged => "staged",
            Self::Committed => "committed",
            Self::Aborted => "aborted",
            Self::RolledBack => "rolled_back",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "staged" => Some(Self::Staged),
            "committed" => Some(Self::Committed),
            "aborted" => Some(Self::Aborted),
            "rolled_back" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// Returns true iff `s` is a closed symbolic `loop_signal.action` token.
///
/// Allowed values: `"ok"`, `"warn"`, `"halt"`, `"stop"` (forbids empty strings
/// and arbitrary natural-language prose).
pub fn is_valid_loop_action(s: &str) -> bool {
    matches!(s, "ok" | "warn" | "halt" | "stop")
}

/// Returns true iff `s` is a strictly symbolic error code (zero natural-language phrases).
///
/// Allowed characters: ASCII uppercase `A-Z`, digits `0-9`, `_`, `-`, `.`; must contain
/// at least one ASCII uppercase letter, must not be empty, and must be <= `MAX_ERROR_CODE_LEN`.
pub fn is_valid_symbolic_error_code(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ERROR_CODE_LEN
        && s.bytes().all(|b| {
            b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
        })
        && s.bytes().any(|b| b.is_ascii_uppercase())
}

/// Returns true iff `s` is a valid cryptographic digest for `@tally` / `@foil`.
///
/// Requires an explicit allowlisted algorithm prefix (`sha256:`, `blake3:`, or `sha512:`)
/// followed by an even number of lowercase ASCII hex digits (`>= MIN_TALLY_DIGEST_HEX` (16),
/// up to 64 hex for `sha256`/`blake3` or 128 hex for `sha512`), with total length
/// `<= MAX_TALLY_DIGEST_LEN` (135). Rejects unallowlisted prefixes (`none:`, `hearsay:`,
/// etc.), bare unprefixed hex strings, odd-length hex, uppercase/mixed-case hex, empty
/// strings, whitespace, and natural-language prose (Pitch #3 Threat 1; aligned with Scry
/// `is_valid_crypto_digest`).
pub fn is_valid_tally_digest(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_TALLY_DIGEST_LEN {
        return false;
    }
    let Some((alg, hex_part)) = s.split_once(':') else {
        return false;
    };
    let max_hex = match alg {
        "sha256" | "blake3" => 64,
        "sha512" => 128,
        _ => return false,
    };
    hex_part.len() >= MIN_TALLY_DIGEST_HEX
        && hex_part.len() <= max_hex
        && hex_part.len().is_multiple_of(2)
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate a Threat 4 `@edit`/`@cutover` cryptographic hash pin.
///
/// Accepts either a prefixed `alg:hex` digest (`is_valid_tally_digest`) or a
/// raw lowercase even-length hex digest of 8..=128 ASCII hex digits, rejecting
/// short 4-char prose words and natural-language text.
pub fn is_valid_hash_pin(s: &str) -> bool {
    if is_valid_tally_digest(s) {
        return true;
    }
    (8..=128).contains(&s.len())
        && s.len().is_multiple_of(2)
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate a canonical Marain protocol version token (`major.minor` or `major.minor.patch`).
pub fn is_valid_version_token(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 {
        return false;
    }
    let mut count = 0usize;
    for part in s.split('.') {
        count += 1;
        if count > 3 || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
    }
    (2..=3).contains(&count)
}

/// Primary evidence source kind for a hash-pinned [`Tally`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TallyKind {
    /// Leyline symbol/file BLAKE3 hash pin (`leyline_hash`).
    LeylineHash,
    /// Signed graveyard epitaph receipt (`signed_epitaph`).
    SignedEpitaph,
    /// Deterministic read-only tool receipt (`tool_receipt`).
    ToolReceipt,
}

impl TallyKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LeylineHash => "leyline_hash",
            Self::SignedEpitaph => "signed_epitaph",
            Self::ToolReceipt => "tool_receipt",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "leyline_hash" => Some(Self::LeylineHash),
            "signed_epitaph" => Some(Self::SignedEpitaph),
            "tool_receipt" => Some(Self::ToolReceipt),
            _ => None,
        }
    }
}

/// Compact deterministic structural surface digest (`@aspect`, <= 150 B budget).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AspectDigest {
    /// Changed symbol sigils (canonical short IDs/kinds).
    pub sigils: Vec<String>,
    /// CPG taint edge tags (`source`/`transform`/`guard`/`sink` or taint label IDs).
    pub taint: Vec<String>,
    /// Deterministic BLAKE3 truncated AST motif hashes.
    pub motifs: Vec<String>,
    /// Explicit truncation marker when entries were truncated to fit the compact cap.
    pub truncated: bool,
}

/// Inline hash-pinned primary evidence construct (`@tally`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    pub tally_id: String,
    pub kind: TallyKind,
    pub subject: String,
    pub digest: String,
    pub tool: Option<String>,
    pub run_id: Option<String>,
}

/// Explicit epistemic marker for secondary unpinned prose claims (`@hearsay`).
///
/// Structurally distinct from [`Tally`]: a `Hearsay` claim carries no verified
/// cryptographic digest and can never be encoded or laundered as a `@tally`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hearsay {
    pub subject: String,
    pub claim: String,
    pub source: Option<String>,
}

/// Aviation FOQA near-miss precursor tag on a passing run (`@tremor`, Pitch #4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TremorKind {
    /// Used mana >= configured ceiling threshold (e.g. 85%).
    ManaNearCeiling,
    /// Repeated parse/schema retries before succeeding.
    RetryPressure,
    /// Intermediate abstain/fallback recovery before passing.
    RecoveredAbstain,
    /// Narrow Advocate vs Skeptic inquest tally margin or high hearsay-struck ratio.
    CloseInquestSplit,
    /// Output-token surprisal variance exceeded configured threshold.
    SurprisalVariance,
}

impl TremorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManaNearCeiling => "mana_near_ceiling",
            Self::RetryPressure => "retry_pressure",
            Self::RecoveredAbstain => "recovered_abstain",
            Self::CloseInquestSplit => "close_inquest_split",
            Self::SurprisalVariance => "surprisal_variance",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "mana_near_ceiling" => Some(Self::ManaNearCeiling),
            "retry_pressure" => Some(Self::RetryPressure),
            "recovered_abstain" => Some(Self::RecoveredAbstain),
            "close_inquest_split" => Some(Self::CloseInquestSplit),
            "surprisal_variance" => Some(Self::SurprisalVariance),
            _ => None,
        }
    }
}

/// Near-miss precursor telemetry record (`@tremor`) on a passing run (Pitch #4).
///
/// Supports optional per-model/provider baseline `mu_0` (`baseline`) so rolling
/// `strain` can center observables via `(value - baseline).max(0.0)` (Exp 20 guard).
#[derive(Debug, Clone, PartialEq)]
pub struct Tremor {
    pub kind: TremorKind,
    pub subject: String,
    pub value: f64,
    pub aspect_digest: Option<String>,
    pub run_id: Option<String>,
    pub model: Option<String>,
    pub baseline: Option<f64>,
}

impl Tremor {
    /// Baseline-centered observable `(value - mu_0).max(0.0)` (Exp 20 guard).
    pub fn centered_value(&self) -> f64 {
        let mu0 = self.baseline.unwrap_or(0.0);
        if !self.value.is_finite() || !mu0.is_finite() {
            return 0.0;
        }
        let diff = self.value - mu0;
        if !diff.is_finite() {
            return if diff.is_sign_positive() {
                f64::MAX
            } else {
                0.0
            };
        }
        diff.max(0.0)
    }
}

/// Direction of rolling precursor stress (`@strain`, Pitch #4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrainTrend {
    Rising,
    Steady,
    Cooling,
}

impl StrainTrend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rising => "rising",
            Self::Steady => "steady",
            Self::Cooling => "cooling",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "rising" => Some(Self::Rising),
            "steady" => Some(Self::Steady),
            "cooling" => Some(Self::Cooling),
            _ => None,
        }
    }
}

/// Rolling precursor stress score (`@strain`) bound to an `aspect` / symbol (Pitch #4).
#[derive(Debug, Clone, PartialEq)]
pub struct Strain {
    pub subject: String,
    /// Rolling strain score strictly in `[0.0, 1.0]`.
    pub score: f64,
    pub trend: StrainTrend,
    pub window: u32,
    pub tremor_count: u32,
    pub top_kind: Option<TremorKind>,
}

/// AST-forged synthetic defect mutant carrying unforgeable simulation marker `@foil sim=true` (Pitch #7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Foil {
    pub foil_id: String,
    /// Mandatory simulation isolation flag — MUST always be `true` (Pitch #7 Threat 4).
    pub sim: bool,
    pub target_symbol: String,
    pub mutation_kind: String,
    pub digest: String,
}

/// Frame envelope header (`@ok[/<version>] task=... updated=... inv=[...] quarantined=... loop=... [act=...] [dur=...] [wager=...]`).
#[derive(Debug, Clone, PartialEq)]
pub struct Header {
    /// Optional wire version tag (e.g. `Some("0.3")` or `Some("0.2.1")`).
    pub version: Option<String>,
    /// Task or session identifier.
    pub task: String,
    /// Number of indexed files updated during this query.
    pub updated: u64,
    /// Invalidated claim identifiers.
    pub inv: Vec<String>,
    /// Verified count of quarantined symbols, or `None` (`?`) when unverified.
    pub quarantined: Option<u64>,
    /// Loop detection / advisory signal.
    pub loop_signal: LoopSignal,
    /// Optional v0.3 illocutionary act (`ASSERT` or `PETITION`).
    pub illocution: Option<Illocution>,
    /// Optional v0.3 durability tier (`volatile`, `normal`, `durable`).
    pub durability: Option<Durability>,
    /// Optional calibrated confidence stake (`wager`) in `[0.0, 1.0]` (Pitch #5).
    /// `None` or `Some(0.0)` represents zero-wager (`UNKNOWN` / abstain is always zero-cost).
    pub wager: Option<f64>,
}

impl Header {
    /// Create a header in the default wire version ([`DEFAULT_VERSION`], Marain-1 `@1.0`).
    pub fn new(task: impl Into<String>) -> Self {
        Self::with_version(task, DEFAULT_VERSION)
    }

    /// Create an explicit Marain v0.3 (`@ok/0.3`) header with canonical defaults.
    pub fn v03(task: impl Into<String>) -> Self {
        Self::with_version(task, V03_VERSION)
    }

    /// Header assigned to a headerless UID frame on decode (frozen v0.3 semantics).
    pub(crate) fn headerless_uid_default() -> Self {
        let mut h = Self::with_version("default", HEADERLESS_UID_VERSION);
        h.quarantined = None;
        h.loop_signal = LoopSignal::new("ok", 0);
        h
    }

    fn with_version(task: impl Into<String>, version: &str) -> Self {
        Self {
            version: Some(version.to_owned()),
            task: task.into(),
            updated: 0,
            inv: Vec::new(),
            quarantined: Some(0),
            loop_signal: LoopSignal::new("ok", 1),
            illocution: None,
            durability: None,
            wager: None,
        }
    }

    /// Create a Marain-1 (v1.0, A6 "sigil rings") header with canonical defaults.
    pub fn v1(task: impl Into<String>) -> Self {
        Self::with_version(task, MARAIN1_VERSION)
    }

    /// Create a v0.2.1 header for legacy wire compatibility.
    pub fn v021(task: impl Into<String>) -> Self {
        Self::with_version(task, "0.2.1")
    }

    /// Builder helper to set the illocutionary act.
    pub fn with_illocution(mut self, act: Illocution) -> Self {
        self.illocution = Some(act);
        self
    }

    /// Builder helper to set the durability tier.
    pub fn with_durability(mut self, durability: Durability) -> Self {
        self.durability = Some(durability);
        self
    }

    /// Builder helper to set the calibrated confidence stake (`wager` in `[0.0, 1.0]`).
    pub fn with_wager(mut self, wager: f64) -> Self {
        self.wager = Some(wager);
        self
    }

    /// Effective durability tier, defaulting omitted `dur=` to `Durability::Durable`.
    pub const fn effective_durability(&self) -> Durability {
        match self.durability {
            Some(d) => d,
            None => Durability::Durable,
        }
    }
}

/// Loop-guard signal embedded in the header (`loop=<action>(<hit_count>)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopSignal {
    pub action: String,
    pub hit_count: u64,
}

impl LoopSignal {
    pub fn new(action: impl Into<String>, hit_count: u64) -> Self {
        Self {
            action: action.into(),
            hit_count,
        }
    }
}

/// Primary payload of a Marain frame.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum FrameBody {
    /// Empty body (e.g. markers-only response).
    Empty,
    /// One or more symbol records (`find` / `read`).
    Symbols(Vec<SymbolRecord>),
    /// Grouped dependency navigation (`deps`).
    Navigation(NavFrame),
    /// Explicit missing-target response (`@not_found`).
    NotFound { do_not_infer: bool, query: String },
    /// Hash-pinned bidirectional edit frame (`@edit`).
    Edit(EditFrame),
    /// Standalone Unison-style staged cutover frame (`@cutover`).
    Cutover(StagedCutover),
    /// Diagrammatic 1-2 hop ego-map with `current-attention` cues (`@ego`).
    EgoMap(EgoMap),
    /// Federated SCIP-style dependency slice with durability & confidence (`@slice`).
    Slice(FederatedSlice),
    /// Strictly symbolic illocutionary error frame (`@err`).
    Error(SymbolicError),
    /// Compact deterministic structural surface digest (`@aspect`, <= 150 B).
    Aspect(AspectDigest),
    /// Rolling precursor stress score (`@strain`, Pitch #4).
    Strain(Strain),
}

/// Hash-pinned bidirectional edit frame (`@edit`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditFrame {
    pub symbol_id: String,
    pub expected_sig_hash: String,
    pub expected_body_hash: String,
    pub patch_kind: String,
    pub new_sig_hash: Option<String>,
    pub new_body_hash: Option<String>,
    pub cutover: Option<StagedCutover>,
    pub payload: Option<String>,
}

/// Unison-style staged cutover descriptor (`@cutover`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedCutover {
    pub staged_cutover_id: String,
    pub symbol_id: String,
    pub signature_hash: String,
    pub body_hash: String,
    pub pre_hash: String,
    pub post_hash: String,
    pub cutover_state: CutoverState,
}

/// Diagrammatic 1-2 hop ego-map (`@ego`) with explicit `current-attention` next-hop cues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgoMap {
    pub focus: String,
    pub max_hops: u8,
    pub nodes: Vec<EgoNode>,
    pub edges: Vec<EgoEdge>,
    pub next_hops: Vec<AttentionCue>,
    /// Count of peer nodes omitted by a peer cap (`omitted_peers=N` on wire when `> 0`, omitted when `0`).
    pub omitted_peers: usize,
}

/// A node inside an [`EgoMap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgoNode {
    pub id: String,
    pub hop: u8,
    pub role: Option<CpgRole>,
    pub durability: Option<Durability>,
    pub confidence: Option<Confidence>,
}

impl EgoNode {
    /// Effective durability tier, defaulting omitted `dur=` to `Durability::Durable`.
    pub const fn effective_durability(&self) -> Durability {
        match self.durability {
            Some(d) => d,
            None => Durability::Durable,
        }
    }

    /// Effective confidence tier, defaulting omitted `conf=` to `Confidence::Exact`.
    pub const fn effective_confidence(&self) -> Confidence {
        match self.confidence {
            Some(c) => c,
            None => Confidence::Exact,
        }
    }
}

/// A directed edge inside an [`EgoMap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgoEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub provenance: Provenance,
    pub role: Option<CpgRole>,
    pub taint: Vec<String>,
}

/// Explicit `current-attention` next-hop cue for agent navigation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionCue {
    pub target: String,
    pub priority: u8,
    pub cue_code: String,
}

/// Federated SCIP-style symbol identifier (`repo::pkg::path:sym`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FederatedId {
    pub repo: String,
    pub pkg: String,
    pub path: String,
    pub sym: String,
}

impl FederatedId {
    pub fn new(
        repo: impl Into<String>,
        pkg: impl Into<String>,
        path: impl Into<String>,
        sym: impl Into<String>,
    ) -> Self {
        Self {
            repo: repo.into(),
            pkg: pkg.into(),
            path: path.into(),
            sym: sym.into(),
        }
    }
}

/// A single entry in a [`FederatedSlice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceEntry {
    pub id: FederatedId,
    pub kind: String,
    pub confidence: Confidence,
    pub role: Option<CpgRole>,
}

/// Federated SCIP-style dependency slice (`@slice`) with strict truncation invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedSlice {
    pub slice_id: String,
    pub durability: Durability,
    pub confidence: Confidence,
    pub total_items: usize,
    pub entries: Vec<SliceEntry>,
}

impl FederatedSlice {
    pub fn displayed_items(&self) -> usize {
        self.entries.len()
    }

    pub fn omitted_items(&self) -> usize {
        self.total_items.saturating_sub(self.entries.len())
    }
}

/// Strictly symbolic wire error frame (`@err`), forbidding natural-language prose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolicError {
    pub illocution: Illocution,
    pub code: String,
    pub subject: Option<String>,
    pub retryable: bool,
}

/// How a symbol matched a search query (e.g. body-FTS5 `match=body`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchKind {
    Name,
    Signature,
    Body,
    Doc,
    Other(String),
}

impl MatchKind {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Name => "name",
            Self::Signature => "sig",
            Self::Body => "body",
            Self::Doc => "doc",
            Self::Other(s) => s.as_str(),
        }
    }

    pub fn from_atom(s: String) -> Self {
        match s.as_str() {
            "name" => Self::Name,
            "sig" => Self::Signature,
            "body" => Self::Body,
            "doc" => Self::Doc,
            _ => Self::Other(s),
        }
    }
}

/// A symbol (or file-level) record for `find` or `read` responses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SymbolRecord {
    /// When `true`, renders with the `@sym ` prefix (`read` response).
    pub is_primary: bool,
    /// File path containing the symbol (may be empty for external symbols).
    pub file: String,
    /// Symbol name or qualified path within the file (`None` for file-level records).
    pub symbol: Option<String>,
    /// Symbol kind (e.g. `function`, `struct`, `method`, `file`).
    pub kind: String,
    /// 1-based inclusive start line.
    pub start_line: u32,
    /// 1-based inclusive end line.
    pub end_line: u32,
    /// Optional signature hash (`sig=...`).
    pub sig_hash: Option<String>,
    /// Optional body hash (`body=...`).
    pub body_hash: Option<String>,
    /// Optional doc hash (`doc=...`).
    pub doc_hash: Option<String>,
    /// Optional match origin (`match=body`, etc.).
    pub match_kind: Option<MatchKind>,
    /// Whether this symbol is quarantined (`quarantined=true`).
    pub quarantined: bool,
    /// Optional v0.3 durability tier (`dur=...`).
    pub durability: Option<Durability>,
    /// Optional v0.3 confidence tier (`conf=...`).
    pub confidence: Option<Confidence>,
    /// Optional single-line signature (` :: ...`).
    pub signature: Option<String>,
    /// Optional import list (`@imports`).
    pub imports: Vec<String>,
    /// Optional verbatim source or body preview (`@src <bytes>`).
    pub body_preview: Option<String>,
}

impl SymbolRecord {
    /// Construct a symbol record with required identity and span fields.
    pub fn new(
        file: impl Into<String>,
        symbol: Option<String>,
        kind: impl Into<String>,
        start_line: u32,
        end_line: u32,
    ) -> Self {
        Self {
            file: file.into(),
            symbol,
            kind: kind.into(),
            start_line,
            end_line,
            ..Self::default()
        }
    }

    /// Effective durability tier, defaulting omitted `dur=` to `Durability::Durable`.
    pub const fn effective_durability(&self) -> Durability {
        match self.durability {
            Some(d) => d,
            None => Durability::Durable,
        }
    }

    /// Effective confidence tier, defaulting omitted `conf=` to `Confidence::Exact`.
    pub const fn effective_confidence(&self) -> Confidence {
        match self.confidence {
            Some(c) => c,
            None => Confidence::Exact,
        }
    }
}

/// Rooted grouped navigation payload (`deps`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavFrame {
    pub root: String,
    pub groups: Vec<EdgeGroup>,
}

/// Evidential provenance prefix for an edge group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provenance {
    /// `=` statically exact
    StaticExact,
    /// `~` statically heuristic
    StaticHeuristic,
    /// `+` dynamically observed / runtime coverage
    Dynamic,
    /// `?` unknown provenance
    Unknown,
}

impl Provenance {
    /// Terse v0.2.1 sigil (`=`, `~`, `+`, `?`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StaticExact => "=",
            Self::StaticHeuristic => "~",
            Self::Dynamic => "+",
            Self::Unknown => "?",
        }
    }

    /// Readable v0.3 label (`exact`, `heuristic`, `dynamic`, `unknown`; Exp 18 target #3).
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::StaticExact => "exact",
            Self::StaticHeuristic => "heuristic",
            Self::Dynamic => "dynamic",
            Self::Unknown => "unknown",
        }
    }

    /// Parses both v0.3 readable labels and v0.2.1 terse sigils.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "=" | "exact" => Some(Self::StaticExact),
            "~" | "heuristic" => Some(Self::StaticHeuristic),
            "+" | "dynamic" => Some(Self::Dynamic),
            "?" | "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Edge direction relative to the root symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// `<-` incoming edges (e.g. callers, tests covering root)
    In,
    /// `->` outgoing edges (e.g. callees, imports)
    Out,
}

impl Direction {
    pub const fn arrow(self) -> &'static str {
        match self {
            Self::In => "<-",
            Self::Out => "->",
        }
    }

    pub const fn word(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
        }
    }

    pub fn parse_arrow(s: &str) -> Option<Self> {
        match s {
            "<-" => Some(Self::In),
            "->" => Some(Self::Out),
            _ => None,
        }
    }

    pub fn parse_word(s: &str) -> Option<Self> {
        match s {
            "in" => Some(Self::In),
            "out" => Some(Self::Out),
            _ => None,
        }
    }

    /// Parses both v0.3 readable labels (`in`/`out`) and v0.2.1 arrows (`<-`/`->`).
    pub fn parse_any(s: &str) -> Option<Self> {
        Self::parse_word(s).or_else(|| Self::parse_arrow(s))
    }
}

/// Unit label for edge multiplicity totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdgeUnit {
    /// Static call/reference sites (`sites`).
    Sites,
    /// Runtime observed hits (`hits`).
    RuntimeHits,
    /// Git co-commit counts (`cocommits`).
    CoCommits,
}

impl EdgeUnit {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sites => "sites",
            Self::RuntimeHits => "hits",
            Self::CoCommits => "cocommits",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sites" => Some(Self::Sites),
            "hits" => Some(Self::RuntimeHits),
            "cocommits" => Some(Self::CoCommits),
            _ => None,
        }
    }
}

/// A grouped set of navigation edges sharing provenance, direction, and kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeGroup {
    pub provenance: Provenance,
    pub direction: Direction,
    pub kind: String,
    pub unit: EdgeUnit,
    /// Total distinct peers before truncation (`>= entries.len()`).
    pub total_peers: usize,
    /// Total sites/hits/co-commits across all peers (`>= sum(entry.count)`).
    pub total_units: u64,
    /// Displayed peer entries (each with multiplicity >= 1).
    pub entries: Vec<NavEdge>,
}

impl EdgeGroup {
    /// Number of displayed distinct peers.
    pub fn displayed_peers(&self) -> usize {
        self.entries.len()
    }

    /// Number of omitted peers (`total_peers.saturating_sub(entries.len())`).
    pub fn omitted_peers(&self) -> usize {
        self.total_peers.saturating_sub(self.entries.len())
    }

    /// Checked sum of multiplicities across displayed entries (saturating on overflow).
    pub fn displayed_units(&self) -> u64 {
        self.entries
            .iter()
            .fold(0u64, |acc, e| acc.saturating_add(u64::from(e.count)))
    }
}

/// A single peer inside an [`EdgeGroup`], with multiplicity (`count >= 1`)
/// and optional v0.3 CPG causal/dataflow role and taint labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavEdge {
    pub target: String,
    pub count: u32,
    pub cpg_role: Option<CpgRole>,
    pub taint: Vec<String>,
}

impl NavEdge {
    pub fn new(target: impl Into<String>, count: u32) -> Self {
        Self {
            target: target.into(),
            count,
            cpg_role: None,
            taint: Vec::new(),
        }
    }

    pub fn with_cpg(mut self, role: CpgRole, taint: Vec<String>) -> Self {
        self.cpg_role = Some(role);
        self.taint = taint;
        self
    }
}

/// Explicit epistemic, quarantine, and freeze markers.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Marker {
    /// `@none scope=<scope> [dir=<in|out>] [kind=<kind>]` — target exists, no qualifying links.
    None {
        scope: String,
        direction: Option<Direction>,
        kind: Option<String>,
    },
    /// `@unknown scope=<scope> [dir=<in|out>] [kind=<kind>]` — layer state is unknown.
    Unknown {
        scope: String,
        direction: Option<Direction>,
        kind: Option<String>,
    },
    /// `@unsearched scope=<scope> [dir=<in|out>] [kind=<kind>]` — layer was not searched.
    Unsearched {
        scope: String,
        direction: Option<Direction>,
        kind: Option<String>,
    },
    /// `@quarantined sym=<sym> [sig=<sig>] [body=<body>]` — symbol is quarantined.
    Quarantined {
        sym: String,
        sig_hash: Option<String>,
        body_hash: Option<String>,
    },
    /// `!stale sym=<sym> [reason=<reason>]` — known invalidation requiring a fresh anchor.
    Stale { sym: String, reason: Option<String> },
    /// `!suspended sym=<sym> [reason=<reason>]` — recoverable parse freeze (`DIRTY_SUSPENDED`).
    Suspended { sym: String, reason: Option<String> },
    /// `@tally id=... kind=... subject=... digest=... [tool=...] [run_id=...]` — hash-pinned primary evidence.
    Tally(Tally),
    /// `@hearsay epistemic=hearsay subject=... claim=... [source=...]` — unpinned secondary prose claim.
    Hearsay(Hearsay),
    /// `@tremor kind=... subject=... value=... [aspect=...] [run_id=...] [model=...] [baseline=...]` — FOQA near-miss precursor tag on a passing run.
    Tremor(Tremor),
    /// `@foil id=... sim=true target=... kind=... digest=...` — AST-forged synthetic defect mutant carrying unforgeable simulation marker.
    Foil(Foil),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whet_r30_has_quarantined_evidence_false_when_empty() {
        // Kills foil-marain-775a40f7 (`self.min_quarantined_count() > 0` -> `>= 0`).
        let clean = Frame {
            header: Header::new("r30-clean"),
            body: FrameBody::Empty,
            markers: vec![],
        };
        assert_eq!(clean.min_quarantined_count(), 0);
        assert!(
            !clean.has_quarantined_evidence(),
            "frame with zero quarantined symbols/markers must report has_quarantined_evidence == false"
        );

        let quarantined = Frame {
            header: Header::new("r30-q"),
            body: FrameBody::Empty,
            markers: vec![Marker::Quarantined {
                sym: "src/lib.rs:q".into(),
                sig_hash: None,
                body_hash: None,
            }],
        };
        assert_eq!(quarantined.min_quarantined_count(), 1);
        assert!(quarantined.has_quarantined_evidence());
    }

    #[test]
    fn whet_r32_symbols_clean_confidence_not_unknown_abstain() {
        // Kills foil-marain-b52ecd7c (`s.confidence == Some(Confidence::Unknown)` -> `!=`).
        let mut exact_sym = SymbolRecord::new("src/lib.rs", Some("foo".into()), "function", 1, 5);
        exact_sym.confidence = Some(Confidence::Exact);
        let exact_frame = Frame {
            header: Header::new("r32-exact-sym"),
            body: FrameBody::Symbols(vec![exact_sym]),
            markers: vec![],
        };
        assert!(
            !exact_frame.is_unknown_abstain(),
            "non-quarantined symbol with Confidence::Exact must not be unknown_abstain"
        );

        let none_sym = SymbolRecord::new("src/lib.rs", Some("bar".into()), "function", 1, 5);
        let none_frame = Frame {
            header: Header::new("r32-none-sym"),
            body: FrameBody::Symbols(vec![none_sym]),
            markers: vec![],
        };
        assert!(
            !none_frame.is_unknown_abstain(),
            "non-quarantined symbol with confidence=None must not be unknown_abstain"
        );

        let mut unknown_sym = SymbolRecord::new("src/lib.rs", Some("baz".into()), "function", 1, 5);
        unknown_sym.confidence = Some(Confidence::Unknown);
        let unknown_frame = Frame {
            header: Header::new("r32-unknown-sym"),
            body: FrameBody::Symbols(vec![unknown_sym]),
            markers: vec![],
        };
        assert!(
            unknown_frame.is_unknown_abstain(),
            "symbol with Confidence::Unknown must be unknown_abstain"
        );
    }

    #[test]
    fn whet_r34_is_unknown_abstain_nav_ego_slice_boundaries() {
        // Kills foil-marain-0a76bacf (`g.provenance == Provenance::Unknown` -> `!=`).
        let nav_exact = Frame {
            header: Header::new("r34-nav-exact"),
            body: FrameBody::Navigation(NavFrame {
                root: "src/lib.rs:f".into(),
                groups: vec![EdgeGroup {
                    provenance: Provenance::StaticExact,
                    direction: Direction::Out,
                    kind: "calls".into(),
                    unit: EdgeUnit::Sites,
                    total_peers: 0,
                    total_units: 0,
                    entries: vec![],
                }],
            }),
            markers: vec![],
        };
        assert!(!nav_exact.is_unknown_abstain());

        let nav_unknown = Frame {
            header: Header::new("r34-nav-unknown"),
            body: FrameBody::Navigation(NavFrame {
                root: "src/lib.rs:f".into(),
                groups: vec![EdgeGroup {
                    provenance: Provenance::Unknown,
                    direction: Direction::Out,
                    kind: "calls".into(),
                    unit: EdgeUnit::Sites,
                    total_peers: 0,
                    total_units: 0,
                    entries: vec![],
                }],
            }),
            markers: vec![],
        };
        assert!(nav_unknown.is_unknown_abstain());

        // Kills foil-marain-23a625d2 (node confidence) & foil-marain-7ccaf69a (edge provenance).
        let ego_clean = Frame {
            header: Header::new("r34-ego-clean"),
            body: FrameBody::EgoMap(EgoMap {
                focus: "src/lib.rs:f".into(),
                max_hops: 1,
                nodes: vec![EgoNode {
                    id: "src/lib.rs:g".into(),
                    hop: 1,
                    role: None,
                    durability: None,
                    confidence: Some(Confidence::Exact),
                }],
                edges: vec![EgoEdge {
                    from: "src/lib.rs:f".into(),
                    to: "src/lib.rs:g".into(),
                    kind: "calls".into(),
                    provenance: Provenance::StaticExact,
                    role: None,
                    taint: vec![],
                }],
                next_hops: vec![],
                omitted_peers: 0,
            }),
            markers: vec![],
        };
        assert!(!ego_clean.is_unknown_abstain());

        let ego_unknown_node = Frame {
            header: Header::new("r34-ego-unk-node"),
            body: FrameBody::EgoMap(EgoMap {
                focus: "src/lib.rs:f".into(),
                max_hops: 1,
                nodes: vec![EgoNode {
                    id: "src/lib.rs:g".into(),
                    hop: 1,
                    role: None,
                    durability: None,
                    confidence: Some(Confidence::Unknown),
                }],
                edges: vec![],
                next_hops: vec![],
                omitted_peers: 0,
            }),
            markers: vec![],
        };
        assert!(ego_unknown_node.is_unknown_abstain());

        let ego_unknown_edge = Frame {
            header: Header::new("r34-ego-unk-edge"),
            body: FrameBody::EgoMap(EgoMap {
                focus: "src/lib.rs:f".into(),
                max_hops: 1,
                nodes: vec![],
                edges: vec![EgoEdge {
                    from: "src/lib.rs:f".into(),
                    to: "src/lib.rs:g".into(),
                    kind: "calls".into(),
                    provenance: Provenance::Unknown,
                    role: None,
                    taint: vec![],
                }],
                next_hops: vec![],
                omitted_peers: 0,
            }),
            markers: vec![],
        };
        assert!(ego_unknown_edge.is_unknown_abstain());

        // Kills foil-marain-abcafd3b (`slice.confidence == Confidence::Unknown` -> `!=`).
        let slice_exact = Frame {
            header: Header::new("r34-slice-exact"),
            body: FrameBody::Slice(FederatedSlice {
                slice_id: "s1".into(),
                durability: Durability::Durable,
                confidence: Confidence::Exact,
                total_items: 0,
                entries: vec![],
            }),
            markers: vec![],
        };
        assert!(!slice_exact.is_unknown_abstain());

        let slice_unknown = Frame {
            header: Header::new("r34-slice-unknown"),
            body: FrameBody::Slice(FederatedSlice {
                slice_id: "s1".into(),
                durability: Durability::Durable,
                confidence: Confidence::Unknown,
                total_items: 0,
                entries: vec![],
            }),
            markers: vec![],
        };
        assert!(slice_unknown.is_unknown_abstain());
    }

    #[test]
    fn whet_r37_slice_entry_unknown_illocution_contradiction_and_wager_range() {
        // Kills foil-marain-f427aefe (`e.confidence == Confidence::Unknown` -> `!=`).
        let slice_entry_exact = Frame {
            header: Header::new("r37-slice-entry-exact"),
            body: FrameBody::Slice(FederatedSlice {
                slice_id: "s1".into(),
                durability: Durability::Durable,
                confidence: Confidence::Exact,
                total_items: 1,
                entries: vec![SliceEntry {
                    id: FederatedId::new("repo", "pkg", "src/lib.rs", "f"),
                    kind: "fn".into(),
                    confidence: Confidence::Exact,
                    role: None,
                }],
            }),
            markers: vec![],
        };
        assert!(!slice_entry_exact.is_unknown_abstain());

        let slice_entry_unknown = Frame {
            header: Header::new("r37-slice-entry-unknown"),
            body: FrameBody::Slice(FederatedSlice {
                slice_id: "s1".into(),
                durability: Durability::Durable,
                confidence: Confidence::Exact,
                total_items: 1,
                entries: vec![SliceEntry {
                    id: FederatedId::new("repo", "pkg", "src/lib.rs", "f"),
                    kind: "fn".into(),
                    confidence: Confidence::Unknown,
                    role: None,
                }],
            }),
            markers: vec![],
        };
        assert!(slice_entry_unknown.is_unknown_abstain());

        // Kills foil-marain-4a8c7dce (`hdr != err.illocution` -> `hdr == err.illocution`).
        let mut hdr_matching = Header::new("r37-err-match");
        hdr_matching.illocution = Some(Illocution::Petition);
        let err_matching = Frame {
            header: hdr_matching,
            body: FrameBody::Error(SymbolicError {
                illocution: Illocution::Petition,
                code: "E_TEST".into(),
                subject: None,
                retryable: false,
            }),
            markers: vec![],
        };
        assert!(!err_matching.has_illocution_contradiction());

        let mut hdr_contradict = Header::new("r37-err-contradict");
        hdr_contradict.illocution = Some(Illocution::Assert);
        let err_contradict = Frame {
            header: hdr_contradict,
            body: FrameBody::Error(SymbolicError {
                illocution: Illocution::Petition,
                code: "E_TEST".into(),
                subject: None,
                retryable: false,
            }),
            markers: vec![],
        };
        assert!(err_contradict.has_illocution_contradiction());

        // Kills foil-marain-a517b517 (`w.is_finite() && (0.0..=1.0).contains(&w)` -> `||`).
        let mut hdr_over = Header::new("r37-wager-over");
        hdr_over.wager = Some(1.5);
        let frame_over = Frame {
            header: hdr_over,
            body: FrameBody::Symbols(vec![]),
            markers: vec![],
        };
        assert_eq!(frame_over.effective_wager(), 0.0);

        let mut hdr_valid = Header::new("r37-wager-valid");
        hdr_valid.wager = Some(0.75);
        let frame_valid = Frame {
            header: hdr_valid,
            body: FrameBody::Symbols(vec![]),
            markers: vec![],
        };
        assert_eq!(frame_valid.effective_wager(), 0.75);
    }

    #[test]
    fn whet_r38_symbolic_error_digest_and_version_boundaries() {
        // Kills foil-marain-67498573 (`s.len() <= MAX_ERROR_CODE_LEN` -> `<`)
        // and foil-marain-63c21318 (`is_ascii_uppercase() || is_ascii_digit()` -> `&&`).
        let exact_max_err = "E".repeat(MAX_ERROR_CODE_LEN);
        assert!(is_valid_symbolic_error_code(&exact_max_err));
        assert!(is_valid_symbolic_error_code("E_OK_01"));
        assert!(!is_valid_symbolic_error_code(
            &"E".repeat(MAX_ERROR_CODE_LEN + 1)
        ));

        // Kills foil-marain-2850bc1d (`s.len() > MAX_TALLY_DIGEST_LEN` -> `>=`),
        // foil-marain-0dced842 (`hex_part.len() >= MIN_TALLY_DIGEST_HEX` -> `>`),
        // and foil-marain-3c44177d (`hex_part.len() <= max_hex` -> `<`).
        let min_sha256 = format!("sha256:{}", "a".repeat(MIN_TALLY_DIGEST_HEX));
        assert!(is_valid_tally_digest(&min_sha256));
        let max_sha256 = format!("sha256:{}", "b".repeat(64));
        assert!(is_valid_tally_digest(&max_sha256));
        let max_sha512 = format!("sha512:{}", "c".repeat(128));
        assert_eq!(max_sha512.len(), MAX_TALLY_DIGEST_LEN);
        assert!(is_valid_tally_digest(&max_sha512));

        // Kills foil-marain-dbf6cbd5 (`s.len() > 32` -> `>= 32`).
        let exact_32_ver = format!("1.{}", "2".repeat(30));
        assert_eq!(exact_32_ver.len(), 32);
        assert!(is_valid_version_token(&exact_32_ver));
        let over_32_ver = format!("1.{}", "2".repeat(31));
        assert!(!is_valid_version_token(&over_32_ver));
    }
}
