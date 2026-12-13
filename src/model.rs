use crate::limits::MAX_ERROR_CODE_LEN;

/// Current Marain wire protocol version emitted by default.
pub const PROTOCOL_VERSION: &str = "0.3";

/// A complete Marain wire frame (v0.3 canonical semantic IR, backward-compatible with v0.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub header: Header,
    pub body: FrameBody,
    pub markers: Vec<Marker>,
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

/// Frame envelope header (`@ok[/<version>] task=... updated=... inv=[...] quarantined=... loop=... [act=...] [dur=...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

impl Header {
    /// Create a v0.3 header with sensible defaults.
    pub fn new(task: impl Into<String>) -> Self {
        Self {
            version: Some(PROTOCOL_VERSION.to_owned()),
            task: task.into(),
            updated: 0,
            inv: Vec::new(),
            quarantined: Some(0),
            loop_signal: LoopSignal::new("ok", 1),
            illocution: None,
            durability: None,
        }
    }

    /// Create a v0.2.1 header for legacy wire compatibility.
    pub fn v021(task: impl Into<String>) -> Self {
        Self {
            version: Some("0.2.1".to_owned()),
            task: task.into(),
            updated: 0,
            inv: Vec::new(),
            quarantined: Some(0),
            loop_signal: LoopSignal::new("ok", 1),
            illocution: None,
            durability: None,
        }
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

/// Rooted grouped navigation payload (`deps`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavFrame {
    pub root: String,
    pub groups: Vec<EdgeGroup>,
}

/// Evidential provenance prefix for an edge group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
}
