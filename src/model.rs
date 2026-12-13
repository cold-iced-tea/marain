/// Current Marain wire protocol version emitted by default.
pub const PROTOCOL_VERSION: &str = "0.2.1";

/// A complete Marain v0.2.1 wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub header: Header,
    pub body: FrameBody,
    pub markers: Vec<Marker>,
}

/// Frame envelope header (`@ok[/<version>] task=... updated=... inv=[...] quarantined=... loop=...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Optional wire version tag (e.g. `Some("0.2.1")`).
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
}

impl Header {
    /// Create a v0.2.1 header with sensible defaults.
    pub fn new(task: impl Into<String>) -> Self {
        Self {
            version: Some(PROTOCOL_VERSION.to_owned()),
            task: task.into(),
            updated: 0,
            inv: Vec::new(),
            quarantined: Some(0),
            loop_signal: LoopSignal::new("ok", 1),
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
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StaticExact => "=",
            Self::StaticHeuristic => "~",
            Self::Dynamic => "+",
            Self::Unknown => "?",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "=" => Some(Self::StaticExact),
            "~" => Some(Self::StaticHeuristic),
            "+" => Some(Self::Dynamic),
            "?" => Some(Self::Unknown),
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

/// A single peer inside an [`EdgeGroup`], with multiplicity (`count >= 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavEdge {
    pub target: String,
    pub count: u32,
}

impl NavEdge {
    pub fn new(target: impl Into<String>, count: u32) -> Self {
        Self {
            target: target.into(),
            count,
        }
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
