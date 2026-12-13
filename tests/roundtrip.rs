use marain::{
    Direction, EdgeGroup, EdgeUnit, Frame, FrameBody, Header, LoopSignal, Marker, MatchKind,
    NavEdge, NavFrame, Provenance, SymbolRecord, decode, encode, try_encode,
};

/// Minimal deterministic xorshift64* PRNG (zero external dependencies).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn range(&mut self, max: usize) -> usize {
        if max == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max
    }

    fn bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn noise(&mut self, max_len: usize) -> String {
        const ALPHABET: &[char] = &[
            'a', 'Z', '0', 'ñ', '⚙', '🚲', '_', '.', ':', '/', '"', '#', ' ', '\\', '@', '!', '\n',
            '\t', '\r', '\u{2028}', '\0', '[', ']', '(', ')', ',',
        ];
        let len = self.range(max_len);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            s.push(ALPHABET[self.range(ALPHABET.len())]);
        }
        s
    }

    fn ident(&mut self) -> String {
        match self.range(5) {
            0 => format!("sym_{}", self.range(100)),
            1 => format!("Mod::Type::method#{}", self.range(5)),
            2 => format!("f{}", self.noise(10)),
            3 => "extern::read".to_owned(),
            _ => self.noise(12),
        }
    }

    fn file_path(&mut self) -> String {
        match self.range(5) {
            0 => format!("src/mod_{}.rs", self.range(6)),
            1 => format!("pkg/sub/file_{}.py", self.range(4)),
            2 => format!("src/{}.rs", self.noise(8)),
            3 => String::new(),
            _ => "src/a:b c.rs".to_owned(),
        }
    }

    fn gen_header(&mut self) -> Header {
        let version = match self.range(3) {
            0 => Some("0.2.1".to_owned()),
            1 => None,
            _ => Some(self.noise(6)),
        };
        let inv_len = self.range(4);
        let inv = (0..inv_len).map(|_| self.ident()).collect();
        let quarantined = if self.bool() {
            Some(self.range(50) as u64)
        } else {
            None
        };
        let action = match self.range(4) {
            0 => "ok".to_owned(),
            1 => "warn".to_owned(),
            2 => "stop".to_owned(),
            _ => self.noise(6),
        };
        Header {
            version,
            task: self.ident(),
            updated: self.range(100) as u64,
            inv,
            quarantined,
            loop_signal: LoopSignal::new(action, self.range(20) as u64),
        }
    }

    fn gen_symbol(&mut self, is_primary: bool) -> SymbolRecord {
        let start = (self.range(500) + 1) as u32;
        let end = start + self.range(100) as u32;
        let match_kind = match self.range(6) {
            0 => None,
            1 => Some(MatchKind::Name),
            2 => Some(MatchKind::Signature),
            3 => Some(MatchKind::Body),
            4 => Some(MatchKind::Doc),
            _ => Some(MatchKind::Other(self.ident())),
        };
        let imp_count = self.range(3);
        let imports = (0..imp_count)
            .map(|_| {
                if self.bool() {
                    format!("use crate::{};", self.ident())
                } else {
                    self.noise(16)
                }
            })
            .collect();
        let body_preview = if self.bool() {
            Some(format!("fn test() {{\n  // {}\n}}\n", self.noise(24)))
        } else if self.range(4) == 0 {
            Some(String::new())
        } else {
            None
        };
        SymbolRecord {
            is_primary,
            file: self.file_path(),
            symbol: (self.range(4) != 0).then(|| self.ident()),
            kind: match self.range(4) {
                0 => "function".to_owned(),
                1 => "struct".to_owned(),
                2 => "method".to_owned(),
                _ => self.ident(),
            },
            start_line: start,
            end_line: end,
            sig_hash: self
                .bool()
                .then(|| format!("{:08x}", self.next_u64() as u32)),
            body_hash: self
                .bool()
                .then(|| format!("{:08x}", self.next_u64() as u32)),
            doc_hash: self.bool().then(|| self.ident()),
            match_kind,
            quarantined: self.range(5) == 0,
            signature: self.bool().then(|| {
                if self.bool() {
                    format!("fn {}() -> Result<()>", self.ident())
                } else {
                    self.noise(18)
                }
            }),
            imports,
            body_preview,
        }
    }

    fn gen_edge_group(&mut self) -> EdgeGroup {
        let provenance = match self.range(4) {
            0 => Provenance::StaticExact,
            1 => Provenance::StaticHeuristic,
            2 => Provenance::Dynamic,
            _ => Provenance::Unknown,
        };
        let direction = if self.bool() {
            Direction::In
        } else {
            Direction::Out
        };
        let kind = match self.range(4) {
            0 => "CALLS".to_owned(),
            1 => "TESTS".to_owned(),
            2 => "IMPORTS".to_owned(),
            _ => self.ident(),
        };
        let unit = match self.range(3) {
            0 => EdgeUnit::Sites,
            1 => EdgeUnit::RuntimeHits,
            _ => EdgeUnit::CoCommits,
        };

        let shared_file = format!("src/{}.rs", self.noise(6));
        let entry_count = self.range(8);
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            let target = match self.range(5) {
                0 | 1 => format!("{shared_file}:{}", self.ident()),
                2 => format!("other.rs:{}", self.ident()),
                3 => "extern::read".to_owned(),
                _ => self.noise(14),
            };
            let count = (self.range(6) + 1) as u32;
            entries.push(NavEdge::new(target, count));
        }

        let displayed_peers = entries.len();
        let extra_peers = if self.bool() { self.range(25) } else { 0 };
        let total_peers = displayed_peers + extra_peers;
        let displayed_units: u64 = entries.iter().map(|e| u64::from(e.count)).sum();
        let extra_units = if extra_peers > 0 {
            (extra_peers + self.range(20)) as u64
        } else {
            0
        };
        let total_units = displayed_units + extra_units;

        EdgeGroup {
            provenance,
            direction,
            kind,
            unit,
            total_peers,
            total_units,
            entries,
        }
    }

    fn gen_marker(&mut self) -> Marker {
        let dir = match self.range(3) {
            0 => None,
            1 => Some(Direction::In),
            _ => Some(Direction::Out),
        };
        let kind = self.bool().then(|| self.ident());
        match self.range(6) {
            0 => Marker::None {
                scope: self.ident(),
                direction: dir,
                kind,
            },
            1 => Marker::Unknown {
                scope: self.ident(),
                direction: dir,
                kind,
            },
            2 => Marker::Unsearched {
                scope: self.ident(),
                direction: dir,
                kind,
            },
            3 => Marker::Quarantined {
                sym: self.ident(),
                sig_hash: self.bool().then(|| self.ident()),
                body_hash: self.bool().then(|| self.ident()),
            },
            4 => Marker::Stale {
                sym: self.ident(),
                reason: self.bool().then(|| self.ident()),
            },
            _ => Marker::Suspended {
                sym: self.ident(),
                reason: self.bool().then(|| self.ident()),
            },
        }
    }

    fn gen_frame(&mut self) -> Frame {
        let header = self.gen_header();
        let body = match self.range(4) {
            0 => FrameBody::Empty,
            1 => {
                let n = self.range(4) + 1;
                let primary_first = n == 1 && self.bool();
                let syms = (0..n)
                    .map(|i| self.gen_symbol(primary_first && i == 0))
                    .collect();
                FrameBody::Symbols(syms)
            }
            2 => {
                let g_count = self.range(4);
                let groups = (0..g_count).map(|_| self.gen_edge_group()).collect();
                FrameBody::Navigation(NavFrame {
                    root: self.ident(),
                    groups,
                })
            }
            _ => FrameBody::NotFound {
                do_not_infer: self.bool(),
                query: self.noise(16),
            },
        };
        let m_count = self.range(4);
        let markers = (0..m_count).map(|_| self.gen_marker()).collect();
        Frame {
            header,
            body,
            markers,
        }
    }
}

#[test]
fn seeded_10000_case_generative_roundtrip() {
    let mut rng = Rng::new(0x0213_CAFE_BABE_1337);
    for case in 0..10_000 {
        let frame = rng.gen_frame();
        let strict_wire = try_encode(&frame)
            .unwrap_or_else(|e| panic!("case {case}: try_encode failed: {e}\nframe={frame:#?}"));
        let wire = encode(&frame);
        assert_eq!(wire, strict_wire, "case {case}: encode != try_encode");
        let decoded = decode(&wire).unwrap_or_else(|e| {
            panic!("case {case}: decode failed: {e}\nwire:\n{wire}\nframe={frame:#?}")
        });
        assert_eq!(
            decoded, frame,
            "case {case}: round-trip mismatch\nwire:\n{wire}"
        );
    }
}
