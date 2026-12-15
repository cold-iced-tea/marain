use marain::{
    AspectDigest, AttentionCue, Confidence, CpgRole, CutoverState, Direction, Durability,
    EdgeGroup, EdgeUnit, EditFrame, EgoEdge, EgoMap, EgoNode, FederatedId, FederatedSlice, Foil,
    Frame, FrameBody, Header, Hearsay, Illocution, LoopSignal, Marker, MatchKind, NavEdge,
    NavFrame, Provenance, SliceEntry, StagedCutover, Strain, StrainTrend, SymbolRecord,
    SymbolicError, Tally, TallyKind, Tremor, TremorKind, decode, decode_binary, encode,
    encode_binary, fit_aspect_budget, limits::MAX_ASPECT_COMPACT_BYTES, project_to_scry,
    try_encode,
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
            '\t', '\r', '\u{2028}', '\u{2029}', '\0', '[', ']', '(', ')', ',',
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

    fn nonempty_hash(&mut self) -> String {
        format!(
            "{:08x}{:08x}",
            self.next_u64() as u32,
            self.next_u64() as u32
        )
    }

    fn nonempty_ident(&mut self) -> String {
        let s = self.ident();
        if marain::atom::is_blank_or_invisible(&s) {
            format!("sym_{}", self.range(999))
        } else {
            s
        }
    }

    fn file_path(&mut self) -> String {
        match self.range(5) {
            0 => format!("src/mod_{}.rs", self.range(6)),
            1 => format!("pkg/sub/file_{}.py", self.range(4)),
            2 => format!("src/{}.rs", self.noise(8)),
            3 => format!("lib/f_{}.rs", self.range(9)),
            _ => "src/a:b c.rs".to_owned(),
        }
    }

    fn gen_illocution(&mut self) -> Illocution {
        if self.bool() {
            Illocution::Assert
        } else {
            Illocution::Petition
        }
    }

    fn gen_durability(&mut self) -> Durability {
        match self.range(3) {
            0 => Durability::Volatile,
            1 => Durability::Normal,
            _ => Durability::Durable,
        }
    }

    fn gen_confidence(&mut self) -> Confidence {
        match self.range(4) {
            0 => Confidence::Exact,
            1 => Confidence::Heuristic,
            2 => Confidence::Dynamic,
            _ => Confidence::Unknown,
        }
    }

    fn gen_cpg_role(&mut self) -> CpgRole {
        match self.range(4) {
            0 => CpgRole::Source,
            1 => CpgRole::Transform,
            2 => CpgRole::Guard,
            _ => CpgRole::Sink,
        }
    }

    fn gen_provenance(&mut self) -> Provenance {
        match self.range(4) {
            0 => Provenance::StaticExact,
            1 => Provenance::StaticHeuristic,
            2 => Provenance::Dynamic,
            _ => Provenance::Unknown,
        }
    }

    fn gen_cutover_state(&mut self) -> CutoverState {
        match self.range(5) {
            0 => CutoverState::Pending,
            1 => CutoverState::Staged,
            2 => CutoverState::Committed,
            3 => CutoverState::Aborted,
            _ => CutoverState::RolledBack,
        }
    }

    fn gen_header(&mut self) -> Header {
        let version = match self.range(5) {
            0 => Some("0.3".to_owned()),
            1 => Some("0.2.1".to_owned()),
            2 => None,
            3 => Some("1.0".to_owned()),
            // Any other `0.x` is rejected with UnsupportedVersion (Bandit Bob L3), so the
            // remaining arm draws only from the other known legacy versions.
            _ => Some(["0.1", "0.2", "0.2.1", "0.3"][self.range(4)].to_owned()),
        };
        let inv_len = self.range(4);
        let mut inv = Vec::with_capacity(inv_len);
        let mut seen_inv = std::collections::HashSet::with_capacity(inv_len);
        for i in 0..inv_len {
            let mut c = self.nonempty_ident();
            if !seen_inv.insert(c.clone()) {
                c = format!("inv{i}_{c}");
                seen_inv.insert(c.clone());
            }
            inv.push(c);
        }
        let quarantined = if self.bool() {
            Some(self.range(50) as u64)
        } else {
            None
        };
        let action = match self.range(4) {
            0 => "ok".to_owned(),
            1 => "warn".to_owned(),
            2 => "stop".to_owned(),
            _ => "halt".to_owned(),
        };
        let illocution = if self.bool() {
            Some(self.gen_illocution())
        } else {
            None
        };
        let durability = if self.bool() {
            Some(self.gen_durability())
        } else {
            None
        };
        let wager = match self.range(4) {
            0 => None,
            1 => Some(0.0),
            2 => Some((self.range(101) as f64) / 100.0),
            _ => Some((self.range(10_001) as f64) / 10_000.0),
        };
        Header {
            version,
            task: self.nonempty_ident(),
            updated: self.range(100) as u64,
            inv,
            quarantined,
            loop_signal: LoopSignal::new(action, self.range(20) as u64),
            illocution,
            durability,
            wager,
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
            _ => Some(MatchKind::Other(self.nonempty_ident())),
        };
        let imp_count = self.range(3);
        let imports = (0..imp_count)
            .map(|_| {
                if self.bool() {
                    format!("use crate::{};", self.ident())
                } else {
                    let s = self.noise(16);
                    if marain::atom::is_blank_or_invisible(&s) {
                        format!("use crate::{};", self.nonempty_ident())
                    } else {
                        s
                    }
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
            symbol: (self.range(4) != 0).then(|| self.nonempty_ident()),
            kind: match self.range(4) {
                0 => "function".to_owned(),
                1 => "struct".to_owned(),
                2 => "method".to_owned(),
                _ => self.nonempty_ident(),
            },
            start_line: start,
            end_line: end,
            sig_hash: self
                .bool()
                .then(|| format!("{:08x}", self.next_u64() as u32)),
            body_hash: self
                .bool()
                .then(|| format!("{:08x}", self.next_u64() as u32)),
            doc_hash: self.bool().then(|| self.nonempty_hash()),
            match_kind,
            quarantined: self.range(5) == 0,
            durability: self.bool().then(|| self.gen_durability()),
            confidence: self.bool().then(|| self.gen_confidence()),
            signature: self.bool().then(|| {
                if self.bool() {
                    format!("fn {}() -> Result<()>", self.ident())
                } else {
                    let s = self.noise(18);
                    if marain::atom::is_blank_or_invisible(&s) {
                        format!("fn {}() -> Result<()>", self.nonempty_ident())
                    } else {
                        s
                    }
                }
            }),
            imports,
            body_preview,
        }
    }

    fn gen_edge_group(&mut self) -> EdgeGroup {
        let provenance = self.gen_provenance();
        let direction = if self.bool() {
            Direction::In
        } else {
            Direction::Out
        };
        let kind = match self.range(4) {
            0 => "CALLS".to_owned(),
            1 => "TESTS".to_owned(),
            2 => "IMPORTS".to_owned(),
            _ => self.nonempty_ident(),
        };
        let unit = match self.range(3) {
            0 => EdgeUnit::Sites,
            1 => EdgeUnit::RuntimeHits,
            _ => EdgeUnit::CoCommits,
        };

        let shared_file = format!("src/{}.rs", self.noise(6));
        let entry_count = self.range(8);
        let mut entries = Vec::with_capacity(entry_count);
        let mut seen_targets = std::collections::HashSet::with_capacity(entry_count);
        for i in 0..entry_count {
            let mut target = match self.range(5) {
                0 | 1 => format!("{shared_file}:{}", self.nonempty_ident()),
                2 => format!("other.rs:{}", self.nonempty_ident()),
                3 => "extern::read".to_owned(),
                _ => self.nonempty_ident(),
            };
            if !seen_targets.insert(target.clone()) {
                target = format!("{target}_{i}");
                seen_targets.insert(target.clone());
            }
            let count = (self.range(6) + 1) as u32;
            let cpg_role = self.bool().then(|| self.gen_cpg_role());
            let taint_len = self.range(3);
            let mut taint = Vec::with_capacity(taint_len);
            let mut seen_taint = std::collections::HashSet::with_capacity(taint_len);
            for j in 0..taint_len {
                let mut t = self.nonempty_ident();
                if !seen_taint.insert(t.clone()) {
                    t = format!("t{j}_{t}");
                    seen_taint.insert(t.clone());
                }
                taint.push(t);
            }
            entries.push(NavEdge {
                target,
                count,
                cpg_role,
                taint,
            });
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

    fn gen_cutover(&mut self) -> StagedCutover {
        let symbol_id = self.nonempty_ident();
        let signature_hash = self.nonempty_hash();
        let body_hash = self.nonempty_hash();
        self.gen_cutover_for(symbol_id, signature_hash, body_hash)
    }

    fn gen_cutover_for(
        &mut self,
        symbol_id: String,
        signature_hash: String,
        body_hash: String,
    ) -> StagedCutover {
        let pre_hash = self.nonempty_hash();
        let mut post_hash = self.nonempty_hash();
        if post_hash == pre_hash {
            post_hash = format!("{pre_hash}1");
        }
        StagedCutover {
            staged_cutover_id: format!("cut_{}", self.range(1000)),
            symbol_id,
            signature_hash,
            body_hash,
            pre_hash,
            post_hash,
            cutover_state: self.gen_cutover_state(),
        }
    }

    fn gen_edit(&mut self) -> EditFrame {
        let patch_kind = match self.range(4) {
            0 => "replace".to_owned(),
            1 => "rename".to_owned(),
            2 => "extract".to_owned(),
            _ => self.nonempty_ident(),
        };
        let symbol_id = self.nonempty_ident();
        let expected_sig_hash = self.nonempty_hash();
        let expected_body_hash = self.nonempty_hash();
        let mut new_sig_hash = self.bool().then(|| self.nonempty_hash());
        let mut new_body_hash = self.bool().then(|| self.nonempty_hash());
        if new_sig_hash.as_deref() == Some(expected_sig_hash.as_str())
            && new_body_hash
                .as_deref()
                .is_none_or(|b| b == expected_body_hash)
        {
            new_sig_hash = Some(format!("{expected_sig_hash}a1"));
        }
        if new_body_hash.as_deref() == Some(expected_body_hash.as_str())
            && new_sig_hash
                .as_deref()
                .is_none_or(|s| s == expected_sig_hash)
        {
            new_body_hash = Some(format!("{expected_body_hash}b2"));
        }
        let cutover = self.bool().then(|| {
            let mut c = self.gen_cutover_for(
                symbol_id.clone(),
                expected_sig_hash.clone(),
                expected_body_hash.clone(),
            );
            if let Some(nb) = &new_body_hash {
                c.pre_hash = expected_body_hash.clone();
                c.post_hash = nb.clone();
                if c.pre_hash == c.post_hash {
                    c.post_hash = format!("{nb}00");
                }
            } else if let Some(ns) = &new_sig_hash {
                c.pre_hash = expected_sig_hash.clone();
                c.post_hash = ns.clone();
                if c.pre_hash == c.post_hash {
                    c.post_hash = format!("{ns}00");
                }
            } else {
                c.pre_hash = expected_body_hash.clone();
                if c.pre_hash == c.post_hash {
                    c.post_hash = format!("{}00", c.pre_hash);
                }
            }
            c
        });
        let mut payload = self
            .bool()
            .then(|| format!("fn patched() {{\n  // {}\n}}\n", self.noise(16)));
        if new_sig_hash.is_none()
            && new_body_hash.is_none()
            && cutover.is_none()
            && payload.is_none()
        {
            payload = Some(format!("fn patched() {{\n  // {}\n}}\n", self.noise(16)));
        }
        EditFrame {
            symbol_id,
            expected_sig_hash,
            expected_body_hash,
            patch_kind,
            new_sig_hash,
            new_body_hash,
            cutover,
            payload,
        }
    }

    fn gen_ego_map(&mut self) -> EgoMap {
        let max_hops = (self.range(2) + 1) as u8;
        let n_nodes = self.range(5) + 1;
        let mut nodes: Vec<EgoNode> = Vec::with_capacity(n_nodes);
        let mut seen_ids = std::collections::HashSet::with_capacity(n_nodes);
        let mut hop1_indices = Vec::new();
        for i in 0..n_nodes {
            let mut id = self.nonempty_ident();
            if !seen_ids.insert(id.clone()) {
                id = format!("n{i}_{id}");
                seen_ids.insert(id.clone());
            }
            let hop = if i == 0 {
                0
            } else if i == 1 || max_hops == 1 || self.bool() {
                hop1_indices.push(i);
                1
            } else {
                2
            };
            nodes.push(EgoNode {
                id,
                hop,
                role: self.bool().then(|| self.gen_cpg_role()),
                durability: self.bool().then(|| self.gen_durability()),
                confidence: self.bool().then(|| self.gen_confidence()),
            });
        }
        let focus = nodes[0].id.clone();
        let mut edges = Vec::new();
        let mut seen_edges = std::collections::HashSet::new();
        // Connect every non-focus node to a parent at hop - 1 so shortest-path distances match.
        for i in 1..nodes.len() {
            let parent_idx = if nodes[i].hop == 1 {
                0
            } else {
                hop1_indices[self.range(hop1_indices.len())]
            };
            let (from, to) = if self.bool() {
                (nodes[parent_idx].id.clone(), nodes[i].id.clone())
            } else {
                (nodes[i].id.clone(), nodes[parent_idx].id.clone())
            };
            let kind = if self.bool() {
                "DATAFLOW".to_owned()
            } else {
                self.nonempty_ident()
            };
            let taint_len = self.range(3);
            let mut taint = Vec::with_capacity(taint_len);
            let mut seen_taint = std::collections::HashSet::with_capacity(taint_len);
            for j in 0..taint_len {
                let mut t = self.nonempty_ident();
                if !seen_taint.insert(t.clone()) {
                    t = format!("et{j}_{t}");
                    seen_taint.insert(t.clone());
                }
                taint.push(t);
            }
            if seen_edges.insert((from.clone(), to.clone(), kind.clone())) {
                edges.push(EgoEdge {
                    from,
                    to,
                    kind,
                    provenance: self.gen_provenance(),
                    role: self.bool().then(|| self.gen_cpg_role()),
                    taint,
                });
            }
        }
        let non_focus_count = nodes.len().saturating_sub(1);
        let n_cues = self.range(4).min(non_focus_count);
        let mut next_hops = Vec::with_capacity(n_cues);
        for i in 0..n_cues {
            next_hops.push(AttentionCue {
                target: nodes[i + 1].id.clone(),
                priority: (i as u8) + 1,
                cue_code: match self.range(3) {
                    0 => "TAINT_SINK".to_owned(),
                    1 => "CALLER_FANIN".to_owned(),
                    _ => self.nonempty_ident(),
                },
            });
        }
        let omitted_peers = if self.bool() { 0 } else { self.range(64) + 1 };
        EgoMap {
            focus,
            max_hops,
            nodes,
            edges,
            next_hops,
            omitted_peers,
        }
    }

    fn gen_slice(&mut self) -> FederatedSlice {
        let count = self.range(5);
        let mut entries: Vec<SliceEntry> = Vec::with_capacity(count);
        let mut seen_ids = std::collections::HashSet::with_capacity(count);
        for i in 0..count {
            let repo = self.nonempty_ident();
            let pkg = self.nonempty_ident();
            let path = self.file_path();
            let mut sym = self.nonempty_ident();
            if !seen_ids.insert((repo.clone(), pkg.clone(), path.clone(), sym.clone())) {
                sym = format!("{sym}_{i}");
                seen_ids.insert((repo.clone(), pkg.clone(), path.clone(), sym.clone()));
            }
            entries.push(SliceEntry {
                id: FederatedId::new(repo, pkg, path, sym),
                kind: if self.bool() {
                    "function".to_owned()
                } else {
                    self.nonempty_ident()
                },
                confidence: self.gen_confidence(),
                role: self.bool().then(|| self.gen_cpg_role()),
            });
        }
        let extra = if self.bool() { self.range(10) } else { 0 };
        FederatedSlice {
            slice_id: self.nonempty_ident(),
            durability: self.gen_durability(),
            confidence: self.gen_confidence(),
            total_items: entries.len() + extra,
            entries,
        }
    }

    fn gen_error(&mut self) -> SymbolicError {
        const CODES: &[&str] = &[
            "E_HASH_MISMATCH",
            "E_NOT_FOUND",
            "E_PETITION_HELD",
            "E_QUORUM_REQUIRED",
            "E_SCHEMA_MISMATCH",
            "E_CYCLE_DETECTED",
        ];
        SymbolicError {
            illocution: self.gen_illocution(),
            code: CODES[self.range(CODES.len())].to_owned(),
            subject: self.bool().then(|| self.nonempty_ident()),
            retryable: self.bool(),
        }
    }

    fn gen_aspect(&mut self) -> AspectDigest {
        let s_count = self.range(4);
        let t_count = self.range(4);
        let m_count = self.range(4);
        let mut seen_s = std::collections::HashSet::new();
        let sigils: Vec<String> = (0..s_count)
            .map(|_| match self.range(3) {
                0 => format!("fn:s{}", self.range(99)),
                1 => format!("st:m{}", self.range(99)),
                _ => self.nonempty_ident(),
            })
            .filter(|s| seen_s.insert(s.clone()))
            .collect();
        let mut seen_t = std::collections::HashSet::new();
        let taint: Vec<String> = (0..t_count)
            .map(|_| match self.range(5) {
                0 => "source".to_owned(),
                1 => "transform".to_owned(),
                2 => "guard".to_owned(),
                3 => "sink".to_owned(),
                _ => self.nonempty_ident(),
            })
            .filter(|t| seen_t.insert(t.clone()))
            .collect();
        let mut seen_m = std::collections::HashSet::new();
        let motifs: Vec<String> = (0..m_count)
            .map(|_| format!("{:08x}", self.next_u64() as u32))
            .filter(|m| seen_m.insert(m.clone()))
            .collect();
        let mut aspect = AspectDigest {
            sigils,
            taint,
            motifs,
            truncated: self.bool(),
        };
        fit_aspect_budget(&mut aspect, MAX_ASPECT_COMPACT_BYTES);
        aspect
    }

    fn gen_tally(&mut self) -> Tally {
        let kind = match self.range(3) {
            0 => TallyKind::LeylineHash,
            1 => TallyKind::SignedEpitaph,
            _ => TallyKind::ToolReceipt,
        };
        let digest = match self.range(3) {
            0 => format!("blake3:{}", self.nonempty_hash()),
            1 => format!("sha256:{}", self.nonempty_hash()),
            _ => format!("sha512:{}", self.nonempty_hash()),
        };
        let tool = match kind {
            TallyKind::ToolReceipt => Some(self.nonempty_ident()),
            TallyKind::LeylineHash | TallyKind::SignedEpitaph => None,
        };
        let run_id = match kind {
            TallyKind::SignedEpitaph => Some(format!("run_{}", self.range(999))),
            TallyKind::ToolReceipt => self.bool().then(|| format!("run_{}", self.range(999))),
            TallyKind::LeylineHash => None,
        };
        Tally {
            tally_id: format!("t_{}", self.range(1000)),
            kind,
            subject: self.nonempty_ident(),
            digest,
            tool,
            run_id,
        }
    }

    fn gen_hearsay(&mut self) -> Hearsay {
        Hearsay {
            subject: self.nonempty_ident(),
            claim: self.nonempty_ident(),
            source: self.bool().then(|| self.nonempty_ident()),
        }
    }

    fn gen_tremor_kind(&mut self) -> TremorKind {
        match self.range(5) {
            0 => TremorKind::ManaNearCeiling,
            1 => TremorKind::RetryPressure,
            2 => TremorKind::RecoveredAbstain,
            3 => TremorKind::CloseInquestSplit,
            _ => TremorKind::SurprisalVariance,
        }
    }

    fn gen_tremor(&mut self) -> Tremor {
        let aspect_digest = self.bool().then(|| {
            let a = self.gen_aspect();
            marain::encode_aspect_compact(&a).unwrap()
        });
        let value = (self.range(50_000) as f64) / 10_000.0;
        let baseline = self.bool().then(|| (self.range(10_001) as f64) / 10_000.0);
        Tremor {
            kind: self.gen_tremor_kind(),
            subject: self.nonempty_ident(),
            value,
            aspect_digest,
            run_id: self.bool().then(|| format!("run_{}", self.range(999))),
            model: self.bool().then(|| format!("model_{}", self.range(16))),
            baseline,
        }
    }

    fn gen_strain(&mut self) -> Strain {
        let window = (self.range(256) + 1) as u32;
        let max_tremors = (window as usize).min(64);
        let tremor_count = self.range(max_tremors + 1) as u32;
        let (score, trend, top_kind) = if tremor_count == 0 {
            (0.0, StrainTrend::Steady, None)
        } else {
            let score = (self.range(10_001) as f64) / 10_000.0;
            if score == 0.0 {
                (0.0, StrainTrend::Steady, None)
            } else {
                let trend = match self.range(3) {
                    0 => StrainTrend::Rising,
                    1 => StrainTrend::Steady,
                    _ => StrainTrend::Cooling,
                };
                (score, trend, Some(self.gen_tremor_kind()))
            }
        };
        Strain {
            subject: self.nonempty_ident(),
            score,
            trend,
            window,
            tremor_count,
            top_kind,
        }
    }

    fn gen_foil(&mut self) -> Foil {
        let mutation_kind = match self.range(4) {
            0 => "flip_guard_condition".to_owned(),
            1 => "drop_auth_check".to_owned(),
            2 => "widen_scope".to_owned(),
            _ => self.nonempty_ident(),
        };
        Foil {
            foil_id: format!("foil_{}", self.range(10_000)),
            sim: true,
            target_symbol: self.nonempty_ident(),
            mutation_kind,
            digest: format!("blake3:{}", self.nonempty_hash()),
        }
    }

    fn gen_marker(&mut self) -> Marker {
        let dir = match self.range(3) {
            0 => None,
            1 => Some(Direction::In),
            _ => Some(Direction::Out),
        };
        let kind = self.bool().then(|| self.nonempty_ident());
        match self.range(10) {
            0 => Marker::None {
                scope: self.nonempty_ident(),
                direction: dir,
                kind,
            },
            1 => Marker::Unknown {
                scope: self.nonempty_ident(),
                direction: dir,
                kind,
            },
            2 => Marker::Unsearched {
                scope: self.nonempty_ident(),
                direction: dir,
                kind,
            },
            3 => Marker::Quarantined {
                sym: self.nonempty_ident(),
                sig_hash: self.bool().then(|| self.nonempty_hash()),
                body_hash: self.bool().then(|| self.nonempty_hash()),
            },
            4 => Marker::Stale {
                sym: self.nonempty_ident(),
                reason: self.bool().then(|| self.nonempty_ident()),
            },
            5 => Marker::Suspended {
                sym: self.nonempty_ident(),
                reason: self.bool().then(|| self.nonempty_ident()),
            },
            6 => Marker::Tally(self.gen_tally()),
            7 => Marker::Hearsay(self.gen_hearsay()),
            8 => Marker::Tremor(self.gen_tremor()),
            _ => Marker::Foil(self.gen_foil()),
        }
    }

    fn gen_frame(&mut self) -> Frame {
        let mut header = self.gen_header();
        let body = match self.range(11) {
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
                let mut groups = Vec::with_capacity(g_count);
                let mut seen_groups = std::collections::HashSet::with_capacity(g_count);
                for g_idx in 0..g_count {
                    let mut g = self.gen_edge_group();
                    if !seen_groups.insert((g.provenance, g.direction, g.kind.clone(), g.unit)) {
                        g.kind = format!("{}_{g_idx}", g.kind);
                        seen_groups.insert((g.provenance, g.direction, g.kind.clone(), g.unit));
                    }
                    groups.push(g);
                }
                FrameBody::Navigation(NavFrame {
                    root: self.nonempty_ident(),
                    groups,
                })
            }
            3 => FrameBody::NotFound {
                do_not_infer: self.bool(),
                query: self.nonempty_ident(),
            },
            4 => FrameBody::Edit(self.gen_edit()),
            5 => FrameBody::Cutover(self.gen_cutover()),
            6 => FrameBody::EgoMap(self.gen_ego_map()),
            7 => FrameBody::Slice(self.gen_slice()),
            8 => FrameBody::Error(self.gen_error()),
            9 => FrameBody::Aspect(self.gen_aspect()),
            _ => FrameBody::Strain(self.gen_strain()),
        };
        let m_count = self.range(4);
        let mut markers: Vec<Marker> = Vec::with_capacity(m_count);
        let mut seen_tally_ids = std::collections::HashSet::with_capacity(m_count);
        let mut seen_foil_ids = std::collections::HashSet::with_capacity(m_count);
        for m_idx in 0..m_count {
            let mut m = self.gen_marker();
            match &mut m {
                Marker::Tally(t) if !seen_tally_ids.insert(t.tally_id.clone()) => {
                    t.tally_id = format!("{}_{m_idx}", t.tally_id);
                    seen_tally_ids.insert(t.tally_id.clone());
                }
                Marker::Foil(f) if !seen_foil_ids.insert(f.foil_id.clone()) => {
                    f.foil_id = format!("{}_{m_idx}", f.foil_id);
                    seen_foil_ids.insert(f.foil_id.clone());
                }
                _ => {}
            }
            markers.push(m);
        }
        let mut frame = Frame {
            header: header.clone(),
            body,
            markers,
        };
        // Respect Pitch #5 Threat 4: UNKNOWN / abstain frames carry zero wager.
        if frame.is_unknown_abstain() {
            header.wager = if self.bool() { Some(0.0) } else { None };
            frame.header = header.clone();
        }
        // Respect BB-R15-0001 / BB-R17-0001: header.quarantined cannot undercount
        // distinct quarantined evidence in the frame.
        let min_q = frame.min_quarantined_count();
        if min_q > 0 && frame.header.quarantined.is_some_and(|q| q < min_q) {
            header.quarantined = if self.bool() {
                Some(min_q + self.range(49) as u64)
            } else {
                None
            };
            frame.header = header.clone();
        }
        // Respect BB-R17-0001: header.illocution cannot contradict FrameBody::Error.illocution.
        if let FrameBody::Error(err) = &frame.body
            && header.illocution.is_some_and(|h| h != err.illocution)
        {
            header.illocution = if self.bool() {
                Some(err.illocution)
            } else {
                None
            };
            frame.header = header;
        }
        frame
    }
}

#[test]
fn seeded_10000_case_generative_roundtrip() {
    let mut rng = Rng::new(0x0213_CAFE_BABE_1337);
    for case in 0..10_000 {
        let frame = rng.gen_frame();

        // Substrate B: LLM-Text UID wire codec round-trip
        let strict_wire = try_encode(&frame)
            .unwrap_or_else(|e| panic!("case {case}: try_encode failed: {e}\nframe={frame:#?}"));
        let wire = encode(&frame);
        assert_eq!(wire, strict_wire, "case {case}: encode != try_encode");
        let decoded = decode(&wire).unwrap_or_else(|e| {
            panic!("case {case}: decode failed: {e}\nwire:\n{wire}\nframe={frame:#?}")
        });
        assert_eq!(
            decoded, frame,
            "case {case}: text round-trip mismatch\nwire:\n{wire}"
        );

        // Substrate C: Deterministic binary IPC codec round-trip parity
        let bin = encode_binary(&frame)
            .unwrap_or_else(|e| panic!("case {case}: encode_binary failed: {e}\nframe={frame:#?}"));
        let bin_decoded = decode_binary(&bin)
            .unwrap_or_else(|e| panic!("case {case}: decode_binary failed: {e}\nframe={frame:#?}"));
        assert_eq!(
            bin_decoded, frame,
            "case {case}: binary IPC round-trip mismatch"
        );

        // Substrate D: Scry display-primitive projection
        let proj = project_to_scry(&frame);
        let expected_task: String = frame
            .header
            .task
            .chars()
            .filter(|&c| !c.is_control() && !marain::atom::is_invisible_or_bidi_format(c))
            .collect();
        assert_eq!(proj.task, expected_task);
        assert!(!proj.primitives.is_empty());
    }
}
