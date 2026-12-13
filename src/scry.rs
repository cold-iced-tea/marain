//! Scry display-primitive projection adapter (Substrate D).
//!
//! Projects canonical Marain [`Frame`] IR directly into deterministic,
//! structured Scry UI/DOM display primitives without re-parsing text wire lines.

use crate::model::{
    Confidence, CpgRole, CutoverState, Durability, Frame, FrameBody, Illocution, Marker,
};

/// A deterministic Scry display projection derived from a canonical [`Frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScryProjection {
    pub task: String,
    pub illocution: Option<Illocution>,
    pub durability: Option<Durability>,
    pub primitives: Vec<ScryPrimitive>,
}

/// Individual display primitives consumable by Scry DOM/UI renderers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScryPrimitive {
    Banner {
        task: String,
        updated: u64,
        invalidated_count: usize,
        quarantined: Option<u64>,
        loop_action: String,
        loop_hits: u64,
    },
    NodeCard {
        id: String,
        kind: String,
        span: (u32, u32),
        quarantined: bool,
        durability: Option<Durability>,
        confidence: Option<Confidence>,
    },
    EdgeRow {
        from: String,
        to: String,
        kind: String,
        count: u32,
        cpg_role: Option<CpgRole>,
        taint_count: usize,
    },
    CutoverBadge {
        staged_cutover_id: String,
        symbol_id: String,
        state: CutoverState,
        pre_hash: String,
        post_hash: String,
    },
    AttentionPin {
        focus: String,
        target: String,
        priority: u8,
        cue_code: String,
    },
    SliceSummary {
        slice_id: String,
        durability: Durability,
        confidence: Confidence,
        displayed: usize,
        total: usize,
    },
    AlertChip {
        illocution: Illocution,
        code: String,
        subject: Option<String>,
        retryable: bool,
    },
    MarkerTag {
        tag: &'static str,
        target: String,
    },
}

/// Project a canonical [`Frame`] into Scry display primitives.
pub fn project_to_scry(frame: &Frame) -> ScryProjection {
    let mut primitives = vec![ScryPrimitive::Banner {
        task: frame.header.task.clone(),
        updated: frame.header.updated,
        invalidated_count: frame.header.inv.len(),
        quarantined: frame.header.quarantined,
        loop_action: frame.header.loop_signal.action.clone(),
        loop_hits: frame.header.loop_signal.hit_count,
    }];

    match &frame.body {
        FrameBody::Empty => {}
        FrameBody::Symbols(syms) => {
            for s in syms {
                let id = match &s.symbol {
                    Some(sym) => format!("{}:{sym}", s.file),
                    None => s.file.clone(),
                };
                primitives.push(ScryPrimitive::NodeCard {
                    id,
                    kind: s.kind.clone(),
                    span: (s.start_line, s.end_line),
                    quarantined: s.quarantined,
                    durability: s.durability,
                    confidence: s.confidence,
                });
            }
        }
        FrameBody::Navigation(nav) => {
            for g in &nav.groups {
                for e in &g.entries {
                    let (from, to) = match g.direction {
                        crate::model::Direction::In => (e.target.clone(), nav.root.clone()),
                        crate::model::Direction::Out => (nav.root.clone(), e.target.clone()),
                    };
                    primitives.push(ScryPrimitive::EdgeRow {
                        from,
                        to,
                        kind: g.kind.clone(),
                        count: e.count,
                        cpg_role: e.cpg_role,
                        taint_count: e.taint.len(),
                    });
                }
            }
        }
        FrameBody::NotFound { query, .. } => {
            primitives.push(ScryPrimitive::AlertChip {
                illocution: frame.header.illocution.unwrap_or(Illocution::Assert),
                code: "E_NOT_FOUND".to_owned(),
                subject: Some(query.clone()),
                retryable: false,
            });
        }
        FrameBody::Edit(edit) => {
            if let Some(cut) = &edit.cutover {
                primitives.push(ScryPrimitive::CutoverBadge {
                    staged_cutover_id: cut.staged_cutover_id.clone(),
                    symbol_id: cut.symbol_id.clone(),
                    state: cut.cutover_state,
                    pre_hash: cut.pre_hash.clone(),
                    post_hash: cut.post_hash.clone(),
                });
            }
        }
        FrameBody::Cutover(cut) => {
            primitives.push(ScryPrimitive::CutoverBadge {
                staged_cutover_id: cut.staged_cutover_id.clone(),
                symbol_id: cut.symbol_id.clone(),
                state: cut.cutover_state,
                pre_hash: cut.pre_hash.clone(),
                post_hash: cut.post_hash.clone(),
            });
        }
        FrameBody::EgoMap(ego) => {
            for e in &ego.edges {
                primitives.push(ScryPrimitive::EdgeRow {
                    from: e.from.clone(),
                    to: e.to.clone(),
                    kind: e.kind.clone(),
                    count: 1,
                    cpg_role: e.role,
                    taint_count: e.taint.len(),
                });
            }
            for cue in &ego.next_hops {
                primitives.push(ScryPrimitive::AttentionPin {
                    focus: ego.focus.clone(),
                    target: cue.target.clone(),
                    priority: cue.priority,
                    cue_code: cue.cue_code.clone(),
                });
            }
        }
        FrameBody::Slice(slice) => {
            primitives.push(ScryPrimitive::SliceSummary {
                slice_id: slice.slice_id.clone(),
                durability: slice.durability,
                confidence: slice.confidence,
                displayed: slice.entries.len(),
                total: slice.total_items,
            });
        }
        FrameBody::Error(err) => {
            primitives.push(ScryPrimitive::AlertChip {
                illocution: err.illocution,
                code: err.code.clone(),
                subject: err.subject.clone(),
                retryable: err.retryable,
            });
        }
    }

    for m in &frame.markers {
        let (tag, target) = match m {
            Marker::None { scope, .. } => ("none", scope.clone()),
            Marker::Unknown { scope, .. } => ("unknown", scope.clone()),
            Marker::Unsearched { scope, .. } => ("unsearched", scope.clone()),
            Marker::Quarantined { sym, .. } => ("quarantined", sym.clone()),
            Marker::Stale { sym, .. } => ("stale", sym.clone()),
            Marker::Suspended { sym, .. } => ("suspended", sym.clone()),
        };
        primitives.push(ScryPrimitive::MarkerTag { tag, target });
    }

    ScryProjection {
        task: frame.header.task.clone(),
        illocution: frame.header.illocution,
        durability: frame.header.durability,
        primitives,
    }
}
