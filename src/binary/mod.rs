//! Deterministic, zero-dependency binary IPC codec (Substrate C) for Marain v0.3.
//!
//! Enforces strict bounded allocation caps before allocating any buffer or
//! collection (Threat 6), validates hash pins (Threat 4), and rejects
//! non-symbolic error codes or ambiguous illocution tags (Threat 3).

mod decode;
mod decode_body;
mod decode_markers;
mod encode;

#[cfg(test)]
mod tests;

use crate::error::DecodeError;
use crate::model::{
    Confidence, CpgRole, CutoverState, Direction, Durability, EdgeUnit, Illocution, Provenance,
    StrainTrend, TallyKind, TremorKind,
};

/// Binary IPC frame magic bytes (`MRN3`).
pub const BINARY_MAGIC: [u8; 4] = *b"MRN3";
/// Binary IPC format version byte.
pub const BINARY_VERSION: u8 = 3;

pub use decode::decode_binary;
pub use encode::encode_binary;

pub(crate) use encode::canonical_binary_frame_bytes;

pub(super) fn illocution_to_u8(a: Illocution) -> u8 {
    match a {
        Illocution::Assert => 1,
        Illocution::Petition => 2,
    }
}

pub(super) fn illocution_from_u8(b: u8, off: usize) -> Result<Illocution, DecodeError> {
    match b {
        1 => Ok(Illocution::Assert),
        2 => Ok(Illocution::Petition),
        _ => Err(DecodeError::InvalidIllocution {
            line: 0,
            raw: format!("binary_tag({b})@{off}"),
        }),
    }
}

pub(super) fn durability_to_u8(d: Durability) -> u8 {
    match d {
        Durability::Volatile => 1,
        Durability::Normal => 2,
        Durability::Durable => 3,
    }
}

pub(super) fn durability_from_u8(b: u8, off: usize) -> Result<Durability, DecodeError> {
    match b {
        1 => Ok(Durability::Volatile),
        2 => Ok(Durability::Normal),
        3 => Ok(Durability::Durable),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown durability tag {b}"),
        }),
    }
}

pub(super) fn confidence_to_u8(c: Confidence) -> u8 {
    match c {
        Confidence::Exact => 1,
        Confidence::Heuristic => 2,
        Confidence::Dynamic => 3,
        Confidence::Unknown => 4,
    }
}

pub(super) fn confidence_from_u8(b: u8, off: usize) -> Result<Confidence, DecodeError> {
    match b {
        1 => Ok(Confidence::Exact),
        2 => Ok(Confidence::Heuristic),
        3 => Ok(Confidence::Dynamic),
        4 => Ok(Confidence::Unknown),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown confidence tag {b}"),
        }),
    }
}

pub(super) fn cpg_role_to_u8(r: CpgRole) -> u8 {
    match r {
        CpgRole::Source => 1,
        CpgRole::Transform => 2,
        CpgRole::Guard => 3,
        CpgRole::Sink => 4,
    }
}

pub(super) fn cpg_role_from_u8(b: u8, off: usize) -> Result<CpgRole, DecodeError> {
    match b {
        1 => Ok(CpgRole::Source),
        2 => Ok(CpgRole::Transform),
        3 => Ok(CpgRole::Guard),
        4 => Ok(CpgRole::Sink),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown CPG role tag {b}"),
        }),
    }
}

pub(super) fn provenance_to_u8(p: Provenance) -> u8 {
    match p {
        Provenance::StaticExact => 1,
        Provenance::StaticHeuristic => 2,
        Provenance::Dynamic => 3,
        Provenance::Unknown => 4,
    }
}

pub(super) fn provenance_from_u8(b: u8, off: usize) -> Result<Provenance, DecodeError> {
    match b {
        1 => Ok(Provenance::StaticExact),
        2 => Ok(Provenance::StaticHeuristic),
        3 => Ok(Provenance::Dynamic),
        4 => Ok(Provenance::Unknown),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown provenance tag {b}"),
        }),
    }
}

pub(super) fn direction_to_u8(d: Direction) -> u8 {
    match d {
        Direction::In => 1,
        Direction::Out => 2,
    }
}

pub(super) fn direction_from_u8(b: u8, off: usize) -> Result<Direction, DecodeError> {
    match b {
        1 => Ok(Direction::In),
        2 => Ok(Direction::Out),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown direction tag {b}"),
        }),
    }
}

pub(super) fn edge_unit_to_u8(u: EdgeUnit) -> u8 {
    match u {
        EdgeUnit::Sites => 1,
        EdgeUnit::RuntimeHits => 2,
        EdgeUnit::CoCommits => 3,
    }
}

pub(super) fn edge_unit_from_u8(b: u8, off: usize) -> Result<EdgeUnit, DecodeError> {
    match b {
        1 => Ok(EdgeUnit::Sites),
        2 => Ok(EdgeUnit::RuntimeHits),
        3 => Ok(EdgeUnit::CoCommits),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown edge unit tag {b}"),
        }),
    }
}

pub(super) fn cutover_state_to_u8(s: CutoverState) -> u8 {
    match s {
        CutoverState::Pending => 1,
        CutoverState::Staged => 2,
        CutoverState::Committed => 3,
        CutoverState::Aborted => 4,
        CutoverState::RolledBack => 5,
    }
}

pub(super) fn cutover_state_from_u8(b: u8, off: usize) -> Result<CutoverState, DecodeError> {
    match b {
        1 => Ok(CutoverState::Pending),
        2 => Ok(CutoverState::Staged),
        3 => Ok(CutoverState::Committed),
        4 => Ok(CutoverState::Aborted),
        5 => Ok(CutoverState::RolledBack),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown cutover state tag {b}"),
        }),
    }
}

pub(super) fn tally_kind_to_u8(k: TallyKind) -> u8 {
    match k {
        TallyKind::LeylineHash => 1,
        TallyKind::SignedEpitaph => 2,
        TallyKind::ToolReceipt => 3,
    }
}

pub(super) fn tally_kind_from_u8(b: u8, off: usize) -> Result<TallyKind, DecodeError> {
    match b {
        1 => Ok(TallyKind::LeylineHash),
        2 => Ok(TallyKind::SignedEpitaph),
        3 => Ok(TallyKind::ToolReceipt),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown tally kind tag {b}"),
        }),
    }
}

pub(super) fn tremor_kind_to_u8(k: TremorKind) -> u8 {
    match k {
        TremorKind::ManaNearCeiling => 1,
        TremorKind::RetryPressure => 2,
        TremorKind::RecoveredAbstain => 3,
        TremorKind::CloseInquestSplit => 4,
        TremorKind::SurprisalVariance => 5,
    }
}

pub(super) fn tremor_kind_from_u8(b: u8, off: usize) -> Result<TremorKind, DecodeError> {
    match b {
        1 => Ok(TremorKind::ManaNearCeiling),
        2 => Ok(TremorKind::RetryPressure),
        3 => Ok(TremorKind::RecoveredAbstain),
        4 => Ok(TremorKind::CloseInquestSplit),
        5 => Ok(TremorKind::SurprisalVariance),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown tremor kind tag {b}"),
        }),
    }
}

pub(super) fn strain_trend_to_u8(t: StrainTrend) -> u8 {
    match t {
        StrainTrend::Rising => 1,
        StrainTrend::Steady => 2,
        StrainTrend::Cooling => 3,
    }
}

pub(super) fn strain_trend_from_u8(b: u8, off: usize) -> Result<StrainTrend, DecodeError> {
    match b {
        1 => Ok(StrainTrend::Rising),
        2 => Ok(StrainTrend::Steady),
        3 => Ok(StrainTrend::Cooling),
        _ => Err(DecodeError::InvalidBinary {
            offset: off,
            message: format!("unknown strain trend tag {b}"),
        }),
    }
}
