//! Canonical text encoder and decoder for Marain v0.1, v0.2.1, v0.3, and Marain-1 (v1.0) frames.

mod decode;
mod decode_graph;
mod decode_markers;
mod encode;
mod orth;
mod v1_decode;
mod v1_encode;
mod validate;

use crate::error::{DecodeError, EncodeError};

pub use decode::{LenientOptions, decode, parse_llm, parse_llm_with_options};
pub use encode::{encode, encode_uid, try_encode};
pub use orth::{
    decode_aspect_line, decode_foil_line, decode_orth, decode_strain_line, decode_tremor_line,
    encode_aspect_compact, encode_aspect_compact_v1, encode_foil_line, encode_orth,
    encode_strain_line, encode_tremor_line, fit_aspect_budget, format_canonical_float,
};

pub(crate) use orth::{canonical_aspect_bytes, canonical_text_frame_bytes};
pub(crate) use validate::{
    check_frame_strings, validate_aspect, validate_canonical_aspect_digest, validate_cutover,
    validate_edit, validate_ego_map, validate_ego_reachability, validate_foil, validate_frame,
    validate_hearsay, validate_navigation, validate_slice, validate_strain, validate_symbols,
    validate_tally, validate_tremor,
};

pub(crate) fn invalid_hash_pin_message(field: &'static str, value: &str) -> String {
    format!(
        "invalid hash pin for {field}: `{value}` (expected 8..=128 even lowercase hex digits or alg:hex digest)"
    )
}

pub(super) fn check_enc_limit(
    field: &'static str,
    actual: usize,
    max: usize,
) -> Result<(), EncodeError> {
    if actual > max {
        return Err(EncodeError::LimitExceeded { field, actual, max });
    }
    Ok(())
}

pub(super) fn check_dec_limit(
    field: &'static str,
    actual: usize,
    max: usize,
) -> Result<(), DecodeError> {
    if actual > max {
        return Err(DecodeError::LimitExceeded { field, actual, max });
    }
    Ok(())
}
