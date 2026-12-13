use std::fmt;

/// Symbolic error code emitted on strict `orth` cloister boundary violations (Pitch #6 Threat 4).
pub const E_ORTH_VIOLATION: &str = "E_ORTH_VIOLATION";

/// Errors produced when decoding a Marain wire frame (text or binary IPC).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// Input was empty or ended unexpectedly.
    UnexpectedEof { context: &'static str },
    /// Unexpected token, prefix, or syntax at a given line number (1-based; 0 for binary).
    Syntax { line: usize, message: String },
    /// Invalid escape sequence or unterminated string literal in an atom.
    InvalidAtom { line: usize, message: String },
    /// Failed to parse an integer field.
    InvalidNumber { line: usize, field: &'static str },
    /// Truncation counts (`total`, `displayed`, `omitted`, or units) are inconsistent.
    InconsistentTruncation { line: usize, message: String },
    /// A `@src <len>` byte length exceeded the remaining buffer or split a UTF-8 char.
    InvalidSourceSpan { line: usize, expected_bytes: usize },
    /// Missing or empty hash pin on `@edit` / `@cutover` (Threat 4).
    MissingHashPin { line: usize, field: &'static str },
    /// Malformed or ambiguous illocutionary tag (Threat 3).
    InvalidIllocution { line: usize, raw: String },
    /// Non-symbolic / phrase-shaped error code in `@err` (Threat 3).
    InvalidErrorCode { line: usize, raw: String },
    /// Input exceeded a bounded decoder resource limit (Threat 6).
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max: usize,
    },
    /// Invalid or forged `@tally` digest or epistemic marker (Pitch #3 Threat 1).
    InvalidTallyDigest { line: usize, raw: String },
    /// Non-finite, out-of-range, or disallowed float (`wager`, `@tremor`, `@strain`).
    InvalidFloat {
        line: usize,
        field: &'static str,
        raw: String,
    },
    /// Strict `orth` bijective cloister boundary violation (`E_ORTH_VIOLATION`, Pitch #6 Threat 4).
    OrthViolation { line: usize, reason: String },
    /// Invalid or forged `@foil` mutant missing mandatory `sim=true` (Pitch #7 Threat 4).
    InvalidFoil { line: usize, reason: String },
    /// Invalid binary IPC magic, version, tag, or UTF-8 payload.
    InvalidBinary { offset: usize, message: String },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof { context } => write!(f, "unexpected end of input while {context}"),
            Self::Syntax { line, message } => write!(f, "line {line}: syntax error: {message}"),
            Self::InvalidAtom { line, message } => {
                write!(f, "line {line}: invalid atom: {message}")
            }
            Self::InvalidNumber { line, field } => {
                write!(f, "line {line}: invalid integer for `{field}`")
            }
            Self::InconsistentTruncation { line, message } => {
                write!(f, "line {line}: inconsistent truncation: {message}")
            }
            Self::InvalidSourceSpan {
                line,
                expected_bytes,
            } => write!(
                f,
                "line {line}: invalid @src span (expected {expected_bytes} valid UTF-8 bytes)"
            ),
            Self::MissingHashPin { line, field } => {
                write!(
                    f,
                    "line {line}: missing or empty required hash pin `{field}`"
                )
            }
            Self::InvalidIllocution { line, raw } => {
                write!(
                    f,
                    "line {line}: invalid or ambiguous illocutionary tag `{raw}`"
                )
            }
            Self::InvalidErrorCode { line, raw } => {
                write!(
                    f,
                    "line {line}: non-symbolic error code `{raw}` (phrase-shaped text forbidden)"
                )
            }
            Self::LimitExceeded { field, actual, max } => {
                write!(f, "decoder limit exceeded for `{field}`: {actual} > {max}")
            }
            Self::InvalidTallyDigest { line, raw } => {
                write!(
                    f,
                    "line {line}: invalid or empty @tally cryptographic digest `{raw}`"
                )
            }
            Self::InvalidFloat { line, field, raw } => {
                write!(
                    f,
                    "line {line}: invalid or out-of-range float for `{field}`: `{raw}`"
                )
            }
            Self::OrthViolation { line, reason } => {
                write!(f, "{E_ORTH_VIOLATION} (line {line}): {reason}")
            }
            Self::InvalidFoil { line, reason } => {
                write!(f, "line {line}: invalid @foil: {reason}")
            }
            Self::InvalidBinary { offset, message } => {
                write!(f, "binary offset {offset}: {message}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

/// Errors produced when validating a `Frame` before encoding via [`crate::try_encode`]
/// or [`crate::encode_binary`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// A `NavEdge` had `count == 0` (multiplicity must be at least 1).
    ZeroMultiplicity { target: String },
    /// Truncation counts are inconsistent.
    InconsistentTruncation { message: String },
    /// Missing or empty hash pin on `@edit` / `@cutover` (Threat 4).
    MissingHashPin { field: &'static str },
    /// Non-symbolic / phrase-shaped error code in `@err` (Threat 3).
    InvalidErrorCode { raw: String },
    /// Ego-map hop radius or node hop out of bounds (Threat 6).
    InvalidEgoHop { message: String },
    /// Frame exceeded a bounded encoder/decoder resource limit (Threat 6).
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max: usize,
    },
    /// Invalid or empty `@tally` cryptographic digest (Pitch #3 Threat 1).
    InvalidTallyDigest { raw: String },
    /// Non-finite, out-of-range, or disallowed float (`wager`, `@tremor`, `@strain`).
    InvalidFloat {
        field: &'static str,
        message: String,
    },
    /// Strict `orth` bijective cloister boundary violation (`E_ORTH_VIOLATION`, Pitch #6 Threat 4).
    OrthViolation { reason: String },
    /// Invalid or forged `@foil` mutant missing mandatory `sim=true` (Pitch #7 Threat 4).
    InvalidFoil { reason: String },
    /// Contradictory `@strain` invariant (e.g. `window == 0`, `tremor_count > window`, or non-zero score/trend/top_kind with `tremor_count == 0`).
    InvalidStrain { reason: String },
    /// Invalid `SymbolRecord` invariant (e.g. empty `file`/`kind` or inverted `start_line > end_line`).
    InvalidSymbol { reason: String },
    /// Contradictory `@edit` / `@cutover` pin invariant (e.g. mismatched pins or `pre_hash == post_hash`).
    InvalidCutover { reason: String },
    /// `FrameBody::Symbols` was empty (use `FrameBody::Empty` instead).
    EmptySymbols,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroMultiplicity { target } => {
                write!(
                    f,
                    "navigation edge `{target}` has multiplicity 0 (must be >= 1)"
                )
            }
            Self::InconsistentTruncation { message } => {
                write!(f, "inconsistent truncation: {message}")
            }
            Self::MissingHashPin { field } => {
                write!(f, "missing or empty required hash pin `{field}`")
            }
            Self::InvalidErrorCode { raw } => {
                write!(
                    f,
                    "non-symbolic error code `{raw}` (phrase-shaped text forbidden)"
                )
            }
            Self::InvalidEgoHop { message } => write!(f, "invalid ego-map hop: {message}"),
            Self::LimitExceeded { field, actual, max } => {
                write!(f, "encoder limit exceeded for `{field}`: {actual} > {max}")
            }
            Self::InvalidTallyDigest { raw } => {
                write!(f, "invalid or empty @tally cryptographic digest `{raw}`")
            }
            Self::InvalidFloat { field, message } => {
                write!(f, "invalid float for `{field}`: {message}")
            }
            Self::OrthViolation { reason } => {
                write!(f, "{E_ORTH_VIOLATION}: {reason}")
            }
            Self::InvalidFoil { reason } => {
                write!(f, "invalid @foil: {reason}")
            }
            Self::InvalidStrain { reason } => {
                write!(f, "invalid @strain: {reason}")
            }
            Self::InvalidSymbol { reason } => {
                write!(f, "invalid symbol record: {reason}")
            }
            Self::InvalidCutover { reason } => {
                write!(f, "invalid @cutover/@edit invariant: {reason}")
            }
            Self::EmptySymbols => {
                write!(
                    f,
                    "FrameBody::Symbols cannot be empty (use FrameBody::Empty)"
                )
            }
        }
    }
}

impl std::error::Error for EncodeError {}
