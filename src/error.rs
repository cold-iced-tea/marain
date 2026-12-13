use std::fmt;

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
