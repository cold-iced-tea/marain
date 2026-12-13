use std::fmt;

/// Errors produced when decoding a Marain wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeError {
    /// Input was empty or ended unexpectedly.
    UnexpectedEof { context: &'static str },
    /// Unexpected token, prefix, or syntax at a given line number (1-based).
    Syntax { line: usize, message: String },
    /// Invalid escape sequence or unterminated string literal in an atom.
    InvalidAtom { line: usize, message: String },
    /// Failed to parse an integer field.
    InvalidNumber { line: usize, field: &'static str },
    /// Truncation counts (`total`, `displayed`, `omitted`, or units) are inconsistent.
    InconsistentTruncation { line: usize, message: String },
    /// A `@src <len>` byte length exceeded the remaining buffer or split a UTF-8 char.
    InvalidSourceSpan { line: usize, expected_bytes: usize },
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
        }
    }
}

impl std::error::Error for DecodeError {}

/// Errors produced when validating a `Frame` before encoding via [`crate::try_encode`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// A `NavEdge` had `count == 0` (multiplicity must be at least 1).
    ZeroMultiplicity { target: String },
    /// `EdgeGroup` truncation counts are inconsistent.
    InconsistentTruncation { message: String },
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
                write!(f, "inconsistent edge group truncation: {message}")
            }
        }
    }
}

impl std::error::Error for EncodeError {}
