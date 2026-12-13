use std::fmt::Write;

use crate::error::DecodeError;

/// Returns true if `c` is allowed inside an unquoted Marain atom.
#[inline]
pub fn is_unquoted_atom_char(c: char) -> bool {
    !c.is_whitespace()
        && !c.is_control()
        && !matches!(
            c,
            '"' | '\\' | '[' | ']' | '(' | ')' | ',' | '\u{2028}' | '\u{2029}'
        )
}

/// Returns true if `c` is allowed inside an unquoted file atom (also forbids `:`).
#[inline]
pub fn is_unquoted_file_atom_char(c: char) -> bool {
    c != ':' && is_unquoted_atom_char(c)
}

/// Returns true if `s` can be emitted verbatim as an unquoted atom.
///
/// Identifiers starting with `@` or `!` are always quoted to prevent
/// `@`-prefix / directive-prefix leakage (Exp 18 target #2).
#[inline]
pub fn is_safe_unquoted_atom(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('@')
        && !s.starts_with('!')
        && s.chars().all(is_unquoted_atom_char)
}

/// Returns true if `s` can be emitted verbatim as an unquoted file atom.
///
/// Identifiers starting with `@` or `!` are always quoted to prevent
/// `@`-prefix / directive-prefix leakage (Exp 18 target #2).
#[inline]
pub fn is_safe_unquoted_file_atom(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('@')
        && !s.starts_with('!')
        && s.chars().all(is_unquoted_file_atom_char)
}

/// Encode a string as a Marain atom (unquoted if safe, otherwise JSON-style quoted).
pub fn encode_atom(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    write_atom(&mut out, s);
    out
}

/// Write a Marain atom into `out`.
pub fn write_atom(out: &mut String, s: &str) {
    if is_safe_unquoted_atom(s) {
        out.push_str(s);
    } else {
        write_quoted(out, s);
    }
}

/// Write a Marain file atom into `out` (quotes if `s` contains `:` or any non-atom char).
pub fn write_file_atom(out: &mut String, s: &str) {
    if is_safe_unquoted_file_atom(s) {
        out.push_str(s);
    } else {
        write_quoted(out, s);
    }
}

/// Write a single-line text field (e.g. signature or import line).
/// Emits verbatim if it does not start with `"` and contains no control/line-separator chars.
pub fn write_line_text(out: &mut String, s: &str) {
    let safe = !s.starts_with('"')
        && s.chars()
            .all(|c| !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}'));
    if safe {
        out.push_str(s);
    } else {
        write_quoted(out, s);
    }
}

/// Write a JSON-compatible double-quoted string into `out`.
pub fn write_quoted(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Decode a complete Marain atom (must consume the entire input slice).
pub fn decode_atom(input: &str) -> Result<String, DecodeError> {
    let (val, rest) = decode_atom_prefix(input, 1)?;
    if !rest.is_empty() {
        return Err(DecodeError::InvalidAtom {
            line: 1,
            message: format!("unexpected trailing characters: `{rest}`"),
        });
    }
    Ok(val)
}

/// Decode one Marain atom from the start of `input`, returning `(value, remaining)`.
pub fn decode_atom_prefix(input: &str, line: usize) -> Result<(String, &str), DecodeError> {
    if input.starts_with('"') {
        decode_quoted_prefix(input, line)
    } else {
        let end = input
            .char_indices()
            .find(|&(_, c)| !is_unquoted_atom_char(c))
            .map_or(input.len(), |(idx, _)| idx);
        if end == 0 {
            return Err(DecodeError::InvalidAtom {
                line,
                message: "expected atom".to_owned(),
            });
        }
        Ok((input[..end].to_owned(), &input[end..]))
    }
}

/// Decode one Marain file atom from the start of `input`, stopping before unquoted `:`.
pub fn decode_file_atom_prefix(input: &str, line: usize) -> Result<(String, &str), DecodeError> {
    if input.starts_with('"') {
        decode_quoted_prefix(input, line)
    } else {
        let end = input
            .char_indices()
            .find(|&(_, c)| !is_unquoted_file_atom_char(c))
            .map_or(input.len(), |(idx, _)| idx);
        if end == 0 {
            return Err(DecodeError::InvalidAtom {
                line,
                message: "expected file atom".to_owned(),
            });
        }
        Ok((input[..end].to_owned(), &input[end..]))
    }
}

/// Decode a single-line text field produced by [`write_line_text`].
pub fn decode_line_text(input: &str, line: usize) -> Result<String, DecodeError> {
    if input.starts_with('"') {
        let (val, rest) = decode_quoted_prefix(input, line)?;
        if !rest.is_empty() {
            return Err(DecodeError::InvalidAtom {
                line,
                message: format!("trailing characters after quoted line: `{rest}`"),
            });
        }
        Ok(val)
    } else {
        if input
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        {
            return Err(DecodeError::InvalidAtom {
                line,
                message: "unescaped control character in line text".to_owned(),
            });
        }
        Ok(input.to_owned())
    }
}

/// Decode a JSON-compatible double-quoted string from the start of `input`.
pub fn decode_quoted_prefix(input: &str, line: usize) -> Result<(String, &str), DecodeError> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(DecodeError::InvalidAtom {
            line,
            message: "expected opening quote `\"`".to_owned(),
        });
    }
    let mut out = String::new();
    let mut chars = input[1..].char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        match c {
            '"' => {
                let rest = &input[1 + idx + 1..];
                return Ok((out, rest));
            }
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err(DecodeError::InvalidAtom {
                        line,
                        message: "unterminated escape sequence".to_owned(),
                    });
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\x08'),
                    'f' => out.push('\x0c'),
                    'u' => {
                        let code = parse_hex4(&mut chars, line)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate: must be followed by \uXXXX low surrogate.
                            let Some((_, '\\')) = chars.next() else {
                                return Err(DecodeError::InvalidAtom {
                                    line,
                                    message: "lone high surrogate in \\u escape".to_owned(),
                                });
                            };
                            let Some((_, 'u')) = chars.next() else {
                                return Err(DecodeError::InvalidAtom {
                                    line,
                                    message: "expected \\u low surrogate".to_owned(),
                                });
                            };
                            let low = parse_hex4(&mut chars, line)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(DecodeError::InvalidAtom {
                                    line,
                                    message: "invalid low surrogate in \\u escape".to_owned(),
                                });
                            }
                            let combined =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(combined).ok_or_else(|| {
                                DecodeError::InvalidAtom {
                                    line,
                                    message: "invalid unicode scalar from surrogate pair"
                                        .to_owned(),
                                }
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(DecodeError::InvalidAtom {
                                line,
                                message: "unexpected lone low surrogate in \\u escape".to_owned(),
                            });
                        } else {
                            let ch = char::from_u32(code as u32).ok_or_else(|| {
                                DecodeError::InvalidAtom {
                                    line,
                                    message: "invalid unicode scalar in \\u escape".to_owned(),
                                }
                            })?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(DecodeError::InvalidAtom {
                            line,
                            message: format!("unknown escape sequence `\\{other}`"),
                        });
                    }
                }
            }
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                return Err(DecodeError::InvalidAtom {
                    line,
                    message: "unescaped control or line-separator character inside quoted atom"
                        .to_owned(),
                });
            }
            c => out.push(c),
        }
    }
    Err(DecodeError::InvalidAtom {
        line,
        message: "unterminated quoted atom".to_owned(),
    })
}

fn parse_hex4(
    chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>,
    line: usize,
) -> Result<u16, DecodeError> {
    let mut val: u16 = 0;
    for _ in 0..4 {
        let Some((_, ch)) = chars.next() else {
            return Err(DecodeError::InvalidAtom {
                line,
                message: "truncated \\uXXXX escape".to_owned(),
            });
        };
        let digit = ch.to_digit(16).ok_or_else(|| DecodeError::InvalidAtom {
            line,
            message: format!("invalid hex digit `{ch}` in \\u escape"),
        })?;
        val = (val << 4) | (digit as u16);
    }
    Ok(val)
}
