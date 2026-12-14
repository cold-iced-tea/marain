use crate::error::DecodeError;
use crate::limits::MAX_STRING_BYTES;

/// ASCII lookup table for unquoted Marain atom characters (bytes 0..128).
const ASCII_UNQUOTED_ATOM: [bool; 128] = {
    let mut t = [false; 128];
    let mut i = 0x21usize; // first non-control, non-space ASCII
    while i < 0x7f {
        t[i] = !matches!(i as u8, b'"' | b'\\' | b'[' | b']' | b'(' | b')' | b',');
        i += 1;
    }
    t
};

/// Returns true if `c` is an invisible zero-width format character, BiDi control,
/// interlinear annotation control, soft hyphen, filler, variation selector, or
/// Unicode Tag character.
#[inline]
pub fn is_invisible_or_bidi_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Returns true if `s` is blank: empty or containing only Unicode whitespace,
/// C0/C1 control characters, or invisible zero-width/BiDi format characters.
#[inline]
pub fn is_blank_or_invisible(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    if bytes[0] > b' ' && bytes[0] < 0x7f {
        return false;
    }
    s.chars()
        .all(|c| c.is_whitespace() || c.is_control() || is_invisible_or_bidi_format(c))
}

/// Returns true if `c` is allowed inside an unquoted Marain atom.
#[inline]
pub fn is_unquoted_atom_char(c: char) -> bool {
    let code = c as u32;
    if code < 128 {
        return ASCII_UNQUOTED_ATOM[code as usize];
    }
    !c.is_whitespace()
        && !c.is_control()
        && !matches!(c, '\u{2028}' | '\u{2029}')
        && !is_invisible_or_bidi_format(c)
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
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes[0] == b'@' || bytes[0] == b'!' {
        return false;
    }
    for &b in bytes {
        if b < 128 {
            if !ASCII_UNQUOTED_ATOM[b as usize] {
                return false;
            }
        } else {
            return s.chars().all(is_unquoted_atom_char);
        }
    }
    true
}

/// Returns true if `s` can be emitted verbatim as an unquoted file atom.
///
/// Identifiers starting with `@` or `!` are always quoted to prevent
/// `@`-prefix / directive-prefix leakage (Exp 18 target #2).
#[inline]
pub fn is_safe_unquoted_file_atom(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes[0] == b'@' || bytes[0] == b'!' {
        return false;
    }
    for &b in bytes {
        if b < 128 {
            if b == b':' || !ASCII_UNQUOTED_ATOM[b as usize] {
                return false;
            }
        } else {
            return s.chars().all(is_unquoted_file_atom_char);
        }
    }
    true
}

/// Internal text sink shared between string encoders and zero-allocation byte counters.
pub(crate) trait TextSink: std::fmt::Write {
    fn push_str(&mut self, s: &str);
    fn push(&mut self, c: char);
}

impl TextSink for String {
    #[inline]
    fn push_str(&mut self, s: &str) {
        String::push_str(self, s);
    }

    #[inline]
    fn push(&mut self, c: char) {
        String::push(self, c);
    }
}

/// Encode a string as a Marain atom (unquoted if safe, otherwise JSON-style quoted).
pub fn encode_atom(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    write_atom(&mut out, s);
    out
}

/// Write a Marain atom into `out`.
pub fn write_atom(out: &mut String, s: &str) {
    write_atom_to(out, s);
}

pub(crate) fn write_atom_to<W: TextSink>(out: &mut W, s: &str) {
    if is_safe_unquoted_atom(s) {
        out.push_str(s);
    } else {
        write_quoted_to(out, s);
    }
}

pub(crate) fn write_atom_excluding_lead<W: TextSink>(out: &mut W, s: &str, disallowed_lead: &[u8]) {
    let bytes = s.as_bytes();
    if is_safe_unquoted_atom(s) && !disallowed_lead.contains(&bytes[0]) {
        out.push_str(s);
    } else {
        write_quoted_to(out, s);
    }
}

pub(crate) fn write_atom_excluding_lead_and_reserved<W: TextSink>(
    out: &mut W,
    s: &str,
    disallowed_lead: &[u8],
    reserved: &[&str],
) {
    let bytes = s.as_bytes();
    if is_safe_unquoted_atom(s) && !disallowed_lead.contains(&bytes[0]) && !reserved.contains(&s) {
        out.push_str(s);
    } else {
        write_quoted_to(out, s);
    }
}

/// Write a Marain file atom into `out` (quotes if `s` contains `:` or any non-atom char).
pub fn write_file_atom(out: &mut String, s: &str) {
    write_file_atom_to(out, s);
}

pub(crate) fn write_file_atom_to<W: TextSink>(out: &mut W, s: &str) {
    if is_safe_unquoted_file_atom(s) {
        out.push_str(s);
    } else {
        write_quoted_to(out, s);
    }
}

pub(crate) fn write_file_atom_excluding_lead<W: TextSink>(
    out: &mut W,
    s: &str,
    disallowed_lead: &[u8],
) {
    let bytes = s.as_bytes();
    if is_safe_unquoted_file_atom(s) && !disallowed_lead.contains(&bytes[0]) {
        out.push_str(s);
    } else {
        write_quoted_to(out, s);
    }
}

/// Write a single-line text field (e.g. signature or import line).
/// Emits verbatim if it does not start with `"` and contains no control/line-separator chars.
pub fn write_line_text(out: &mut String, s: &str) {
    write_line_text_to(out, s);
}

pub(crate) fn write_line_text_to<W: TextSink>(out: &mut W, s: &str) {
    let bytes = s.as_bytes();
    let safe = bytes.first() != Some(&b'"')
        && (bytes.iter().all(|&b| (0x20..0x7f).contains(&b))
            || s.chars().all(|c| {
                !c.is_control()
                    && !matches!(c, '\u{2028}' | '\u{2029}')
                    && !is_invisible_or_bidi_format(c)
            }));
    if safe {
        out.push_str(s);
    } else {
        write_quoted_to(out, s);
    }
}

/// Write a JSON-compatible double-quoted string into `out`.
pub fn write_quoted(out: &mut String, s: &str) {
    write_quoted_to(out, s);
}

pub(crate) fn write_quoted_to<W: TextSink>(out: &mut W, s: &str) {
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
            c if c.is_control()
                || matches!(c, '\u{2028}' | '\u{2029}')
                || is_invisible_or_bidi_format(c) =>
            {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{:04x}", u);
                }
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
    let bytes = input.as_bytes();
    if bytes.first() == Some(&b'"') {
        decode_quoted_prefix(input, line)
    } else if matches!(bytes.first(), Some(b'@' | b'!')) {
        Err(DecodeError::InvalidAtom {
            line,
            message: "unquoted atom must not start with `@` or `!`".to_owned(),
        })
    } else {
        let mut end = 0;
        while end < bytes.len() {
            let b = bytes[end];
            if b < 128 {
                if !ASCII_UNQUOTED_ATOM[b as usize] {
                    break;
                }
                end += 1;
            } else {
                let c = input[end..].chars().next().unwrap();
                if !is_unquoted_atom_char(c) {
                    break;
                }
                end += c.len_utf8();
            }
            if end > MAX_STRING_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "string.bytes",
                    actual: end,
                    max: MAX_STRING_BYTES,
                });
            }
        }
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
    let bytes = input.as_bytes();
    if bytes.first() == Some(&b'"') {
        decode_quoted_prefix(input, line)
    } else if matches!(bytes.first(), Some(b'@' | b'!')) {
        Err(DecodeError::InvalidAtom {
            line,
            message: "unquoted file atom must not start with `@` or `!`".to_owned(),
        })
    } else {
        let mut end = 0;
        while end < bytes.len() {
            let b = bytes[end];
            if b < 128 {
                if b == b':' || !ASCII_UNQUOTED_ATOM[b as usize] {
                    break;
                }
                end += 1;
            } else {
                let c = input[end..].chars().next().unwrap();
                if !is_unquoted_file_atom_char(c) {
                    break;
                }
                end += c.len_utf8();
            }
            if end > MAX_STRING_BYTES {
                return Err(DecodeError::LimitExceeded {
                    field: "string.bytes",
                    actual: end,
                    max: MAX_STRING_BYTES,
                });
            }
        }
        if end == 0 {
            return Err(DecodeError::InvalidAtom {
                line,
                message: "expected file atom".to_owned(),
            });
        }
        Ok((input[..end].to_owned(), &input[end..]))
    }
}

pub(crate) fn decode_atom_prefix_excluding_lead<'a>(
    input: &'a str,
    line: usize,
    disallowed_lead: &[u8],
) -> Result<(String, &'a str), DecodeError> {
    let bytes = input.as_bytes();
    if bytes.first() == Some(&b'"') {
        decode_quoted_prefix(input, line)
    } else if bytes.first().is_some_and(|b| disallowed_lead.contains(b)) {
        Err(DecodeError::InvalidAtom {
            line,
            message: format!(
                "unquoted atom must not start with `{}` in this slot",
                bytes[0] as char
            ),
        })
    } else {
        decode_atom_prefix(input, line)
    }
}

pub(crate) fn decode_file_atom_prefix_excluding_lead<'a>(
    input: &'a str,
    line: usize,
    disallowed_lead: &[u8],
) -> Result<(String, &'a str), DecodeError> {
    let bytes = input.as_bytes();
    if bytes.first() == Some(&b'"') {
        decode_quoted_prefix(input, line)
    } else if bytes.first().is_some_and(|b| disallowed_lead.contains(b)) {
        Err(DecodeError::InvalidAtom {
            line,
            message: format!(
                "unquoted file atom must not start with `{}` in this slot",
                bytes[0] as char
            ),
        })
    } else {
        decode_file_atom_prefix(input, line)
    }
}

/// Decode a single-line text field produced by [`write_line_text`].
pub fn decode_line_text(input: &str, line: usize) -> Result<String, DecodeError> {
    let bytes = input.as_bytes();
    if bytes.first() == Some(&b'"') {
        let (val, rest) = decode_quoted_prefix(input, line)?;
        if !rest.is_empty() {
            return Err(DecodeError::InvalidAtom {
                line,
                message: format!("trailing characters after quoted line: `{rest}`"),
            });
        }
        Ok(val)
    } else {
        if input.len() > MAX_STRING_BYTES {
            return Err(DecodeError::LimitExceeded {
                field: "string.bytes",
                actual: input.len(),
                max: MAX_STRING_BYTES,
            });
        }
        if !bytes.iter().all(|&b| (0x20..0x7f).contains(&b))
            && input.chars().any(|c| {
                c.is_control()
                    || matches!(c, '\u{2028}' | '\u{2029}')
                    || is_invisible_or_bidi_format(c)
            })
        {
            return Err(DecodeError::InvalidAtom {
                line,
                message: "unescaped control or BiDi/invisible format character in line text"
                    .to_owned(),
            });
        }
        Ok(input.to_owned())
    }
}

/// Decode a JSON-compatible double-quoted string from the start of `input`,
/// enforcing [`MAX_STRING_BYTES`] before allocating past the cap.
pub fn decode_quoted_prefix(input: &str, line: usize) -> Result<(String, &str), DecodeError> {
    decode_quoted_prefix_bounded(input, line, MAX_STRING_BYTES)
}

/// Decode a JSON-compatible double-quoted string from the start of `input`,
/// failing closed with [`DecodeError::LimitExceeded`] before exceeding `max_bytes`.
pub fn decode_quoted_prefix_bounded(
    input: &str,
    line: usize,
    max_bytes: usize,
) -> Result<(String, &str), DecodeError> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(DecodeError::InvalidAtom {
            line,
            message: "expected opening quote `\"`".to_owned(),
        });
    }
    let mut out = String::new();
    let push_bounded = |buf: &mut String, ch: char| -> Result<(), DecodeError> {
        let next_len = buf.len().saturating_add(ch.len_utf8());
        if next_len > max_bytes {
            return Err(DecodeError::LimitExceeded {
                field: "string.bytes",
                actual: next_len,
                max: max_bytes,
            });
        }
        buf.push(ch);
        Ok(())
    };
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
                    '"' => push_bounded(&mut out, '"')?,
                    '\\' => push_bounded(&mut out, '\\')?,
                    '/' => push_bounded(&mut out, '/')?,
                    'n' => push_bounded(&mut out, '\n')?,
                    'r' => push_bounded(&mut out, '\r')?,
                    't' => push_bounded(&mut out, '\t')?,
                    'b' => push_bounded(&mut out, '\x08')?,
                    'f' => push_bounded(&mut out, '\x0c')?,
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
                            push_bounded(&mut out, ch)?;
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
                            push_bounded(&mut out, ch)?;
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
            c if c.is_control()
                || matches!(c, '\u{2028}' | '\u{2029}')
                || is_invisible_or_bidi_format(c) =>
            {
                return Err(DecodeError::InvalidAtom {
                    line,
                    message: "unescaped control, line-separator, or BiDi/invisible format character inside quoted atom"
                        .to_owned(),
                });
            }
            c => push_bounded(&mut out, c)?,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whet_r32_is_blank_or_invisible_ascii_space_boundary() {
        // Kills foil-marain-a089e995 (`bytes[0] > b' '` -> `bytes[0] >= b' '`).
        assert!(is_blank_or_invisible(" "), "single ASCII space is blank");
        assert!(
            is_blank_or_invisible("   "),
            "multiple ASCII spaces are blank"
        );
        assert!(!is_blank_or_invisible("!"), "0x21 ('!') is visible");
        assert!(
            !is_blank_or_invisible(" a"),
            "leading space before visible char is not blank"
        );
    }

    #[test]
    fn whet_r34_atom_c1_boundary_file_colon_and_at_prefix() {
        // Kills foil-marain-fcb5bf48 (`code < 128` -> `code <= 128` out-of-bounds panic on U+0080):
        assert!(
            !is_unquoted_atom_char('\u{0080}'),
            "U+0080 C1 control must return false without indexing ASCII table"
        );

        // Kills foil-marain-ee07b354 (`c != ':'` -> `c == ':'`):
        assert!(is_unquoted_file_atom_char('a'));
        assert!(!is_unquoted_file_atom_char(':'));

        // Kills foil-marain-351bcfd8 (`bytes[0] == b'@'` -> `bytes[0] != b'@'`):
        assert!(is_safe_unquoted_atom("foo"));
        assert!(!is_safe_unquoted_atom("@foo"));
    }

    #[test]
    fn bb_r24_0001_is_blank_or_invisible_rejects_control_only_strings() {
        for sample in [
            "\x00",
            "\x07",
            "\x1b",
            "\x7f",
            "\u{0080}",
            "\u{009b}",
            "\x00\x1b\x7f \u{200b}",
        ] {
            assert!(
                is_blank_or_invisible(sample),
                "control-only string {:?} must be treated as blank/invisible",
                sample
            );
        }
        assert!(
            !is_blank_or_invisible("\x1bfoo"),
            "string with visible content alongside control char is not blank"
        );
        assert!(
            !is_blank_or_invisible("ok"),
            "normal visible identifier must not be blank"
        );
    }

    #[test]
    fn whet_r37_file_atom_at_prefix_guard() {
        // Kills foil-marain-d5e3d395 (`bytes[0] == b'@'` -> `bytes[0] != b'@'`).
        assert!(is_safe_unquoted_file_atom("src/lib.rs"));
        assert!(!is_safe_unquoted_file_atom("@src/lib.rs"));
        assert!(!is_safe_unquoted_file_atom("!src/lib.rs"));
    }

    #[test]
    fn whet_r38_atom_file_line_and_decode_boundaries() {
        // Kills foil-marain-24d4c8e8 (`bytes.is_empty() || bytes[0] == b'@'` -> `&&`)
        // and foil-marain-1e40ad49 (`b == b':'` -> `b != b':'`).
        assert!(!is_safe_unquoted_file_atom(""));
        assert!(!is_safe_unquoted_file_atom("@src/lib.rs"));
        assert!(is_safe_unquoted_file_atom("src/lib.rs"));
        assert!(!is_safe_unquoted_file_atom("src/lib.rs:10"));

        // Kills foil-marain-80803b53 (`bytes.first() != Some(&b'"')` -> `==`).
        let mut plain_out = String::new();
        write_line_text(&mut plain_out, "fn alpha()");
        assert_eq!(plain_out, "fn alpha()");
        let mut quoted_out = String::new();
        write_line_text(&mut quoted_out, "\"quoted\"");
        assert_eq!(quoted_out, "\"\\\"quoted\\\"\"");

        // Kills foil-marain-f8b227ac (`bytes.first() == Some(&b'"')` -> `!=`)
        // and foil-marain-47ee464e (`while end < bytes.len()` -> `<=`).
        assert_eq!(decode_atom("hello").unwrap(), "hello");
        assert_eq!(decode_atom("\"hello world\"").unwrap(), "hello world");
    }
}
