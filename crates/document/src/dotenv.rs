//! Parser for OQALIS dotenv dialect v1 (`protocol/dotenv-dialect-v1.md`).
//!
//! Source bytes are authoritative: the parser never normalizes, executes or
//! interpolates anything, and fails on input outside the dialect instead of
//! guessing. All offsets are byte offsets into the source.

use std::fmt;

/// Longest accepted variable name, in bytes.
pub const MAX_NAME_LEN: usize = 256;

const BOM: &[u8] = b"\xef\xbb\xbf";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseErrorCode {
    InvalidUtf8,
    NulByte,
    BareCr,
    InvalidName,
    NameTooLong,
    InvalidAssignment,
    UnsupportedQuote,
    UnterminatedQuote,
    InvalidEscape,
    TrailingCharacters,
}

impl ParseErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidUtf8 => "invalid_utf8",
            Self::NulByte => "nul_byte",
            Self::BareCr => "bare_cr",
            Self::InvalidName => "invalid_name",
            Self::NameTooLong => "name_too_long",
            Self::InvalidAssignment => "invalid_assignment",
            Self::UnsupportedQuote => "unsupported_quote",
            Self::UnterminatedQuote => "unterminated_quote",
            Self::InvalidEscape => "invalid_escape",
            Self::TrailingCharacters => "trailing_characters",
        }
    }
}

/// A parse failure. It carries only a code and a 1-based line, never file
/// content, so it is safe to print.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub struct ParseError {
    pub code: ParseErrorCode,
    pub line: usize,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} on line {}", self.code.as_str(), self.line)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quote {
    None,
    Single,
    Double,
}

/// One assignment, in source order.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// The name as written, without `export`.
    pub name: String,
    /// The decoded value: quotes removed, escapes resolved.
    pub value: String,
    /// `[start, end)`: from `export` or the name to just after the value token.
    pub source_span: (usize, usize),
    pub(crate) name_start: usize,
    pub(crate) value_start: usize,
    pub(crate) quote: Quote,
    /// Whole physical line(s) of the assignment, terminator included.
    pub(crate) line_start: usize,
    pub(crate) line_end: usize,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Values may be secrets: never print them.
        f.debug_struct("Entry")
            .field("name", &self.name)
            .field("source_span", &self.source_span)
            .finish_non_exhaustive()
    }
}

/// Parses a whole file.
pub fn parse(src: &[u8]) -> Result<Vec<Entry>, ParseError> {
    check_encoding(src)?;
    Parser { src, line: 1 }.run()
}

fn line_of(src: &[u8], offset: usize) -> usize {
    src[..offset].iter().filter(|&&b| b == b'\n').count() + 1
}

fn check_encoding(src: &[u8]) -> Result<(), ParseError> {
    if let Err(e) = std::str::from_utf8(src) {
        return Err(ParseError {
            code: ParseErrorCode::InvalidUtf8,
            line: line_of(src, e.valid_up_to()),
        });
    }
    if let Some(i) = src.iter().position(|&b| b == 0) {
        return Err(ParseError {
            code: ParseErrorCode::NulByte,
            line: line_of(src, i),
        });
    }
    for (i, &b) in src.iter().enumerate() {
        if b == b'\r' && src.get(i + 1) != Some(&b'\n') {
            return Err(ParseError {
                code: ParseErrorCode::BareCr,
                line: line_of(src, i),
            });
        }
    }
    Ok(())
}

fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_name_rest(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whether `name` is a valid dialect name (used by edits).
pub fn is_valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_NAME_LEN
        && is_name_start(b[0])
        && b[1..].iter().all(|&c| is_name_rest(c))
}

struct Parser<'a> {
    src: &'a [u8],
    line: usize,
}

impl Parser<'_> {
    fn err(&self, code: ParseErrorCode) -> ParseError {
        ParseError {
            code,
            line: self.line,
        }
    }

    fn at_eol(&self, i: usize) -> bool {
        i >= self.src.len() || self.src[i] == b'\n' || self.src[i] == b'\r'
    }

    fn skip_ws(&self, mut i: usize) -> usize {
        while i < self.src.len() && is_ws(self.src[i]) {
            i += 1;
        }
        i
    }

    /// Index just after the terminator at `i` (which must be at end of line).
    /// Bare CR was rejected up front, so CR is always followed by LF.
    fn end_of_line(&self, i: usize) -> usize {
        if i >= self.src.len() {
            self.src.len()
        } else if self.src[i] == b'\r' {
            i + 2
        } else {
            i + 1
        }
    }

    fn text(&self, from: usize, to: usize) -> String {
        // The whole source was validated as UTF-8 and every slice boundary
        // here is an ASCII byte, so this never replaces anything.
        String::from_utf8_lossy(&self.src[from..to]).into_owned()
    }

    fn run(mut self) -> Result<Vec<Entry>, ParseError> {
        let src = self.src;
        let n = src.len();
        let mut pos = if src.starts_with(BOM) { BOM.len() } else { 0 };
        let mut entries = Vec::new();

        while pos < n {
            let line_start = pos;
            let mut q = self.skip_ws(pos);
            if self.at_eol(q) {
                pos = self.end_of_line(q);
                self.line += 1;
                continue;
            }
            if src[q] == b'#' {
                while !self.at_eol(q) {
                    q += 1;
                }
                pos = self.end_of_line(q);
                self.line += 1;
                continue;
            }

            let start = q;
            if src[q..].starts_with(b"export") && q + 6 < n && is_ws(src[q + 6]) {
                q = self.skip_ws(q + 6);
                if self.at_eol(q) || src[q] == b'#' {
                    return Err(self.err(ParseErrorCode::InvalidAssignment));
                }
            }
            let name_start = q;
            if q >= n || !is_name_start(src[q]) {
                return Err(self.err(ParseErrorCode::InvalidName));
            }
            while q < n && is_name_rest(src[q]) {
                q += 1;
            }
            if q < n && !is_ws(src[q]) && src[q] != b'=' && !self.at_eol(q) {
                return Err(self.err(ParseErrorCode::InvalidName));
            }
            if q - name_start > MAX_NAME_LEN {
                return Err(self.err(ParseErrorCode::NameTooLong));
            }
            let name = self.text(name_start, q);
            q = self.skip_ws(q);
            if q >= n || src[q] != b'=' {
                return Err(self.err(ParseErrorCode::InvalidAssignment));
            }
            let after_eq = q + 1;
            let v = self.skip_ws(after_eq);
            let start_line = self.line;

            let (value, value_start, token_end, quote, rest);
            if self.at_eol(v) || (src[v] == b'#' && v > after_eq) {
                (value, value_start, token_end, quote, rest) =
                    (String::new(), after_eq, after_eq, Quote::None, v);
            } else if src[v] == b'`' {
                return Err(self.err(ParseErrorCode::UnsupportedQuote));
            } else if src[v] == b'\'' {
                let Some(close) = src[v + 1..].iter().position(|&b| b == b'\'') else {
                    return Err(self.err(ParseErrorCode::UnterminatedQuote));
                };
                let close = v + 1 + close;
                self.line += src[v + 1..close].iter().filter(|&&b| b == b'\n').count();
                (value, value_start, token_end, quote, rest) = (
                    self.text(v + 1, close),
                    v,
                    close + 1,
                    Quote::Single,
                    close + 1,
                );
            } else if src[v] == b'"' {
                let mut i = v + 1;
                let mut out = Vec::new();
                loop {
                    if i >= n {
                        return Err(ParseError {
                            code: ParseErrorCode::UnterminatedQuote,
                            line: start_line,
                        });
                    }
                    let c = src[i];
                    if c == b'"' {
                        break;
                    }
                    if c == b'\\' {
                        let decoded = match src.get(i + 1) {
                            Some(b'n') => b'\n',
                            Some(b'r') => b'\r',
                            Some(b't') => b'\t',
                            Some(b'\\') => b'\\',
                            Some(b'"') => b'"',
                            _ => return Err(self.err(ParseErrorCode::InvalidEscape)),
                        };
                        out.push(decoded);
                        i += 2;
                        continue;
                    }
                    if c == b'\n' {
                        self.line += 1;
                    }
                    out.push(c);
                    i += 1;
                }
                // Escapes only produce ASCII and the rest was valid UTF-8.
                let decoded =
                    String::from_utf8(out).map_err(|_| self.err(ParseErrorCode::InvalidUtf8))?;
                (value, value_start, token_end, quote, rest) =
                    (decoded, v, i + 1, Quote::Double, i + 1);
            } else {
                let mut i = v;
                let mut last = v;
                while !self.at_eol(i) {
                    if src[i] == b'#' && is_ws(src[i - 1]) {
                        break;
                    }
                    if !is_ws(src[i]) {
                        last = i + 1;
                    }
                    i += 1;
                }
                (value, value_start, token_end, quote, rest) =
                    (self.text(v, last), v, last, Quote::None, last);
            }

            let mut r = self.skip_ws(rest);
            if !self.at_eol(r) {
                if src[r] != b'#' {
                    return Err(self.err(ParseErrorCode::TrailingCharacters));
                }
                while !self.at_eol(r) {
                    r += 1;
                }
            }
            pos = self.end_of_line(r);
            entries.push(Entry {
                name,
                value,
                source_span: (start, token_end),
                name_start,
                value_start,
                quote,
                line_start,
                line_end: pos,
            });
            self.line += 1;
        }
        Ok(entries)
    }
}

/// Names that occur more than once, in first-seen order. Clients must refuse
/// name-based edits and process injection for these until the user resolves them.
pub fn duplicate_names(entries: &[Entry]) -> Vec<&str> {
    let mut seen = std::collections::HashMap::new();
    let mut dupes = Vec::new();
    for e in entries {
        let count = seen.entry(e.name.as_str()).or_insert(0);
        *count += 1;
        if *count == 2 {
            dupes.push(e.name.as_str());
        }
    }
    dupes
}
