//! Lossless edits: bytes outside the edited span never change, and every result
//! is re-parsed and checked against the intended entry list.

use crate::dotenv::{self, Entry, ParseError, Quote, is_valid_name};

/// An edit by entry index (source order). Name-based edits are the caller's job
/// and must be refused for duplicate names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Edit<'a> {
    SetValue { index: usize, value: &'a str },
    Rename { index: usize, name: &'a str },
    Add { name: &'a str, value: &'a str },
    Delete { index: usize },
}

impl std::fmt::Debug for Edit<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Values may be secrets: never print them.
        match self {
            Self::SetValue { index, .. } => write!(f, "SetValue {{ index: {index}, .. }}"),
            Self::Rename { index, name } => {
                write!(f, "Rename {{ index: {index}, name: {name:?} }}")
            }
            Self::Add { name, .. } => write!(f, "Add {{ name: {name:?}, .. }}"),
            Self::Delete { index } => write!(f, "Delete {{ index: {index} }}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditError {
    #[error("the current file does not parse: {0}")]
    Source(ParseError),
    #[error("no entry at index {0}")]
    NoSuchEntry(usize),
    #[error("invalid variable name")]
    InvalidName,
    #[error("the value contains a NUL byte")]
    NulInValue,
    /// Defensive: the edited file would not round-trip. Nothing is written.
    #[error("the edit would not round-trip")]
    Inconsistent,
}

const SAFE_UNQUOTED: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:@,+%=-";

/// Writes a value in `preferred` style when possible, otherwise double-quoted.
fn encode_value(value: &str, preferred: Quote) -> String {
    if preferred == Quote::None
        && !value.is_empty()
        && value.bytes().all(|b| SAFE_UNQUOTED.contains(&b))
    {
        return value.to_owned();
    }
    if preferred == Quote::Single && !value.contains('\'') && !value.contains('\r') {
        return format!("'{value}'");
    }
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The file's first line terminator style: CRLF if the first terminator is CRLF.
fn line_ending(src: &[u8]) -> &'static [u8] {
    match src.iter().position(|&b| b == b'\n') {
        Some(i) if i > 0 && src[i - 1] == b'\r' => b"\r\n",
        _ => b"\n",
    }
}

/// Applies one edit and returns the new file bytes.
pub fn apply(src: &[u8], edit: &Edit<'_>) -> Result<Vec<u8>, EditError> {
    let before = dotenv::parse(src).map_err(EditError::Source)?;
    let entry = |index: usize| before.get(index).ok_or(EditError::NoSuchEntry(index));
    let check_value = |v: &str| {
        if v.contains('\0') {
            Err(EditError::NulInValue)
        } else {
            Ok(())
        }
    };

    let out = match *edit {
        Edit::SetValue { index, value } => {
            check_value(value)?;
            let e = entry(index)?;
            splice(
                src,
                e.value_start,
                e.source_span.1,
                encode_value(value, e.quote).as_bytes(),
            )
        }
        Edit::Rename { index, name } => {
            if !is_valid_name(name) {
                return Err(EditError::InvalidName);
            }
            let e = entry(index)?;
            splice(
                src,
                e.name_start,
                e.name_start + e.name.len(),
                name.as_bytes(),
            )
        }
        Edit::Add { name, value } => {
            if !is_valid_name(name) {
                return Err(EditError::InvalidName);
            }
            check_value(value)?;
            let eol = line_ending(src);
            let mut out = src.to_vec();
            if !out.is_empty() && !out.ends_with(b"\n") {
                out.extend_from_slice(eol);
            }
            out.extend_from_slice(name.as_bytes());
            out.push(b'=');
            out.extend_from_slice(encode_value(value, Quote::None).as_bytes());
            out.extend_from_slice(eol);
            out
        }
        Edit::Delete { index } => {
            let e = entry(index)?;
            splice(src, e.line_start, e.line_end, b"")
        }
    };

    verify(&before, &out, edit)?;
    Ok(out)
}

fn splice(src: &[u8], from: usize, to: usize, with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() - (to - from) + with.len());
    out.extend_from_slice(&src[..from]);
    out.extend_from_slice(with);
    out.extend_from_slice(&src[to..]);
    out
}

/// Re-parses the result and checks it is exactly the intended entry list.
fn verify(before: &[Entry], out: &[u8], edit: &Edit<'_>) -> Result<(), EditError> {
    let after = dotenv::parse(out).map_err(|_| EditError::Inconsistent)?;
    let pairs = |es: &[Entry]| {
        es.iter()
            .map(|e| (e.name.clone(), e.value.clone()))
            .collect::<Vec<_>>()
    };
    let mut want = pairs(before);
    match *edit {
        Edit::SetValue { index, value } => want[index].1 = value.to_owned(),
        Edit::Rename { index, name } => want[index].0 = name.to_owned(),
        Edit::Add { name, value } => want.push((name.to_owned(), value.to_owned())),
        Edit::Delete { index } => {
            want.remove(index);
        }
    }
    if pairs(&after) == want {
        Ok(())
    } else {
        Err(EditError::Inconsistent)
    }
}
