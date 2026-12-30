//! Payload document v1 (`protocol/payload-document-v1.md`): the plaintext that is
//! encrypted into a snapshot. Core never sees it.

use std::collections::HashMap;
use std::fmt;

use oqalis_protocol::{
    MAX_APPLIED_UPDATES, MAX_PLAINTEXT_LEN, UPDATE_CLOCK_SKEW_SECS, UPDATE_TTL_SECS, decode_b64url,
    encode_b64url,
};
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::classify::EntryType;
use crate::dotenv::{self, ParseError};
use crate::edit::{self, Edit, EditError};
use crate::strict_json::Strict;

/// The inner `schema_version` this crate writes. Version 1, which has no
/// `applied_updates`, is still read.
pub const SCHEMA_VERSION: u32 = 2;

/// An update from the dashboard that was merged into, or discarded from,
/// this document's history, and when (Unix seconds). A client refuses an
/// update whose id is listed, so the server cannot have one merged twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedUpdate {
    pub id: Uuid,
    pub at: i64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct DocumentEntry {
    /// Stable across edits; unique within the document.
    pub id: Uuid,
    pub name: String,
    pub entry_type: EntryType,
    pub value: String,
    pub source_span: (usize, usize),
}

impl fmt::Debug for DocumentEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Values may be secrets: never print them.
        f.debug_struct("DocumentEntry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("entry_type", &self.entry_type)
            .finish_non_exhaustive()
    }
}

/// A validated document: the exact source bytes plus typed entries that are
/// guaranteed to match parsing those bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Document {
    source: Zeroizing<Vec<u8>>,
    entries: Vec<DocumentEntry>,
    /// Sorted by id, without repeats.
    applied_updates: Vec<AppliedUpdate>,
}

impl fmt::Debug for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Document")
            .field("source_len", &self.source.len())
            .field("entries", &self.entries)
            .field("applied_updates", &self.applied_updates.len())
            .finish()
    }
}

/// Validation failures after decryption, in the order the spec checks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DocumentError {
    #[error("the document is not valid JSON")]
    Malformed,
    #[error("the document does not match payload schema v1")]
    SchemaInvalid,
    #[error("inner schema_version does not match the envelope")]
    SchemaVersionMismatch,
    #[error("source_b64url is not canonical base64url")]
    InvalidSourceEncoding,
    #[error("two entries share an id")]
    DuplicateEntryId,
    #[error("entries do not match the source")]
    InconsistentEntries,
}

impl DocumentError {
    /// Stable code, as used in the protocol vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed_document",
            Self::SchemaInvalid => "schema_invalid",
            Self::SchemaVersionMismatch => "schema_version_mismatch",
            Self::InvalidSourceEncoding => "invalid_source_encoding",
            Self::DuplicateEntryId => "duplicate_entry_id",
            Self::InconsistentEntries => "inconsistent_entries",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the serialized document exceeds {MAX_PLAINTEXT_LEN} bytes")]
pub struct DocumentTooLarge;

/// Result of importing a file over an optional previous version.
#[derive(Debug)]
pub struct Imported {
    pub document: Document,
    /// Names whose identity could not be carried over automatically because the
    /// name is not unique in the old or the new file. The user must confirm them.
    pub needs_confirmation: Vec<String>,
}

impl Document {
    /// The exact file bytes; an unmodified export writes these.
    pub fn source(&self) -> &[u8] {
        &self.source
    }

    pub fn entries(&self) -> &[DocumentEntry] {
        &self.entries
    }

    /// Updates already merged or discarded, sorted by id.
    pub fn applied_updates(&self) -> &[AppliedUpdate] {
        &self.applied_updates
    }

    pub fn has_applied(&self, update_id: Uuid) -> bool {
        self.applied_updates
            .binary_search_by_key(&update_id, |a| a.id)
            .is_ok()
    }

    /// Drops entries older than updates stay valid. One dated further ahead
    /// than clocks may differ is not a real merge time and goes too, so a
    /// writer cannot park entries that never expire. Done before every write.
    pub fn prune_applied(&mut self, now: i64) {
        self.applied_updates.retain(|a| {
            now.saturating_sub(a.at) <= UPDATE_TTL_SECS
                && a.at <= now.saturating_add(UPDATE_CLOCK_SKEW_SECS)
        });
    }

    /// Records updates as applied at `now` and drops entries older than
    /// updates stay valid: an update that old is refused for its age anyway.
    /// The oldest go first if the list would still be too long.
    pub fn record_applied(&mut self, update_ids: &[Uuid], now: i64) {
        self.prune_applied(now);
        for id in update_ids {
            if let Err(position) = self.applied_updates.binary_search_by_key(id, |a| a.id) {
                self.applied_updates
                    .insert(position, AppliedUpdate { id: *id, at: now });
            }
        }
        while self.applied_updates.len() > MAX_APPLIED_UPDATES {
            let oldest = self
                .applied_updates
                .iter()
                .enumerate()
                .min_by_key(|(_, a)| a.at)
                .map(|(i, _)| i)
                .expect("the list is not empty");
            self.applied_updates.remove(oldest);
        }
    }

    /// Names that occur more than once in the file.
    pub fn duplicate_names(&self) -> Vec<&str> {
        let mut counts: HashMap<&str, usize> = HashMap::new();
        let mut out = Vec::new();
        for e in &self.entries {
            let c = counts.entry(e.name.as_str()).or_default();
            *c += 1;
            if *c == 2 {
                out.push(e.name.as_str());
            }
        }
        out
    }

    /// Imports a dotenv file. An entry keeps its `id` and `type` from `previous`
    /// when its name is unique in both files; every other entry gets a new id and
    /// defaults to `secret`.
    pub fn import(source: Vec<u8>, previous: Option<&Document>) -> Result<Imported, ParseError> {
        let source = Zeroizing::new(source);
        let parsed = dotenv::parse(&source)?;

        let unique = |names: &mut dyn Iterator<Item = &str>| {
            let mut counts: HashMap<String, usize> = HashMap::new();
            for n in names {
                *counts.entry(n.to_owned()).or_default() += 1;
            }
            counts
        };
        let new_counts = unique(&mut parsed.iter().map(|e| e.name.as_str()));
        let old_counts = previous
            .map(|p| unique(&mut p.entries.iter().map(|e| e.name.as_str())))
            .unwrap_or_default();

        let mut needs_confirmation = Vec::new();
        let entries = parsed
            .into_iter()
            .map(|e| {
                let carried = previous.and_then(|p| {
                    let unique_both =
                        new_counts.get(&e.name) == Some(&1) && old_counts.get(&e.name) == Some(&1);
                    if unique_both {
                        p.entries.iter().find(|o| o.name == e.name)
                    } else {
                        None
                    }
                });
                if carried.is_none()
                    && old_counts.contains_key(&e.name)
                    && !needs_confirmation.contains(&e.name)
                {
                    needs_confirmation.push(e.name.clone());
                }
                DocumentEntry {
                    id: carried.map(|o| o.id).unwrap_or_else(Uuid::now_v7),
                    entry_type: carried.map(|o| o.entry_type).unwrap_or(EntryType::Secret),
                    name: e.name,
                    value: e.value,
                    source_span: e.source_span,
                }
            })
            .collect();
        Ok(Imported {
            document: Document {
                source,
                entries,
                // The file is new; what was merged before stays merged.
                applied_updates: previous
                    .map(|p| p.applied_updates.clone())
                    .unwrap_or_default(),
            },
            needs_confirmation,
        })
    }

    /// Changes one entry's classification. The source does not change, but the
    /// result is still a new snapshot.
    pub fn set_type(&mut self, index: usize, entry_type: EntryType) -> Option<()> {
        self.entries.get_mut(index)?.entry_type = entry_type;
        Some(())
    }

    /// Applies a lossless edit and returns the new document. Ids and types follow
    /// their entries; an added entry gets a new id and defaults to `secret`.
    pub fn edit(&self, edit: &Edit<'_>) -> Result<Document, EditError> {
        let source = Zeroizing::new(edit::apply(&self.source, edit)?);
        let parsed = dotenv::parse(&source).map_err(|_| EditError::Inconsistent)?;
        let mut kept: Vec<(Uuid, EntryType)> =
            self.entries.iter().map(|e| (e.id, e.entry_type)).collect();
        match *edit {
            Edit::Add { .. } => kept.push((Uuid::now_v7(), EntryType::Secret)),
            Edit::Delete { index } => {
                kept.remove(index);
            }
            Edit::SetValue { .. } | Edit::Rename { .. } => {}
        }
        if kept.len() != parsed.len() {
            return Err(EditError::Inconsistent);
        }
        let entries = parsed
            .into_iter()
            .zip(kept)
            .map(|(e, (id, entry_type))| DocumentEntry {
                id,
                entry_type,
                name: e.name,
                value: e.value,
                source_span: e.source_span,
            })
            .collect();
        Ok(Document {
            source,
            entries,
            applied_updates: self.applied_updates.clone(),
        })
    }

    /// RFC 8785 canonical JSON (sorted keys, no whitespace, minimal escaping).
    /// Struct fields below are declared in sorted order, and every value is a
    /// string, a non-negative integer or an array, for which serde_json's output
    /// is canonical.
    pub fn to_plaintext(&self) -> Result<Zeroizing<Vec<u8>>, DocumentTooLarge> {
        #[derive(Serialize)]
        struct Root<'a> {
            applied_updates: Vec<Applied>,
            document: Inner<'a>,
            schema_version: u32,
        }
        #[derive(Serialize)]
        struct Applied {
            at: i64,
            id: String,
        }
        #[derive(Serialize)]
        struct Inner<'a> {
            entries: Vec<Entry<'a>>,
            format: &'static str,
            source_b64url: &'a str,
        }
        #[derive(Serialize)]
        struct Entry<'a> {
            id: String,
            name: &'a str,
            source_span: [usize; 2],
            #[serde(rename = "type")]
            entry_type: &'static str,
            value: &'a str,
        }

        let source_b64url = Zeroizing::new(encode_b64url(&self.source));
        let root = Root {
            applied_updates: self
                .applied_updates
                .iter()
                .map(|a| Applied {
                    at: a.at,
                    id: a.id.hyphenated().to_string(),
                })
                .collect(),
            document: Inner {
                entries: self
                    .entries
                    .iter()
                    .map(|e| Entry {
                        id: e.id.hyphenated().to_string(),
                        name: &e.name,
                        source_span: [e.source_span.0, e.source_span.1],
                        entry_type: e.entry_type.as_str(),
                        value: &e.value,
                    })
                    .collect(),
                format: "dotenv",
                source_b64url: &source_b64url,
            },
            schema_version: SCHEMA_VERSION,
        };
        let out = Zeroizing::new(serde_json::to_vec(&root).map_err(|_| DocumentTooLarge)?);
        if out.len() > MAX_PLAINTEXT_LEN {
            return Err(DocumentTooLarge);
        }
        Ok(out)
    }

    /// Validates decrypted plaintext in the order the spec requires. Any failure
    /// means the snapshot must not be shown, exported or edited.
    pub fn from_plaintext(
        plaintext: &[u8],
        outer_schema_version: u32,
    ) -> Result<Self, DocumentError> {
        let Strict(root) =
            serde_json::from_slice(plaintext).map_err(|_| DocumentError::Malformed)?;
        let shaped = check_schema(&root).ok_or(DocumentError::SchemaInvalid)?;
        if shaped.schema_version != u64::from(outer_schema_version) {
            return Err(DocumentError::SchemaVersionMismatch);
        }
        let source = Zeroizing::new(
            decode_b64url(shaped.source_b64url, "source_b64url")
                .map_err(|_| DocumentError::InvalidSourceEncoding)?,
        );
        let mut ids = std::collections::HashSet::new();
        if !shaped.entries.iter().all(|e| ids.insert(e.id)) {
            return Err(DocumentError::DuplicateEntryId);
        }
        let parsed = dotenv::parse(&source).map_err(|_| DocumentError::InconsistentEntries)?;
        let consistent = parsed.len() == shaped.entries.len()
            && parsed.iter().zip(&shaped.entries).all(|(p, e)| {
                p.name == e.name && p.value == e.value && p.source_span == e.source_span
            });
        if !consistent {
            return Err(DocumentError::InconsistentEntries);
        }
        Ok(Document {
            source,
            applied_updates: shaped.applied_updates,
            entries: shaped
                .entries
                .into_iter()
                .map(|e| DocumentEntry {
                    id: e.id,
                    name: e.name.to_owned(),
                    entry_type: e.entry_type,
                    value: e.value.to_owned(),
                    source_span: e.source_span,
                })
                .collect(),
        })
    }
}

struct Shaped<'a> {
    schema_version: u64,
    applied_updates: Vec<AppliedUpdate>,
    source_b64url: &'a str,
    entries: Vec<ShapedEntry<'a>>,
}

struct ShapedEntry<'a> {
    id: Uuid,
    name: &'a str,
    entry_type: EntryType,
    value: &'a str,
    source_span: (usize, usize),
}

/// `payload-schema-v1.json`, checked by hand: exact key sets (no unknown or
/// missing fields), constant values, patterns and integer types.
fn check_schema(root: &Value) -> Option<Shaped<'_>> {
    // Version 1 has no `applied_updates`; version 2 always has it.
    let (root, applied_updates) = match root.get("schema_version")?.as_u64()? {
        1 => (
            exact_object(root, &["document", "schema_version"])?,
            Vec::new(),
        ),
        2 => {
            let root = exact_object(root, &["applied_updates", "document", "schema_version"])?;
            let listed = root["applied_updates"].as_array()?;
            if listed.len() > MAX_APPLIED_UPDATES {
                return None;
            }
            let applied = listed
                .iter()
                .map(|v| {
                    let a = exact_object(v, &["at", "id"])?;
                    let id = a["id"].as_str()?;
                    let parsed = Uuid::parse_str(id).ok()?;
                    // Lowercase hyphenated only, as everywhere else.
                    (parsed.hyphenated().to_string() == id).then_some(AppliedUpdate {
                        id: parsed,
                        at: i64::try_from(a["at"].as_u64()?).ok()?,
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            if !applied.windows(2).all(|w| w[0].id < w[1].id) {
                return None;
            }
            (root, applied)
        }
        _ => return None,
    };
    let schema_version = root["schema_version"].as_u64()?;
    let doc = exact_object(&root["document"], &["entries", "format", "source_b64url"])?;
    if doc["format"].as_str()? != "dotenv" {
        return None;
    }
    let source_b64url = doc["source_b64url"].as_str()?;
    if !source_b64url
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let entries = doc["entries"]
        .as_array()?
        .iter()
        .map(check_entry)
        .collect::<Option<Vec<_>>>()?;
    Some(Shaped {
        schema_version,
        applied_updates,
        source_b64url,
        entries,
    })
}

fn check_entry(v: &Value) -> Option<ShapedEntry<'_>> {
    let e = exact_object(v, &["id", "name", "source_span", "type", "value"])?;
    let id = e["id"].as_str()?;
    if !is_lowercase_uuid(id) {
        return None;
    }
    let name = e["name"].as_str()?;
    // Same rule as the schema: `^[A-Za-z_][A-Za-z0-9_]*$`, at most 256 bytes.
    if !dotenv::is_valid_name(name) {
        return None;
    }
    let entry_type = match e["type"].as_str()? {
        "secret" => EntryType::Secret,
        "variable" => EntryType::Variable,
        _ => return None,
    };
    let value = e["value"].as_str()?;
    let span = e["source_span"].as_array()?;
    if span.len() != 2 {
        return None;
    }
    let start = usize::try_from(span[0].as_u64()?).ok()?;
    let end = usize::try_from(span[1].as_u64()?).ok()?;
    Some(ShapedEntry {
        id: Uuid::parse_str(id).ok()?,
        name,
        entry_type,
        value,
        source_span: (start, end),
    })
}

pub(crate) fn exact_object<'a>(
    v: &'a Value,
    keys: &[&str],
) -> Option<&'a serde_json::Map<String, Value>> {
    let obj = v.as_object()?;
    (obj.len() == keys.len() && keys.iter().all(|k| obj.contains_key(*k))).then_some(obj)
}

/// `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`
fn is_lowercase_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}
