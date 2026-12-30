//! Write-only updates (`protocol/deposit-v1.md`): a few name/value pairs typed
//! into the dashboard, merged into the head document by a client that can
//! decrypt it.

use std::collections::HashSet;
use std::fmt;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::document::exact_object;
use crate::dotenv::is_valid_name;
use crate::strict_json::Strict;
use crate::{Document, Edit, EditError, EntryType};

const UPDATE_SCHEMA_VERSION: u64 = 1;
const MAX_ENTRIES: usize = 50;
const MAX_NAME_LEN: usize = 256;

#[derive(Clone, PartialEq, Eq)]
pub struct UpdateEntry {
    pub name: String,
    pub entry_type: EntryType,
    pub value: Zeroizing<String>,
}

impl fmt::Debug for UpdateEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Values may be secrets: never print them.
        f.debug_struct("UpdateEntry")
            .field("name", &self.name)
            .field("entry_type", &self.entry_type)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    #[error("the update is not valid JSON")]
    Malformed,
    #[error("the update does not match the update schema")]
    SchemaInvalid,
    /// Name-based edits are refused while the name is assigned more than once.
    #[error("`{0}` is assigned more than once in the current file")]
    DuplicateName(String),
    #[error(transparent)]
    Edit(#[from] EditError),
}

impl UpdateError {
    /// Stable code for messages and tests.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed_update",
            Self::SchemaInvalid => "update_schema_invalid",
            Self::DuplicateName(_) => "duplicate_name",
            Self::Edit(_) => "edit_failed",
        }
    }
}

/// Validates an opened update: exact key sets, 1 to 50 entries, unique dotenv
/// names, no NUL in values. Duplicate JSON keys are rejected.
pub fn parse_update(plaintext: &[u8]) -> Result<Vec<UpdateEntry>, UpdateError> {
    let Strict(root) = serde_json::from_slice(plaintext).map_err(|_| UpdateError::Malformed)?;
    shaped(&root).ok_or(UpdateError::SchemaInvalid)
}

fn shaped(root: &Value) -> Option<Vec<UpdateEntry>> {
    let root = exact_object(root, &["entries", "schema_version"])?;
    if root["schema_version"].as_u64()? != UPDATE_SCHEMA_VERSION {
        return None;
    }
    let list = root["entries"].as_array()?;
    if list.is_empty() || list.len() > MAX_ENTRIES {
        return None;
    }
    let mut names = HashSet::new();
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let item = exact_object(item, &["name", "type", "value"])?;
        let name = item["name"].as_str()?;
        if !is_valid_name(name) || name.len() > MAX_NAME_LEN || !names.insert(name) {
            return None;
        }
        let entry_type = match item["type"].as_str()? {
            "secret" => EntryType::Secret,
            "variable" => EntryType::Variable,
            _ => return None,
        };
        let value = item["value"].as_str()?;
        if value.contains('\0') {
            return None;
        }
        out.push(UpdateEntry {
            name: name.to_owned(),
            entry_type,
            value: Zeroizing::new(value.to_owned()),
        });
    }
    Some(out)
}

impl Document {
    /// Applies an update by name: the only entry with that name gets the new
    /// value (a lossless edit) and type; an unknown name is appended. Either
    /// the whole update applies or none of it.
    pub fn apply_update(&self, update: &[UpdateEntry]) -> Result<Document, UpdateError> {
        let mut doc = self.clone();
        for entry in update {
            let mut found = doc
                .entries()
                .iter()
                .enumerate()
                .filter(|(_, e)| e.name == entry.name)
                .map(|(i, _)| i);
            let index = match (found.next(), found.next()) {
                (Some(_), Some(_)) => return Err(UpdateError::DuplicateName(entry.name.clone())),
                (Some(index), None) => {
                    doc = doc.edit(&Edit::SetValue {
                        index,
                        value: &entry.value,
                    })?;
                    index
                }
                (None, _) => {
                    doc = doc.edit(&Edit::Add {
                        name: &entry.name,
                        value: &entry.value,
                    })?;
                    doc.entries().len() - 1
                }
            };
            doc.set_type(index, entry.entry_type);
        }
        Ok(doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(source: &str) -> Document {
        Document::import(source.as_bytes().to_vec(), None)
            .unwrap()
            .document
    }

    #[test]
    fn replaces_in_place_and_appends() {
        let before = doc("# db\nDB_URL='old'  # keep\nPORT=1\n");
        let update = parse_update(
            br#"{"entries":[{"name":"DB_URL","type":"secret","value":"new value"},{"name":"REGION","type":"variable","value":"ap-1"}],"schema_version":1}"#,
        )
        .unwrap();
        let after = before.apply_update(&update).unwrap();
        assert_eq!(
            std::str::from_utf8(after.source()).unwrap(),
            "# db\nDB_URL='new value'  # keep\nPORT=1\nREGION=ap-1\n"
        );
        assert_eq!(after.entries()[0].id, before.entries()[0].id);
        assert_eq!(after.entries()[2].entry_type, EntryType::Variable);
        assert_eq!(after.entries()[1].id, before.entries()[1].id);
        assert_eq!(after.entries()[1].value, "1");
    }

    #[test]
    fn refuses_a_duplicated_name_without_changing_anything() {
        let before = doc("A=1\nA=2\nB=3\n");
        let update = parse_update(
            br#"{"entries":[{"name":"B","type":"secret","value":"x"},{"name":"A","type":"secret","value":"y"}],"schema_version":1}"#,
        )
        .unwrap();
        assert_eq!(
            before.apply_update(&update).unwrap_err().code(),
            "duplicate_name"
        );
    }

    #[test]
    fn schema_is_exact() {
        let bad = [
            r#"{"entries":[],"schema_version":1}"#,
            r#"{"entries":[{"name":"A","type":"secret","value":"x"}],"schema_version":2}"#,
            r#"{"entries":[{"name":"A","type":"secret","value":"x"}]}"#,
            r#"{"entries":[{"name":"A","type":"secret","value":"x","id":1}],"schema_version":1}"#,
            r#"{"entries":[{"name":"1A","type":"secret","value":"x"}],"schema_version":1}"#,
            r#"{"entries":[{"name":"A","type":"public","value":"x"}],"schema_version":1}"#,
            r#"{"entries":[{"name":"A","type":"secret","value":"x\u0000"}],"schema_version":1}"#,
            r#"{"entries":[{"name":"A","type":"secret","value":"x"},{"name":"A","type":"secret","value":"y"}],"schema_version":1}"#,
        ];
        for b in bad {
            assert_eq!(
                parse_update(b.as_bytes()).unwrap_err(),
                UpdateError::SchemaInvalid,
                "{b}"
            );
        }
        assert_eq!(
            parse_update(br#"{"entries":[],"entries":[],"schema_version":1}"#).unwrap_err(),
            UpdateError::Malformed
        );
    }
}
