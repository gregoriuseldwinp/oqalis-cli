//! `list`, `get`, `diff`, `classify` and `restore`: working with the entries of
//! a snapshot. Secret values are printed only on explicit request.

use std::collections::HashMap;
use std::io::IsTerminal;

use oqalis_document::{Document, EntryType, suggest_type};

use crate::Ctx;
use crate::commands::keys::unlock;
use crate::commands::sync::{
    Seal, display_path, fetch_head, linked, local_is_replaceable, open_remote, push_document,
    record, summary, trusted_head, write_local,
};
use crate::error::CliError;
use crate::prompt;
use crate::store::SyncState;

/// Shown instead of a secret. Fixed, so it does not give away the length.
const MASK: &str = "********";

/// A value on one line: control characters are escaped, so a value can neither
/// break the layout nor send escape sequences to the terminal.
fn shown(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

// ------------------------------------------------------------------ list / get

pub fn list(ctx: &Ctx, reveal: bool, only: Option<EntryType>) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let access = unlock(ctx, &token, &linked)?;
    let remote = trusted_head(ctx, &token, &linked, &access)?;

    let entries: Vec<_> = remote
        .document
        .entries()
        .iter()
        .filter(|e| only.is_none_or(|t| e.entry_type == t))
        .collect();
    if entries.is_empty() {
        eprintln!("No entries.");
        return Ok(());
    }
    let width = entries
        .iter()
        .map(|e| e.name.len())
        .max()
        .unwrap_or(0)
        .max(4);
    // An assistant gets names and types. A value of type `variable` is not
    // masked for a person, but who classifies entries is anyone who can
    // write the snapshot, so for an assistant no value is shown at all.
    if ctx.for_assistant {
        println!("{:<width$}  type", "name");
        for e in entries {
            println!("{:<width$}  {}", e.name, e.entry_type.as_str());
        }
        return Ok(());
    }
    println!("{:<width$}  {:<8}  value", "name", "type");
    for e in entries {
        let value = if reveal || e.entry_type == EntryType::Variable {
            shown(&e.value)
        } else {
            MASK.to_owned()
        };
        println!("{:<width$}  {:<8}  {value}", e.name, e.entry_type.as_str());
    }
    Ok(())
}

/// Index of the only entry called `name`. Name-based access is refused while
/// the name is duplicated, because tools disagree on which assignment wins.
fn index_of(doc: &Document, name: &str) -> Result<usize, CliError> {
    let mut found = doc
        .entries()
        .iter()
        .enumerate()
        .filter(|(_, e)| e.name == name)
        .map(|(i, _)| i);
    match (found.next(), found.next()) {
        (Some(i), None) => Ok(i),
        (None, _) => Err(CliError::msg(format!("no entry named `{name}`"))),
        (Some(_), Some(_)) => Err(CliError::msg(format!(
            "`{name}` is assigned more than once; keep one of them and push first"
        ))),
    }
}

pub fn get(ctx: &Ctx, name: &str) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let access = unlock(ctx, &token, &linked)?;
    let remote = trusted_head(ctx, &token, &linked, &access)?;
    let entry = &remote.document.entries()[index_of(&remote.document, name)?];
    println!("{}", entry.value);
    Ok(())
}

// ------------------------------------------------------------------ diff

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    /// Only in the local file.
    Added,
    /// Only in the snapshot.
    Removed,
    /// In both, with different values.
    Changed,
}

impl Change {
    fn sign(self) -> char {
        match self {
            Self::Added => '+',
            Self::Removed => '-',
            Self::Changed => '~',
        }
    }
}

/// Differences by name: the snapshot's names in its order, then names only the
/// local file has. A duplicated name is compared as its whole list of values.
fn changes<'a>(
    remote: &[(&'a str, &'a str)],
    local: &[(&'a str, &'a str)],
) -> Vec<(&'a str, Change)> {
    let group = |pairs: &[(&'a str, &'a str)]| {
        let mut order = Vec::new();
        let mut values: HashMap<&str, Vec<&str>> = HashMap::new();
        for &(name, value) in pairs {
            let list = values.entry(name).or_default();
            if list.is_empty() {
                order.push(name);
            }
            list.push(value);
        }
        (order, values)
    };
    let (remote_order, remote_values) = group(remote);
    let (local_order, local_values) = group(local);

    let mut out = Vec::new();
    for name in remote_order {
        match local_values.get(name) {
            None => out.push((name, Change::Removed)),
            Some(v) if *v != remote_values[name] => out.push((name, Change::Changed)),
            Some(_) => {}
        }
    }
    for name in local_order {
        if !remote_values.contains_key(name) {
            out.push((name, Change::Added));
        }
    }
    out
}

fn pairs(doc: &Document) -> Vec<(&str, &str)> {
    doc.entries()
        .iter()
        .map(|e| (e.name.as_str(), e.value.as_str()))
        .collect()
}

pub fn diff(ctx: &Ctx, reveal: bool) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let access = unlock(ctx, &token, &linked)?;
    let source = std::fs::read(linked.env_file())
        .map_err(|e| CliError::msg(format!("cannot read {}: {e}", display_path(&linked))))?;
    let local = Document::import(source, None)
        .map_err(|e| CliError::msg(format!("{}: {e}", display_path(&linked))))?
        .document;
    let (_, remote) = fetch_head(ctx, &token, &linked, &access)?;

    let local_ref = pairs(&local);
    let remote_ref = remote
        .as_ref()
        .map(|r| pairs(&r.document))
        .unwrap_or_default();
    let found = changes(&remote_ref, &local_ref);

    match &remote {
        Some(r) => eprintln!(
            "{} compared with revision {} of {}/{}:",
            display_path(&linked),
            r.revision,
            linked.link.project,
            linked.link.environment
        ),
        None => eprintln!("Nothing has been pushed yet; every entry is new:"),
    }
    if found.is_empty() {
        let same_bytes = remote
            .as_ref()
            .is_some_and(|r| r.document.source() == local.source());
        eprintln!(
            "{}",
            if same_bytes {
                "No differences."
            } else {
                "Same entries; only comments, order or formatting differ."
            }
        );
        return Ok(());
    }
    let values = |pairs: &[(&str, &str)], name: &str| -> Vec<String> {
        pairs
            .iter()
            .filter(|(n, _)| *n == name)
            .map(|(_, v)| shown(v))
            .collect()
    };
    for (name, change) in found {
        println!("{} {name}", change.sign());
        if reveal {
            for v in values(&remote_ref, name) {
                println!("    - {v}");
            }
            for v in values(&local_ref, name) {
                println!("    + {v}");
            }
        }
    }
    if !reveal {
        eprintln!("(+ only local, - only remote, ~ value differs; `--reveal` shows the values)");
    }
    Ok(())
}

// ------------------------------------------------------------------ classify

/// Sets types by name on a copy of `doc`. Returns the new document and how many
/// entries actually changed.
fn apply_types(
    doc: &Document,
    secret: &[String],
    variable: &[String],
) -> Result<(Document, usize), CliError> {
    if let Some(both) = secret.iter().find(|n| variable.contains(n)) {
        return Err(CliError::msg(format!(
            "`{both}` cannot be both secret and variable"
        )));
    }
    let mut out = doc.clone();
    let mut changed = 0;
    let wanted = secret
        .iter()
        .map(|n| (n, EntryType::Secret))
        .chain(variable.iter().map(|n| (n, EntryType::Variable)));
    for (name, entry_type) in wanted {
        let index = index_of(doc, name)?;
        if out.entries()[index].entry_type != entry_type {
            out.set_type(index, entry_type);
            changed += 1;
        }
    }
    Ok((out, changed))
}

/// Asks about every entry. Enter keeps the current type.
fn ask_types(doc: &Document) -> Result<(Vec<String>, Vec<String>), CliError> {
    eprintln!(
        "secret = masked in output, variable = shown. Both are encrypted the same way.\n\
         For each entry: s = secret, v = variable, Enter = keep."
    );
    let (mut secret, mut variable) = (Vec::new(), Vec::new());
    for e in doc.entries() {
        let suggested = suggest_type(&e.name);
        let hint = if suggested == e.entry_type {
            String::new()
        } else {
            format!(", suggested: {}", suggested.as_str())
        };
        loop {
            let answer = prompt::line(&format!("{} [{}{hint}]: ", e.name, e.entry_type.as_str()))?;
            match answer.to_ascii_lowercase().as_str() {
                "" => {}
                "s" | "secret" => secret.push(e.name.clone()),
                "v" | "variable" => variable.push(e.name.clone()),
                _ => {
                    eprintln!("Type s, v or just Enter.");
                    continue;
                }
            }
            break;
        }
    }
    Ok((secret, variable))
}

pub fn classify(ctx: &Ctx, secret: &[String], variable: &[String]) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let mut access = unlock(ctx, &token, &linked)?;
    let (head_revision, remote) = fetch_head(ctx, &token, &linked, &access)?;
    let remote = remote
        .ok_or_else(|| CliError::msg("nothing has been pushed yet; run `oqalis push` first"))?;

    let asked;
    let (secret, variable) = if !secret.is_empty() || !variable.is_empty() {
        (secret, variable)
    } else if std::io::stdin().is_terminal() {
        // Name-based edits need unique names; say so before asking anything.
        if let Some(dupe) = remote.document.duplicate_names().first() {
            return Err(CliError::msg(format!(
                "`{dupe}` is assigned more than once; keep one of them and push first"
            )));
        }
        asked = ask_types(&remote.document)?;
        (asked.0.as_slice(), asked.1.as_slice())
    } else {
        let entries = remote.document.entries();
        let width = entries.iter().map(|e| e.name.len()).max().unwrap_or(0);
        for e in entries {
            println!(
                "{:<width$}  {:<8}  suggested: {}",
                e.name,
                e.entry_type.as_str(),
                suggest_type(&e.name).as_str()
            );
        }
        return Ok(());
    };

    let (doc, changed) = apply_types(&remote.document, secret, variable)?;
    if changed == 0 {
        eprintln!("Nothing to change.");
        return Ok(());
    }

    let mut state = SyncState::load()?;
    let env_id = linked.link.environment_id;
    let in_sync = state
        .environments
        .get(&env_id)
        .is_some_and(|l| l.snapshot_id == remote.snapshot_id);
    if !in_sync {
        return Err(CliError::msg(format!(
            "the remote has changes this device has not pulled (revision {}); run `oqalis pull` first",
            remote.revision
        )));
    }

    let pushed = push_document(
        ctx,
        &token,
        &linked,
        &mut access,
        head_revision,
        Some(remote.snapshot_id),
        &doc,
    )?;
    // The file's bytes did not change, so its fingerprint stays that of the head.
    record(
        &mut state,
        env_id,
        pushed.snapshot.id,
        pushed.snapshot.revision,
        &Seal::of(&pushed.snapshot.envelope),
        &access.me.vault,
        doc.source(),
    )?;
    eprintln!(
        "Reclassified {changed} {} as revision {} ({}).",
        if changed == 1 { "entry" } else { "entries" },
        pushed.snapshot.revision,
        summary(&doc)
    );
    Ok(())
}

// ------------------------------------------------------------------ restore

pub fn restore(ctx: &Ctx, revision: i64, force: bool) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let mut access = unlock(ctx, &token, &linked)?;
    let env_id = linked.link.environment_id;
    let (head_revision, head) = fetch_head(ctx, &token, &linked, &access)?;
    let head = head.ok_or_else(|| CliError::msg("nothing has been pushed yet"))?;
    if revision == head.revision {
        eprintln!("Revision {revision} is already the latest.");
        return Ok(());
    }

    let mut state = SyncState::load()?;
    let last = state.environments.get(&env_id).cloned();
    if !force
        && !last
            .as_ref()
            .is_some_and(|l| l.snapshot_id == head.snapshot_id)
    {
        return Err(CliError::msg(format!(
            "the remote has changes this device has not pulled (revision {}); run `oqalis pull` first, or `--force`",
            head.revision
        )));
    }

    let meta = ctx
        .api
        .snapshot_at_revision(&token, env_id, revision)?
        .ok_or_else(|| {
            CliError::msg(format!(
                "there is no revision {revision}; see `oqalis history` (old revisions may have been pruned)"
            ))
        })?;
    let snapshot = ctx.api.snapshot(&token, env_id, meta.id)?;
    let old = open_remote(&linked, &access, meta.id, revision, snapshot.envelope)?;
    if old.document == head.document {
        eprintln!("Revision {revision} is identical to the latest; nothing to restore.");
        return Ok(());
    }

    let path = linked.env_file();
    if !force
        && !local_is_replaceable(
            &path,
            &access.me.vault,
            last.as_ref(),
            old.document.source(),
        )?
    {
        return Err(CliError::msg(format!(
            "{} has local changes that were never pushed; run `oqalis push` first, or `--force` to overwrite them",
            display_path(&linked)
        )));
    }

    // A restore is a new snapshot on top of the head: history is never rewritten.
    let pushed = push_document(
        ctx,
        &token,
        &linked,
        &mut access,
        head_revision,
        Some(head.snapshot_id),
        &old.document,
    )?;
    write_local(&path, old.document.source())?;
    record(
        &mut state,
        env_id,
        pushed.snapshot.id,
        pushed.snapshot.revision,
        &Seal::of(&pushed.snapshot.envelope),
        &access.me.vault,
        old.document.source(),
    )?;
    eprintln!(
        "Restored revision {revision} of {}/{} as revision {} into {} ({}).",
        linked.link.project,
        linked.link.environment,
        pushed.snapshot.revision,
        display_path(&linked),
        summary(&old.document)
    );
    Ok(())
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
    fn control_characters_never_reach_the_terminal() {
        assert_eq!(shown("plain héllo"), "plain héllo");
        assert_eq!(shown("a\nb\tc"), "a\\nb\\tc");
        assert_eq!(shown("\u{1b}[2Jx"), "\\u{1b}[2Jx");
    }

    #[test]
    fn changes_are_reported_by_name() {
        let remote = [("A", "1"), ("B", "2"), ("C", "3")];
        let local = [("C", "3"), ("B", "two"), ("D", "4")];
        assert_eq!(
            changes(&remote, &local),
            [
                ("A", Change::Removed),
                ("B", Change::Changed),
                ("D", Change::Added)
            ]
        );
        assert!(changes(&remote, &remote).is_empty());
        assert_eq!(
            changes(&[], &local).len(),
            3,
            "everything is new without a remote"
        );
    }

    #[test]
    fn duplicated_names_compare_as_a_list() {
        let remote = [("A", "1"), ("A", "2")];
        assert!(changes(&remote, &[("A", "1"), ("A", "2")]).is_empty());
        assert_eq!(
            changes(&remote, &[("A", "2"), ("A", "1")]),
            [("A", Change::Changed)]
        );
        assert_eq!(changes(&remote, &[("A", "1")]), [("A", Change::Changed)]);
    }

    #[test]
    fn types_are_set_by_unique_name_only() {
        let d = doc("PORT=8080\nAPI_KEY=k\nDUP=1\nDUP=2\n");
        let s = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();

        let (out, changed) = apply_types(&d, &[], &s(&["PORT"])).unwrap();
        assert_eq!(changed, 1);
        assert_eq!(out.entries()[0].entry_type, EntryType::Variable);
        assert_eq!(out.entries()[1].entry_type, EntryType::Secret);
        assert_eq!(out.source(), d.source(), "the file itself does not change");
        assert_eq!(out.entries()[0].id, d.entries()[0].id);

        // Already secret: nothing to push.
        assert_eq!(apply_types(&d, &s(&["API_KEY"]), &[]).unwrap().1, 0);
        assert!(apply_types(&d, &[], &s(&["MISSING"])).is_err());
        assert!(apply_types(&d, &[], &s(&["DUP"])).is_err());
        assert!(apply_types(&d, &s(&["PORT"]), &s(&["PORT"])).is_err());
    }
}
