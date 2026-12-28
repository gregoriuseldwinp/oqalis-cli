//! `link`, `push`, `pull`, `status` and `history`.

use oqalis_crypto::{
    OpenError, PAYLOAD_SCHEMA_VERSION, SnapshotContext, VaultKey, file_fingerprint,
    open_snapshot_by_id, seal_snapshot,
};
use oqalis_document::{Document, EntryType};
use oqalis_protocol::{SnapshotEnvelopeWire, decode_b64url};
use uuid::Uuid;

use crate::Ctx;
use crate::error::CliError;
use crate::link::{self, Link, Linked, check_file_path};
use crate::prompt;
use crate::store::{EnvState, SyncState, vault_key_key, write_atomic};

/// How far `pull` walks back through parents to prove the new head descends
/// from what this device last saw.
const MAX_ANCESTRY_STEPS: usize = 50;

fn linked(ctx: &Ctx) -> Result<Linked, CliError> {
    let cwd = std::env::current_dir()?;
    let linked = link::find(&cwd)
        .map_err(|e| CliError::msg(e.to_string()))?
        .ok_or_else(|| CliError::msg("this directory is not linked; run `oqalis link`"))?;
    if linked.link.workspace_id != ctx.workspace()? {
        return Err(CliError::msg(
            "this directory is linked to another workspace than the one this device is signed in to",
        ));
    }
    Ok(linked)
}

fn vault_key(ctx: &Ctx, workspace_id: Uuid) -> Result<VaultKey, CliError> {
    let stored = ctx
        .store
        .get(&vault_key_key(ctx.api.base(), workspace_id))?
        .ok_or_else(|| CliError::msg("no vault key on this device; run `oqalis vault recover`"))?;
    let bytes: [u8; 32] = decode_b64url(&stored, "vault_key")
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            CliError::msg("the vault key in the keychain is damaged; run `oqalis vault recover`")
        })?;
    Ok(VaultKey::from_bytes(bytes))
}

fn open_error(id: Uuid, e: &OpenError) -> CliError {
    CliError::msg(format!(
        "snapshot {id} failed verification ({}); refusing to use it",
        e.code()
    ))
}

/// The environment's head, authenticated and validated.
struct Remote {
    snapshot_id: Uuid,
    revision: i64,
    parent_id: Option<Uuid>,
    document: Document,
}

fn open_remote(
    linked: &Linked,
    vault: &VaultKey,
    id: Uuid,
    revision: i64,
    envelope: SnapshotEnvelopeWire,
) -> Result<Remote, CliError> {
    let opened = open_snapshot_by_id(vault, &linked.location(), id, envelope)
        .map_err(|e| open_error(id, &e))?;
    let document = Document::from_plaintext(&opened.plaintext, opened.payload_schema_version)
        .map_err(|e| {
            CliError::msg(format!(
                "snapshot {id} is not a valid document ({})",
                e.code()
            ))
        })?;
    Ok(Remote {
        snapshot_id: id,
        revision,
        parent_id: opened.parent_id,
        document,
    })
}

/// Head revision (0 when empty) and the opened head snapshot, if any.
fn fetch_head(
    ctx: &Ctx,
    token: &str,
    linked: &Linked,
    vault: &VaultKey,
) -> Result<(i64, Option<Remote>), CliError> {
    let head = ctx.api.head(token, linked.link.environment_id)?;
    let remote = match head.snapshot {
        Some(s) => Some(open_remote(linked, vault, s.id, s.revision, s.envelope)?),
        None => None,
    };
    Ok((head.revision, remote))
}

enum Ancestry {
    Same,
    Descends,
    /// The head does not descend from what this device saw: a rollback, a fork,
    /// or history pruned past it.
    Unproven,
}

/// Walks authenticated parent links from the head back to `last`.
fn ancestry(
    ctx: &Ctx,
    token: &str,
    linked: &Linked,
    vault: &VaultKey,
    head: &Remote,
    last: &EnvState,
) -> Result<Ancestry, CliError> {
    if head.snapshot_id == last.snapshot_id {
        return Ok(Ancestry::Same);
    }
    if head.revision <= last.revision {
        return Ok(Ancestry::Unproven);
    }
    let mut next = head.parent_id;
    for _ in 0..MAX_ANCESTRY_STEPS {
        let Some(id) = next else {
            return Ok(Ancestry::Unproven);
        };
        if id == last.snapshot_id {
            return Ok(Ancestry::Descends);
        }
        let snap = match ctx.api.snapshot(token, linked.link.environment_id, id) {
            Ok(s) => s,
            Err(e) if e.status() == Some(404) => return Ok(Ancestry::Unproven),
            Err(e) => return Err(e.into()),
        };
        let opened = open_snapshot_by_id(vault, &linked.location(), id, snap.envelope)
            .map_err(|e| open_error(id, &e))?;
        next = opened.parent_id;
    }
    Ok(Ancestry::Unproven)
}

fn summary(doc: &Document) -> String {
    let secrets = doc
        .entries()
        .iter()
        .filter(|e| e.entry_type == EntryType::Secret)
        .count();
    let variables = doc.entries().len() - secrets;
    format!(
        "{} entries: {secrets} secret, {variables} variable",
        doc.entries().len()
    )
}

fn warn_duplicates(doc: &Document) {
    let dupes = doc.duplicate_names();
    if !dupes.is_empty() {
        eprintln!(
            "warning: duplicate names ({}); other tools disagree on which one wins. Keep one of each.",
            dupes.join(", ")
        );
    }
}

fn display_path(linked: &Linked) -> String {
    linked.link.file.clone()
}

// ------------------------------------------------------------------ link

pub fn link_dir(
    ctx: &Ctx,
    project: Option<String>,
    environment: Option<String>,
    file: String,
    create: bool,
) -> Result<(), CliError> {
    check_file_path(&file).map_err(CliError::msg)?;
    let token = ctx.token()?;
    let ws = ctx.workspace()?;

    let projects = ctx.api.projects(&token, ws)?;
    let project_name = match project {
        Some(p) => p,
        None => {
            let names: Vec<&str> = projects.iter().map(|p| p.name.as_str()).collect();
            if !names.is_empty() {
                eprintln!("Projects: {}", names.join(", "));
            }
            prompt::line("Project: ")?
        }
    };
    let project = match projects.into_iter().find(|p| p.name == project_name) {
        Some(p) => p,
        None if create
            || prompt::confirm(&format!(
                "Project `{project_name}` does not exist. Create it?"
            ))? =>
        {
            ctx.api.create_project(&token, ws, &project_name)?
        }
        None => return Err(CliError::msg("nothing linked")),
    };

    let environments = ctx.api.environments(&token, project.id)?;
    let env_name = match environment {
        Some(e) => e,
        None => {
            let names: Vec<&str> = environments.iter().map(|e| e.name.as_str()).collect();
            if !names.is_empty() {
                eprintln!("Environments: {}", names.join(", "));
            }
            prompt::line("Environment: ")?
        }
    };
    let environment = match environments.into_iter().find(|e| e.name == env_name) {
        Some(e) => e,
        None if create
            || prompt::confirm(&format!(
                "Environment `{env_name}` does not exist. Create it?"
            ))? =>
        {
            ctx.api.create_environment(&token, project.id, &env_name)?
        }
        None => return Err(CliError::msg("nothing linked")),
    };

    let dir = std::env::current_dir()?;
    let link = Link {
        workspace_id: ws,
        project_id: project.id,
        environment_id: environment.id,
        project: project.name,
        environment: environment.name,
        file: file.clone(),
    };
    let path = link::write(&dir, &link)?;
    eprintln!(
        "Linked {} to {}/{} ({file}).",
        path.display(),
        link.project,
        link.environment
    );
    warn_if_not_gitignored(&dir, &file);
    Ok(())
}

/// Best effort: if this is a git work tree and the dotenv file is not ignored,
/// say so loudly. Never fails the command.
fn warn_if_not_gitignored(dir: &std::path::Path, file: &str) {
    let status = std::process::Command::new("git")
        .args(["check-ignore", "-q", "--", file])
        .current_dir(dir)
        .stderr(std::process::Stdio::null())
        .status();
    // 0 = ignored, 1 = not ignored, 128 = not a git repository / git missing.
    if let Ok(s) = status
        && s.code() == Some(1)
    {
        eprintln!("warning: {file} is not in .gitignore; add it so secrets never reach git.");
    }
}

// ------------------------------------------------------------------ push

pub fn push(ctx: &Ctx, force: bool) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let vault = vault_key(ctx, linked.link.workspace_id)?;
    let path = linked.env_file();
    let source = std::fs::read(&path)
        .map_err(|e| CliError::msg(format!("cannot read {}: {e}", display_path(&linked))))?;

    let (head_revision, remote) = fetch_head(ctx, &token, &linked, &vault)?;
    let mut state = SyncState::load()?;
    let env_id = linked.link.environment_id;
    let last = state.environments.get(&env_id).cloned();

    if let Some(r) = &remote {
        let in_sync = last
            .as_ref()
            .is_some_and(|l| l.snapshot_id == r.snapshot_id);
        if !in_sync && !force {
            return Err(CliError::msg(format!(
                "the remote has changes this device has not pulled (revision {}); run `oqalis pull` first, or `--force` to overwrite them",
                r.revision
            )));
        }
    }

    let imported = Document::import(source, remote.as_ref().map(|r| &r.document))
        .map_err(|e| CliError::msg(format!("{}: {e}", display_path(&linked))))?;
    let doc = imported.document;
    if !imported.needs_confirmation.is_empty() {
        eprintln!(
            "note: {} were duplicated before; they are stored as secret. Check their type.",
            imported.needs_confirmation.join(", ")
        );
    }
    warn_duplicates(&doc);

    if let Some(r) = &remote
        && r.document.source() == doc.source()
    {
        record(
            &mut state,
            env_id,
            r.snapshot_id,
            r.revision,
            &vault,
            doc.source(),
        )?;
        eprintln!("Already up to date (revision {}).", r.revision);
        return Ok(());
    }

    let plaintext = doc
        .to_plaintext()
        .map_err(|e| CliError::msg(e.to_string()))?;
    let location = linked.location();
    let ctx_snapshot = SnapshotContext {
        workspace_id: location.workspace_id,
        project_id: location.project_id,
        environment_id: location.environment_id,
        snapshot_id: Uuid::new_v4(),
        parent_id: remote.as_ref().map(|r| r.snapshot_id),
    };
    let envelope = seal_snapshot(&vault, &ctx_snapshot, &plaintext)
        .map_err(|e| CliError::msg(e.to_string()))?;
    debug_assert_eq!(envelope.payload_schema_version, PAYLOAD_SCHEMA_VERSION);
    let wire = SnapshotEnvelopeWire::from(&envelope);

    let pushed = match ctx.api.push(
        &token,
        env_id,
        head_revision,
        &wire,
        &ctx_snapshot.snapshot_id.to_string(),
    ) {
        Ok(p) => p,
        Err(e) if matches!(e.code(), Some("stale_revision" | "unexpected_parent")) => {
            return Err(CliError::msg(
                "someone pushed to this environment meanwhile; run `oqalis pull`, then push again",
            ));
        }
        Err(e) if e.code() == Some("vault_not_initialized") => {
            return Err(CliError::msg(
                "this workspace has no vault yet; run `oqalis vault init`",
            ));
        }
        Err(e) if e.code() == Some("quota_exceeded") => {
            return Err(CliError::msg(
                "this environment reached its plan's snapshot limit; prune old history in the dashboard",
            ));
        }
        Err(e) => return Err(e.into()),
    };
    record(
        &mut state,
        env_id,
        pushed.snapshot.id,
        pushed.snapshot.revision,
        &vault,
        doc.source(),
    )?;
    eprintln!(
        "Pushed {} to {}/{} as revision {} ({}).{}",
        display_path(&linked),
        linked.link.project,
        linked.link.environment,
        pushed.snapshot.revision,
        summary(&doc),
        if pushed.replayed {
            " (already received)"
        } else {
            ""
        }
    );
    Ok(())
}

fn record(
    state: &mut SyncState,
    env_id: Uuid,
    snapshot_id: Uuid,
    revision: i64,
    vault: &VaultKey,
    contents: &[u8],
) -> Result<(), CliError> {
    state.environments.insert(
        env_id,
        EnvState {
            snapshot_id,
            revision,
            file_fingerprint: Some(file_fingerprint(vault, contents)),
        },
    );
    state.save()?;
    Ok(())
}

// ------------------------------------------------------------------ pull

pub fn pull(ctx: &Ctx, force: bool) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let vault = vault_key(ctx, linked.link.workspace_id)?;
    let (_, remote) = fetch_head(ctx, &token, &linked, &vault)?;
    let Some(remote) = remote else {
        eprintln!(
            "Nothing has been pushed to {}/{} yet.",
            linked.link.project, linked.link.environment
        );
        return Ok(());
    };

    let mut state = SyncState::load()?;
    let env_id = linked.link.environment_id;
    let last = state.environments.get(&env_id).cloned();
    if let Some(last) = &last
        && matches!(
            ancestry(ctx, &token, &linked, &vault, &remote, last)?,
            Ancestry::Unproven
        )
        && !force
    {
        return Err(CliError::msg(format!(
            "the server's head (revision {}) does not descend from revision {} that this device last saw. \
             History may have been pruned, or the server may be serving an old version. \
             Re-run with `--force` only if you expected this.",
            remote.revision, last.revision
        )));
    }

    let path = linked.env_file();
    match std::fs::read(&path) {
        Ok(local) if local == remote.document.source() => {}
        Ok(local) => {
            let unchanged = last
                .as_ref()
                .and_then(|l| l.file_fingerprint.as_deref())
                .is_some_and(|fp| fp == file_fingerprint(&vault, &local));
            if !unchanged && !force {
                return Err(CliError::msg(format!(
                    "{} has local changes that were never pushed; run `oqalis push` first, or `--force` to overwrite them",
                    display_path(&linked)
                )));
            }
            write_atomic(&path, remote.document.source())?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            write_atomic(&path, remote.document.source())?;
        }
        Err(e) => return Err(e.into()),
    }
    record(
        &mut state,
        env_id,
        remote.snapshot_id,
        remote.revision,
        &vault,
        remote.document.source(),
    )?;
    warn_duplicates(&remote.document);
    eprintln!(
        "Pulled revision {} of {}/{} into {} ({}).",
        remote.revision,
        linked.link.project,
        linked.link.environment,
        display_path(&linked),
        summary(&remote.document)
    );
    Ok(())
}

// ------------------------------------------------------------------ status / history

pub fn status(ctx: &Ctx) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let head = ctx.api.head(&token, linked.link.environment_id)?;
    let state = SyncState::load()?;
    let last = state.environments.get(&linked.link.environment_id);
    let vault = vault_key(ctx, linked.link.workspace_id).ok();

    println!(
        "linked:  {}/{}",
        linked.link.project, linked.link.environment
    );
    println!("file:    {}", linked.env_file().display());
    let remote_line = match (&head.snapshot, last) {
        (None, _) => "nothing pushed yet".to_owned(),
        (Some(h), Some(l)) if h.id == l.snapshot_id => format!("revision {} (in sync)", h.revision),
        (Some(h), Some(l)) => format!(
            "revision {} (this device last saw {}; run `oqalis pull`)",
            h.revision, l.revision
        ),
        (Some(h), None) => format!("revision {} (never synced on this device)", h.revision),
    };
    println!("remote:  {remote_line}");

    let local_line = match std::fs::read(linked.env_file()) {
        Err(_) => "missing".to_owned(),
        Ok(bytes) => {
            let parsed = oqalis_document::dotenv::parse(&bytes);
            let changed = match (&vault, last.and_then(|l| l.file_fingerprint.as_deref())) {
                (Some(v), Some(fp)) if file_fingerprint(v, &bytes) == fp => {
                    "unchanged since last sync"
                }
                (Some(_), Some(_)) => "modified since last sync (run `oqalis push`)",
                (None, _) => "unknown (no vault key on this device)",
                (_, None) => "not synced yet",
            };
            match parsed {
                Ok(entries) => {
                    let dupes = oqalis_document::dotenv::duplicate_names(&entries);
                    let mut line = format!("{changed}, {} entries", entries.len());
                    if !dupes.is_empty() {
                        line.push_str(&format!(", duplicate names: {}", dupes.join(", ")));
                    }
                    line
                }
                Err(e) => format!("{changed}; does not parse ({e})"),
            }
        }
    };
    println!("local:   {local_line}");
    Ok(())
}

pub fn history(ctx: &Ctx, limit: u32) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let me = ctx.api.me(&token)?;
    let rows = ctx.api.history(&token, linked.link.environment_id, limit)?;
    let state = SyncState::load()?;
    let synced = state
        .environments
        .get(&linked.link.environment_id)
        .map(|s| s.snapshot_id);
    if rows.is_empty() {
        println!("No snapshots yet.");
        return Ok(());
    }
    println!(
        "{:>4}  {:<8}  {:<20}  {:>8}  notes",
        "rev", "id", "created", "bytes"
    );
    for (i, r) in rows.iter().enumerate() {
        let mut notes = Vec::new();
        if i == 0 {
            notes.push("head");
        }
        if Some(r.id) == synced {
            notes.push("synced here");
        }
        notes.push(if r.actor_id == me.id {
            "by you"
        } else {
            "by another member"
        });
        println!(
            "{:>4}  {:<8}  {:<20}  {:>8}  {}",
            r.revision,
            &r.id.to_string()[..8],
            r.created_at
                .get(..19)
                .unwrap_or(&r.created_at)
                .replace('T', " "),
            r.ciphertext_len,
            notes.join(", ")
        );
    }
    Ok(())
}
