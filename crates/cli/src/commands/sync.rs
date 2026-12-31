//! `link`, `push`, `pull`, `status` and `history`.

use std::path::Path;

use oqalis_crypto::{
    OpenError, PAYLOAD_SCHEMA_VERSION, SnapshotContext, VaultKey, file_fingerprint,
    open_snapshot_by_id, seal_snapshot,
};
use oqalis_document::{Document, EntryType, suggest_type};
use oqalis_protocol::SnapshotEnvelopeWire;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::Ctx;
use crate::api::Pushed;
use crate::commands::keys::{self, Access, Reseal, notice_waiting, unlock};
use crate::commands::updates;
use crate::error::CliError;
use crate::link::{self, Link, Linked, check_file_path};
use crate::prompt;
use crate::store::{EnvState, SyncState, write_atomic};

/// How far `pull` walks back through parents to prove the new head descends
/// from what this device last saw.
const MAX_ANCESTRY_STEPS: usize = 50;

pub(super) fn linked(ctx: &Ctx) -> Result<Linked, CliError> {
    let cwd = std::env::current_dir()?;
    let linked = link::find(&cwd)
        .map_err(|e| CliError::msg(e.to_string()))?
        .ok_or_else(|| CliError::msg("this directory is not linked; run `oqalis link`"))?;
    link::refuse_symlinks(&linked.dir, &linked.link.file).map_err(CliError::msg)?;
    // An access token from the environment is bound to its workspace by the
    // server, which answers "not found" for any other.
    if ctx.env.token.is_none() && linked.link.workspace_id != ctx.workspace()? {
        return Err(CliError::msg(
            "this directory is linked to another workspace than the one this device is signed in to",
        ));
    }
    Ok(linked)
}

fn open_error(id: Uuid, e: &OpenError) -> CliError {
    CliError::msg(format!(
        "snapshot {id} failed verification ({}); refusing to use it",
        e.code()
    ))
}

/// What this device remembers about how a snapshot was sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Seal {
    pub key_version: i32,
    /// SHA-256 of the ciphertext as sent, hex.
    pub digest: String,
}

impl Seal {
    pub fn of(envelope: &SnapshotEnvelopeWire) -> Self {
        Self {
            key_version: envelope.env_key_version,
            digest: hex::encode(Sha256::digest(envelope.ciphertext_and_tag.as_bytes())),
        }
    }
}

/// The environment's head, authenticated and validated.
pub(super) struct Remote {
    pub snapshot_id: Uuid,
    pub revision: i64,
    pub parent_id: Option<Uuid>,
    pub seal: Seal,
    pub document: Document,
}

/// Opens one envelope with the key version it names. A relabelled version
/// either names a key this user does not hold or fails authentication.
fn open_envelope(
    linked: &Linked,
    access: &Access,
    id: Uuid,
    envelope: SnapshotEnvelopeWire,
) -> Result<oqalis_crypto::Opened, CliError> {
    let key = access.keys.get(envelope.env_key_version)?;
    open_snapshot_by_id(key, &linked.location(), id, envelope).map_err(|e| open_error(id, &e))
}

pub(super) fn open_remote(
    linked: &Linked,
    access: &Access,
    id: Uuid,
    revision: i64,
    envelope: SnapshotEnvelopeWire,
) -> Result<Remote, CliError> {
    let seal = Seal::of(&envelope);
    let opened = open_envelope(linked, access, id, envelope)?;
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
        seal,
        document,
    })
}

/// Head revision (0 when empty) and the opened head snapshot, if any.
pub(super) fn fetch_head(
    ctx: &Ctx,
    token: &str,
    linked: &Linked,
    access: &Access,
) -> Result<(i64, Option<Remote>), CliError> {
    let head = ctx.api.head(token, linked.link.environment_id)?;
    let remote = match head.snapshot {
        Some(s) => Some(open_remote(linked, access, s.id, s.revision, s.envelope)?),
        None => None,
    };
    // After a rotation that re-sealed the head, nothing under an older key is
    // the head any more: a removed member may still hold that key.
    if let Some(r) = &remote
        && access.keys.head_resealed
        && r.seal.key_version < access.keys.key_version
    {
        return Err(CliError::msg(format!(
            "the server's head is sealed under environment key version {}, but the current version is {} \
             and the head was sealed again under it; refusing to use an older one",
            r.seal.key_version, access.keys.key_version
        )));
    }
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
    access: &Access,
    head: &Remote,
    last: &EnvState,
) -> Result<Ancestry, CliError> {
    // A key that was replaced may still be held by a member who was removed,
    // so nothing newer may be sealed under an older key than what came before.
    let older_key = |newer: i32, older_than: i32| {
        CliError::msg(format!(
            "a snapshot is sealed under environment key version {newer}, older than version {older_than} \
             that came before it; a replaced key may be held by a removed member. Refusing to use it"
        ))
    };
    if let Some(seen) = last.key_version
        && head.seal.key_version < seen
    {
        return Err(older_key(head.seal.key_version, seen));
    }
    if head.snapshot_id == last.snapshot_id {
        if last.digest.as_ref().is_some_and(|d| *d != head.seal.digest) {
            return Err(CliError::msg(format!(
                "the server returned other content under snapshot {} than this device saw before; refusing to use it",
                head.snapshot_id
            )));
        }
        return Ok(Ancestry::Same);
    }
    if head.revision <= last.revision {
        return Ok(Ancestry::Unproven);
    }
    let mut next = head.parent_id;
    let mut child_version = head.seal.key_version;
    for _ in 0..MAX_ANCESTRY_STEPS {
        let Some(id) = next else {
            return Ok(Ancestry::Unproven);
        };
        if id == last.snapshot_id {
            if let Some(seen) = last.key_version
                && child_version < seen
            {
                return Err(older_key(child_version, seen));
            }
            return Ok(Ancestry::Descends);
        }
        let snap = match ctx.api.snapshot(token, linked.link.environment_id, id) {
            Ok(s) => s,
            Err(e) if e.status() == Some(404) => return Ok(Ancestry::Unproven),
            Err(e) => return Err(e.into()),
        };
        // A step sealed under a key version this user was never given cannot
        // be followed; that is unproven, not an error of its own.
        if access.keys.get(snap.envelope.env_key_version).is_err() {
            return Ok(Ancestry::Unproven);
        }
        if snap.envelope.env_key_version > child_version {
            return Err(older_key(child_version, snap.envelope.env_key_version));
        }
        child_version = snap.envelope.env_key_version;
        next = open_envelope(linked, access, id, snap.envelope)?.parent_id;
    }
    Ok(Ancestry::Unproven)
}

/// The head for commands that show or inject it without writing the file.
/// Refuses a head that does not descend from what this device last saw.
pub(super) fn trusted_head(
    ctx: &Ctx,
    token: &str,
    linked: &Linked,
    access: &Access,
) -> Result<Remote, CliError> {
    let (_, remote) = fetch_head(ctx, token, linked, access)?;
    let remote = remote.ok_or_else(|| {
        CliError::msg(format!(
            "nothing has been pushed to {}/{} yet",
            linked.link.project, linked.link.environment
        ))
    })?;
    let state = SyncState::load()?;
    if let Some(last) = state.environments.get(&linked.link.environment_id)
        && matches!(
            ancestry(ctx, token, linked, access, &remote, last)?,
            Ancestry::Unproven
        )
    {
        return Err(CliError::msg(format!(
            "the server's head (revision {}) does not descend from revision {} that this device last saw; \
             refusing to use it. Run `oqalis pull` to review.",
            remote.revision, last.revision
        )));
    }
    Ok(remote)
}

pub(super) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The head's document, to be sealed again under a new key version. It is
/// read from the server and authenticated here, and must be the head this
/// command already saw.
fn reseal_of(
    ctx: &Ctx,
    token: &str,
    linked: &Linked,
    access: &Access,
    head_revision: i64,
    head_id: Uuid,
) -> Result<Reseal, CliError> {
    let moved = || {
        CliError::msg(
            "someone pushed to this environment meanwhile; run `oqalis pull`, then try again",
        )
    };
    let head = ctx.api.head(token, linked.link.environment_id)?;
    let snapshot = head
        .snapshot
        .filter(|s| s.id == head_id)
        .ok_or_else(moved)?;
    if head.revision != head_revision {
        return Err(moved());
    }
    let remote = open_remote(
        linked,
        access,
        snapshot.id,
        snapshot.revision,
        snapshot.envelope,
    )?;
    Ok(Reseal {
        location: linked.location(),
        expected_revision: head_revision,
        parent: head_id,
        plaintext: remote
            .document
            .to_plaintext()
            .map_err(|e| CliError::msg(e.to_string()))?,
    })
}

/// Seals `doc` and pushes it on top of `parent` (compare-and-swap). Creates
/// the environment's next key version first when one is needed.
pub(super) fn push_document(
    ctx: &Ctx,
    token: &str,
    linked: &Linked,
    access: &mut Access,
    mut head_revision: i64,
    mut parent: Option<Uuid>,
    doc: &Document,
) -> Result<Pushed, CliError> {
    // Entries of merged updates that are too old to matter leave with every
    // write, not only when another update is merged.
    let mut doc = doc.clone();
    doc.prune_applied(unix_now());
    let plaintext = doc
        .to_plaintext()
        .map_err(|e| CliError::msg(e.to_string()))?;
    let location = linked.location();
    let name = format!("{}/{}", linked.link.project, linked.link.environment);

    // The key can be replaced between reading it and pushing; then the server
    // refuses and the snapshot is sealed again under the new key.
    for attempt in 0..2 {
        if access.keys.needs_new_version() {
            // A new key comes with the head sealed again under it, in one
            // request: the head a replaced key still opens is then no longer
            // the newest. The new snapshot goes on top of that one.
            let reseal = match parent {
                Some(head_id) => Some(reseal_of(
                    ctx,
                    token,
                    linked,
                    access,
                    head_revision,
                    head_id,
                )?),
                None => None,
            };
            if let Some(moved) =
                access
                    .keys
                    .create_version(ctx, token, &access.me, &name, reseal.as_ref())?
            {
                parent = Some(moved.snapshot_id);
                head_revision = moved.revision;
            }
        }
        let ctx_snapshot = SnapshotContext {
            workspace_id: location.workspace_id,
            project_id: location.project_id,
            environment_id: location.environment_id,
            snapshot_id: Uuid::new_v4(),
            parent_id: parent,
        };
        let key = access.keys.current()?;
        let envelope = seal_snapshot(key, &ctx_snapshot, &plaintext)
            .map_err(|e| CliError::msg(e.to_string()))?;
        debug_assert_eq!(envelope.payload_schema_version, PAYLOAD_SCHEMA_VERSION);
        let wire = SnapshotEnvelopeWire::from(&envelope);

        return match ctx.api.push(
            token,
            linked.link.environment_id,
            head_revision,
            &wire,
            &ctx_snapshot.snapshot_id.to_string(),
        ) {
            // Rollback detection later relies on this id, so it must be the one
            // sealed into the envelope, not whatever the server answers.
            Ok(p) if p.snapshot.id != ctx_snapshot.snapshot_id => Err(CliError::msg(
                "the server answered the push with a different snapshot than the one sent; refusing to record it",
            )),
            Ok(p) if p.snapshot.revision != head_revision + 1 => Err(CliError::msg(
                "the server answered the push with an unexpected revision; refusing to record it",
            )),
            // What is recorded about the seal is what was sent, not the echo.
            Ok(mut p) => {
                p.snapshot.envelope = wire;
                Ok(p)
            }
            Err(e)
                if attempt == 0
                    && matches!(
                        e.code(),
                        Some("stale_environment_key" | "environment_key_required")
                    ) =>
            {
                access.refresh(ctx, token)?;
                continue;
            }
            Err(e) if matches!(e.code(), Some("stale_revision" | "unexpected_parent")) => {
                Err(CliError::msg(
                    "someone pushed to this environment meanwhile; run `oqalis pull`, then try again",
                ))
            }
            Err(e) if e.code() == Some("quota_exceeded") => Err(CliError::msg(
                "this environment reached its plan's snapshot limit; prune old history in the dashboard",
            )),
            Err(e) => Err(e.into()),
        };
    }
    Err(CliError::msg(
        "this environment's key keeps changing; try again",
    ))
}

/// Whether the local file may be replaced by `new` without losing work: it is
/// missing, already equal, or unchanged since this device last synced it.
pub(super) fn local_is_replaceable(
    path: &Path,
    vault: &VaultKey,
    last: Option<&EnvState>,
    new: &[u8],
) -> Result<bool, CliError> {
    match std::fs::read(path) {
        Ok(local) => Ok(local == new
            || last
                .and_then(|l| l.file_fingerprint.as_deref())
                .is_some_and(|fp| fp == file_fingerprint(vault, &local))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e.into()),
    }
}

/// Replaces the local file atomically; an identical file is left untouched.
pub(super) fn write_local(path: &Path, new: &[u8]) -> Result<(), CliError> {
    if std::fs::read(path).is_ok_and(|local| local == new) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_atomic(path, new)?;
    Ok(())
}

pub(super) fn summary(doc: &Document) -> String {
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

pub(super) fn display_path(linked: &Linked) -> String {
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

    let projects = match ctx.api.projects(&token, ws) {
        Ok(p) => p,
        // Core hides the workspace's project list from a token limited to one project.
        Err(e) if e.status() == Some(404) => {
            return Err(CliError::msg(
                "this token cannot list projects (it is limited to one project). \
                 Link from a device approved for all projects and commit .oqalis.json, \
                 or sign in again and approve all projects.",
            ));
        }
        Err(e) => return Err(e.into()),
    };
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
    eprintln!(
        "Using an AI coding assistant here? `oqalis agent --write` tells it to run things with \
         `oqalis run` and to leave {file} alone."
    );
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
    let mut access = unlock(ctx, &token, &linked)?;
    let path = linked.env_file();
    let source = std::fs::read(&path)
        .map_err(|e| CliError::msg(format!("cannot read {}: {e}", display_path(&linked))))?;

    let (head_revision, remote) = fetch_head(ctx, &token, &linked, &access)?;
    let mut state = SyncState::load()?;
    let env_id = linked.link.environment_id;
    let last = state.environments.get(&env_id).cloned();

    if remote.is_none()
        && let Some(l) = &last
        && !force
    {
        return Err(CliError::msg(format!(
            "the server says nothing was ever pushed here, but this device saw revision {}. \
             The environment may have been recreated, or the server may be hiding its history. \
             Re-run with `--force` only if you expected this.",
            l.revision
        )));
    }
    if let Some(r) = &remote {
        // Same snapshot, same ciphertext: anything else under that id is not
        // what this device synced.
        let in_sync = last.as_ref().is_some_and(|l| {
            l.snapshot_id == r.snapshot_id && l.digest.as_ref().is_none_or(|d| *d == r.seal.digest)
        });
        // A key rotation seals the head again with the same content, one
        // revision on. If the push after it never arrived, the remote is
        // still what this device last synced, only under the new key.
        let resealed = last.as_ref().is_some_and(|l| {
            r.parent_id == Some(l.snapshot_id)
                && r.revision == l.revision + 1
                && l.file_fingerprint.as_deref()
                    == Some(file_fingerprint(&access.me.vault, r.document.source()).as_str())
        });
        let in_sync = in_sync || resealed;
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
            &r.seal,
            &access.me.vault,
            doc.source(),
        )?;
        eprintln!("Already up to date (revision {}).", r.revision);
        return Ok(());
    }

    let pushed = push_document(
        ctx,
        &token,
        &linked,
        &mut access,
        head_revision,
        remote.as_ref().map(|r| r.snapshot_id),
        &doc,
    )?;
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
    suggest_variables(&doc, remote.as_ref().map(|r| &r.document));
    notice_waiting(ctx, &token, linked.link.workspace_id);
    Ok(())
}

/// New entries are stored as secret. Point out the ones whose name is known
/// plain configuration; the user decides.
fn suggest_variables(doc: &Document, previous: Option<&Document>) {
    let names: Vec<&str> = doc
        .entries()
        .iter()
        .filter(|e| previous.is_none_or(|p| p.entries().iter().all(|o| o.id != e.id)))
        .filter(|e| suggest_type(&e.name) == EntryType::Variable)
        .map(|e| e.name.as_str())
        .collect();
    if !names.is_empty() {
        eprintln!(
            "note: {} look like plain configuration but are stored as secret (masked). \
             To show their values: `oqalis classify{}`.",
            names.join(", "),
            names
                .iter()
                .map(|n| format!(" --variable {n}"))
                .collect::<String>()
        );
    }
}

pub(super) fn record(
    state: &mut SyncState,
    env_id: Uuid,
    snapshot_id: Uuid,
    revision: i64,
    seal: &Seal,
    vault: &VaultKey,
    contents: &[u8],
) -> Result<(), CliError> {
    state.environments.insert(
        env_id,
        EnvState {
            snapshot_id,
            revision,
            file_fingerprint: Some(file_fingerprint(vault, contents)),
            key_version: Some(seal.key_version),
            digest: Some(seal.digest.clone()),
        },
    );
    state.save()?;
    Ok(())
}

// ------------------------------------------------------------------ pull

pub fn pull(ctx: &Ctx, force: bool) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let mut access = unlock(ctx, &token, &linked)?;
    let (head_revision, remote) = fetch_head(ctx, &token, &linked, &access)?;
    let mut state = SyncState::load()?;
    let env_id = linked.link.environment_id;
    let last = state.environments.get(&env_id).cloned();
    let Some(remote) = remote else {
        if let Some(l) = &last {
            return Err(CliError::msg(format!(
                "the server says nothing was ever pushed here, but this device saw revision {}; \
                 the environment may have been recreated, or the server may be hiding its history",
                l.revision
            )));
        }
        eprintln!(
            "Nothing has been pushed to {}/{} yet.",
            linked.link.project, linked.link.environment
        );
        return Ok(());
    };

    if let Some(last) = &last
        && matches!(
            ancestry(ctx, &token, &linked, &access, &remote, last)?,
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
    let vault = &access.me.vault;
    if !force && !local_is_replaceable(&path, vault, last.as_ref(), remote.document.source())? {
        return Err(CliError::msg(format!(
            "{} has local changes that were never pushed; run `oqalis push` first, or `--force` to overwrite them",
            display_path(&linked)
        )));
    }
    // Values set in the dashboard since the last push become a new snapshot.
    let remote = updates::merge(ctx, &token, &linked, &mut access, head_revision, remote)?;
    write_local(&path, remote.document.source())?;
    record(
        &mut state,
        env_id,
        remote.snapshot_id,
        remote.revision,
        &remote.seal,
        &access.me.vault,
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
    notice_waiting(ctx, &token, linked.link.workspace_id);
    Ok(())
}

// ------------------------------------------------------------------ status / history

pub fn status(ctx: &Ctx) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let head = ctx.api.head(&token, linked.link.environment_id)?;
    let state = SyncState::load()?;
    let last = state.environments.get(&linked.link.environment_id);
    let vault = keys::user_id(ctx, &token)
        .and_then(|me| keys::vault_key(ctx, &token, me))
        .ok();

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
