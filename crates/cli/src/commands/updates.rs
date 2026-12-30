//! Write-only updates: values typed into the dashboard, sealed to the
//! environment's deposit key. `pull` merges them into a new snapshot; the
//! `updates` commands show and set up the deposit key.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use oqalis_crypto::{UpdateSender, create_deposit_key, deposit_fingerprint, open_update};
use oqalis_document::parse_update;
use oqalis_protocol::{DepositKey, DepositKeyWire, PendingUpdate};
use uuid::Uuid;

use crate::Ctx;
use crate::commands::auth::sign_in;
use crate::commands::keys::{Access, Trust, unlock};
use crate::commands::run::is_loader_variable;
use crate::commands::sync::{Remote, linked, push_document};
use crate::error::CliError;
use crate::link::Linked;
use crate::prompt;

/// The server limits one "applied" request to this many updates.
const MAX_APPLIED: usize = 100;

/// The current deposit key, or an older `version` of it.
fn deposit_key(
    ctx: &Ctx,
    token: &str,
    linked: &Linked,
    version: Option<i32>,
) -> Result<Option<DepositKey>, CliError> {
    ctx.api
        .deposit_key(token, linked.link.environment_id, version)?
        .map(|wire| {
            DepositKey::try_from(wire)
                .map_err(|_| CliError::msg("the server returned a malformed deposit key"))
        })
        .transpose()
}

/// A credential that may read but not write: a pull-only token, a viewer, or a
/// workspace restricted for unpaid invoices.
fn may_not_write(e: &CliError) -> bool {
    matches!(e, CliError::Api(api) if matches!(api.code(), Some("forbidden" | "payment_required")))
}

/// Merges the pending updates into `head` and pushes the result as a new
/// snapshot. An update that cannot be opened or applied stays pending and is
/// reported; the others still go through.
pub(super) fn merge(
    ctx: &Ctx,
    token: &str,
    linked: &Linked,
    access: &mut Access,
    head_revision: i64,
    head: Remote,
) -> Result<Remote, CliError> {
    let environment_id = linked.link.environment_id;
    let pending = ctx.api.pending_updates(token, environment_id)?;
    if pending.is_empty() {
        return Ok(head);
    }
    // An update names the deposit key version it was sealed to; older versions
    // stay available after a rotation.
    let mut deposits: BTreeMap<i32, Option<DepositKey>> = BTreeMap::new();

    // An update opens only if a member's key pair this device trusts sealed it.
    // Even so, nothing is merged unless a person saw what it sets and agreed.
    if !prompt::interactive() {
        eprintln!(
            "note: {} update(s) from the dashboard wait to be merged; run `oqalis pull` in a terminal to review them.",
            pending.len()
        );
        return Ok(head);
    }

    let mut doc = head.document.clone();
    let mut applied: Vec<Uuid> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut review: Vec<String> = Vec::new();
    let mut trust = Trust::new(ctx, token, linked.link.workspace_id)?;
    for item in pending.into_iter().take(MAX_APPLIED) {
        let id = item.id;
        let sender_id = item.created_by;
        let sender_name = trust.label(sender_id);
        let outcome: Result<_, String> = (|| {
            let update =
                PendingUpdate::try_from(item.update).map_err(|_| "malformed".to_owned())?;
            let version = update.deposit_key_version;
            if let Entry::Vacant(slot) = deposits.entry(version) {
                slot.insert(
                    deposit_key(ctx, token, linked, Some(version)).map_err(|e| e.to_string())?,
                );
            }
            let deposit = deposits[&version]
                .as_ref()
                .filter(|d| d.version == version)
                .ok_or_else(|| format!("sealed to deposit key version {version}, which is gone"))?;
            let key = access
                .keys
                .get(deposit.env_key_version)
                .map_err(|e| e.to_string())?;
            // The sender's key comes from this device's trusted keys, never
            // from the update itself.
            let sender_key = trust
                .public_key(&access.me, sender_id, update.sender_key_version)
                .map_err(|e| e.to_string())?;
            let sender = UpdateSender {
                user_id: sender_id,
                key_version: update.sender_key_version,
                public_key: &sender_key,
            };
            let plaintext = open_update(key, deposit, &linked.location(), &sender, &update)
                .map_err(|e| {
                    format!(
                        "not sealed by {sender_name}, or changed since ({})",
                        e.code()
                    )
                })?;
            if trust.can_write(sender_id, environment_id) == Some(false) {
                eprintln!(
                    "{sender_name} set an update but can no longer write to this environment."
                );
                if !prompt::confirm("Consider it anyway?").map_err(|e| e.to_string())? {
                    return Err(format!("{sender_name} can no longer write here"));
                }
            }
            let entries = parse_update(&plaintext).map_err(|e| e.code().to_owned())?;
            let merged = doc.apply_update(&entries).map_err(|e| e.to_string())?;
            Ok((merged, entries))
        })();
        match outcome {
            Ok((merged, entries)) => {
                doc = merged;
                applied.push(id);
                for e in entries {
                    let existed = head.document.entries().iter().any(|h| h.name == e.name);
                    review.push(format!(
                        "  {} {} ({}), set by {sender_name}{}",
                        if existed { "~ changes" } else { "+ adds   " },
                        e.name,
                        e.entry_type.as_str(),
                        if is_loader_variable(&e.name) {
                            "  <- changes how programs start; `oqalis run` will not pass it on"
                        } else {
                            ""
                        }
                    ));
                    names.push(e.name);
                }
            }
            Err(reason) => eprintln!(
                "warning: update {} from {} left pending (discard it in the dashboard if it stays): {reason}",
                &id.to_string()[..8],
                item.created_at.get(..10).unwrap_or(&item.created_at)
            ),
        }
    }
    if applied.is_empty() {
        return Ok(head);
    }
    names.sort();
    names.dedup();

    eprintln!(
        "{} update(s) were set in the dashboard for {}/{}:",
        applied.len(),
        linked.link.project,
        linked.link.environment
    );
    for line in &review {
        eprintln!("{line}");
    }
    eprintln!("Each was sealed with the key of the member named next to it.");
    if !prompt::confirm("Merge these into a new snapshot?")? {
        eprintln!("Left pending; they can be discarded in the dashboard.");
        return Ok(head);
    }

    let pushed = match push_document(
        ctx,
        token,
        linked,
        access,
        head_revision,
        Some(head.snapshot_id),
        &doc,
    ) {
        Ok(p) => p,
        Err(e) if may_not_write(&e) => {
            eprintln!(
                "note: {} update(s) from the dashboard wait to be merged; this credential cannot push, \
                 so a device that can will merge them on its next `oqalis pull`.",
                applied.len()
            );
            return Ok(head);
        }
        Err(e) => return Err(e),
    };
    if let Err(e) =
        ctx.api
            .mark_updates_applied(token, environment_id, pushed.snapshot.id, &applied)
    {
        eprintln!(
            "warning: merged, but could not mark the updates as applied ({}); they will be offered again",
            CliError::from(e)
        );
    }
    eprintln!(
        "Merged {} update(s) from the dashboard as revision {} ({}).",
        applied.len(),
        pushed.snapshot.revision,
        names.join(", ")
    );
    Ok(Remote {
        snapshot_id: pushed.snapshot.id,
        revision: pushed.snapshot.revision,
        parent_id: Some(head.snapshot_id),
        document: doc,
    })
}

/// `oqalis updates`: whether the dashboard can set values for this
/// environment, and how many wait to be merged.
pub fn status(ctx: &Ctx) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    match deposit_key(ctx, &token, &linked, None)? {
        Some(key) => println!(
            "deposit key: version {}, fingerprint {} (compare with the dashboard form)",
            key.version,
            deposit_fingerprint(&key.public_key)
        ),
        None => println!("deposit key: none (run `oqalis updates enable`)"),
    }
    let pending = ctx
        .api
        .pending_updates(&token, linked.link.environment_id)?;
    println!(
        "pending:     {}",
        match pending.len() {
            0 => "nothing to merge".to_owned(),
            n => format!("{n} update(s); `oqalis pull` merges them"),
        }
    );
    Ok(())
}

/// `oqalis updates enable`: creates the environment's deposit key, or replaces
/// it. Needs a fresh sign-in, because whoever sets the public key receives
/// everything typed into the dashboard afterwards.
pub fn enable(ctx: &Ctx, email: Option<String>, rotate: bool) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let mut access = unlock(ctx, &token, &linked)?;
    let name = format!("{}/{}", linked.link.project, linked.link.environment);
    let existing = deposit_key(ctx, &token, &linked, None)?;
    let env_key = access.keys.for_writing(ctx, &token, &access.me, &name)?;
    if let Some(key) = &existing
        && key.env_key_version == env_key.version()
        && !rotate
    {
        eprintln!(
            "Updates from the dashboard are already enabled for {name}. Fingerprint: {}",
            deposit_fingerprint(&key.public_key)
        );
        return Ok(());
    }

    let version = existing.as_ref().map_or(1, |k| k.version + 1);
    let key = create_deposit_key(env_key, version).map_err(|e| CliError::msg(e.to_string()))?;
    let email = match email.or_else(|| ctx.config.email.clone()) {
        Some(e) => e,
        None => prompt::line("Email: ")?,
    };
    eprintln!("Setting the deposit key needs a fresh sign-in.");
    let session = sign_in(ctx, &email)?;
    ctx.api.put_deposit_key(
        session.token(),
        linked.link.environment_id,
        existing.as_ref().map(|k| k.version),
        &DepositKeyWire::from(&key),
    )?;
    eprintln!(
        "The dashboard can now set values for {name} without reading any. Fingerprint: {}",
        deposit_fingerprint(&key.public_key)
    );
    Ok(())
}
