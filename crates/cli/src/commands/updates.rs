//! Write-only updates: values typed into the dashboard, sealed to the
//! environment's deposit key. `pull` merges them into a new snapshot; the
//! `updates` commands show and set up the deposit key.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use oqalis_crypto::{
    UpdateError, UpdateSender, create_deposit_key, deposit_fingerprint, open_update,
    open_update_v2, verify_deposit_key,
};
use oqalis_document::parse_update;
use oqalis_protocol::{DepositKey, DepositKeyWire, PendingUpdate};
use uuid::Uuid;

use crate::Ctx;
use crate::commands::auth::sign_in;
use crate::commands::keys::{Access, Trust, endorse_all, unlock};
use crate::commands::run::is_loader_variable;
use crate::commands::sync::{Remote, Seal, linked, push_document, unix_now};
use crate::error::CliError;
use crate::link::Linked;
use crate::prompt;
use crate::store::AppliedUpdates;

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

    if pending.len() > MAX_APPLIED {
        eprintln!(
            "note: {} updates wait; this pull handles the first {MAX_APPLIED}, run `oqalis pull` again for the rest.",
            pending.len()
        );
    }
    // The server decides what it lists as pending. An update this device
    // already merged is a replay and would bring an old value back.
    let mut merged_before = AppliedUpdates::load()?;

    let now = unix_now();

    let mut doc = head.document.clone();
    let mut applied: Vec<Uuid> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut review: Vec<String> = Vec::new();
    // Sealed by a client that does not yet state when: nothing limits how
    // long such an update could be kept and offered again.
    let mut undated = false;
    let mut trust = Trust::new(ctx, token, linked.link.workspace_id)?;
    for item in pending.into_iter().take(MAX_APPLIED) {
        let id = item.id;
        let sender_id = item.created_by;
        let sender_name = trust.label(sender_id);
        let outcome: Result<_, String> = (|| {
            // The snapshot itself lists what was merged into it, so this
            // holds on every device; this device's own record backs it up.
            if head.document.has_applied(id) {
                return Err(
                    "it was already merged into this environment; the server lists it again"
                        .to_owned(),
                );
            }
            if merged_before.contains(environment_id, id) {
                return Err(
                    "this device already merged it once; the server lists it again".to_owned(),
                );
            }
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
            // An update that names when it was sealed is opened with that
            // time checked: too old, or dated ahead, and it stays closed.
            let opened = match update.created_at {
                Some(_) => open_update_v2(key, deposit, &linked.location(), &sender, &update, now),
                None => open_update(key, deposit, &linked.location(), &sender, &update),
            };
            let plaintext = opened.map_err(|e| match e {
                UpdateError::Expired => {
                    "it is older than 30 days, or dated in the future; set the value again"
                        .to_owned()
                }
                e => format!(
                    "not sealed by {sender_name}, or changed since ({})",
                    e.code()
                ),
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
            Ok((merged, entries, update.created_at.is_some()))
        })();
        match outcome {
            Ok((merged, entries, dated)) => {
                undated |= !dated;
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
    if undated {
        eprintln!(
            "At least one does not say when it was set (an older dashboard). Agree only if these \
             are values that were set recently: an old one could be offered again."
        );
    }
    if !prompt::confirm("Merge these into a new snapshot?")? {
        eprintln!("Left pending; they can be discarded in the dashboard.");
        return Ok(head);
    }
    doc.record_applied(&applied, now);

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
    merged_before.add(environment_id, &applied);
    if let Err(e) = merged_before.save() {
        eprintln!("warning: could not record the merged updates on this device ({e})");
    }
    if let Err(e) =
        ctx.api
            .mark_updates_applied(token, environment_id, pushed.snapshot.id, &applied)
    {
        eprintln!(
            "warning: merged, but could not mark the updates as applied ({}); this device will not merge them twice, \
             so discard them in the dashboard if they stay listed",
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
        seal: Seal::of(&pushed.snapshot.envelope),
        document: doc,
    })
}

/// `oqalis updates`: whether the dashboard can set values for this
/// environment, and how many wait to be merged.
pub fn status(ctx: &Ctx) -> Result<(), CliError> {
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    match deposit_key(ctx, &token, &linked, None)? {
        // The server supplied this key. Its fingerprint means something only
        // once the environment key shows that a member created it.
        Some(key) => {
            let checked = unlock(ctx, &token, &linked).and_then(|access| {
                let env_key = access.keys.get(key.env_key_version)?;
                verify_deposit_key(env_key, &key).map_err(|e| {
                    CliError::msg(format!(
                        "the server's deposit key was not created with this environment's key ({}); \
                         do not type values into the dashboard form",
                        e.code()
                    ))
                })?;
                Ok(access.keys.key_version)
            });
            match checked {
                Ok(current) if key.env_key_version < current => println!(
                    "deposit key: version {}, wrapped under environment key version {} that was replaced since; \
                     run `oqalis updates enable --rotate` before values are set in the dashboard",
                    key.version, key.env_key_version
                ),
                Ok(_) => println!(
                    "deposit key: version {}, fingerprint {} (compare with the dashboard form)",
                    key.version,
                    deposit_fingerprint(&key.public_key)
                ),
                Err(e) => println!(
                    "deposit key: version {}, NOT VERIFIED on this device: {e}",
                    key.version
                ),
            }
        }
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
    let access = unlock(ctx, &token, &linked)?;
    let name = format!("{}/{}", linked.link.project, linked.link.environment);
    let existing = deposit_key(ctx, &token, &linked, None)?;
    // A deposit key never brings a new environment key with it: that happens
    // on a push, together with the re-sealed head.
    if access.keys.key_version == 0 || access.keys.rotation_due {
        return Err(CliError::msg(format!(
            "{name} needs {} first; run `oqalis push`, then this command again",
            if access.keys.key_version == 0 {
                "its first snapshot"
            } else {
                "a new key, because someone lost access to it"
            }
        )));
    }
    let env_key = access.keys.current()?;
    if let Some(key) = &existing
        && key.env_key_version == env_key.version()
        && !rotate
    {
        verify_deposit_key(env_key, key).map_err(|e| {
            CliError::msg(format!(
                "the server's deposit key was not created with this environment's key ({}); \
                 run `oqalis updates enable --rotate` to replace it",
                e.code()
            ))
        })?;
        eprintln!(
            "Updates from the dashboard are already enabled for {name}. Fingerprint: {}",
            deposit_fingerprint(&key.public_key)
        );
        return Ok(());
    }

    let version = match &existing {
        Some(k) => k
            .version
            .checked_add(1)
            .ok_or_else(|| CliError::msg("the server reports an impossible deposit key version"))?,
        None => 1,
    };
    let key = create_deposit_key(env_key, version).map_err(|e| CliError::msg(e.to_string()))?;
    let email = match email.or_else(|| ctx.config.email.clone()) {
        Some(e) => e,
        None => prompt::line("Email: ")?,
    };
    eprintln!("Setting the deposit key needs a fresh sign-in.");
    // Everyone who reaches the environment learns the new key from this
    // user's own key pair, not from the server.
    let endorsements = endorse_all(
        ctx,
        &token,
        &access.me,
        linked.link.workspace_id,
        linked.link.environment_id,
        &key,
    )?;
    // Without the member list there is nobody to vouch to, and the server
    // refuses a deposit key that nobody vouched for.
    let Some(endorsements) = endorsements else {
        return Err(CliError::msg(
            "this token is limited to one project and cannot list the workspace's members, so the deposit key \
             cannot be vouched for to them; run `oqalis updates enable` from a device signed in with `oqalis login`",
        ));
    };
    let session = sign_in(ctx, &email)?;
    match ctx.api.put_deposit_key(
        session.token(),
        linked.link.environment_id,
        existing.as_ref().map(|k| k.version),
        &DepositKeyWire::from(&key),
        Some(&endorsements),
    ) {
        Ok(()) => {}
        Err(e) if e.code() == Some("deposit_endorsement_set_mismatch") => {
            return Err(CliError::msg(
                "the member list changed while enabling updates; run the command again",
            ));
        }
        Err(e) => return Err(e.into()),
    }
    eprintln!(
        "The dashboard can now set values for {name} without reading any. Fingerprint: {}",
        deposit_fingerprint(&key.public_key)
    );
    Ok(())
}
