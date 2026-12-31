//! `vault init`, `vault recover`, `vault link`, `vault approve` and `vault status`.
//! The vault key belongs to the user: one vault per account, whatever
//! workspaces the account is in.

use std::time::{Duration, Instant};

use oqalis_crypto::{
    LinkApprover, LinkRequest, RecoveryKey, RecoveryKeyError, VaultKey, link_nonce,
    unwrap_vault_key, wrap_vault_key,
};
use oqalis_protocol::{
    VaultEnvelope, VaultEnvelopeWire, decode_b64url, encode_b64url, key_fingerprint,
    link_commitment,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::Ctx;
use crate::api::VaultLink;
use crate::commands::auth::{client_name, sign_in};
use crate::commands::keys::{create_user_key, open_user_keys, user_id, vault_key};
use crate::error::CliError;
use crate::prompt;
use crate::store::vault_key_key;

const ATTEMPTS: usize = 3;
/// How often a waiting device asks the server for the next step of a link.
const LINK_POLL: Duration = Duration::from_secs(2);
/// Links expire on the server after ten minutes.
const LINK_TIMEOUT: Duration = Duration::from_secs(600);

/// Shows the recovery key in groups so it is easier to copy by hand. Spaces are
/// ignored when the key is typed back in.
fn grouped(text: &str) -> Zeroizing<String> {
    let (prefix, body) = text.split_at(5);
    let groups: Vec<String> = body
        .as_bytes()
        .chunks(6)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    Zeroizing::new(format!("{prefix} {}", groups.join(" ")))
}

fn store_vault_key(ctx: &Ctx, me: Uuid, key: &VaultKey) -> Result<(), CliError> {
    let encoded = Zeroizing::new(encode_b64url(key.expose_bytes()));
    ctx.store
        .set(&vault_key_key(ctx.api.base(), me), &encoded)?;
    Ok(())
}

pub fn init(ctx: &mut Ctx, email: Option<String>) -> Result<(), CliError> {
    if !prompt::interactive() {
        return Err(CliError::msg(
            "`vault init` shows your recovery key once, so it must run in an interactive terminal",
        ));
    }
    let email = match email.or_else(|| ctx.config.email.clone()) {
        Some(e) => e,
        None => prompt::line("Email: ")?,
    };
    eprintln!("Creating a vault needs a fresh sign-in.");
    let session = sign_in(ctx, &email)?;
    let me = ctx.api.me(session.token())?.id;
    create_with_session(ctx, session.token(), me)?;
    drop(session);

    if ctx.config.email.is_none() {
        ctx.config.email = Some(email);
        ctx.config.save()?;
    }
    eprintln!("Vault created. Clear your terminal scrollback now that the recovery key is saved.");
    Ok(())
}

/// Creates the account's vault and first keys within an interactive session:
/// shows the recovery key once, has it typed back, keeps the vault key on
/// this device and uploads only what is wrapped.
pub(super) fn create_with_session(ctx: &Ctx, session: &str, me: Uuid) -> Result<(), CliError> {
    if ctx.api.vault_envelope(session)?.is_some() {
        return Err(CliError::msg(
            "this account already has a vault; on a new device run `oqalis vault recover` or `oqalis vault link`",
        ));
    }

    let vault_key = VaultKey::generate().map_err(|e| CliError::msg(e.to_string()))?;
    let recovery = RecoveryKey::generate().map_err(|e| CliError::msg(e.to_string()))?;
    let envelope = VaultEnvelopeWire::from(&wrap_vault_key(&recovery, &vault_key, 1));
    let text = recovery.to_text();

    eprintln!();
    eprintln!("Your recovery key (shown ONCE):");
    eprintln!();
    eprintln!("    {}", grouped(&text).as_str());
    eprintln!();
    eprintln!("Write it down or store it in your password manager, offline from this computer.");
    eprintln!(
        "It is the ONLY way to open your vault when no unlocked device is left. OQALIS cannot"
    );
    eprintln!("recover it, and an account or password reset does not bring it back.");
    eprintln!();
    confirm_saved(&text)?;

    // Keep the key on this device first: if the keychain is unavailable we stop
    // before anything is uploaded.
    store_vault_key(ctx, me, &vault_key)?;
    if let Err(e) = ctx.api.create_vault_envelope(session, &envelope) {
        let _ = ctx.store.delete(&vault_key_key(ctx.api.base(), me));
        return Err(e.into());
    }
    // The key pair other members seal environment keys to.
    create_user_key(ctx, session, me, &vault_key)
}

fn confirm_saved(text: &str) -> Result<(), CliError> {
    for _ in 0..ATTEMPTS {
        let typed = prompt::secret("Type the recovery key to confirm you saved it: ")?;
        match RecoveryKey::parse(&typed) {
            Ok(k) if k.to_text().as_str() == text => return Ok(()),
            Ok(_) => eprintln!("That is a valid key, but not the one shown above."),
            Err(RecoveryKeyError::Checksum) => eprintln!("There is a typo in that key."),
            Err(RecoveryKeyError::Format) => {
                eprintln!("That does not look like a recovery key (OQR1-…).")
            }
        }
    }
    Err(CliError::msg(
        "recovery key not confirmed; nothing was created",
    ))
}

/// After the recovery key unwrapped the vault key: checks it against the
/// account's key pairs, and creates the first one when the account has none.
/// Only for a vault key authenticated by the recovery key.
fn finish_unlock(ctx: &Ctx, token: &str, vault: &VaultKey) -> Result<(), CliError> {
    let keys = open_user_keys(vault, ctx.api.user_keys(token)?)?;
    if !keys.is_empty() {
        return Ok(());
    }
    if !prompt::interactive() {
        eprintln!("note: your account has no key pair yet; run `oqalis keys init` in a terminal.");
        return Ok(());
    }
    let email = match ctx.config.email.clone() {
        Some(e) => e,
        None => prompt::line("Email: ")?,
    };
    eprintln!("Your account has no key pair yet. Creating it needs a fresh sign-in.");
    let session = sign_in(ctx, &email)?;
    let me = ctx.api.me(session.token())?.id;
    create_user_key(ctx, session.token(), me, vault)
}

pub fn recover(ctx: &Ctx) -> Result<(), CliError> {
    let token = ctx.token()?;
    let me = user_id(ctx, &token)?;
    let wire = ctx
        .api
        .vault_envelope(&token)?
        .ok_or_else(|| CliError::msg("this account has no vault yet; run `oqalis vault init`"))?;
    let envelope = VaultEnvelope::try_from(wire)
        .map_err(|_| CliError::msg("the server returned a malformed vault envelope"))?;

    for _ in 0..ATTEMPTS {
        let typed = prompt::secret("Recovery key: ")?;
        let recovery = match RecoveryKey::parse(&typed) {
            Ok(r) => r,
            Err(RecoveryKeyError::Checksum) => {
                eprintln!("There is a typo in that key.");
                continue;
            }
            Err(RecoveryKeyError::Format) => {
                eprintln!("That does not look like a recovery key (OQR1-…).");
                continue;
            }
        };
        match unwrap_vault_key(&recovery, &envelope) {
            Ok(vault_key) => {
                store_vault_key(ctx, me, &vault_key)?;
                eprintln!("Vault unlocked on this device.");
                return finish_unlock(ctx, &token, &vault_key);
            }
            Err(_) => eprintln!("This recovery key does not unlock this vault."),
        }
    }
    Err(CliError::msg("vault not unlocked"))
}

pub fn status(ctx: &Ctx) -> Result<(), CliError> {
    let token = ctx.token()?;
    let me = user_id(ctx, &token)?;
    let envelope = ctx.api.vault_envelope(&token)?;
    let has_key = ctx.store.get(&vault_key_key(ctx.api.base(), me))?.is_some();
    match envelope {
        Some(e) => println!(
            "vault:       created (recovery envelope version {})",
            e.version
        ),
        None => println!("vault:       not created yet (run `oqalis vault init`)"),
    }
    println!(
        "this device: {}",
        if ctx.env.recovery_key.is_some() {
            "unlocks the vault per command with OQALIS_RECOVERY_KEY"
        } else if has_key {
            "has the vault key"
        } else {
            "no vault key (run `oqalis vault recover` or `oqalis vault link`)"
        }
    );
    let newest = ctx
        .api
        .user_keys(&token)?
        .into_iter()
        .max_by_key(|k| k.version);
    match newest.and_then(|k| Some((k.version, decode_b64url(&k.public_key, "public_key").ok()?))) {
        // Not checked against the vault key here, so not for teammates to compare.
        Some((version, public)) => println!(
            "key pair:    version {version}, fingerprint {} as the server lists it \
             (`oqalis keys` shows the verified one to give to teammates)",
            key_fingerprint(&public)
        ),
        None => println!("key pair:    none yet (run `oqalis keys init`)"),
    }
    Ok(())
}

// ------------------------------------------------------------------ links

fn link_bytes(value: Option<&str>, len: usize) -> Result<Vec<u8>, CliError> {
    value
        .and_then(|v| decode_b64url(v, "link").ok())
        .filter(|b| b.len() == len)
        .ok_or_else(|| CliError::msg("the server returned a malformed vault link"))
}

/// Polls a link until `ready` says the other device did its step.
fn wait_for_link(
    ctx: &Ctx,
    token: &str,
    id: Uuid,
    ready: impl Fn(&VaultLink) -> bool,
) -> Result<VaultLink, CliError> {
    let deadline = Instant::now() + LINK_TIMEOUT;
    while Instant::now() < deadline {
        std::thread::sleep(LINK_POLL);
        match ctx.api.vault_link(token, id) {
            Ok(link) if ready(&link) => return Ok(link),
            Ok(_) => {}
            Err(e) if e.status() == Some(404) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Err(CliError::msg(
        "the link expired or was cancelled; start again with `oqalis vault link`",
    ))
}

fn spaced(code: &str) -> String {
    let (a, b) = code.split_at(code.len() / 2);
    format!("{a} {b}")
}

/// `oqalis vault link`: get the vault key from a device that already has it,
/// without the recovery key.
pub fn link(ctx: &Ctx) -> Result<(), CliError> {
    if !prompt::interactive() {
        return Err(CliError::msg(
            "`vault link` needs you to compare a code on both devices, so it must run in an interactive terminal",
        ));
    }
    let token = ctx.token()?;
    let me = user_id(ctx, &token)?;
    // A linked key is checked against the account's key pair, so there must be
    // one. A key pair is never created under a key that arrived through a link.
    let no_key_pair = || {
        CliError::msg(
            "this account has no key pair to check a linked vault key against; \
             use `oqalis vault recover` with your recovery key instead",
        )
    };
    if ctx.api.user_keys(&token)?.is_empty() {
        return Err(no_key_pair());
    }
    let request = LinkRequest::generate().map_err(|e| CliError::msg(e.to_string()))?;
    let id = Uuid::new_v4();
    ctx.api.create_vault_link(
        &token,
        id,
        &client_name(),
        &encode_b64url(&request.commitment()),
    )?;
    eprintln!("On a device that already has your vault key, run:\n\n    oqalis vault approve\n");
    eprintln!("Waiting for that device…");

    let result = (|| {
        let link = wait_for_link(ctx, &token, id, |l| l.approver_nonce.is_some())?;
        let nonce = link_bytes(
            link.approver_nonce.as_deref(),
            oqalis_protocol::LINK_NONCE_LEN,
        )?;
        ctx.api.vault_link_step(
            &token,
            id,
            "reveal",
            &serde_json::json!({ "public_key": encode_b64url(request.public_key()) }),
        )?;
        // The approver's one-time key arrived with its nonce, before this
        // device revealed its own key. The code covers both, and the vault
        // key opens only if the holder of that one-time key sealed it.
        let approver_key: Option<[u8; 32]> = match link.approver_public_key.as_deref() {
            Some(encoded) => Some(
                link_bytes(Some(encoded), oqalis_protocol::LINK_APPROVER_KEY_LEN)?
                    .try_into()
                    .map_err(|_| CliError::msg("the server returned a malformed vault link"))?,
            ),
            None => None,
        };
        let code = match &approver_key {
            Some(a) => request.sas_v3(id, &nonce, a),
            None => {
                eprintln!(
                    "warning: the approving device uses the older link, which a dishonest server could \
                     interfere with after you approve. Update it, or use `oqalis vault recover` instead."
                );
                request.sas(id, &nonce)
            }
        };
        eprintln!(
            "\nCode: {}\n\nThe other device shows a code too. Confirm THERE only if both are the same.",
            spaced(&code)
        );
        let link = wait_for_link(ctx, &token, id, |l| l.sealed_key.is_some())?;
        // Only the person who saw the same code on the device they approved
        // on can say this key came from it.
        if !prompt::confirm(
            "Did your other device show the same code, and did you approve it there?",
        )? {
            return Err(CliError::msg("link cancelled; nothing was stored"));
        }
        let version = link
            .vault_version
            .ok_or_else(|| CliError::msg("the server returned a malformed vault link"))?;
        let enc = link_bytes(link.enc.as_deref(), 32)?;
        let sealed = link_bytes(link.sealed_key.as_deref(), oqalis_protocol::LINK_SEALED_LEN)?;
        let vault_key = request
            .open(me, id, version, approver_key.as_ref(), &enc, &sealed)
            .map_err(|_| {
                CliError::msg(
                    "the received key was not sealed by the device whose code you compared; nothing was stored",
                )
            })?;
        // It must be the key that wraps this account's key pairs.
        let pairs = open_user_keys(&vault_key, ctx.api.user_keys(&token)?).map_err(|_| {
            CliError::msg("the received key does not open this account's keys; nothing was stored")
        })?;
        if pairs.is_empty() {
            return Err(no_key_pair());
        }
        store_vault_key(ctx, me, &vault_key)
    })();
    let _ = ctx.api.delete_vault_link(&token, id);
    result?;
    eprintln!("Vault unlocked on this device.");
    Ok(())
}

/// `oqalis vault approve`: hand the vault key to a device that ran `vault link`.
pub fn approve(ctx: &Ctx) -> Result<(), CliError> {
    if !prompt::interactive() {
        return Err(CliError::msg(
            "`vault approve` needs you to compare a code on both devices, so it must run in an interactive terminal",
        ));
    }
    let token = ctx.token()?;
    let me = user_id(ctx, &token)?;
    let vault = vault_key(ctx, &token, me)?;
    let vault_version = ctx
        .api
        .vault_envelope(&token)?
        .ok_or_else(|| CliError::msg("this account has no vault yet"))?
        .version;

    let waiting: Vec<VaultLink> = ctx
        .api
        .vault_links(&token)?
        .into_iter()
        .filter(|l| l.state == "awaiting_approver")
        .collect();
    let link = match waiting.as_slice() {
        [] => {
            return Err(CliError::msg(
                "no device is waiting; run `oqalis vault link` on the new device first",
            ));
        }
        [only] => only,
        many => {
            for (i, l) in many.iter().enumerate() {
                eprintln!("  {}. {} (asked {})", i + 1, l.client_name, l.created_at);
            }
            let choice = prompt::line("Which device? ")?;
            choice
                .parse::<usize>()
                .ok()
                .and_then(|n| many.get(n.checked_sub(1)?))
                .ok_or_else(|| CliError::msg("no such device"))?
        }
    };
    let id = link.id;
    let commitment = link_bytes(Some(&link.commitment), 32)?;
    eprintln!(
        "`{}` asked for your vault key at {}.",
        link.client_name, link.created_at
    );
    if !prompt::confirm("Did you just start `oqalis vault link` on that device?")? {
        let _ = ctx.api.delete_vault_link(&token, id);
        return Err(CliError::msg("link refused"));
    }

    let result = (|| {
        // The nonce and this device's one-time key are chosen only now,
        // after the new device committed to its key.
        let nonce = link_nonce().map_err(|e| CliError::msg(e.to_string()))?;
        let approver = LinkApprover::generate().map_err(|e| CliError::msg(e.to_string()))?;
        ctx.api.vault_link_step(
            &token,
            id,
            "nonce",
            &serde_json::json!({
                "approver_nonce": encode_b64url(&nonce),
                "approver_public_key": encode_b64url(approver.public_key()),
            }),
        )?;
        let revealed = wait_for_link(ctx, &token, id, |l| l.public_key.is_some())?;
        let public: [u8; 32] = link_bytes(revealed.public_key.as_deref(), 32)?
            .try_into()
            .map_err(|_| CliError::msg("the server returned a malformed vault link"))?;
        // Checked here too: the server is not trusted to have checked it.
        if link_commitment(&public).as_slice() != commitment.as_slice() {
            return Err(CliError::msg(
                "the new device's key does not match what it committed to; refusing to link",
            ));
        }
        eprintln!("\nCode: {}\n", spaced(&approver.sas(id, &public, &nonce)));
        if !prompt::confirm("Does the new device show exactly this code?")? {
            return Err(CliError::msg(
                "codes differ; nothing was sent. Do not retry on this network without checking why.",
            ));
        }
        let (enc, sealed) = approver
            .seal(&vault, &public, me, id, vault_version)
            .map_err(|e| CliError::msg(e.to_string()))?;
        ctx.api.vault_link_step(
            &token,
            id,
            "seal",
            &serde_json::json!({
                "vault_version": vault_version,
                "enc": encode_b64url(&enc),
                "sealed_key": encode_b64url(&sealed),
            }),
        )?;
        Ok(())
    })();
    if result.is_err() {
        let _ = ctx.api.delete_vault_link(&token, id);
    }
    result?;
    eprintln!("Sent. Confirm on the new device to finish.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouped_key_parses_back() {
        let key = RecoveryKey::generate().unwrap();
        let text = key.to_text();
        let shown = grouped(&text);
        assert!(shown.starts_with("OQR1- "));
        assert_eq!(
            RecoveryKey::parse(&shown).unwrap().to_text().as_str(),
            text.as_str()
        );
    }

    #[test]
    fn codes_are_shown_in_two_groups() {
        assert_eq!(spaced("287776"), "287 776");
    }
}
