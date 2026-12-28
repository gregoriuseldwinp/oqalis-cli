//! `vault init`, `vault recover` and `vault status`.

use oqalis_crypto::{RecoveryKey, RecoveryKeyError, VaultKey, unwrap_vault_key, wrap_vault_key};
use oqalis_protocol::{VaultEnvelope, VaultEnvelopeWire, encode_b64url};
use zeroize::Zeroizing;

use crate::Ctx;
use crate::commands::auth::{choose_workspace, sign_in};
use crate::error::CliError;
use crate::prompt;
use crate::store::vault_key_key;

const ATTEMPTS: usize = 3;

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
    let ws = choose_workspace(
        &ctx.api.workspaces(session.token())?,
        None,
        ctx.config.workspace_id,
    )?;
    if ctx.api.vault_envelope(session.token(), ws)?.is_some() {
        return Err(CliError::msg(
            "this workspace already has a vault; on a new device run `oqalis vault recover`",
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
    eprintln!("It is the ONLY way to open your vault on a new device. OQALIS cannot recover it,");
    eprintln!("and an account or password reset does not bring it back.");
    eprintln!();
    confirm_saved(&text)?;

    // Keep the key on this device first: if the keychain is unavailable we stop
    // before anything is uploaded.
    let key_entry = vault_key_key(ctx.api.base(), ws);
    let encoded = Zeroizing::new(encode_b64url(vault_key.expose_bytes()));
    ctx.store.set(&key_entry, &encoded)?;
    if let Err(e) = ctx
        .api
        .create_vault_envelope(session.token(), ws, &envelope)
    {
        let _ = ctx.store.delete(&key_entry);
        return Err(e.into());
    }
    drop(session);

    ctx.config.workspace_id.get_or_insert(ws);
    ctx.config.email = Some(email);
    ctx.config.save()?;
    eprintln!("Vault created. Clear your terminal scrollback now that the recovery key is saved.");
    Ok(())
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

pub fn recover(ctx: &Ctx) -> Result<(), CliError> {
    let token = ctx.token()?;
    let ws = ctx.workspace()?;
    let wire = ctx
        .api
        .vault_envelope(&token, ws)?
        .ok_or_else(|| CliError::msg("this workspace has no vault yet; run `oqalis vault init`"))?;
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
                let encoded = Zeroizing::new(encode_b64url(vault_key.expose_bytes()));
                ctx.store
                    .set(&vault_key_key(ctx.api.base(), ws), &encoded)?;
                eprintln!("Vault unlocked on this device.");
                return Ok(());
            }
            Err(_) => eprintln!("This recovery key does not unlock this vault."),
        }
    }
    Err(CliError::msg("vault not unlocked"))
}

pub fn status(ctx: &Ctx) -> Result<(), CliError> {
    let token = ctx.token()?;
    let ws = ctx.workspace()?;
    let envelope = ctx.api.vault_envelope(&token, ws)?;
    let has_key = ctx.store.get(&vault_key_key(ctx.api.base(), ws))?.is_some();
    match envelope {
        Some(e) => println!(
            "vault:       created (recovery envelope version {})",
            e.version
        ),
        None => println!("vault:       not created yet (run `oqalis vault init`)"),
    }
    println!(
        "this device: {}",
        if has_key {
            "has the vault key"
        } else {
            "no vault key (run `oqalis vault recover`)"
        }
    );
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
}
