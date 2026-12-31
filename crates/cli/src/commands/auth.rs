//! `login`, `logout`, `whoami` and the interactive sign-in shared with `vault init`.

use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::api::{DevicePoll, IssuedToken, Session, Workspace};
use crate::error::CliError;
use crate::prompt;
use crate::store::{token_key, vault_key_key};
use crate::{Ctx, TOKEN_ENV};

/// `login` and `logout` manage the token in the keychain. With a token in the
/// environment they would act on a different credential than every other
/// command uses, so they refuse.
fn refuse_env_token(ctx: &Ctx, command: &str) -> Result<(), CliError> {
    if ctx.env.token.is_some() {
        return Err(CliError::msg(format!(
            "{TOKEN_ENV} is set, so `oqalis {command}` has nothing to manage; \
             unset it to use this device's own sign-in, or revoke that token in the dashboard"
        )));
    }
    Ok(())
}

/// Device name shown when approving: `cli-<hostname>`, reduced to the server's
/// label charset (letters, digits, `.`, `_`, `-`; at most 64 characters).
pub fn client_name() -> String {
    let host = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_default();
    let cleaned: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut name = format!("cli-{}", cleaned.trim_matches('-'));
    if name == "cli-" {
        name.push_str("device");
    }
    name.truncate(64);
    name
}

/// Password, then the emailed code, then the authenticator code if enrolled.
/// The returned session is revoked on the server when dropped.
pub fn sign_in<'a>(ctx: &'a Ctx, email: &str) -> Result<Session<'a>, CliError> {
    let password = prompt::secret("Password: ")?;
    let step = ctx.api.login(email, &password)?;
    drop(password);
    let mut challenge = step
        .challenge_token
        .ok_or_else(|| CliError::msg("the server did not start a sign-in challenge"))?;

    eprintln!("We emailed a 6-digit code to {email}. Type `resend` for a new one.");
    let mut next = step.next_step;
    loop {
        let result = match next.as_deref() {
            Some("email_otp") => {
                let code = prompt::line("Email code: ")?;
                if code.eq_ignore_ascii_case("resend") {
                    match ctx.api.resend_email_code(&challenge) {
                        Ok(()) => eprintln!("Sent a new code."),
                        Err(e) => eprintln!("{}", CliError::from(e)),
                    }
                    continue;
                }
                ctx.api.challenge_email(&challenge, &code)
            }
            Some("totp") => {
                let code = prompt::line("Authenticator code: ")?;
                ctx.api.challenge_totp(&challenge, &code)
            }
            Some(other) => {
                return Err(CliError::msg(format!("unsupported sign-in step `{other}`")));
            }
            None => return Err(CliError::msg("the server ended the sign-in unexpectedly")),
        };
        match result {
            Ok(step) => {
                if let Some(session) = step.session_token {
                    return Ok(Session::new(&ctx.api, session));
                }
                if let Some(c) = step.challenge_token {
                    challenge = c;
                }
                next = step.next_step;
            }
            // A wrong code may be retried until the server's attempt limit.
            Err(e) if e.code() == Some("invalid_code") => {
                eprintln!("That code is not valid; try again.")
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// The workspace to use: `--workspace`, then the remembered one, then the
/// account's personal workspace.
pub fn choose_workspace(
    workspaces: &[Workspace],
    wanted: Option<Uuid>,
    remembered: Option<Uuid>,
) -> Result<Uuid, CliError> {
    if let Some(id) = wanted.or(remembered) {
        return workspaces
            .iter()
            .find(|w| w.id == id)
            .map(|w| w.id)
            .ok_or_else(|| {
                CliError::msg(format!("workspace {id} is not available to this account"))
            });
    }
    workspaces
        .iter()
        .find(|w| w.kind == "personal")
        .or_else(|| workspaces.first())
        .map(|w| w.id)
        .ok_or_else(|| CliError::msg("this account has no workspace"))
}

pub fn login(
    ctx: &mut Ctx,
    password: bool,
    email: Option<String>,
    workspace: Option<Uuid>,
) -> Result<(), CliError> {
    refuse_env_token(ctx, "login")?;
    let issued = if password {
        let email = match email.or_else(|| ctx.config.email.clone()) {
            Some(e) => e,
            None => prompt::line("Email: ")?,
        };
        let session = sign_in(ctx, &email)?;
        let ws = choose_workspace(&ctx.api.workspaces(session.token())?, workspace, None)?;
        let issued = ctx
            .api
            .create_cli_token(session.token(), &client_name(), ws)?;
        drop(session);
        issued
    } else {
        device_login(ctx)?
    };
    store_token(ctx, issued)?;
    let token = ctx.token()?;
    let me = ctx.api.me(&token)?;
    ctx.config.email = Some(me.email.clone());
    ctx.config.user_id = Some(me.id);
    ctx.config.save()?;
    eprintln!(
        "Signed in as {} on {}. This device's token expires {}.",
        me.email,
        ctx.api.base(),
        ctx.config.token_expires_at.as_deref().unwrap_or("later")
    );
    Ok(())
}

fn device_login(ctx: &Ctx) -> Result<IssuedToken, CliError> {
    let started = ctx.api.device_start(&client_name())?;
    eprintln!("To sign in, open:\n\n    {}\n", started.verification_uri);
    eprintln!(
        "and enter this code (only if you started this login):\n\n    {}\n",
        started.user_code
    );
    eprintln!("Waiting for approval…");
    // A sign-in that takes longer than a day is not one the server meant.
    let deadline = Instant::now() + Duration::from_secs(started.expires_in.min(86_400));
    let mut interval = Duration::from_secs(started.interval.max(1));
    while Instant::now() < deadline {
        std::thread::sleep(interval);
        match ctx.api.device_poll(&started.device_code) {
            Ok(DevicePoll::Issued(token)) => return Ok(token),
            Ok(DevicePoll::Pending) => {}
            Ok(DevicePoll::SlowDown) => interval += Duration::from_secs(5),
            Err(e) if e.code() == Some("access_denied") => {
                return Err(CliError::msg("the login was denied in the dashboard"));
            }
            Err(e) if e.code() == Some("expired_token") => break,
            Err(e) => return Err(e.into()),
        }
    }
    Err(CliError::msg(
        "the login code expired; run `oqalis login` again",
    ))
}

/// Saves a new token, revoking the one it replaces so old tokens do not pile up.
pub(super) fn store_token(ctx: &mut Ctx, issued: IssuedToken) -> Result<(), CliError> {
    let key = token_key(ctx.api.base());
    if let (Some(old), Some(old_id)) = (ctx.store.get(&key)?, ctx.config.token_id)
        && old_id != issued.id
    {
        let _ = ctx.api.revoke_cli_token(&old, old_id);
    }
    ctx.store.set(&key, &issued.token)?;
    ctx.config.api_url = Some(ctx.api.base().as_str().trim_end_matches('/').to_owned());
    ctx.config.workspace_id = Some(issued.workspace_id);
    // Set again from the account behind the new token, right after this.
    ctx.config.user_id = None;
    ctx.config.token_id = Some(issued.id);
    ctx.config.token_expires_at = Some(issued.expires_at);
    ctx.config.save()?;
    Ok(())
}

pub fn logout(ctx: &mut Ctx, forget_vault_key: bool) -> Result<(), CliError> {
    refuse_env_token(ctx, "logout")?;
    let key = token_key(ctx.api.base());
    match (ctx.store.get(&key)?, ctx.config.token_id) {
        (Some(token), Some(id)) => match ctx.api.revoke_cli_token(&token, id) {
            Ok(()) => eprintln!("Revoked this device's token."),
            Err(e) => eprintln!(
                "warning: could not revoke the token on the server ({}); removing it locally",
                CliError::from(e)
            ),
        },
        _ => eprintln!("No token stored on this device."),
    }
    ctx.store.delete(&key)?;
    let mut vault_key_left = false;
    if forget_vault_key {
        match ctx.config.user_id {
            Some(user) => {
                ctx.store.delete(&vault_key_key(ctx.api.base(), user))?;
                eprintln!(
                    "Removed the vault key from this device. Only your recovery key can restore it."
                );
            }
            None => vault_key_left = true,
        }
    }
    ctx.config.token_id = None;
    ctx.config.token_expires_at = None;
    ctx.config.save()?;
    if vault_key_left {
        return Err(CliError::msg(
            "signed out, but the vault key was NOT removed: this device no longer knows which account it \
             belongs to. Delete the `vault-key@...` entry of service `oqalis` from the OS keychain by hand",
        ));
    }
    Ok(())
}

pub fn whoami(ctx: &Ctx) -> Result<(), CliError> {
    let token = ctx.token()?;
    let me = ctx.api.me(&token)?;
    let ws = ctx.workspace()?;
    let has_key = ctx
        .store
        .get(&vault_key_key(ctx.api.base(), me.id))?
        .is_some();
    println!("email:      {}", me.email);
    println!("api:        {}", ctx.api.base());
    println!("workspace:  {ws}");
    println!("credential: {}", me.credential);
    if ctx.env.token.is_some() {
        println!("token:      from {TOKEN_ENV}");
    } else {
        println!(
            "token:      expires {}",
            ctx.config.token_expires_at.as_deref().unwrap_or("unknown")
        );
    }
    println!(
        "2fa:        {}",
        if me.mfa_enabled {
            "authenticator enabled"
        } else {
            "email code only"
        }
    );
    println!(
        "vault key:  {}",
        if ctx.env.recovery_key.is_some() {
            "unlocked per command with OQALIS_RECOVERY_KEY"
        } else if has_key {
            "on this device"
        } else {
            "not on this device (run `oqalis vault recover` or `oqalis vault link`)"
        }
    );
    Ok(())
}

/// `oqalis workspaces`: the workspaces this credential can use.
pub fn workspaces(ctx: &Ctx) -> Result<(), CliError> {
    let token = ctx.token()?;
    let list = ctx.api.workspaces(&token)?;
    let current = ctx.workspace().ok();
    let width = list.iter().map(|w| w.name.len()).max().unwrap_or(0).max(4);
    println!(
        "  {:<width$}  {:<8}  {:<6}  {:<36}  modules",
        "name", "kind", "role", "id"
    );
    for w in &list {
        println!(
            "{} {:<width$}  {:<8}  {:<6}  {:<36}  {}",
            if Some(w.id) == current { "*" } else { " " },
            w.name,
            w.kind,
            w.role,
            w.id,
            if w.modules.is_empty() {
                "-".to_owned()
            } else {
                w.modules.join(", ")
            }
        );
    }
    if ctx.env.token.is_none() && list.len() > 1 {
        eprintln!(
            "(* = this device's workspace; `oqalis login --password --workspace <id>` signs in to another)"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ws(kind: &str) -> Workspace {
        Workspace {
            id: Uuid::new_v4(),
            kind: kind.to_owned(),
            name: "w".to_owned(),
            plan: "beta".to_owned(),
            role: "owner".to_owned(),
            modules: Vec::new(),
        }
    }

    #[test]
    fn client_name_fits_the_label_rules() {
        let n = client_name();
        assert!(n.starts_with("cli-") && n.len() <= 64);
        assert!(
            n.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        );
    }

    #[test]
    fn workspace_choice_prefers_flag_then_remembered_then_personal() {
        let list = vec![ws("team"), ws("personal")];
        assert_eq!(choose_workspace(&list, None, None).unwrap(), list[1].id);
        assert_eq!(
            choose_workspace(&list, None, Some(list[0].id)).unwrap(),
            list[0].id
        );
        assert_eq!(
            choose_workspace(&list, Some(list[1].id), Some(list[0].id)).unwrap(),
            list[1].id
        );
        assert!(choose_workspace(&list, Some(Uuid::new_v4()), None).is_err());
        assert!(choose_workspace(&[], None, None).is_err());
    }
}
