//! `oqalis init` and `oqalis doctor`: getting a project from nothing to
//! working, and saying what is still missing.
//!
//! `init` is the one command a person runs once in a project: it signs in,
//! creates the vault if the account has none, links the directory, makes sure
//! the dotenv file stays out of git, pushes it, and leaves instructions for
//! AI coding assistants. Every step that is already done is skipped, so it is
//! safe to run again.
//!
//! `doctor` reads only what is on this machine and prints the next step and
//! who has to take it: an assistant can run it to know what to ask for.

use std::path::Path;

use crate::Ctx;
use crate::commands::agent::{self, BEGIN, SHARED};
use crate::commands::auth::{choose_workspace, client_name, sign_in, store_token};
use crate::commands::{sync, vault};
use crate::error::CliError;
use crate::link;
use crate::prompt;
use crate::store::vault_key_key;

const DEFAULT_FILE: &str = ".env";
const SIGN_UP: &str = "https://app.oqalis.com";

/// Whether git ignores `file` in `dir`: `None` outside a git repository.
fn ignored(dir: &Path, file: &str) -> Option<bool> {
    let status = std::process::Command::new("git")
        .args(["check-ignore", "-q", "--", file])
        .current_dir(dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    match status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

/// A name a project or environment may have, from a folder name.
fn tidy(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches('-').to_owned();
    if cleaned.is_empty() {
        "app".to_owned()
    } else {
        cleaned
    }
}

fn ask(question: &str, default: &str) -> Result<String, CliError> {
    let answer = prompt::line(&format!("{question} [{default}]: "))?;
    Ok(if answer.is_empty() {
        default.to_owned()
    } else {
        answer
    })
}

/// Signs in and, if the account has none, creates its vault in the same
/// session, so the person types their password and emailed code once.
fn sign_in_and_unlock(ctx: &mut Ctx) -> Result<(), CliError> {
    eprintln!("Step 1: sign in. No account yet? Create one at {SIGN_UP}, then come back.");
    let email = match ctx.config.email.clone() {
        Some(e) => ask("Email", &e)?,
        None => prompt::line("Email: ")?,
    };
    let (issued, me) = {
        let session = sign_in(ctx, &email)?;
        let workspace = choose_workspace(&ctx.api.workspaces(session.token())?, None, None)?;
        let me = ctx.api.me(session.token())?.id;
        if ctx.api.vault_envelope(session.token())?.is_none() {
            eprintln!();
            eprintln!(
                "Step 2: your vault. It holds the key that encrypts your secrets on this device; \
                 the server never gets it."
            );
            vault::create_with_session(ctx, session.token(), me)?;
        }
        let issued = ctx
            .api
            .create_cli_token(session.token(), &client_name(), workspace)?;
        (issued, me)
    };
    store_token(ctx, issued)?;
    ctx.config.email = Some(email);
    ctx.config.user_id = Some(me);
    ctx.config.save()?;
    Ok(())
}

/// `oqalis init`: everything a new project needs, in one run.
pub fn init(ctx: &mut Ctx) -> Result<(), CliError> {
    if !prompt::interactive() {
        return Err(CliError::msg(
            "`oqalis init` asks a few questions and shows your recovery key once, so it must run in a \
             terminal. An AI assistant cannot run it for you: run `oqalis init` yourself.",
        ));
    }
    if ctx.env.token.is_some() {
        return Err(CliError::msg(
            "OQALIS_TOKEN is set, so this looks like CI; `oqalis init` is for your own machine",
        ));
    }

    if ctx.token().is_err() {
        sign_in_and_unlock(ctx)?;
    } else {
        eprintln!("Signed in already.");
    }
    let token = ctx.token()?;
    let me = match ctx.config.user_id {
        Some(id) => id,
        None => ctx.api.me(&token)?.id,
    };
    let has_key = ctx.store.get(&vault_key_key(ctx.api.base(), me))?.is_some();
    if !has_key {
        if ctx.api.vault_envelope(&token)?.is_none() {
            eprintln!("Your account has no vault yet.");
            vault::init(ctx, None)?;
        } else {
            return Err(CliError::msg(
                "your account has a vault, but this device does not hold its key yet. Run `oqalis vault recover` \
                 (with your recovery key) or `oqalis vault link` (approve from a device that has it), then \
                 `oqalis init` again",
            ));
        }
    }

    let cwd = std::env::current_dir()?;
    let found = link::find(&cwd).map_err(|e| CliError::msg(e.to_string()))?;
    if let Some(l) = &found {
        eprintln!(
            "This directory is linked to {}/{} already.",
            l.link.project, l.link.environment
        );
    } else {
        eprintln!();
        eprintln!("Step 3: which project is this? Press Enter to accept a suggestion.");
        let folder = cwd
            .file_name()
            .map(|n| tidy(&n.to_string_lossy()))
            .unwrap_or_else(|| "app".to_owned());
        let project = ask("Project", &folder)?;
        let environment = ask("Environment", "development")?;
        sync::link_dir(
            ctx,
            Some(project),
            Some(environment),
            DEFAULT_FILE.to_owned(),
            true,
        )?;
    }
    let linked = link::find(&cwd)
        .map_err(|e| CliError::msg(e.to_string()))?
        .ok_or_else(|| CliError::msg("the directory could not be linked"))?;
    let file = linked.link.file.clone();

    // The dotenv file must never reach git.
    if ignored(&linked.dir, &file) == Some(false)
        && prompt::confirm(&format!(
            "Add {file} to .gitignore so it never reaches git?"
        ))?
    {
        link::refuse_symlinks(&linked.dir, ".gitignore").map_err(CliError::msg)?;
        let path = linked.dir.join(".gitignore");
        let mut text = std::fs::read_to_string(&path).unwrap_or_default();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&file);
        text.push('\n');
        std::fs::write(&path, text)?;
        eprintln!("Added {file} to .gitignore.");
    }

    eprintln!();
    if linked.env_file().is_file() {
        eprintln!("Step 4: encrypting {file} and storing it.");
        if let Err(e) = sync::push(ctx, false) {
            eprintln!(
                "note: {file} was not pushed ({e}). Run `oqalis push` when that is sorted out."
            );
        }
    } else {
        eprintln!(
            "There is no {file} here yet. Create it, then run `oqalis push`; or `oqalis pull` if a \
             teammate already pushed one."
        );
    }

    eprintln!();
    agent::agent(true)?;
    eprintln!();
    eprintln!("Done. From now on:");
    eprintln!("  oqalis run -- <your command>   start your app with the variables, no file needed");
    eprintln!("  oqalis push                    after you change {file}");
    eprintln!("  oqalis pull                    on another machine, after `oqalis init` there");
    Ok(())
}

/// One line of the checklist.
struct Check {
    done: bool,
    what: &'static str,
    /// What to do when it is not done, and who has to.
    next: String,
    person: bool,
}

/// What is set up on this machine for this directory. Reads local state
/// only: no request, no value.
fn checks(ctx: &Ctx) -> Vec<Check> {
    let cwd = std::env::current_dir().unwrap_or_default();
    let linked = link::find(&cwd).ok().flatten();
    let signed_in = ctx.token().is_ok();
    let has_vault_key = ctx.env.recovery_key.is_some()
        || ctx.config.user_id.is_some_and(|me| {
            ctx.store
                .get(&vault_key_key(ctx.api.base(), me))
                .is_ok_and(|k| k.is_some())
        });
    let file = linked
        .as_ref()
        .map_or(DEFAULT_FILE.to_owned(), |l| l.link.file.clone());
    let dir = linked.as_ref().map_or(cwd.clone(), |l| l.dir.clone());
    let instructions = std::fs::read_to_string(dir.join(SHARED)).is_ok_and(|t| t.contains(BEGIN));
    let init = "run `oqalis init` in a terminal".to_owned();
    vec![
        Check {
            done: signed_in,
            what: "signed in",
            next: init.clone(),
            person: true,
        },
        Check {
            done: has_vault_key,
            what: "vault key on this device",
            next: if signed_in {
                "run `oqalis vault recover` or `oqalis vault link` in a terminal".to_owned()
            } else {
                init.clone()
            },
            person: true,
        },
        Check {
            done: linked.is_some(),
            what: "directory linked to a project and environment",
            next: init,
            person: true,
        },
        Check {
            done: ignored(&dir, &file) != Some(false),
            what: "dotenv file kept out of git",
            next: format!("add `{file}` to .gitignore"),
            person: false,
        },
        Check {
            done: instructions,
            what: "instructions for AI assistants in AGENTS.md",
            next: "run `oqalis agent --write`".to_owned(),
            person: false,
        },
    ]
}

/// `oqalis doctor`: what is set up, and the single next step.
pub fn doctor(ctx: &Ctx) -> Result<(), CliError> {
    let checks = checks(ctx);
    for c in &checks {
        println!("[{}] {}", if c.done { "ok" } else { "  " }, c.what);
    }
    println!();
    match checks.iter().find(|c| !c.done) {
        Some(c) => println!(
            "next: {} ({})",
            c.next,
            if c.person {
                "the person has to do this; an assistant cannot"
            } else {
                "an assistant may do this"
            }
        ),
        None => println!(
            "next: nothing to set up. Use `oqalis run -- <command>` to run things, and `oqalis status` \
             to see whether the local file and the server differ."
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_names_become_usable_project_names() {
        assert_eq!(tidy("My App (v2)"), "my-app--v2");
        assert_eq!(tidy("api_server"), "api_server");
        assert_eq!(tidy("日本"), "app");
        assert_eq!(tidy("--"), "app");
    }
}
