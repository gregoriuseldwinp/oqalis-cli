//! `run`: start a command with the latest snapshot in its environment.

use std::ffi::OsString;
use std::process::{Command, ExitCode};

use oqalis_document::EntryType;
use zeroize::Zeroizing;

use crate::commands::keys::unlock;
use crate::commands::sync::{linked, trusted_head};
use crate::error::CliError;
use crate::{Ctx, RECOVERY_KEY_ENV, TOKEN_ENV};

/// Variables that change which code a program loads or runs before its own
/// first line. A snapshot can be written by every member with write access, so
/// these are not handed to the command unless asked for.
pub(super) fn is_loader_variable(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "PATH",
        "IFS",
        "ENV",
        "BASH_ENV",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "PROMPT_COMMAND",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PERL5OPT",
        "PERL5LIB",
        "RUBYOPT",
        "RUBYLIB",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "GIT_SSH_COMMAND",
        "GIT_EXEC_PATH",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "NPM_CONFIG_NODE_OPTIONS",
        "PYTHONINSPECT",
        "PYTHONBREAKPOINT",
        "CLASSPATH",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "GEM_HOME",
        "GEM_PATH",
        "BUNDLE_GEMFILE",
        // Where programs look for their own startup files.
        "HOME",
        "ZDOTDIR",
        "XDG_CONFIG_HOME",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "GIT_PAGER",
        "GIT_EDITOR",
        "GIT_SSH",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "NPM_CONFIG_SCRIPT_SHELL",
        "NPM_CONFIG_USERCONFIG",
        "NPM_CONFIG_GLOBALCONFIG",
        "NPM_CONFIG_PREFIX",
        "CARGO_HOME",
        "RUSTC",
        "RUSTDOC",
        "RUSTFLAGS",
        "DOTNET_STARTUP_HOOKS",
        "USERPROFILE",
        "APPDATA",
        // Where a program's traffic goes and whose certificates it accepts.
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NODE_EXTRA_CA_CERTS",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
    ];
    let upper = name.to_ascii_uppercase();
    EXACT.contains(&upper.as_str())
        || [
            "LD_",
            "DYLD_",
            "GIT_CONFIG_KEY_",
            "GIT_CONFIG_VALUE_",
            "CARGO_TARGET_",
        ]
        .iter()
        .any(|p| upper.starts_with(p))
}

/// A command ready to start with the snapshot's entries in its environment,
/// and the secret values among them, for a caller that shows the command's
/// output to someone who must not see them.
pub(super) struct Prepared {
    pub child: Command,
    pub program: String,
    pub secrets: Vec<(String, Zeroizing<String>)>,
    /// Entries not passed on because they change which code a program loads.
    pub held_back: Vec<String>,
}

/// Decrypts the head in memory and builds the command that gets its entries.
/// Nothing is written to disk and nothing is expanded or interpreted: values
/// are passed as they are. The command inherits this process's environment,
/// minus the OQALIS credentials. Entries that would change which code the
/// command loads (`PATH`, `LD_PRELOAD`, `NODE_OPTIONS`, ...) are held back by
/// default.
pub(super) fn prepare(
    ctx: &Ctx,
    command: &[OsString],
    allow_loader: bool,
) -> Result<Prepared, CliError> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| CliError::msg("no command given"))?;
    let linked = linked(ctx)?;
    let token = ctx.token()?;
    let access = unlock(ctx, &token, &linked)?;
    let remote = trusted_head(ctx, &token, &linked, &access)?;

    let dupes = remote.document.duplicate_names();
    if !dupes.is_empty() {
        return Err(CliError::msg(format!(
            "duplicate names ({}); other tools disagree on which one wins. Keep one of each, push, then run again.",
            dupes.join(", ")
        )));
    }

    let (held_back, passed): (Vec<_>, Vec<_>) = remote
        .document
        .entries()
        .iter()
        .partition(|e| !allow_loader && is_loader_variable(&e.name));
    let mut child = Command::new(program);
    child
        .args(args)
        .env_remove(TOKEN_ENV)
        .env_remove(RECOVERY_KEY_ENV)
        .envs(passed.iter().map(|e| (e.name.as_str(), e.value.as_str())));
    let secrets = passed
        .iter()
        .filter(|e| e.entry_type == EntryType::Secret)
        .map(|e| (e.name.clone(), Zeroizing::new(e.value.clone())))
        .collect();
    Ok(Prepared {
        child,
        program: program.to_string_lossy().into_owned(),
        secrets,
        held_back: held_back.iter().map(|e| e.name.clone()).collect(),
    })
}

/// `oqalis run -- <command>`: see [`prepare`].
pub fn run(ctx: &Ctx, command: &[OsString], allow_loader: bool) -> Result<ExitCode, CliError> {
    // `exec` never returns, so nothing is dropped after it: everything
    // `prepare` decrypted is gone when it returns, and the secret copies are
    // wiped here. The command only gets its own copies.
    let Prepared {
        child,
        program,
        secrets,
        held_back,
    } = prepare(ctx, command, allow_loader)?;
    drop(secrets);
    if !held_back.is_empty() {
        eprintln!(
            "warning: not passing {} to the command: they change which code a program loads. \
             Use `--allow-loader-vars` if this snapshot is meant to set them.",
            held_back.join(", ")
        );
    }
    start(child, &program)
}

/// Replaces this process with the command, so signals and the exit status are
/// the command's own.
#[cfg(unix)]
fn start(mut child: Command, program: &str) -> Result<ExitCode, CliError> {
    use std::os::unix::process::CommandExt;
    let error = child.exec();
    Err(CliError::msg(format!("cannot run `{program}`: {error}")))
}

#[cfg(not(unix))]
fn start(mut child: Command, program: &str) -> Result<ExitCode, CliError> {
    let status = child
        .status()
        .map_err(|e| CliError::msg(format!("cannot run `{program}`: {e}")))?;
    let code = status.code().unwrap_or(1);
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loader_variables_are_recognised() {
        for name in [
            "PATH",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "NODE_OPTIONS",
            "BASH_ENV",
            "node_options",
            "NPM_CONFIG_NODE_OPTIONS",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "HOME",
            "ZDOTDIR",
        ] {
            assert!(is_loader_variable(name), "{name}");
        }
        for name in [
            "DATABASE_URL",
            "API_KEY",
            "PORT",
            "PATH_PREFIX",
            "MY_PATH",
            "LDAP_URL",
        ] {
            assert!(!is_loader_variable(name), "{name}");
        }
    }
}
