//! `oqalis`: end-to-end encrypted .env sync.

mod api;
mod commands;
mod error;
mod link;
mod prompt;
mod store;

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api::{Api, DEFAULT_API_URL, parse_api_url};
use crate::error::CliError;
use crate::store::{Config, Keychain, SecretStore, token_key};

#[derive(Parser)]
#[command(name = "oqalis", version, about = "End-to-end encrypted .env sync")]
struct Cli {
    /// API base URL. Defaults to the one remembered at login, then the OQALIS beta.
    #[arg(long, env = "OQALIS_API_URL", global = true)]
    api_url: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign this device in. Default: approve a code in the dashboard.
    Login {
        /// Sign in here with email, password and the emailed code instead.
        #[arg(long)]
        password: bool,
        /// Account email (with --password).
        #[arg(long, requires = "password")]
        email: Option<String>,
        /// Workspace to bind the token to (with --password). Default: personal.
        #[arg(long, requires = "password")]
        workspace: Option<Uuid>,
    },
    /// Revoke and remove this device's token.
    Logout {
        /// Also remove the vault key from this device's keychain.
        #[arg(long)]
        forget_vault_key: bool,
    },
    /// Show the signed-in account and this device's state.
    Whoami,
    /// Link this directory to a project environment (writes .oqalis.json).
    Link {
        #[arg(long)]
        project: Option<String>,
        #[arg(long = "env")]
        environment: Option<String>,
        /// Dotenv file, relative to this directory.
        #[arg(long, default_value = ".env")]
        file: String,
        /// Create the project or environment if it does not exist.
        #[arg(long)]
        create: bool,
    },
    /// Encrypt the linked .env and push it as a new snapshot.
    Push {
        /// Overwrite remote changes this device has not pulled.
        #[arg(long)]
        force: bool,
    },
    /// Pull and decrypt the latest snapshot into the linked .env.
    Pull {
        /// Overwrite local changes that were never pushed, or accept a head that
        /// does not descend from what this device last saw.
        #[arg(long)]
        force: bool,
    },
    /// Compare the linked .env with the remote.
    Status,
    /// List snapshots of the linked environment (metadata only).
    History {
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Create, recover or inspect the vault key.
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
}

#[derive(Subcommand)]
enum VaultCommand {
    /// Create the vault and show its recovery key once (needs a fresh sign-in).
    Init {
        #[arg(long)]
        email: Option<String>,
    },
    /// Unlock the vault on this device with your recovery key.
    Recover,
    /// Show whether the vault exists and whether this device holds its key.
    Status,
}

/// What every command works with.
pub struct Ctx {
    pub api: Api,
    pub config: Config,
    pub store: Box<dyn SecretStore>,
}

impl Ctx {
    /// The stored CLI token for the current API.
    pub fn token(&self) -> Result<Zeroizing<String>, CliError> {
        self.store
            .get(&token_key(self.api.base()))?
            .ok_or(CliError::NotSignedIn)
    }

    pub fn workspace(&self) -> Result<Uuid, CliError> {
        self.config.workspace_id.ok_or(CliError::NotSignedIn)
    }
}

fn run(cli: Cli) -> Result<(), CliError> {
    let config = Config::load()?;
    let raw = cli
        .api_url
        .or_else(|| config.api_url.clone())
        .unwrap_or_else(|| DEFAULT_API_URL.to_owned());
    let insecure_loopback = std::env::var("OQALIS_INSECURE_LOOPBACK").is_ok_and(|v| v == "true");
    let base = parse_api_url(&raw, insecure_loopback)
        .map_err(|e| CliError::msg(format!("API URL: {e}")))?;
    let mut ctx = Ctx {
        api: Api::new(base)?,
        config,
        store: Box::new(Keychain),
    };

    match cli.command {
        Command::Login {
            password,
            email,
            workspace,
        } => commands::auth::login(&mut ctx, password, email, workspace),
        Command::Logout { forget_vault_key } => commands::auth::logout(&mut ctx, forget_vault_key),
        Command::Whoami => commands::auth::whoami(&ctx),
        Command::Link {
            project,
            environment,
            file,
            create,
        } => commands::sync::link_dir(&ctx, project, environment, file, create),
        Command::Push { force } => commands::sync::push(&ctx, force),
        Command::Pull { force } => commands::sync::pull(&ctx, force),
        Command::Status => commands::sync::status(&ctx),
        Command::History { limit } => commands::sync::history(&ctx, limit),
        Command::Vault { command } => match command {
            VaultCommand::Init { email } => commands::vault::init(&mut ctx, email),
            VaultCommand::Recover => commands::vault::recover(&ctx),
            VaultCommand::Status => commands::vault::status(&ctx),
        },
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn token_is_looked_up_per_api_and_required() {
        let base = parse_api_url("https://api.example.test", false).unwrap();
        let ctx = Ctx {
            api: Api::new(base.clone()).unwrap(),
            config: Config::default(),
            store: Box::new(store::memory::MemoryStore::default()),
        };
        assert!(matches!(ctx.token(), Err(CliError::NotSignedIn)));
        assert!(matches!(ctx.workspace(), Err(CliError::NotSignedIn)));

        ctx.store.set("cli-token@other.test", "oqc_other").unwrap();
        assert!(matches!(ctx.token(), Err(CliError::NotSignedIn)));
        ctx.store.set(&token_key(&base), "oqc_mine").unwrap();
        assert_eq!(ctx.token().unwrap().as_str(), "oqc_mine");
    }

    #[test]
    fn email_flag_requires_password_login() {
        assert!(Cli::try_parse_from(["oqalis", "login", "--email", "a@b.c"]).is_err());
        assert!(Cli::try_parse_from(["oqalis", "login", "--password", "--email", "a@b.c"]).is_ok());
    }
}
