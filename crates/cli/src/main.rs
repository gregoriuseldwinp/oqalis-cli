//! `oqalis`: end-to-end encrypted .env sync.

mod api;
mod commands;
mod error;
mod link;
mod prompt;
mod store;

use std::ffi::OsString;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use oqalis_document::EntryType;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api::{Api, DEFAULT_API_URL, parse_api_url};
use crate::error::CliError;
use crate::store::{Config, Keychain, SecretStore, token_key};

#[derive(Parser)]
#[command(
    name = "oqalis",
    version,
    about = "End-to-end encrypted .env sync",
    after_help = "Environment (CI and servers, instead of the OS keychain):\n  \
        OQALIS_TOKEN         access token created in the dashboard\n  \
        OQALIS_RECOVERY_KEY  recovery key that unlocks the vault for this run\n  \
        OQALIS_PINS          file from `oqalis keys export`: the member keys to trust"
)]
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
    /// List the workspaces this sign-in can use, with your role in each.
    Workspaces,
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
    /// List the entries of the latest snapshot. Secrets are masked.
    List {
        /// Show secret values too.
        #[arg(long)]
        reveal: bool,
        /// Only entries of this type.
        #[arg(long = "type", value_enum)]
        entry_type: Option<TypeArg>,
    },
    /// Print one value from the latest snapshot.
    Get { name: String },
    /// Compare the linked .env with the latest snapshot. Names only by default.
    Diff {
        /// Show the values that differ.
        #[arg(long)]
        reveal: bool,
    },
    /// Mark entries as secret (masked) or variable (shown).
    ///
    /// Without names: review every entry in the terminal, or print the current
    /// types when scripted. A change is pushed as a new snapshot.
    Classify {
        /// Entry to mark as secret. Repeatable.
        #[arg(long, value_name = "NAME")]
        secret: Vec<String>,
        /// Entry to mark as variable. Repeatable.
        #[arg(long, value_name = "NAME")]
        variable: Vec<String>,
    },
    /// Make an earlier revision the latest again, as a new snapshot.
    Restore {
        revision: i64,
        /// Overwrite local changes that were never pushed, or remote changes this
        /// device has not pulled.
        #[arg(long)]
        force: bool,
    },
    /// Run a command with the latest snapshot in its environment; no file is written.
    Run {
        /// Also pass entries that change which code a program loads (PATH,
        /// LD_PRELOAD, NODE_OPTIONS, ...). They are held back by default.
        #[arg(long)]
        allow_loader_vars: bool,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<OsString>,
    },
    /// Create, recover or inspect the vault key.
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
    /// Show key fingerprints; trust a member's key or deliver environment keys.
    Keys {
        #[command(subcommand)]
        command: Option<KeysCommand>,
    },
    /// Set up this project in one go: sign in, vault, link, .gitignore, first push.
    Init,
    /// What is set up here and the next step, and who has to take it.
    Doctor,
    /// Instructions for AI coding assistants; `--write` adds them to AGENTS.md.
    Agent {
        /// Add or update the instructions in this project's AGENTS.md (and
        /// CLAUDE.md, .cursorrules and the like, where they exist).
        #[arg(long)]
        write: bool,
    },
    /// Serve AI coding assistants over the Model Context Protocol (stdio):
    /// names and status, never a secret value. Running commands is off
    /// unless you allow it here.
    Mcp {
        /// A command the assistant may run with the variables, exactly as
        /// written (repeatable), e.g. --run "npm test". Nothing else runs.
        #[arg(long = "run", value_name = "COMMAND")]
        run: Vec<String>,
    },
    /// The signed membership: who belongs to the workspace and reaches what.
    Roster {
        #[command(subcommand)]
        command: Option<RosterCommand>,
    },
    /// Values set in the dashboard without reading any (write-only updates).
    Updates {
        #[command(subcommand)]
        command: Option<UpdatesCommand>,
    },
}

#[derive(Subcommand)]
enum KeysCommand {
    /// Create your account's key pair if it has none (needs a fresh sign-in).
    Init {
        #[arg(long)]
        email: Option<String>,
    },
    /// Accept a member's new key after comparing its fingerprint with them.
    Trust { email: String },
    /// Forget the keys this device trusted for a member (accepted by mistake).
    Forget { email: String },
    /// Print the keys this device trusts, as a pins file for OQALIS_PINS in CI.
    Export,
    /// Give environment keys you hold to members who were granted access.
    Deliver {
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RosterCommand {
    /// Sign the membership, or the changes since it was last signed (owners and admins).
    Sign {
        /// Sign without asking; for scripts.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum UpdatesCommand {
    /// Let the dashboard set values for the linked environment (needs a fresh sign-in).
    Enable {
        #[arg(long)]
        email: Option<String>,
        /// Replace the existing deposit key.
        #[arg(long)]
        rotate: bool,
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
    /// Unlock the vault on this device from one that already has the key.
    Link,
    /// Hand the vault key to a device that is running `vault link`.
    Approve,
    /// Show whether the vault exists and whether this device holds its key.
    Status,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum TypeArg {
    Secret,
    Variable,
}

/// Set on a CI runner or server: the access token created in the dashboard.
pub const TOKEN_ENV: &str = "OQALIS_TOKEN";
/// Set next to `OQALIS_TOKEN`: unlocks the vault for one run, without a keychain.
pub const RECOVERY_KEY_ENV: &str = "OQALIS_RECOVERY_KEY";

/// Credentials handed over in the environment instead of the OS keychain. They
/// are used for the current command only and never stored.
#[derive(Default)]
pub struct EnvCredentials {
    pub token: Option<Zeroizing<String>>,
    pub recovery_key: Option<Zeroizing<String>>,
}

impl EnvCredentials {
    fn from_env() -> Self {
        let read = |name: &str| {
            std::env::var(name)
                .ok()
                .map(Zeroizing::new)
                .filter(|v| !v.trim().is_empty())
        };
        Self {
            token: read(TOKEN_ENV),
            recovery_key: read(RECOVERY_KEY_ENV),
        }
    }
}

/// What every command works with.
pub struct Ctx {
    pub api: Api,
    pub config: Config,
    pub store: Box<dyn SecretStore>,
    pub env: EnvCredentials,
    /// This process works for an AI assistant (the MCP server, or a command
    /// it started): it shows no values and changes nothing.
    pub for_assistant: bool,
}

impl Ctx {
    /// `OQALIS_TOKEN` if set, else the stored CLI token for the current API.
    pub fn token(&self) -> Result<Zeroizing<String>, CliError> {
        if let Some(token) = &self.env.token {
            return Ok(Zeroizing::new(token.trim().to_owned()));
        }
        self.store
            .get(&token_key(self.api.base()))?
            .ok_or(CliError::NotSignedIn)
    }

    /// The workspace of the current credential. An `OQALIS_TOKEN` is bound to
    /// one workspace, which the server names; nothing remembered applies to it.
    pub fn workspace(&self) -> Result<Uuid, CliError> {
        let Some(token) = &self.env.token else {
            return self.config.workspace_id.ok_or(CliError::NotSignedIn);
        };
        match self.api.workspaces(token.trim())?.as_slice() {
            [only] => Ok(only.id),
            _ => Err(CliError::msg(format!(
                "{TOKEN_ENV} is not an access token bound to one workspace"
            ))),
        }
    }
}

/// Everything a command works with: the API, the config as it is now, the
/// keychain and the credentials from the environment.
fn context(api_url: Option<&str>, for_assistant: bool) -> Result<Ctx, CliError> {
    let config = Config::load()?;
    let raw = api_url
        .map(str::to_owned)
        .or_else(|| config.api_url.clone())
        .unwrap_or_else(|| DEFAULT_API_URL.to_owned());
    let insecure_loopback = std::env::var("OQALIS_INSECURE_LOOPBACK").is_ok_and(|v| v == "true");
    let base = parse_api_url(&raw, insecure_loopback)
        .map_err(|e| CliError::msg(format!("API URL: {e}")))?;
    Ok(Ctx {
        api: Api::new(base, for_assistant)?,
        config,
        store: Box::new(Keychain),
        env: EnvCredentials::from_env(),
        for_assistant,
    })
}

fn run(cli: Cli) -> Result<ExitCode, CliError> {
    // Needs neither a sign-in nor a config directory: an assistant may run it
    // anywhere to learn how to behave.
    if let Command::Agent { write } = cli.command {
        return commands::agent::agent(write).map(|()| ExitCode::SUCCESS);
    }
    // The MCP server, and the commands it starts for its read tools.
    let for_assistant = matches!(cli.command, Command::Mcp { .. })
        || std::env::var(commands::mcp::CLIENT_ENV).is_ok_and(|v| v == "mcp");
    let api_url = cli.api_url.clone();
    let context = move || context(api_url.as_deref(), for_assistant);
    if let Command::Mcp { run } = &cli.command {
        // Built again for every call: sign-in and link may change meanwhile.
        return commands::mcp::serve(&context, run).map(|()| ExitCode::SUCCESS);
    }
    // A command started for an assistant only ever reads, and only what has
    // no values in it. Anything else is the person's to run.
    if for_assistant
        && !matches!(
            cli.command,
            Command::Whoami
                | Command::Status
                | Command::Doctor
                | Command::List { reveal: false, .. }
                | Command::History { .. }
        )
    {
        return Err(CliError::msg(
            "this command is not available to an AI assistant; the person runs it themselves",
        ));
    }
    let mut ctx = context()?;

    match cli.command {
        Command::Run {
            allow_loader_vars,
            command,
        } => return commands::run::run(&ctx, &command, allow_loader_vars),
        Command::Login {
            password,
            email,
            workspace,
        } => commands::auth::login(&mut ctx, password, email, workspace),
        Command::Logout { forget_vault_key } => commands::auth::logout(&mut ctx, forget_vault_key),
        Command::Whoami => commands::auth::whoami(&ctx),
        Command::Workspaces => commands::auth::workspaces(&ctx),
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
        Command::List { reveal, entry_type } => commands::entries::list(
            &ctx,
            reveal,
            entry_type.map(|t| match t {
                TypeArg::Secret => EntryType::Secret,
                TypeArg::Variable => EntryType::Variable,
            }),
        ),
        Command::Get { name } => commands::entries::get(&ctx, &name),
        Command::Diff { reveal } => commands::entries::diff(&ctx, reveal),
        Command::Classify { secret, variable } => {
            commands::entries::classify(&ctx, &secret, &variable)
        }
        Command::Restore { revision, force } => commands::entries::restore(&ctx, revision, force),
        Command::Vault { command } => match command {
            VaultCommand::Init { email } => commands::vault::init(&mut ctx, email),
            VaultCommand::Recover => commands::vault::recover(&ctx),
            VaultCommand::Link => commands::vault::link(&ctx),
            VaultCommand::Approve => commands::vault::approve(&ctx),
            VaultCommand::Status => commands::vault::status(&ctx),
        },
        Command::Keys { command } => match command {
            None => commands::keys::show(&ctx),
            Some(KeysCommand::Init { email }) => commands::keys::init(&ctx, email),
            Some(KeysCommand::Trust { email }) => commands::keys::trust(&ctx, &email),
            Some(KeysCommand::Forget { email }) => commands::keys::forget(&ctx, &email),
            Some(KeysCommand::Export) => commands::keys::export(&ctx),
            Some(KeysCommand::Deliver { yes }) => commands::keys::deliver(&ctx, yes),
        },
        Command::Init => commands::setup::init(&mut ctx),
        Command::Doctor => commands::setup::doctor(&ctx),
        Command::Agent { write } => commands::agent::agent(write),
        Command::Mcp { .. } => unreachable!("served above"),
        Command::Roster { command } => match command {
            None => commands::roster::status(&ctx),
            Some(RosterCommand::Sign { yes }) => commands::roster::sign(&ctx, yes),
        },
        Command::Updates { command } => match command {
            None => commands::updates::status(&ctx),
            Some(UpdatesCommand::Enable { email, rotate }) => {
                commands::updates::enable(&ctx, email, rotate)
            }
        },
    }
    .map(|()| ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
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
            api: Api::new(base.clone(), false).unwrap(),
            config: Config::default(),
            store: Box::new(store::memory::MemoryStore::default()),
            env: EnvCredentials::default(),
            for_assistant: false,
        };
        assert!(matches!(ctx.token(), Err(CliError::NotSignedIn)));
        assert!(matches!(ctx.workspace(), Err(CliError::NotSignedIn)));

        ctx.store.set("cli-token@other.test", "oqc_other").unwrap();
        assert!(matches!(ctx.token(), Err(CliError::NotSignedIn)));
        ctx.store.set(&token_key(&base), "oqc_mine").unwrap();
        assert_eq!(ctx.token().unwrap().as_str(), "oqc_mine");

        // A token from the environment wins and never touches the store.
        let ctx = Ctx {
            env: EnvCredentials {
                token: Some(Zeroizing::new(" oqc_env\n".to_owned())),
                recovery_key: None,
            },
            ..ctx
        };
        assert_eq!(ctx.token().unwrap().as_str(), "oqc_env");
    }

    #[test]
    fn run_takes_the_command_after_a_double_dash() {
        assert!(Cli::try_parse_from(["oqalis", "run"]).is_err());
        let cli = Cli::try_parse_from(["oqalis", "run", "--", "npm", "start", "--port=1"]).unwrap();
        let Command::Run { command, .. } = cli.command else {
            panic!("not run");
        };
        assert_eq!(command, ["npm", "start", "--port=1"]);
    }

    #[test]
    fn classify_names_are_repeatable() {
        let cli = Cli::try_parse_from([
            "oqalis",
            "classify",
            "--variable",
            "PORT",
            "--variable",
            "LOG_LEVEL",
            "--secret",
            "API_KEY",
        ])
        .unwrap();
        let Command::Classify { secret, variable } = cli.command else {
            panic!("not classify");
        };
        assert_eq!(variable, ["PORT", "LOG_LEVEL"]);
        assert_eq!(secret, ["API_KEY"]);
    }

    #[test]
    fn keys_and_updates_work_without_a_subcommand() {
        let cli = Cli::try_parse_from(["oqalis", "keys"]).unwrap();
        assert!(matches!(cli.command, Command::Keys { command: None }));
        let cli = Cli::try_parse_from(["oqalis", "keys", "deliver", "--yes"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Keys {
                command: Some(KeysCommand::Deliver { yes: true })
            }
        ));
        let cli = Cli::try_parse_from(["oqalis", "updates", "enable", "--rotate"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Updates {
                command: Some(UpdatesCommand::Enable { rotate: true, .. })
            }
        ));
        assert!(Cli::try_parse_from(["oqalis", "vault", "approve"]).is_ok());
    }

    #[test]
    fn email_flag_requires_password_login() {
        assert!(Cli::try_parse_from(["oqalis", "login", "--email", "a@b.c"]).is_err());
        assert!(Cli::try_parse_from(["oqalis", "login", "--password", "--email", "a@b.c"]).is_ok());
    }
}
