//! Local classification suggestions. The user confirms or overrides each one;
//! the type is a display and handling policy, never an encryption tier.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryType {
    /// Masked by default, revealed only on explicit request.
    Secret,
    /// May be shown after the vault is unlocked.
    Variable,
}

impl EntryType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Variable => "variable",
        }
    }
}

const SECRET_PATTERNS: &[&str] = &[
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "TOKEN",
    "PRIVATE_KEY",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "CREDENTIAL",
    "DATABASE_URL",
    "DSN",
    "AUTH",
    "SESSION",
    "COOKIE",
    "SALT",
    "SIGNING",
    "WEBHOOK",
];

const VARIABLE_NAMES: &[&str] = &[
    "APP_ENV",
    "APP_PORT",
    "PORT",
    "LOG_LEVEL",
    "NODE_ENV",
    "RUST_LOG",
    "TZ",
];

/// Suggests a type for a name (case-insensitive). Unknown names are secrets.
pub fn suggest_type(name: &str) -> EntryType {
    let upper = name.to_ascii_uppercase();
    if SECRET_PATTERNS.iter().any(|p| upper.contains(p)) {
        EntryType::Secret
    } else if VARIABLE_NAMES.contains(&upper.as_str()) {
        EntryType::Variable
    } else {
        EntryType::Secret
    }
}
