//! Where the CLI keeps state.
//!
//! - Secrets (the CLI token and vault keys) go only to the OS keychain. When the
//!   keychain is unavailable the command fails; nothing falls back to a file.
//! - Non-secret settings (API URL, workspace, token id, email) go to a small
//!   JSON file in the user's config directory, readable by the user only.

use std::collections::BTreeMap;
use std::path::PathBuf;

use reqwest::Url;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

const SERVICE: &str = "oqalis";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("the OS keychain is unavailable ({0}); OQALIS never stores credentials anywhere else")]
    Keychain(String),
    #[error("could not read or write the config file {path}: {reason}")]
    Config { path: String, reason: String },
}

/// Secret storage. The real implementation is the OS keychain; tests use memory.
pub trait SecretStore {
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, StoreError>;
    fn set(&self, key: &str, value: &str) -> Result<(), StoreError>;
    /// Deleting a missing entry is not an error.
    fn delete(&self, key: &str) -> Result<(), StoreError>;
}

/// macOS Keychain, Windows Credential Manager or the Linux Secret Service.
pub struct Keychain;

impl Keychain {
    fn entry(key: &str) -> Result<keyring::Entry, StoreError> {
        keyring::Entry::new(SERVICE, key).map_err(|e| StoreError::Keychain(e.to_string()))
    }
}

impl SecretStore for Keychain {
    fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, StoreError> {
        match Self::entry(key)?.get_password() {
            Ok(v) => Ok(Some(Zeroizing::new(v))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(StoreError::Keychain(e.to_string())),
        }
    }

    fn set(&self, key: &str, value: &str) -> Result<(), StoreError> {
        Self::entry(key)?
            .set_password(value)
            .map_err(|e| StoreError::Keychain(e.to_string()))
    }

    fn delete(&self, key: &str) -> Result<(), StoreError> {
        match Self::entry(key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(StoreError::Keychain(e.to_string())),
        }
    }
}

fn host_of(api: &Url) -> String {
    match (api.host_str(), api.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_owned(),
        _ => "unknown".to_owned(),
    }
}

/// Keychain entry for the CLI token of one API.
pub fn token_key(api: &Url) -> String {
    format!("cli-token@{}", host_of(api))
}

/// Keychain entry for one workspace's vault key.
pub fn vault_key_key(api: &Url, workspace_id: Uuid) -> String {
    format!("vault-key@{}/{workspace_id}", host_of(api))
}

/// Non-secret settings remembered between commands.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_expires_at: Option<String>,
}

/// `OQALIS_CONFIG_DIR`, else the platform config directory plus `oqalis`.
pub fn config_dir() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(dir) = env("OQALIS_CONFIG_DIR") {
        return Some(dir);
    }
    if cfg!(windows) {
        return env("APPDATA").map(|d| d.join("oqalis"));
    }
    env("XDG_CONFIG_HOME")
        .or_else(|| env("HOME").map(|h| h.join(".config")))
        .map(|d| d.join("oqalis"))
}

fn file_path(name: &str) -> Result<PathBuf, StoreError> {
    config_dir()
        .map(|d| d.join(name))
        .ok_or_else(|| StoreError::Config {
            path: "(unknown)".to_owned(),
            reason: "no home or config directory; set OQALIS_CONFIG_DIR".to_owned(),
        })
}

/// Reads a JSON file from the config directory; a missing file is the default.
fn load_json<T: DeserializeOwned + Default>(name: &str) -> Result<T, StoreError> {
    let path = file_path(name)?;
    let err = |reason: String| StoreError::Config {
        path: path.display().to_string(),
        reason,
    };
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| err(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(err(e.to_string())),
    }
}

/// Writes atomically; the directory is 0700 and the file 0600 on Unix.
fn save_json<T: Serialize>(name: &str, value: &T) -> Result<(), StoreError> {
    let path = file_path(name)?;
    let err = |reason: String| StoreError::Config {
        path: path.display().to_string(),
        reason,
    };
    let dir = path
        .parent()
        .ok_or_else(|| err("no parent directory".to_owned()))?;
    std::fs::create_dir_all(dir).map_err(|e| err(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| err(e.to_string()))?;
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| err(e.to_string()))?;
    write_atomic(&path, &bytes).map_err(|e| err(e.to_string()))
}

impl Config {
    pub fn load() -> Result<Self, StoreError> {
        load_json("config.json")
    }

    pub fn save(&self) -> Result<(), StoreError> {
        save_json("config.json", self)
    }
}

/// What this device last saw of each environment. Used to refuse overwriting
/// unpulled remote changes or unpushed local edits, and to detect rollbacks.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncState {
    #[serde(default)]
    pub environments: BTreeMap<Uuid, EnvState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvState {
    pub snapshot_id: Uuid,
    pub revision: i64,
    /// Keyed fingerprint of the local file as last synced (see `file_fingerprint`).
    pub file_fingerprint: Option<String>,
}

impl SyncState {
    pub fn load() -> Result<Self, StoreError> {
        load_json("state.json")
    }

    pub fn save(&self) -> Result<(), StoreError> {
        save_json("state.json", self)
    }
}

/// Writes `bytes` to `path` via a private temporary file in the same directory
/// and an atomic rename. The result is 0600 on Unix.
pub fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("no file name"))?
        .to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.oqalis-tmp"));
    let result = write_private(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(unix)]
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(not(unix))]
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

#[cfg(test)]
pub mod memory {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use super::*;

    #[derive(Default)]
    pub struct MemoryStore(pub RefCell<HashMap<String, String>>);

    impl SecretStore for MemoryStore {
        fn get(&self, key: &str) -> Result<Option<Zeroizing<String>>, StoreError> {
            Ok(self.0.borrow().get(key).cloned().map(Zeroizing::new))
        }

        fn set(&self, key: &str, value: &str) -> Result<(), StoreError> {
            self.0.borrow_mut().insert(key.to_owned(), value.to_owned());
            Ok(())
        }

        fn delete(&self, key: &str) -> Result<(), StoreError> {
            self.0.borrow_mut().remove(key);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_scoped_by_api_host_and_workspace() {
        let a = Url::parse("https://api.oqalis.my.id").unwrap();
        let b = Url::parse("http://127.0.0.1:8080").unwrap();
        let ws = Uuid::nil();
        assert_eq!(token_key(&a), "cli-token@api.oqalis.my.id");
        assert_eq!(token_key(&b), "cli-token@127.0.0.1:8080");
        assert_eq!(
            vault_key_key(&a, ws),
            "vault-key@api.oqalis.my.id/00000000-0000-0000-0000-000000000000"
        );
    }

    #[test]
    fn config_never_has_secret_fields() {
        // The config file is not secret storage; unknown fields are refused so a
        // token can never be smuggled into it by an older or newer version.
        let err = serde_json::from_str::<Config>(r#"{"token":"oqc_x"}"#);
        assert!(err.is_err());
        let json = serde_json::to_string(&Config::default()).unwrap();
        assert_eq!(json, "{}");
    }
}
