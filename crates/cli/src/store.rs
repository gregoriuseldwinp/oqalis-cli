//! Where the CLI keeps state.
//!
//! - Secrets (the CLI token and vault keys) go only to the OS keychain. When the
//!   keychain is unavailable the command fails; nothing falls back to a file.
//! - Non-secret settings (API URL, workspace, token id, email), sync state and
//!   pinned public keys go to small JSON files in the user's config directory,
//!   readable by the user only.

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

/// Keychain entry for one user's vault key.
pub fn vault_key_key(api: &Url, user_id: Uuid) -> String {
    format!("vault-key@{}/user/{user_id}", host_of(api))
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
    pub user_id: Option<Uuid>,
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

/// Public keys of other members that this device has accepted, per workspace.
/// The server can lie about public keys, so a key is pinned on first use and a
/// different key under the same user and version is never accepted afterwards.
/// Public keys are not secret; the file only has to resist silent changes by
/// the server, which never sees it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pins {
    #[serde(default)]
    pub workspaces: BTreeMap<Uuid, BTreeMap<Uuid, BTreeMap<i32, String>>>,
    /// Loaded from the file named by `OQALIS_PINS`: nothing is added to it.
    #[serde(skip)]
    read_only: bool,
}

/// A CI runner or server has nobody to compare fingerprints. It gets the keys
/// to trust from this file (written by `oqalis keys export` on a device where
/// a person confirmed them) and trusts no other key.
pub const PINS_ENV: &str = "OQALIS_PINS";

impl Pins {
    pub fn load() -> Result<Self, StoreError> {
        let Some(path) = std::env::var_os(PINS_ENV).filter(|p| !p.is_empty()) else {
            return load_json("pins.json");
        };
        let err = |reason: String| StoreError::Config {
            path: PathBuf::from(&path).display().to_string(),
            reason,
        };
        let bytes = std::fs::read(&path).map_err(|e| err(e.to_string()))?;
        let mut pins: Self = serde_json::from_slice(&bytes).map_err(|e| err(e.to_string()))?;
        pins.read_only = true;
        Ok(pins)
    }

    pub fn save(&self) -> Result<(), StoreError> {
        if self.read_only {
            return Ok(());
        }
        save_json("pins.json", self)
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// The pins of one workspace, for `oqalis keys export`.
    pub fn only(&self, workspace_id: Uuid) -> Self {
        Self {
            workspaces: self
                .workspaces
                .get(&workspace_id)
                .map(|w| BTreeMap::from([(workspace_id, w.clone())]))
                .unwrap_or_default(),
            read_only: false,
        }
    }

    /// The pinned key of this user and version, base64url.
    pub fn get(&self, workspace_id: Uuid, user_id: Uuid, version: i32) -> Option<&str> {
        self.workspaces
            .get(&workspace_id)?
            .get(&user_id)?
            .get(&version)
            .map(String::as_str)
    }

    /// Whether any key of this user was pinned before.
    pub fn knows(&self, workspace_id: Uuid, user_id: Uuid) -> bool {
        self.workspaces
            .get(&workspace_id)
            .is_some_and(|w| w.contains_key(&user_id))
    }

    /// Drops every pinned key of this user. Returns whether there was one.
    pub fn forget(&mut self, workspace_id: Uuid, user_id: Uuid) -> bool {
        self.workspaces
            .get_mut(&workspace_id)
            .is_some_and(|w| w.remove(&user_id).is_some())
    }

    pub fn pin(&mut self, workspace_id: Uuid, user_id: Uuid, version: i32, public_key: &str) {
        self.workspaces
            .entry(workspace_id)
            .or_default()
            .entry(user_id)
            .or_default()
            .insert(version, public_key.to_owned());
    }
}

/// The highest key version this device has seen per environment. A server
/// that reports a lower one is serving an older key and is refused.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyVersions {
    #[serde(default)]
    environments: BTreeMap<Uuid, i32>,
}

impl KeyVersions {
    pub fn load() -> Result<Self, StoreError> {
        load_json("key-versions.json")
    }

    pub fn save(&self) -> Result<(), StoreError> {
        save_json("key-versions.json", self)
    }

    /// 0 when this device never saw a key of the environment.
    pub fn get(&self, environment_id: Uuid) -> i32 {
        self.environments.get(&environment_id).copied().unwrap_or(0)
    }

    pub fn set(&mut self, environment_id: Uuid, version: i32) {
        self.environments.insert(environment_id, version);
    }
}

/// Writes `bytes` to `path` via a private temporary file in the same directory
/// and an atomic rename. The result is 0600 on Unix.
///
/// The temporary name is random and created exclusively, so a name planted in
/// advance (a symlink committed to a repository, say) is never written through.
/// The rename replaces `path` itself, also when that is a symlink.
pub fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("no file name"))?
        .to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.{}.oqalis-tmp", Uuid::new_v4().simple()));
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
    // `create_new` is O_CREAT | O_EXCL: it fails on anything already there,
    // including a symlink, instead of following or truncating it.
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(not(unix))]
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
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
    fn keys_are_scoped_by_api_host_and_user() {
        let a = Url::parse("https://api.oqalis.my.id").unwrap();
        let b = Url::parse("http://127.0.0.1:8080").unwrap();
        let user = Uuid::nil();
        assert_eq!(token_key(&a), "cli-token@api.oqalis.my.id");
        assert_eq!(token_key(&b), "cli-token@127.0.0.1:8080");
        assert_eq!(
            vault_key_key(&a, user),
            "vault-key@api.oqalis.my.id/user/00000000-0000-0000-0000-000000000000"
        );
    }

    #[test]
    fn pins_are_per_workspace_user_and_version() {
        let (ws, other_ws, user) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mut pins = Pins::default();
        assert!(!pins.knows(ws, user));
        pins.pin(ws, user, 1, "key-one");
        assert_eq!(pins.get(ws, user, 1), Some("key-one"));
        assert_eq!(pins.get(ws, user, 2), None, "a new version is not trusted");
        assert!(pins.knows(ws, user));
        assert!(
            !pins.knows(other_ws, user),
            "trust does not cross workspaces"
        );
        let back: Pins = serde_json::from_str(&serde_json::to_string(&pins).unwrap()).unwrap();
        assert_eq!(back, pins);
        assert!(pins.forget(ws, user));
        assert!(!pins.forget(ws, user));
        assert!(!pins.knows(ws, user));
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_never_follows_a_planted_symlink() {
        let dir = std::env::temp_dir().join(format!("oqalis-write-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, b"untouched").unwrap();
        // The old predictable temporary name, and the target itself, as symlinks.
        std::os::unix::fs::symlink(&victim, dir.join("..env.oqalis-tmp")).unwrap();
        std::os::unix::fs::symlink(&victim, dir.join(".env")).unwrap();

        write_atomic(&dir.join(".env"), b"SECRET=1\n").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        let meta = std::fs::symlink_metadata(dir.join(".env")).unwrap();
        assert!(meta.file_type().is_file(), "the symlink was replaced");
        assert_eq!(std::fs::read(dir.join(".env")).unwrap(), b"SECRET=1\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn key_versions_default_to_zero() {
        let env = Uuid::new_v4();
        let mut seen = KeyVersions::default();
        assert_eq!(seen.get(env), 0);
        seen.set(env, 3);
        assert_eq!(seen.get(env), 3);
        assert_eq!(seen.get(Uuid::new_v4()), 0);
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
