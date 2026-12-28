//! `.oqalis.json`: binds a project directory to one environment. It holds only
//! IDs, names and the dotenv path, never secrets, so it can be committed.

use std::path::{Component, Path, PathBuf};

use oqalis_crypto::Location;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const LINK_FILE: &str = ".oqalis.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub project: String,
    pub environment: String,
    /// The dotenv file, relative to the directory holding `.oqalis.json`.
    pub file: String,
}

pub struct Linked {
    pub link: Link,
    pub dir: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error("{path}: {reason}")]
    Invalid { path: String, reason: String },
}

/// The dotenv path must stay inside the project: relative, no `..`, no root.
/// A cloned repository's `.oqalis.json` must never make `pull` write elsewhere.
pub fn check_file_path(file: &str) -> Result<(), String> {
    let path = Path::new(file);
    if file.is_empty() || path.is_absolute() {
        return Err("`file` must be a relative path inside the project".to_owned());
    }
    if !path
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err("`file` must not leave the project directory".to_owned());
    }
    Ok(())
}

impl Linked {
    pub fn env_file(&self) -> PathBuf {
        self.dir.join(&self.link.file)
    }

    pub fn location(&self) -> Location {
        Location {
            workspace_id: self.link.workspace_id,
            project_id: self.link.project_id,
            environment_id: self.link.environment_id,
        }
    }
}

/// Finds `.oqalis.json` in `start` or the nearest parent directory.
pub fn find(start: &Path) -> Result<Option<Linked>, LinkError> {
    for dir in start.ancestors() {
        let path = dir.join(LINK_FILE);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(LinkError::Invalid {
                    path: path.display().to_string(),
                    reason: e.to_string(),
                });
            }
        };
        let invalid = |reason: String| LinkError::Invalid {
            path: path.display().to_string(),
            reason,
        };
        let link: Link = serde_json::from_slice(&bytes).map_err(|e| invalid(e.to_string()))?;
        check_file_path(&link.file).map_err(invalid)?;
        return Ok(Some(Linked {
            link,
            dir: dir.to_path_buf(),
        }));
    }
    Ok(None)
}

pub fn write(dir: &Path, link: &Link) -> std::io::Result<PathBuf> {
    let path = dir.join(LINK_FILE);
    let mut bytes = serde_json::to_vec_pretty(link).map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    std::fs::write(&path, bytes)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_path_must_stay_inside_the_project() {
        assert!(check_file_path(".env").is_ok());
        assert!(check_file_path("config/.env.production").is_ok());
        assert!(check_file_path("./.env").is_ok());
        assert!(check_file_path("../.env").is_err());
        assert!(check_file_path("a/../../.ssh/config").is_err());
        assert!(check_file_path("/etc/passwd").is_err());
        assert!(check_file_path("").is_err());
    }

    #[test]
    fn found_from_a_subdirectory_and_validated() {
        let root = std::env::temp_dir().join(format!("oqalis-link-{}", Uuid::new_v4()));
        let sub = root.join("src/deep");
        std::fs::create_dir_all(&sub).unwrap();
        let link = Link {
            workspace_id: Uuid::new_v4(),
            project_id: Uuid::new_v4(),
            environment_id: Uuid::new_v4(),
            project: "api".to_owned(),
            environment: "dev".to_owned(),
            file: ".env".to_owned(),
        };
        write(&root, &link).unwrap();
        let found = find(&sub).unwrap().unwrap();
        assert_eq!(found.link, link);
        assert_eq!(found.env_file(), root.join(".env"));

        let evil = Link {
            file: "../../outside".to_owned(),
            ..link
        };
        write(&root, &evil).unwrap();
        assert!(find(&sub).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
