use serde::{Deserialize, Serialize};

use crate::{CRYPTO_VERSION, ProtocolError, WRAPPED_KEY_LEN, decode_b64url, encode_b64url};

/// Vault key wrapped under the user's offline recovery key with AES-256-KW.
pub const VAULT_ALGORITHM: &str = "A256KW";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEnvelopeWire {
    pub crypto_version: u32,
    pub algorithm: String,
    /// Monotonic per-workspace envelope version; 1 for the initial envelope.
    pub version: i32,
    pub wrapped_vault_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEnvelope {
    pub crypto_version: u32,
    pub version: i32,
    pub wrapped_vault_key: Vec<u8>,
}

impl TryFrom<VaultEnvelopeWire> for VaultEnvelope {
    type Error = ProtocolError;

    fn try_from(w: VaultEnvelopeWire) -> Result<Self, Self::Error> {
        if w.crypto_version != CRYPTO_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if w.algorithm != VAULT_ALGORITHM {
            return Err(ProtocolError::UnsupportedAlgorithm);
        }
        if w.version < 1 {
            return Err(ProtocolError::Range("version"));
        }
        let wrapped_vault_key = decode_b64url(&w.wrapped_vault_key, "wrapped_vault_key")?;
        if wrapped_vault_key.len() != WRAPPED_KEY_LEN {
            return Err(ProtocolError::Length("wrapped_vault_key"));
        }
        Ok(Self {
            crypto_version: w.crypto_version,
            version: w.version,
            wrapped_vault_key,
        })
    }
}

impl From<&VaultEnvelope> for VaultEnvelopeWire {
    fn from(e: &VaultEnvelope) -> Self {
        Self {
            crypto_version: e.crypto_version,
            algorithm: VAULT_ALGORITHM.to_owned(),
            version: e.version,
            wrapped_vault_key: encode_b64url(&e.wrapped_vault_key),
        }
    }
}
