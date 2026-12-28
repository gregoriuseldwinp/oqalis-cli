use oqalis_protocol::{CRYPTO_VERSION, VaultEnvelope};

use crate::{RecoveryKey, VaultKey, kw};

/// The recovery key does not open this vault envelope (wrong key or tampered
/// envelope). Account access or a password reset can never get around this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("this recovery key does not unlock the vault")]
pub struct UnwrapVaultError;

impl UnwrapVaultError {
    /// Stable code, as used in the protocol vectors.
    pub fn code(&self) -> &'static str {
        "reject_unwrap"
    }
}

/// Wraps the vault key under the recovery key for upload. `version` is 1 for the
/// first envelope and `current + 1` for a rewrap.
pub fn wrap_vault_key(recovery: &RecoveryKey, vault_key: &VaultKey, version: i32) -> VaultEnvelope {
    let wrapped = kw::wrap(recovery.expose_bytes(), vault_key.expose_bytes())
        .expect("AES-KW of a 256-bit key under a 256-bit KEK cannot fail");
    VaultEnvelope {
        crypto_version: CRYPTO_VERSION,
        version,
        wrapped_vault_key: wrapped.to_vec(),
    }
}

/// Recovers the vault key on a new device from the server-held envelope.
pub fn unwrap_vault_key(
    recovery: &RecoveryKey,
    envelope: &VaultEnvelope,
) -> Result<VaultKey, UnwrapVaultError> {
    let key =
        kw::unwrap(recovery.expose_bytes(), &envelope.wrapped_vault_key).ok_or(UnwrapVaultError)?;
    Ok(VaultKey::from_bytes(*key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_then_unwrap_round_trips() {
        let recovery = RecoveryKey::generate().unwrap();
        let vault = VaultKey::generate().unwrap();
        let envelope = wrap_vault_key(&recovery, &vault, 1);
        let back = unwrap_vault_key(&recovery, &envelope).unwrap();
        assert_eq!(back.expose_bytes(), vault.expose_bytes());

        let other = RecoveryKey::generate().unwrap();
        assert_eq!(
            unwrap_vault_key(&other, &envelope).unwrap_err(),
            UnwrapVaultError
        );
    }
}
