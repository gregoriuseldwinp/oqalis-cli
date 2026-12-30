//! Vault links (`protocol/crypto-v2.md` section 7): an unlocked device hands
//! the user's vault key to a new device. The server relays only a commitment,
//! a nonce, a public key and ciphertext; the user compares a six-digit code.

use std::fmt;

use oqalis_protocol::{
    CRYPTO_VERSION, LINK_NONCE_LEN, LINK_SEALED_LEN, link_commitment, link_info, link_sas,
};
use uuid::Uuid;

use crate::environment::PublicKey;
use crate::hpke::{self, SealFailed, SecretKey};
use crate::{KEY_LEN, RngUnavailable, VaultKey, random};

/// The new device's one-time key pair. Only its commitment is sent at first.
pub struct LinkRequest {
    secret: SecretKey,
    public: PublicKey,
}

/// The sealed vault key did not open: it was sealed for another link, user or
/// vault version, or to another key, or it was modified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the linked vault key failed authentication")]
pub struct LinkError;

impl LinkRequest {
    pub fn generate() -> Result<Self, RngUnavailable> {
        let secret = SecretKey::generate()?;
        let public = secret
            .public()
            .expect("every 32-byte string is an X25519 private key");
        Ok(Self { secret, public })
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        let secret = SecretKey::from_bytes(bytes);
        let public = secret.public().expect("public key");
        Self { secret, public }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn commitment(&self) -> [u8; 32] {
        link_commitment(&self.public)
    }

    /// The code this device shows once the approver's nonce arrived.
    pub fn sas(&self, link_id: Uuid, approver_nonce: &[u8]) -> String {
        link_sas(link_id, &self.public, approver_nonce)
    }

    /// Opens the vault key the approver sealed for this link.
    pub fn open(
        &self,
        user_id: Uuid,
        link_id: Uuid,
        vault_version: i32,
        enc: &[u8],
        sealed_key: &[u8],
    ) -> Result<VaultKey, LinkError> {
        let enc: &PublicKey = enc.try_into().map_err(|_| LinkError)?;
        if sealed_key.len() != LINK_SEALED_LEN {
            return Err(LinkError);
        }
        let info = link_info(CRYPTO_VERSION, user_id, link_id, vault_version);
        let opened =
            hpke::open(enc, &self.secret, None, &info, sealed_key).map_err(|_| LinkError)?;
        let bytes: [u8; KEY_LEN] = opened.as_slice().try_into().map_err(|_| LinkError)?;
        Ok(VaultKey::from_bytes(bytes))
    }
}

impl fmt::Debug for LinkRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkRequest(..)")
    }
}

/// The approver's nonce, chosen only after the commitment is fixed.
pub fn link_nonce() -> Result<[u8; LINK_NONCE_LEN], RngUnavailable> {
    Ok(*random::<LINK_NONCE_LEN>()?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LinkSealError {
    #[error(transparent)]
    Rng(#[from] RngUnavailable),
    /// Not a usable X25519 public key (a low-order point).
    #[error("the new device's public key is not usable")]
    PublicKey,
}

/// Approver side: seals the vault key to the revealed public key. Call only
/// after the user confirmed that both devices show the same code.
pub fn seal_link(
    vault_key: &VaultKey,
    requester_public: &PublicKey,
    user_id: Uuid,
    link_id: Uuid,
    vault_version: i32,
) -> Result<(PublicKey, Vec<u8>), LinkSealError> {
    let info = link_info(CRYPTO_VERSION, user_id, link_id, vault_version);
    hpke::seal(requester_public, None, &info, vault_key.expose_bytes()).map_err(|e| match e {
        SealFailed::Rng => LinkSealError::Rng(RngUnavailable),
        SealFailed::Crypto => LinkSealError::PublicKey,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_bindings() {
        let vault = VaultKey::generate().unwrap();
        let request = LinkRequest::generate().unwrap();
        let (user, link) = (Uuid::new_v4(), Uuid::new_v4());
        let nonce = link_nonce().unwrap();
        assert_eq!(
            request.sas(link, &nonce),
            link_sas(link, request.public_key(), &nonce)
        );
        assert_eq!(request.commitment(), link_commitment(request.public_key()));

        let (enc, sealed) = seal_link(&vault, request.public_key(), user, link, 2).unwrap();
        let opened = request.open(user, link, 2, &enc, &sealed).unwrap();
        assert_eq!(opened.expose_bytes(), vault.expose_bytes());

        assert!(
            request
                .open(Uuid::new_v4(), link, 2, &enc, &sealed)
                .is_err()
        );
        assert!(
            request
                .open(user, Uuid::new_v4(), 2, &enc, &sealed)
                .is_err()
        );
        assert!(request.open(user, link, 1, &enc, &sealed).is_err());
        let other = LinkRequest::generate().unwrap();
        assert!(other.open(user, link, 2, &enc, &sealed).is_err());
    }
}
