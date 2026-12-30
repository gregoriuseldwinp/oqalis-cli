//! Vault links (`protocol/crypto-v2.md` section 7): an unlocked device hands
//! the user's vault key to a new device. The server relays only a commitment,
//! a nonce, a public key and ciphertext; the user compares a six-digit code.

use std::fmt;

use oqalis_protocol::{
    CRYPTO_VERSION, LINK_NONCE_LEN, LINK_SEALED_LEN, link_commitment, link_info, link_sas,
    link_sas_v3,
};
use uuid::Uuid;
use zeroize::Zeroizing;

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

    /// The code this device shows when the approver sent its one-time key
    /// with the nonce. It covers that key, so the sealed vault key can only
    /// come from the device whose code the user compared.
    pub fn sas_v3(
        &self,
        link_id: Uuid,
        approver_nonce: &[u8],
        approver_public_key: &PublicKey,
    ) -> String {
        link_sas_v3(link_id, &self.public, approver_nonce, approver_public_key)
    }

    /// Opens the vault key the approver sealed for this link. With
    /// `approver_public_key`, the key the code covered, it opens only if the
    /// holder of that key sealed it (HPKE auth mode); nobody else, the server
    /// included, can produce such a seal. Without it (an approver that
    /// predates the one-time key) anyone could have sealed it.
    pub fn open(
        &self,
        user_id: Uuid,
        link_id: Uuid,
        vault_version: i32,
        approver_public_key: Option<&PublicKey>,
        enc: &[u8],
        sealed_key: &[u8],
    ) -> Result<VaultKey, LinkError> {
        let enc: &PublicKey = enc.try_into().map_err(|_| LinkError)?;
        if sealed_key.len() != LINK_SEALED_LEN {
            return Err(LinkError);
        }
        let info = link_info(CRYPTO_VERSION, user_id, link_id, vault_version);
        let opened = hpke::open(enc, &self.secret, approver_public_key, &info, sealed_key)
            .map_err(|_| LinkError)?;
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        if opened.len() != KEY_LEN {
            return Err(LinkError);
        }
        bytes.copy_from_slice(&opened);
        Ok(VaultKey::from_bytes(*bytes))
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

/// The approving device's one-time key pair for one link. Its public key is
/// sent with the nonce and covered by the code; the vault key is sealed with
/// its private key.
pub struct LinkApprover {
    secret: SecretKey,
    public: PublicKey,
}

impl LinkApprover {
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

    /// The code this device shows once the new device revealed its key.
    pub fn sas(&self, link_id: Uuid, requester_public: &PublicKey, nonce: &[u8]) -> String {
        link_sas_v3(link_id, requester_public, nonce, &self.public)
    }

    /// Seals the vault key to the revealed public key, authenticated with
    /// this one-time key. Call only after the user confirmed that both
    /// devices show the same code.
    pub fn seal(
        &self,
        vault_key: &VaultKey,
        requester_public: &PublicKey,
        user_id: Uuid,
        link_id: Uuid,
        vault_version: i32,
    ) -> Result<(PublicKey, Vec<u8>), LinkSealError> {
        let info = link_info(CRYPTO_VERSION, user_id, link_id, vault_version);
        hpke::seal(
            requester_public,
            Some(&self.secret),
            &info,
            vault_key.expose_bytes(),
        )
        .map_err(|e| match e {
            SealFailed::Rng => LinkSealError::Rng(RngUnavailable),
            SealFailed::Crypto => LinkSealError::PublicKey,
        })
    }

    /// Deterministic core of [`Self::seal`], for the vector tests only.
    #[cfg(test)]
    pub(crate) fn seal_fixed(
        &self,
        vault_key: &VaultKey,
        requester_public: &PublicKey,
        info: &[u8],
        ikm_e: &[u8],
    ) -> (PublicKey, Vec<u8>) {
        hpke::seal_fixed(
            requester_public,
            Some(&self.secret),
            info,
            vault_key.expose_bytes(),
            ikm_e,
        )
        .expect("seal")
    }
}

impl fmt::Debug for LinkApprover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkApprover(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_bindings() {
        let vault = VaultKey::generate().unwrap();
        let request = LinkRequest::generate().unwrap();
        let approver = LinkApprover::generate().unwrap();
        let (user, link) = (Uuid::new_v4(), Uuid::new_v4());
        let nonce = link_nonce().unwrap();
        assert_eq!(
            request.sas(link, &nonce),
            link_sas(link, request.public_key(), &nonce)
        );
        assert_eq!(request.commitment(), link_commitment(request.public_key()));
        // Both devices derive the same code, and it is not the older one.
        let code = approver.sas(link, request.public_key(), &nonce);
        assert_eq!(code, request.sas_v3(link, &nonce, approver.public_key()));
        assert_ne!(code, request.sas(link, &nonce));

        let (enc, sealed) = approver
            .seal(&vault, request.public_key(), user, link, 2)
            .unwrap();
        let a = Some(approver.public_key());
        let opened = request.open(user, link, 2, a, &enc, &sealed).unwrap();
        assert_eq!(opened.expose_bytes(), vault.expose_bytes());

        assert!(
            request
                .open(Uuid::new_v4(), link, 2, a, &enc, &sealed)
                .is_err()
        );
        assert!(
            request
                .open(user, Uuid::new_v4(), 2, a, &enc, &sealed)
                .is_err()
        );
        assert!(request.open(user, link, 1, a, &enc, &sealed).is_err());
        let other = LinkRequest::generate().unwrap();
        assert!(other.open(user, link, 2, a, &enc, &sealed).is_err());
        let mut tampered = sealed.clone();
        tampered[0] ^= 1;
        assert!(request.open(user, link, 2, a, &enc, &tampered).is_err());

        // What the server can make on its own does not open: a seal without
        // the approver's key, or one made with a key of its choosing.
        let info = link_info(CRYPTO_VERSION, user, link, 2);
        let (enc, forged) =
            hpke::seal(request.public_key(), None, &info, vault.expose_bytes()).unwrap();
        assert!(request.open(user, link, 2, a, &enc, &forged).is_err());
        let server = LinkApprover::generate().unwrap();
        let (enc, forged) = server
            .seal(&vault, request.public_key(), user, link, 2)
            .unwrap();
        assert!(request.open(user, link, 2, a, &enc, &forged).is_err());
        // And an authenticated seal is not accepted as an unauthenticated one.
        let (enc, sealed) = approver
            .seal(&vault, request.public_key(), user, link, 2)
            .unwrap();
        assert!(request.open(user, link, 2, None, &enc, &sealed).is_err());

        assert_eq!(format!("{request:?}"), "LinkRequest(..)");
        assert_eq!(format!("{approver:?}"), "LinkApprover(..)");
    }

    #[test]
    fn a_low_order_key_is_refused() {
        let vault = VaultKey::generate().unwrap();
        let approver = LinkApprover::generate().unwrap();
        assert_eq!(
            approver
                .seal(&vault, &[0u8; 32], Uuid::new_v4(), Uuid::new_v4(), 1)
                .unwrap_err(),
            LinkSealError::PublicKey
        );
    }
}
