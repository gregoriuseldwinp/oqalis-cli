//! Signing keys: one versioned Ed25519 key pair per user, separate from the
//! X25519 key pair. It signs statements that other members verify without the
//! server's help, such as who belongs to a workspace. The seed is wrapped
//! under the vault key; the public key is recomputed from it on open, so a
//! server cannot substitute another one.

use std::fmt;

use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use oqalis_protocol::{
    CRYPTO_VERSION, key_binding_message, signing_key_fingerprint, signing_rotation_message,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::environment::KeyPairError;
use crate::{KEY_LEN, RngUnavailable, UserKeyPair, VaultKey, kw, random};

pub const SIGNING_PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;

/// An Ed25519 public key.
pub type SigningPublicKey = [u8; SIGNING_PUBLIC_KEY_LEN];

/// The signature does not verify under this key for this purpose and message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the signature is not valid")]
pub struct BadSignature;

/// What is signed: the purpose label, then the message. The label ends in a
/// zero byte and a message never starts inside it, so a signature made for
/// one purpose cannot be presented for another.
fn signed_bytes(label: &[u8], message: &[u8]) -> Vec<u8> {
    debug_assert_eq!(label.last(), Some(&0));
    let mut out = Vec::with_capacity(label.len() + message.len());
    out.extend_from_slice(label);
    out.extend_from_slice(message);
    out
}

/// Verifies `signature` over `label || message` under `public_key`.
pub fn verify(
    public_key: &SigningPublicKey,
    label: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), BadSignature> {
    if signature.len() != SIGNATURE_LEN {
        return Err(BadSignature);
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&signed_bytes(label, message), signature)
        .map_err(|_| BadSignature)
}

/// Verifies `signature` over bytes that already start with their purpose
/// label, as the protocol crate's message builders return them.
fn verify_labelled(
    public_key: &SigningPublicKey,
    labelled: &[u8],
    signature: &[u8],
) -> Result<(), BadSignature> {
    if signature.len() != SIGNATURE_LEN {
        return Err(BadSignature);
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(labelled, signature)
        .map_err(|_| BadSignature)
}

/// Checks that the identity `signing_key` (at `signing_key_version`) bound the
/// X25519 key `user_public_key` to `user_id` as that user's key version
/// `user_key_version`.
pub fn verify_key_binding(
    signing_key: &SigningPublicKey,
    signing_key_version: i32,
    user_id: Uuid,
    user_key_version: i32,
    user_public_key: &[u8],
    signature: &[u8],
) -> Result<(), BadSignature> {
    verify_labelled(
        signing_key,
        &key_binding_message(
            CRYPTO_VERSION,
            user_id,
            user_key_version,
            user_public_key,
            signing_key_version,
        ),
        signature,
    )
}

/// Checks that `previous` vouched for `new_public_key` as the next signing
/// key (`new_version`) of `user_id`.
pub fn verify_signing_rotation(
    previous: &SigningPublicKey,
    user_id: Uuid,
    new_version: i32,
    new_public_key: &[u8],
    signature: &[u8],
) -> Result<(), BadSignature> {
    verify_labelled(
        previous,
        &signing_rotation_message(CRYPTO_VERSION, user_id, new_version, new_public_key),
        signature,
    )
}

/// One version of a user's signing key pair.
pub struct SigningKeyPair {
    version: i32,
    seed: Zeroizing<[u8; KEY_LEN]>,
    public: SigningPublicKey,
}

fn public_of(seed: &[u8; KEY_LEN]) -> SigningPublicKey {
    let pair =
        Ed25519KeyPair::from_seed_unchecked(seed).expect("every 32-byte string is an Ed25519 seed");
    pair.public_key()
        .as_ref()
        .try_into()
        .expect("an Ed25519 public key is 32 bytes")
}

impl SigningKeyPair {
    /// Creates version `version`, returning the pair and the seed wrapped
    /// under the vault key for upload.
    pub fn create(vault_key: &VaultKey, version: i32) -> Result<(Self, Vec<u8>), RngUnavailable> {
        Ok(Self::from_seed(vault_key, version, random()?))
    }

    fn from_seed(
        vault_key: &VaultKey,
        version: i32,
        seed: Zeroizing<[u8; KEY_LEN]>,
    ) -> (Self, Vec<u8>) {
        let wrapped = kw::wrap(vault_key.expose_bytes(), &seed)
            .expect("AES-KW of a 256-bit key under a 256-bit KEK cannot fail");
        let public = public_of(&seed);
        (
            Self {
                version,
                seed,
                public,
            },
            wrapped.to_vec(),
        )
    }

    /// Unwraps a stored seed with the vault key and checks that it belongs to
    /// `public_key`.
    pub fn open(
        vault_key: &VaultKey,
        version: i32,
        public_key: &[u8],
        wrapped_seed: &[u8],
    ) -> Result<Self, KeyPairError> {
        let seed =
            kw::unwrap(vault_key.expose_bytes(), wrapped_seed).ok_or(KeyPairError::Unwrap)?;
        let public = public_of(&seed);
        if public.as_slice() != public_key {
            return Err(KeyPairError::PublicKeyMismatch);
        }
        Ok(Self {
            version,
            seed,
            public,
        })
    }

    pub fn version(&self) -> i32 {
        self.version
    }

    pub fn public_key(&self) -> &SigningPublicKey {
        &self.public
    }

    /// The identity fingerprint, for two people to compare out of band.
    pub fn fingerprint(&self) -> String {
        signing_key_fingerprint(&self.public)
    }

    /// Signs `label || message`. Ed25519 signatures are deterministic.
    pub fn sign(&self, label: &[u8], message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.sign_labelled(&signed_bytes(label, message))
    }

    fn sign_labelled(&self, labelled: &[u8]) -> [u8; SIGNATURE_LEN] {
        let pair = Ed25519KeyPair::from_seed_unchecked(self.seed.as_ref())
            .expect("every 32-byte string is an Ed25519 seed");
        pair.sign(labelled)
            .as_ref()
            .try_into()
            .expect("an Ed25519 signature is 64 bytes")
    }

    /// Binds one of the user's X25519 key pairs to this identity, so members
    /// who confirmed the identity accept that key without another prompt.
    pub fn bind_user_key(&self, user_id: Uuid, key: &UserKeyPair) -> [u8; SIGNATURE_LEN] {
        self.sign_labelled(&key_binding_message(
            CRYPTO_VERSION,
            user_id,
            key.version(),
            key.public_key(),
            self.version,
        ))
    }

    /// Vouches for `next` as this user's following signing key.
    pub fn vouch_for(&self, user_id: Uuid, next: &SigningKeyPair) -> [u8; SIGNATURE_LEN] {
        self.sign_labelled(&signing_rotation_message(
            CRYPTO_VERSION,
            user_id,
            next.version,
            &next.public,
        ))
    }

    /// A pair from a known seed, for the shared vectors.
    #[cfg(test)]
    pub(crate) fn from_seed_for_test(
        vault_key: &VaultKey,
        version: i32,
        seed: [u8; KEY_LEN],
    ) -> (Self, Vec<u8>) {
        Self::from_seed(vault_key, version, Zeroizing::new(seed))
    }
}

impl fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKeyPair(v{}, ..)", self.version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LABEL: &[u8] = b"oqalis-test-v1\0";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8032 section 7.1, test 1: the seed gives this public key, and the
    /// signature over the empty message is the published one.
    #[test]
    fn rfc_8032_test_1() {
        let seed: [u8; 32] =
            unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let public = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assert_eq!(public_of(&seed).as_slice(), public);
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        assert_eq!(
            pair.sign(b"").as_ref(),
            unhex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            )
        );
    }

    #[test]
    fn round_trip_and_bindings() {
        let vault = VaultKey::generate().unwrap();
        let (pair, wrapped) = SigningKeyPair::create(&vault, 1).unwrap();
        assert_eq!(wrapped.len(), 40);
        let back = SigningKeyPair::open(&vault, 1, pair.public_key(), &wrapped).unwrap();
        assert_eq!(back.public_key(), pair.public_key());
        assert_eq!(pair.fingerprint().len(), 39);

        let signature = pair.sign(LABEL, b"message");
        assert_eq!(signature, back.sign(LABEL, b"message"));
        assert_eq!(
            verify(pair.public_key(), LABEL, b"message", &signature),
            Ok(())
        );

        // Another message, another purpose, another key, or a cut signature.
        let (other, other_wrapped) = SigningKeyPair::create(&vault, 1).unwrap();
        for (key, label, message, sig) in [
            (pair.public_key(), LABEL, &b"messagf"[..], &signature[..]),
            (
                pair.public_key(),
                &b"oqalis-other-v1\0"[..],
                b"message",
                &signature[..],
            ),
            (other.public_key(), LABEL, b"message", &signature[..]),
            (pair.public_key(), LABEL, b"message", &signature[..63]),
        ] {
            assert_eq!(verify(key, label, message, sig), Err(BadSignature));
        }

        // A public key swapped on the server, or another vault key.
        assert_eq!(
            SigningKeyPair::open(&vault, 1, other.public_key(), &wrapped).unwrap_err(),
            KeyPairError::PublicKeyMismatch
        );
        assert_eq!(
            SigningKeyPair::open(
                &VaultKey::generate().unwrap(),
                1,
                other.public_key(),
                &other_wrapped
            )
            .unwrap_err(),
            KeyPairError::Unwrap
        );
        assert_eq!(format!("{pair:?}"), "SigningKeyPair(v1, ..)");
    }
}
