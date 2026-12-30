//! User key pairs, environment keys and the grants that carry them
//! (`protocol/crypto-v2.md` sections 1 and 2).

use std::fmt;

use oqalis_protocol::{
    CRYPTO_VERSION, EnvironmentKeyGrant, GRANT_SEALED_LEN, UserKey, grant_info, key_fingerprint,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::hpke::{self, PUBLIC_LEN, SealFailed, SecretKey};
use crate::{KEY_LEN, RngUnavailable, VaultKey, kw, random};

/// An X25519 public key.
pub type PublicKey = [u8; PUBLIC_LEN];

/// One version of the user's X25519 key pair, with the private key unwrapped.
/// Grants are sealed to it, and it authenticates the grants this user seals.
pub struct UserKeyPair {
    version: i32,
    secret: SecretKey,
    public: PublicKey,
}

/// A stored key is unusable: the vault key does not unwrap it, or the public
/// key next to it is not the one that belongs to the private key (swapped by
/// the server, or damaged).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyPairError {
    #[error("the wrapping key does not open this private key")]
    Unwrap,
    #[error("the public key does not belong to this private key")]
    PublicKeyMismatch,
}

impl KeyPairError {
    /// Stable code, as used in the protocol vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unwrap => "reject_unwrap",
            Self::PublicKeyMismatch => "reject_public_key",
        }
    }
}

/// Unwraps an X25519 private key and checks it against its stored public key.
pub(crate) fn unwrap_key_pair(
    kek: &[u8; KEY_LEN],
    wrapped: &[u8],
    public_key: &[u8],
) -> Result<(SecretKey, PublicKey), KeyPairError> {
    let secret = SecretKey::from_bytes(*kw::unwrap(kek, wrapped).ok_or(KeyPairError::Unwrap)?);
    let public = secret
        .public()
        .map_err(|_| KeyPairError::PublicKeyMismatch)?;
    if public.as_slice() != public_key {
        return Err(KeyPairError::PublicKeyMismatch);
    }
    Ok((secret, public))
}

/// A fresh X25519 key pair with the private key wrapped under `kek`.
pub(crate) fn new_key_pair(
    kek: &[u8; KEY_LEN],
) -> Result<(SecretKey, PublicKey, Vec<u8>), RngUnavailable> {
    let secret = SecretKey::generate()?;
    let public = secret
        .public()
        .expect("every 32-byte string is an X25519 private key");
    let wrapped = kw::wrap(kek, secret.expose_bytes())
        .expect("AES-KW of a 256-bit key under a 256-bit KEK cannot fail");
    Ok((secret, public, wrapped.to_vec()))
}

impl UserKeyPair {
    /// Creates version `version` of the user's key pair, with the private key
    /// wrapped under the vault key for upload.
    pub fn create(vault_key: &VaultKey, version: i32) -> Result<(Self, UserKey), RngUnavailable> {
        let (secret, public, wrapped_private_key) = new_key_pair(vault_key.expose_bytes())?;
        let wire = UserKey {
            crypto_version: CRYPTO_VERSION,
            version,
            public_key: public.to_vec(),
            wrapped_private_key,
        };
        Ok((
            Self {
                version,
                secret,
                public,
            },
            wire,
        ))
    }

    /// Unwraps a stored key with the vault key. The public key is recomputed
    /// from the private key, so a server cannot substitute another one.
    pub fn open(vault_key: &VaultKey, key: &UserKey) -> Result<Self, KeyPairError> {
        let (secret, public) = unwrap_key_pair(
            vault_key.expose_bytes(),
            &key.wrapped_private_key,
            &key.public_key,
        )?;
        Ok(Self {
            version: key.version,
            secret,
            public,
        })
    }

    pub fn version(&self) -> i32 {
        self.version
    }

    pub(crate) fn secret(&self) -> &SecretKey {
        &self.secret
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// For comparing out of band (see `key_fingerprint`).
    pub fn fingerprint(&self) -> String {
        key_fingerprint(&self.public)
    }
}

impl fmt::Debug for UserKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserKeyPair(v{}, ..)", self.version)
    }
}

/// One version of an environment's key. It wraps the DEK of every snapshot
/// pushed while it is current, and the environment's deposit private keys.
pub struct EnvironmentKey {
    version: i32,
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl EnvironmentKey {
    pub fn generate(version: i32) -> Result<Self, RngUnavailable> {
        Ok(Self {
            version,
            key: random()?,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(version: i32, bytes: [u8; KEY_LEN]) -> Self {
        Self {
            version,
            key: Zeroizing::new(bytes),
        }
    }

    pub fn version(&self) -> i32 {
        self.version
    }

    pub(crate) fn expose_bytes(&self) -> &[u8; KEY_LEN] {
        &self.key
    }
}

impl fmt::Debug for EnvironmentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EnvironmentKey(v{}, ..)", self.version)
    }
}

/// Who gives which key to whom. Always built from what the client asked for
/// and from keys it trusts, never from values echoed by the server alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantContext {
    pub workspace_id: Uuid,
    pub environment_id: Uuid,
    pub key_version: i32,
    pub grantee_id: Uuid,
    pub grantee_key_version: i32,
    pub granter_id: Uuid,
    pub granter_key_version: i32,
}

impl GrantContext {
    fn info(&self) -> Vec<u8> {
        grant_info(
            CRYPTO_VERSION,
            self.workspace_id,
            self.environment_id,
            self.key_version,
            self.grantee_id,
            self.grantee_key_version,
            self.granter_id,
            self.granter_key_version,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    #[error(transparent)]
    Rng(#[from] RngUnavailable),
    /// The context names other key versions than the ones used.
    #[error("the grant context does not match the keys")]
    Context,
    /// Not sealed by the expected granter for this user, environment and
    /// version, or modified since.
    #[error("the grant failed authentication")]
    Authentication,
}

impl GrantError {
    /// Stable code, as used in the protocol vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Rng(_) => "rng_unavailable",
            Self::Context => "reject_context",
            Self::Authentication => "reject_authentication",
        }
    }
}

/// Seals an environment key from `granter` to `grantee_public` (HPKE auth mode).
pub fn seal_grant(
    key: &EnvironmentKey,
    granter: &UserKeyPair,
    grantee_public: &PublicKey,
    ctx: &GrantContext,
) -> Result<EnvironmentKeyGrant, GrantError> {
    if ctx.key_version != key.version || ctx.granter_key_version != granter.version {
        return Err(GrantError::Context);
    }
    let (enc, sealed_key) = hpke::seal(
        grantee_public,
        Some(&granter.secret),
        &ctx.info(),
        key.expose_bytes(),
    )
    .map_err(|e| match e {
        SealFailed::Rng => GrantError::Rng(RngUnavailable),
        SealFailed::Crypto => GrantError::Authentication,
    })?;
    Ok(grant(ctx, enc, sealed_key))
}

fn grant(ctx: &GrantContext, enc: PublicKey, sealed_key: Vec<u8>) -> EnvironmentKeyGrant {
    EnvironmentKeyGrant {
        grantee_id: ctx.grantee_id,
        grantee_key_version: ctx.grantee_key_version,
        granter_key_version: ctx.granter_key_version,
        enc: enc.to_vec(),
        sealed_key,
    }
}

/// Deterministic core of [`seal_grant`], for the vector tests only.
#[cfg(test)]
pub(crate) fn seal_grant_fixed(
    key: &EnvironmentKey,
    granter: &UserKeyPair,
    grantee_public: &PublicKey,
    ctx: &GrantContext,
    ikm_e: &[u8],
) -> EnvironmentKeyGrant {
    let (enc, sealed_key) = hpke::seal_fixed(
        grantee_public,
        Some(&granter.secret),
        &ctx.info(),
        key.expose_bytes(),
        ikm_e,
    )
    .expect("seal");
    grant(ctx, enc, sealed_key)
}

/// Opens a grant addressed to `grantee`. `granter_public` must come from a key
/// the caller trusts: opening succeeds only if that key's owner sealed it.
pub fn open_grant(
    grantee: &UserKeyPair,
    granter_public: &PublicKey,
    ctx: &GrantContext,
    enc: &[u8],
    sealed_key: &[u8],
) -> Result<EnvironmentKey, GrantError> {
    if ctx.grantee_key_version != grantee.version {
        return Err(GrantError::Context);
    }
    let enc: &PublicKey = enc.try_into().map_err(|_| GrantError::Authentication)?;
    if sealed_key.len() != GRANT_SEALED_LEN {
        return Err(GrantError::Authentication);
    }
    let opened = hpke::open(
        enc,
        &grantee.secret,
        Some(granter_public),
        &ctx.info(),
        sealed_key,
    )
    .map_err(|_| GrantError::Authentication)?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    if opened.len() != KEY_LEN {
        return Err(GrantError::Authentication);
    }
    key.copy_from_slice(&opened);
    Ok(EnvironmentKey {
        version: ctx.key_version,
        key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(granter: &UserKeyPair, grantee: &UserKeyPair) -> GrantContext {
        GrantContext {
            workspace_id: Uuid::new_v4(),
            environment_id: Uuid::new_v4(),
            key_version: 3,
            grantee_id: Uuid::new_v4(),
            grantee_key_version: grantee.version,
            granter_id: Uuid::new_v4(),
            granter_key_version: granter.version,
        }
    }

    #[test]
    fn user_key_round_trip_and_swapped_public_key() {
        let vault = VaultKey::generate().unwrap();
        let (pair, wire) = UserKeyPair::create(&vault, 1).unwrap();
        let back = UserKeyPair::open(&vault, &wire).unwrap();
        assert_eq!(back.public_key(), pair.public_key());
        assert_eq!(back.fingerprint().len(), 39);

        let other = VaultKey::generate().unwrap();
        assert_eq!(
            UserKeyPair::open(&other, &wire).unwrap_err(),
            KeyPairError::Unwrap
        );
        let mut swapped = wire.clone();
        swapped.public_key = UserKeyPair::create(&vault, 1).unwrap().1.public_key;
        assert_eq!(
            UserKeyPair::open(&vault, &swapped).unwrap_err(),
            KeyPairError::PublicKeyMismatch
        );
    }

    #[test]
    fn grant_round_trip_and_bindings() {
        let vault = VaultKey::generate().unwrap();
        let (granter, _) = UserKeyPair::create(&vault, 2).unwrap();
        let (grantee, _) = UserKeyPair::create(&vault, 1).unwrap();
        let (stranger, _) = UserKeyPair::create(&vault, 2).unwrap();
        let key = EnvironmentKey::generate(3).unwrap();
        let c = ctx(&granter, &grantee);
        let g = seal_grant(&key, &granter, grantee.public_key(), &c).unwrap();

        let open = |who: &UserKeyPair, from: &PublicKey, c: &GrantContext| {
            open_grant(who, from, c, &g.enc, &g.sealed_key)
        };
        let opened = open(&grantee, granter.public_key(), &c).unwrap();
        assert_eq!(opened.expose_bytes(), key.expose_bytes());
        assert_eq!(opened.version(), 3);

        // Another claimed granter, another environment or version: refused.
        assert_eq!(
            open(&grantee, stranger.public_key(), &c).unwrap_err(),
            GrantError::Authentication
        );
        for moved in [
            GrantContext {
                environment_id: Uuid::new_v4(),
                ..c
            },
            GrantContext {
                key_version: 4,
                ..c
            },
            GrantContext {
                granter_id: Uuid::new_v4(),
                ..c
            },
        ] {
            assert_eq!(
                open(&grantee, granter.public_key(), &moved).unwrap_err(),
                GrantError::Authentication
            );
        }
        assert_eq!(
            seal_grant(
                &key,
                &granter,
                grantee.public_key(),
                &GrantContext {
                    key_version: 9,
                    ..c
                }
            )
            .unwrap_err(),
            GrantError::Context
        );
    }

    #[test]
    fn debug_never_prints_key_material() {
        let key = EnvironmentKey::from_bytes(2, [7; KEY_LEN]);
        assert_eq!(format!("{key:?}"), "EnvironmentKey(v2, ..)");
    }
}
