//! Write-only updates (`protocol/deposit-v1.md`, `protocol/crypto-v2.md`
//! section 4): a member seals an update to the environment's deposit public
//! key with their own key pair. Only a client holding the environment key can
//! open it, and only if that member sealed it.

use aws_lc_rs::digest::{SHA256, digest};
use oqalis_protocol::{
    CRYPTO_VERSION, DepositKey, ENDORSEMENT_SEALED_LEN, EndorsementContext,
    MAX_UPDATE_PLAINTEXT_LEN, PendingUpdate, UpdateContext, deposit_endorsement_info,
    pending_update_info, pending_update_info_v2, update_is_fresh,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::environment::{KeyPairError, PublicKey, new_key_pair, unwrap_key_pair};
use crate::hpke::{self, SealFailed};
use crate::{EnvironmentKey, Location, RngUnavailable, UserKeyPair};

/// Creates version `version` of an environment's deposit key, with the private
/// key wrapped under the environment key.
pub fn create_deposit_key(
    environment_key: &EnvironmentKey,
    version: i32,
) -> Result<DepositKey, RngUnavailable> {
    let (_, public, wrapped_private_key) = new_key_pair(environment_key.expose_bytes())?;
    Ok(DepositKey {
        crypto_version: CRYPTO_VERSION,
        version,
        env_key_version: environment_key.version(),
        public_key: public.to_vec(),
        wrapped_private_key,
    })
}

/// `SHA-256(public_key)[0..8]` as four groups of four hex digits, shown next to
/// the dashboard form so a user can check the key is the one a client created.
pub fn deposit_fingerprint(public_key: &[u8]) -> String {
    digest(&SHA256, public_key).as_ref()[..8]
        .chunks(2)
        .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Checks that a deposit key from the server is one a holder of the
/// environment key created: its private half unwraps under that key and
/// matches the public half. Only then is its fingerprint worth comparing.
pub fn verify_deposit_key(
    environment_key: &EnvironmentKey,
    deposit_key: &DepositKey,
) -> Result<(), UpdateError> {
    if deposit_key.env_key_version != environment_key.version() {
        return Err(UpdateError::Context);
    }
    unwrap_key_pair(
        environment_key.expose_bytes(),
        &deposit_key.wrapped_private_key,
        &deposit_key.public_key,
    )
    .map(|_| ())
    .map_err(UpdateError::Key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    #[error(transparent)]
    Rng(#[from] RngUnavailable),
    /// The deposit key is wrapped under another environment key version, the
    /// update was sealed to another deposit key version, or it names another
    /// sender key version.
    #[error("the update does not belong to this key")]
    Context,
    #[error("the deposit key cannot be used: {0}")]
    Key(KeyPairError),
    #[error("the update is larger than {MAX_UPDATE_PLAINTEXT_LEN} bytes")]
    TooLarge,
    /// Not sealed by the stated sender, sealed for another environment or
    /// update id, or modified since.
    #[error("the update failed authentication")]
    Authentication,
    /// Sealed longer ago than updates stay valid, or dated in the future.
    #[error("the update is too old to merge, or dated in the future")]
    Expired,
}

impl UpdateError {
    /// Stable code, as used in the protocol vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Rng(_) => "rng_unavailable",
            Self::Context => "reject_context",
            Self::Key(e) => e.code(),
            Self::TooLarge => "too_large",
            Self::Authentication => "reject_authentication",
            Self::Expired => "update_expired",
        }
    }
}

/// Who sealed an update, as the opening client resolved it from keys it
/// trusts: never from what the update or the server claims alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateSender<'a> {
    pub user_id: Uuid,
    pub key_version: i32,
    pub public_key: &'a PublicKey,
}

fn info(
    location: &Location,
    deposit_key_version: i32,
    update_id: Uuid,
    sender_user_id: Uuid,
    sender_key_version: i32,
    created_at: Option<i64>,
) -> Vec<u8> {
    let context = UpdateContext {
        crypto_version: CRYPTO_VERSION,
        deposit_key_version,
        workspace_id: location.workspace_id,
        project_id: location.project_id,
        environment_id: location.environment_id,
        update_id,
        sender_user_id,
        sender_key_version,
    };
    match created_at {
        Some(at) => pending_update_info_v2(&context, at),
        None => pending_update_info(&context),
    }
}

/// Opens an update for the environment the client asked for, in HPKE auth
/// mode: it opens only if `sender`'s private key sealed it, so neither the
/// server nor anyone else who knows the deposit public key can forge one. The
/// deposit public key is recomputed from the unwrapped private key, which
/// detects a public key swapped on the server.
pub fn open_update(
    environment_key: &EnvironmentKey,
    deposit_key: &DepositKey,
    location: &Location,
    sender: &UpdateSender<'_>,
    update: &PendingUpdate,
) -> Result<Zeroizing<Vec<u8>>, UpdateError> {
    // A deposit-v2 update names its time; opening it as v1 would drop the
    // freshness check, so it goes through `open_update_v2` only.
    if update.created_at.is_some() {
        return Err(UpdateError::Context);
    }
    open_update_at(environment_key, deposit_key, location, sender, update, None)
}

/// Opens a deposit-v2 update: as [`open_update`], with the depositor's
/// `created_at` (carried by the update) authenticated as part of the context. An update older than
/// updates stay valid, or dated further ahead than clocks may differ, is
/// refused before anything is opened: an old value cannot be brought back
/// by keeping its update around.
pub fn open_update_v2(
    environment_key: &EnvironmentKey,
    deposit_key: &DepositKey,
    location: &Location,
    sender: &UpdateSender<'_>,
    update: &PendingUpdate,
    now: i64,
) -> Result<Zeroizing<Vec<u8>>, UpdateError> {
    let created_at = update.created_at.ok_or(UpdateError::Context)?;
    if !update_is_fresh(created_at, now) {
        return Err(UpdateError::Expired);
    }
    open_update_at(
        environment_key,
        deposit_key,
        location,
        sender,
        update,
        Some(created_at),
    )
}

fn open_update_at(
    environment_key: &EnvironmentKey,
    deposit_key: &DepositKey,
    location: &Location,
    sender: &UpdateSender<'_>,
    update: &PendingUpdate,
    created_at: Option<i64>,
) -> Result<Zeroizing<Vec<u8>>, UpdateError> {
    if deposit_key.env_key_version != environment_key.version()
        || update.deposit_key_version != deposit_key.version
        || update.sender_key_version != sender.key_version
    {
        return Err(UpdateError::Context);
    }
    let (secret, _) = unwrap_key_pair(
        environment_key.expose_bytes(),
        &deposit_key.wrapped_private_key,
        &deposit_key.public_key,
    )
    .map_err(UpdateError::Key)?;
    let enc: &PublicKey = update
        .enc
        .as_slice()
        .try_into()
        .map_err(|_| UpdateError::Authentication)?;
    hpke::open(
        enc,
        &secret,
        Some(sender.public_key),
        &info(
            location,
            deposit_key.version,
            update.update_id,
            sender.user_id,
            sender.key_version,
            created_at,
        ),
        &update.ciphertext,
    )
    .map_err(|_| UpdateError::Authentication)
}

/// Seals an update to a deposit public key as `sender_user_id`, with that
/// user's key pair (HPKE auth mode), as the dashboard does.
pub fn seal_update(
    deposit_public_key: &PublicKey,
    deposit_key_version: i32,
    location: &Location,
    update_id: Uuid,
    sender_user_id: Uuid,
    sender: &UserKeyPair,
    plaintext: &[u8],
) -> Result<PendingUpdate, UpdateError> {
    seal_update_at(
        deposit_public_key,
        deposit_key_version,
        location,
        update_id,
        sender_user_id,
        sender,
        None,
        plaintext,
    )
}

/// Seals a deposit-v2 update, which also binds `created_at` (Unix seconds).
#[allow(clippy::too_many_arguments)]
pub fn seal_update_v2(
    deposit_public_key: &PublicKey,
    deposit_key_version: i32,
    location: &Location,
    update_id: Uuid,
    sender_user_id: Uuid,
    sender: &UserKeyPair,
    created_at: i64,
    plaintext: &[u8],
) -> Result<PendingUpdate, UpdateError> {
    seal_update_at(
        deposit_public_key,
        deposit_key_version,
        location,
        update_id,
        sender_user_id,
        sender,
        Some(created_at),
        plaintext,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_update_at(
    deposit_public_key: &PublicKey,
    deposit_key_version: i32,
    location: &Location,
    update_id: Uuid,
    sender_user_id: Uuid,
    sender: &UserKeyPair,
    created_at: Option<i64>,
    plaintext: &[u8],
) -> Result<PendingUpdate, UpdateError> {
    if plaintext.len() > MAX_UPDATE_PLAINTEXT_LEN {
        return Err(UpdateError::TooLarge);
    }
    let (enc, ciphertext) = hpke::seal(
        deposit_public_key,
        Some(sender.secret()),
        &info(
            location,
            deposit_key_version,
            update_id,
            sender_user_id,
            sender.version(),
            created_at,
        ),
        plaintext,
    )
    .map_err(|e| match e {
        SealFailed::Rng => UpdateError::Rng(RngUnavailable),
        SealFailed::Crypto => UpdateError::Authentication,
    })?;
    Ok(PendingUpdate {
        crypto_version: CRYPTO_VERSION,
        update_id,
        deposit_key_version,
        sender_key_version: sender.version(),
        created_at,
        enc: enc.to_vec(),
        ciphertext,
    })
}

/// Vouches for a deposit public key to one member who reaches the
/// environment, with the endorser's own key pair (HPKE auth mode). A member
/// who can only set values learns from it which key to seal to, without
/// taking the server's word for that key.
pub fn seal_endorsement(
    deposit_public_key: &PublicKey,
    endorser: &UserKeyPair,
    recipient_public_key: &PublicKey,
    context: &EndorsementContext,
) -> Result<(PublicKey, Vec<u8>), UpdateError> {
    hpke::seal(
        recipient_public_key,
        Some(endorser.secret()),
        &deposit_endorsement_info(context),
        deposit_public_key,
    )
    .map_err(|e| match e {
        SealFailed::Rng => UpdateError::Rng(RngUnavailable),
        SealFailed::Crypto => UpdateError::Authentication,
    })
}

/// Deterministic core of [`seal_endorsement`], for the vector tests only.
#[cfg(test)]
pub(crate) fn seal_endorsement_fixed(
    deposit_public_key: &PublicKey,
    endorser: &UserKeyPair,
    recipient_public_key: &PublicKey,
    context: &EndorsementContext,
    ikm_e: &[u8],
) -> (PublicKey, Vec<u8>) {
    hpke::seal_fixed(
        recipient_public_key,
        Some(endorser.secret()),
        &deposit_endorsement_info(context),
        deposit_public_key,
        ikm_e,
    )
    .expect("seal")
}

/// Opens an endorsement addressed to `recipient`: the deposit public key that
/// `endorser_public_key`'s owner vouched for. That key must be one the caller
/// trusts; the endorsement opens only if its owner sealed it for this
/// environment, deposit key version and recipient.
pub fn open_endorsement(
    recipient: &UserKeyPair,
    endorser_public_key: &PublicKey,
    context: &EndorsementContext,
    enc: &[u8],
    sealed_public_key: &[u8],
) -> Result<PublicKey, UpdateError> {
    let enc: &PublicKey = enc.try_into().map_err(|_| UpdateError::Authentication)?;
    if sealed_public_key.len() != ENDORSEMENT_SEALED_LEN {
        return Err(UpdateError::Authentication);
    }
    let opened = hpke::open(
        enc,
        recipient.secret(),
        Some(endorser_public_key),
        &deposit_endorsement_info(context),
        sealed_public_key,
    )
    .map_err(|_| UpdateError::Authentication)?;
    opened
        .as_slice()
        .try_into()
        .map_err(|_| UpdateError::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VaultKey;

    fn location() -> Location {
        Location {
            workspace_id: Uuid::new_v4(),
            project_id: Uuid::new_v4(),
            environment_id: Uuid::new_v4(),
        }
    }

    #[test]
    fn round_trip_and_bindings() {
        let vault = VaultKey::generate().unwrap();
        let (alice, _) = UserKeyPair::create(&vault, 2).unwrap();
        let (mallory, _) = UserKeyPair::create(&vault, 2).unwrap();
        let alice_id = Uuid::new_v4();
        let env = EnvironmentKey::generate(2).unwrap();
        let key = create_deposit_key(&env, 1).unwrap();
        assert_eq!(key.env_key_version, 2);
        let public: PublicKey = key.public_key.as_slice().try_into().unwrap();
        let loc = location();
        let id = Uuid::new_v4();
        let update = seal_update(&public, 1, &loc, id, alice_id, &alice, b"{}").unwrap();
        assert_eq!(update.sender_key_version, 2);
        let from_alice = UpdateSender {
            user_id: alice_id,
            key_version: 2,
            public_key: alice.public_key(),
        };
        assert_eq!(
            open_update(&env, &key, &loc, &from_alice, &update)
                .unwrap()
                .as_slice(),
            b"{}"
        );

        // Sealed by someone else in Alice's name, or attributed to another
        // user or key than the one that sealed it.
        let forged = seal_update(&public, 1, &loc, id, alice_id, &mallory, b"{}").unwrap();
        assert_eq!(
            open_update(&env, &key, &loc, &from_alice, &forged).unwrap_err(),
            UpdateError::Authentication
        );
        for other in [
            UpdateSender {
                user_id: Uuid::new_v4(),
                ..from_alice
            },
            UpdateSender {
                public_key: mallory.public_key(),
                ..from_alice
            },
        ] {
            assert_eq!(
                open_update(&env, &key, &loc, &other, &update).unwrap_err(),
                UpdateError::Authentication
            );
        }
        let relabelled_version = UpdateSender {
            key_version: 3,
            ..from_alice
        };
        assert_eq!(
            open_update(&env, &key, &loc, &relabelled_version, &update).unwrap_err(),
            UpdateError::Context
        );

        // Moved to another environment, or relabelled with another id.
        assert_eq!(
            open_update(&env, &key, &location(), &from_alice, &update).unwrap_err(),
            UpdateError::Authentication
        );
        let relabelled = PendingUpdate {
            update_id: Uuid::new_v4(),
            ..update.clone()
        };
        assert_eq!(
            open_update(&env, &key, &loc, &from_alice, &relabelled).unwrap_err(),
            UpdateError::Authentication
        );

        // A public key swapped on the server is noticed before anything opens.
        let swapped = DepositKey {
            public_key: create_deposit_key(&env, 1).unwrap().public_key,
            ..key.clone()
        };
        assert_eq!(verify_deposit_key(&env, &key), Ok(()));
        assert_eq!(
            verify_deposit_key(&env, &swapped),
            Err(UpdateError::Key(KeyPairError::PublicKeyMismatch))
        );
        assert_eq!(
            open_update(&env, &swapped, &loc, &from_alice, &update).unwrap_err(),
            UpdateError::Key(KeyPairError::PublicKeyMismatch)
        );
        let other = EnvironmentKey::generate(2).unwrap();
        assert_eq!(
            open_update(&other, &key, &loc, &from_alice, &update).unwrap_err(),
            UpdateError::Key(KeyPairError::Unwrap)
        );
        let newer = EnvironmentKey::generate(3).unwrap();
        assert_eq!(
            open_update(&newer, &key, &loc, &from_alice, &update).unwrap_err(),
            UpdateError::Context
        );
    }

    #[test]
    fn fingerprint_shape() {
        let fp = deposit_fingerprint(&[1; 32]);
        assert_eq!(fp.len(), 19);
        assert_ne!(fp, deposit_fingerprint(&[2; 32]));
    }
}
