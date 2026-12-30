//! Client-side cryptography for OQALIS crypto v2 (`protocol/crypto-v2.md`).
//!
//! - Each snapshot is encrypted with a fresh random 256-bit DEK and 96-bit nonce
//!   (AES-256-GCM, 128-bit tag). The associated data binds the ciphertext to its
//!   workspace, project, environment, key version, snapshot and parent.
//! - The DEK is wrapped under the environment key with AES-256-KW (RFC 3394).
//! - An environment key reaches a user as a grant: HPKE (RFC 9180) in auth mode
//!   from the granter's X25519 key to the grantee's.
//! - The user's X25519 private key is wrapped under the user's vault key, which
//!   is random, never derived from a password, and wrapped under the offline
//!   recovery key for the server-held vault envelope.
//! - Write-only updates use HPKE in auth mode from the depositor's key pair;
//!   vault links use base mode.
//!
//! Primitives come from aws-lc-rs. Key material lives in zeroizing buffers.
//!
//! Status: implements protocol v2, pending independent cryptographic review. Do not use with production secrets
//! until that review is done.

mod deposit;
mod environment;
mod fingerprint;
mod hpke;
mod keys;
mod kw;
mod link;
mod signing;
mod snapshot;
mod vault;

#[cfg(test)]
mod vectors;

pub use deposit::{
    UpdateError, UpdateSender, create_deposit_key, deposit_fingerprint, open_endorsement,
    open_update, open_update_v2, seal_endorsement, seal_update, seal_update_v2, verify_deposit_key,
};
pub use environment::{
    EnvironmentKey, GrantContext, GrantError, KeyPairError, PublicKey, UserKeyPair, open_grant,
    seal_grant,
};
pub use fingerprint::file_fingerprint;
pub use keys::{KEY_LEN, RecoveryKey, RecoveryKeyError, VaultKey};
pub use link::{LinkApprover, LinkError, LinkRequest, LinkSealError, link_nonce};
pub use signing::{
    BadSignature, SIGNATURE_LEN, SIGNING_PUBLIC_KEY_LEN, SigningKeyPair, SigningPublicKey, verify,
    verify_key_binding, verify_signing_rotation,
};
pub use snapshot::{
    Location, OpenError, Opened, PAYLOAD_SCHEMA_VERSION, SealError, SnapshotContext, open_snapshot,
    open_snapshot_by_id, seal_snapshot,
};
pub use vault::{UnwrapVaultError, unwrap_vault_key, wrap_vault_key};

use zeroize::Zeroizing;

/// The operating system's random number generator failed. Never fall back to
/// anything weaker; abort the operation instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the operating system random number generator is unavailable")]
pub struct RngUnavailable;

/// Fills a zeroizing buffer from the OS CSPRNG.
pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, RngUnavailable> {
    let mut buf = Zeroizing::new([0u8; N]);
    aws_lc_rs::rand::fill(buf.as_mut()).map_err(|_| RngUnavailable)?;
    Ok(buf)
}
