//! Client-side cryptography for OQALIS crypto v1.
//!
//! - Each snapshot is encrypted with a fresh random 256-bit DEK and 96-bit nonce
//!   (AES-256-GCM, 128-bit tag). The associated data binds the ciphertext to its
//!   workspace, project, environment, snapshot and parent.
//! - The DEK is wrapped under the vault key with AES-256-KW (RFC 3394).
//! - The vault key is random, never derived from a password, and is wrapped under
//!   the user's offline recovery key for the server-held vault envelope.
//!
//! Primitives come from aws-lc-rs. Key material lives in zeroizing buffers.
//!
//! Status: implements the *proposed* protocol v1 (`protocol/envelope-v1.md`),
//! pending independent cryptographic review. Do not use with production secrets
//! until that review is done.

mod fingerprint;
mod keys;
mod kw;
mod snapshot;
mod vault;

#[cfg(test)]
mod vectors;

pub use fingerprint::file_fingerprint;
pub use keys::{KEY_LEN, RecoveryKey, RecoveryKeyError, VaultKey};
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
