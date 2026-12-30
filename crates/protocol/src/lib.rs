//! Wire schema for OQALIS encrypted snapshot and vault envelopes.
//!
//! This crate defines *structure only*: field names, the algorithm allowlist,
//! encodings and lengths. The server uses it to reject malformed input; it can
//! never check cryptographic authenticity because it never holds keys. Clients
//! (CLI, browser) perform AES-256-GCM / AES-KW themselves and must use
//! [`snapshot_aad`] to build associated data identically.
//!
//! The encrypted plaintext is a structured configuration document (PRD v0.2
//! section 3.1). The server never sees or parses it; it only checks that the
//! outer `payload_schema_version` is one it allows. Clients match that outer
//! value against the inner `schema_version` after authenticated decryption.
//!
//! Status: crypto v2 (docs/protocol/crypto-v2.md) / payload schema v1,
//! pending independent cryptographic review.

mod b64;
mod deposit;
mod grant;
mod link;
mod roster;
mod snapshot;
mod vault;

pub use b64::{decode_b64url, encode_b64url};
pub use deposit::{
    DEPOSIT_ALGORITHM, DepositEndorsement, DepositEndorsementWire, DepositKey, DepositKeyWire,
    ENDORSEMENT_SEALED_LEN, EndorsementContext, MAX_APPLIED_UPDATES, MAX_UPDATE_PLAINTEXT_LEN,
    PendingUpdate, PendingUpdateWire, UPDATE_ALGORITHM, UPDATE_CLOCK_SKEW_SECS, UPDATE_TTL_SECS,
    UpdateContext, X25519_KEY_LEN, deposit_endorsement_info, pending_update_info,
    pending_update_info_v2, update_is_fresh,
};
pub use grant::{
    EnvironmentKeyGrant, EnvironmentKeyGrantWire, GRANT_ALGORITHM, GRANT_SEALED_LEN,
    KEY_BINDING_LABEL, SIGNING_ROTATION_LABEL, USER_KEY_ALGORITHM, UserKey, UserKeyWire,
    grant_info, key_binding_message, key_fingerprint, signing_rotation_message,
};
pub use link::{
    LINK_APPROVER_KEY_LEN, LINK_NONCE_LEN, LINK_SEALED_LEN, link_commitment, link_info, link_sas,
    link_sas_v3,
};
pub use roster::{
    ROSTER_SIGNING_LABEL, Roster, RosterError, RosterMember, RosterRole, SIGNATURE_LEN,
    SIGNING_KEY_LEN, Statement, StatementKind, signing_key_fingerprint, statement_hash,
};
pub use snapshot::{
    MAX_CIPHERTEXT_AND_TAG_LEN, MAX_PLAINTEXT_LEN, SNAPSHOT_ALGORITHM, SnapshotEnvelope,
    SnapshotEnvelopeWire, snapshot_aad,
};
pub use vault::{VAULT_ALGORITHM, VaultEnvelope, VaultEnvelopeWire};

/// The only protocol version this build understands. Unknown versions are rejected.
pub const CRYPTO_VERSION: u32 = 2;
/// Allowlisted structured-document schema versions. Evolves independently of
/// [`CRYPTO_VERSION`].
pub const SUPPORTED_PAYLOAD_SCHEMA_VERSIONS: &[u32] = &[1, 2];
/// AES-GCM nonce length (96 bits).
pub const NONCE_LEN: usize = 12;
/// AES-GCM authentication tag length (128 bits).
pub const TAG_LEN: usize = 16;
/// AES-KW (RFC 3394) output for a 256-bit key: 32 bytes + 8-byte integrity block.
pub const WRAPPED_KEY_LEN: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    #[error("unsupported crypto_version")]
    UnsupportedVersion,
    #[error("unsupported payload_schema_version")]
    UnsupportedPayloadSchema,
    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,
    #[error("field `{0}` is not canonical base64url without padding")]
    Encoding(&'static str),
    #[error("field `{0}` has the wrong length")]
    Length(&'static str),
    #[error("field `{0}` is not a lowercase canonical UUID")]
    Uuid(&'static str),
    #[error("field `{0}` is out of range")]
    Range(&'static str),
}

/// Parses a UUID that must already be in lowercase hyphenated canonical form
/// and must not be nil.
pub fn parse_canonical_uuid(s: &str, field: &'static str) -> Result<uuid::Uuid, ProtocolError> {
    let id = uuid::Uuid::try_parse(s).map_err(|_| ProtocolError::Uuid(field))?;
    if id.is_nil() || id.hyphenated().to_string() != s {
        return Err(ProtocolError::Uuid(field));
    }
    Ok(id)
}
