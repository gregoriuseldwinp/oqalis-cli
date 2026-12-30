//! Vault link: an unlocked device gives the vault key to a new device without the
//! recovery key, with core relaying only ciphertext.
//!
//! Commit-then-reveal with a short authentication string (SAS):
//! 1. The new device (requester) creates an X25519 key pair and sends only
//!    `commitment = H(public_key)`.
//! 2. An unlocked device (approver) sends a random 16-byte nonce.
//! 3. The requester reveals `public_key`; core checks it against the commitment.
//! 4. Both show `sas(id, public_key, nonce)`, six digits; the user compares them.
//! 5. The approver seals the user's vault key to `public_key` with HPKE (same
//!    suite as deposits) and `info = link_info(…)`.
//!
//! A core that swaps in its own key must commit to it before seeing the nonce, so
//! it passes the comparison with probability 10^-6 per attempt.

use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Approver nonce length.
pub const LINK_NONCE_LEN: usize = 16;
/// Sealed vault key: 32-byte key + 16-byte tag.
pub const LINK_SEALED_LEN: usize = 48;

const COMMIT_LABEL: &[u8] = b"oqalis-vault-link-v1/commit\0";
const SAS_LABEL: &[u8] = b"oqalis-vault-link-v1/sas\0";

/// `SHA-256("oqalis-vault-link-v1/commit\0" || public_key)`.
pub fn link_commitment(public_key: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(COMMIT_LABEL)
        .chain_update(public_key)
        .finalize()
        .into()
}

/// Six-digit code both devices show: the first four bytes of
/// `SHA-256("oqalis-vault-link-v1/sas\0" || id || public_key || nonce)` as a
/// big-endian integer, modulo 10^6, zero-padded.
pub fn link_sas(link_id: Uuid, public_key: &[u8], nonce: &[u8]) -> String {
    let h: [u8; 32] = Sha256::new()
        .chain_update(SAS_LABEL)
        .chain_update(link_id.as_bytes())
        .chain_update(public_key)
        .chain_update(nonce)
        .finalize()
        .into();
    let n = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000;
    format!("{n:06}")
}

/// HPKE `info` for the sealed vault key: RFC 8785 JSON, keys sorted. The vault
/// key belongs to the user (crypto v2), so the link is bound to the user.
pub fn link_info(crypto_version: u32, user_id: Uuid, link_id: Uuid, vault_version: i32) -> Vec<u8> {
    format!(
        "{{\"crypto_version\":{},\"link_id\":\"{}\",\"purpose\":\"oqalis-vault-link\",\"user_id\":\"{}\",\"vault_version\":{}}}",
        crypto_version,
        link_id.hyphenated(),
        user_id.hyphenated(),
        vault_version,
    )
    .into_bytes()
}

const SAS_V3_LABEL: &[u8] = b"oqalis-vault-link-v3/sas\0";
/// Length of the approving device's ephemeral X25519 public key.
pub const LINK_APPROVER_KEY_LEN: usize = 32;

/// Six-digit code both devices show before anything is sealed: as
/// [`link_sas`], but also covering the approving device's ephemeral public key
/// `A`, which it then uses as the HPKE auth-mode sender key when sealing the
/// vault key. The new device commits to its key before seeing the nonce and
/// `A`, so a server gets one blind guess at the code, and only the holder of
/// `A`'s private half can produce a seal that opens.
pub fn link_sas_v3(
    link_id: Uuid,
    public_key: &[u8],
    nonce: &[u8],
    approver_public_key: &[u8],
) -> String {
    let h: [u8; 32] = Sha256::new()
        .chain_update(SAS_V3_LABEL)
        .chain_update(link_id.as_bytes())
        .chain_update(public_key)
        .chain_update(nonce)
        .chain_update(approver_public_key)
        .finalize()
        .into();
    let n = u32::from_be_bytes([h[0], h[1], h[2], h[3]]) % 1_000_000;
    format!("{n:06}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers() {
        let id = Uuid::from_bytes([0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            hex::encode(link_commitment(&[7; 32])),
            hex::encode(Sha256::digest([COMMIT_LABEL, &[7; 32][..]].concat()))
        );
        let sas = link_sas(id, &[7; 32], &[9; 16]);
        assert_eq!(sas.len(), 6);
        assert!(sas.bytes().all(|b| b.is_ascii_digit()));
        assert_ne!(sas, link_sas(id, &[8; 32], &[9; 16]), "depends on the key");
        assert_ne!(
            sas,
            link_sas(id, &[7; 32], &[1; 16]),
            "depends on the nonce"
        );
        let info = String::from_utf8(link_info(2, id, id, 2)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&info).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), info, "canonical");
    }
}
