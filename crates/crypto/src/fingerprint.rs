//! Keyed fingerprints of local files, so the CLI can tell whether a `.env` changed
//! since the last sync without storing anything guessable on disk.

use aws_lc_rs::hmac;
use oqalis_protocol::encode_b64url;

use crate::VaultKey;

const LABEL: &[u8] = b"oqalis-cli-file-fingerprint-v1\0";

/// HMAC-SHA-256 under a key derived from the vault key. Without the vault key a
/// stored fingerprint reveals nothing about the file, not even for short values.
pub fn file_fingerprint(vault_key: &VaultKey, contents: &[u8]) -> String {
    let derived = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, vault_key.expose_bytes()),
        LABEL,
    );
    let tag = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, derived.as_ref()),
        contents,
    );
    encode_b64url(tag.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depends_on_key_and_contents() {
        let a = VaultKey::from_bytes([1; 32]);
        let b = VaultKey::from_bytes([2; 32]);
        assert_eq!(
            file_fingerprint(&a, b"X=1\n"),
            file_fingerprint(&a, b"X=1\n")
        );
        assert_ne!(
            file_fingerprint(&a, b"X=1\n"),
            file_fingerprint(&a, b"X=2\n")
        );
        assert_ne!(
            file_fingerprint(&a, b"X=1\n"),
            file_fingerprint(&b, b"X=1\n")
        );
    }
}
