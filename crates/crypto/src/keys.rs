use std::fmt;

use aws_lc_rs::digest::{SHA256, digest};
use oqalis_protocol::{decode_b64url, encode_b64url};
use zeroize::Zeroizing;

use crate::{RngUnavailable, random};

/// Length of every symmetric key (256 bits).
pub const KEY_LEN: usize = 32;

const RECOVERY_PREFIX: &str = "OQR1-";
const CHECKSUM_LEN: usize = 4;

/// The vault key: random, one per user, never derived from the account password.
/// It wraps the user's private keys and never leaves the device unwrapped.
pub struct VaultKey(Zeroizing<[u8; KEY_LEN]>);

impl VaultKey {
    pub fn generate() -> Result<Self, RngUnavailable> {
        Ok(Self(random()?))
    }

    /// Restores a key previously read from the OS keychain.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Raw key bytes, only for storing in the OS keychain.
    pub fn expose_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey(..)")
    }
}

/// The offline recovery key. Used directly as the AES-KW key-encryption key for
/// the vault key. It is shown to the user once and never sent anywhere.
pub struct RecoveryKey(Zeroizing<[u8; KEY_LEN]>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryKeyError {
    #[error("this is not an OQALIS recovery key")]
    Format,
    /// The 4-byte checksum only catches typos; it adds no security.
    #[error("the recovery key has a typo")]
    Checksum,
}

impl RecoveryKeyError {
    /// Stable code, as used in the protocol vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Format => "recovery_key_format",
            Self::Checksum => "recovery_key_checksum",
        }
    }
}

impl RecoveryKey {
    pub fn generate() -> Result<Self, RngUnavailable> {
        Ok(Self(random()?))
    }

    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn expose_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// `OQR1-` + base64url(key ‖ SHA-256(key)[0..4]), 53 characters.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new(Vec::with_capacity(KEY_LEN + CHECKSUM_LEN));
        raw.extend_from_slice(self.0.as_ref());
        raw.extend_from_slice(&checksum(self.0.as_ref()));
        let body = Zeroizing::new(encode_b64url(&raw));
        let mut text = Zeroizing::new(String::with_capacity(RECOVERY_PREFIX.len() + body.len()));
        text.push_str(RECOVERY_PREFIX);
        text.push_str(&body);
        text
    }

    /// Parses the text form. Spaces are ignored so the key can be shown in groups.
    pub fn parse(text: &str) -> Result<Self, RecoveryKeyError> {
        // Sized up front so the text is never left behind by a reallocation.
        let mut compact = Zeroizing::new(String::with_capacity(text.len()));
        compact.extend(text.chars().filter(|c| *c != ' '));
        let body = compact
            .strip_prefix(RECOVERY_PREFIX)
            .ok_or(RecoveryKeyError::Format)?;
        let raw = Zeroizing::new(
            decode_b64url(body, "recovery_key").map_err(|_| RecoveryKeyError::Format)?,
        );
        if raw.len() != KEY_LEN + CHECKSUM_LEN {
            return Err(RecoveryKeyError::Format);
        }
        let (key, check) = raw.split_at(KEY_LEN);
        if checksum(key) != check {
            return Err(RecoveryKeyError::Checksum);
        }
        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(key);
        Ok(Self::from_bytes(bytes))
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey(..)")
    }
}

fn checksum(key: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest(&SHA256, key).as_ref()[..CHECKSUM_LEN]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trip_and_spaces_ignored() {
        let key = RecoveryKey::generate().unwrap();
        let text = key.to_text();
        assert_eq!(text.len(), 53);
        let grouped: String = text
            .chars()
            .collect::<Vec<_>>()
            .chunks(8)
            .map(|c| c.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join(" ");
        let parsed = RecoveryKey::parse(&grouped).unwrap();
        assert_eq!(parsed.expose_bytes(), key.expose_bytes());
    }

    #[test]
    fn rejects_wrong_prefix_and_length() {
        assert_eq!(
            RecoveryKey::parse("OQR2-AAAA").unwrap_err(),
            RecoveryKeyError::Format
        );
        assert_eq!(
            RecoveryKey::parse("OQR1-AAAA").unwrap_err(),
            RecoveryKeyError::Format
        );
        assert_eq!(
            RecoveryKey::parse("").unwrap_err(),
            RecoveryKeyError::Format
        );
    }

    #[test]
    fn debug_never_prints_key_material() {
        let key = VaultKey::from_bytes([7; KEY_LEN]);
        assert_eq!(format!("{key:?}"), "VaultKey(..)");
    }

    #[test]
    fn generated_keys_differ() {
        let a = VaultKey::generate().unwrap();
        let b = VaultKey::generate().unwrap();
        assert_ne!(a.expose_bytes(), b.expose_bytes());
    }
}
