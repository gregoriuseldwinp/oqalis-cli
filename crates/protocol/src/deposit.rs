//! Write-only updates ("deposits"): a browser can set a secret without being
//! able to read anything.
//!
//! - Each environment has an X25519 deposit key. A client holding the
//!   environment key creates it and uploads the public key plus the private key
//!   wrapped under that environment key (AES-256-KW).
//! - The dashboard seals an update to the public key with HPKE (RFC 9180, auth
//!   mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM). The sender key
//!   is the depositor's own user key, so only a member holding that private key
//!   can produce an update that opens; the deposit public key alone is not
//!   enough. The HPKE `info` binds it to its workspace, project, environment,
//!   update id and sender.
//! - Core stores the update opaquely. A client with the environment key unwraps the
//!   private key, opens the update and merges it into a new snapshot.
//!
//! Like the snapshot envelope, core checks structure only.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    CRYPTO_VERSION, ProtocolError, WRAPPED_KEY_LEN, decode_b64url, encode_b64url,
    parse_canonical_uuid,
};

/// RFC 9180 suite: KEM 0x0020, KDF 0x0001, AEAD 0x0002. Names the deposit key.
pub const DEPOSIT_ALGORITHM: &str = "HPKE-X25519-SHA256-A256GCM";
/// The same suite in auth mode, for updates sealed with the sender's user key.
pub const UPDATE_ALGORITHM: &str = "HPKE-AUTH-X25519-SHA256-A256GCM";
/// X25519 public keys and HPKE encapsulated keys.
pub const X25519_KEY_LEN: usize = 32;
/// Largest update plaintext (a few name/value pairs typed in a form).
pub const MAX_UPDATE_PLAINTEXT_LEN: usize = 16 * 1024;
/// AES-256-GCM tag.
const AEAD_TAG_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepositKeyWire {
    pub crypto_version: u32,
    pub algorithm: String,
    /// Monotonic per environment; 1 for the first key.
    pub version: i32,
    /// Version of the environment key that wraps the private key.
    pub env_key_version: i32,
    pub public_key: String,
    /// The X25519 private key wrapped under the environment key (AES-256-KW).
    pub wrapped_private_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositKey {
    pub crypto_version: u32,
    pub version: i32,
    pub env_key_version: i32,
    pub public_key: Vec<u8>,
    pub wrapped_private_key: Vec<u8>,
}

impl TryFrom<DepositKeyWire> for DepositKey {
    type Error = ProtocolError;

    fn try_from(w: DepositKeyWire) -> Result<Self, Self::Error> {
        if w.crypto_version != CRYPTO_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if w.algorithm != DEPOSIT_ALGORITHM {
            return Err(ProtocolError::UnsupportedAlgorithm);
        }
        if w.version < 1 {
            return Err(ProtocolError::Range("version"));
        }
        if w.env_key_version < 1 {
            return Err(ProtocolError::Range("env_key_version"));
        }
        let public_key = decode_b64url(&w.public_key, "public_key")?;
        if public_key.len() != X25519_KEY_LEN {
            return Err(ProtocolError::Length("public_key"));
        }
        let wrapped_private_key = decode_b64url(&w.wrapped_private_key, "wrapped_private_key")?;
        if wrapped_private_key.len() != WRAPPED_KEY_LEN {
            return Err(ProtocolError::Length("wrapped_private_key"));
        }
        Ok(Self {
            crypto_version: w.crypto_version,
            version: w.version,
            env_key_version: w.env_key_version,
            public_key,
            wrapped_private_key,
        })
    }
}

impl From<&DepositKey> for DepositKeyWire {
    fn from(k: &DepositKey) -> Self {
        Self {
            crypto_version: k.crypto_version,
            algorithm: DEPOSIT_ALGORITHM.to_owned(),
            version: k.version,
            env_key_version: k.env_key_version,
            public_key: encode_b64url(&k.public_key),
            wrapped_private_key: encode_b64url(&k.wrapped_private_key),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingUpdateWire {
    pub crypto_version: u32,
    pub algorithm: String,
    /// Client-generated, bound into the HPKE info.
    pub update_id: String,
    pub deposit_key_version: i32,
    /// Version of the depositor's user key used as the HPKE sender key. The
    /// depositor is the update's `created_by`, set by core from the session.
    pub sender_key_version: i32,
    /// HPKE encapsulated key.
    pub enc: String,
    pub ciphertext: String,
    /// Deposit v2: when the depositor sealed it (Unix seconds), bound into the
    /// HPKE info. Absent on v1 updates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingUpdate {
    pub crypto_version: u32,
    pub update_id: Uuid,
    pub deposit_key_version: i32,
    pub sender_key_version: i32,
    pub enc: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub created_at: Option<i64>,
}

impl TryFrom<PendingUpdateWire> for PendingUpdate {
    type Error = ProtocolError;

    fn try_from(w: PendingUpdateWire) -> Result<Self, Self::Error> {
        if w.crypto_version != CRYPTO_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if w.algorithm != UPDATE_ALGORITHM {
            return Err(ProtocolError::UnsupportedAlgorithm);
        }
        if w.deposit_key_version < 1 {
            return Err(ProtocolError::Range("deposit_key_version"));
        }
        if w.sender_key_version < 1 {
            return Err(ProtocolError::Range("sender_key_version"));
        }
        let update_id = parse_canonical_uuid(&w.update_id, "update_id")?;
        let enc = decode_b64url(&w.enc, "enc")?;
        if enc.len() != X25519_KEY_LEN {
            return Err(ProtocolError::Length("enc"));
        }
        if w.ciphertext.len() > (MAX_UPDATE_PLAINTEXT_LEN + AEAD_TAG_LEN).div_ceil(3) * 4 {
            return Err(ProtocolError::Length("ciphertext"));
        }
        let ciphertext = decode_b64url(&w.ciphertext, "ciphertext")?;
        if !(AEAD_TAG_LEN..=MAX_UPDATE_PLAINTEXT_LEN + AEAD_TAG_LEN).contains(&ciphertext.len()) {
            return Err(ProtocolError::Length("ciphertext"));
        }
        if w.created_at.is_some_and(|t| t < 0) {
            return Err(ProtocolError::Range("created_at"));
        }
        Ok(Self {
            crypto_version: w.crypto_version,
            update_id,
            deposit_key_version: w.deposit_key_version,
            sender_key_version: w.sender_key_version,
            enc,
            ciphertext,
            created_at: w.created_at,
        })
    }
}

impl From<&PendingUpdate> for PendingUpdateWire {
    fn from(u: &PendingUpdate) -> Self {
        Self {
            crypto_version: u.crypto_version,
            algorithm: UPDATE_ALGORITHM.to_owned(),
            update_id: u.update_id.hyphenated().to_string(),
            deposit_key_version: u.deposit_key_version,
            sender_key_version: u.sender_key_version,
            enc: encode_b64url(&u.enc),
            ciphertext: encode_b64url(&u.ciphertext),
            created_at: u.created_at,
        }
    }
}

/// Where an update goes and who sealed it; the inputs of its HPKE `info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateContext {
    pub crypto_version: u32,
    pub deposit_key_version: i32,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub update_id: Uuid,
    pub sender_user_id: Uuid,
    pub sender_key_version: i32,
}

/// HPKE `info` for an update: RFC 8785 canonical JSON, keys sorted. Built by
/// both sides from the context they *requested* (and, when opening, the
/// sender's key as the client resolved it), never from echoed IDs alone.
pub fn pending_update_info(c: &UpdateContext) -> Vec<u8> {
    format!(
        concat!(
            "{{\"crypto_version\":{},\"deposit_key_version\":{},\"environment_id\":\"{}\",",
            "\"project_id\":\"{}\",\"purpose\":\"oqalis-pending-update\",",
            "\"sender_key_version\":{},\"sender_user_id\":\"{}\",\"update_id\":\"{}\",",
            "\"workspace_id\":\"{}\"}}"
        ),
        c.crypto_version,
        c.deposit_key_version,
        c.environment_id.hyphenated(),
        c.project_id.hyphenated(),
        c.sender_key_version,
        c.sender_user_id.hyphenated(),
        c.update_id.hyphenated(),
        c.workspace_id.hyphenated(),
    )
    .into_bytes()
}

/// A deposit public key sealed to one recipient by a writer (32-byte key +
/// 16-byte tag).
pub const ENDORSEMENT_SEALED_LEN: usize = 48;

/// A deposit public key sealed by a writer to one recipient, as sent and
/// stored. Write-only members seal updates only to a key opened from one of
/// these, never to the bare key the server returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepositEndorsementWire {
    pub recipient_id: String,
    pub recipient_key_version: i32,
    pub endorser_id: String,
    pub endorser_key_version: i32,
    pub enc: String,
    pub sealed_public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositEndorsement {
    pub recipient_id: Uuid,
    pub recipient_key_version: i32,
    pub endorser_id: Uuid,
    pub endorser_key_version: i32,
    pub enc: Vec<u8>,
    pub sealed_public_key: Vec<u8>,
}

impl TryFrom<DepositEndorsementWire> for DepositEndorsement {
    type Error = ProtocolError;

    fn try_from(w: DepositEndorsementWire) -> Result<Self, Self::Error> {
        if w.recipient_key_version < 1 {
            return Err(ProtocolError::Range("recipient_key_version"));
        }
        if w.endorser_key_version < 1 {
            return Err(ProtocolError::Range("endorser_key_version"));
        }
        let enc = decode_b64url(&w.enc, "enc")?;
        if enc.len() != X25519_KEY_LEN {
            return Err(ProtocolError::Length("enc"));
        }
        let sealed_public_key = decode_b64url(&w.sealed_public_key, "sealed_public_key")?;
        if sealed_public_key.len() != ENDORSEMENT_SEALED_LEN {
            return Err(ProtocolError::Length("sealed_public_key"));
        }
        Ok(Self {
            recipient_id: parse_canonical_uuid(&w.recipient_id, "recipient_id")?,
            recipient_key_version: w.recipient_key_version,
            endorser_id: parse_canonical_uuid(&w.endorser_id, "endorser_id")?,
            endorser_key_version: w.endorser_key_version,
            enc,
            sealed_public_key,
        })
    }
}

impl From<&DepositEndorsement> for DepositEndorsementWire {
    fn from(e: &DepositEndorsement) -> Self {
        Self {
            recipient_id: e.recipient_id.hyphenated().to_string(),
            recipient_key_version: e.recipient_key_version,
            endorser_id: e.endorser_id.hyphenated().to_string(),
            endorser_key_version: e.endorser_key_version,
            enc: encode_b64url(&e.enc),
            sealed_public_key: encode_b64url(&e.sealed_public_key),
        }
    }
}

/// Who endorses which deposit key to whom; the inputs of an endorsement's HPKE info.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndorsementContext {
    pub crypto_version: u32,
    pub workspace_id: Uuid,
    pub environment_id: Uuid,
    pub deposit_key_version: i32,
    pub endorser_id: Uuid,
    pub endorser_key_version: i32,
    pub recipient_id: Uuid,
    pub recipient_key_version: i32,
}

/// HPKE `info` of a deposit-key endorsement: RFC 8785 JSON, keys sorted.
pub fn deposit_endorsement_info(c: &EndorsementContext) -> Vec<u8> {
    format!(
        concat!(
            "{{\"crypto_version\":{},\"deposit_key_version\":{},\"endorser_id\":\"{}\",",
            "\"endorser_key_version\":{},\"environment_id\":\"{}\",",
            "\"purpose\":\"oqalis-deposit-key-endorsement\",\"recipient_id\":\"{}\",",
            "\"recipient_key_version\":{},\"workspace_id\":\"{}\"}}"
        ),
        c.crypto_version,
        c.deposit_key_version,
        c.endorser_id.hyphenated(),
        c.endorser_key_version,
        c.environment_id.hyphenated(),
        c.recipient_id.hyphenated(),
        c.recipient_key_version,
        c.workspace_id.hyphenated(),
    )
    .into_bytes()
}

/// How long a pending update may be opened after it was sealed (deposit v2).
pub const UPDATE_TTL_SECS: i64 = 30 * 24 * 60 * 60;
/// Clock difference tolerated between depositor and opener.
pub const UPDATE_CLOCK_SKEW_SECS: i64 = 10 * 60;
/// Entries kept in a document's `applied_updates`.
pub const MAX_APPLIED_UPDATES: usize = 1_000;

/// HPKE `info` of a deposit-v2 update: as [`pending_update_info`] plus the
/// depositor's `created_at`, keys sorted.
pub fn pending_update_info_v2(c: &UpdateContext, created_at: i64) -> Vec<u8> {
    format!(
        concat!(
            "{{\"created_at\":{},\"crypto_version\":{},\"deposit_key_version\":{},",
            "\"environment_id\":\"{}\",\"project_id\":\"{}\",",
            "\"purpose\":\"oqalis-pending-update\",\"sender_key_version\":{},",
            "\"sender_user_id\":\"{}\",\"update_id\":\"{}\",\"workspace_id\":\"{}\"}}"
        ),
        created_at,
        c.crypto_version,
        c.deposit_key_version,
        c.environment_id.hyphenated(),
        c.project_id.hyphenated(),
        c.sender_key_version,
        c.sender_user_id.hyphenated(),
        c.update_id.hyphenated(),
        c.workspace_id.hyphenated(),
    )
    .into_bytes()
}

/// Whether an update sealed at `created_at` may still be opened at `now`.
pub fn update_is_fresh(created_at: i64, now: i64) -> bool {
    created_at <= now + UPDATE_CLOCK_SKEW_SECS && now - created_at <= UPDATE_TTL_SECS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> DepositKeyWire {
        DepositKeyWire {
            crypto_version: 2,
            algorithm: DEPOSIT_ALGORITHM.to_owned(),
            version: 1,
            env_key_version: 1,
            public_key: encode_b64url(&[1; 32]),
            wrapped_private_key: encode_b64url(&[2; 40]),
        }
    }

    fn update() -> PendingUpdateWire {
        PendingUpdateWire {
            crypto_version: 2,
            algorithm: UPDATE_ALGORITHM.to_owned(),
            update_id: "018f0000-0000-7000-8000-000000000001".to_owned(),
            deposit_key_version: 1,
            sender_key_version: 1,
            enc: encode_b64url(&[3; 32]),
            ciphertext: encode_b64url(&[4; 40]),
            created_at: None,
        }
    }

    #[test]
    fn deposit_key_structure() {
        let k = DepositKey::try_from(key()).unwrap();
        assert_eq!(DepositKeyWire::from(&k), key());
        let mut bad = key();
        bad.public_key = encode_b64url(&[1; 31]);
        assert!(DepositKey::try_from(bad).is_err());
        let mut bad = key();
        bad.algorithm = "X25519".to_owned();
        assert!(DepositKey::try_from(bad).is_err());
    }

    #[test]
    fn pending_update_structure() {
        let u = PendingUpdate::try_from(update()).unwrap();
        assert_eq!(PendingUpdateWire::from(&u), update());
        let mut bad = update();
        bad.update_id = bad.update_id.to_uppercase();
        assert!(PendingUpdate::try_from(bad).is_err());
        let mut bad = update();
        bad.algorithm = DEPOSIT_ALGORITHM.to_owned();
        assert!(PendingUpdate::try_from(bad).is_err(), "base mode refused");
        let mut bad = update();
        bad.sender_key_version = 0;
        assert!(PendingUpdate::try_from(bad).is_err());
        let mut bad = update();
        bad.ciphertext = encode_b64url(&[0; 15]);
        assert!(PendingUpdate::try_from(bad).is_err());
        let mut bad = update();
        bad.ciphertext = encode_b64url(&vec![0; MAX_UPDATE_PLAINTEXT_LEN + 17]);
        assert!(PendingUpdate::try_from(bad).is_err());
    }

    #[test]
    fn info_is_canonical() {
        let id = |n: u8| Uuid::from_bytes([0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, n]);
        let info = String::from_utf8(pending_update_info(&UpdateContext {
            crypto_version: 2,
            deposit_key_version: 2,
            workspace_id: id(1),
            project_id: id(2),
            environment_id: id(3),
            update_id: id(4),
            sender_user_id: id(5),
            sender_key_version: 3,
        }))
        .unwrap();
        assert_eq!(
            info,
            "{\"crypto_version\":2,\"deposit_key_version\":2,\
             \"environment_id\":\"00000000-0000-4000-8000-000000000003\",\
             \"project_id\":\"00000000-0000-4000-8000-000000000002\",\
             \"purpose\":\"oqalis-pending-update\",\
             \"sender_key_version\":3,\
             \"sender_user_id\":\"00000000-0000-4000-8000-000000000005\",\
             \"update_id\":\"00000000-0000-4000-8000-000000000004\",\
             \"workspace_id\":\"00000000-0000-4000-8000-000000000001\"}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&info).unwrap();
        assert_eq!(
            serde_json::to_string(&parsed).unwrap(),
            info,
            "keys sorted, no whitespace"
        );
    }
}
