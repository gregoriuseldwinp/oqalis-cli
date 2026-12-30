//! User keys and environment-key grants (crypto v2, docs/protocol/crypto-v2.md).
//!
//! - Every user has a versioned X25519 key pair: the public key in clear, the
//!   private key wrapped under the user's vault key (AES-256-KW).
//! - An environment key reaches a user as a *grant*: the key sealed with HPKE in
//!   auth mode from the granter's private key to the grantee's public key, with
//!   [`grant_info`] binding it to its workspace, environment, versions and users.
//!
//! Core checks structure and who may hold a grant; it never sees a key.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    CRYPTO_VERSION, ProtocolError, WRAPPED_KEY_LEN, X25519_KEY_LEN, decode_b64url, encode_b64url,
    parse_canonical_uuid,
};

/// User keys receive grants with the deposit suite (DHKEM X25519, HKDF-SHA256, AES-256-GCM).
pub const USER_KEY_ALGORITHM: &str = crate::DEPOSIT_ALGORITHM;
/// RFC 9180 auth mode (`mode_auth`) with the same suite.
pub const GRANT_ALGORITHM: &str = "HPKE-AUTH-X25519-SHA256-A256GCM";
/// Sealed 32-byte environment key plus the 16-byte tag.
pub const GRANT_SEALED_LEN: usize = 48;

const FINGERPRINT_LABEL: &[u8] = b"oqalis-user-key-v2/fingerprint\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserKeyWire {
    pub crypto_version: u32,
    pub algorithm: String,
    /// Monotonic per user; 1 for the first key.
    pub version: i32,
    pub public_key: String,
    /// The X25519 private key wrapped under the user's vault key (AES-256-KW).
    pub wrapped_private_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserKey {
    pub crypto_version: u32,
    pub version: i32,
    pub public_key: Vec<u8>,
    pub wrapped_private_key: Vec<u8>,
}

impl TryFrom<UserKeyWire> for UserKey {
    type Error = ProtocolError;

    fn try_from(w: UserKeyWire) -> Result<Self, Self::Error> {
        if w.crypto_version != CRYPTO_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if w.algorithm != USER_KEY_ALGORITHM {
            return Err(ProtocolError::UnsupportedAlgorithm);
        }
        if w.version < 1 {
            return Err(ProtocolError::Range("version"));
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
            public_key,
            wrapped_private_key,
        })
    }
}

impl From<&UserKey> for UserKeyWire {
    fn from(k: &UserKey) -> Self {
        Self {
            crypto_version: k.crypto_version,
            algorithm: USER_KEY_ALGORITHM.to_owned(),
            version: k.version,
            public_key: encode_b64url(&k.public_key),
            wrapped_private_key: encode_b64url(&k.wrapped_private_key),
        }
    }
}

/// A grant as a client submits it. The granter is the authenticated caller and
/// the environment and key version come from the request path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentKeyGrantWire {
    pub crypto_version: u32,
    pub algorithm: String,
    pub grantee_id: String,
    pub grantee_key_version: i32,
    pub granter_key_version: i32,
    /// HPKE encapsulated key.
    pub enc: String,
    pub sealed_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentKeyGrant {
    pub grantee_id: Uuid,
    pub grantee_key_version: i32,
    pub granter_key_version: i32,
    pub enc: Vec<u8>,
    pub sealed_key: Vec<u8>,
}

impl TryFrom<EnvironmentKeyGrantWire> for EnvironmentKeyGrant {
    type Error = ProtocolError;

    fn try_from(w: EnvironmentKeyGrantWire) -> Result<Self, Self::Error> {
        if w.crypto_version != CRYPTO_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if w.algorithm != GRANT_ALGORITHM {
            return Err(ProtocolError::UnsupportedAlgorithm);
        }
        if w.grantee_key_version < 1 {
            return Err(ProtocolError::Range("grantee_key_version"));
        }
        if w.granter_key_version < 1 {
            return Err(ProtocolError::Range("granter_key_version"));
        }
        let grantee_id = parse_canonical_uuid(&w.grantee_id, "grantee_id")?;
        let enc = decode_b64url(&w.enc, "enc")?;
        if enc.len() != X25519_KEY_LEN {
            return Err(ProtocolError::Length("enc"));
        }
        let sealed_key = decode_b64url(&w.sealed_key, "sealed_key")?;
        if sealed_key.len() != GRANT_SEALED_LEN {
            return Err(ProtocolError::Length("sealed_key"));
        }
        Ok(Self {
            grantee_id,
            grantee_key_version: w.grantee_key_version,
            granter_key_version: w.granter_key_version,
            enc,
            sealed_key,
        })
    }
}

impl From<&EnvironmentKeyGrant> for EnvironmentKeyGrantWire {
    fn from(g: &EnvironmentKeyGrant) -> Self {
        Self {
            crypto_version: CRYPTO_VERSION,
            algorithm: GRANT_ALGORITHM.to_owned(),
            grantee_id: g.grantee_id.hyphenated().to_string(),
            grantee_key_version: g.grantee_key_version,
            granter_key_version: g.granter_key_version,
            enc: encode_b64url(&g.enc),
            sealed_key: encode_b64url(&g.sealed_key),
        }
    }
}

/// HPKE `info` for a grant: RFC 8785 canonical JSON, keys sorted.
#[allow(clippy::too_many_arguments)]
pub fn grant_info(
    crypto_version: u32,
    workspace_id: Uuid,
    environment_id: Uuid,
    key_version: i32,
    grantee_id: Uuid,
    grantee_key_version: i32,
    granter_id: Uuid,
    granter_key_version: i32,
) -> Vec<u8> {
    format!(
        concat!(
            "{{\"crypto_version\":{},\"environment_id\":\"{}\",\"grantee_id\":\"{}\",",
            "\"grantee_key_version\":{},\"granter_id\":\"{}\",\"granter_key_version\":{},",
            "\"key_version\":{},\"purpose\":\"oqalis-environment-key\",\"workspace_id\":\"{}\"}}"
        ),
        crypto_version,
        environment_id.hyphenated(),
        grantee_id.hyphenated(),
        grantee_key_version,
        granter_id.hyphenated(),
        granter_key_version,
        key_version,
        workspace_id.hyphenated(),
    )
    .into_bytes()
}

/// Human-comparable fingerprint of a user public key: the first 16 bytes of
/// `SHA-256("oqalis-user-key-v2/fingerprint\0" || key)` as lowercase hex in
/// eight space-separated groups of four.
pub fn key_fingerprint(public_key: &[u8]) -> String {
    let h = Sha256::new()
        .chain_update(FINGERPRINT_LABEL)
        .chain_update(public_key)
        .finalize();
    h[..16]
        .chunks(2)
        .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Prefix of the bytes a signing key signs to vouch for one of its owner's X25519 keys.
pub const KEY_BINDING_LABEL: &[u8] = b"oqalis-key-binding-v1\0";
/// Prefix of the bytes a signing key signs to vouch for its owner's next signing key.
pub const SIGNING_ROTATION_LABEL: &[u8] = b"oqalis-signing-key-rotation-v1\0";

/// The bytes a user's signing key signs to bind one X25519 user key to them:
/// `label || JCS({crypto_version, purpose, signing_key_version, user_id,
/// user_key_version, user_public_key})`.
pub fn key_binding_message(
    crypto_version: u32,
    user_id: Uuid,
    user_key_version: i32,
    user_public_key: &[u8],
    signing_key_version: i32,
) -> Vec<u8> {
    let mut out = KEY_BINDING_LABEL.to_vec();
    out.extend_from_slice(
        format!(
            concat!(
                "{{\"crypto_version\":{},\"purpose\":\"oqalis-key-binding\",",
                "\"signing_key_version\":{},\"user_id\":\"{}\",\"user_key_version\":{},",
                "\"user_public_key\":\"{}\"}}"
            ),
            crypto_version,
            signing_key_version,
            user_id.hyphenated(),
            user_key_version,
            crate::encode_b64url(user_public_key),
        )
        .as_bytes(),
    );
    out
}

/// The bytes the previous signing key signs to vouch for the next one:
/// `label || JCS({crypto_version, new_public_key, new_version, user_id})`.
pub fn signing_rotation_message(
    crypto_version: u32,
    user_id: Uuid,
    new_version: i32,
    new_public_key: &[u8],
) -> Vec<u8> {
    let mut out = SIGNING_ROTATION_LABEL.to_vec();
    out.extend_from_slice(
        format!(
            "{{\"crypto_version\":{},\"new_public_key\":\"{}\",\"new_version\":{},\"user_id\":\"{}\"}}",
            crypto_version,
            crate::encode_b64url(new_public_key),
            new_version,
            user_id.hyphenated(),
        )
        .as_bytes(),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant() -> EnvironmentKeyGrantWire {
        EnvironmentKeyGrantWire {
            crypto_version: 2,
            algorithm: GRANT_ALGORITHM.to_owned(),
            grantee_id: "018f0000-0000-7000-8000-000000000001".to_owned(),
            grantee_key_version: 1,
            granter_key_version: 3,
            enc: encode_b64url(&[3; 32]),
            sealed_key: encode_b64url(&[4; 48]),
        }
    }

    #[test]
    fn grant_structure() {
        let g = EnvironmentKeyGrant::try_from(grant()).unwrap();
        assert_eq!(EnvironmentKeyGrantWire::from(&g), grant());
        for bad in [
            EnvironmentKeyGrantWire {
                algorithm: GRANT_ALGORITHM.replace("AUTH-", ""),
                ..grant()
            },
            EnvironmentKeyGrantWire {
                crypto_version: 1,
                ..grant()
            },
            EnvironmentKeyGrantWire {
                sealed_key: encode_b64url(&[4; 47]),
                ..grant()
            },
            EnvironmentKeyGrantWire {
                grantee_key_version: 0,
                ..grant()
            },
            EnvironmentKeyGrantWire {
                grantee_id: grant().grantee_id.to_uppercase(),
                ..grant()
            },
        ] {
            assert!(EnvironmentKeyGrant::try_from(bad).is_err());
        }
    }

    #[test]
    fn user_key_structure() {
        let w = UserKeyWire {
            crypto_version: 2,
            algorithm: USER_KEY_ALGORITHM.to_owned(),
            version: 1,
            public_key: encode_b64url(&[1; 32]),
            wrapped_private_key: encode_b64url(&[2; 40]),
        };
        assert_eq!(UserKeyWire::from(&UserKey::try_from(w.clone()).unwrap()), w);
        assert!(
            UserKey::try_from(UserKeyWire {
                wrapped_private_key: encode_b64url(&[2; 32]),
                ..w
            })
            .is_err()
        );
    }

    #[test]
    fn info_and_fingerprint_are_canonical() {
        let id = |n: u8| Uuid::from_bytes([0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, n]);
        let info = String::from_utf8(grant_info(2, id(1), id(2), 3, id(4), 5, id(6), 7)).unwrap();
        assert_eq!(
            info,
            "{\"crypto_version\":2,\"environment_id\":\"00000000-0000-4000-8000-000000000002\",\
             \"grantee_id\":\"00000000-0000-4000-8000-000000000004\",\"grantee_key_version\":5,\
             \"granter_id\":\"00000000-0000-4000-8000-000000000006\",\"granter_key_version\":7,\
             \"key_version\":3,\"purpose\":\"oqalis-environment-key\",\
             \"workspace_id\":\"00000000-0000-4000-8000-000000000001\"}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&info).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), info);

        let fp = key_fingerprint(&[7; 32]);
        assert_eq!(fp.len(), 8 * 4 + 7);
        let full = Sha256::digest([FINGERPRINT_LABEL, &[7; 32][..]].concat());
        assert_eq!(fp.replace(' ', ""), hex::encode(&full[..16]));
        assert_ne!(fp, key_fingerprint(&[8; 32]));
    }
}
