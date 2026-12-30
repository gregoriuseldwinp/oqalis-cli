use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    CRYPTO_VERSION, NONCE_LEN, ProtocolError, SUPPORTED_PAYLOAD_SCHEMA_VERSIONS, TAG_LEN,
    WRAPPED_KEY_LEN, decode_b64url, encode_b64url, parse_canonical_uuid,
};

/// AES-256-GCM content encryption, DEK wrapped with AES-256-KW under the environment key.
pub const SNAPSHOT_ALGORITHM: &str = "A256GCM+A256KW";
/// Maximum serialized structured document per snapshot (256 KiB), including the
/// base64url source copy and parsed entries. Clients enforce it before encrypting;
/// the server enforces the matching ciphertext cap.
pub const MAX_PLAINTEXT_LEN: usize = 256 * 1024;
/// GCM ciphertext is plaintext length plus the tag.
pub const MAX_CIPHERTEXT_AND_TAG_LEN: usize = MAX_PLAINTEXT_LEN + TAG_LEN;

/// Snapshot envelope exactly as it appears on the wire (JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotEnvelopeWire {
    pub crypto_version: u32,
    pub payload_schema_version: u32,
    pub algorithm: String,
    /// Version of the environment key that wraps the DEK.
    pub env_key_version: i32,
    pub snapshot_id: String,
    pub parent_id: Option<String>,
    pub nonce: String,
    pub wrapped_dek: String,
    pub ciphertext_and_tag: String,
}

/// Structurally validated snapshot envelope with decoded binary fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotEnvelope {
    pub crypto_version: u32,
    pub payload_schema_version: u32,
    pub env_key_version: i32,
    pub snapshot_id: Uuid,
    pub parent_id: Option<Uuid>,
    pub nonce: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub ciphertext_and_tag: Vec<u8>,
}

impl TryFrom<SnapshotEnvelopeWire> for SnapshotEnvelope {
    type Error = ProtocolError;

    fn try_from(w: SnapshotEnvelopeWire) -> Result<Self, Self::Error> {
        if w.crypto_version != CRYPTO_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if !SUPPORTED_PAYLOAD_SCHEMA_VERSIONS.contains(&w.payload_schema_version) {
            return Err(ProtocolError::UnsupportedPayloadSchema);
        }
        if w.algorithm != SNAPSHOT_ALGORITHM {
            return Err(ProtocolError::UnsupportedAlgorithm);
        }
        if w.env_key_version < 1 {
            return Err(ProtocolError::Range("env_key_version"));
        }
        let snapshot_id = parse_canonical_uuid(&w.snapshot_id, "snapshot_id")?;
        let parent_id = w
            .parent_id
            .as_deref()
            .map(|p| parse_canonical_uuid(p, "parent_id"))
            .transpose()?;
        if parent_id == Some(snapshot_id) {
            return Err(ProtocolError::Range("parent_id"));
        }

        let nonce = decode_b64url(&w.nonce, "nonce")?;
        if nonce.len() != NONCE_LEN {
            return Err(ProtocolError::Length("nonce"));
        }
        let wrapped_dek = decode_b64url(&w.wrapped_dek, "wrapped_dek")?;
        if wrapped_dek.len() != WRAPPED_KEY_LEN {
            return Err(ProtocolError::Length("wrapped_dek"));
        }
        // Cheap pre-check on encoded length before allocating the decoded buffer.
        if w.ciphertext_and_tag.len() > MAX_CIPHERTEXT_AND_TAG_LEN.div_ceil(3) * 4 {
            return Err(ProtocolError::Length("ciphertext_and_tag"));
        }
        let ciphertext_and_tag = decode_b64url(&w.ciphertext_and_tag, "ciphertext_and_tag")?;
        if !(TAG_LEN..=MAX_CIPHERTEXT_AND_TAG_LEN).contains(&ciphertext_and_tag.len()) {
            return Err(ProtocolError::Length("ciphertext_and_tag"));
        }

        Ok(Self {
            crypto_version: w.crypto_version,
            payload_schema_version: w.payload_schema_version,
            env_key_version: w.env_key_version,
            snapshot_id,
            parent_id,
            nonce,
            wrapped_dek,
            ciphertext_and_tag,
        })
    }
}

impl From<&SnapshotEnvelope> for SnapshotEnvelopeWire {
    fn from(e: &SnapshotEnvelope) -> Self {
        Self {
            crypto_version: e.crypto_version,
            payload_schema_version: e.payload_schema_version,
            algorithm: SNAPSHOT_ALGORITHM.to_owned(),
            env_key_version: e.env_key_version,
            snapshot_id: e.snapshot_id.hyphenated().to_string(),
            parent_id: e.parent_id.map(|p| p.hyphenated().to_string()),
            nonce: encode_b64url(&e.nonce),
            wrapped_dek: encode_b64url(&e.wrapped_dek),
            ciphertext_and_tag: encode_b64url(&e.ciphertext_and_tag),
        }
    }
}

/// Builds the AES-GCM associated data for a snapshot: RFC 8785 canonical JSON,
/// UTF-8, members sorted by key. All values are integers, lowercase UUID strings
/// or `null`, so no string escaping is ever needed and the output is ASCII.
///
/// Clients must compute this from the resource context they *expect* (the
/// environment they asked for), not from values echoed by the server.
#[allow(clippy::too_many_arguments)]
pub fn snapshot_aad(
    crypto_version: u32,
    payload_schema_version: u32,
    env_key_version: i32,
    workspace_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
    snapshot_id: Uuid,
    parent_id: Option<Uuid>,
) -> Vec<u8> {
    let parent = match parent_id {
        Some(p) => format!("\"{}\"", p.hyphenated()),
        None => "null".to_owned(),
    };
    format!(
        concat!(
            "{{\"crypto_version\":{},\"env_key_version\":{},\"environment_id\":\"{}\",\"parent_id\":{},",
            "\"payload_schema_version\":{},\"project_id\":\"{}\",\"snapshot_id\":\"{}\",",
            "\"workspace_id\":\"{}\"}}"
        ),
        crypto_version,
        env_key_version,
        environment_id.hyphenated(),
        parent,
        payload_schema_version,
        project_id.hyphenated(),
        snapshot_id.hyphenated(),
        workspace_id.hyphenated(),
    )
    .into_bytes()
}
