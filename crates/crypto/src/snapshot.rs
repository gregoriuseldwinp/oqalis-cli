use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use oqalis_protocol::{
    CRYPTO_VERSION, MAX_PLAINTEXT_LEN, NONCE_LEN, ProtocolError, SnapshotEnvelope,
    SnapshotEnvelopeWire, snapshot_aad,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{EnvironmentKey, KEY_LEN, RngUnavailable, kw, random};

/// The structured document schema this client writes (`payload-document-v1.md`).
pub const PAYLOAD_SCHEMA_VERSION: u32 = 2;

/// Where a snapshot belongs. Always built from what the client *asked for*,
/// never from IDs echoed by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotContext {
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub snapshot_id: Uuid,
    /// Head the client last pulled, `None` for the first snapshot.
    pub parent_id: Option<Uuid>,
}

#[derive(Debug, thiserror::Error)]
pub enum SealError {
    #[error(transparent)]
    Rng(#[from] RngUnavailable),
    #[error("the document is larger than {MAX_PLAINTEXT_LEN} bytes")]
    TooLarge,
    #[error("invalid snapshot context: {0}")]
    InvalidContext(&'static str),
    #[error("encryption failed")]
    Crypto,
}

/// Why a snapshot was refused. Every case fails closed: nothing is shown,
/// exported or edited.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    #[error("malformed or unsupported envelope: {0}")]
    Validation(ProtocolError),
    /// The envelope is not the snapshot that was requested.
    #[error("the server returned a different snapshot than requested")]
    Context,
    /// Wrong environment key or key version, or the wrapped DEK was tampered with.
    #[error("the environment key does not open this snapshot")]
    Unwrap,
    /// Ciphertext, nonce, tag or bound context was modified.
    #[error("the snapshot failed authentication")]
    Authentication,
}

impl OpenError {
    /// Stable code, as used in the protocol vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "reject_validation",
            Self::Context => "reject_context",
            Self::Unwrap => "reject_unwrap",
            Self::Authentication => "reject_authentication",
        }
    }
}

/// An authenticated plaintext and the outer schema version it was sealed under,
/// which the document layer must match against the inner `schema_version`.
pub struct Opened {
    pub payload_schema_version: u32,
    /// Authenticated through the AAD, so the server cannot relabel it.
    pub parent_id: Option<Uuid>,
    pub plaintext: Zeroizing<Vec<u8>>,
}

/// Where a snapshot lives, without its own identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location {
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("payload_schema_version", &self.payload_schema_version)
            .field("parent_id", &self.parent_id)
            .field("plaintext_len", &self.plaintext.len())
            .finish()
    }
}

/// Encrypts a serialized payload document with a fresh DEK and nonce.
pub fn seal_snapshot(
    key: &EnvironmentKey,
    ctx: &SnapshotContext,
    plaintext: &[u8],
) -> Result<SnapshotEnvelope, SealError> {
    let dek = random::<KEY_LEN>()?;
    let nonce = random::<NONCE_LEN>()?;
    seal_with(key, ctx, plaintext, PAYLOAD_SCHEMA_VERSION, &dek, &nonce)
}

/// Deterministic core of [`seal_snapshot`]. Only the vector tests pass fixed
/// inputs; production callers always go through fresh random values.
pub(crate) fn seal_with(
    key: &EnvironmentKey,
    ctx: &SnapshotContext,
    plaintext: &[u8],
    payload_schema_version: u32,
    dek: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<SnapshotEnvelope, SealError> {
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(SealError::TooLarge);
    }
    if ctx.snapshot_id.is_nil() {
        return Err(SealError::InvalidContext("snapshot_id is nil"));
    }
    if ctx.parent_id == Some(ctx.snapshot_id) {
        return Err(SealError::InvalidContext("parent_id equals snapshot_id"));
    }

    let aad = snapshot_aad(
        CRYPTO_VERSION,
        payload_schema_version,
        key.version(),
        ctx.workspace_id,
        ctx.project_id,
        ctx.environment_id,
        ctx.snapshot_id,
        ctx.parent_id,
    );
    let aead = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, dek).map_err(|_| SealError::Crypto)?);
    let mut ciphertext = plaintext.to_vec();
    aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(*nonce),
        Aad::from(&aad),
        &mut ciphertext,
    )
    .map_err(|_| SealError::Crypto)?;
    let wrapped_dek = kw::wrap(key.expose_bytes(), dek).ok_or(SealError::Crypto)?;

    Ok(SnapshotEnvelope {
        crypto_version: CRYPTO_VERSION,
        payload_schema_version,
        env_key_version: key.version(),
        snapshot_id: ctx.snapshot_id,
        parent_id: ctx.parent_id,
        nonce: nonce.to_vec(),
        wrapped_dek: wrapped_dek.to_vec(),
        ciphertext_and_tag: ciphertext,
    })
}

/// Opens a snapshot in the order the protocol requires, failing closed at each
/// step: structure, requested context, key version and DEK unwrap, AAD from
/// the requested context, then GCM authentication. The caller picks `key` by
/// the envelope's `env_key_version`; a relabelled version fails authentication.
pub fn open_snapshot(
    key: &EnvironmentKey,
    requested: &SnapshotContext,
    wire: SnapshotEnvelopeWire,
) -> Result<Opened, OpenError> {
    let envelope = SnapshotEnvelope::try_from(wire).map_err(OpenError::Validation)?;
    if envelope.snapshot_id != requested.snapshot_id || envelope.parent_id != requested.parent_id {
        return Err(OpenError::Context);
    }
    if envelope.env_key_version != key.version() {
        return Err(OpenError::Unwrap);
    }
    let dek = kw::unwrap(key.expose_bytes(), &envelope.wrapped_dek).ok_or(OpenError::Unwrap)?;

    let aad = snapshot_aad(
        envelope.crypto_version,
        envelope.payload_schema_version,
        envelope.env_key_version,
        requested.workspace_id,
        requested.project_id,
        requested.environment_id,
        envelope.snapshot_id,
        envelope.parent_id,
    );
    let nonce: [u8; NONCE_LEN] = envelope
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| OpenError::Validation(ProtocolError::Length("nonce")))?;
    let aead = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, dek.as_ref()).map_err(|_| OpenError::Authentication)?,
    );
    let mut buf = Zeroizing::new(envelope.ciphertext_and_tag);
    let len = aead
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad),
            buf.as_mut_slice(),
        )
        .map_err(|_| OpenError::Authentication)?
        .len();
    buf.truncate(len);
    Ok(Opened {
        payload_schema_version: envelope.payload_schema_version,
        parent_id: envelope.parent_id,
        plaintext: buf,
    })
}

/// Opens a snapshot requested by id (e.g. the environment's head) when the
/// client cannot know its parent in advance. The parent still comes out
/// authenticated: it is part of the AAD, so a relabelled parent fails GCM.
/// Callers must check freshness themselves (see the rollback rules).
pub fn open_snapshot_by_id(
    key: &EnvironmentKey,
    location: &Location,
    snapshot_id: Uuid,
    wire: SnapshotEnvelopeWire,
) -> Result<Opened, OpenError> {
    let parent_id = match wire.parent_id.as_deref() {
        None => None,
        Some(p) => Some(
            oqalis_protocol::parse_canonical_uuid(p, "parent_id").map_err(OpenError::Validation)?,
        ),
    };
    let ctx = SnapshotContext {
        workspace_id: location.workspace_id,
        project_id: location.project_id,
        environment_id: location.environment_id,
        snapshot_id,
        parent_id,
    };
    open_snapshot(key, &ctx, wire)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(parent: Option<Uuid>) -> SnapshotContext {
        SnapshotContext {
            workspace_id: Uuid::new_v4(),
            project_id: Uuid::new_v4(),
            environment_id: Uuid::new_v4(),
            snapshot_id: Uuid::new_v4(),
            parent_id: parent,
        }
    }

    #[test]
    fn random_seal_open_round_trip() {
        let vault = EnvironmentKey::generate(1).unwrap();
        let c = ctx(Some(Uuid::new_v4()));
        let envelope = seal_snapshot(&vault, &c, b"{\"x\":1}").unwrap();
        let wire = SnapshotEnvelopeWire::from(&envelope);
        let opened = open_snapshot(&vault, &c, wire).unwrap();
        assert_eq!(opened.plaintext.as_slice(), b"{\"x\":1}");
        assert_eq!(opened.payload_schema_version, PAYLOAD_SCHEMA_VERSION);
    }

    #[test]
    fn every_seal_uses_a_fresh_dek_and_nonce() {
        let vault = EnvironmentKey::generate(1).unwrap();
        let c = ctx(None);
        let a = seal_snapshot(&vault, &c, b"same").unwrap();
        let b = seal_snapshot(&vault, &c, b"same").unwrap();
        assert_eq!(a.nonce.len(), NONCE_LEN);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.wrapped_dek, b.wrapped_dek);
        assert_ne!(a.ciphertext_and_tag, b.ciphertext_and_tag);
    }

    #[test]
    fn refuses_oversized_and_self_parented() {
        let vault = EnvironmentKey::generate(1).unwrap();
        let big = vec![b'a'; MAX_PLAINTEXT_LEN + 1];
        assert!(matches!(
            seal_snapshot(&vault, &ctx(None), &big),
            Err(SealError::TooLarge)
        ));
        let mut c = ctx(None);
        c.parent_id = Some(c.snapshot_id);
        assert!(matches!(
            seal_snapshot(&vault, &c, b"x"),
            Err(SealError::InvalidContext(_))
        ));
    }

    #[test]
    fn open_by_id_authenticates_the_parent() {
        let vault = EnvironmentKey::generate(1).unwrap();
        let parent = Uuid::new_v4();
        let c = ctx(Some(parent));
        let loc = Location {
            workspace_id: c.workspace_id,
            project_id: c.project_id,
            environment_id: c.environment_id,
        };
        let wire = SnapshotEnvelopeWire::from(&seal_snapshot(&vault, &c, b"x").unwrap());

        let opened = open_snapshot_by_id(&vault, &loc, c.snapshot_id, wire.clone()).unwrap();
        assert_eq!(opened.parent_id, Some(parent));

        let mut relabelled = wire.clone();
        relabelled.parent_id = Some(Uuid::new_v4().to_string());
        assert_eq!(
            open_snapshot_by_id(&vault, &loc, c.snapshot_id, relabelled).unwrap_err(),
            OpenError::Authentication
        );
        assert_eq!(
            open_snapshot_by_id(&vault, &loc, Uuid::new_v4(), wire).unwrap_err(),
            OpenError::Context
        );
    }

    #[test]
    fn moving_a_snapshot_to_another_environment_fails() {
        let vault = EnvironmentKey::generate(1).unwrap();
        let c = ctx(None);
        let wire = SnapshotEnvelopeWire::from(&seal_snapshot(&vault, &c, b"x").unwrap());
        let moved = SnapshotContext {
            environment_id: Uuid::new_v4(),
            ..c
        };
        assert_eq!(
            open_snapshot(&vault, &moved, wire).unwrap_err(),
            OpenError::Authentication
        );
    }
}
