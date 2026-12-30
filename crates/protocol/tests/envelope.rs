#![allow(clippy::type_complexity)]

use oqalis_protocol::*;
use uuid::Uuid;

const SNAP: &str = "0b4f7e5a-3c1d-4e2f-9a8b-7c6d5e4f3a2b";
const PARENT: &str = "1c5a8f6b-4d2e-4f30-8b9c-8d7e6f5a4b3c";

fn wire() -> SnapshotEnvelopeWire {
    SnapshotEnvelopeWire {
        crypto_version: 2,
        payload_schema_version: 1,
        algorithm: SNAPSHOT_ALGORITHM.into(),
        env_key_version: 1,
        snapshot_id: SNAP.into(),
        parent_id: Some(PARENT.into()),
        nonce: encode_b64url(&[7u8; NONCE_LEN]),
        wrapped_dek: encode_b64url(&[9u8; WRAPPED_KEY_LEN]),
        ciphertext_and_tag: encode_b64url(&[1u8; 48]),
    }
}

#[test]
fn valid_envelope_round_trips() {
    let env = SnapshotEnvelope::try_from(wire()).unwrap();
    assert_eq!(SnapshotEnvelopeWire::from(&env), wire());
}

#[test]
fn rejects_unknown_fields_in_json() {
    let mut v = serde_json::to_value(wire()).unwrap();
    v["plaintext"] = "oops".into();
    assert!(serde_json::from_value::<SnapshotEnvelopeWire>(v).is_err());
}

#[test]
fn rejects_each_malformed_field() {
    let cases: Vec<(fn(&mut SnapshotEnvelopeWire), ProtocolError)> = vec![
        (|w| w.crypto_version = 1, ProtocolError::UnsupportedVersion),
        (
            |w| w.payload_schema_version = 0,
            ProtocolError::UnsupportedPayloadSchema,
        ),
        (
            |w| w.payload_schema_version = 2,
            ProtocolError::UnsupportedPayloadSchema,
        ),
        (
            |w| w.algorithm = "A128GCM".into(),
            ProtocolError::UnsupportedAlgorithm,
        ),
        (
            |w| w.algorithm = "none".into(),
            ProtocolError::UnsupportedAlgorithm,
        ),
        (
            |w| w.snapshot_id = SNAP.to_uppercase(),
            ProtocolError::Uuid("snapshot_id"),
        ),
        (
            |w| w.snapshot_id = SNAP.replace('-', ""),
            ProtocolError::Uuid("snapshot_id"),
        ),
        (
            |w| w.snapshot_id = Uuid::nil().to_string(),
            ProtocolError::Uuid("snapshot_id"),
        ),
        (
            |w| w.parent_id = Some(SNAP.into()),
            ProtocolError::Range("parent_id"),
        ),
        (
            |w| w.nonce = encode_b64url(&[0; 16]),
            ProtocolError::Length("nonce"),
        ),
        (
            |w| w.nonce = "AAAAAAAAAAAAAAAA==".into(),
            ProtocolError::Encoding("nonce"),
        ),
        (
            |w| w.wrapped_dek = encode_b64url(&[0; 32]),
            ProtocolError::Length("wrapped_dek"),
        ),
        (
            |w| w.ciphertext_and_tag = encode_b64url(&[0; 15]),
            ProtocolError::Length("ciphertext_and_tag"),
        ),
        (
            |w| w.ciphertext_and_tag = encode_b64url(&vec![0; MAX_CIPHERTEXT_AND_TAG_LEN + 1]),
            ProtocolError::Length("ciphertext_and_tag"),
        ),
    ];
    for (mutate, expected) in cases {
        let mut w = wire();
        mutate(&mut w);
        assert_eq!(SnapshotEnvelope::try_from(w).unwrap_err(), expected);
    }
}

#[test]
fn accepts_maximum_size_and_empty_plaintext() {
    let mut w = wire();
    w.ciphertext_and_tag = encode_b64url(&vec![0; MAX_CIPHERTEXT_AND_TAG_LEN]);
    assert!(SnapshotEnvelope::try_from(w).is_ok());
    let mut w = wire();
    w.parent_id = None;
    w.ciphertext_and_tag = encode_b64url(&[0; TAG_LEN]);
    assert!(SnapshotEnvelope::try_from(w).is_ok());
}

/// Cross-repo vector: CLI and browser implementations must produce these exact bytes.
#[test]
fn aad_known_answer() {
    let ws = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
    let pj = Uuid::parse_str("00000000-0000-4000-8000-000000000002").unwrap();
    let en = Uuid::parse_str("00000000-0000-4000-8000-000000000003").unwrap();
    let sn = Uuid::parse_str("00000000-0000-4000-8000-000000000004").unwrap();
    let pa = Uuid::parse_str("00000000-0000-4000-8000-000000000005").unwrap();

    assert_eq!(
        String::from_utf8(snapshot_aad(2, 1, 3, ws, pj, en, sn, Some(pa))).unwrap(),
        r#"{"crypto_version":2,"env_key_version":3,"environment_id":"00000000-0000-4000-8000-000000000003","parent_id":"00000000-0000-4000-8000-000000000005","payload_schema_version":1,"project_id":"00000000-0000-4000-8000-000000000002","snapshot_id":"00000000-0000-4000-8000-000000000004","workspace_id":"00000000-0000-4000-8000-000000000001"}"#
    );
    assert_eq!(
        String::from_utf8(snapshot_aad(2, 1, 3, ws, pj, en, sn, None)).unwrap(),
        r#"{"crypto_version":2,"env_key_version":3,"environment_id":"00000000-0000-4000-8000-000000000003","parent_id":null,"payload_schema_version":1,"project_id":"00000000-0000-4000-8000-000000000002","snapshot_id":"00000000-0000-4000-8000-000000000004","workspace_id":"00000000-0000-4000-8000-000000000001"}"#
    );
}

#[test]
fn aad_matches_generic_canonical_json() {
    // serde_json's default map is sorted (BTreeMap), which equals RFC 8785 ordering for ASCII keys.
    let ids: Vec<Uuid> = (0..5).map(|_| Uuid::new_v4()).collect();
    let expected = serde_json::json!({
        "workspace_id": ids[0].to_string(),
        "project_id": ids[1].to_string(),
        "environment_id": ids[2].to_string(),
        "snapshot_id": ids[3].to_string(),
        "parent_id": ids[4].to_string(),
        "crypto_version": 2,
        "env_key_version": 4,
        "payload_schema_version": 7,
    });
    let got = snapshot_aad(2, 7, 4, ids[0], ids[1], ids[2], ids[3], Some(ids[4]));
    assert_eq!(got, serde_json::to_vec(&expected).unwrap());
}

#[test]
fn vault_envelope_validation() {
    let ok = VaultEnvelopeWire {
        crypto_version: 2,
        algorithm: VAULT_ALGORITHM.into(),
        version: 1,
        wrapped_vault_key: encode_b64url(&[3; WRAPPED_KEY_LEN]),
    };
    assert!(VaultEnvelope::try_from(ok.clone()).is_ok());
    let mut bad = ok.clone();
    bad.version = 0;
    assert!(VaultEnvelope::try_from(bad).is_err());
    let mut bad = ok;
    bad.wrapped_vault_key = encode_b64url(&[3; 32]);
    assert!(VaultEnvelope::try_from(bad).is_err());
}

#[test]
fn aad_binds_payload_schema_version() {
    let id = Uuid::new_v4();
    assert_ne!(
        snapshot_aad(2, 1, 1, id, id, id, id, None),
        snapshot_aad(2, 2, 1, id, id, id, id, None)
    );
}

#[test]
fn missing_payload_schema_version_is_rejected() {
    let mut v = serde_json::to_value(wire()).unwrap();
    v.as_object_mut().unwrap().remove("payload_schema_version");
    assert!(serde_json::from_value::<SnapshotEnvelopeWire>(v).is_err());
}
