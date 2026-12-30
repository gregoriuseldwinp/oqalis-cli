//! Property-based fuzzing of every parser that takes untrusted input. Runs on the
//! stable toolchain in CI: no panics on arbitrary input, and whatever is
//! accepted re-encodes to exactly the same text (one canonical form).

use oqalis_protocol::*;
use proptest::prelude::*;
use uuid::Uuid;

/// Strings near the valid base64url space, plus arbitrary text.
fn b64ish() -> impl Strategy<Value = String> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..80).prop_map(|b| encode_b64url(&b)),
        "[A-Za-z0-9_+/=-]{0,80}",
        any::<String>(),
    ]
}

/// Correct-length encodings are common so later checks are reached too.
fn b64_of_len(n: usize) -> impl Strategy<Value = String> {
    prop_oneof![
        3 => proptest::collection::vec(any::<u8>(), n..=n).prop_map(|b| encode_b64url(&b)),
        1 => b64ish(),
    ]
}

fn uuidish() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => any::<[u8; 16]>().prop_map(|b| Uuid::from_bytes(b).hyphenated().to_string()),
        1 => any::<[u8; 16]>().prop_map(|b| Uuid::from_bytes(b).hyphenated().to_string().to_uppercase()),
        1 => any::<[u8; 16]>().prop_map(|b| Uuid::from_bytes(b).simple().to_string()),
        1 => any::<String>(),
    ]
}

fn algorithm(valid: &'static str) -> impl Strategy<Value = String> {
    prop_oneof![3 => Just(valid.to_owned()), 1 => any::<String>()]
}

fn small_version() -> impl Strategy<Value = u32> {
    prop_oneof![3 => Just(2u32), 1 => any::<u32>()]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn b64_round_trips_and_is_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..300), s in b64ish()) {
        prop_assert_eq!(decode_b64url(&encode_b64url(&bytes), "f").unwrap(), bytes);
        if let Ok(decoded) = decode_b64url(&s, "f") {
            prop_assert_eq!(encode_b64url(&decoded), s);
        }
    }

    #[test]
    fn snapshot_envelope_never_panics_and_is_canonical(
        crypto_version in small_version(),
        payload_schema_version in small_version(),
        algorithm in algorithm(SNAPSHOT_ALGORITHM),
        env_key_version in any::<i32>(),
        snapshot_id in uuidish(),
        parent_id in proptest::option::of(uuidish()),
        nonce in b64_of_len(NONCE_LEN),
        wrapped_dek in b64_of_len(WRAPPED_KEY_LEN),
        ciphertext_and_tag in b64_of_len(64),
    ) {
        let wire = SnapshotEnvelopeWire {
            crypto_version, payload_schema_version, algorithm, env_key_version, snapshot_id, parent_id,
            nonce, wrapped_dek, ciphertext_and_tag,
        };
        if let Ok(env) = SnapshotEnvelope::try_from(wire.clone()) {
            prop_assert_eq!(SnapshotEnvelopeWire::from(&env), wire);
            prop_assert_ne!(Some(env.snapshot_id), env.parent_id);
        }
    }

    #[test]
    fn vault_envelope_never_panics_and_is_canonical(
        crypto_version in small_version(),
        algorithm in algorithm(VAULT_ALGORITHM),
        version in any::<i32>(),
        wrapped_vault_key in b64_of_len(WRAPPED_KEY_LEN),
    ) {
        let wire = VaultEnvelopeWire { crypto_version, algorithm, version, wrapped_vault_key };
        if let Ok(env) = VaultEnvelope::try_from(wire.clone()) {
            prop_assert_eq!(VaultEnvelopeWire::from(&env), wire);
        }
    }

    #[test]
    fn deposit_key_never_panics_and_is_canonical(
        crypto_version in small_version(),
        algorithm in algorithm(DEPOSIT_ALGORITHM),
        version in any::<i32>(),
        env_key_version in any::<i32>(),
        public_key in b64_of_len(X25519_KEY_LEN),
        wrapped_private_key in b64_of_len(WRAPPED_KEY_LEN),
    ) {
        let wire = DepositKeyWire { crypto_version, algorithm, version, env_key_version, public_key, wrapped_private_key };
        if let Ok(key) = DepositKey::try_from(wire.clone()) {
            prop_assert_eq!(DepositKeyWire::from(&key), wire);
        }
    }

    #[test]
    fn pending_update_never_panics_and_is_canonical(
        crypto_version in small_version(),
        algorithm in algorithm(UPDATE_ALGORITHM),
        update_id in uuidish(),
        deposit_key_version in any::<i32>(),
        sender_key_version in any::<i32>(),
        enc in b64_of_len(X25519_KEY_LEN),
        ciphertext in b64_of_len(48),
    ) {
        let wire = PendingUpdateWire { crypto_version, algorithm, update_id, deposit_key_version, sender_key_version, enc, ciphertext, created_at: None };
        if let Ok(update) = PendingUpdate::try_from(wire.clone()) {
            prop_assert_eq!(PendingUpdateWire::from(&update), wire);
        }
    }

    #[test]
    fn grant_never_panics_and_is_canonical(
        crypto_version in small_version(),
        algorithm in algorithm(GRANT_ALGORITHM),
        grantee_id in uuidish(),
        grantee_key_version in any::<i32>(),
        granter_key_version in any::<i32>(),
        enc in b64_of_len(X25519_KEY_LEN),
        sealed_key in b64_of_len(GRANT_SEALED_LEN),
    ) {
        let wire = EnvironmentKeyGrantWire {
            crypto_version, algorithm, grantee_id, grantee_key_version, granter_key_version, enc, sealed_key,
        };
        if let Ok(grant) = EnvironmentKeyGrant::try_from(wire.clone()) {
            prop_assert_eq!(EnvironmentKeyGrantWire::from(&grant), wire);
        }
    }

    #[test]
    fn wire_json_parsing_never_panics(json in any::<String>()) {
        let _ = serde_json::from_str::<SnapshotEnvelopeWire>(&json);
        let _ = serde_json::from_str::<VaultEnvelopeWire>(&json);
        let _ = serde_json::from_str::<DepositKeyWire>(&json);
        let _ = serde_json::from_str::<PendingUpdateWire>(&json);
        let _ = serde_json::from_str::<EnvironmentKeyGrantWire>(&json);
        let _ = serde_json::from_str::<UserKeyWire>(&json);
    }

    #[test]
    fn aad_and_info_are_canonical_json(
        ids in any::<[[u8; 16]; 5]>(),
        has_parent in any::<bool>(),
        version in any::<u32>(),
        key_version in any::<i32>(),
    ) {
        let [ws, project, env, snapshot, parent] = ids.map(Uuid::from_bytes);
        let aad = String::from_utf8(snapshot_aad(version, version, key_version, ws, project, env, snapshot, has_parent.then_some(parent))).unwrap();
        let info = String::from_utf8(pending_update_info(&UpdateContext {
            crypto_version: version, deposit_key_version: key_version, workspace_id: ws, project_id: project,
            environment_id: env, update_id: snapshot, sender_user_id: parent, sender_key_version: key_version,
        })).unwrap();
        let grant = String::from_utf8(grant_info(version, ws, env, key_version, project, key_version, snapshot, key_version)).unwrap();
        let link = String::from_utf8(link_info(version, ws, env, key_version)).unwrap();
        for text in [aad, info, grant, link] {
            let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
            // serde_json's default map is sorted: equal output means sorted keys,
            // no whitespace and minimal escaping.
            prop_assert_eq!(serde_json::to_string(&parsed).unwrap(), text);
        }
    }
}
