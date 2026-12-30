//! Cross-language check against protocol/vectors/crypto-v2.json, generated
//! by an independent Python implementation (protocol/tools/
//! generate_vectors_v2.py) that first reproduces the RFC 9180 test vectors.
//! Core holds no keys, so this verifies what core is responsible for: wire
//! structure, and the exact AAD, HPKE info, fingerprint and link strings that
//! every client must build.
//!
//! `docs/` is internal and not committed, so these tests skip (with a notice)
//! when the vector file is absent, e.g. in CI.

use oqalis_protocol::*;
use serde_json::Value;
use uuid::Uuid;

fn vectors() -> Option<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../protocol/vectors/crypto-v2.json"
    );
    let text = std::fs::read_to_string(path).expect("protocol/vectors is committed");
    Some(serde_json::from_str(&text).expect("vector json"))
}

fn id(v: &Value) -> Uuid {
    Uuid::parse_str(v.as_str().expect("uuid string")).expect("uuid")
}

fn utf8(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("utf8")
}

#[test]
fn snapshot_envelopes_validate_and_aad_matches() {
    let Some(v) = vectors() else { return };
    for snap in v["snapshots"].as_array().expect("snapshots") {
        let wire: SnapshotEnvelopeWire =
            serde_json::from_value(snap["envelope"].clone()).expect("wire");
        let env = SnapshotEnvelope::try_from(wire.clone()).expect("valid envelope");
        assert_eq!(
            SnapshotEnvelopeWire::from(&env),
            wire,
            "re-encoding is identical"
        );
        let c = &snap["context"];
        let aad = snapshot_aad(
            env.crypto_version,
            env.payload_schema_version,
            env.env_key_version,
            id(&c["workspace_id"]),
            id(&c["project_id"]),
            id(&c["environment_id"]),
            env.snapshot_id,
            env.parent_id,
        );
        assert_eq!(utf8(aad), snap["aad_utf8"].as_str().expect("aad"));
    }
}

#[test]
fn structurally_invalid_negatives_are_rejected_by_core() {
    let Some(v) = vectors() else { return };
    let mut rejected = 0;
    for case in v["negative"].as_array().expect("negative") {
        let result = serde_json::from_value::<SnapshotEnvelopeWire>(case["envelope"].clone())
            .map_err(|_| ())
            .and_then(|w| SnapshotEnvelope::try_from(w).map_err(|_| ()));
        if case["expected"] == "reject_validation" {
            assert!(result.is_err(), "{} must be rejected", case["name"]);
            rejected += 1;
        } else {
            // Authentication failures are only detectable by key holders.
            assert!(result.is_ok(), "{} is structurally valid", case["name"]);
        }
    }
    assert!(rejected >= 4);
}

#[test]
fn vault_and_user_keys_validate() {
    let Some(v) = vectors() else { return };
    let wire: VaultEnvelopeWire =
        serde_json::from_value(v["vault"]["envelope"].clone()).expect("vault wire");
    assert_eq!(
        VaultEnvelopeWire::from(&VaultEnvelope::try_from(wire.clone()).unwrap()),
        wire
    );
    for k in v["user_keys"].as_array().expect("user keys") {
        let wire: UserKeyWire = serde_json::from_value(k["key"].clone()).expect("user key wire");
        let key = UserKey::try_from(wire.clone()).expect("valid user key");
        assert_eq!(UserKeyWire::from(&key), wire);
        assert_eq!(
            key_fingerprint(&key.public_key),
            k["fingerprint"].as_str().unwrap()
        );
    }
}

#[test]
fn grants_validate_and_info_matches() {
    let Some(v) = vectors() else { return };
    let ids = &v["ids"];
    let ek = &v["environment_key"];
    for g in ek["grants"].as_array().expect("grants") {
        let wire: EnvironmentKeyGrantWire =
            serde_json::from_value(g["grant"].clone()).expect("grant wire");
        let grant = EnvironmentKeyGrant::try_from(wire.clone()).expect("valid grant");
        assert_eq!(EnvironmentKeyGrantWire::from(&grant), wire);
        let info = grant_info(
            CRYPTO_VERSION,
            id(&ids["workspace_id"]),
            id(&ids["environment_id"]),
            ek["version"].as_i64().unwrap() as i32,
            grant.grantee_id,
            grant.grantee_key_version,
            id(&g["granter_id"]),
            grant.granter_key_version,
        );
        assert_eq!(utf8(info), g["info_utf8"].as_str().unwrap());
    }
    for g in ek["negative_grants"].as_array().expect("negative grants") {
        let wire: EnvironmentKeyGrantWire = serde_json::from_value(g["grant"].clone()).unwrap();
        assert!(
            EnvironmentKeyGrant::try_from(wire).is_ok(),
            "{}: only the grantee can detect a forged sender",
            g["name"]
        );
    }
}

#[test]
fn deposit_key_and_update_validate() {
    let Some(v) = vectors() else { return };
    let d = &v["deposit"];
    let key_wire: DepositKeyWire = serde_json::from_value(d["key"].clone()).unwrap();
    assert_eq!(
        DepositKeyWire::from(&DepositKey::try_from(key_wire.clone()).unwrap()),
        key_wire
    );
    let update_wire: PendingUpdateWire = serde_json::from_value(d["update"].clone()).unwrap();
    let update = PendingUpdate::try_from(update_wire.clone()).unwrap();
    assert_eq!(PendingUpdateWire::from(&update), update_wire);
    let ids = &v["ids"];
    let info = pending_update_info(&UpdateContext {
        crypto_version: CRYPTO_VERSION,
        deposit_key_version: update.deposit_key_version,
        workspace_id: id(&ids["workspace_id"]),
        project_id: id(&ids["project_id"]),
        environment_id: id(&ids["environment_id"]),
        update_id: update.update_id,
        sender_user_id: id(&d["sender_user_id"]),
        sender_key_version: update.sender_key_version,
    });
    assert_eq!(utf8(info), d["info_utf8"].as_str().unwrap());
}

#[test]
fn vault_link_strings_match() {
    let Some(v) = vectors() else { return };
    let l = &v["vault_link"];
    let pk = decode_b64url(l["public_key"].as_str().unwrap(), "public_key").unwrap();
    let nonce = decode_b64url(l["approver_nonce"].as_str().unwrap(), "nonce").unwrap();
    assert_eq!(
        encode_b64url(&link_commitment(&pk)),
        l["commitment"].as_str().unwrap()
    );
    assert_eq!(
        link_sas(id(&l["link_id"]), &pk, &nonce),
        l["sas"].as_str().unwrap()
    );
    let info = link_info(
        CRYPTO_VERSION,
        id(&l["user_id"]),
        id(&l["link_id"]),
        l["vault_version"].as_i64().unwrap() as i32,
    );
    assert_eq!(utf8(info), l["info_utf8"].as_str().unwrap());
}
