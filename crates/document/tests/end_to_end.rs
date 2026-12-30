//! The full client pipeline without a server: import a dotenv file, seal it,
//! open it, validate it and export it byte-for-byte.

use oqalis_crypto::{EnvironmentKey, SnapshotContext, open_snapshot, seal_snapshot};
use oqalis_document::Document;
use oqalis_protocol::SnapshotEnvelopeWire;
use uuid::Uuid;

#[test]
fn dotenv_survives_seal_and_open_byte_for_byte() {
    let source = "\u{feff}# prod\r\nexport DATABASE_URL=\"postgres://u:p@db/app\"\r\nCERT='-----BEGIN-----\r\nabc\r\n-----END-----'\r\nGREETING=héllo wörld # inline\r\nEMPTY=\r\n";
    let doc = Document::import(source.as_bytes().to_vec(), None)
        .unwrap()
        .document;
    let plaintext = doc.to_plaintext().unwrap();

    let key = EnvironmentKey::generate(1).unwrap();
    let ctx = SnapshotContext {
        workspace_id: Uuid::new_v4(),
        project_id: Uuid::new_v4(),
        environment_id: Uuid::new_v4(),
        snapshot_id: Uuid::new_v4(),
        parent_id: None,
    };
    let envelope = seal_snapshot(&key, &ctx, &plaintext).unwrap();
    let wire = SnapshotEnvelopeWire::from(&envelope);

    let json = serde_json::to_string(&wire).unwrap();
    assert!(!json.contains("postgres://"), "no plaintext on the wire");
    assert!(!json.contains("DATABASE_URL"), "names are encrypted too");

    let opened = open_snapshot(&key, &ctx, wire).unwrap();
    let back = Document::from_plaintext(&opened.plaintext, opened.payload_schema_version).unwrap();
    assert_eq!(back.source(), source.as_bytes(), "export is byte-identical");
    assert_eq!(back, doc);
}
