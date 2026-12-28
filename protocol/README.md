# Protocol contract (proposed, v1)

Shared contract for oqalis-core, oqalis-cli and oqalis-dashboard. All documents are
**proposed** and need founder approval and independent cryptographic review
before M2 (PRD v0.2 §11, §14).

| File | Content | Consumed by |
|---|---|---|
| `envelope-v1.md` | Envelope, AAD, sealing procedure, recovery key format | core, CLI, dashboard |
| `payload-document-v1.md` | Encrypted document format and validation order | CLI, dashboard |
| `payload-schema-v1.json` | JSON Schema (2020-12) for the document | CLI, dashboard |
| `dotenv-dialect-v1.md` | Parsing, spans, errors, lossless edits, classification suggestions | CLI, dashboard |
| `vectors/crypto-v1.json` | KATs, full snapshot and recovery vectors, tamper cases | all |
| `vectors/documents-v1.json` | Valid and invalid decrypted documents | CLI, dashboard |
| `vectors/dotenv-v1.json` | Parse, error, edit and classification fixtures | CLI, dashboard |
| `tools/generate_vectors.py` | Non-normative Python reference that produces the vectors | reviewers |

Regenerate the vectors (output is deterministic):

```sh
python3 -m venv .venv && .venv/bin/pip install cryptography==44.0.2 jsonschema==4.23.0
.venv/bin/python -I docs/protocol/tools/generate_vectors.py docs/protocol
```

Any change to a rule requires a version bump (`crypto_version` or
`payload_schema_version`) and regenerated vectors in all three repositories.

## Decisions to confirm during review

1. Encoders serialize the document with RFC 8785 JCS. Decoders reject duplicate keys and unknown fields.
2. Dialect: no interpolation at all. Double-quoted escapes are limited to `\n \r \t \\ \"`. Backticks are unsupported. A BOM is allowed only at offset 0.
3. `#` starts an inline comment only when whitespace comes before it (`COLOR=#fff` is a value).
4. Duplicate names are kept. Name-based edits and injection are blocked until the user resolves them.
5. A value edit keeps the original quoting style when possible and falls back to double quotes.
6. Recovery key text is `OQR1-` + base64url(key ‖ 4-byte SHA-256 checksum), used directly as the AES-KW key-encryption key.
7. A wrapped DEK is not bound to its context by AES-KW itself. Swapping in another snapshot's wrapped DEK makes GCM authentication fail (covered by a vector). The reviewer should confirm this is enough.
8. The classification suggestion lists in `dotenv-dialect-v1.md`.
