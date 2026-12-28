# oqalis-cli

Command-line client for OQALIS: end-to-end encrypted `.env` sync. Secrets are
encrypted on your machine; the server ([oqalis-server](https://github.com/gregoriuseldwinp/oqalis-server))
only ever stores ciphertext.

> **Status: early development.** It implements the *proposed* protocol v1, which
> has not had its independent cryptographic review yet. Use synthetic secrets only.

## Layout

| Path | Content |
|---|---|
| `crates/protocol` | Envelope wire schema and AAD. **Copy of `oqalis-server/crates/protocol`**; keep the two identical. |
| `crates/crypto` | Snapshot sealing/opening (AES-256-GCM, DEK wrapped with AES-256-KW), vault key and `OQR1-` recovery key. aws-lc-rs primitives, zeroizing key buffers. |
| `crates/document` | Dotenv dialect v1 (lossless parse and edit, classification suggestions) and payload document v1 (RFC 8785 serialization, fail-closed validation). |
| `protocol/` | Protocol spec, JSON Schema and shared test vectors. **Copy of `oqalis-server/docs/protocol`.** |

A protocol change means a version bump and regenerated vectors in every repository
that carries `protocol/` (server, CLI, dashboard), in the same change.

## Develop

```sh
cargo test --workspace        # includes every shared vector
cargo clippy --workspace --all-targets -- -D warnings
```

The tests check, against an independent Python implementation:

- the standard AES-KW and AES-256-GCM known-answer tests;
- recovery key text, typo detection and wrong-key rejection;
- byte-identical snapshot sealing, and the 13 tamper cases with their expected outcome;
- dotenv parsing (19 files), errors (16), lossless edits (9) and classification;
- payload document validation order and codes (15 cases), and canonical serialization.

## Security rules for contributors

- Key material only in `Zeroizing` buffers; no `Debug` impl may print keys or values.
- Errors carry codes and line numbers, never file content.
- Every DEK and nonce comes from the OS CSPRNG; fixed values exist only in tests.
- Open in the protocol's order and fail closed: structure, requested context,
  unwrap, AAD from the requested context, GCM, then document validation.

## Roadmap

1. ✅ Crypto core, conformant with the shared vectors.
2. ✅ Dotenv dialect and payload document.
3. `login` (device flow, plus password + emailed code), `logout`, `whoami`, `vault init`,
   `vault recover`, with keys and tokens in the OS keychain (fail closed).
4. `link`, `push`, `pull`, `status`, `history`, rollback warnings.
5. `classify`, masked output, `run -- <cmd>`, release builds (GitHub Releases,
   npm with per-platform binary packages and no install scripts, Homebrew).
