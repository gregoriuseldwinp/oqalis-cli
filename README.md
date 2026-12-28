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
| `crates/cli` | The `oqalis` binary: commands, HTTPS client, OS keychain and config. |
| `crates/document` | Dotenv dialect v1 (lossless parse and edit, classification suggestions) and payload document v1 (RFC 8785 serialization, fail-closed validation). |
| `protocol/` | Protocol spec, JSON Schema and shared test vectors. **Copy of `oqalis-server/docs/protocol`.** |

A protocol change means a version bump and regenerated vectors in every repository
that carries `protocol/` (server, CLI, dashboard), in the same change.

## Usage

```sh
oqalis login                      # approve a code in the dashboard (device flow)
oqalis login --password           # or: email, password and the emailed code here
oqalis vault init                 # first device: create the vault, save the recovery key
oqalis vault recover              # every other device: unlock with the recovery key
oqalis vault status
oqalis link --project api --env production [--create]   # writes .oqalis.json here
oqalis push                       # encrypt .env and push a new snapshot
oqalis pull                       # decrypt the latest snapshot into .env
oqalis status                     # local vs remote
oqalis history
oqalis whoami
oqalis logout [--forget-vault-key]
```

- **Credentials live only in the OS keychain** (macOS Keychain, Windows Credential
  Manager, Linux Secret Service): the CLI token per API and the vault key per
  workspace. Without a keychain the command fails; nothing is written to a file.
  `~/.config/oqalis/config.json` (0600) holds only the API URL, email, workspace
  and token id.
- **Password login never keeps a session.** It signs in, issues a scoped CLI
  token for this device, and revokes the session immediately.
- **`vault init` always asks for a fresh sign-in**, because only an interactive
  session may create the vault envelope. It refuses to run without a terminal,
  shows the recovery key once and requires you to type it back before uploading.
- `logout` revokes the token on the server. The vault key stays on the device
  unless you pass `--forget-vault-key`; after that only the recovery key restores it.
- The API defaults to the beta (`https://api.oqalis.my.id`); override with
  `--api-url` or `OQALIS_API_URL`. Redirects are refused so a token is never sent
  elsewhere. Plain http is accepted only for a loopback core with
  `OQALIS_INSECURE_LOOPBACK=true`.
- `.oqalis.json` holds only IDs, names and the dotenv path, so it can be committed.
  The path must stay inside the project; a cloned repository cannot make `pull`
  write elsewhere. `link` warns when the dotenv file is not git-ignored.
- **No silent overwrites.** `push` refuses while the remote has snapshots this
  device has not pulled; `pull` refuses to overwrite local edits that were never
  pushed. `--force` overrides either. Pushes are compare-and-swap with an
  idempotency key, retried with identical bytes on network errors.
- **Rollback detection.** Each device remembers the last snapshot it saw. `pull`
  follows authenticated parent links from the new head back to it and refuses a
  head that does not descend from it. A fresh device cannot prove freshness this
  way (documented limitation).
- Local change detection uses a keyed fingerprint (HMAC under a key derived from
  the vault key) in `state.json`, so nothing guessable about the file is stored.
- Secret prompts read from stdin when it is not a terminal (like
  `docker login --password-stdin`), for scripted use.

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
3. ✅ `login` (device flow, plus password + emailed code), `logout`, `whoami`, `vault init`,
   `vault recover`, `vault status`, with keys and tokens in the OS keychain (fail closed).
4. ✅ `link`, `push`, `pull`, `status`, `history`, rollback detection.
5. `classify`, masked output, `run -- <cmd>`, release builds (GitHub Releases,
   npm with per-platform binary packages and no install scripts, Homebrew).
