# Write-only updates ("deposits") — crypto v1

Status: **proposed**. Server side implemented (`crates/protocol/src/deposit.rs`,
`/v1/workspaces/{w}/deposit-key`, `/v1/environments/{e}/pending-updates`). Client
sides (CLI merge, dashboard form) and shared HPKE vectors are still to do. Needs
the same independent review as the rest of v1.

Goal: a browser can **set or overwrite** secrets without being able to read any,
like GitHub Actions secrets. The browser never holds the vault key.

## Deposit key

| Field | Rule |
|---|---|
| `crypto_version` | `1` |
| `algorithm` | `"HPKE-X25519-SHA256-A256GCM"` (RFC 9180: KEM 0x0020 DHKEM(X25519, HKDF-SHA256), KDF 0x0001 HKDF-SHA256, AEAD 0x0002 AES-256-GCM) |
| `version` | integer ≥ 1; create with `expected_version: null` and `version: 1`, rotate with `expected_version = current`, `version = current + 1` |
| `public_key` | base64url, 32 bytes (X25519) |
| `wrapped_private_key` | base64url, 40 bytes: `AES-KW(vault_key, x25519_private_key)` (RFC 3394, default IV) |

- Created by a client that holds the vault key, from 32 bytes of OS CSPRNG
  (the X25519 private scalar). It must check `public_key == X25519(private, 9)`
  before uploading.
- **Only an interactive session may create or rotate it** (`vault init`, or a
  dedicated CLI command that signs in). Whoever sets the public key receives every
  secret typed into the dashboard afterwards, so a leaked CLI token must not be
  able to replace it. Core also requires the vault envelope to exist.
- All versions are kept; updates sealed to an older version stay openable.

### Fingerprint

Clients show `SHA-256(public_key)[0..8]` as 16 lowercase hex characters in four
groups (`a1b2 c3d4 e5f6 0718`). The dashboard shows it next to the form; `oqalis
vault status` shows it too. A mismatch means the key on the server is not the one
the CLI created.

> **Superseded for updates by crypto-v2.md §4:** updates are sealed in HPKE auth
> mode with the depositor's user key and carry `sender_key_version`; the `info`
> adds `sender_key_version` and `sender_user_id`. The base-mode format below is
> refused by core.

## Pending update (wire)

| Field | Rule |
|---|---|
| `crypto_version` | `1` |
| `algorithm` | as above |
| `update_id` | lowercase canonical UUID, client-generated (v4 or v7), unique |
| `deposit_key_version` | the deposit key version sealed to; must exist |
| `enc` | base64url, 32 bytes (HPKE encapsulated key) |
| `ciphertext` | base64url, 16 … 16 400 bytes (≤ 16 KiB plaintext + 16-byte tag) |

Submitted with `POST /v1/environments/{e}/pending-updates` `{"update": …}` by an
interactive session only. The plan's `pending_updates_per_environment` caps open
updates. The owner gets an email notice for every submission.

## Sealing (browser)

1. Build the plaintext (below), RFC 8785, at most 16 384 bytes.
2. `info` = RFC 8785 JSON, keys sorted, from the context the client **requested**:

   ```
   {"crypto_version":1,"deposit_key_version":<n>,"environment_id":"<uuid>","project_id":"<uuid>","purpose":"oqalis-pending-update","update_id":"<uuid>","workspace_id":"<uuid>"}
   ```

   (`oqalis_protocol::pending_update_info`).
3. HPKE single-shot `Seal(pkR = public_key, info, aad = "", pt)` in base mode,
   giving `enc` and `ciphertext`. Fresh ephemeral key per update.

Binding the context into `info` means core cannot move an update to another
environment, workspace or key version: opening fails.

## Plaintext

```json
{"entries":[{"name":"API_KEY","type":"secret","value":"..."}],"schema_version":1}
```

| Field | Rule |
|---|---|
| `schema_version` | `1` |
| `entries` | 1 … 50 items, names unique within the update |
| `entries[].name` | dotenv dialect v1 name: `^[A-Za-z_][A-Za-z0-9_]*$`, ≤ 256 bytes |
| `entries[].type` | `"secret"` or `"variable"` |
| `entries[].value` | string, no NUL |

Decoders reject duplicate keys and unknown fields, like the payload document.

## Opening and merging (CLI on `pull`)

1. `GET /v1/environments/{e}/pending-updates` (oldest first).
2. For each update: fetch the deposit key of that version, unwrap the private key
   with the vault key, check `X25519(private, 9) == public_key` (detects a
   swapped public key), build `info` from the requested context, HPKE `Open`.
   Any failure: leave the update pending, report it, continue with the others.
3. Apply in order onto the current head document, by name:
   - exactly one entry with the name: replace its value (lossless edit), set its type;
   - no entry: append `NAME=<value>` and use the given type;
   - duplicated name: refuse this update (the user must resolve duplicates).
4. Push one new snapshot (normal CAS push), then
   `POST /v1/environments/{e}/pending-updates/applied {"snapshot_id", "update_ids"}`.
   If the push loses a race, re-pull and redo the merge; nothing was marked yet.
5. Write the merged file locally.

## Known limitation

A compromised core can replace the public key with its own. Secrets typed into the
dashboard afterwards are then exposed (existing vault contents are not). The CLI
detects it when opening fails or the key check in step 2 fails, and the
fingerprint lets a user compare. Core cannot read update content without
such a swap.

In this v1 format updates were sealed in base mode, so anyone holding the
deposit public key, core included, could seal a valid one; v2 authenticates the
sender (crypto-v2.md §4). Clients must still never merge pending updates silently. They show
each name (new or changed) and require the editor to approve, never merge
without an interactive user, and warn on names that change process behaviour
(PATH, LD_PRELOAD, DYLD_*, NODE_OPTIONS, BASH_ENV).
