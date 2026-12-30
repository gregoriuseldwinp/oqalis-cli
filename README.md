# oqalis-cli

Command-line client for OQALIS: end-to-end encrypted `.env` sync. Secrets are
encrypted on your machine; the server ([oqalis-server](https://github.com/gregoriuseldwinp/oqalis-server))
only ever stores ciphertext.

> **Security status.** The CLI implements crypto v2 (`protocol/crypto-v2.md`: one
> vault per user, one key per environment, sealed grants). It uses standard,
> published primitives, but the protocol has not had an independent cryptographic
> review yet and may contain weaknesses that have not been found. Weigh that before
> you store your most sensitive production secrets.

## Layout

| Path | Content |
|---|---|
| `crates/protocol` | Envelope wire schema and AAD. **Copy of `oqalis-server/crates/protocol`**; keep the two identical. |
| `crates/crypto` | Snapshot sealing/opening (AES-256-GCM, DEK wrapped with AES-256-KW under the environment key), user key pairs, environment-key grants, write-only updates and vault links (HPKE, RFC 9180, X25519), vault key and `OQR1-` recovery key. aws-lc-rs primitives, zeroizing key buffers. |
| `crates/cli` | The `oqalis` binary: commands, HTTPS client, OS keychain and config. |
| `crates/document` | Dotenv dialect v1 (lossless parse and edit, classification suggestions) and payload document v1 (RFC 8785 serialization, fail-closed validation). |
| `protocol/` | Protocol spec, JSON Schema and shared test vectors. **Copy of `oqalis-server/docs/protocol`.** |
| `packaging/` | npm packages (launcher plus one binary package per platform) and the Homebrew formula generator. |

A protocol change means a version bump and regenerated vectors in every repository
that carries `protocol/` (server, CLI, dashboard), in the same change.

## Usage

```sh
oqalis login                      # approve a code in the dashboard (device flow)
oqalis login --password           # or: email, password and the emailed code here
oqalis vault init                 # first device: create your vault, save the recovery key
oqalis vault recover              # another device: unlock with the recovery key
oqalis vault link                 # or: get the key from a device that has it (`oqalis vault approve` there)
oqalis vault status
oqalis workspaces                 # workspaces you can use, with your role
oqalis link --project api --env production [--create]   # writes .oqalis.json here
oqalis push                       # encrypt .env and push a new snapshot
oqalis pull                       # decrypt the latest snapshot into .env
oqalis status                     # local vs remote
oqalis history
oqalis list [--reveal] [--type secret|variable]   # latest snapshot; secrets are masked
oqalis get API_KEY                # print one value
oqalis diff [--reveal]            # .env vs the latest snapshot, names only by default
oqalis classify --variable PORT --secret API_KEY  # or no flags: review each entry
oqalis restore 3                  # make revision 3 the latest again (as a new snapshot)
oqalis run -- npm start           # run a command with the snapshot in its environment
oqalis keys                       # your key fingerprint and the members' keys this device trusts
oqalis keys deliver               # give environment keys you hold to members who were granted access
oqalis keys trust a@example.com   # accept a member's key after comparing its fingerprint
oqalis keys export > pins.json    # the keys this device trusts, for OQALIS_PINS in CI
oqalis updates [enable]           # values set in the dashboard without reading any; merged by `pull`
oqalis whoami
oqalis logout [--forget-vault-key]
```

- **Credentials live only in the OS keychain** (macOS Keychain, Windows Credential
  Manager, Linux Secret Service): the CLI token per API and the vault key per
  user. Without a keychain the command fails; nothing is written to a file.
  `~/.config/oqalis/` (0600 files) holds only the API URL, email, workspace and
  token id, the last synced revision per environment, and the public keys of
  other members this device trusted.
- **Keys.** Your vault key (one per account) wraps your X25519 key pair. Each
  environment has its own key, in versions; it wraps the snapshots' data keys and
  reaches a member as a *grant* sealed to their key pair (HPKE auth mode), so a
  member who was not given an environment cannot decrypt it, whatever the server
  does. The first `push` creates the key; when someone loses access, the next
  `push` first creates a new version for everyone who still has it.
- **The server is not trusted with public keys.** Your own key pair is used only
  after your vault key unwraps it and the public key matches the private key. A
  member's key is used only after a person confirmed its fingerprint on this
  device: the command shows it and asks, or you run `oqalis keys trust <email>`.
  Nothing is trusted on first sight, and without a terminal the command fails
  instead of asking. A different key under the same version is always refused. A
  grant is accepted only if it verifies as sealed by a trusted key, and the
  server cannot move an environment back to an older key version than this
  device saw. Compare fingerprints out of band with `oqalis keys` on both devices.
- **New members wait for a key.** After an invitation is accepted, someone who
  holds the environment's key runs `oqalis keys deliver` (`pull` and `push` say
  when somebody is waiting). It lists who gets which environment and asks first,
  because the member list comes from the server. The same goes for a new key
  version: every recipient must be someone whose key you confirmed.
- **`vault link`** moves the vault key to a new device without the recovery key:
  the new device commits to a one-time key, both devices show a six-digit code,
  and you confirm on both that they match before the key is sent and before it
  is accepted. The account must already have a key pair to check the received
  key against; a new one is never created under a linked key.
- **Password login never keeps a session.** It signs in, issues a scoped CLI
  token for this device, and revokes the session immediately.
- **`vault init` always asks for a fresh sign-in**, because only an interactive
  session may create the vault envelope. It refuses to run without a terminal,
  shows the recovery key once and requires you to type it back before uploading.
- `logout` revokes the token on the server. The vault key stays on the device
  unless you pass `--forget-vault-key`; after that only the recovery key restores it.
- The API defaults to `https://api.oqalis.my.id`; override with
  `--api-url` or `OQALIS_API_URL`. Redirects are refused so a token is never sent
  elsewhere. Plain http is accepted only for a loopback core with
  `OQALIS_INSECURE_LOOPBACK=true`.
- `.oqalis.json` holds only IDs, names and the dotenv path, so it can be committed.
  The path must stay inside the project and no part of it may be a symlink; a
  cloned repository cannot make `pull` write elsewhere or `push` read another
  file. Files are written through a randomly named temporary file created
  exclusively. `link` warns when the dotenv file is not git-ignored.
- **No silent overwrites.** `push` refuses while the remote has snapshots this
  device has not pulled; `pull` refuses to overwrite local edits that were never
  pushed. `--force` overrides either. Pushes are compare-and-swap with an
  idempotency key, retried with identical bytes on network errors.
- **Rollback detection.** Each device remembers the last snapshot it saw (by the
  id it generated itself, not the one the server echoes), and refuses a server
  that claims an environment it synced before is empty. `pull`
  follows authenticated parent links from the new head back to it and refuses a
  head that does not descend from it. A fresh device cannot prove freshness this
  way (documented limitation).
- Local change detection uses a keyed fingerprint (HMAC under a key derived from
  the vault key) in `state.json`, so nothing guessable about the file is stored.
- **Secrets are masked.** `list` shows a fixed `********` for secret entries and
  the value of variable entries; `diff` shows names only. Values appear only with
  `--reveal` or `get`. Control characters are escaped, so a value cannot send
  escape sequences to the terminal. The type is a display policy: both types are
  encrypted identically, and `classify` pushes a new snapshot like any other change.
  New entries are stored as secret; `push` points out names that look like plain
  configuration, and you decide.
- **`run` writes nothing to disk.** It decrypts the latest snapshot in memory and
  replaces itself with the command (on Unix), so signals and the exit status are
  the command's own. Values are passed as they are, with no shell expansion. It
  refuses duplicated names, and the command never sees `OQALIS_TOKEN` or
  `OQALIS_RECOVERY_KEY`. Entries that change which code a program loads (`PATH`,
  `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `BASH_ENV`, ...) are held back with a warning
  unless you pass `--allow-loader-vars`: every member with write access can set
  them.
- `list`, `get` and `run` apply the same rollback check as `pull` and refuse a head
  that does not descend from what this device last saw.
- **`restore` never rewrites history.** It decrypts the old revision locally and
  pushes it as a new snapshot on top of the current head, keeping entry ids and
  types, then writes the file under the same checks as `pull`.
- **Write-only updates.** `oqalis updates enable` creates the environment's
  deposit key (fresh sign-in required). A member can then set values in the
  dashboard without being able to read anything: the update is sealed to the
  deposit key with the member's own key pair (HPKE auth mode), so neither the
  server nor anyone else can forge one. `pull` opens each update only with a
  sender key this device trusts, shows which names it adds or changes and who
  set them, asks again when the sender can no longer write there, and merges
  into a new snapshot only after you agree. Without a terminal nothing is
  merged. One that fails verification or touches a duplicated name stays
  pending and is reported.
- **CI and servers** have no keychain. Set `OQALIS_TOKEN` (an access token from the
  dashboard; "Pull only" is enough for `pull` and `run`) and `OQALIS_RECOVERY_KEY`
  as secrets of the CI system, commit `.oqalis.json`, and run `oqalis pull` or
  `oqalis run -- <cmd>`. Both are used for that command only and never stored.
  Anyone holding the recovery key can decrypt everything that account can reach:
  use an account that was granted only the environments the runner needs. A
  runner has nobody to compare fingerprints, so it trusts only the keys in the
  file named by `OQALIS_PINS`: run `oqalis keys export > pins.json` on a device
  where you confirmed them and give the runner that file (public keys only; it
  can be committed). Keys the runner's own account created need no pin. A token
  limited to one project cannot `link` (core hides the project list from it);
  link on your own device instead.
- A workspace restricted for unpaid invoices stays readable; changes are refused
  with a clear message.
- Secret prompts read from stdin when it is not a terminal (like
  `docker login --password-stdin`), for scripted use.

## Install

Releases carry prebuilt binaries for macOS (arm64, x64), Linux (arm64, x64; glibc,
needs `libdbus-1` for the Secret Service keychain) and Windows (x64).

```sh
npm install -g oqalis             # launcher + the binary package for your platform, no install scripts
brew install <tap>/oqalis         # formula `oqalis.rb` is attached to every release
cargo install --path crates/cli   # from source
```

## Release

1. Set `version` under `[workspace.package]` in `Cargo.toml`, run `cargo check` to
   refresh `Cargo.lock`, and merge.
2. Push the tag `v<version>`. `.github/workflows/release.yml` builds every target,
   attests each archive (build provenance), attaches the archives, `SHA256SUMS` and
   `oqalis.rb` to a GitHub release, and publishes the npm packages if the
   `NPM_TOKEN` secret is set (platform packages first, then `oqalis`).
3. Copy `oqalis.rb` into the Homebrew tap's `Formula/`.

Homebrew downloads the release archives, so that channel only works while the
release assets are publicly downloadable.

## Develop

```sh
cargo test --workspace        # includes every shared vector
cargo clippy --workspace --all-targets -- -D warnings
```

The tests check, against an independent Python implementation:

- the standard AES-KW and AES-256-GCM known-answer tests;
- HPKE against RFC 9180 (A.1.1 base mode, A.1.3 auth mode);
- recovery key text, typo detection and wrong-key rejection;
- byte-identical sealing of snapshots, grants, write-only updates and vault
  links from fixed ephemeral keys, and the tamper cases with their expected outcome
  (`protocol/vectors/crypto-v2.json`);
- dotenv parsing (19 files), errors (16), lossless edits (9) and classification;
- payload document validation order and codes (15 cases), and canonical serialization.

## Security rules for contributors

- Key material only in `Zeroizing` buffers; no `Debug` impl may print keys or values.
- Errors carry codes and line numbers, never file content.
- Every DEK and nonce comes from the OS CSPRNG; fixed values exist only in tests.
- Open in the protocol's order and fail closed: structure, requested context,
  unwrap, AAD from the requested context, GCM, then document validation.
- HPKE `info` and AAD are built from what the client asked for and from keys it
  trusts, never from values the server echoes.

## Roadmap

1. ✅ Crypto core, conformant with the shared vectors.
2. ✅ Dotenv dialect and payload document.
3. ✅ `login` (device flow, plus password + emailed code), `logout`, `whoami`, `vault init`,
   `vault recover`, `vault status`, with keys and tokens in the OS keychain (fail closed).
4. ✅ `link`, `push`, `pull`, `status`, `history`, rollback detection.
5. ✅ `classify`, masked `list` / `get` / `diff`, `restore`, `run -- <cmd>`, access
   tokens for CI (`OQALIS_TOKEN`, `OQALIS_RECOVERY_KEY`), release builds (GitHub
   Releases, npm with per-platform binary packages and no install scripts, Homebrew).
6. ✅ Crypto v2 and teams: per-user vault, user key pairs, per-environment keys with
   grants, rotation after revocation, `keys deliver`, pinned member keys,
   write-only updates (`updates`, merged on `pull`), vault links, `workspaces`.
7. Not started: rotating your own key pair or the recovery key from the CLI;
   passkey unlockers stay a dashboard feature.
