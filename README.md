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
oqalis init                       # one command for a new project: sign in, vault, link, .gitignore, first push
oqalis doctor                     # what is set up here, the next step, and who has to take it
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
oqalis keys                       # your identity fingerprint and the members this device trusts
oqalis keys deliver               # give environment keys you hold to members who were granted access
oqalis keys trust a@example.com   # accept a member after comparing their fingerprint
oqalis keys export > pins.json    # what this device trusts, for OQALIS_PINS in CI
oqalis roster [sign]              # the signed membership; owners and admins sign changes
oqalis agent [--write]            # instructions for AI coding assistants; --write adds them to AGENTS.md
oqalis mcp [--run "npm test"]     # MCP server for AI assistants: names and status, never a value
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
  reaches a member as a *grant* sealed to their key pair (HPKE auth mode), so
  the server alone cannot read an environment or hand it to someone. The first `push` creates the key; when someone loses access, the next
  `push` first creates a new version for everyone who still has it.
- **The server is not trusted with public keys.** Your own key pair is used only
  after your vault key unwraps it and the public key matches the private key. A
  member's key is used only after a person confirmed its fingerprint on this
  device: the command shows it and asks, or you run `oqalis keys trust <email>`.
  Nothing is trusted on first sight, and without a terminal the command fails
  instead of asking. A different key under the same version is always refused. A
  grant is accepted only if it verifies as sealed by a trusted key, and the
  server cannot move an environment back to an older key version than this
  device saw: a head sealed under an older key than the snapshot before it, or
  than the one this device last synced, is refused, because a removed member
  may still hold a replaced key. A member's key version cannot go back below
  one you confirmed either. Compare fingerprints out of band with `oqalis keys` on both devices.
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
- The API defaults to `https://api.oqalis.com`; override with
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
- **`run` writes no secret to disk.** It decrypts the latest snapshot in memory and
  replaces itself with the command (on Unix), so signals and the exit status are
  the command's own. Installed through npm, a small Node launcher stays in
  between and passes signals and the exit status on. The only thing `run` may
  write is the environment's key version in the config directory; a read-only
  one gives a warning, not a failure. Values are passed as they are, with no
  shell expansion. It refuses duplicated names, and the command never sees `OQALIS_TOKEN` or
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
  pending and is reported. A device never merges the same update twice, so the
  server cannot bring an old value back by listing it again there. `oqalis
  updates` shows the deposit key's fingerprint only after checking the key
  against the environment key.
- **Identity.** Besides the key pair, each account has a signing key
  (Ed25519): its identity. `oqalis keys` shows its fingerprint, and that is the
  one thing two people compare. The identity signs each of the account's key
  pairs, so once you confirmed a member's identity, their later keys are
  accepted without another question, and a key their identity did not sign is
  refused. Accounts from before signing keys get one with `oqalis keys init`.
- **Signed membership.** Who belongs to a workspace, and which environments
  each member reaches, is a chain of statements signed by owners and admins
  (`protocol/revision-2027-01.md`). The server stores the chain but cannot
  write it. An owner signs the first statement with `oqalis roster sign` after
  reading the member list; later changes (someone joins, changes role, leaves)
  wait as "not signed yet" in `oqalis roster` until an owner or admin signs
  them. Once a workspace has a signed membership, this client takes reach only
  from it: a new key version is sealed only to members it lists, a key is
  accepted only from someone it gave that environment at some point, and if
  the server's own member list says something else, the command stops and
  names the difference instead of sharing a key. Every device verifies the
  chain from its first statement with identities confirmed on that device,
  and remembers the last statement it verified, so a chain that was cut short
  or replaced is refused. Until the first signature, a workspace works as
  before and `oqalis roster` says the membership is not signed yet.
- **Replayed updates.** A snapshot lists the dashboard updates that were merged
  into it (payload schema 2), and an update whose id is listed is not merged
  again on any device. Schema 1 snapshots stay readable; new snapshots are
  always written as schema 2, which needs a server that accepts it.
- **`vault link` is authenticated by the code you compare.** The approving
  device makes a one-time key and sends it before the new device reveals its
  own. The six-digit code covers both keys, and the vault key is sealed with
  that one-time key, so what the new device opens can only come from the
  device whose code you compared. A server that swaps a key changes the code;
  it cannot produce the sealed key itself. With an approving device that
  predates this (it sends no one-time key) the CLI says so and falls back to
  the older, weaker link; prefer `vault recover` then.
- **Deposit keys are endorsed.** `updates enable` vouches for the deposit key
  to every member who reaches the environment, with your own key pair, so a
  member who can only set values seals to a key a teammate vouched for, not to
  whatever the server lists. A key rotation issues a new deposit key with new
  endorsements in the same request; `keys deliver` endorses it to members who
  joined later. Updates say when they were sealed and are refused after 30
  days.
- **Known limits.** In a workspace whose membership nobody signed yet, who
  belongs is still the server's word; `keys deliver` then shows each
  recipient's key fingerprint next to the email, because that email comes from
  the server. An update from a dashboard that does not yet state when it was
  sealed has no age limit: `pull` says so in the review, and such an update
  could be offered again more than 30 days after it was merged, on a device
  that did not merge it. Environment names shown when signing the membership
  come from the server; the id next to them is what is signed.
- **AI coding assistants.** `oqalis agent --write` adds a short block to the
  project's `AGENTS.md` (and to `CLAUDE.md`, `.cursorrules` and the like where
  they exist) telling an assistant to run things with `oqalis run -- <command>`
  and never to read, print or commit the dotenv file. With `run`, an assistant
  can start the app without a secret ever reaching it or the conversation.
  `oqalis agent` prints the full guide (`docs/agents.md`): which commands are
  safe, which need a person, and what each message means. It needs no sign-in.
- **`oqalis init` is the short way in.** Run once in a project, in a terminal:
  it signs you in, creates your vault if the account has none (one sign-in for
  both), links the directory with the folder name as a suggestion, offers to
  add the dotenv file to `.gitignore`, pushes it, and writes the instructions
  for AI assistants. Steps that are done already are skipped. `oqalis doctor`
  prints what is set up and one `next:` line that says what to do and whether
  an assistant may do it or you must; it reads only this machine.
- **MCP server for AI assistants.** `oqalis mcp` speaks the Model Context
  Protocol on stdin and stdout. Add it to your assistant's configuration:

  ```json
  { "mcpServers": { "oqalis": { "command": "oqalis", "args": ["mcp"] } } }
  ```

  It offers `status`, `list_variables` (names and types, no values of either
  type), `history` and `guide`. It has no tool that returns a value, changes a
  snapshot, or answers a question meant for you: signing in, the vault,
  confirming a teammate, signing the membership and delivering keys stay in
  your terminal and the dashboard, whatever your role. Running commands is off
  unless you list them: `oqalis mcp --run "npm test" --run "npm run dev"` lets
  the assistant start exactly those, with the variables in their environment,
  without a shell and without extra arguments. Their output comes back with
  secret values masked where they appear as they are. A program that runs with
  the variables can read them, so list commands whose code you trust; masking
  does not stop a program written to get a value out. Every call is recorded on
  the server first, with your account, the token and the address it came from
  (workspace members who can read the audit log see it, labelled as an
  assistant); a call that cannot be recorded is not carried out. The server
  limits what goes through it; it cannot limit an assistant that has its own
  terminal on your machine.
- **CI and servers** have no keychain. Set `OQALIS_TOKEN` (an access token from the
  dashboard; "Pull only" is enough for `pull` and `run`) and `OQALIS_RECOVERY_KEY`
  as secrets of the CI system, commit `.oqalis.json`, and run `oqalis pull` or
  `oqalis run -- <cmd>`. Both are used for that command only and never stored.
  Anyone holding the recovery key can decrypt everything that account can reach:
  use an account that was granted only the environments the runner needs. A
  runner has nobody to compare fingerprints, so it trusts only what is in the
  file named by `OQALIS_PINS`: run `oqalis keys export > pins.json` on a device
  where you confirmed them and give the runner that file (public keys and the
  last verified membership statement only; it can be committed). Export it
  again after the membership was first signed, or a new owner or admin signed
  a change: the runner refuses statements from an identity the file lacks. Keys the runner's own account created need no pin. A token
  limited to one project cannot `link` (core hides the project list from it);
  link on your own device instead.
- A workspace restricted for unpaid invoices stays readable; changes are refused
  with a clear message.
- Secret prompts read from stdin when it is not a terminal (like
  `docker login --password-stdin`), for scripted use.

## Install

Releases carry prebuilt binaries for macOS (arm64, x64), Linux (arm64, x64; glibc
2.34 or newer, needs `libdbus-1` for the Secret Service keychain) and Windows (x64).
`oqalis` is one self-contained program, so it works for a project in any language;
pick whichever installer you already have.

```sh
# macOS and Linux, no other tool needed (checks the download against SHA256SUMS):
curl -fsSL https://raw.githubusercontent.com/gregoriuseldwinp/oqalis-cli/production/packaging/install.sh | sh

npm install -g oqalis             # launcher + the binary package for your platform, no install scripts
pip install oqalis                # or `pipx install oqalis`: a wheel that holds only the binary
brew tap oqalis/tap https://github.com/gregoriuseldwinp/oqalis-cli && brew install oqalis
cargo install --path crates/cli   # from source
```

The install script puts the binary in `~/.local/bin` (`OQALIS_INSTALL_DIR` changes
that; `OQALIS_VERSION=0.1.2` pins a version). Every release also carries the
archives themselves with `SHA256SUMS`, for installing by hand or on Windows
without npm or pip.

## Release

1. Set `version` under `[workspace.package]` in `Cargo.toml`, run `cargo check` to
   refresh `Cargo.lock`, and merge.
2. Push the tag `v<version>`. `.github/workflows/release.yml` builds every target,
   attests each archive (build provenance), attaches the archives, `SHA256SUMS`,
   `oqalis.rb` and `install.sh` to a GitHub release, publishes the npm packages
   if the `NPM_TOKEN` secret is set (platform packages first, then `oqalis`) and
   the PyPI wheels if `PYPI_TOKEN` is set, publishes the release, and commits the
   new `Formula/oqalis.rb` to `production` (this repository is its own Homebrew
   tap).
3. A run that failed part-way can be run again: it replaces the files it
   uploaded and skips packages that are already published.

Every channel downloads or repackages the same release archives.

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

## License

Apache-2.0, see `LICENSE`. This covers the command-line client and the
protocol documents in this repository; the OQALIS server and dashboard are
separate services.
