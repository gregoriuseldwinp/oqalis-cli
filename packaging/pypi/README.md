# oqalis

Command-line client for [OQALIS](https://oqalis.com): end-to-end encrypted
`.env` sync for you and your team. Secrets are encrypted on your machine; the
server only ever stores ciphertext.

```sh
pip install oqalis
```

This installs the prebuilt binary for your platform
(macOS arm64/x64, Linux arm64/x64 with glibc 2.34+, Windows x64). There is no
Python code in it and nothing runs at install time. `pipx install oqalis` works too.

## Quick start

```sh
oqalis login                                  # approve a code in the dashboard
oqalis vault init                             # first device: create your vault, save the recovery key
oqalis link --project api --env production --create   # in your project directory
oqalis push                                   # encrypt .env and push a snapshot
oqalis pull                                   # on another machine: decrypt it into .env
oqalis run -- npm start                       # or run a command with the values, no file written
```

On another device, unlock with `oqalis vault recover` (your recovery key) or
`oqalis vault link` (approve from a device that is already unlocked).

## Commands

| Command | What it does |
|---|---|
| `login`, `logout`, `whoami` | Sign this device in or out |
| `vault init`, `recover`, `link`, `approve`, `status` | Your vault key on this device |
| `link`, `push`, `pull`, `status`, `history`, `restore` | Sync a directory's `.env` with an environment |
| `list`, `get`, `diff`, `classify` | Look at the latest snapshot; secrets are masked unless you ask |
| `run -- <command>` | Run a command with the snapshot in its environment |
| `keys`, `keys trust`, `keys deliver`, `keys export` | Your identity, the teammates this device trusts, and handing keys to new members |
| `roster`, `roster sign` | The signed list of who belongs to the workspace |
| `updates`, `updates enable` | Values set in the dashboard without reading any |
| `agent`, `agent --write` | Instructions for AI coding assistants |

`oqalis --help` and `oqalis <command> --help` list every option.

## Teams

Each environment has its own key, shared with a teammate as a grant sealed to
their key pair. The server is not trusted with public keys: you confirm a
teammate's identity fingerprint once (`oqalis keys` on both devices), and
owners sign who belongs to the workspace (`oqalis roster sign`). When someone
loses access, the next `push` creates a new key for everyone who still has it.

## AI coding assistants

`oqalis agent --write` adds a short block to your project's `AGENTS.md` telling
an assistant (Claude Code, Cursor, Copilot and others) to run things with
`oqalis run -- <command>` and to leave `.env` alone. The assistant can then
start your app without a secret ever reaching it. `oqalis agent` prints the
full guide.

## CI

Set `OQALIS_TOKEN` (an access token from the dashboard) and
`OQALIS_RECOVERY_KEY` as secrets, commit `.oqalis.json`, and run
`oqalis pull` or `oqalis run -- <command>`. Give the runner the file from
`oqalis keys export` as `OQALIS_PINS`, so it knows which teammates to trust.

## Security status

OQALIS uses standard, published primitives (AES-256-GCM, AES-KW, HPKE with
X25519, Ed25519), but the protocol has not had an independent cryptographic
review yet and may contain weaknesses that have not been found. Weigh that
before you store your most sensitive production secrets.

Source, protocol documents and test vectors:
<https://github.com/gregoriuseldwinp/oqalis-cli>
