# oqalis

**End-to-end encrypted `.env` sync for you, your team and your AI coding
assistant.**

`oqalis` is the command-line client for [OQALIS](https://oqalis.com). It keeps
your environment variables encrypted on a server that cannot read them, brings
them to every machine you work on, shares them with teammates, and lets
programs (and AI assistants) use them without anyone pasting secrets around.

- **Your `.env` on every machine.** `oqalis push` on one, `oqalis pull` on the
  other. No more sending keys over chat.
- **Encrypted before it leaves your computer.** The server stores ciphertext
  only. Your keys stay in your operating system's keychain.
- **Run without a file.** `oqalis run -- npm run dev` gives the variables
  straight to your app. Nothing is written to disk.
- **Made for AI coding assistants.** Claude Code, Cursor, Copilot and others
  can start your app and see which variables exist, without a secret value
  ever reaching them or the conversation.
- **Teams.** Each teammate gets exactly the environments you give them, and
  loses them when they leave.
- **One program, any stack.** Node, Python, PHP, Go, Ruby, Docker: `oqalis` is
  a single binary and does not care what your project is written in.

## Install

Pick whichever you already have. All of them install the same prebuilt binary
(macOS arm64/x64, Linux arm64/x64 with glibc 2.34 or newer, Windows x64).

```sh
npm install -g oqalis
```

```sh
pip install oqalis        # or: pipx install oqalis
```

```sh
brew tap oqalis/tap https://github.com/gregoriuseldwinp/oqalis-cli && brew install oqalis
```

```sh
# macOS and Linux, no other tool needed; checks the download against SHA256SUMS
curl -fsSL https://raw.githubusercontent.com/gregoriuseldwinp/oqalis-cli/production/packaging/install.sh | sh
```

Nothing is downloaded or run at install time by the npm and pip packages: the
binary is inside the package. Archives and checksums for installing by hand are
on the [releases page](https://github.com/gregoriuseldwinp/oqalis-cli/releases).

## Quick start

Create an account at <https://app.oqalis.com>, then in your project directory:

```sh
oqalis init
```

That one command signs you in, creates your vault, links the directory to a
project, makes sure `.env` stays out of git, encrypts and stores your `.env`,
and leaves instructions for AI assistants in `AGENTS.md`. It shows your
**recovery key** once: save it in your password manager. It is the only way
back into your vault if you lose every device.

From then on:

```sh
oqalis run -- npm run dev     # start your app with the variables, no .env needed
oqalis push                   # after you change .env
oqalis pull                   # write .env, for tools that need the file
oqalis doctor                 # what is set up here, and the next step
```

On another machine: install, run `oqalis init` there, and unlock with
`oqalis vault recover` (your recovery key) or `oqalis vault link` (approve from
a device that is already unlocked).

### Examples by stack

```sh
oqalis run -- npm run dev                      # Next.js, Vite, Express, NestJS
oqalis run -- python manage.py runserver       # Django
oqalis run -- uvicorn app.main:app --reload    # FastAPI
oqalis run -- php artisan migrate              # Laravel (one-off commands)
oqalis run -- go run .                         # Go
oqalis run -- docker compose up                # Compose reads them from the environment
```

## Commands

| Command | What it does |
|---|---|
| `init` | Set a project up in one go: sign in, vault, link, `.gitignore`, first push |
| `doctor` | What is set up here, the next step, and who has to take it |
| `run -- <command>` | Run a command with the variables in its environment; nothing on disk |
| `push`, `pull`, `status` | Sync the directory's `.env` with its environment |
| `history`, `restore <n>` | Past revisions; make an old one current again |
| `list`, `get`, `diff` | Look at the latest snapshot; secrets are masked unless you ask |
| `classify` | Mark entries as `secret` (masked) or `variable` (shown) |
| `link` | Link a directory to another project or environment |
| `login`, `logout`, `whoami`, `workspaces` | Sign this device in or out |
| `vault recover`, `vault link`, `vault approve`, `vault status` | Your vault key on this device |
| `keys`, `keys trust`, `keys deliver`, `keys export` | Your identity, the teammates this device trusts, handing keys to new members |
| `roster`, `roster sign` | The signed list of who belongs to the workspace |
| `updates`, `updates enable` | Values set in the dashboard without reading any |
| `agent`, `agent --write` | Instructions for AI coding assistants |
| `mcp` | MCP server for AI assistants: names and status, never a value |

`oqalis --help` and `oqalis <command> --help` list every option.

## AI coding assistants

An assistant that can read your `.env` can leak it: into a log, a commit, or
the conversation. With OQALIS it does not need the file.

**Instructions in the repository.** `oqalis agent --write` (done for you by
`oqalis init`) adds a short block to `AGENTS.md`, and to `CLAUDE.md`,
`.cursorrules` and the like where they exist. It tells the assistant to run
things with `oqalis run -- <command>` and to leave `.env` alone.
`oqalis agent` prints the full guide: which commands are safe, which need you,
and what each message means.

**MCP server.** For assistants that speak the Model Context Protocol:

```json
{
  "mcpServers": {
    "oqalis": { "command": "oqalis", "args": ["mcp"] }
  }
}
```

It gives the assistant `status`, `list_variables` (names and types, never a
value), `history` and `guide`. It has no tool that returns a value, changes
your data, or answers a question meant for you: signing in, your vault,
confirming a teammate and signing the membership stay with you.

To let the assistant start commands with the variables, list them yourself:

```json
{ "command": "oqalis", "args": ["mcp", "--run", "npm test", "--run", "npm run dev"] }
```

Only those exact commands run, without a shell and without extra arguments, and
their output comes back with secret values masked where they appear as they
are. Every call is recorded in your workspace's audit log, with the account
and the address it came from, before it is carried out.

Two honest limits. A command you allow runs with the variables, so a program
can read them: allow commands whose code you trust, because masking stops
accidental printing, not a script written to get a value out. And the MCP
server limits what goes through it; it cannot limit an assistant that has its
own terminal on your machine.

## Teams

Each environment has its own key. A teammate gets it as a grant sealed to their
key pair, so they can open exactly the environments you gave them. The server
is not trusted with public keys: you confirm a teammate's identity fingerprint
once (`oqalis keys` on both devices), and owners sign who belongs to the
workspace (`oqalis roster sign`). When someone loses access, the next `push`
creates a new key for everyone who still has it.

```sh
oqalis keys                          # your identity fingerprint, and who this device trusts
oqalis keys trust teammate@example.com
oqalis keys deliver                  # give waiting teammates the keys you hold
oqalis roster                        # the signed membership, and what waits for a signature
```

## CI and servers

There is no keychain in CI. Give the runner three things as secrets or files,
and use `run` or `pull`:

```yaml
# GitHub Actions
- run: npm install -g oqalis
- run: oqalis run -- npm test
  env:
    OQALIS_TOKEN: ${{ secrets.OQALIS_TOKEN }}                # an access token from the dashboard; "Pull only" is enough
    OQALIS_RECOVERY_KEY: ${{ secrets.OQALIS_RECOVERY_KEY }}  # of an account that reaches only what the runner needs
    OQALIS_PINS: oqalis-pins.json                            # from `oqalis keys export`; public keys only, can be committed
```

Commit `.oqalis.json` so the runner knows which project and environment to
use. Both secrets are used for that command only and never stored.

## How it stays private

- Secrets are encrypted on your machine with a key that is wrapped by an
  environment key, which is wrapped for each member who may use it. The server
  holds ciphertext and wrapped keys, never a key it can use.
- Your vault key lives in the OS keychain (macOS Keychain, Windows Credential
  Manager, Linux Secret Service). The recovery key is the only other way in,
  and only you have it.
- The client does not take the server's word for who your teammates are or
  what they may see: keys are confirmed by people, and membership is signed.
- Primitives: AES-256-GCM, AES-KW, HPKE (RFC 9180, X25519), Ed25519, via
  aws-lc-rs. The protocol documents and test vectors are in the repository.

**Security status.** OQALIS uses standard, published primitives, but the
protocol has not had an independent cryptographic review yet and may contain
weaknesses that have not been found. Weigh that before you store your most
sensitive production secrets.

## Questions

**I lost my recovery key.** If a device is still unlocked, keep using it and
link new devices with `oqalis vault link`. If no unlocked device is left, the
vault cannot be opened: nobody, OQALIS included, can recover it.

**Does it work without Node or Python?** Yes. The npm and pip packages only
carry the binary. Use the install script, Homebrew, or the archive from the
releases page if you prefer.

**Windows?** Yes, x64: `npm install -g oqalis`, `pip install oqalis`, or the
archive from the releases page.

**Linux says a library is missing.** The keychain needs `libdbus-1` and a
Secret Service such as GNOME Keyring or KWallet. In CI and containers, use
`OQALIS_TOKEN` and `OQALIS_RECOVERY_KEY` instead.

**Can I keep using my `.env` file?** Yes: `oqalis pull` writes it and
`oqalis push` stores your changes. `oqalis run` is the option that needs no
file.

## Links

- Website and dashboard: <https://oqalis.com>
- Source, full documentation and protocol: <https://github.com/gregoriuseldwinp/oqalis-cli>
- Releases and checksums: <https://github.com/gregoriuseldwinp/oqalis-cli/releases>
- Report a problem: <https://github.com/gregoriuseldwinp/oqalis-cli/issues>

## License

Apache-2.0. This covers the command-line client in this package; the OQALIS
server and dashboard are separate services.
