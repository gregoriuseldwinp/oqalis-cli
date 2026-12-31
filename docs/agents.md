# OQALIS for AI coding assistants

You are working in a project whose environment variables are kept in OQALIS:
end-to-end encrypted `.env` sync. The `oqalis` command decrypts them on this
machine; the server only stores ciphertext. This page tells you how to work
with it without ever handling a secret value yourself.

## Start here

Run `oqalis doctor`. It prints what is set up and one line starting with
`next:` that says what to do and whether you may do it or the person must.

- `oqalis` is not installed: install it (`npm install -g oqalis`,
  `pip install oqalis`, or
  `curl -fsSL https://raw.githubusercontent.com/gregoriuseldwinp/oqalis-cli/production/packaging/install.sh | sh`).
- Nothing is set up: ask the person to run `oqalis init` in a terminal. It
  signs them in, creates their vault (they must save the recovery key it
  shows), links this directory, keeps `.env` out of git and stores it
  encrypted. You cannot run it for them: it shows a key that only they may
  see. It takes about two minutes, once.
- Everything is set up: use `oqalis run -- <command>` from now on.

If you have an `oqalis` MCP server, prefer its tools: `status` (call it
first), `list_variables`, `history`, `guide`, and `run` when the person
allowed commands. It never returns a value, and what you do through it is
recorded in the workspace's audit log.

## Rules

1. Run things with `oqalis run -- <command>`, for example
   `oqalis run -- npm run dev` or `oqalis run -- python manage.py migrate`.
   The values go straight into that command's environment. Nothing is written
   to disk and you never see them.
2. Do not read, print, copy, summarise or commit `.env`, and never put a
   secret value into source code, a commit, a log or the conversation.
3. To see which variables exist, use `oqalis list`: names and types, values
   masked. Do not pass `--reveal` and do not use `oqalis get` unless the
   person asks you to show a specific value.
4. Do not invent values. To add or change one, the person edits `.env` (or
   sets it in the dashboard) and runs `oqalis push`.
5. If `oqalis` asks a question or says a person must confirm something, stop
   and tell the person. Do not answer for them and do not look for a way
   around it; those questions are what keeps a dishonest server out.

## Commands you can run yourself

| Command | Use |
|---|---|
| `oqalis run -- <command>` | Run a command with the variables |
| `oqalis list` | Names and types of the variables, values masked |
| `oqalis status` | Whether the local file and the server differ |
| `oqalis diff` | What differs, by name |
| `oqalis history` | Past revisions |
| `oqalis doctor` | What is set up and the next step |
| `oqalis whoami` | Who is signed in, and whether the vault is unlocked |
| `oqalis pull` | Write `.env` for a tool that needs the file |
| `oqalis push` | Send the local `.env` as a new revision, after the person changed it |

`oqalis pull` and `oqalis push` refuse to overwrite work that was not synced.
Do not add `--force` on your own; say what the message says and ask.

## Commands only the person can run

They need a terminal, a password, a recovery key, or a decision about whom to
trust: `oqalis login`, `oqalis vault init`, `oqalis vault recover`,
`oqalis init`, `oqalis vault link`, `oqalis vault approve`, `oqalis keys trust`,
`oqalis keys deliver`, `oqalis roster sign`, `oqalis updates enable`.

## Setting up a project

The person runs `oqalis init` once per project and per machine. It writes
`.oqalis.json`; commit that file. On a teammate's machine the same command
links the directory, and `oqalis pull` or `oqalis run` works after a
teammate who holds the key ran `oqalis keys deliver`.

Make sure `.env` is in `.gitignore`. `.oqalis.json` holds no secrets and is
meant to be committed.

## What the messages mean

| Message contains | What to do |
|---|---|
| `this directory is not linked` | Ask which project and environment, then `oqalis link` |
| `run oqalis login` / `sign-in has ended` | The person runs `oqalis login` |
| `no vault key on this device` | The person runs `oqalis vault recover` or `oqalis vault link` |
| `is not trusted on this device` | The person compares fingerprints with their teammate, then `oqalis keys trust <email>` |
| `differs from the signed membership` | An owner or admin runs `oqalis roster sign` |
| `has local changes that were never pushed` | Ask before anything; usually `oqalis push` |
| `the remote has changes this device has not pulled` | `oqalis pull`, then try again |
| `refusing to use` / `refusing to` | The client detected something it does not trust. Stop and report the exact message |
| `payment_required` / unpaid invoices | Reading still works; changes wait for the workspace owner |

## CI and servers

No keychain there. The runner gets `OQALIS_TOKEN` and `OQALIS_RECOVERY_KEY` as
secrets of the CI system, plus `OQALIS_PINS` (the file from
`oqalis keys export`), and runs `oqalis run -- <command>` or `oqalis pull`.
Never write those two values into a workflow file.
