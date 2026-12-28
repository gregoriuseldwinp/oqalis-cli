# OQALIS dotenv dialect v1

Status: **proposed** for review (PRD v0.2 §3.1, §14). Bound to payload schema v1:
changing any rule here requires a new `payload_schema_version`.
Fixtures: `vectors/dotenv-v1.json`. Non-normative reference parser:
`tools/generate_vectors.py`.

## Principles

1. **Source bytes are authoritative.** The original file is kept byte-for-byte in
   `source_b64url`; an unmodified export writes those exact bytes.
2. **Fail, don't normalize.** Anything outside this dialect is a local error.
   The client never guesses, drops or rewrites input on import.
3. **Never execute.** No shell expansion, no command substitution, no variable
   interpolation. `$` is always a literal character.

## Encoding

| Rule | Error code |
|---|---|
| Input must be valid UTF-8. | `invalid_utf8` |
| NUL (`0x00`) is forbidden anywhere. | `nul_byte` |
| A UTF-8 BOM (`EF BB BF`) is allowed only at offset 0. It is kept in the source and skipped by the parser. | — |
| Line terminators are LF or CRLF; they may be mixed and are preserved. A CR not followed by LF is forbidden. | `bare_cr` |

All offsets are **byte** offsets into the decoded source. "Whitespace" below means
only space (`0x20`) and tab (`0x09`).

## Lines

Each logical line is one of:

- **Blank:** only whitespace.
- **Comment:** optional whitespace, then `#`, then anything up to the line end.
- **Assignment:** see below. A double- or single-quoted value may span several
  physical lines.

Anything else is an error.

## Assignment grammar

```
assignment  = ws* [ "export" ws+ ] name ws* "=" ws* [ value ] ws* [ comment ]
name        = [A-Za-z_] [A-Za-z0-9_]*          ; at most 256 bytes
value       = unquoted | single | double
comment     = "#" any*                         ; see inline comment rules
```

| Case | Result | Error code |
|---|---|---|
| Name contains other characters (`FOO.BAR`, `FOO-BAR`, `1A`). | error | `invalid_name` |
| Name longer than 256 bytes. | error | `name_too_long` |
| No `=` after the name (`JUSTANAME`, `export FOO`). | error | `invalid_assignment` |
| `export` followed by nothing usable. | error | `invalid_assignment` |
| `export=1` | name `export`, value `1` | — |

### Unquoted values

- The value starts at the first non-whitespace byte after `=` and runs to the end
  of the line. Trailing whitespace is not part of the value.
- **Inline comments:** a `#` preceded by whitespace starts a comment. A `#` with no
  whitespace before it is literal: `COLOR=#fff` gives `#fff`, and `X=a#b` gives `a#b`.
  If there is whitespace between `=` and a `#`, the value is empty and the rest is
  a comment: `Z= #note` gives `""`.
- An empty value (`E=`) is the empty string.
- Backslashes, quotes inside the value (`JSON={"a":1}`) and `$` are literal.
- A value starting with a backtick is an error (`unsupported_quote`).

### Single-quoted values `'…'`

- Everything up to the next `'` is literal: no escapes, no interpolation.
- May span lines. Embedded line terminators are kept exactly (LF or CRLF).
- A missing closing quote gives `unterminated_quote`.

### Double-quoted values `"…"`

- The only escapes are `\n` (LF), `\r` (CR), `\t` (tab), `\\` and `\"`. Any
  other backslash sequence gives `invalid_escape`.
- May span lines. Raw line terminators inside the quotes are kept exactly.
- `$` and `${…}` are literal. Clients SHOULD warn that other tools may
  interpolate them.
- A missing closing quote gives `unterminated_quote`.

### After a quoted value

Only whitespace and an optional `# comment` may follow the closing quote.
Anything else gives `trailing_characters`.

## Source span

`source_span = [start, end)`:

- `start` is the first byte of `export` (if present), otherwise the first byte of
  the name. Leading indentation is excluded.
- `end` is just after the value token: after the closing quote for quoted values,
  or after the last non-whitespace value byte for unquoted ones. For an empty
  value it is just after `=` (`E=` spans the 2 bytes `E=`).

The span never includes trailing whitespace, inline comments or the line terminator.

## Duplicates

Repeated names are kept as separate entries in source order. Clients MUST flag
them as ambiguous and MUST refuse name-based edits and process injection for
that name until the user resolves them. There is no "last wins" or "first wins".

## Errors

An error reports `{ "code": <code>, "line": <1-based line where the problem starts> }`.
For an unterminated quote, the line is where the opening quote is. Codes:
`invalid_utf8`, `nul_byte`, `bare_cr`, `invalid_name`, `name_too_long`,
`invalid_assignment`, `unsupported_quote`, `unterminated_quote`,
`invalid_escape`, `trailing_characters`.

## Edits (lossless round-trip)

Bytes outside the edited span (comments, blank lines, ordering, other entries,
line endings) never change.

| Operation | Rule |
|---|---|
| Change value | Replace only the value token (from the value's first byte to the span end). Keep the original quoting style when the new value can be written that way; otherwise use double quotes. |
| Rename | Replace only the name bytes. |
| Add | Append `NAME=<encoded>` and a line terminator. Use the file's first terminator style (CRLF if the first terminator is CRLF, otherwise LF). If the file is non-empty and does not end with a terminator, add one first. |
| Delete | Remove the whole physical line or lines that hold the assignment, including indentation, inline comment and terminator. |
| Change classification | Source unchanged; only `type` changes. Still a new snapshot. |

Writing a value in each quoting style:

- **Unquoted:** allowed only if the value is non-empty and every byte is in
  `[A-Za-z0-9_./:@,+%=-]`.
- **Single:** allowed if the value contains no `'` and no CR.
- **Double:** always possible. Escape `\` as `\\`, `"` as `\"`, LF as `\n`,
  CR as `\r` and tab as `\t`. Everything else is written raw.

After every edit the client MUST re-parse the new source and check that the
result matches the edited entry list (see `payload-document-v1.md`, consistency).

## Classification suggestions (local only)

Suggestions only. The user confirms or overrides each one. Matching is
case-insensitive and applied in this order:

1. If the name contains any of `PASSWORD`, `PASSWD`, `SECRET`, `TOKEN`,
   `PRIVATE_KEY`, `API_KEY`, `APIKEY`, `ACCESS_KEY`, `CREDENTIAL`, `DATABASE_URL`,
   `DSN`, `AUTH`, `SESSION`, `COOKIE`, `SALT`, `SIGNING` or `WEBHOOK`, suggest `secret`.
2. Otherwise, if the name is exactly one of `APP_ENV`, `APP_PORT`, `PORT`,
   `LOG_LEVEL`, `NODE_ENV`, `RUST_LOG` or `TZ`, suggest `variable`.
3. Otherwise suggest `secret`.

When re-importing, an entry keeps its existing `id` and `type` if it matches an
existing entry by name and that name is unique in both the old and the new file.
Any other match needs user confirmation.
