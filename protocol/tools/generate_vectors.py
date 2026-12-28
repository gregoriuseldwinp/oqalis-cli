#!/usr/bin/env python3
"""Generate OQALIS protocol test vectors (crypto v1, payload schema v1, dotenv dialect v1).

NON-NORMATIVE reference implementation. The specs in docs/protocol/*.md are the
contract; this script exists so reviewers can regenerate and audit the vectors
with an implementation independent of the Rust CLI and the browser client.

Requires: Python 3.9+, cryptography (OpenSSL-backed), jsonschema.
Usage:    python3 -I docs/protocol/tools/generate_vectors.py docs/protocol

All keys, nonces and IDs below are FIXED TEST VALUES. Real clients MUST draw
keys and nonces from the OS/browser CSPRNG and never reuse a nonce under a key.
"""

import base64
import copy
import hashlib
import json
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap,
    aes_key_wrap,
)

CRYPTO_VERSION = 1
PAYLOAD_SCHEMA_VERSION = 1
SNAPSHOT_ALGORITHM = "A256GCM+A256KW"
VAULT_ALGORITHM = "A256KW"
MAX_DOCUMENT_LEN = 256 * 1024


# --------------------------------------------------------------------------- encoding

def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    """Strict: no padding, URL-safe alphabet only, canonical trailing bits."""
    if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in s):
        raise ValueError("alphabet")
    if len(s) % 4 == 1:
        raise ValueError("length")
    data = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64url(data) != s:
        raise ValueError("non-canonical")
    return data


def jcs(value) -> bytes:
    """RFC 8785 for the value shapes used here (ASCII keys, strings, ints, null, arrays, objects)."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def snapshot_aad(crypto_version, payload_schema_version, ws, project, env, snapshot, parent) -> bytes:
    return jcs({
        "crypto_version": crypto_version,
        "environment_id": env,
        "parent_id": parent,
        "payload_schema_version": payload_schema_version,
        "project_id": project,
        "snapshot_id": snapshot,
        "workspace_id": ws,
    })


# --------------------------------------------------------------------------- recovery key

RECOVERY_PREFIX = "OQR1-"


def encode_recovery_key(key: bytes) -> str:
    assert len(key) == 32
    return RECOVERY_PREFIX + b64url(key + hashlib.sha256(key).digest()[:4])


def decode_recovery_key(text: str) -> bytes:
    compact = text.replace(" ", "")
    if not compact.startswith(RECOVERY_PREFIX):
        raise ValueError("recovery_key_format")
    try:
        raw = b64url_decode(compact[len(RECOVERY_PREFIX):])
    except ValueError:
        raise ValueError("recovery_key_format")
    if len(raw) != 36:
        raise ValueError("recovery_key_format")
    key, check = raw[:32], raw[32:]
    if hashlib.sha256(key).digest()[:4] != check:
        raise ValueError("recovery_key_checksum")
    return key


# --------------------------------------------------------------------------- dotenv dialect v1

class DotenvError(Exception):
    def __init__(self, code, line):
        super().__init__(code)
        self.code, self.line = code, line


WS = (0x20, 0x09)
NAME_START = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
NAME_REST = NAME_START | set(b"0123456789")
ESCAPES = {ord("n"): "\n", ord("r"): "\r", ord("t"): "\t", ord("\\"): "\\", ord('"'): '"'}


def parse_dotenv(src: bytes):
    """Returns a list of {name, value, source_span, value_start, quote, line_start, line_end}."""
    try:
        src.decode("utf-8")
    except UnicodeDecodeError as e:
        raise DotenvError("invalid_utf8", src[: e.start].count(b"\n") + 1)
    if b"\x00" in src:
        raise DotenvError("nul_byte", src[: src.index(b"\x00")].count(b"\n") + 1)
    for i, b in enumerate(src):
        if b == 0x0D and (i + 1 >= len(src) or src[i + 1] != 0x0A):
            raise DotenvError("bare_cr", src[:i].count(b"\n") + 1)

    n = len(src)
    pos = 3 if src.startswith(b"\xef\xbb\xbf") else 0
    line = 1
    entries = []

    def at_eol(i):
        return i >= n or src[i] == 0x0A or (src[i] == 0x0D)

    def skip_ws(i):
        while i < n and src[i] in WS:
            i += 1
        return i

    def end_of_line(i):
        """Index after the line terminator starting the search at i (which must be at EOL)."""
        if i >= n:
            return n
        if src[i] == 0x0D:
            return i + 2
        return i + 1

    while pos < n:
        line_start = pos
        q = skip_ws(pos)
        if at_eol(q):
            pos = end_of_line(q)
            line += 1
            continue
        if src[q] == ord("#"):
            while not at_eol(q):
                q += 1
            pos = end_of_line(q)
            line += 1
            continue

        start = q
        if src.startswith(b"export", q) and q + 6 < n and src[q + 6] in WS:
            q = skip_ws(q + 6)
            if at_eol(q) or src[q] == ord("#"):
                raise DotenvError("invalid_assignment", line)
        name_start = q
        if q >= n or src[q] not in NAME_START:
            raise DotenvError("invalid_name", line)
        while q < n and src[q] in NAME_REST:
            q += 1
        name = src[name_start:q].decode("ascii")
        if q < n and src[q] not in WS and src[q] != ord("=") and not at_eol(q):
            raise DotenvError("invalid_name", line)
        if len(name) > 256:
            raise DotenvError("name_too_long", line)
        q = skip_ws(q)
        if q >= n or src[q] != ord("="):
            raise DotenvError("invalid_assignment", line)
        after_eq = q + 1
        v = skip_ws(after_eq)
        start_line = line

        if at_eol(v) or (src[v] == ord("#") and v > after_eq):
            value, value_start, token_end, quote = "", after_eq, after_eq, "none"
            rest = v
        elif src[v] == ord("`"):
            raise DotenvError("unsupported_quote", line)
        elif src[v] == ord("'"):
            close = src.find(b"'", v + 1)
            if close < 0:
                raise DotenvError("unterminated_quote", line)
            raw = src[v + 1 : close]
            line += raw.count(b"\n")
            value, value_start, token_end, quote = raw.decode("utf-8"), v, close + 1, "single"
            rest = close + 1
        elif src[v] == ord('"'):
            i, out = v + 1, bytearray()
            while True:
                if i >= n:
                    raise DotenvError("unterminated_quote", start_line)
                c = src[i]
                if c == ord('"'):
                    break
                if c == ord("\\"):
                    if i + 1 >= n or src[i + 1] not in ESCAPES:
                        raise DotenvError("invalid_escape", line)
                    out += ESCAPES[src[i + 1]].encode()
                    i += 2
                    continue
                if c == 0x0A:
                    line += 1
                out.append(c)
                i += 1
            value, value_start, token_end, quote = out.decode("utf-8"), v, i + 1, "double"
            rest = i + 1
        else:
            i, last = v, v
            while not at_eol(i):
                if src[i] == ord("#") and src[i - 1] in WS:
                    break
                if src[i] not in WS:
                    last = i + 1
                i += 1
            value, value_start, token_end, quote = src[v:last].decode("utf-8"), v, last, "none"
            rest = last

        r = skip_ws(rest)
        if not at_eol(r):
            if src[r] != ord("#"):
                raise DotenvError("trailing_characters", line)
            while not at_eol(r):
                r += 1
        pos = end_of_line(r)
        entries.append({
            "name": name,
            "value": value,
            "source_span": [start, token_end],
            "value_start": value_start,
            "quote": quote,
            "line_start": line_start,
            "line_end": pos,
        })
        line += 1
    return entries


SAFE_UNQUOTED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./:@,+%=-")


def encode_value(value: str, preferred: str) -> str:
    if preferred == "none" and value and all(c in SAFE_UNQUOTED for c in value):
        return value
    if preferred == "single" and "'" not in value and "\r" not in value:
        return "'" + value + "'"
    out = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return '"' + out + '"'


def line_ending(src: bytes) -> bytes:
    i = src.find(b"\n")
    return b"\r\n" if i > 0 and src[i - 1] == 0x0D else b"\n"


def apply_edit(src: bytes, op: dict) -> bytes:
    entries = parse_dotenv(src)
    kind = op["op"]
    if kind == "add":
        new = src
        if new and not new.endswith(b"\n"):
            new += line_ending(src)
        return new + (op["name"] + "=" + encode_value(op["value"], "none")).encode() + line_ending(src)
    e = entries[op["index"]]
    if kind == "set_value":
        enc = encode_value(op["value"], e["quote"]).encode()
        return src[: e["value_start"]] + enc + src[e["source_span"][1] :]
    if kind == "rename":
        name_at = src.index(e["name"].encode(), e["source_span"][0])
        return src[:name_at] + op["name"].encode() + src[name_at + len(e["name"]) :]
    if kind == "delete":
        return src[: e["line_start"]] + src[e["line_end"] :]
    raise ValueError(kind)


SECRET_PATTERNS = [
    "PASSWORD", "PASSWD", "SECRET", "TOKEN", "PRIVATE_KEY", "API_KEY", "APIKEY", "ACCESS_KEY",
    "CREDENTIAL", "DATABASE_URL", "DSN", "AUTH", "SESSION", "COOKIE", "SALT", "SIGNING", "WEBHOOK",
]
VARIABLE_NAMES = {"APP_ENV", "APP_PORT", "PORT", "LOG_LEVEL", "NODE_ENV", "RUST_LOG", "TZ"}


def suggest_type(name: str) -> str:
    upper = name.upper()
    if any(p in upper for p in SECRET_PATTERNS):
        return "secret"
    if upper in VARIABLE_NAMES:
        return "variable"
    return "secret"


# --------------------------------------------------------------------------- payload document

def build_document(src: bytes, ids, types=None):
    entries = parse_dotenv(src)
    return {
        "schema_version": PAYLOAD_SCHEMA_VERSION,
        "document": {
            "format": "dotenv",
            "source_b64url": b64url(src),
            "entries": [
                {
                    "id": ids[i],
                    "name": e["name"],
                    "type": (types or {}).get(e["name"], "secret"),
                    "value": e["value"],
                    "source_span": e["source_span"],
                }
                for i, e in enumerate(entries)
            ],
        },
    }


def validate_document(plaintext: bytes, outer_schema_version: int, schema) -> None:
    import jsonschema

    def no_dupes(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError("malformed_document")
        return dict(pairs)

    try:
        doc = json.loads(plaintext.decode("utf-8"), object_pairs_hook=no_dupes)
    except (UnicodeDecodeError, ValueError):
        raise ValueError("malformed_document")
    try:
        jsonschema.validate(doc, schema)
    except jsonschema.ValidationError:
        raise ValueError("schema_invalid")
    if doc["schema_version"] != outer_schema_version:
        raise ValueError("schema_version_mismatch")
    try:
        src = b64url_decode(doc["document"]["source_b64url"])
    except ValueError:
        raise ValueError("invalid_source_encoding")
    ids = [e["id"] for e in doc["document"]["entries"]]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate_entry_id")
    try:
        parsed = parse_dotenv(src)
    except DotenvError:
        raise ValueError("inconsistent_entries")
    got = [(e["name"], e["value"], e["source_span"]) for e in doc["document"]["entries"]]
    want = [(e["name"], e["value"], e["source_span"]) for e in parsed]
    if got != want:
        raise ValueError("inconsistent_entries")


# --------------------------------------------------------------------------- snapshot crypto

def seal(vault_key, dek, nonce, ctx, plaintext):
    aad = snapshot_aad(CRYPTO_VERSION, PAYLOAD_SCHEMA_VERSION, ctx["workspace_id"], ctx["project_id"],
                       ctx["environment_id"], ctx["snapshot_id"], ctx["parent_id"])
    envelope = {
        "crypto_version": CRYPTO_VERSION,
        "payload_schema_version": PAYLOAD_SCHEMA_VERSION,
        "algorithm": SNAPSHOT_ALGORITHM,
        "snapshot_id": ctx["snapshot_id"],
        "parent_id": ctx["parent_id"],
        "nonce": b64url(nonce),
        "wrapped_dek": b64url(aes_key_wrap(vault_key, dek)),
        "ciphertext_and_tag": b64url(AESGCM(dek).encrypt(nonce, plaintext, aad)),
    }
    return envelope, aad


def open_envelope(vault_key, envelope, ctx):
    """Client-side open: structural checks, context checks, unwrap, decrypt. Returns plaintext or raises."""
    if envelope["crypto_version"] != CRYPTO_VERSION or envelope["algorithm"] != SNAPSHOT_ALGORITHM:
        raise ValueError("reject_validation")
    if envelope["payload_schema_version"] not in (1,):
        raise ValueError("reject_validation")
    try:
        nonce = b64url_decode(envelope["nonce"])
        wrapped = b64url_decode(envelope["wrapped_dek"])
        ct = b64url_decode(envelope["ciphertext_and_tag"])
    except ValueError:
        raise ValueError("reject_validation")
    if len(nonce) != 12 or len(wrapped) != 40 or not 16 <= len(ct) <= MAX_DOCUMENT_LEN + 16:
        raise ValueError("reject_validation")
    if envelope["snapshot_id"] != ctx["snapshot_id"] or envelope["parent_id"] != ctx["parent_id"]:
        raise ValueError("reject_context")
    try:
        dek = aes_key_unwrap(vault_key, wrapped)
    except InvalidUnwrap:
        raise ValueError("reject_unwrap")
    aad = snapshot_aad(envelope["crypto_version"], envelope["payload_schema_version"], ctx["workspace_id"],
                       ctx["project_id"], ctx["environment_id"], envelope["snapshot_id"], envelope["parent_id"])
    try:
        return AESGCM(dek).decrypt(nonce, ct, aad)
    except InvalidTag:
        raise ValueError("reject_authentication")


# --------------------------------------------------------------------------- standard KATs

def check_standard_vectors():
    # RFC 3394 §4.6: wrap 256 bits of key data with a 256-bit KEK.
    kek = bytes.fromhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
    key = bytes.fromhex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
    wrapped = bytes.fromhex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21")
    assert aes_key_wrap(kek, key) == wrapped
    # McGrew & Viega GCM spec, test cases 13 and 14 (AES-256, zero key, zero IV).
    zero_key, zero_iv = bytes(32), bytes(12)
    assert AESGCM(zero_key).encrypt(zero_iv, b"", None).hex() == "530f8afbc74536b9a963b4f1c4cb738b"
    assert AESGCM(zero_key).encrypt(zero_iv, bytes(16), None).hex() == (
        "cea7403d4d606b6e074ec5d3baf39d18" + "d0d1c8a799996bf0265b98b5d48ab919"
    )
    return [
        {
            "name": "rfc3394_4_6_aes256_kw_256bit_key",
            "primitive": "AES-KW",
            "kek_hex": kek.hex(),
            "key_data_hex": key.hex(),
            "wrapped_hex": wrapped.hex(),
        },
        {
            "name": "gcm_spec_test_case_13",
            "primitive": "AES-256-GCM",
            "key_hex": zero_key.hex(),
            "nonce_hex": zero_iv.hex(),
            "aad_hex": "",
            "plaintext_hex": "",
            "ciphertext_and_tag_hex": "530f8afbc74536b9a963b4f1c4cb738b",
        },
        {
            "name": "gcm_spec_test_case_14",
            "primitive": "AES-256-GCM",
            "key_hex": zero_key.hex(),
            "nonce_hex": zero_iv.hex(),
            "aad_hex": "",
            "plaintext_hex": bytes(16).hex(),
            "ciphertext_and_tag_hex": "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
        },
    ]


# --------------------------------------------------------------------------- fixtures

DOTENV_OK = [
    ("basic", b"APP_PORT=8080\n"),
    ("crlf_comments_blank_lines", b"# database\r\nDATABASE_URL=postgres://u:p@db.internal/app\r\n\r\nLOG_LEVEL=info\r\n"),
    ("mixed_line_endings", b"A=1\r\nB=2\nC=3\r\n"),
    ("no_trailing_newline", b"A=1\nB=2"),
    ("export_spaces_indent_inline_comment", b"export API_KEY = abc123  # prod key\n  \tINDENTED=yes\n"),
    ("single_quotes_literal", b"S='lit $HOME \\n # not comment'\n"),
    ("double_quote_escapes", b'D="tab\\tnl\\nq\\"bs\\\\"\n'),
    ("empty_values", b"E=\nF=   \nG= # only a comment\nH=\"\"\n"),
    ("multiline_double_lf", b'CERT="-----BEGIN-----\nAAAA\n-----END-----"\nNEXT=1\n'),
    ("multiline_single_crlf", b"KEY='line1\r\nline2'\r\nNEXT=2\r\n"),
    ("hash_rules", b"COLOR=#fff\nX=a#b\nY=a #comment\nZ=\"q\" # after quote\n"),
    ("unicode", "GREETING=\"h\u00e9llo \u4e16\u754c \U0001F30D\"\nNAME=Zo\u00eb\n".encode("utf-8")),
    ("duplicates_preserved", b"KEY=1\nOTHER=x\nKEY=2\n"),
    ("interpolation_is_literal", b"URL=${HOST}/api\nQ=\"$HOME\"\n"),
    ("utf8_bom", b"\xef\xbb\xbfA=1\n"),
    ("unquoted_json_and_backslash", b'JSON={"a":1}\nWIN=C:\\Users\\me\n'),
    ("export_as_name", b"export=1\n"),
    ("empty_file", b""),
    ("only_comments", b"# a\n  # b\n\n"),
]

DOTENV_ERR = [
    ("invalid_utf8", b"A=\xff\n", "invalid_utf8", 1),
    ("nul_byte", b"A=1\nB=\x00\n", "nul_byte", 2),
    ("bare_cr", b"A=1\rB=2\n", "bare_cr", 1),
    ("unterminated_double", b'A=1\nB="abc\nC=1\n', "unterminated_quote", 2),
    ("unterminated_single", b"A='abc\n", "unterminated_quote", 1),
    ("invalid_escape", b'A="\\x41"\n', "invalid_escape", 1),
    ("backtick", b"A=`whoami`\n", "unsupported_quote", 1),
    ("dotted_name", b"FOO.BAR=1\n", "invalid_name", 1),
    ("dashed_name", b"FOO-BAR=1\n", "invalid_name", 1),
    ("digit_first_name", b"1A=1\n", "invalid_name", 1),
    ("leading_equals", b"=x\n", "invalid_name", 1),
    ("missing_equals", b"JUSTANAME\n", "invalid_assignment", 1),
    ("export_without_assignment", b"export FOO\n", "invalid_assignment", 1),
    ("export_alone", b"export \n", "invalid_assignment", 1),
    ("trailing_after_quote", b'A="x"y\n', "trailing_characters", 1),
    ("name_too_long", b"A" * 257 + b"=1\n", "name_too_long", 1),
]

EDITS = [
    ("set_value_keeps_comment_and_crlf", b"# c\r\nA=old  # note\r\nB=2\r\n", {"op": "set_value", "index": 0, "value": "new"}),
    ("set_value_unquoted_to_double", b"A=plain\n", {"op": "set_value", "index": 0, "value": "has space"}),
    ("set_value_single_kept", b"A='x'\n", {"op": "set_value", "index": 0, "value": "y z"}),
    ("set_value_single_to_double", b"A='x'\n", {"op": "set_value", "index": 0, "value": "it's"}),
    ("set_value_multiline", b'A="a\nb"\nB=1\n', {"op": "set_value", "index": 0, "value": "one\ntwo"}),
    ("rename_with_export", b"export OLD=1\n", {"op": "rename", "index": 0, "name": "NEW"}),
    ("add_to_crlf_without_final_newline", b"A=1\r\nB=2", {"op": "add", "name": "C", "value": "3"}),
    ("add_secret_needs_quotes", b"A=1\n", {"op": "add", "name": "TOKEN", "value": "p@ss word#1"}),
    ("delete_multiline_entry", b'A=1\nCERT="x\ny" # c\nB=2\n', {"op": "delete", "index": 1}),
]

SUGGESTIONS = [
    "APP_PORT", "LOG_LEVEL", "app_env", "PORT", "TZ", "DB_PASSWORD", "STRIPE_API_KEY", "GITHUB_TOKEN",
    "JWT_SIGNING_KEY", "DATABASE_URL", "SENTRY_DSN", "AUTH_PORT", "APP_NAME", "FEATURE_X", "AWS_ACCESS_KEY_ID",
]


def public_entries(entries):
    return [{"name": e["name"], "value": e["value"], "source_span": e["source_span"]} for e in entries]


def gen_dotenv():
    ok = []
    for name, src in DOTENV_OK:
        ok.append({"name": name, "source_b64url": b64url(src), "entries": public_entries(parse_dotenv(src))})
    err = []
    for name, src, code, line in DOTENV_ERR:
        try:
            parse_dotenv(src)
            raise AssertionError(f"{name} parsed but should fail")
        except DotenvError as e:
            assert (e.code, e.line) == (code, line), (name, e.code, e.line)
        err.append({"name": name, "source_b64url": b64url(src), "error": {"code": code, "line": line}})
    edits = []
    for name, src, op in EDITS:
        out = apply_edit(src, op)
        after = parse_dotenv(out)  # every edit must re-parse cleanly
        edits.append({
            "name": name,
            "source_b64url": b64url(src),
            "operation": op,
            "result_b64url": b64url(out),
            "result_entries": public_entries(after),
        })
    suggestions = [{"name": n, "suggested_type": suggest_type(n)} for n in SUGGESTIONS]
    return {
        "description": "OQALIS dotenv dialect v1 fixtures. Sources are base64url (no padding) to preserve exact bytes.",
        "dialect": "oqalis-dotenv-1",
        "parse_ok": ok,
        "parse_error": err,
        "edits": edits,
        "classification_suggestions": suggestions,
    }


IDS = [f"018f0000-0000-7000-8000-{i:012x}" for i in range(1, 40)]


def gen_documents(schema):
    src = b"# app\nAPP_PORT=8080\nDB_PASSWORD=\"s3cr3t pass\"\n"
    valid = build_document(src, IDS, {"APP_PORT": "variable"})
    cases = [{"name": "valid_mixed_types", "plaintext_b64url": b64url(jcs(valid)), "outer_payload_schema_version": 1,
              "expected": "ok", "document": valid}]

    def bad(name, mutate, expected, outer=1, raw=None):
        doc = copy.deepcopy(valid)
        if mutate:
            mutate(doc)
        pt = raw if raw is not None else jcs(doc)
        try:
            validate_document(pt, outer, schema)
            got = "ok"
        except ValueError as e:
            got = str(e)
        assert got == expected, (name, got, expected)
        cases.append({"name": name, "plaintext_b64url": b64url(pt), "outer_payload_schema_version": outer,
                      "expected": expected})

    validate_document(jcs(valid), 1, schema)
    bad("not_json", None, "malformed_document", raw=b"{not json")
    bad("duplicate_json_key", None, "malformed_document",
        raw=jcs(valid)[:-1] + b',"schema_version":1}')
    bad("unknown_field", lambda d: d.__setitem__("extra", 1), "schema_invalid")
    bad("unknown_entry_type", lambda d: d["document"]["entries"][0].__setitem__("type", "public"), "schema_invalid")
    bad("uppercase_entry_id", lambda d: d["document"]["entries"][0].__setitem__("id", IDS[0].upper()), "schema_invalid")
    bad("inner_schema_version_2", lambda d: d.__setitem__("schema_version", 2), "schema_invalid")
    bad("outer_inner_mismatch", None, "schema_version_mismatch", outer=2)
    bad("padded_source", lambda d: d["document"].__setitem__("source_b64url", d["document"]["source_b64url"] + "=="),
        "schema_invalid")
    bad("non_canonical_source", lambda d: d["document"].__setitem__("source_b64url", "QR"), "invalid_source_encoding")
    bad("duplicate_entry_id", lambda d: d["document"]["entries"][1].__setitem__("id", IDS[0]), "duplicate_entry_id")
    bad("value_mismatch", lambda d: d["document"]["entries"][1].__setitem__("value", "changed"), "inconsistent_entries")
    bad("span_mismatch", lambda d: d["document"]["entries"][0].__setitem__("source_span", [6, 18]), "inconsistent_entries")
    bad("dropped_entry", lambda d: d["document"]["entries"].pop(), "inconsistent_entries")
    bad("source_unparseable", lambda d: d["document"].__setitem__("source_b64url", b64url(b"A=`x`\n")),
        "inconsistent_entries")
    return {"description": "Payload document v1 validation vectors (after successful decryption).", "cases": cases}


def gen_crypto():
    vault_key = bytes(range(0x00, 0x20))
    recovery_key = bytes(range(0x40, 0x60))
    ctx1 = {
        "workspace_id": "00000000-0000-4000-8000-000000000001",
        "project_id": "00000000-0000-4000-8000-000000000002",
        "environment_id": "00000000-0000-4000-8000-000000000003",
        "snapshot_id": "00000000-0000-4000-8000-000000000004",
        "parent_id": None,
    }
    ctx2 = dict(ctx1, snapshot_id="00000000-0000-4000-8000-000000000005", parent_id=ctx1["snapshot_id"])

    doc1 = build_document(b"APP_PORT=8080\nAPI_TOKEN=tok_test_123\n", IDS, {"APP_PORT": "variable"})
    # Classification-only change: same source, new snapshot.
    doc2 = copy.deepcopy(doc1)
    doc2["document"]["entries"][0]["type"] = "secret"

    snaps = []
    for ctx, doc, dek, nonce in (
        (ctx1, doc1, bytes(range(0x80, 0xA0)), bytes(range(0xC0, 0xCC))),
        (ctx2, doc2, bytes(range(0xA0, 0xC0)), bytes(range(0xD0, 0xDC))),
    ):
        pt = jcs(doc)
        env, aad = seal(vault_key, dek, nonce, ctx, pt)
        assert open_envelope(vault_key, env, ctx) == pt
        snaps.append({
            "context": ctx,
            "dek_hex": dek.hex(),
            "plaintext_document": doc,
            "plaintext_b64url": b64url(pt),
            "aad_utf8": aad.decode("utf-8"),
            "envelope": env,
        })

    base_env, base_ctx = snaps[1]["envelope"], ctx2

    def flip(s: str, byte_index: int) -> str:
        raw = bytearray(b64url_decode(s))
        raw[byte_index] ^= 0x01
        return b64url(bytes(raw))

    negatives = []

    def neg(name, env_mut=None, ctx_mut=None, key=vault_key, expected=None):
        env = copy.deepcopy(base_env)
        ctx = dict(base_ctx)
        if env_mut:
            env_mut(env)
        if ctx_mut:
            ctx_mut(ctx)
        try:
            open_envelope(key, env, ctx)
            got = "ok"
        except ValueError as e:
            got = str(e)
        assert got == expected, (name, got, expected)
        negatives.append({"name": name, "envelope": env, "expected_context": ctx,
                          "vault_key_hex": key.hex(), "expected": expected})

    neg("flip_ciphertext_bit", lambda e: e.__setitem__("ciphertext_and_tag", flip(e["ciphertext_and_tag"], 0)),
        expected="reject_authentication")
    neg("flip_tag_bit", lambda e: e.__setitem__("ciphertext_and_tag", flip(e["ciphertext_and_tag"], -1)),
        expected="reject_authentication")
    neg("flip_nonce_bit", lambda e: e.__setitem__("nonce", flip(e["nonce"], 0)), expected="reject_authentication")
    neg("flip_wrapped_dek_bit", lambda e: e.__setitem__("wrapped_dek", flip(e["wrapped_dek"], 5)),
        expected="reject_unwrap")
    neg("wrong_vault_key", key=bytes(32), expected="reject_unwrap")
    neg("other_environment", ctx_mut=lambda c: c.__setitem__("environment_id", "00000000-0000-4000-8000-0000000000ff"),
        expected="reject_authentication")
    neg("other_workspace", ctx_mut=lambda c: c.__setitem__("workspace_id", "00000000-0000-4000-8000-0000000000ee"),
        expected="reject_authentication")
    neg("server_relabels_parent",
        lambda e: e.__setitem__("parent_id", "00000000-0000-4000-8000-0000000000dd"),
        lambda c: c.__setitem__("parent_id", "00000000-0000-4000-8000-0000000000dd"),
        expected="reject_authentication")
    neg("unexpected_snapshot_id", ctx_mut=lambda c: c.__setitem__("snapshot_id", "00000000-0000-4000-8000-0000000000cc"),
        expected="reject_context")
    neg("unknown_payload_schema_version", lambda e: e.__setitem__("payload_schema_version", 2),
        expected="reject_validation")
    neg("unknown_crypto_version", lambda e: e.__setitem__("crypto_version", 2), expected="reject_validation")
    neg("padded_nonce", lambda e: e.__setitem__("nonce", e["nonce"] + "="), expected="reject_validation")
    neg("short_nonce", lambda e: e.__setitem__("nonce", b64url(bytes(8))), expected="reject_validation")

    wrapped_vault = aes_key_wrap(recovery_key, vault_key)
    recovery_text = encode_recovery_key(recovery_key)
    assert decode_recovery_key(recovery_text) == recovery_key
    assert aes_key_unwrap(recovery_key, wrapped_vault) == vault_key
    typo = recovery_text[:-3] + ("A" if recovery_text[-3] != "A" else "B") + recovery_text[-2:]
    try:
        decode_recovery_key(typo)
        raise AssertionError("typo accepted")
    except ValueError as e:
        typo_err = str(e)
    wrong_recovery = bytes(range(0x60, 0x80))
    try:
        aes_key_unwrap(wrong_recovery, wrapped_vault)
        raise AssertionError("wrong recovery key accepted")
    except InvalidUnwrap:
        pass

    return {
        "description": "OQALIS crypto v1 vectors. FIXED TEST KEYS AND NONCES: never use deterministic values in production.",
        "crypto_version": CRYPTO_VERSION,
        "payload_schema_version": PAYLOAD_SCHEMA_VERSION,
        "standard_kats": check_standard_vectors(),
        "vault_key_hex": vault_key.hex(),
        "recovery": {
            "recovery_key_hex": recovery_key.hex(),
            "recovery_key_text": recovery_text,
            "vault_envelope": {
                "crypto_version": CRYPTO_VERSION,
                "algorithm": VAULT_ALGORITHM,
                "version": 1,
                "wrapped_vault_key": b64url(wrapped_vault),
            },
            "typo_recovery_key_text": typo,
            "typo_expected_error": typo_err,
            "wrong_recovery_key_hex": wrong_recovery.hex(),
            "wrong_recovery_expected": "reject_unwrap",
        },
        "snapshots": snaps,
        "negative": negatives,
    }


def main(out_dir):
    with open(os.path.join(out_dir, "payload-schema-v1.json")) as f:
        schema = json.load(f)
    vectors_dir = os.path.join(out_dir, "vectors")
    os.makedirs(vectors_dir, exist_ok=True)
    outputs = {
        "crypto-v1.json": gen_crypto(),
        "dotenv-v1.json": gen_dotenv(),
        "documents-v1.json": gen_documents(schema),
    }
    for snap in outputs["crypto-v1.json"]["snapshots"]:
        validate_document(b64url_decode(snap["plaintext_b64url"]), 1, schema)
    for name, data in outputs.items():
        with open(os.path.join(vectors_dir, name), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
        print(f"wrote {name}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), ".."))
