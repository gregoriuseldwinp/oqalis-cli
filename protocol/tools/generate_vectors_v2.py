#!/usr/bin/env python3
"""Generate OQALIS crypto v2 test vectors (docs/protocol/crypto-v2.md).

NON-NORMATIVE reference implementation, independent of the Rust CLI and the
browser client, so each can check itself against it. HPKE (RFC 9180) is
implemented here from primitives and must first reproduce the RFC's own test
vectors (A.1.1 base, A.1.3 auth) or nothing is written.

Requires: Python 3.9+, cryptography (OpenSSL-backed).
Usage:    python3 -I docs/protocol/tools/generate_vectors_v2.py docs/protocol

All keys, nonces, IDs and HPKE ikm values are FIXED TEST VALUES. Real clients
draw them from the OS/browser CSPRNG and never reuse a nonce under a key.
"""

import base64
import copy
import hashlib
import hmac
import json
import os
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CRYPTO_VERSION = 2
SNAPSHOT_ALGORITHM = "A256GCM+A256KW"
VAULT_ALGORITHM = "A256KW"
USER_KEY_ALGORITHM = "HPKE-X25519-SHA256-A256GCM"
DEPOSIT_ALGORITHM = USER_KEY_ALGORITHM
GRANT_ALGORITHM = "HPKE-AUTH-X25519-SHA256-A256GCM"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def h(s: str) -> bytes:
    return bytes.fromhex(s)


def fixed(label: str, n: int) -> bytes:
    """Deterministic test bytes: SHA-256 chain of a label."""
    out, block = b"", label.encode()
    while len(out) < n:
        block = hashlib.sha256(b"oqalis-test-vector\0" + block).digest()
        out += block
    return out[:n]


# --------------------------------------------------------------------- HPKE
# DHKEM(X25519, HKDF-SHA256) = 0x0020, HKDF-SHA256 = 0x0001,
# AEAD AES-128-GCM = 0x0001 (RFC self-test) / AES-256-GCM = 0x0002 (OQALIS).

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\0" * 32, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def labeled_extract(suite: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hkdf_extract(salt, b"HPKE-v1" + suite + label + ikm)


def labeled_expand(suite: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite + label + info, length)


KEM_SUITE = b"KEM" + struct.pack(">H", 0x0020)


def pk_bytes(sk: X25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def derive_key_pair(ikm: bytes) -> X25519PrivateKey:
    dkp_prk = labeled_extract(KEM_SUITE, b"", b"dkp_prk", ikm)
    sk = labeled_expand(KEM_SUITE, dkp_prk, b"sk", b"", 32)
    return X25519PrivateKey.from_private_bytes(sk)


def extract_and_expand(dh: bytes, kem_context: bytes) -> bytes:
    eae_prk = labeled_extract(KEM_SUITE, b"", b"eae_prk", dh)
    return labeled_expand(KEM_SUITE, eae_prk, b"shared_secret", kem_context, 32)


def encap(pk_r: bytes, ikm_e: bytes, sk_s: X25519PrivateKey = None):
    sk_e = derive_key_pair(ikm_e)
    enc = pk_bytes(sk_e)
    pub_r = X25519PublicKey.from_public_bytes(pk_r)
    dh = sk_e.exchange(pub_r)
    context = enc + pk_r
    if sk_s is not None:
        dh += sk_s.exchange(pub_r)
        context += pk_bytes(sk_s)
    return extract_and_expand(dh, context), enc


def decap(enc: bytes, sk_r: X25519PrivateKey, pk_s: bytes = None) -> bytes:
    pub_e = X25519PublicKey.from_public_bytes(enc)
    dh = sk_r.exchange(pub_e)
    context = enc + pk_bytes(sk_r)
    if pk_s is not None:
        dh += sk_r.exchange(X25519PublicKey.from_public_bytes(pk_s))
        context += pk_s
    return extract_and_expand(dh, context)


def key_schedule(mode: int, shared_secret: bytes, info: bytes, aead_id: int):
    suite = b"HPKE" + struct.pack(">HHH", 0x0020, 0x0001, aead_id)
    nk = 16 if aead_id == 0x0001 else 32
    psk_id_hash = labeled_extract(suite, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(suite, b"", b"info_hash", info)
    context = bytes([mode]) + psk_id_hash + info_hash
    secret = labeled_extract(suite, shared_secret, b"secret", b"")
    key = labeled_expand(suite, secret, b"key", context, nk)
    base_nonce = labeled_expand(suite, secret, b"base_nonce", context, 12)
    return key, base_nonce, context, secret


def seal(pk_r: bytes, info: bytes, aad: bytes, pt: bytes, ikm_e: bytes, sk_s=None, aead_id=0x0002):
    mode = 0x00 if sk_s is None else 0x02
    shared, enc = encap(pk_r, ikm_e, sk_s)
    key, nonce, _, _ = key_schedule(mode, shared, info, aead_id)
    return enc, AESGCM(key).encrypt(nonce, pt, aad)


def open_(enc: bytes, sk_r, info: bytes, aad: bytes, ct: bytes, pk_s=None, aead_id=0x0002) -> bytes:
    mode = 0x00 if pk_s is None else 0x02
    shared = decap(enc, sk_r, pk_s)
    key, nonce, _, _ = key_schedule(mode, shared, info, aead_id)
    return AESGCM(key).decrypt(nonce, ct, aad)


def rfc9180_self_test():
    """RFC 9180 A.1.1 (base) and A.1.3 (auth), sequence 0."""
    info = h("4f6465206f6e2061204772656369616e2055726e")
    pt = h("4265617574792069732074727574682c20747275746820626561757479")
    aad = h("436f756e742d30")
    # A.1.1 base
    sk_r = derive_key_pair(h("6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037"))
    assert pk_bytes(sk_r).hex() == "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d"
    shared, enc = encap(pk_bytes(sk_r), h("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234"))
    assert enc.hex() == "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"
    assert shared.hex() == "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc"
    key, nonce, context, secret = key_schedule(0, shared, info, 0x0001)
    assert context.hex() == ("00725611c9d98c07c03f60095cd32d400d8347d45ed67097bbad50fc56da742d07cb6"
                             "cffde367bb0565ba28bb02c90744a20f5ef37f30523526106f637abb05449")
    assert secret.hex() == "12fff91991e93b48de37e7daddb52981084bd8aa64289c3788471d9a9712f397"
    assert key.hex() == "4531685d41d65f03dc48f6b8302c05b0"
    assert nonce.hex() == "56d890e5accaaf011cff4b7d"
    ct = AESGCM(key).encrypt(nonce, pt, aad)
    assert ct.hex() == ("f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a")
    assert decap(enc, sk_r) == shared
    # A.1.3 auth
    sk_r = derive_key_pair(h("f1d4a30a4cef8d6d4e3b016e6fd3799ea057db4f345472ed302a67ce1c20cdec"))
    sk_s = derive_key_pair(h("94b020ce91d73fca4649006c7e7329a67b40c55e9e93cc907d282bbbff386f58"))
    assert pk_bytes(sk_r).hex() == "1632d5c2f71c2b38d0a8fcc359355200caa8b1ffdf28618080466c909cb69b2e"
    assert pk_bytes(sk_s).hex() == "8b0c70873dc5aecb7f9ee4e62406a397b350e57012be45cf53b7105ae731790b"
    shared, enc = encap(pk_bytes(sk_r), h("6e6d8f200ea2fb20c30b003a8b4f433d2f4ed4c2658d5bc8ce2fef718059c9f7"), sk_s)
    assert enc.hex() == "23fb952571a14a25e3d678140cd0e5eb47a0961bb18afcf85896e5453c312e76"
    assert shared.hex() == "2d6db4cf719dc7293fcbf3fa64690708e44e2bebc81f84608677958c0d4448a7"
    key, nonce, _, secret = key_schedule(2, shared, info, 0x0001)
    assert secret.hex() == "56c62333d9d9f7767f5b083fdfce0aa7e57e301b74029bb0cffa7331385f1dda"
    assert key.hex() == "b062cb2c4dd4bca0ad7c7a12bbc341e6"
    assert nonce.hex() == "a1bc314c1942ade7051ffed0"
    ct = AESGCM(key).encrypt(nonce, pt, aad)
    assert ct.hex() == ("5fd92cc9d46dbf8943e72a07e42f363ed5f721212cd90bcfd072bfd9f44e06b80fd17824947496e21b680c141b")
    assert decap(enc, sk_r, pk_bytes(sk_s)) == shared


# ------------------------------------------------------- canonical strings

def jcs(obj) -> bytes:
    """RFC 8785 for the value shapes used here (ASCII keys, ints, strings, null)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def snapshot_aad(ctx, env, env_key_version):
    return jcs({
        "crypto_version": CRYPTO_VERSION, "env_key_version": env_key_version,
        "environment_id": ctx["environment_id"], "parent_id": env["parent_id"],
        "payload_schema_version": env["payload_schema_version"], "project_id": ctx["project_id"],
        "snapshot_id": env["snapshot_id"], "workspace_id": ctx["workspace_id"],
    })


def grant_info(ws, env_id, key_version, grantee, grantee_v, granter, granter_v):
    return jcs({
        "crypto_version": CRYPTO_VERSION, "environment_id": env_id, "grantee_id": grantee,
        "grantee_key_version": grantee_v, "granter_id": granter, "granter_key_version": granter_v,
        "key_version": key_version, "purpose": "oqalis-environment-key", "workspace_id": ws,
    })


def pending_update_info(deposit_v, ws, project, env_id, update_id, sender_id, sender_v):
    return jcs({
        "crypto_version": CRYPTO_VERSION, "deposit_key_version": deposit_v, "environment_id": env_id,
        "project_id": project, "purpose": "oqalis-pending-update", "sender_key_version": sender_v,
        "sender_user_id": sender_id, "update_id": update_id, "workspace_id": ws,
    })


def link_info(user_id, link_id, vault_version):
    return jcs({
        "crypto_version": CRYPTO_VERSION, "link_id": link_id, "purpose": "oqalis-vault-link",
        "user_id": user_id, "vault_version": vault_version,
    })


def key_fingerprint(pk: bytes) -> str:
    d = hashlib.sha256(b"oqalis-user-key-v2/fingerprint\0" + pk).digest()[:16]
    return " ".join(d[i:i + 2].hex() for i in range(0, 16, 2))


def link_commitment(pk: bytes) -> bytes:
    return hashlib.sha256(b"oqalis-vault-link-v1/commit\0" + pk).digest()


def link_sas(link_id: str, pk: bytes, nonce: bytes) -> str:
    import uuid
    d = hashlib.sha256(b"oqalis-vault-link-v1/sas\0" + uuid.UUID(link_id).bytes + pk + nonce).digest()
    return "%06d" % (int.from_bytes(d[:4], "big") % 1_000_000)


# ------------------------------------------------- revision 2027-01 builders

UPDATE_TTL_SECS = 30 * 24 * 60 * 60
UPDATE_CLOCK_SKEW_SECS = 10 * 60


def signing_fingerprint(pk: bytes) -> str:
    d = hashlib.sha256(b"oqalis-signing-key-v1/fingerprint\0" + pk).digest()[:16]
    return " ".join(d[i:i + 2].hex() for i in range(0, 16, 2))


def signing_pk(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def sign(seed: bytes, labelled: bytes) -> bytes:
    """Ed25519 over bytes that already start with their purpose label."""
    return Ed25519PrivateKey.from_private_bytes(seed).sign(labelled)


def key_binding(user_id, user_key_version, user_pk: bytes, signing_key_version):
    return jcs({"crypto_version": CRYPTO_VERSION, "purpose": "oqalis-key-binding",
                "signing_key_version": signing_key_version, "user_id": user_id,
                "user_key_version": user_key_version, "user_public_key": b64url(user_pk)})


def signing_rotation(user_id, new_version, new_pk: bytes):
    return jcs({"crypto_version": CRYPTO_VERSION, "new_public_key": b64url(new_pk),
                "new_version": new_version, "user_id": user_id})


def statement_hash(statement_json: bytes, signature: bytes) -> str:
    return hashlib.sha256(b"oqalis-roster-v1\0" + statement_json + signature).hexdigest()


def endorsement_info(ws, env_id, deposit_v, endorser, endorser_v, recipient, recipient_v):
    return jcs({"crypto_version": CRYPTO_VERSION, "deposit_key_version": deposit_v, "endorser_id": endorser,
                "endorser_key_version": endorser_v, "environment_id": env_id,
                "purpose": "oqalis-deposit-key-endorsement", "recipient_id": recipient,
                "recipient_key_version": recipient_v, "workspace_id": ws})


def pending_update_info_v2(created_at, deposit_v, ws, project, env_id, update_id, sender_id, sender_v):
    return jcs({"created_at": created_at, "crypto_version": CRYPTO_VERSION, "deposit_key_version": deposit_v,
                "environment_id": env_id, "project_id": project, "purpose": "oqalis-pending-update",
                "sender_key_version": sender_v, "sender_user_id": sender_id, "update_id": update_id,
                "workspace_id": ws})


def link_sas_v3(link_id: str, pk: bytes, nonce: bytes, approver_pk: bytes) -> str:
    import uuid
    d = hashlib.sha256(b"oqalis-vault-link-v3/sas\0" + uuid.UUID(link_id).bytes + pk + nonce + approver_pk).digest()
    return "%06d" % (int.from_bytes(d[:4], "big") % 1_000_000)


# ------------------------------------------------------------------ vectors

IDS = {
    "workspace_id": "00000000-0000-4000-8000-000000000a01",
    "project_id": "00000000-0000-4000-8000-000000000a02",
    "environment_id": "00000000-0000-4000-8000-000000000a03",
    "owner_id": "00000000-0000-4000-8000-000000000b01",
    "member_id": "00000000-0000-4000-8000-000000000b02",
    "snapshot_1": "00000000-0000-4000-8000-000000000c01",
    "snapshot_2": "00000000-0000-4000-8000-000000000c02",
    "update_id": "00000000-0000-4000-8000-000000000d01",
    "link_id": "00000000-0000-4000-8000-000000000e01",
}


def load_valid_document(root):
    with open(os.path.join(root, "vectors", "documents-v1.json")) as f:
        cases = json.load(f)["cases"]
    return next(c["plaintext_b64url"] for c in cases if c["name"] == "valid_mixed_types")


VALID_DOCUMENT_B64URL = ""


def build():
    ctx = {k: IDS[k] for k in ("workspace_id", "project_id", "environment_id")}
    out = {
        "description": "OQALIS crypto v2 vectors. Fixed test keys only. See docs/protocol/crypto-v2.md.",
        "crypto_version": CRYPTO_VERSION,
        "ids": IDS,
    }

    # Per-user vault: recovery key wraps the vault key (unchanged from v1, per user).
    recovery_key = fixed("recovery-key/owner", 32)
    vault_key = fixed("vault-key/owner", 32)
    out["vault"] = {
        "recovery_key": b64url(recovery_key),
        "vault_key": b64url(vault_key),
        "envelope": {"crypto_version": CRYPTO_VERSION, "algorithm": VAULT_ALGORITHM, "version": 1,
                     "wrapped_vault_key": b64url(aes_key_wrap(recovery_key, vault_key))},
    }

    # User key pairs: X25519 private key wrapped under the vault key.
    owner_sk = derive_key_pair(fixed("user-key/owner", 32))
    member_sk = derive_key_pair(fixed("user-key/member", 32))
    member_vault = fixed("vault-key/member", 32)
    sk_raw = lambda sk: sk.private_bytes_raw()
    out["user_keys"] = []
    for who, sk, vk in (("owner", owner_sk, vault_key), ("member", member_sk, member_vault)):
        out["user_keys"].append({
            "user": who, "user_id": IDS[f"{who}_id"], "vault_key": b64url(vk),
            "private_key": b64url(sk_raw(sk)),
            "key": {"crypto_version": CRYPTO_VERSION, "algorithm": USER_KEY_ALGORITHM, "version": 1,
                    "public_key": b64url(pk_bytes(sk)),
                    "wrapped_private_key": b64url(aes_key_wrap(vk, sk_raw(sk)))},
            "fingerprint": key_fingerprint(pk_bytes(sk)),
        })

    # Environment key v1, granted by the owner to itself and to the member (auth mode).
    env_key = fixed("environment-key/v1", 32)
    grants = []
    for grantee, grantee_sk, ikm_label in ((IDS["owner_id"], owner_sk, "eph/self"),
                                           (IDS["member_id"], member_sk, "eph/member")):
        info = grant_info(IDS["workspace_id"], IDS["environment_id"], 1, grantee, 1, IDS["owner_id"], 1)
        ikm_e = fixed(ikm_label, 32)
        enc, sealed = seal(pk_bytes(grantee_sk), info, b"", env_key, ikm_e, sk_s=owner_sk)
        assert open_(enc, grantee_sk, info, b"", sealed, pk_s=pk_bytes(owner_sk)) == env_key
        grants.append({
            "info_utf8": info.decode(), "ikm_e": b64url(ikm_e), "environment_key": b64url(env_key),
            "granter_id": IDS["owner_id"],
            "grant": {"crypto_version": CRYPTO_VERSION, "algorithm": GRANT_ALGORITHM, "grantee_id": grantee,
                      "grantee_key_version": 1, "granter_key_version": 1,
                      "enc": b64url(enc), "sealed_key": b64url(sealed)},
        })
    out["environment_key"] = {"version": 1, "key": b64url(env_key), "grants": grants}
    # A grant that does not open: sealed by someone other than the claimed granter.
    impostor = derive_key_pair(fixed("user-key/impostor", 32))
    bad_info = grant_info(IDS["workspace_id"], IDS["environment_id"], 1, IDS["member_id"], 1, IDS["owner_id"], 1)
    enc, sealed = seal(pk_bytes(member_sk), bad_info, b"", env_key, fixed("eph/impostor", 32), sk_s=impostor)
    out["environment_key"]["negative_grants"] = [{
        "name": "sealed_by_impostor_claiming_owner",
        "expected": "reject_authentication",
        "grant": {"crypto_version": CRYPTO_VERSION, "algorithm": GRANT_ALGORITHM, "grantee_id": IDS["member_id"],
                  "grantee_key_version": 1, "granter_key_version": 1, "enc": b64url(enc), "sealed_key": b64url(sealed)},
    }]

    # Snapshot v2: DEK wrapped under the environment key; AAD binds env_key_version.
    # A valid payload document v1 (the `valid_mixed_types` case of documents-v1.json).
    document = base64.urlsafe_b64decode(VALID_DOCUMENT_B64URL + "=" * (-len(VALID_DOCUMENT_B64URL) % 4))
    snaps = []
    parent = None
    for i, sid in enumerate((IDS["snapshot_1"], IDS["snapshot_2"]), start=1):
        dek = fixed(f"dek/{i}", 32)
        nonce = fixed(f"nonce/{i}", 12)
        env = {"crypto_version": CRYPTO_VERSION, "payload_schema_version": 1, "algorithm": SNAPSHOT_ALGORITHM,
               "env_key_version": 1, "snapshot_id": sid, "parent_id": parent,
               "nonce": b64url(nonce), "wrapped_dek": b64url(aes_key_wrap(env_key, dek))}
        aad = snapshot_aad(ctx, env, 1)
        env["ciphertext_and_tag"] = b64url(AESGCM(dek).encrypt(nonce, document, aad))
        snaps.append({"context": ctx, "dek": b64url(dek), "aad_utf8": aad.decode(),
                      "plaintext_utf8": document.decode(), "envelope": env})
        parent = sid
    out["snapshots"] = snaps

    base = snaps[1]["envelope"]
    neg = []

    def variant(name, expected, mutate):
        e = copy.deepcopy(base)
        mutate(e)
        neg.append({"name": name, "expected": expected, "context": ctx, "envelope": e})

    variant("crypto_version_1", "reject_validation", lambda e: e.update(crypto_version=1))
    variant("env_key_version_0", "reject_validation", lambda e: e.update(env_key_version=0))
    variant("missing_env_key_version", "reject_validation", lambda e: e.pop("env_key_version"))
    variant("short_wrapped_dek", "reject_validation", lambda e: e.update(wrapped_dek=b64url(b"\0" * 32)))
    # Structurally valid, but the AAD (and so decryption) no longer matches.
    variant("env_key_version_relabelled", "reject_authentication", lambda e: e.update(env_key_version=2))
    variant("parent_swapped", "reject_authentication", lambda e: e.update(parent_id=None))
    out["negative"] = neg

    # Write-only update: deposit key per environment, private key under the env key.
    deposit_sk = derive_key_pair(fixed("deposit-key/v1", 32))
    # Deposit plaintext as deposit-v1.md defines it (RFC 8785).
    update_pt = jcs({"entries": [{"name": "STRIPE_KEY", "type": "secret", "value": "sk_test_123"}],
                     "schema_version": 1})
    # Sealed in auth mode by the member (write access) with their user key v1.
    info = pending_update_info(1, IDS["workspace_id"], IDS["project_id"], IDS["environment_id"], IDS["update_id"],
                               IDS["member_id"], 1)
    ikm_e = fixed("eph/update", 32)
    enc, ct = seal(pk_bytes(deposit_sk), info, b"", update_pt, ikm_e, sk_s=member_sk)
    assert open_(enc, deposit_sk, info, b"", ct, pk_s=pk_bytes(member_sk)) == update_pt
    for wrong in (None, pk_bytes(owner_sk)):
        try:
            open_(enc, deposit_sk, info, b"", ct, pk_s=wrong)
            raise SystemExit("update opened without the right sender key")
        except SystemExit:
            raise
        except Exception:
            pass
    out["deposit"] = {
        "private_key": b64url(sk_raw(deposit_sk)),
        "key": {"crypto_version": CRYPTO_VERSION, "algorithm": DEPOSIT_ALGORITHM, "version": 1,
                "env_key_version": 1, "public_key": b64url(pk_bytes(deposit_sk)),
                "wrapped_private_key": b64url(aes_key_wrap(env_key, sk_raw(deposit_sk)))},
        "sender_user_id": IDS["member_id"],
        "sender_public_key": b64url(pk_bytes(member_sk)),
        # Opening with any other sender key (here the owner's), or in base mode, must fail.
        "wrong_sender_public_key": b64url(pk_bytes(owner_sk)),
        "update": {"crypto_version": CRYPTO_VERSION, "algorithm": GRANT_ALGORITHM, "update_id": IDS["update_id"],
                   "deposit_key_version": 1, "sender_key_version": 1, "enc": b64url(enc), "ciphertext": b64url(ct)},
        "info_utf8": info.decode(), "ikm_e": b64url(ikm_e), "plaintext_utf8": update_pt.decode(),
    }

    # Vault link (v2): the owner's vault key sealed to a new device (base mode).
    device_sk = derive_key_pair(fixed("link/device", 32))
    approver_nonce = fixed("link/nonce", 16)
    info = link_info(IDS["owner_id"], IDS["link_id"], 1)
    ikm_e = fixed("eph/link", 32)
    enc, sealed = seal(pk_bytes(device_sk), info, b"", vault_key, ikm_e)
    assert open_(enc, device_sk, info, b"", sealed) == vault_key
    out["vault_link"] = {
        "link_id": IDS["link_id"], "user_id": IDS["owner_id"],
        "device_private_key": b64url(sk_raw(device_sk)), "public_key": b64url(pk_bytes(device_sk)),
        "commitment": b64url(link_commitment(pk_bytes(device_sk))), "approver_nonce": b64url(approver_nonce),
        "sas": link_sas(IDS["link_id"], pk_bytes(device_sk), approver_nonce),
        "vault_version": 1, "info_utf8": info.decode(), "ikm_e": b64url(ikm_e),
        "enc": b64url(enc), "sealed_key": b64url(sealed), "vault_key": b64url(vault_key),
    }
    out["revision_2027_01"] = build_revision(owner_sk, member_sk, vault_key, member_vault, deposit_sk,
                                             update_pt, device_sk, approver_nonce)
    return out


def build_revision(owner_sk, member_sk, vault_key, member_vault, deposit_sk, update_pt, device_sk, approver_nonce):
    """Cases added by docs/protocol/revision-2027-01.md. Everything above stays byte for byte as it was."""
    r = {}
    ws, env_id = IDS["workspace_id"], IDS["environment_id"]
    owner, member = IDS["owner_id"], IDS["member_id"]
    guest = "00000000-0000-4000-8000-000000000b03"
    other_env = "00000000-0000-4000-8000-000000000a04"
    r["ids"] = {"guest_id": guest, "other_environment_id": other_env}

    # 1. Signing keys: an Ed25519 seed wrapped under the vault key.
    seeds = {"owner": fixed("signing-key/owner/v1", 32), "member": fixed("signing-key/member/v1", 32)}
    r["signing_keys"] = [{
        "user": who, "user_id": IDS[f"{who}_id"], "version": 1, "vault_key": b64url(vk),
        "seed": b64url(seeds[who]), "public_key": b64url(signing_pk(seeds[who])),
        "wrapped_private_key": b64url(aes_key_wrap(vk, seeds[who])),
        "fingerprint": signing_fingerprint(signing_pk(seeds[who])),
    } for who, vk in (("owner", vault_key), ("member", member_vault))]

    # 1.1 Key binding: the signing key signs the X25519 user key.
    bindings = []
    for who, sk in (("owner", owner_sk), ("member", member_sk)):
        message = key_binding(IDS[f"{who}_id"], 1, pk_bytes(sk), 1)
        bindings.append({
            "user_id": IDS[f"{who}_id"], "user_key_version": 1, "user_public_key": b64url(pk_bytes(sk)),
            "signing_key_version": 1, "signing_public_key": b64url(signing_pk(seeds[who])),
            "message_utf8": message.decode(),
            "binding_signature": b64url(sign(seeds[who], b"oqalis-key-binding-v1\0" + message)),
        })
    r["key_bindings"] = bindings
    # The member's signature presented for the owner's key, and a roster-labelled signature reused as a binding.
    owner_message = key_binding(owner, 1, pk_bytes(owner_sk), 1)
    r["negative_key_bindings"] = [
        {"name": "signed_by_another_identity", "expected": "reject_signature", **{k: bindings[0][k] for k in (
            "user_id", "user_key_version", "user_public_key", "signing_key_version", "signing_public_key")},
         "binding_signature": b64url(sign(seeds["member"], b"oqalis-key-binding-v1\0" + owner_message))},
        {"name": "signature_for_another_purpose", "expected": "reject_signature", **{k: bindings[0][k] for k in (
            "user_id", "user_key_version", "user_public_key", "signing_key_version", "signing_public_key")},
         "binding_signature": b64url(sign(seeds["owner"], b"oqalis-roster-v1\0" + owner_message))},
    ]

    # Signing-key rotation: the previous key vouches for the next one.
    owner_v2 = fixed("signing-key/owner/v2", 32)
    message = signing_rotation(owner, 2, signing_pk(owner_v2))
    r["signing_rotation"] = {
        "user_id": owner, "previous_public_key": b64url(signing_pk(seeds["owner"])), "new_version": 2,
        "new_seed": b64url(owner_v2), "new_public_key": b64url(signing_pk(owner_v2)),
        "message_utf8": message.decode(),
        "previous_signature": b64url(sign(seeds["owner"], b"oqalis-signing-key-rotation-v1\0" + message)),
    }

    # 2. Roster: a genesis by the owner, then the admin admits a viewer to one environment.
    def member_of(user_id, email, role, envs):
        return {"user_id": user_id, "email": email, "role": role, "environment_ids": sorted(envs)}

    def statement(seq, prev, kind, signer, **fields):
        return {"crypto_version": CRYPTO_VERSION, "workspace_id": ws, "seq": seq, "prev": prev, "kind": kind,
                "signer_id": signer, "signer_key_version": 1, "issued_at": 1_800_000_000 + seq, **fields}

    def signed(stmt, seed):
        text = jcs(stmt)
        signature = sign(seed, b"oqalis-roster-v1\0" + text)
        return {"statement_json": text.decode(), "signature": b64url(signature),
                "hash": statement_hash(text, signature)}

    genesis = signed(statement(1, "", "genesis", owner, members=sorted([
        member_of(owner, "owner@example.test", "owner", []),
        member_of(member, "member@example.test", "admin", []),
    ], key=lambda m: m["user_id"])), seeds["owner"])
    admit = signed(statement(2, genesis["hash"], "set_member", member,
                             member=member_of(guest, "guest@example.test", "viewer", [env_id])), seeds["member"])
    r["roster"] = {
        "workspace_id": ws,
        "signers": {owner: b64url(signing_pk(seeds["owner"])), member: b64url(signing_pk(seeds["member"]))},
        "statements": [genesis, admit],
        "reach": {env_id: sorted([owner, member, guest]),
                  other_env: sorted([owner, member])},
    }
    tampered = dict(genesis, statement_json=genesis["statement_json"].replace('"role":"admin"', '"role":"owner"'))
    assert tampered["statement_json"] != genesis["statement_json"]
    r["roster"]["negative"] = [
        # Each is offered as the statement after the two valid ones, except the first, which replaces statement 1.
        {"name": "field_changed_after_signing", "expected": "reject_signature", "position": 1, **tampered},
        {"name": "wrong_prev", "expected": "reject_stale", "position": 3,
         **signed(statement(3, "0" * 64, "remove_member", owner, user_id=guest), seeds["owner"])},
        {"name": "admin_promotes_to_admin", "expected": "reject_not_authorized", "position": 3,
         **signed(statement(3, admit["hash"], "set_member", member,
                            member=member_of(guest, "guest@example.test", "admin", [])), seeds["member"])},
    ]

    # 4. Deposit-key endorsement: the owner vouches for deposit key v1 to the member (auth mode).
    deposit_pk = pk_bytes(deposit_sk)
    info = endorsement_info(ws, env_id, 1, owner, 1, member, 1)
    ikm_e = fixed("eph/endorsement", 32)
    enc, sealed = seal(pk_bytes(member_sk), info, b"", deposit_pk, ikm_e, sk_s=owner_sk)
    assert open_(enc, member_sk, info, b"", sealed, pk_s=pk_bytes(owner_sk)) == deposit_pk
    for wrong_sk_r, wrong_pk_s in ((member_sk, pk_bytes(member_sk)), (owner_sk, pk_bytes(owner_sk)), (member_sk, None)):
        try:
            open_(enc, wrong_sk_r, info, b"", sealed, pk_s=wrong_pk_s)
            raise SystemExit("endorsement opened with the wrong keys")
        except SystemExit:
            raise
        except Exception:
            pass
    r["deposit_endorsement"] = {
        "deposit_key_version": 1, "deposit_public_key": b64url(deposit_pk),
        "info_utf8": info.decode(), "ikm_e": b64url(ikm_e),
        # Opening with another endorser key (here the member's own), as another recipient, or in base mode fails.
        "wrong_endorser_public_key": b64url(pk_bytes(member_sk)),
        "endorsement": {"recipient_id": member, "recipient_key_version": 1, "endorser_id": owner,
                        "endorser_key_version": 1, "enc": b64url(enc), "sealed_public_key": b64url(sealed)},
    }

    # 5. Deposit v2: the update of `deposit`, with the depositor's created_at in info.
    created_at = 1_800_000_000
    info = pending_update_info_v2(created_at, 1, ws, IDS["project_id"], env_id, IDS["update_id"], member, 1)
    ikm_e = fixed("eph/update-v2", 32)
    enc, ct = seal(deposit_pk, info, b"", update_pt, ikm_e, sk_s=member_sk)
    assert open_(enc, deposit_sk, info, b"", ct, pk_s=pk_bytes(member_sk)) == update_pt
    r["deposit_v2"] = {
        "created_at": created_at, "info_utf8": info.decode(), "ikm_e": b64url(ikm_e),
        "plaintext_utf8": update_pt.decode(), "sender_user_id": member,
        "update": {"crypto_version": CRYPTO_VERSION, "algorithm": GRANT_ALGORITHM, "update_id": IDS["update_id"],
                   "deposit_key_version": 1, "sender_key_version": 1, "created_at": created_at,
                   "enc": b64url(enc), "ciphertext": b64url(ct)},
        # A relabelled created_at fails authentication; outside these bounds the update is refused unopened.
        "relabelled_created_at": created_at + 1,
        "fresh_until": created_at + UPDATE_TTL_SECS, "expired_at": created_at + UPDATE_TTL_SECS + 1,
        "earliest_now": created_at - UPDATE_CLOCK_SKEW_SECS, "too_early_now": created_at - UPDATE_CLOCK_SKEW_SECS - 1,
    }

    # 6. Vault link v3: the approver's one-time key is covered by the code and seals in auth mode.
    approver_sk = derive_key_pair(fixed("link/approver", 32))
    approver_pk = pk_bytes(approver_sk)
    info = link_info(owner, IDS["link_id"], 1)
    ikm_e = fixed("eph/link-v3", 32)
    enc, sealed = seal(pk_bytes(device_sk), info, b"", vault_key, ikm_e, sk_s=approver_sk)
    assert open_(enc, device_sk, info, b"", sealed, pk_s=approver_pk) == vault_key
    for wrong in (None, pk_bytes(owner_sk)):
        try:
            open_(enc, device_sk, info, b"", sealed, pk_s=wrong)
            raise SystemExit("link opened without the approver's key")
        except SystemExit:
            raise
        except Exception:
            pass
    code = link_sas_v3(IDS["link_id"], pk_bytes(device_sk), approver_nonce, approver_pk)
    r["vault_link_v3"] = {
        # link_id, user_id, the new device's key pair, nonce, vault key and version are those of `vault_link`.
        "approver_private_key": b64url(approver_sk.private_bytes_raw()), "approver_public_key": b64url(approver_pk),
        "code": code,
        # The same link with another approver key, as a server substituting its own would show.
        "code_with_another_approver_key": link_sas_v3(IDS["link_id"], pk_bytes(device_sk), approver_nonce,
                                                      pk_bytes(owner_sk)),
        "v1_code": link_sas(IDS["link_id"], pk_bytes(device_sk), approver_nonce),
        "info_utf8": info.decode(), "ikm_e": b64url(ikm_e), "enc": b64url(enc), "sealed_key": b64url(sealed),
        # Opening needs the approver's key: another key, or none (base mode), fails; so does opening
        # `vault_link`'s base-mode seal with it.
        "wrong_approver_public_key": b64url(pk_bytes(owner_sk)),
    }
    return r


def main():
    rfc9180_self_test()
    root = sys.argv[1] if len(sys.argv) > 1 else "docs/protocol"
    global VALID_DOCUMENT_B64URL
    VALID_DOCUMENT_B64URL = load_valid_document(root)
    data = build()
    path = os.path.join(root, "vectors", "crypto-v2.json")
    with open(path, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"RFC 9180 self-test passed; wrote {path}")


if __name__ == "__main__":
    main()
