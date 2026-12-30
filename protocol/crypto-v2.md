# OQALIS crypto v2 — per-user vault, per-environment keys, sealed grants

Status: **implemented in core (feat/core-server-mvp), pending independent review**.
Replaces crypto v1 entirely (alpha: v1 data is dropped, not migrated). Every
`crypto_version` field is `2`; core rejects anything else.

Notation: `JCS(x)` is RFC 8785 canonical JSON (keys sorted, no whitespace; all
values here are integers or lowercase hyphenated UUID strings, so no escaping).
`KW(k, x)` is AES-256-KW (RFC 3394). HPKE is RFC 9180 with
DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.

## 1. Keys

| Key | Owner | Stored on core as | Purpose |
|---|---|---|---|
| Recovery key `R` | user (offline, `OQR1-…`) | never | root of recovery |
| Vault key `V` (32 B) | **user** | `KW(R, V)` in the vault envelope; `KW(prf, V)` per passkey | unlocks everything of the user |
| User key pair `(u, U)` X25519, versioned | user | `U` in clear, `KW(V, u)` | receives environment-key grants |
| Environment key `E` (32 B), versioned | environment | only as grants | wraps snapshot DEKs and deposit private keys |
| Snapshot DEK `D` (32 B) | snapshot | `KW(E, D)` | AES-256-GCM of the document |
| Deposit key pair `(d, P)`, versioned per environment | environment | `P` in clear, `KW(E, d)` | write-only updates from the dashboard |

`V` moved from the workspace (v1) to the **user**: one vault per account,
whatever teams the user is in. Recovery envelope, passkey unlockers and vault
links work as in v1 but per user.

## 2. Grants

A grant gives one user one version of one environment key:

```
info  = JCS({"crypto_version":2, "environment_id", "grantee_id", "grantee_key_version",
             "granter_id", "granter_key_version", "key_version",
             "purpose":"oqalis-environment-key", "workspace_id"})
enc, sealed_key = HPKE.SealAuth(pkR = U_grantee, skS = u_granter, info, aad = "", pt = E)
```

- **Auth mode** (`mode_auth`, RFC 9180 §5.1.3): the grantee verifies that the
  grant was sealed by the granter's private key. `enc` 32 B, `sealed_key` 48 B.
- Algorithm label: `HPKE-AUTH-X25519-SHA256-A256GCM`.
- A self-grant (creating a new key version) has granter = grantee.
- Clients **must** resolve `U_granter` from keys they trust (see §6) and build
  `info` from the context they requested, never from echoed values alone.

## 3. Snapshots

Envelope as v1 plus `env_key_version` (integer ≥ 1). `wrapped_dek = KW(E_v, D)`.

```
aad = JCS({"crypto_version":2, "env_key_version", "environment_id", "parent_id",
           "payload_schema_version", "project_id", "snapshot_id", "workspace_id"})
```

Core accepts a push only when `env_key_version` is the environment's current
version and no rotation is due (§5).

## 4. Write-only updates (deposits)

Deposit keys are **per environment** (v1: per workspace). The wire key adds
`env_key_version`; `wrapped_private_key = KW(E_v, d)`.

Updates are **authenticated**: sealed in HPKE **auth mode**
(`algorithm = "HPKE-AUTH-X25519-SHA256-A256GCM"`, same suite as grants) with
the depositor's own user private key as the sender key (`skS`). The deposit
public key alone is not enough to produce an update that opens, so core cannot
forge one. The wire update adds `sender_key_version` (≥ 1); core requires it to
be the caller's current user key and records the caller as `created_by`.

`info` (RFC 8785, keys sorted):

```
{"crypto_version":2,"deposit_key_version":<n>,"environment_id":"<uuid>","project_id":"<uuid>","purpose":"oqalis-pending-update","sender_key_version":<n>,"sender_user_id":"<uuid>","update_id":"<uuid>","workspace_id":"<uuid>"}
```

Opening (CLI or any client with the environment key):
1. Resolve the sender's public key for (`created_by`, `sender_key_version`) from
   `/member-keys` **and local pins**; an unknown or unpinned sender key needs
   the user's approval (same rule as grants), never trust on sight.
2. Build `info` with that sender id and version, open in auth mode
   (`pkS` = the resolved key). Failure: leave it pending and report it.
3. The sender must currently be allowed to write that environment (owner,
   admin, or member with access per `/members`); otherwise ask before merging.
4. Still show every name (added or changed) with who set it, and merge only
   after the editor approves on an interactive terminal; warn on loader
   variables (PATH, LD_*, DYLD_*, NODE_OPTIONS, BASH_ENV, PYTHONPATH, ...).

Vectors: `deposit` in crypto-v2.json (member as sender; `wrong_sender_public_key`
and base mode must fail).

## 5. Access, rotation, revocation (enforced by core)

- A user *reaches* an environment if they are owner/admin of its workspace, or a
  member/viewer with access to it (`environment_ids`).
- **Create a version** `POST /v1/environments/{e}/keys`: version = current + 1;
  grants must cover **every user who reaches the environment and has a user
  key**, and nobody else. Needs write access (member+). Clears "rotation due".
- **Deliver** `POST /v1/environments/{e}/keys/{v}/grants`: any user holding a
  grant for version `v` may seal it to users who reach the environment and lack
  it. `GET /v1/workspaces/{w}/key-requests` lists what the caller can deliver.
- **Revoke**: when a user stops reaching an environment (removed, role or access
  changed), core deletes their grants for it and marks it *rotation due*. The
  next push must first create a new version. Old snapshots stay readable by
  remaining users through older grants; the removed user may have kept old keys
  (inherent to E2EE; prune + re-push removes old history if needed).

## 6. Key authenticity (clients)

Core can lie about public keys. Clients:
- pin each user's keys on first sight (TOFU) per workspace and warn on change;
- show a **fingerprint** `key_fingerprint(U)`: the first 16 bytes of
  `SHA-256("oqalis-user-key-v2/fingerprint\0" || U)` as lowercase hex in 8
  groups of 4 separated by spaces (`3f2a 9c01 …`), for out-of-band comparison;
- accept a grant only if the granter's key is pinned/verified; a granter who
  left is still accepted when pinned (their grants unlock older history).
- The member directory (`/members`, `/member-keys`) is readable by any token of
  the workspace with `metadata:read`, project-scoped ones included.

Before any of this, a user needs `PUT /v1/me/vault-envelope` then `PUT /v1/me/keys`;
an environment needs version 1 (`POST /v1/environments/{e}/keys`, a self-grant
plus grants to everyone who already reaches it) before the first push.

Errors: `environment_key_required`, `stale_environment_key` (old version or
rotation due), `grant_set_mismatch` (refresh `member-keys` and the reach set),
`vault_not_initialized`.

## 7. Vault links (v2)

Base-mode HPKE does not authenticate the approver, and the SAS binds the
requester's key only: a core playing the approver could hand a new device a
vault key of its choosing. The **new device must also ask** the user to confirm
that their other device showed the same code and that they approved there, and
should check that the received vault key opens the account's user keys.


As v1 with the vault key per user:
`info = JCS({"crypto_version":2, "link_id", "purpose":"oqalis-vault-link", "user_id", "vault_version"})`.
Commitment and SAS labels unchanged (`oqalis-vault-link-v1/...`).

## 8. Endpoints (summary)

| Method & path | Who |
|---|---|
| `GET/PUT /v1/me/vault-envelope` | user (PUT: session) |
| `GET/POST /v1/me/vault-unlockers`, `DELETE /v1/vault-unlockers/{id}` | session |
| `POST/GET /v1/me/vault-links`, `/v1/vault-links/{id}…` | user |
| `GET /v1/me/keys`, `PUT /v1/me/keys` (create/rotate user key) | user (PUT: session) |
| `GET /v1/workspaces/{w}/member-keys` | every member's key versions + fingerprints |
| `GET /v1/environments/{e}/keys` | current version, rotation due, caller's grants |
| `POST /v1/environments/{e}/keys` | new version with grants |
| `POST /v1/environments/{e}/keys/{v}/grants` | deliver grants |
| `GET /v1/workspaces/{w}/key-requests` | grants the caller could deliver |
| `GET/PUT /v1/environments/{e}/deposit-key` | read: reach (`?version=n` for an older key); put: session + write |

Removed: `/v1/workspaces/{w}/vault-envelope|vault-unlockers|vault-links|deposit-key`.
