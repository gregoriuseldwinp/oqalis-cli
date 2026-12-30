# Teams, roles and per-environment access — crypto v2 (proposal)

Status: superseded by crypto-v2.md (implemented). Replaces the workspace-level vault key
of crypto v1. Alpha: no production data, so v1 is dropped, not migrated.

## Goals

- Team workspaces with roles; the personal workspace becomes a team of one.
- A member can be limited to some environments (e.g. `staging` but not
  `production`), enforced **cryptographically**, not just by API checks: a member
  without access never receives that environment's key.
- Core still never holds a usable key. Losing every device is still recoverable
  only with the user's own recovery key.

## Key hierarchy

```
user recovery key (offline, OQR1-)      passkey PRF      device link
              \                             |              /
               └──────────► account key (per user, random 256-bit) ◄┘
                                   │ wraps
                                   ▼
                     user X25519 key pair (identity)
                                   ▲ HPKE-sealed grants
                                   │
                environment key (per environment, random 256-bit, versioned)
                                   │ AES-KW wraps
                                   ▼
                       snapshot DEK (per snapshot)
```

- **Account key (per user).** What v1 called the vault key moves from the
  workspace to the user. The recovery key, passkey unlockers and vault links
  (all already built) protect and transfer it unchanged, just per user.
- **User key pair (per user).** X25519. The public key is published; the private
  key is stored AES-KW-wrapped under the account key. Grants are sealed to it.
- **Environment key (per environment).** Random, versioned. It wraps every
  snapshot DEK of that environment (instead of the vault key). Deposit keys
  (write-only updates) become per environment too.
- **Grant.** An environment key sealed with HPKE to a member's public key,
  created by a member who already holds it. `info` binds workspace,
  environment, key version, grantee and grantor.

## Roles

| Role | Metadata | Members | Environments it can decrypt | Push | Admin |
|---|---|---|---|---|---|
| `owner` | all | manage all, transfer ownership | all (always granted) | yes | plan, delete workspace |
| `admin` | all | manage `member`/`viewer` | all (always granted) | yes | projects, environments, tokens, prune |
| `member` | all | — | the ones granted | granted ones | create projects/environments |
| `viewer` | all | — | the ones granted | no | — |

- Every environment key is granted to every owner and admin, so the workspace
  never becomes unreadable while one of them keeps their account key.
- Core enforces roles on the API; cryptography enforces who can decrypt. Both
  must agree; a grant is only accepted for a member whose role allows it.
- CLI tokens keep their scopes and project binding, and are further limited to
  the token owner's role and environment access.

## Flows

- **Create environment:** the creating client makes the environment key and
  seals grants to every owner/admin public key (and itself).
- **Invite:** owner/admin invites an email with a role and, for `member`/`viewer`,
  a list of environments. The invitee signs up or signs in, creates their user
  key pair if new, and accepts. A granting client (any owner/admin device online,
  or the inviter next time they open the dashboard/CLI) then seals the listed
  environment keys to the new public key. Until then the member sees metadata
  only. Optional key fingerprint check, like vault links.
- **Change access:** granting is sealing; revoking deletes the grant **and
  rotates the environment key**: a new version wraps future snapshots; old
  snapshots stay under the old version (the removed member may have kept it —
  documented, unavoidable without re-encrypting history, which `prune` plus a
  re-push of the head can do).
- **Remove member:** revoke all their grants (with rotation), delete membership,
  revoke their CLI tokens for the workspace.
- **Personal workspace:** one owner; same machinery.

## Protocol changes from v1

- `crypto_version` 2. Snapshot AAD adds `"env_key_version"`. `wrapped_dek` is
  under the environment key. Envelope fields otherwise unchanged.
- Vault envelope, passkey unlockers and vault links apply to the **account key**
  (per user instead of per workspace).
- New: user public keys, environment key versions, grants (HPKE), memberships,
  invitations with roles and environment lists.
- New shared vectors: v2 snapshot, grant seal/open, account-key wraps.

## Server work (core)

1. Schema: `workspace_members`, `workspace_invitations`, `user_keys`,
   `environment_keys` (versions), `environment_grants`; `plans.members_per_workspace`.
   Vault envelopes, unlockers and links move from workspace to user.
2. Authorization: replace every `owner_id = user` check with membership + role
   + environment grant checks; one policy module, tested as a matrix.
3. Endpoints: members, invitations, user keys, environment keys and grants.
4. Audit for every membership, role, grant and rotation event.
5. Tests: role matrix, cross-tenant isolation, revocation, rotation, quota.

Clients (CLI, dashboard) then move to v2. Independent review covers v2.
