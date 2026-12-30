//! Keys of crypto v2: the user's vault key and key pairs, the keys of an
//! environment and who they are shared with. Also the `keys` commands.
//!
//! The server relays public keys and sealed grants and can lie about both, so:
//! - the user's own key pairs are trusted only after the vault key unwraps them
//!   and the public key matches the private key;
//! - another member's public key is used only after a person confirmed its
//!   fingerprint on this device (or supplied it in a pins file); nothing is
//!   trusted on first sight, and without a terminal the command fails closed;
//! - a grant is accepted only if it opens as sealed by such a trusted key.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use oqalis_crypto::{
    EnvironmentKey, GrantContext, KeyPairError, Location, PublicKey, RecoveryKey, SigningKeyPair,
    SigningPublicKey, SnapshotContext, UserKeyPair, VaultKey, create_deposit_key, open_grant,
    seal_endorsement, seal_grant, seal_snapshot, unwrap_vault_key, verify_deposit_key,
    verify_key_binding,
};
use oqalis_protocol::{
    CRYPTO_VERSION, DepositEndorsement, DepositEndorsementWire, DepositKey, DepositKeyWire,
    EndorsementContext, EnvironmentKeyGrantWire, SnapshotEnvelopeWire, UserKey, UserKeyWire,
    VaultEnvelope, decode_b64url, encode_b64url, key_fingerprint, signing_key_fingerprint,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api::{ApiError, Member, MemberKey, SigningKeyJson};
use crate::commands::auth::sign_in;
use crate::commands::roster::{self, Verified};
use crate::error::CliError;
use crate::link::{self, Linked};
use crate::prompt;
use crate::store::{KeyVersions, PINS_ENV, Pins, RosterFloor, vault_key_key};
use crate::{Ctx, RECOVERY_KEY_ENV};

// ------------------------------------------------------------------ identity

/// The signed-in user with everything unlocked that belongs to them.
pub(super) struct Identity {
    pub me: Uuid,
    pub vault: VaultKey,
    /// Every version of the user's key pair, newest first. Never empty.
    pub user_keys: Vec<UserKeyPair>,
    /// Every version of the user's signing key, newest first. Empty for an
    /// account created before signing keys (`oqalis keys init` adds one).
    pub signing_keys: Vec<SigningKeyPair>,
}

impl Identity {
    /// The key pair new grants are sealed with and to.
    pub fn current_key(&self) -> &UserKeyPair {
        &self.user_keys[0]
    }

    fn key(&self, version: i32) -> Option<&UserKeyPair> {
        self.user_keys.iter().find(|k| k.version() == version)
    }
}

/// The account behind the credential in use.
pub(super) fn user_id(ctx: &Ctx, token: &str) -> Result<Uuid, CliError> {
    if ctx.env.token.is_none()
        && let Some(id) = ctx.config.user_id
    {
        return Ok(id);
    }
    Ok(ctx.api.me(token)?.id)
}

/// The user's vault key: unwrapped with `OQALIS_RECOVERY_KEY` when that is set
/// (CI and servers; nothing is stored), else from the OS keychain.
pub(super) fn vault_key(ctx: &Ctx, token: &str, me: Uuid) -> Result<VaultKey, CliError> {
    if let Some(text) = &ctx.env.recovery_key {
        let recovery = RecoveryKey::parse(text).map_err(|e| {
            CliError::msg(format!(
                "{RECOVERY_KEY_ENV} is not a recovery key ({})",
                e.code()
            ))
        })?;
        let wire = ctx
            .api
            .vault_envelope(token)?
            .ok_or_else(|| CliError::msg("this account has no vault yet"))?;
        let envelope = VaultEnvelope::try_from(wire)
            .map_err(|_| CliError::msg("the server returned a malformed vault envelope"))?;
        return unwrap_vault_key(&recovery, &envelope)
            .map_err(|_| CliError::msg(format!("{RECOVERY_KEY_ENV} does not unlock this vault")));
    }
    let stored = ctx
        .store
        .get(&vault_key_key(ctx.api.base(), me))?
        .ok_or_else(|| {
            CliError::msg(
                "no vault key on this device; run `oqalis vault recover` or `oqalis vault link`",
            )
        })?;
    let bytes: [u8; 32] = decode_b64url(&stored, "vault_key")
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            CliError::msg("the vault key in the keychain is damaged; run `oqalis vault recover`")
        })?;
    Ok(VaultKey::from_bytes(bytes))
}

/// Unwraps the account's key pairs. An empty list is returned as is.
pub(super) fn open_user_keys(
    vault: &VaultKey,
    wires: Vec<UserKeyWire>,
) -> Result<Vec<UserKeyPair>, CliError> {
    let mut keys = wires
        .into_iter()
        .map(|w| {
            let stored = UserKey::try_from(w)
                .map_err(|_| CliError::msg("the server returned a malformed user key"))?;
            UserKeyPair::open(vault, &stored).map_err(|e| match e {
                KeyPairError::Unwrap => CliError::msg(
                    "the vault key on this device does not open your account's key pair; \
                     run `oqalis vault recover`",
                ),
                KeyPairError::PublicKeyMismatch => CliError::msg(
                    "the server lists a public key for your account that does not belong to \
                     your private key; refusing to use it",
                ),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    keys.sort_by_key(|k| std::cmp::Reverse(k.version()));
    Ok(keys)
}

/// Unwraps the account's signing keys. An empty list is returned as is.
pub(super) fn open_signing_keys(
    vault: &VaultKey,
    wires: Vec<SigningKeyJson>,
) -> Result<Vec<SigningKeyPair>, CliError> {
    let malformed = || CliError::msg("the server returned a malformed signing key");
    let mut keys = wires
        .into_iter()
        .map(|w| {
            let public = decode_b64url(&w.public_key, "public_key").map_err(|_| malformed())?;
            let wrapped = decode_b64url(&w.wrapped_private_key, "wrapped_private_key")
                .map_err(|_| malformed())?;
            SigningKeyPair::open(vault, w.version, &public, &wrapped).map_err(|e| match e {
                KeyPairError::Unwrap => CliError::msg(
                    "the vault key on this device does not open your account's signing key; \
                     run `oqalis vault recover`",
                ),
                KeyPairError::PublicKeyMismatch => CliError::msg(
                    "the server lists a signing key for your account that does not belong to \
                     your private key; refusing to use it",
                ),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    keys.sort_by_key(|k| std::cmp::Reverse(k.version()));
    Ok(keys)
}

pub(super) fn identity(ctx: &Ctx, token: &str) -> Result<Identity, CliError> {
    let me = user_id(ctx, token)?;
    let vault = vault_key(ctx, token, me)?;
    let user_keys = open_user_keys(&vault, ctx.api.user_keys(token)?)?;
    if user_keys.is_empty() {
        return Err(CliError::msg(
            "your account has no key pair yet; run `oqalis keys init`",
        ));
    }
    let signing_keys = open_signing_keys(&vault, ctx.api.signing_keys(token)?)?;
    Ok(Identity {
        me,
        vault,
        user_keys,
        signing_keys,
    })
}

/// Creates the account's first keys: the signing key (the identity other
/// members confirm once), then the key pair, bound to that identity. Needs an
/// interactive session: whoever sets a user's public key receives the keys
/// granted to them afterwards.
pub(super) fn create_user_key(
    ctx: &Ctx,
    session: &str,
    me: Uuid,
    vault: &VaultKey,
) -> Result<(), CliError> {
    let signing = match open_signing_keys(vault, ctx.api.signing_keys(session)?)?
        .into_iter()
        .next()
    {
        Some(existing) => Some(existing),
        None => create_signing_key(ctx, session, vault, 1)?,
    };
    let (pair, key) = UserKeyPair::create(vault, 1).map_err(|e| CliError::msg(e.to_string()))?;
    let binding = signing
        .as_ref()
        .map(|s| (s.version(), encode_b64url(&s.bind_user_key(me, &pair))));
    match ctx.api.put_user_key(
        session,
        None,
        &UserKeyWire::from(&key),
        binding.as_ref().map(|(v, sig)| (*v, sig.as_str())),
    ) {
        Ok(()) => {
            eprintln!("Created your key pair. Fingerprint: {}", pair.fingerprint());
            Ok(())
        }
        Err(e) if matches!(e.code(), Some("stale_revision" | "already_exists")) => Err(
            CliError::msg("your account got a key pair meanwhile; run the command again"),
        ),
        Err(e) => Err(e.into()),
    }
}

/// Creates version `version` of the account's signing key. `None` from a core
/// that predates signing keys, where nothing depends on one. Needs an
/// interactive session, like the key pair.
pub(super) fn create_signing_key(
    ctx: &Ctx,
    session: &str,
    vault: &VaultKey,
    version: i32,
) -> Result<Option<SigningKeyPair>, CliError> {
    let (pair, wrapped) =
        SigningKeyPair::create(vault, version).map_err(|e| CliError::msg(e.to_string()))?;
    match ctx.api.put_signing_key(
        session,
        version,
        &encode_b64url(pair.public_key()),
        &encode_b64url(&wrapped),
    ) {
        Ok(()) => {
            eprintln!(
                "Created your signing key. Identity fingerprint: {}",
                pair.fingerprint()
            );
            Ok(Some(pair))
        }
        Err(e) if e.status() == Some(404) => Ok(None),
        Err(e) if matches!(e.code(), Some("stale_revision" | "already_exists")) => Err(
            CliError::msg("your account got a signing key meanwhile; run the command again"),
        ),
        Err(e) => Err(e.into()),
    }
}

// ------------------------------------------------------------------ trust

fn is_hidden(e: &ApiError) -> bool {
    matches!(e.status(), Some(403 | 404))
}

/// Members and their public keys as the server lists them. `None` for a token
/// limited to one project, which the server does not show workspace members.
struct Directory {
    members: Vec<Member>,
    keys: Vec<MemberKey>,
    signing_keys: Vec<MemberKey>,
}

impl Directory {
    fn fetch(ctx: &Ctx, token: &str, workspace_id: Uuid) -> Result<Option<Self>, CliError> {
        let listed = match ctx.api.member_keys(token, workspace_id) {
            Ok(k) => k,
            Err(e) if is_hidden(&e) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let members = match ctx.api.members(token, workspace_id) {
            Ok(m) => m,
            Err(e) if is_hidden(&e) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(Some(Self {
            members,
            keys: listed.keys,
            signing_keys: listed.signing_keys,
        }))
    }

    fn label(&self, user: Uuid) -> String {
        self.members
            .iter()
            .find(|m| m.user_id == user)
            .map_or_else(|| user.to_string(), |m| m.email.clone())
    }

    fn current_version(&self, user: Uuid) -> Option<i32> {
        self.keys
            .iter()
            .filter(|k| k.user_id == user)
            .map(|k| k.version)
            .max()
    }
}

fn decode_public(encoded: &str) -> Option<PublicKey> {
    decode_b64url(encoded, "public_key").ok()?.try_into().ok()
}

/// Decides which public keys of other members this device accepts.
pub(super) struct Trust<'a> {
    ctx: &'a Ctx,
    token: &'a str,
    workspace_id: Uuid,
    pins: Pins,
    /// Fetched on first need; the inner `None` means the token may not see it.
    directory: Option<Option<Directory>>,
    /// Verified on first need; the inner `None` means nobody signed one yet.
    roster: Option<Option<Verified>>,
}

impl<'a> Trust<'a> {
    pub fn new(ctx: &'a Ctx, token: &'a str, workspace_id: Uuid) -> Result<Self, CliError> {
        Ok(Self {
            ctx,
            token,
            workspace_id,
            pins: Pins::load()?,
            directory: None,
            roster: None,
        })
    }

    /// The members as the server lists them; `None` when this token cannot
    /// see them.
    pub fn members(&mut self) -> Result<Option<Vec<Member>>, CliError> {
        Ok(self.directory()?.map(|d| d.members.clone()))
    }

    /// The workspace's signed membership, verified on this device; `None`
    /// when nobody signed one yet.
    pub fn roster(&mut self, me: &Identity) -> Result<Option<&Verified>, CliError> {
        if self.roster.is_none() {
            let (ctx, token, workspace_id) = (self.ctx, self.token, self.workspace_id);
            let loaded = roster::load(ctx, token, me, self, workspace_id)?;
            self.roster = Some(loaded);
        }
        Ok(self.roster.as_ref().and_then(Option::as_ref))
    }

    pub fn roster_floor(&self) -> Option<&RosterFloor> {
        self.pins.roster_floor(self.workspace_id)
    }

    /// Remembers the last verified statement. A pins file from `OQALIS_PINS`
    /// is never written, so a runner keeps the floor it was given.
    pub fn set_roster_floor(&mut self, seq: i64, hash: &str) -> Result<(), CliError> {
        if self.pins.is_read_only()
            || self
                .roster_floor()
                .is_some_and(|f| f.seq == seq && f.hash == hash)
        {
            return Ok(());
        }
        self.pins.set_roster_floor(self.workspace_id, seq, hash);
        // A read-only config directory must not stop a command that only
        // reads; it loses this memory, as with the key version.
        if let Err(e) = self.pins.save() {
            eprintln!(
                "warning: could not remember the verified membership ({e}); \
                 a membership cut short later would not be noticed on this device"
            );
        }
        Ok(())
    }

    /// The signing key (identity) of `user` at `version`, if this device may
    /// rely on it: this account's own, or one a person confirmed here.
    pub fn signing_key(
        &mut self,
        me: &Identity,
        user: Uuid,
        version: i32,
    ) -> Result<SigningPublicKey, CliError> {
        self.signing_key_or(me, user, version, None)
    }

    /// As [`Self::signing_key`]. `recorded` is the key the server kept with a
    /// roster statement, for a signer who is no longer listed; like any key
    /// from the server it counts only once a person confirmed it here.
    pub fn signing_key_or(
        &mut self,
        me: &Identity,
        user: Uuid,
        version: i32,
        recorded: Option<&str>,
    ) -> Result<SigningPublicKey, CliError> {
        if user == me.me {
            return me
                .signing_keys
                .iter()
                .find(|k| k.version() == version)
                .map(|k| *k.public_key())
                .ok_or_else(|| {
                    CliError::msg(format!("your account has no signing key version {version}"))
                });
        }
        let decode = |encoded: &str| -> Option<SigningPublicKey> {
            decode_b64url(encoded, "public_key").ok()?.try_into().ok()
        };
        if let Some(pinned) = self.pins.identity(self.workspace_id, user, version) {
            return decode(pinned)
                .ok_or_else(|| CliError::msg("the pinned keys file is damaged (pins.json)"));
        }
        let workspace_id = self.workspace_id;
        let known = self.pins.knows_identity(workspace_id, user);
        let trusted_key_pair = self.pins.knows(workspace_id, user);
        let Some(directory) = self.directory()? else {
            return Err(CliError::msg(
                "this token cannot read the workspace's member keys, so the signed membership cannot be verified",
            ));
        };
        let label = directory.label(user);
        let Some(public) = directory
            .signing_keys
            .iter()
            .find(|k| k.user_id == user && k.version == version)
            .and_then(|k| decode(&k.public_key))
            .or_else(|| recorded.and_then(decode))
        else {
            return Err(CliError::msg(format!(
                "{label} has no signing key version {version} in this workspace (they may have left); \
                 what they signed cannot be verified"
            )));
        };
        eprintln!(
            "{label}: identity version {version}, fingerprint {} ({})",
            signing_key_fingerprint(&public),
            if known {
                "a NEW identity for a member this device already trusted"
            } else if trusted_key_pair {
                "the identity of a member whose key pair this device already trusts"
            } else {
                "not seen on this device before"
            }
        );
        eprintln!(
            "Whoever holds this identity decides, in the name of {label}, who belongs to the workspace. \
             Compare the fingerprint with `oqalis keys` on their device."
        );
        if self.pins.is_read_only() || !prompt::confirm("Trust this identity?")? {
            return Err(CliError::msg(format!(
                "the identity of {label} is not trusted on this device; check its fingerprint, then run \
                 `oqalis keys trust {label}` in a terminal (for CI, add it to the file named by {PINS_ENV})"
            )));
        }
        self.pins
            .pin_identity(workspace_id, user, version, &encode_b64url(&public));
        self.pins.save()?;
        Ok(public)
    }

    fn directory(&mut self) -> Result<Option<&Directory>, CliError> {
        if self.directory.is_none() {
            self.directory = Some(Directory::fetch(self.ctx, self.token, self.workspace_id)?);
        }
        Ok(self.directory.as_ref().and_then(Option::as_ref))
    }

    /// Whether `user` may currently write to `environment_id`, by the member
    /// list; `None` when this token cannot see it.
    pub fn can_write(&mut self, user: Uuid, environment_id: Uuid) -> Option<bool> {
        let directory = self.directory().ok()??;
        Some(directory.members.iter().any(|m| {
            m.user_id == user
                && match m.role.as_str() {
                    "owner" | "admin" => true,
                    "member" => m.environment_ids.contains(&environment_id),
                    _ => false,
                }
        }))
    }

    pub fn label(&mut self, user: Uuid) -> String {
        match self.directory() {
            Ok(Some(d)) => d.label(user),
            _ => user.to_string(),
        }
    }

    /// The public key of `user` at `version`, if this device may rely on it.
    pub fn public_key(
        &mut self,
        me: &Identity,
        user: Uuid,
        version: i32,
    ) -> Result<PublicKey, CliError> {
        if user == me.me {
            return me.key(version).map(|k| *k.public_key()).ok_or_else(|| {
                CliError::msg(format!("your account has no key pair version {version}"))
            });
        }
        // A pinned key stays valid even when its owner has left since.
        if let Some(pinned) = self.pins.get(self.workspace_id, user, version) {
            return decode_public(pinned)
                .ok_or_else(|| CliError::msg("the pinned keys file is damaged (pins.json)"));
        }
        let workspace_id = self.workspace_id;
        let known = self.pins.knows(workspace_id, user);
        let Some(directory) = self.directory()? else {
            return Err(CliError::msg(
                "this token cannot read the workspace's member keys (it is limited to one project), \
                 so a key of another member cannot be verified",
            ));
        };
        let label = directory.label(user);
        let listed = directory
            .keys
            .iter()
            .find(|k| k.user_id == user && k.version == version);
        let Some(public) = listed.and_then(|k| decode_public(&k.public_key)) else {
            return Err(CliError::msg(format!(
                "{label} has no key version {version} in this workspace (they may have left); \
                 a key granted with it cannot be verified"
            )));
        };
        // A key bound to its owner's identity needs no question of its own:
        // the identity was confirmed by a person (or is, right now), and it
        // signed this key. That is how a member's new key version is accepted.
        let binding = listed.and_then(|k| {
            Some((
                k.binding_signing_key_version?,
                decode_b64url(k.binding_signature.as_deref()?, "binding_signature").ok()?,
            ))
        });
        // An identity that was replaced may be in other hands: only the
        // newest one this device confirmed, or a later one, may bind a key.
        let newest_identity = self.pins.highest_identity(workspace_id, user);
        if binding.is_none() && newest_identity.is_some() {
            return Err(CliError::msg(format!(
                "the server lists key version {version} for {label} without a signature of their identity, \
                 which this device already confirmed; refusing to use it. \
                 If {label} created it before signing keys, they run `oqalis keys init` once"
            )));
        }
        if let Some((signing_key_version, signature)) = binding {
            if newest_identity.is_some_and(|newest| signing_key_version < newest) {
                return Err(CliError::msg(format!(
                    "key version {version} of {label} is signed by their identity version {signing_key_version}, \
                     which they replaced since; refusing to use it"
                )));
            }
            let identity = self.signing_key(me, user, signing_key_version)?;
            verify_key_binding(
                &identity,
                signing_key_version,
                user,
                version,
                &public,
                &signature,
            )
            .map_err(|_| {
                CliError::msg(format!(
                    "the server lists key version {version} for {label} with a binding their identity did not sign; \
                     refusing to use it"
                ))
            })?;
            self.pins
                .pin(workspace_id, user, version, &encode_b64url(&public));
            self.pins.save()?;
            return Ok(public);
        }
        // The server supplied this key and cannot be told apart from the
        // member here. A person decides, once, and nothing is assumed without one.
        let fingerprint = key_fingerprint(&public);
        eprintln!(
            "{label}: key version {version}, fingerprint {fingerprint} ({})",
            if known {
                "a NEW key for a member this device already trusted"
            } else {
                "not seen on this device before"
            }
        );
        eprintln!(
            "Whoever holds this key can read what is shared with {label} and can hand you keys in their name. \
             Compare the fingerprint with `oqalis keys` on their device."
        );
        if self.pins.is_read_only() || !prompt::confirm("Trust this key?")? {
            return Err(CliError::msg(format!(
                "the key of {label} is not trusted on this device; check its fingerprint, then run \
                 `oqalis keys trust {label}` in a terminal (for CI, add it to the file named by {PINS_ENV})"
            )));
        }
        self.pins
            .pin(workspace_id, user, version, &encode_b64url(&public));
        self.pins.save()?;
        Ok(public)
    }

    /// The key of `user` to seal something to. As [`Self::public_key`], and
    /// never a version below the newest one this device confirmed for them: a
    /// key they replaced may be in other hands.
    pub fn sealing_key(
        &mut self,
        me: &Identity,
        user: Uuid,
        version: i32,
    ) -> Result<PublicKey, CliError> {
        if user != me.me
            && let Some(pinned) = self.pins.highest(self.workspace_id, user)
            && version < pinned
        {
            let label = self.label(user);
            return Err(CliError::msg(format!(
                "the server asks for key version {version} of {label}, but this device already \
                 confirmed their version {pinned}; refusing to seal a key to the older one"
            )));
        }
        self.public_key(me, user, version)
    }

    /// Everyone who must hold a new key version of `environment_id`: the
    /// members who reach it and have a key pair, each at their current version.
    /// `None` when this token cannot see the members.
    fn holders(
        &mut self,
        me: &Identity,
        environment_id: Uuid,
    ) -> Result<Option<Vec<Holder>>, CliError> {
        let Some(directory) = self.directory()? else {
            return Ok(None);
        };
        let reaching: Vec<(Uuid, String, i32)> = directory
            .members
            .iter()
            .filter(|m| {
                matches!(m.role.as_str(), "owner" | "admin")
                    || m.environment_ids.contains(&environment_id)
            })
            .filter_map(|m| {
                Some((
                    m.user_id,
                    m.email.clone(),
                    directory.current_version(m.user_id)?,
                ))
            })
            .collect();
        // With a signed membership, the server's list alone gives nobody a
        // key: it has to say the same as what the owners signed.
        let listed: BTreeMap<Uuid, String> = directory
            .members
            .iter()
            .filter(|m| {
                matches!(m.role.as_str(), "owner" | "admin")
                    || m.environment_ids.contains(&environment_id)
            })
            .map(|m| (m.user_id, m.email.clone()))
            .collect();
        if let Some(verified) = self.roster(me)? {
            let signed: BTreeSet<Uuid> =
                verified.roster.reach(environment_id).into_iter().collect();
            let unsigned: Vec<String> = listed
                .iter()
                .filter(|(user, _)| !signed.contains(user))
                .map(|(_, email)| format!("{email} (not signed in)"))
                .collect();
            // Someone the server dropped whose removal nobody signed yet gets
            // no key: sealing to fewer people than were signed in is safe.
            let dropped: Vec<&str> = signed
                .iter()
                .filter(|user| !listed.contains_key(user))
                .map(|user| verified.label(*user).unwrap_or("a former member"))
                .collect();
            if !dropped.is_empty() {
                eprintln!(
                    "note: the server no longer lists {}; they get no key. An owner or admin should \
                     sign the removal with `oqalis roster sign`.",
                    dropped.join(", ")
                );
            }
            if !unsigned.is_empty() {
                return Err(CliError::msg(format!(
                    "the server's member list for this environment differs from the signed membership: {}. \
                     An owner or admin has to run `oqalis roster sign` before a new key can be shared",
                    unsigned.join(", ")
                )));
            }
        }
        let mut out = Vec::with_capacity(reaching.len());
        for (user_id, label, key_version) in reaching {
            // The server's list may lag behind a key this device just created.
            let key_version = if user_id == me.me {
                me.current_key().version()
            } else {
                key_version
            };
            out.push(Holder {
                user_id,
                label,
                key_version,
                public_key: self.sealing_key(me, user_id, key_version)?,
            });
        }
        Ok(Some(out))
    }
}

struct Holder {
    user_id: Uuid,
    label: String,
    key_version: i32,
    public_key: PublicKey,
}

/// Vouches for `deposit`'s public key to each holder with this user's key
/// pair, so a member who can only set values knows which key to seal to
/// without taking the server's word for it.
fn endorse(
    me: &Identity,
    workspace_id: Uuid,
    environment_id: Uuid,
    deposit: &DepositKey,
    holders: &[Holder],
) -> Result<Vec<DepositEndorsementWire>, CliError> {
    let public: PublicKey = deposit
        .public_key
        .as_slice()
        .try_into()
        .map_err(|_| CliError::msg("the deposit key is malformed"))?;
    let endorser = me.current_key();
    holders
        .iter()
        .map(|h| {
            let context = EndorsementContext {
                crypto_version: CRYPTO_VERSION,
                workspace_id,
                environment_id,
                deposit_key_version: deposit.version,
                endorser_id: me.me,
                endorser_key_version: endorser.version(),
                recipient_id: h.user_id,
                recipient_key_version: h.key_version,
            };
            let (enc, sealed_public_key) =
                seal_endorsement(&public, endorser, &h.public_key, &context)
                    .map_err(|e| CliError::msg(e.to_string()))?;
            Ok(DepositEndorsementWire::from(&DepositEndorsement {
                recipient_id: h.user_id,
                recipient_key_version: h.key_version,
                endorser_id: me.me,
                endorser_key_version: endorser.version(),
                enc: enc.to_vec(),
                sealed_public_key,
            }))
        })
        .collect()
}

/// Endorsements of `deposit` for everyone who reaches the environment, this
/// user included. `None` when this token cannot see the members.
pub(super) fn endorse_all(
    ctx: &Ctx,
    token: &str,
    me: &Identity,
    workspace_id: Uuid,
    environment_id: Uuid,
    deposit: &DepositKey,
) -> Result<Option<Vec<DepositEndorsementWire>>, CliError> {
    let mut trust = Trust::new(ctx, token, workspace_id)?;
    let Some(mut holders) = trust.holders(me, environment_id)? else {
        return Ok(None);
    };
    include_self(me, &mut holders);
    endorse(me, workspace_id, environment_id, deposit, &holders).map(Some)
}

/// The server's list may not show this user yet; they hold what they create.
fn include_self(me: &Identity, holders: &mut Vec<Holder>) {
    if !holders.iter().any(|h| h.user_id == me.me) {
        let own = me.current_key();
        holders.push(Holder {
            user_id: me.me,
            label: "you".to_owned(),
            key_version: own.version(),
            public_key: *own.public_key(),
        });
    }
}

// ------------------------------------------------------------------ environment keys

/// The key versions of one environment that this user holds.
pub(super) struct EnvKeys {
    workspace_id: Uuid,
    environment_id: Uuid,
    /// The current version on the server; 0 until the first one exists.
    pub key_version: i32,
    pub rotation_due: bool,
    /// The server says the head is sealed under the current key version.
    pub head_resealed: bool,
    keys: BTreeMap<i32, EnvironmentKey>,
    /// Versions with a grant that could not be accepted, and why.
    refused: BTreeMap<i32, String>,
}

impl EnvKeys {
    pub fn fetch(
        ctx: &Ctx,
        token: &str,
        me: &Identity,
        workspace_id: Uuid,
        environment_id: Uuid,
    ) -> Result<Self, CliError> {
        let state = ctx.api.environment_keys(token, environment_id)?;
        let mut trust = Trust::new(ctx, token, workspace_id)?;
        let mut keys = BTreeMap::new();
        let mut refused = BTreeMap::new();
        // With a signed membership, a grant counts only from someone the
        // owners gave this environment at some point; `None` without one.
        let outsiders: Option<BTreeSet<Uuid>> = match trust.roster(me)? {
            Some(verified) => Some(
                state
                    .grants
                    .iter()
                    .map(|g| g.granter_id)
                    // Someone the chain never mentions left before it was
                    // first signed; a key from them stands on the key a
                    // person confirmed here, as before the membership was
                    // signed, until the next rotation replaces it.
                    .filter(|granter| {
                        *granter != me.me
                            && verified.ever_member(*granter)
                            && !verified.ever_reached(*granter, environment_id)
                    })
                    .collect(),
            ),
            None => None,
        };
        for g in state.grants {
            let opened = (|| {
                if outsiders
                    .as_ref()
                    .is_some_and(|o| o.contains(&g.granter_id))
                {
                    return Err(format!(
                        "it comes from {}, whom the signed membership never gave this environment",
                        trust.label(g.granter_id)
                    ));
                }
                let pair = me.key(g.user_key_version).ok_or_else(|| {
                    format!(
                        "it was sealed to your key version {}, which is gone",
                        g.user_key_version
                    )
                })?;
                let granter = trust
                    .public_key(me, g.granter_id, g.granter_key_version)
                    .map_err(|e| e.to_string())?;
                let grant_ctx = GrantContext {
                    workspace_id,
                    environment_id,
                    key_version: g.key_version,
                    grantee_id: me.me,
                    grantee_key_version: g.user_key_version,
                    granter_id: g.granter_id,
                    granter_key_version: g.granter_key_version,
                };
                let enc = decode_b64url(&g.enc, "enc").map_err(|e| e.to_string())?;
                let sealed =
                    decode_b64url(&g.sealed_key, "sealed_key").map_err(|e| e.to_string())?;
                open_grant(pair, &granter, &grant_ctx, &enc, &sealed).map_err(|e| {
                    format!(
                        "the grant from {} failed verification ({})",
                        trust.label(g.granter_id),
                        e.code()
                    )
                })
            })();
            match opened {
                Ok(key) => {
                    keys.insert(g.key_version, key);
                }
                Err(reason) => {
                    refused.insert(g.key_version, reason);
                }
            }
        }
        // The server may not move an environment back to an older key: one
        // that a removed member may still hold.
        let mut seen = KeyVersions::load()?;
        let floor = seen.get(environment_id);
        if state.key_version < floor {
            return Err(CliError::msg(format!(
                "the server reports key version {} for this environment, but this device already saw version {floor}; \
                 refusing to use an older key",
                state.key_version
            )));
        }
        // Only a version this user verifiably holds raises the floor.
        if state.key_version > floor && keys.contains_key(&state.key_version) {
            seen.set(environment_id, state.key_version);
            // A read-only config directory (a container running `oqalis run`)
            // must not stop the command; it only loses this memory.
            if let Err(e) = seen.save() {
                eprintln!(
                    "warning: could not remember this environment's key version ({e}); \
                     an older key would not be noticed on this device"
                );
            }
        }
        Ok(Self {
            workspace_id,
            environment_id,
            key_version: state.key_version,
            rotation_due: state.rotation_due,
            head_resealed: state.head_resealed.unwrap_or(false),
            keys,
            refused,
        })
    }

    /// The key of `version`, to open something sealed under it.
    pub fn get(&self, version: i32) -> Result<&EnvironmentKey, CliError> {
        self.keys
            .get(&version)
            .ok_or_else(|| match self.refused.get(&version) {
                Some(reason) => CliError::msg(format!(
                    "key version {version} of this environment cannot be used: {reason}"
                )),
                None => CliError::msg(format!(
                    "you have not been given key version {version} of this environment yet; \
                     ask a teammate who has it to run `oqalis keys deliver`"
                )),
            })
    }

    /// The current key, if this user holds it.
    pub fn current(&self) -> Result<&EnvironmentKey, CliError> {
        if self.key_version == 0 {
            return Err(CliError::msg(
                "this environment has no key yet; the first `oqalis push` creates it",
            ));
        }
        self.get(self.key_version)
    }

    /// Whether the next write needs a new key version first: the environment
    /// has none, or someone who held the current one lost access.
    pub fn needs_new_version(&self) -> bool {
        self.key_version == 0 || self.rotation_due
    }

    /// Creates the next key version for everyone who reaches the environment.
    /// With `reseal`, the head is sealed again under the new key and sent in
    /// the same request, so the server never holds a head that a replaced key
    /// still opens as the newest one. Returns where the head is afterwards.
    pub fn create_version(
        &mut self,
        ctx: &Ctx,
        token: &str,
        me: &Identity,
        name: &str,
        reseal: Option<&Reseal>,
    ) -> Result<Option<Resealed>, CliError> {
        let version = self
            .key_version
            .checked_add(1)
            .ok_or_else(|| CliError::msg("the server reports an impossible key version"))?;
        let key = EnvironmentKey::generate(version).map_err(|e| CliError::msg(e.to_string()))?;
        let resealed_id = Uuid::new_v4();
        let granter = me.current_key();
        let previous_deposit = match self.key_version {
            0 => None,
            _ => ctx
                .api
                .deposit_key(token, self.environment_id, None)?
                .map(|wire| {
                    DepositKey::try_from(wire)
                        .map_err(|_| CliError::msg("the server returned a malformed deposit key"))
                })
                .transpose()?,
        };
        // The member list can change under us; one retry with a fresh list.
        for attempt in 0..2 {
            let mut trust = Trust::new(ctx, token, self.workspace_id)?;
            let listed = trust.holders(me, self.environment_id)?;
            let sees_members = listed.is_some();
            let mut holders = listed.unwrap_or_default();
            include_self(me, &mut holders);
            // The deposit key's private half is wrapped under the key being
            // replaced, which someone who lost access may hold: a new deposit
            // key goes out with the new environment key, endorsed to the
            // same people. Updates sealed to the old one stay openable.
            let deposit = previous_deposit
                .as_ref()
                .map(|old| {
                    let next = old.version.checked_add(1).ok_or_else(|| {
                        CliError::msg("the server reports an impossible deposit key version")
                    })?;
                    let fresh =
                        create_deposit_key(&key, next).map_err(|e| CliError::msg(e.to_string()))?;
                    let endorsements =
                        endorse(me, self.workspace_id, self.environment_id, &fresh, &holders)?;
                    Ok::<_, CliError>((DepositKeyWire::from(&fresh), endorsements))
                })
                .transpose()?;
            let grants = holders
                .iter()
                .map(|h| {
                    let grant_ctx = GrantContext {
                        workspace_id: self.workspace_id,
                        environment_id: self.environment_id,
                        key_version: version,
                        grantee_id: h.user_id,
                        grantee_key_version: h.key_version,
                        granter_id: me.me,
                        granter_key_version: granter.version(),
                    };
                    seal_grant(&key, granter, &h.public_key, &grant_ctx)
                        .map(|g| EnvironmentKeyGrantWire::from(&g))
                        .map_err(|e| CliError::msg(e.to_string()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let envelope = reseal
                .map(|r| {
                    seal_snapshot(
                        &key,
                        &SnapshotContext {
                            workspace_id: r.location.workspace_id,
                            project_id: r.location.project_id,
                            environment_id: r.location.environment_id,
                            snapshot_id: resealed_id,
                            parent_id: Some(r.parent),
                        },
                        &r.plaintext,
                    )
                    .map(|e| SnapshotEnvelopeWire::from(&e))
                    .map_err(|e| CliError::msg(e.to_string()))
                })
                .transpose()?;
            match ctx.api.create_environment_key(
                token,
                self.environment_id,
                version,
                &grants,
                reseal
                    .zip(envelope.as_ref())
                    .map(|(r, e)| (r.expected_revision, e)),
                deposit.as_ref().map(|(k, e)| (k, e.as_slice())),
            ) {
                Ok(created) => {
                    // The head moved with the key only if the server says so
                    // with the snapshot this device sealed.
                    let resealed = match (reseal, created.snapshot_id, created.revision) {
                        (None, _, _) => None,
                        (Some(r), Some(id), Some(revision))
                            if id == resealed_id && revision == r.expected_revision + 1 =>
                        {
                            Some(Resealed {
                                snapshot_id: id,
                                revision,
                            })
                        }
                        (Some(_), None, None) => None,
                        (Some(_), _, _) => {
                            return Err(CliError::msg(
                                "the server answered the new key with another snapshot than the one sent; \
                                 run `oqalis pull` and check the history",
                            ));
                        }
                    };
                    let who: Vec<&str> = holders
                        .iter()
                        .filter(|h| h.user_id != me.me)
                        .map(|h| h.label.as_str())
                        .collect();
                    eprintln!(
                        "{} key version {version} of {name}{}.",
                        if version == 1 {
                            "Created"
                        } else {
                            "Rotated to"
                        },
                        if who.is_empty() {
                            String::new()
                        } else {
                            format!(", shared with {}", who.join(", "))
                        }
                    );
                    self.keys.insert(version, key);
                    self.key_version = version;
                    self.rotation_due = false;
                    let mut seen = KeyVersions::load()?;
                    seen.set(self.environment_id, version);
                    seen.save()?;
                    return Ok(resealed);
                }
                Err(e) if e.code() == Some("deposit_endorsement_set_mismatch") && attempt == 0 => {}
                Err(e) if matches!(e.code(), Some("unexpected_parent")) => {
                    return Err(CliError::msg(
                        "someone pushed to this environment meanwhile; run `oqalis pull`, then try again",
                    ));
                }
                Err(e) if e.code() == Some("grant_set_mismatch") && !sees_members => {
                    return Err(CliError::msg(
                        "this environment needs a new key shared with every member who can use it, \
                         but this token cannot list the members (it is limited to one project). \
                         Push once from a device signed in with `oqalis login`.",
                    ));
                }
                Err(e) if e.code() == Some("grant_set_mismatch") && attempt == 0 => {}
                Err(e) if e.code() == Some("stale_revision") => {
                    return Err(CliError::msg(
                        "someone else created this environment's key meanwhile; run the command again",
                    ));
                }
                Err(e) if e.code() == Some("forbidden") => {
                    return Err(CliError::msg(
                        "this environment needs a new key before the next push, and this role or token may not create one; \
                         ask an owner, admin or member with write access to push first",
                    ));
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(CliError::msg(
            "the member list keeps changing while creating the environment key; try again",
        ))
    }
}

/// The head to seal again under a new key version.
pub(super) struct Reseal {
    pub location: Location,
    pub expected_revision: i64,
    pub parent: Uuid,
    pub plaintext: Zeroizing<Vec<u8>>,
}

/// Where the head is after a rotation that re-sealed it.
pub(super) struct Resealed {
    pub snapshot_id: Uuid,
    pub revision: i64,
}

/// Everything a command needs to read and write one linked environment.
pub(super) struct Access {
    pub me: Identity,
    pub keys: EnvKeys,
}

pub(super) fn unlock(ctx: &Ctx, token: &str, linked: &Linked) -> Result<Access, CliError> {
    let me = identity(ctx, token)?;
    let keys = EnvKeys::fetch(
        ctx,
        token,
        &me,
        linked.link.workspace_id,
        linked.link.environment_id,
    )?;
    Ok(Access { me, keys })
}

impl Access {
    /// Fetches the environment's keys again after the server said ours are stale.
    pub fn refresh(&mut self, ctx: &Ctx, token: &str) -> Result<(), CliError> {
        self.keys = EnvKeys::fetch(
            ctx,
            token,
            &self.me,
            self.keys.workspace_id,
            self.keys.environment_id,
        )?;
        Ok(())
    }
}

/// Says so when members wait for a key this user could give them. Best effort.
pub(super) fn notice_waiting(ctx: &Ctx, token: &str, workspace_id: Uuid) {
    if let Ok(requests) = ctx.api.key_requests(token, workspace_id)
        && !requests.is_empty()
    {
        let mut users: Vec<Uuid> = requests.iter().map(|r| r.user_id).collect();
        users.sort();
        users.dedup();
        eprintln!(
            "note: {} waiting for an environment key you hold; run `oqalis keys deliver`.",
            if users.len() == 1 {
                "1 member is".to_owned()
            } else {
                format!("{} members are", users.len())
            }
        );
    }
}

// ------------------------------------------------------------------ commands

/// The workspace of the linked directory, else the one this device signed in to.
pub(super) fn workspace(ctx: &Ctx) -> Result<Uuid, CliError> {
    let cwd = std::env::current_dir()?;
    match link::find(&cwd).map_err(|e| CliError::msg(e.to_string()))? {
        Some(linked) => Ok(linked.link.workspace_id),
        None => ctx.workspace(),
    }
}

pub fn init(ctx: &Ctx, email: Option<String>) -> Result<(), CliError> {
    let token = ctx.token()?;
    let me = user_id(ctx, &token)?;
    let vault = vault_key(ctx, &token, me)?;
    let listed = ctx.api.user_keys_with_bindings(&token)?;
    let unbound: Vec<i32> = listed
        .iter()
        .filter(|k| k.binding_signature.is_none())
        .map(|k| k.key.version)
        .collect();
    let existing = open_user_keys(&vault, listed.into_iter().map(|k| k.key).collect())?;
    let signing = open_signing_keys(&vault, ctx.api.signing_keys(&token)?)?;
    if let Some(key) = existing.first() {
        eprintln!(
            "Your account already has a key pair (version {}), fingerprint: {}",
            key.version(),
            key.fingerprint()
        );
        if let Some(s) = signing.first()
            && unbound.is_empty()
        {
            eprintln!(
                "and a signing key (version {}), identity fingerprint: {}",
                s.version(),
                s.fingerprint()
            );
            return Ok(());
        }
    }
    let email = match email.or_else(|| ctx.config.email.clone()) {
        Some(e) => e,
        None => prompt::line("Email: ")?,
    };
    eprintln!("Creating your keys needs a fresh sign-in.");
    let session = sign_in(ctx, &email)?;
    if existing.is_empty() {
        // Creates the signing key too, and binds the new pair to it.
        return create_user_key(ctx, session.token(), me, &vault);
    }
    // An account from before signing keys: add the identity, then bind the
    // key pairs it already has to it.
    let signing = match signing.into_iter().next() {
        Some(s) => s,
        None => match create_signing_key(ctx, session.token(), &vault, 1)? {
            Some(s) => s,
            None => return Ok(()),
        },
    };
    for pair in existing.iter().filter(|p| unbound.contains(&p.version())) {
        let signature = encode_b64url(&signing.bind_user_key(me, pair));
        match ctx.api.put_key_binding(
            session.token(),
            pair.version(),
            signing.version(),
            &signature,
        ) {
            Ok(()) => eprintln!(
                "Bound key pair version {} to your identity.",
                pair.version()
            ),
            // A core without bindings, or bound from another device meanwhile.
            Err(e) if e.status() == Some(404) || e.code() == Some("already_exists") => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// `oqalis keys`: this user's fingerprint and what this device knows about
/// the other members' keys.
pub fn show(ctx: &Ctx) -> Result<(), CliError> {
    let token = ctx.token()?;
    let me = identity(ctx, &token)?;
    println!(
        "your key:  version {}, fingerprint {}",
        me.current_key().version(),
        me.current_key().fingerprint()
    );
    match me.signing_keys.first() {
        Some(s) => println!(
            "identity:  version {}, fingerprint {}",
            s.version(),
            s.fingerprint()
        ),
        None => println!("identity:  no signing key yet (run `oqalis keys init`)"),
    }
    let workspace_id = workspace(ctx)?;
    let Some(directory) = Directory::fetch(ctx, &token, workspace_id)? else {
        eprintln!("This token cannot list the workspace's members.");
        return Ok(());
    };
    let pins = Pins::load()?;
    let others: Vec<&Member> = directory
        .members
        .iter()
        .filter(|m| m.user_id != me.me)
        .collect();
    if others.is_empty() {
        return Ok(());
    }
    let width = others.iter().map(|m| m.email.len()).max().unwrap_or(0);
    println!();
    println!(
        "{:<width$}  {:<6}  {:<3}  {:<39}  status",
        "member", "role", "key", "fingerprint"
    );
    for m in others {
        let Some(version) = directory.current_version(m.user_id) else {
            println!(
                "{:<width$}  {:<6}  {:<3}  {:<39}  no key pair yet",
                m.email, m.role, "-", "-"
            );
            continue;
        };
        let listed = directory
            .keys
            .iter()
            .find(|k| k.user_id == m.user_id && k.version == version)
            .map(|k| k.public_key.as_str())
            .unwrap_or_default();
        let fingerprint =
            decode_public(listed).map_or_else(|| "(malformed)".to_owned(), |k| key_fingerprint(&k));
        let status = match pins.get(workspace_id, m.user_id, version) {
            Some(pinned) if pinned == listed => "trusted on this device",
            Some(_) => "DIFFERS from the key this device trusted; do not accept it",
            None if pins.knows(workspace_id, m.user_id) => "NEW key, not trusted yet",
            None => "not trusted on this device yet",
        };
        println!(
            "{:<width$}  {:<6}  {:<3}  {fingerprint:<39}  {status}",
            m.email, m.role, version
        );
        if let Some(k) = directory
            .signing_keys
            .iter()
            .filter(|k| k.user_id == m.user_id)
            .max_by_key(|k| k.version)
        {
            let fingerprint = decode_b64url(&k.public_key, "public_key").map_or_else(
                |_| "(malformed)".to_owned(),
                |b| signing_key_fingerprint(&b),
            );
            let status = match pins.identity(workspace_id, m.user_id, k.version) {
                Some(pinned) if pinned == k.public_key => "identity trusted on this device",
                Some(_) => "identity DIFFERS from the one this device trusted",
                None => "identity not trusted on this device yet",
            };
            println!(
                "{:<width$}  {:<6}  {:<3}  {fingerprint:<39}  {status}",
                "", "", k.version
            );
        }
    }
    eprintln!();
    eprintln!("Compare a fingerprint with the one `oqalis keys` shows on that member's device.");
    Ok(())
}

/// `oqalis keys trust <email>`: accept a member's current key after a person
/// compared its fingerprint.
pub fn trust(ctx: &Ctx, email: &str) -> Result<(), CliError> {
    let token = ctx.token()?;
    let workspace_id = workspace(ctx)?;
    let directory = Directory::fetch(ctx, &token, workspace_id)?
        .ok_or_else(|| CliError::msg("this token cannot list the workspace's members"))?;
    let member = directory
        .members
        .iter()
        .find(|m| m.email.eq_ignore_ascii_case(email))
        .ok_or_else(|| CliError::msg(format!("no member with the email {email}")))?;
    let version = directory
        .current_version(member.user_id)
        .ok_or_else(|| CliError::msg(format!("{email} has no key pair yet")))?;
    let listed = directory
        .keys
        .iter()
        .find(|k| k.user_id == member.user_id && k.version == version)
        .map(|k| k.public_key.clone())
        .unwrap_or_default();
    let public = decode_public(&listed)
        .ok_or_else(|| CliError::msg("the server returned a malformed public key"))?;
    let mut pins = Pins::load()?;
    if pins.is_read_only() {
        return Err(CliError::msg(format!(
            "{PINS_ENV} is set, so trusted keys come from that file; edit it on a device where you can compare fingerprints"
        )));
    }
    let key_known = match pins.get(workspace_id, member.user_id, version) {
        Some(pinned) if pinned == listed => true,
        Some(_) => {
            return Err(CliError::msg(format!(
                "the server now lists a different key for {email} under version {version} than the one this device trusted. \
                 A key never changes under the same version; do not accept it."
            )));
        }
        None => false,
    };
    // Their identity (signing key), which says who belongs to the workspace.
    let identity = directory
        .signing_keys
        .iter()
        .filter(|k| k.user_id == member.user_id)
        .max_by_key(|k| k.version);
    let identity_known = match identity {
        Some(k) => match pins.identity(workspace_id, member.user_id, k.version) {
            Some(pinned) if pinned == k.public_key => true,
            Some(_) => {
                return Err(CliError::msg(format!(
                    "the server now lists a different identity for {email} under version {} than the one this device trusted; \
                     do not accept it.",
                    k.version
                )));
            }
            None => false,
        },
        None => true,
    };
    if key_known && identity_known {
        eprintln!("The key of {email} (version {version}) is already trusted.");
        return Ok(());
    }
    if !key_known {
        eprintln!(
            "{email}, key version {version}, fingerprint: {}",
            key_fingerprint(&public)
        );
    }
    if let Some(k) = identity
        && !identity_known
    {
        let bytes = decode_b64url(&k.public_key, "public_key")
            .map_err(|_| CliError::msg("the server returned a malformed signing key"))?;
        eprintln!(
            "{email}, identity version {}, fingerprint: {}",
            k.version,
            signing_key_fingerprint(&bytes)
        );
    }
    if !prompt::confirm("Does it match what `oqalis keys` shows on their device?")? {
        return Err(CliError::msg("not trusted"));
    }
    if !key_known {
        pins.pin(workspace_id, member.user_id, version, &listed);
    }
    if let Some(k) = identity
        && !identity_known
    {
        pins.pin_identity(workspace_id, member.user_id, k.version, &k.public_key);
    }
    pins.save()?;
    eprintln!("Trusted.");
    Ok(())
}

/// `oqalis keys export`: the keys this device trusts in the workspace, as a
/// pins file for `OQALIS_PINS` on a CI runner. Public keys only.
pub fn export(ctx: &Ctx) -> Result<(), CliError> {
    let workspace_id = workspace(ctx)?;
    let pins = Pins::load()?.only(workspace_id);
    println!(
        "{}",
        serde_json::to_string_pretty(&pins).map_err(|e| CliError::msg(e.to_string()))?
    );
    Ok(())
}

/// `oqalis keys forget <email>`: drop what this device trusted for a member,
/// so their key is taken on first use again. For a key accepted by mistake.
pub fn forget(ctx: &Ctx, email: &str) -> Result<(), CliError> {
    let token = ctx.token()?;
    let workspace_id = workspace(ctx)?;
    let directory = Directory::fetch(ctx, &token, workspace_id)?
        .ok_or_else(|| CliError::msg("this token cannot list the workspace's members"))?;
    let member = directory
        .members
        .iter()
        .find(|m| m.email.eq_ignore_ascii_case(email))
        .ok_or_else(|| CliError::msg(format!("no member with the email {email}")))?;
    let mut pins = Pins::load()?;
    if !pins.forget(workspace_id, member.user_id) {
        eprintln!("This device trusted no key of {email}.");
        return Ok(());
    }
    pins.save()?;
    eprintln!("Forgot the keys of {email}. Their key will need to be confirmed again.");
    Ok(())
}

/// Names of the workspace's environments as `project/environment`. Best effort.
pub(super) fn environment_names(
    ctx: &Ctx,
    token: &str,
    workspace_id: Uuid,
) -> HashMap<Uuid, String> {
    let mut names = HashMap::new();
    for project in ctx.api.projects(token, workspace_id).unwrap_or_default() {
        for env in ctx.api.environments(token, project.id).unwrap_or_default() {
            names.insert(env.id, format!("{}/{}", project.name, env.name));
        }
    }
    names
}

/// `oqalis keys deliver`: give environment keys this user holds to members who
/// were granted access and are waiting for them.
pub fn deliver(ctx: &Ctx, yes: bool) -> Result<(), CliError> {
    let token = ctx.token()?;
    let workspace_id = workspace(ctx)?;
    let me = identity(ctx, &token)?;
    let requests = ctx.api.key_requests(&token, workspace_id)?;
    let mut endorsement_requests = ctx.api.endorsement_requests(&token, workspace_id)?;
    if requests.is_empty() && endorsement_requests.is_empty() {
        eprintln!("Nobody is waiting for a key you hold.");
        return Ok(());
    }
    let names = environment_names(ctx, &token, workspace_id);
    let name = |id: Uuid| names.get(&id).cloned().unwrap_or_else(|| id.to_string());
    let mut trust = Trust::new(ctx, &token, workspace_id)?;

    // With a signed membership, a key goes only to someone the owners gave
    // that environment, under the email they signed. The server's request
    // list alone is not enough.
    let mut requests = requests;
    let mut signed_labels: HashMap<Uuid, String> = HashMap::new();
    if let Some(verified) = trust.roster(&me)? {
        let (signed, unsigned): (Vec<_>, Vec<_>) = requests
            .into_iter()
            .partition(|r| verified.reaches(r.user_id, r.environment_id));
        for r in &signed {
            if let Some(email) = verified.label(r.user_id) {
                signed_labels.insert(r.user_id, email.to_owned());
            }
        }
        requests = signed;
        let (signed, unsigned_endorsements): (Vec<_>, Vec<_>) = endorsement_requests
            .into_iter()
            .partition(|r| verified.reaches(r.user_id, r.environment_id));
        for r in &signed {
            if let Some(email) = verified.label(r.user_id) {
                signed_labels.insert(r.user_id, email.to_owned());
            }
        }
        endorsement_requests = signed;
        for r in &unsigned_endorsements {
            eprintln!(
                "not delivered: {} -> {} is not in the signed membership yet (`oqalis roster sign`)",
                trust.label(r.user_id),
                name(r.environment_id)
            );
        }
        for r in &unsigned {
            eprintln!(
                "not delivered: {} -> {} is not in the signed membership yet (`oqalis roster sign`)",
                trust.label(r.user_id),
                name(r.environment_id)
            );
        }
        if requests.is_empty() && endorsement_requests.is_empty() {
            return Ok(());
        }
    }
    // The key each request would be sealed to, confirmed on this device. Its
    // fingerprint is shown, because the email next to it is the server's word
    // unless the membership is signed.
    let mut recipients = Vec::with_capacity(requests.len());
    for r in &requests {
        recipients.push(trust.sealing_key(&me, r.user_id, r.user_key_version)?);
    }

    let mut endorsement_recipients = Vec::with_capacity(endorsement_requests.len());
    for r in &endorsement_requests {
        endorsement_recipients.push(trust.sealing_key(&me, r.user_id, r.user_key_version)?);
    }

    eprintln!("Waiting for a key:");
    for (r, public) in endorsement_requests.iter().zip(&endorsement_recipients) {
        let label = match signed_labels.get(&r.user_id) {
            Some(email) => email.clone(),
            None => trust.label(r.user_id),
        };
        eprintln!(
            "  {label}  ->  {}   (to set values only; key {})",
            name(r.environment_id),
            key_fingerprint(public)
        );
    }
    for (r, public) in requests.iter().zip(&recipients) {
        let label = match signed_labels.get(&r.user_id) {
            Some(email) => email.clone(),
            None => trust.label(r.user_id),
        };
        eprintln!(
            "  {label}  ->  {}   (key {})",
            name(r.environment_id),
            key_fingerprint(public)
        );
    }
    eprintln!(
        "Each of them will be able to decrypt that environment. Deliver only to people you expect there."
    );
    if !yes && !prompt::confirm("Deliver these keys?")? {
        return Err(CliError::msg(
            "nothing delivered (use `--yes` to confirm without a terminal)",
        ));
    }

    let mut by_environment: BTreeMap<(Uuid, i32), Vec<EnvironmentKeyGrantWire>> = BTreeMap::new();
    let mut held: HashMap<Uuid, EnvKeys> = HashMap::new();
    for (r, public) in requests.iter().zip(&recipients) {
        let keys = match held.entry(r.environment_id) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(EnvKeys::fetch(
                ctx,
                &token,
                &me,
                workspace_id,
                r.environment_id,
            )?),
        };
        let key = keys.get(r.key_version)?;
        let grant_ctx = GrantContext {
            workspace_id,
            environment_id: r.environment_id,
            key_version: r.key_version,
            grantee_id: r.user_id,
            grantee_key_version: r.user_key_version,
            granter_id: me.me,
            granter_key_version: me.current_key().version(),
        };
        let grant = seal_grant(key, me.current_key(), public, &grant_ctx)
            .map_err(|e| CliError::msg(e.to_string()))?;
        by_environment
            .entry((r.environment_id, r.key_version))
            .or_default()
            .push(EnvironmentKeyGrantWire::from(&grant));
    }
    let mut delivered = 0;
    for ((environment_id, version), grants) in by_environment {
        match ctx
            .api
            .deliver_grants(&token, environment_id, version, &grants)
        {
            Ok(()) => delivered += grants.len(),
            // Someone else delivered the same key in the meantime.
            Err(e) if e.code() == Some("already_exists") => {}
            Err(e) => return Err(e.into()),
        }
    }

    // Endorsements: which deposit key to seal values to, vouched for with
    // this user's key pair. The deposit key is checked against the
    // environment key first, so what is vouched for is a key a holder made.
    let mut by_deposit: BTreeMap<(Uuid, i32), Vec<DepositEndorsementWire>> = BTreeMap::new();
    let mut deposits: HashMap<(Uuid, i32), DepositKey> = HashMap::new();
    for (r, public) in endorsement_requests.iter().zip(&endorsement_recipients) {
        let at = (r.environment_id, r.deposit_key_version);
        if let Entry::Vacant(slot) = deposits.entry(at) {
            let wire = ctx
                .api
                .deposit_key(&token, r.environment_id, Some(r.deposit_key_version))?
                .ok_or_else(|| CliError::msg("the deposit key to endorse is gone"))?;
            let deposit = DepositKey::try_from(wire)
                .map_err(|_| CliError::msg("the server returned a malformed deposit key"))?;
            let keys = match held.entry(r.environment_id) {
                Entry::Occupied(e) => e.into_mut(),
                Entry::Vacant(e) => e.insert(EnvKeys::fetch(
                    ctx,
                    &token,
                    &me,
                    workspace_id,
                    r.environment_id,
                )?),
            };
            verify_deposit_key(keys.get(deposit.env_key_version)?, &deposit).map_err(|e| {
                CliError::msg(format!(
                    "the server's deposit key for {} was not created with that environment's key ({}); \
                     nothing was endorsed",
                    name(r.environment_id),
                    e.code()
                ))
            })?;
            slot.insert(deposit);
        }
        let holder = Holder {
            user_id: r.user_id,
            label: String::new(),
            key_version: r.user_key_version,
            public_key: *public,
        };
        by_deposit.entry(at).or_default().extend(endorse(
            &me,
            workspace_id,
            r.environment_id,
            &deposits[&at],
            &[holder],
        )?);
    }
    for ((environment_id, version), endorsements) in by_deposit {
        match ctx
            .api
            .deliver_endorsements(&token, environment_id, version, &endorsements)
        {
            Ok(()) => delivered += endorsements.len(),
            Err(e) if e.code() == Some("already_exists") => {}
            Err(e) => return Err(e.into()),
        }
    }
    eprintln!("Delivered {delivered} key(s).");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_keys_sort_newest_first_and_need_the_right_vault_key() {
        let vault = VaultKey::generate().unwrap();
        let wires: Vec<UserKeyWire> = [1, 3, 2]
            .into_iter()
            .map(|v| UserKeyWire::from(&UserKeyPair::create(&vault, v).unwrap().1))
            .collect();
        let keys = open_user_keys(&vault, wires.clone()).unwrap();
        assert_eq!(
            keys.iter().map(UserKeyPair::version).collect::<Vec<_>>(),
            [3, 2, 1]
        );
        assert!(open_user_keys(&VaultKey::generate().unwrap(), wires).is_err());
        assert!(open_user_keys(&vault, Vec::new()).unwrap().is_empty());
    }
}
