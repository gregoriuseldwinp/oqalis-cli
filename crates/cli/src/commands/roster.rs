//! The signed roster: who belongs to a workspace and which environments each
//! member reaches, as a chain of statements signed by owners and admins.
//!
//! The server stores and relays the chain but cannot write it, so a client
//! that takes reach from the verified chain cannot be made to share a key with
//! someone the owners never admitted. This device verifies every statement
//! from the first one, with signing keys a person confirmed here, and
//! remembers the last one it verified: a chain without it was rolled back.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use oqalis_crypto::{SigningPublicKey, verify};
use oqalis_protocol::{
    CRYPTO_VERSION, ROSTER_SIGNING_LABEL, Roster, RosterMember, RosterRole, Statement,
    StatementKind, decode_b64url, encode_b64url, statement_hash,
};
use uuid::Uuid;

use crate::Ctx;
use crate::api::{Member, RosterEntry};
use crate::commands::keys::{Identity, Trust, environment_names, identity, workspace};
use crate::error::CliError;
use crate::link;
use crate::prompt;
use crate::store::RosterFloor;

/// A roster this device verified from its first statement.
pub(super) struct Verified {
    pub roster: Roster,
    /// Everyone who was an owner or admin after some statement.
    ever_high: BTreeSet<Uuid>,
    /// Everyone an environment was listed for after some statement.
    ever_listed: BTreeMap<Uuid, BTreeSet<Uuid>>,
    /// Everyone who was a member after some statement.
    ever_members: BTreeSet<Uuid>,
}

impl Verified {
    fn remember(&mut self, members: &[&RosterMember]) {
        for m in members {
            self.ever_members.insert(m.user_id);
            if matches!(m.role, RosterRole::Owner | RosterRole::Admin) {
                self.ever_high.insert(m.user_id);
            }
            for e in &m.environment_ids {
                self.ever_listed.entry(*e).or_default().insert(m.user_id);
            }
        }
    }

    /// Whether `user` reaches `environment_id` now.
    pub fn reaches(&self, user: Uuid, environment_id: Uuid) -> bool {
        self.roster.reach(environment_id).contains(&user)
    }

    /// Whether `user` reached `environment_id` after any statement so far. A
    /// key version made in the past may have been granted by someone who has
    /// lost the environment since.
    pub fn ever_reached(&self, user: Uuid, environment_id: Uuid) -> bool {
        self.ever_high.contains(&user)
            || self
                .ever_listed
                .get(&environment_id)
                .is_some_and(|users| users.contains(&user))
    }

    /// Whether the chain ever listed `user` as a member.
    pub fn ever_member(&self, user: Uuid) -> bool {
        self.ever_members.contains(&user)
    }

    pub fn label(&self, user: Uuid) -> Option<&str> {
        self.roster.members.get(&user).map(|m| m.email.as_str())
    }
}

/// Fetches and verifies the workspace's roster. `None` when the membership
/// was never signed. Any statement that does not verify fails the command:
/// a roster is either wholly trusted or not used.
pub(super) fn load(
    ctx: &Ctx,
    token: &str,
    me: &Identity,
    trust: &mut Trust<'_>,
    workspace_id: Uuid,
) -> Result<Option<Verified>, CliError> {
    let entries = ctx.api.roster(token, workspace_id)?;
    let floor = trust.roster_floor().cloned();
    // A person confirmed each signing key on this device, or it is ours.
    // That also holds for the first statement: nothing is taken on trust.
    let verified = verify_chain(
        workspace_id,
        &entries,
        floor.as_ref(),
        |user, version, recorded| trust.signing_key_or(me, user, version, recorded),
    )?;
    if let Some(v) = &verified {
        trust.set_roster_floor(v.roster.seq, &v.roster.hash)?;
    }
    Ok(verified)
}

/// Verifies a chain from its first statement: shape, order, who may sign
/// what, each signature under the key `signing_key` returns for its signer,
/// and that it contains the statement this device verified last (`floor`).
fn verify_chain(
    workspace_id: Uuid,
    entries: &[RosterEntry],
    floor: Option<&RosterFloor>,
    mut signing_key: impl FnMut(Uuid, i32, Option<&str>) -> Result<SigningPublicKey, CliError>,
) -> Result<Option<Verified>, CliError> {
    if entries.is_empty() {
        return match floor {
            Some(f) => Err(CliError::msg(format!(
                "the server shows no signed membership for this workspace, but this device verified \
                 statement {} of it before; refusing to go on without it",
                f.seq
            ))),
            None => Ok(None),
        };
    }
    let mut verified = Verified {
        roster: Roster::default(),
        ever_high: BTreeSet::new(),
        ever_listed: BTreeMap::new(),
        ever_members: BTreeSet::new(),
    };
    let mut floor_met = floor.is_none();
    for (index, entry) in entries.iter().enumerate() {
        let refuse = |why: String| {
            CliError::msg(format!(
                "statement {} of the signed membership is not valid ({why}); refusing to use it",
                index + 1
            ))
        };
        // The signature covers the stored canonical string as it is; the
        // statement is read from those same bytes, never from a second copy.
        let (parsed, message);
        let s: &Statement = match (&entry.statement_json, &entry.statement) {
            (Some(json), _) => {
                parsed = serde_json::from_str::<Statement>(json)
                    .map_err(|_| refuse("malformed statement".to_owned()))?;
                message = json.clone().into_bytes();
                &parsed
            }
            (None, Some(statement)) => {
                message = statement.canonical_json().into_bytes();
                statement
            }
            (None, None) => return Err(refuse("no statement".to_owned())),
        };
        s.validate().map_err(|e| refuse(e.to_string()))?;
        verified
            .roster
            .check(workspace_id, s)
            .map_err(|e| refuse(e.to_string()))?;
        let key = signing_key(
            s.signer_id,
            s.signer_key_version,
            entry.signer_public_key.as_deref(),
        )?;
        let signature = decode_b64url(&entry.signature, "signature")
            .map_err(|_| refuse("malformed signature".to_owned()))?;
        verify(&key, ROSTER_SIGNING_LABEL, &message, &signature)
            .map_err(|_| refuse("the signature does not verify".to_owned()))?;
        let mut signed_bytes = ROSTER_SIGNING_LABEL.to_vec();
        signed_bytes.extend_from_slice(&message);
        let hash = statement_hash(&signed_bytes, &signature);
        verified.roster.apply(s, hash);
        let touched: Vec<&RosterMember> = match s.kind {
            StatementKind::Genesis => s.members.iter().flatten().collect(),
            _ => s.member.iter().collect(),
        };
        verified.remember(&touched);
        if let Some(f) = floor
            && verified.roster.seq == f.seq
        {
            if verified.roster.hash != f.hash {
                return Err(CliError::msg(format!(
                    "statement {} of the signed membership is not the one this device verified before; \
                     the server is serving another history. Refusing to use it",
                    f.seq
                )));
            }
            floor_met = true;
        }
    }
    if !floor_met {
        return Err(CliError::msg(format!(
            "the signed membership ends at statement {}, but this device already verified statement {}; \
             the server is hiding later changes. Refusing to use it",
            verified.roster.seq,
            floor.map_or(0, |f| f.seq)
        )));
    }
    Ok(Some(verified))
}

fn role_of(member: &Member) -> Result<RosterRole, CliError> {
    match member.role.as_str() {
        "owner" => Ok(RosterRole::Owner),
        "admin" => Ok(RosterRole::Admin),
        "member" => Ok(RosterRole::Member),
        "viewer" => Ok(RosterRole::Viewer),
        other => Err(CliError::msg(format!(
            "the server lists an unknown role `{other}`"
        ))),
    }
}

/// A member as the server's member list has them, in the form that is signed.
fn listed(member: &Member) -> Result<RosterMember, CliError> {
    let role = role_of(member)?;
    let mut environment_ids = match role {
        RosterRole::Owner | RosterRole::Admin => Vec::new(),
        RosterRole::Member | RosterRole::Viewer => member.environment_ids.clone(),
    };
    environment_ids.sort();
    environment_ids.dedup();
    Ok(RosterMember {
        user_id: member.user_id,
        email: member.email.to_ascii_lowercase(),
        role,
        environment_ids,
    })
}

/// A difference between the server's member list and the signed roster.
pub(super) enum Change {
    Set(RosterMember),
    Remove { user_id: Uuid, email: String },
}

/// What the server's member list says that nobody has signed yet. The email
/// is a label only, so a changed email alone is not a change.
pub(super) fn unsigned_changes(
    members: &[Member],
    roster: &Roster,
) -> Result<Vec<Change>, CliError> {
    let mut changes = Vec::new();
    for m in members {
        let now = listed(m)?;
        let same = roster
            .members
            .get(&m.user_id)
            .is_some_and(|r| r.role == now.role && r.environment_ids == now.environment_ids);
        if !same {
            changes.push(Change::Set(now));
        }
    }
    for (user_id, r) in &roster.members {
        if !members.iter().any(|m| m.user_id == *user_id) {
            changes.push(Change::Remove {
                user_id: *user_id,
                email: r.email.clone(),
            });
        }
    }
    Ok(changes)
}

fn describe(member: &RosterMember, names: &dyn Fn(Uuid) -> String) -> String {
    let role = match member.role {
        RosterRole::Owner => "owner",
        RosterRole::Admin => "admin",
        RosterRole::Member => "member",
        RosterRole::Viewer => "viewer",
    };
    match member.role {
        RosterRole::Owner | RosterRole::Admin => format!("{role}, every environment"),
        _ if member.environment_ids.is_empty() => format!("{role}, no environment"),
        _ => format!(
            "{role}: {}",
            member
                .environment_ids
                .iter()
                .map(|e| names(*e))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// `oqalis roster`: the signed membership and what waits for a signature.
pub fn status(ctx: &Ctx) -> Result<(), CliError> {
    let token = ctx.token()?;
    let workspace_id = workspace(ctx)?;
    let me = identity(ctx, &token)?;
    let mut trust = Trust::new(ctx, &token, workspace_id)?;
    let names = environment_names(ctx, &token, workspace_id);
    // What is signed is the id. The name next to it is the server's word, so
    // the id is always shown, and this directory's own environment is marked.
    let here = link::find(&std::env::current_dir()?)
        .ok()
        .flatten()
        .map(|l| l.link.environment_id);
    let name = |id: Uuid| {
        format!(
            "{} [{id}]{}",
            names.get(&id).map_or("(unnamed)", String::as_str),
            if here == Some(id) {
                " (linked here)"
            } else {
                ""
            }
        )
    };
    let members = trust.members()?;
    let Some(verified) = load(ctx, &token, &me, &mut trust, workspace_id)? else {
        println!("membership: not signed yet");
        eprintln!(
            "Until an owner signs it with `oqalis roster sign`, who may receive a key is the server's word."
        );
        return Ok(());
    };
    println!(
        "membership: signed, {} statement(s), verified on this device",
        verified.roster.seq
    );
    for m in verified.roster.members.values() {
        println!("  {}  {}", m.email, describe(m, &name));
    }
    let Some(members) = members else {
        return Ok(());
    };
    let changes = unsigned_changes(&members, &verified.roster)?;
    if changes.is_empty() {
        return Ok(());
    }
    println!();
    println!("not signed yet (no key is shared on these until an owner or admin signs):");
    for c in &changes {
        match c {
            Change::Set(m) => println!("  {}  ->  {}", m.email, describe(m, &name)),
            Change::Remove { email, .. } => println!("  {email}  ->  removed"),
        }
    }
    eprintln!("Sign them with `oqalis roster sign`.");
    Ok(())
}

/// `oqalis roster sign`: sign the membership as the server lists it, after
/// the signer has read it. The first statement lists everyone; later ones
/// sign one change each.
pub fn sign(ctx: &Ctx, yes: bool) -> Result<(), CliError> {
    let token = ctx.token()?;
    let workspace_id = workspace(ctx)?;
    let me = identity(ctx, &token)?;
    let signer = me.signing_keys.first().ok_or_else(|| {
        CliError::msg("your account has no signing key yet; run `oqalis keys init`")
    })?;
    let mut trust = Trust::new(ctx, &token, workspace_id)?;
    let names = environment_names(ctx, &token, workspace_id);
    // What is signed is the id. The name next to it is the server's word, so
    // the id is always shown, and this directory's own environment is marked.
    let here = link::find(&std::env::current_dir()?)
        .ok()
        .flatten()
        .map(|l| l.link.environment_id);
    let name = |id: Uuid| {
        format!(
            "{} [{id}]{}",
            names.get(&id).map_or("(unnamed)", String::as_str),
            if here == Some(id) {
                " (linked here)"
            } else {
                ""
            }
        )
    };
    let members = trust
        .members()?
        .ok_or_else(|| CliError::msg("this token cannot list the workspace's members"))?;
    let verified = load(ctx, &token, &me, &mut trust, workspace_id)?;

    let statement = |seq: i64, prev: &str, kind: StatementKind| Statement {
        crypto_version: CRYPTO_VERSION,
        workspace_id,
        seq,
        prev: prev.to_owned(),
        kind,
        signer_id: me.me,
        signer_key_version: signer.version(),
        issued_at: now(),
        members: None,
        member: None,
        user_id: None,
    };
    let mut roster = verified.map(|v| v.roster).unwrap_or_default();
    let mut statements = Vec::new();
    if roster.seq == 0 {
        let mut all = members.iter().map(listed).collect::<Result<Vec<_>, _>>()?;
        all.sort_by_key(|m| m.user_id);
        eprintln!("Members of this workspace, as the server lists them:");
        for m in &all {
            eprintln!("  {}  {}", m.email, describe(m, &name));
        }
        eprintln!(
            "Signing makes this list the membership every device checks. Sign only if each person belongs here. \
             Environment names come from the server; the id in brackets is what gets signed \
             (`.oqalis.json` of a linked directory shows its id)."
        );
        let mut genesis = statement(1, "", StatementKind::Genesis);
        genesis.members = Some(all);
        statements.push(genesis);
    } else {
        let changes = unsigned_changes(&members, &roster)?;
        if changes.is_empty() {
            eprintln!("The membership is signed and up to date.");
            return Ok(());
        }
        eprintln!("Changes the server lists that nobody has signed yet:");
        for c in &changes {
            match c {
                Change::Set(m) => eprintln!("  {}  ->  {}", m.email, describe(m, &name)),
                Change::Remove { email, .. } => eprintln!("  {email}  ->  removed"),
            }
        }
        eprintln!(
            "Sign only the changes you expect: each one decides who can receive keys. \
             Environment names come from the server; the id in brackets is what gets signed."
        );
        // Removals first, so a workspace is never left without an owner by
        // the order alone; each statement builds on the one before.
        let mut ordered: Vec<&Change> = changes.iter().collect();
        ordered.sort_by_key(|c| matches!(c, Change::Set(m) if m.role != RosterRole::Owner));
        let mut next = roster.clone();
        for change in ordered {
            let mut s = match change {
                Change::Set(_) => statement(next.seq + 1, &next.hash, StatementKind::SetMember),
                Change::Remove { .. } => {
                    statement(next.seq + 1, &next.hash, StatementKind::RemoveMember)
                }
            };
            match change {
                Change::Set(m) => s.member = Some(m.clone()),
                Change::Remove { user_id, .. } => s.user_id = Some(*user_id),
            }
            // The hash is fixed when it is signed below; a placeholder keeps
            // the chain shape for the checks here.
            statements.push(s);
            next.seq += 1;
        }
    }
    if !yes && !prompt::confirm("Sign and publish?")? {
        return Err(CliError::msg(
            "nothing signed (use `--yes` to confirm without a terminal)",
        ));
    }

    let mut signed = 0usize;
    for mut s in statements {
        s.seq = roster.seq + 1;
        s.prev = roster.hash.clone();
        s.validate()
            .map_err(|e| CliError::msg(format!("cannot sign this change: {e}")))?;
        if let Err(e) = roster.check(workspace_id, &s) {
            let who = s
                .member
                .as_ref()
                .map(|m| m.email.clone())
                .or_else(|| {
                    s.user_id
                        .and_then(|u| roster.members.get(&u).map(|m| m.email.clone()))
                })
                .unwrap_or_default();
            eprintln!("warning: not signed, {who}: {e} (an owner has to sign this one)");
            continue;
        }
        let signature = signer.sign(ROSTER_SIGNING_LABEL, s.canonical_json().as_bytes());
        match ctx
            .api
            .append_roster(&token, workspace_id, &s, &encode_b64url(&signature))
        {
            Ok(()) => {}
            Err(e) if e.code() == Some("stale_revision") => {
                return Err(CliError::msg(
                    "someone else signed a change meanwhile; run `oqalis roster sign` again",
                ));
            }
            Err(e) => return Err(e.into()),
        }
        let hash = statement_hash(&s.signed_bytes(), &signature);
        roster.apply(&s, hash);
        trust.set_roster_floor(roster.seq, &roster.hash)?;
        signed += 1;
    }
    eprintln!(
        "Signed {signed} statement(s). The membership is at statement {}.",
        roster.seq
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oqalis_crypto::{SigningKeyPair, VaultKey};

    fn id(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    const WORKSPACE: u8 = 9;
    const STAGING: u8 = 7;
    const PRODUCTION: u8 = 8;

    fn member(n: u8, role: RosterRole, environments: &[u8]) -> RosterMember {
        RosterMember {
            user_id: id(n),
            email: format!("u{n}@example.test"),
            role,
            environment_ids: environments.iter().map(|e| id(*e)).collect(),
        }
    }

    struct Chain {
        keys: BTreeMap<u8, SigningKeyPair>,
        entries: Vec<RosterEntry>,
        roster: Roster,
    }

    impl Chain {
        fn new() -> Self {
            let vault = VaultKey::generate().unwrap();
            Self {
                keys: (1..=4)
                    .map(|n| (n, SigningKeyPair::create(&vault, 1).unwrap().0))
                    .collect(),
                entries: Vec::new(),
                roster: Roster::default(),
            }
        }

        fn push(&mut self, signer: u8, kind: StatementKind, edit: impl FnOnce(&mut Statement)) {
            let mut s = Statement {
                crypto_version: CRYPTO_VERSION,
                workspace_id: id(WORKSPACE),
                seq: self.roster.seq + 1,
                prev: self.roster.hash.clone(),
                kind,
                signer_id: id(signer),
                signer_key_version: 1,
                issued_at: 1_800_000_000,
                members: None,
                member: None,
                user_id: None,
            };
            edit(&mut s);
            let json = s.canonical_json();
            let signature = self.keys[&signer].sign(ROSTER_SIGNING_LABEL, json.as_bytes());
            self.roster
                .apply(&s, statement_hash(&s.signed_bytes(), &signature));
            self.entries.push(RosterEntry {
                statement_json: Some(json),
                statement: None,
                signer_public_key: None,
                signature: encode_b64url(&signature),
            });
        }

        /// Owner 1, admin 2, member 3 on staging.
        fn genesis() -> Self {
            let mut chain = Self::new();
            chain.push(1, StatementKind::Genesis, |s| {
                s.members = Some(vec![
                    member(1, RosterRole::Owner, &[]),
                    member(2, RosterRole::Admin, &[]),
                    member(3, RosterRole::Member, &[STAGING]),
                ]);
            });
            chain
        }

        fn verify(&self, floor: Option<&RosterFloor>) -> Result<Option<Verified>, CliError> {
            verify_chain(id(WORKSPACE), &self.entries, floor, |user, _, _| {
                let n = user.as_bytes()[0];
                Ok(*self.keys[&n].public_key())
            })
        }
    }

    #[test]
    fn reach_comes_only_from_what_was_signed() {
        let mut chain = Chain::genesis();
        let v = chain.verify(None).unwrap().unwrap();
        assert!(v.reaches(id(1), id(PRODUCTION)) && v.reaches(id(2), id(PRODUCTION)));
        assert!(v.reaches(id(3), id(STAGING)) && !v.reaches(id(3), id(PRODUCTION)));
        assert!(!v.ever_reached(id(3), id(PRODUCTION)));
        assert!(!v.reaches(id(4), id(STAGING)));

        // Member 3 loses staging: no reach now, but a key they granted while
        // they had it still counts.
        chain.push(2, StatementKind::SetMember, |s| {
            s.member = Some(member(3, RosterRole::Member, &[]));
        });
        let v = chain.verify(None).unwrap().unwrap();
        assert!(!v.reaches(id(3), id(STAGING)) && v.ever_reached(id(3), id(STAGING)));
        assert_eq!(v.roster.seq, 2);
    }

    #[test]
    fn a_changed_statement_or_another_signer_key_is_refused() {
        let chain = Chain::genesis();
        // The server promotes member 3 inside the signed statement.
        let mut forged = Chain::genesis();
        forged.entries[0].signature = chain.entries[0].signature.clone();
        forged.keys = Chain::new().keys;
        assert!(
            forged.verify(None).is_err(),
            "signed by keys nobody confirmed"
        );

        let mut edited = Chain::genesis();
        let json = edited.entries[0]
            .statement_json
            .as_ref()
            .unwrap()
            .replace("\"role\":\"member\"", "\"role\":\"viewer\"");
        assert_ne!(Some(&json), edited.entries[0].statement_json.as_ref());
        edited.entries[0].statement_json = Some(json);
        assert!(
            edited.verify(None).is_err(),
            "content changed after signing"
        );
        assert!(chain.verify(None).is_ok());
    }

    #[test]
    fn only_those_allowed_may_sign_a_change() {
        // Admin 2 promotes member 3 to admin; member 3 gives themselves production.
        for (signer, change) in [
            (2, member(3, RosterRole::Admin, &[])),
            (3, member(3, RosterRole::Member, &[STAGING, PRODUCTION])),
        ] {
            let mut chain = Chain::genesis();
            chain.push(signer, StatementKind::SetMember, |s| {
                s.member = Some(change)
            });
            assert!(chain.verify(None).is_err());
        }
        // A genesis signed by someone it does not list as owner.
        let mut chain = Chain::new();
        chain.push(2, StatementKind::Genesis, |s| {
            s.members = Some(vec![
                member(1, RosterRole::Owner, &[]),
                member(2, RosterRole::Admin, &[]),
            ]);
        });
        assert!(chain.verify(None).is_err());
    }

    #[test]
    fn a_rolled_back_or_forked_chain_is_refused() {
        let mut chain = Chain::genesis();
        let short = Chain {
            keys: BTreeMap::new(),
            entries: Vec::new(),
            roster: Roster::default(),
        };
        chain.push(1, StatementKind::RemoveMember, |s| s.user_id = Some(id(3)));
        let floor = RosterFloor {
            seq: 2,
            hash: chain.roster.hash.clone(),
        };
        assert!(chain.verify(Some(&floor)).is_ok());

        // The removal is hidden: the chain ends before the floor.
        let mut hidden = Chain::genesis();
        hidden.keys = BTreeMap::new();
        let truncated = verify_chain(
            id(WORKSPACE),
            &chain.entries[..1],
            Some(&floor),
            |u, _, _| Ok(*chain.keys[&u.as_bytes()[0]].public_key()),
        );
        assert!(truncated.is_err());
        // No chain at all where one was verified before.
        assert!(short.verify(Some(&floor)).is_err());
        assert!(short.verify(None).unwrap().is_none());
        // Another statement at the floor's position.
        let fork = RosterFloor {
            seq: 2,
            hash: "0".repeat(64),
        };
        assert!(chain.verify(Some(&fork)).is_err());
        drop(hidden);
    }

    #[test]
    fn unsigned_changes_ignore_the_email_label() {
        let chain = Chain::genesis();
        let listed = |n: u8, role: &str, environments: &[u8], email: &str| Member {
            user_id: id(n),
            email: email.to_owned(),
            role: role.to_owned(),
            environment_ids: environments.iter().map(|e| id(*e)).collect(),
        };
        let same = [
            listed(1, "owner", &[], "renamed@example.test"),
            listed(2, "admin", &[STAGING], "u2@example.test"),
            listed(3, "member", &[STAGING], "U3@Example.test"),
        ];
        assert!(unsigned_changes(&same, &chain.roster).unwrap().is_empty());

        let changed = [
            listed(1, "owner", &[], "u1@example.test"),
            listed(3, "member", &[STAGING, PRODUCTION], "u3@example.test"),
            listed(4, "viewer", &[STAGING], "u4@example.test"),
        ];
        let changes = unsigned_changes(&changed, &chain.roster).unwrap();
        let summary: Vec<String> = changes
            .iter()
            .map(|c| match c {
                Change::Set(m) => format!("set {}", m.email),
                Change::Remove { email, .. } => format!("remove {email}"),
            })
            .collect();
        assert_eq!(
            summary,
            [
                "set u3@example.test",
                "set u4@example.test",
                "remove u2@example.test"
            ]
        );
    }
}
