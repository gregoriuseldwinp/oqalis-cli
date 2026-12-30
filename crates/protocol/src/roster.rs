//! Signed roster: who belongs to a workspace and which environments they may
//! open, kept as an append-only chain of statements each signed by an owner or
//! admin. Clients decide who receives an environment key from this chain, so a
//! server that lies about roles or access cannot get keys sealed to the wrong
//! people. This module checks structure, canonical
//! form, chaining and who may sign what; the Ed25519 signature itself is
//! verified by the caller (this crate holds no cryptography beyond hashing).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::CRYPTO_VERSION;

/// Prefix of the bytes a statement's signature covers.
pub const ROSTER_SIGNING_LABEL: &[u8] = b"oqalis-roster-v1\0";
/// Prefix of a signing key's fingerprint.
const SIGNING_FINGERPRINT_LABEL: &[u8] = b"oqalis-signing-key-v1/fingerprint\0";
/// Ed25519 public key and signature lengths.
pub const SIGNING_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;
/// Members listed in one genesis statement.
const MAX_GENESIS_MEMBERS: usize = 1_000;
/// Environments listed for one member.
const MAX_MEMBER_ENVIRONMENTS: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RosterRole {
    Owner,
    Admin,
    Member,
    Viewer,
}

impl RosterRole {
    /// Owners and admins reach every environment and may sign.
    fn is_high(self) -> bool {
        matches!(self, RosterRole::Owner | RosterRole::Admin)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RosterMember {
    pub user_id: Uuid,
    pub email: String,
    pub role: RosterRole,
    pub environment_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementKind {
    Genesis,
    SetMember,
    RemoveMember,
}

/// One roster statement exactly as signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub crypto_version: u32,
    pub workspace_id: Uuid,
    pub seq: i64,
    pub prev: String,
    pub kind: StatementKind,
    pub signer_id: Uuid,
    pub signer_key_version: i32,
    pub issued_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<RosterMember>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<RosterMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RosterError {
    #[error("invalid statement: {0}")]
    Invalid(&'static str),
    #[error("statement does not extend the roster")]
    Stale,
    #[error("signer may not make this change")]
    NotAuthorized,
}

impl Statement {
    /// RFC 8785 canonical JSON of the statement (sorted keys, no whitespace).
    /// Values are integers, lowercase UUIDs, enum labels and emails restricted
    /// to printable ASCII without quotes or backslashes, so no escaping occurs.
    pub fn canonical_json(&self) -> String {
        let value = serde_json::to_value(self).expect("statement serializes");
        serde_json::to_string(&value).expect("value serializes")
    }

    /// The bytes the signature covers.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut out = ROSTER_SIGNING_LABEL.to_vec();
        out.extend_from_slice(self.canonical_json().as_bytes());
        out
    }

    /// Checks the fields that do not depend on the roster: version, the fields
    /// of its kind, sorted and unique lists, member shape.
    pub fn validate(&self) -> Result<(), RosterError> {
        let bad = RosterError::Invalid;
        if self.crypto_version != CRYPTO_VERSION {
            return Err(bad("unsupported crypto_version"));
        }
        if self.seq < 1 || self.signer_key_version < 1 || self.issued_at < 0 {
            return Err(bad(
                "seq, signer_key_version and issued_at must be positive",
            ));
        }
        if (self.seq == 1) != (self.kind == StatementKind::Genesis) {
            return Err(bad("the genesis is statement 1, and only it"));
        }
        if (self.seq == 1) != self.prev.is_empty() || !is_hash_or_empty(&self.prev) {
            return Err(bad("prev must be empty for the genesis, else a hash"));
        }
        match self.kind {
            StatementKind::Genesis => {
                let members = self.members.as_ref().ok_or(bad("genesis needs members"))?;
                if self.member.is_some() || self.user_id.is_some() {
                    return Err(bad("genesis carries members only"));
                }
                if members.is_empty() || members.len() > MAX_GENESIS_MEMBERS {
                    return Err(bad("genesis lists 1 to 1000 members"));
                }
                if !members.windows(2).all(|w| w[0].user_id < w[1].user_id) {
                    return Err(bad("members must be sorted by user_id without repeats"));
                }
                members.iter().try_for_each(validate_member)?;
            }
            StatementKind::SetMember => {
                let member = self.member.as_ref().ok_or(bad("set_member needs member"))?;
                if self.members.is_some() || self.user_id.is_some() {
                    return Err(bad("set_member carries member only"));
                }
                validate_member(member)?;
            }
            StatementKind::RemoveMember => {
                if self.user_id.is_none() || self.members.is_some() || self.member.is_some() {
                    return Err(bad("remove_member carries user_id only"));
                }
            }
        }
        Ok(())
    }
}

fn validate_member(m: &RosterMember) -> Result<(), RosterError> {
    let bad = RosterError::Invalid;
    let email_ok = m.email.len() <= 254
        && m.email.contains('@')
        && m.email.bytes().all(|b| {
            (0x21..0x7f).contains(&b) && b != b'"' && b != b'\\' && !b.is_ascii_uppercase()
        });
    if !email_ok {
        return Err(bad("email must be lowercase printable ASCII"));
    }
    if m.role.is_high() && !m.environment_ids.is_empty() {
        return Err(bad("owners and admins list no environments"));
    }
    if m.environment_ids.len() > MAX_MEMBER_ENVIRONMENTS
        || !m.environment_ids.windows(2).all(|w| w[0] < w[1])
    {
        return Err(bad("environment_ids must be sorted without repeats"));
    }
    Ok(())
}

fn is_hash_or_empty(s: &str) -> bool {
    s.is_empty()
        || (s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// The chain value after a statement: lowercase hex SHA-256 of the signed
/// bytes followed by the signature.
pub fn statement_hash(signed_bytes: &[u8], signature: &[u8]) -> String {
    let digest = Sha256::new()
        .chain_update(signed_bytes)
        .chain_update(signature)
        .finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// A signing key's fingerprint, formatted like user-key fingerprints.
pub fn signing_key_fingerprint(public_key: &[u8]) -> String {
    let h = Sha256::new()
        .chain_update(SIGNING_FINGERPRINT_LABEL)
        .chain_update(public_key)
        .finalize();
    h[..16]
        .chunks(2)
        .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The roster as of its last statement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Roster {
    pub members: BTreeMap<Uuid, RosterMember>,
    pub seq: i64,
    pub hash: String,
}

impl Roster {
    /// Checks that `s` (already [`Statement::validate`]d) extends this roster
    /// and that its signer may make the change. The signature is the caller's.
    pub fn check(&self, workspace_id: Uuid, s: &Statement) -> Result<(), RosterError> {
        if s.workspace_id != workspace_id {
            return Err(RosterError::Invalid("statement for another workspace"));
        }
        if s.seq != self.seq + 1 || s.prev != self.hash {
            return Err(RosterError::Stale);
        }
        let signer_role = self.members.get(&s.signer_id).map(|m| m.role);
        let next = self.after(s);
        if !next.values().any(|m| m.role == RosterRole::Owner) {
            return Err(RosterError::Invalid("the workspace would have no owner"));
        }
        match s.kind {
            StatementKind::Genesis => {
                let lists_signer_as_owner = next
                    .get(&s.signer_id)
                    .is_some_and(|m| m.role == RosterRole::Owner);
                if !lists_signer_as_owner {
                    return Err(RosterError::NotAuthorized);
                }
            }
            StatementKind::SetMember | StatementKind::RemoveMember => {
                let target = s
                    .member
                    .as_ref()
                    .map(|m| m.user_id)
                    .or(s.user_id)
                    .expect("validated");
                let old = self.members.get(&target).map(|m| m.role);
                if s.kind == StatementKind::RemoveMember && old.is_none() {
                    return Err(RosterError::Invalid("not a member of the roster"));
                }
                let new = s.member.as_ref().map(|m| m.role);
                let touches_high =
                    old.is_some_and(RosterRole::is_high) || new.is_some_and(RosterRole::is_high);
                // Anyone may sign their own removal (leaving the workspace).
                let leaving = s.kind == StatementKind::RemoveMember && target == s.signer_id;
                let allowed = leaving
                    || match signer_role {
                        Some(RosterRole::Owner) => true,
                        Some(RosterRole::Admin) => !touches_high,
                        _ => false,
                    };
                if !allowed {
                    return Err(RosterError::NotAuthorized);
                }
            }
        }
        Ok(())
    }

    /// Applies a checked statement and its hash.
    pub fn apply(&mut self, s: &Statement, hash: String) {
        self.members = self.after(s);
        self.seq = s.seq;
        self.hash = hash;
    }

    fn after(&self, s: &Statement) -> BTreeMap<Uuid, RosterMember> {
        let mut members = self.members.clone();
        match s.kind {
            StatementKind::Genesis => {
                members = s
                    .members
                    .iter()
                    .flatten()
                    .map(|m| (m.user_id, m.clone()))
                    .collect();
            }
            StatementKind::SetMember => {
                if let Some(m) = &s.member {
                    members.insert(m.user_id, m.clone());
                }
            }
            StatementKind::RemoveMember => {
                if let Some(u) = s.user_id {
                    members.remove(&u);
                }
            }
        }
        members
    }

    /// Users who reach `environment_id` according to the roster.
    pub fn reach(&self, environment_id: Uuid) -> Vec<Uuid> {
        self.members
            .values()
            .filter(|m| m.role.is_high() || m.environment_ids.contains(&environment_id))
            .map(|m| m.user_id)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    fn member(n: u8, role: RosterRole, envs: Vec<Uuid>) -> RosterMember {
        RosterMember {
            user_id: id(n),
            email: format!("u{n}@example.test"),
            role,
            environment_ids: envs,
        }
    }

    fn stmt(seq: i64, prev: &str, kind: StatementKind, signer: u8) -> Statement {
        Statement {
            crypto_version: CRYPTO_VERSION,
            workspace_id: id(9),
            seq,
            prev: prev.into(),
            kind,
            signer_id: id(signer),
            signer_key_version: 1,
            issued_at: 1_800_000_000,
            members: None,
            member: None,
            user_id: None,
        }
    }

    fn genesis() -> (Roster, Statement) {
        let mut g = stmt(1, "", StatementKind::Genesis, 1);
        g.members = Some(vec![
            member(1, RosterRole::Owner, vec![]),
            member(2, RosterRole::Admin, vec![]),
            member(3, RosterRole::Member, vec![id(7)]),
        ]);
        g.validate().unwrap();
        let mut r = Roster::default();
        r.check(id(9), &g).unwrap();
        r.apply(&g, "a".repeat(64));
        (r, g)
    }

    #[test]
    fn canonical_form_sorts_keys_and_omits_absent_fields() {
        let (_, g) = genesis();
        let json = g.canonical_json();
        assert!(json.starts_with(
            "{\"crypto_version\":2,\"issued_at\":1800000000,\"kind\":\"genesis\",\"members\":["
        ));
        assert!(!json.contains("\"member\":") && !json.contains("\"user_id\":null"));
        assert!(!json.contains(' '));
        assert!(g.signed_bytes().starts_with(ROSTER_SIGNING_LABEL));
    }

    #[test]
    fn reach_comes_from_roles_and_environments() {
        let (r, _) = genesis();
        assert_eq!(r.reach(id(7)), vec![id(1), id(2), id(3)]);
        assert_eq!(r.reach(id(8)), vec![id(1), id(2)]);
    }

    #[test]
    fn admins_manage_members_only_and_owners_everyone() {
        let (r, _) = genesis();
        let prev = r.hash.clone();
        // An admin adds a viewer: fine.
        let mut s = stmt(2, &prev, StatementKind::SetMember, 2);
        s.member = Some(member(4, RosterRole::Viewer, vec![id(7)]));
        assert_eq!(r.check(id(9), &s), Ok(()));
        // An admin promotes someone to admin: refused.
        s.member = Some(member(3, RosterRole::Admin, vec![]));
        assert_eq!(r.check(id(9), &s), Err(RosterError::NotAuthorized));
        // An admin removes the owner: refused.
        let mut rm = stmt(2, &prev, StatementKind::RemoveMember, 2);
        rm.user_id = Some(id(1));
        assert!(r.check(id(9), &rm).is_err());
        // Anyone may sign their own removal.
        let mut leave = stmt(2, &prev, StatementKind::RemoveMember, 3);
        leave.user_id = Some(id(3));
        assert_eq!(r.check(id(9), &leave), Ok(()));
        // A member signs anything else: refused.
        let mut by_member = stmt(2, &prev, StatementKind::SetMember, 3);
        by_member.member = Some(member(3, RosterRole::Member, vec![id(7), id(8)]));
        assert_eq!(r.check(id(9), &by_member), Err(RosterError::NotAuthorized));
        // The owner promotes: fine.
        let mut by_owner = stmt(2, &prev, StatementKind::SetMember, 1);
        by_owner.member = Some(member(3, RosterRole::Admin, vec![]));
        assert_eq!(r.check(id(9), &by_owner), Ok(()));
    }

    #[test]
    fn chain_order_and_last_owner_hold() {
        let (r, _) = genesis();
        let mut s = stmt(2, &"b".repeat(64), StatementKind::RemoveMember, 1);
        s.user_id = Some(id(3));
        assert_eq!(r.check(id(9), &s), Err(RosterError::Stale), "wrong prev");
        s.prev = r.hash.clone();
        s.seq = 3;
        assert_eq!(r.check(id(9), &s), Err(RosterError::Stale), "gap");
        let mut last_owner = stmt(2, &r.hash, StatementKind::SetMember, 1);
        last_owner.member = Some(member(1, RosterRole::Admin, vec![]));
        assert!(matches!(
            r.check(id(9), &last_owner),
            Err(RosterError::Invalid(_))
        ));
    }

    #[test]
    fn shapes_are_strict() {
        let mut g = stmt(1, "", StatementKind::Genesis, 1);
        g.members = Some(vec![
            member(2, RosterRole::Owner, vec![]),
            member(1, RosterRole::Owner, vec![]),
        ]);
        assert!(g.validate().is_err(), "unsorted members");
        g.members = Some(vec![member(1, RosterRole::Owner, vec![id(7)])]);
        assert!(g.validate().is_err(), "owner with environments");
        let mut upper = member(1, RosterRole::Owner, vec![]);
        upper.email = "Upper@Example.test".into();
        g.members = Some(vec![upper]);
        assert!(g.validate().is_err(), "uppercase email");
        let mut s = stmt(2, "", StatementKind::SetMember, 1);
        s.member = Some(member(1, RosterRole::Owner, vec![]));
        assert!(s.validate().is_err(), "non-genesis needs prev");
    }

    #[test]
    fn a_genesis_must_name_its_signer_owner() {
        let mut g = stmt(1, "", StatementKind::Genesis, 2);
        g.members = Some(vec![
            member(1, RosterRole::Owner, vec![]),
            member(2, RosterRole::Admin, vec![]),
        ]);
        g.validate().unwrap();
        assert_eq!(
            Roster::default().check(id(9), &g),
            Err(RosterError::NotAuthorized)
        );
    }
}

#[cfg(test)]
mod revision_builders {
    use crate::*;
    use uuid::Uuid;

    fn id(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    #[test]
    fn key_binding_message_is_labelled_canonical_json() {
        let m = key_binding_message(2, id(1), 3, &[7; 32], 1);
        let (label, json) = m.split_at(KEY_BINDING_LABEL.len());
        assert_eq!(label, KEY_BINDING_LABEL);
        assert_eq!(
            std::str::from_utf8(json).unwrap(),
            format!(
                "{{\"crypto_version\":2,\"purpose\":\"oqalis-key-binding\",\"signing_key_version\":1,\"user_id\":\"{}\",\"user_key_version\":3,\"user_public_key\":\"{}\"}}",
                id(1),
                encode_b64url(&[7; 32])
            )
        );
        let r = signing_rotation_message(2, id(1), 2, &[9; 32]);
        assert!(r.starts_with(SIGNING_ROTATION_LABEL));
        assert!(r.ends_with(format!("\"new_version\":2,\"user_id\":\"{}\"}}", id(1)).as_bytes()));
    }

    #[test]
    fn endorsement_and_v2_update_info_have_sorted_keys() {
        let e = deposit_endorsement_info(&EndorsementContext {
            crypto_version: 2,
            workspace_id: id(1),
            environment_id: id(2),
            deposit_key_version: 4,
            endorser_id: id(3),
            endorser_key_version: 1,
            recipient_id: id(5),
            recipient_key_version: 2,
        });
        let keys: Vec<String> =
            serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&e)
                .unwrap()
                .keys()
                .cloned()
                .collect();
        let s = String::from_utf8(e).unwrap();
        let order: Vec<&str> = keys.iter().map(|k| k.as_str()).collect();
        let mut sorted = order.clone();
        sorted.sort();
        assert_eq!(order, sorted);
        assert!(s.contains("\"purpose\":\"oqalis-deposit-key-endorsement\""));
        assert!(s.starts_with("{\"crypto_version\":2,\"deposit_key_version\":4,\"endorser_id\""));

        let c = UpdateContext {
            crypto_version: 2,
            workspace_id: id(1),
            project_id: id(6),
            environment_id: id(2),
            deposit_key_version: 4,
            update_id: id(7),
            sender_user_id: id(3),
            sender_key_version: 1,
        };
        let v2 = String::from_utf8(pending_update_info_v2(&c, 1_800_000_000)).unwrap();
        assert!(v2.starts_with("{\"created_at\":1800000000,\"crypto_version\":2,"));
        assert_eq!(
            v2.replacen("\"created_at\":1800000000,", "", 1)
                .into_bytes(),
            pending_update_info(&c),
            "v2 is v1 plus created_at"
        );
    }

    #[test]
    fn freshness_honours_ttl_and_skew() {
        let now = 1_800_000_000;
        assert!(update_is_fresh(now, now));
        assert!(update_is_fresh(now - UPDATE_TTL_SECS, now));
        assert!(!update_is_fresh(now - UPDATE_TTL_SECS - 1, now));
        assert!(update_is_fresh(now + UPDATE_CLOCK_SKEW_SECS, now));
        assert!(!update_is_fresh(now + UPDATE_CLOCK_SKEW_SECS + 1, now));
    }

    #[test]
    fn the_v3_code_covers_the_approver_key() {
        let a = link_sas_v3(id(1), &[1; 32], &[2; 16], &[3; 32]);
        let b = link_sas_v3(id(1), &[1; 32], &[2; 16], &[4; 32]);
        assert_ne!(a, b);
        assert_eq!(a.len(), 6);
        assert_ne!(
            a,
            link_sas(id(1), &[1; 32], &[2; 16]),
            "a separate label from v1"
        );
    }
}
