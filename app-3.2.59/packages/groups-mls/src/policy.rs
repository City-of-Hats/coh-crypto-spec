//! Group policy carried in a group-context extension, so every member sees the same roles and
//! checks every commit against them before accepting the next epoch (GP03: a server alone can
//! never change membership or roles).
//!
//! Encoding (canonical, rejected otherwise):
//!   v1: u8 1 | u8 mode | u16 count | count x (u8 role | u8 len | identity)   (maximum 1,000)
//!   v2: u8 2 | u8 mode | u16 max | u16 count | entries as v1                   (maximum below 1,000)
//!   v3: u8 3 | u8 mode=3 | u16 max | 32 password key | u16 count | entries      (password groups)
//!   v4: u8 4 | u8 mode | u16 max | u8 retention | u8 flags | [32 password key if flags & 1]
//!       | [u8 len | offered owner if flags & 2] | u16 count | entries
//!       (Stage 4: only when retention is set or ownership is offered; otherwise v1–v3)
//! sorted by identity, no duplicates, roles 2..=4 only (unlisted members are role 1), exactly one
//! owner. A group at the default maximum keeps the v1 encoding so earlier clients still read it.

use crate::Error;

pub const POLICY_EXTENSION: u16 = 0xff01;

pub const ROLE_MEMBER: u8 = 1;
pub const ROLE_MODERATOR: u8 = 2;
pub const ROLE_ADMIN: u8 = 3;
pub const ROLE_OWNER: u8 = 4;

/// Anyone holding the group info may self-join (public joining; P04).
pub const MODE_OPEN: u8 = 1;
/// Only admins add members (invitation/contact admission); external joins are refused.
pub const MODE_CLOSED: u8 = 2;
/// E03: self-join with a proof made from the group password (signed by the key in the policy).
pub const MODE_PASSWORD: u8 = 3;

/// Stage 4 retention codes (plan §10.1): 0 Off, 1 one hour, 2 12 hours, 3 24 hours, 4 7 days,
/// 5 14 days, 6 one month, 7 3 months, 8 6 months, 9 one year.
pub const RETENTION_OFF: u8 = 0;
pub const RETENTION_MAX: u8 = 9;

const MAX_ROLES: usize = 1000;
/// Most members a group can have (plan §11.1), and the default maximum.
pub const MAX_MEMBERS: u16 = 1000;
/// Smallest maximum an owner can set (the owner and one other member).
pub const MIN_MAX_MEMBERS: u16 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub mode: u8,
    /// (identity, role) for roles above member, sorted by identity.
    pub roles: Vec<(Vec<u8>, u8)>,
    /// Members allowed at most (owner included). Members and the service refuse any commit that
    /// would exceed it, so racing joins cannot overfill the last slot (one commit per epoch).
    pub max: u16,
    /// Password groups: the public key a joiner's password-derived key must sign with.
    pub password_key: Option<[u8; 32]>,
    /// Stage 4: message retention code for newly sent messages (`RETENTION_OFF` = no expiry).
    pub retention: u8,
    /// Stage 4: the member the owner offered ownership to, until it accepts or declines.
    pub offer: Option<Vec<u8>>,
}

fn bad(what: &str) -> Error {
    Error(format!("policy: {what}"))
}

impl Policy {
    pub fn new(owner: &[u8], mode: u8) -> Self {
        Policy { mode, roles: vec![(owner.to_vec(), ROLE_OWNER)], max: MAX_MEMBERS, password_key: None, retention: RETENTION_OFF, offer: None }
    }

    pub fn role(&self, identity: &[u8]) -> u8 {
        self.roles
            .iter()
            .find(|(i, _)| i == identity)
            .map(|(_, r)| *r)
            .unwrap_or(ROLE_MEMBER)
    }

    pub fn owner(&self) -> Option<&[u8]> {
        self.roles.iter().find(|(_, r)| *r == ROLE_OWNER).map(|(i, _)| i.as_slice())
    }

    /// Returns a copy with `identity` set to `role` (role 1 removes the entry).
    pub fn with_role(&self, identity: &[u8], role: u8) -> Self {
        let mut roles: Vec<_> = self.roles.iter().filter(|(i, _)| i != identity).cloned().collect();
        if role > ROLE_MEMBER {
            roles.push((identity.to_vec(), role));
        }
        roles.sort();
        Policy { roles, ..self.clone() }
    }

    /// Stage 4: copy with another retention code (applies to messages sent afterwards).
    pub fn with_retention(&self, retention: u8) -> Self {
        Policy { retention, ..self.clone() }
    }

    /// Stage 4: copy with ownership offered to `identity` (None withdraws the offer).
    pub fn with_offer(&self, identity: Option<&[u8]>) -> Self {
        Policy { offer: identity.map(|i| i.to_vec()), ..self.clone() }
    }

    /// Stage 4: the policy once the offered member accepts: it becomes the owner, the previous owner
    /// an ordinary member, and the offer is cleared.
    pub fn accepted_offer(&self) -> Option<Self> {
        let new_owner = self.offer.clone()?;
        let old = self.owner()?.to_vec();
        Some(self.with_role(&old, ROLE_MEMBER).with_role(&new_owner, ROLE_OWNER).with_offer(None))
    }

    /// Returns a copy with a different maximum number of members.
    pub fn with_max(&self, max: u16) -> Self {
        Policy { max, ..self.clone() }
    }

    /// Password mode with this password key (owner sets or replaces the password).
    pub fn with_password(&self, key: [u8; 32]) -> Self {
        Policy { mode: MODE_PASSWORD, password_key: Some(key), ..self.clone() }
    }

    /// Public or closed mode (drops any password key).
    pub fn with_mode(&self, mode: u8) -> Self {
        Policy { mode, password_key: None, ..self.clone() }
    }

    pub fn validate(&self) -> Result<(), Error> {
        if !matches!(self.mode, MODE_OPEN | MODE_CLOSED | MODE_PASSWORD) {
            return Err(bad("mode"));
        }
        if (self.mode == MODE_PASSWORD) != self.password_key.is_some() {
            return Err(bad("password key"));
        }
        if !(MIN_MAX_MEMBERS..=MAX_MEMBERS).contains(&self.max) {
            return Err(bad("maximum members"));
        }
        if self.roles.len() > MAX_ROLES {
            return Err(bad("too many roles"));
        }
        let mut owners = 0;
        for (i, (id, role)) in self.roles.iter().enumerate() {
            if id.is_empty() || id.len() > 255 || !(ROLE_MODERATOR..=ROLE_OWNER).contains(role) {
                return Err(bad("entry"));
            }
            if i > 0 && self.roles[i - 1].0 >= *id {
                return Err(bad("order"));
            }
            owners += (*role == ROLE_OWNER) as usize;
        }
        if owners != 1 {
            return Err(bad("exactly one owner"));
        }
        if self.retention > RETENTION_MAX {
            return Err(bad("retention"));
        }
        if let Some(o) = &self.offer {
            if o.is_empty() || o.len() > 255 || Some(o.as_slice()) == self.owner() {
                return Err(bad("offer"));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let m = self.max.to_be_bytes();
        let mut out = if self.retention != RETENTION_OFF || self.offer.is_some() {
            let flags = self.password_key.is_some() as u8 | (self.offer.is_some() as u8) << 1;
            let mut o = vec![4, self.mode, m[0], m[1], self.retention, flags];
            if let Some(k) = &self.password_key {
                o.extend_from_slice(k);
            }
            if let Some(f) = &self.offer {
                o.push(f.len() as u8);
                o.extend_from_slice(f);
            }
            o
        } else if let Some(k) = &self.password_key {
            let mut o = vec![3, self.mode, m[0], m[1]];
            o.extend_from_slice(k);
            o
        } else if self.max == MAX_MEMBERS {
            vec![1, self.mode]
        } else {
            vec![2, self.mode, m[0], m[1]]
        };
        out.extend_from_slice(&(self.roles.len() as u16).to_be_bytes());
        for (id, role) in &self.roles {
            out.push(*role);
            out.push(id.len() as u8);
            out.extend_from_slice(id);
        }
        Ok(out)
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let (mut retention, mut offer) = (RETENTION_OFF, None);
        let (max, head, password_key) = match b.first() {
            Some(1) if b.len() >= 2 => (MAX_MEMBERS, 2, None),
            Some(2) if b.len() >= 4 => (u16::from_be_bytes([b[2], b[3]]), 4, None),
            Some(3) if b.len() >= 36 => (u16::from_be_bytes([b[2], b[3]]), 36, Some(<[u8; 32]>::try_from(&b[4..36]).unwrap())),
            Some(4) if b.len() >= 6 => {
                let (flags, mut at) = (b[5], 6);
                if flags & !3 != 0 {
                    return Err(bad("format"));
                }
                retention = b[4];
                let key = if flags & 1 != 0 {
                    let k = b.get(at..at + 32).ok_or_else(|| bad("truncated"))?;
                    at += 32;
                    Some(<[u8; 32]>::try_from(k).unwrap())
                } else {
                    None
                };
                if flags & 2 != 0 {
                    let n = *b.get(at).ok_or_else(|| bad("truncated"))? as usize;
                    offer = Some(b.get(at + 1..at + 1 + n).ok_or_else(|| bad("truncated"))?.to_vec());
                    at += 1 + n;
                }
                // v4 only when v1–v3 cannot express the policy (one encoding per policy).
                if retention == RETENTION_OFF && offer.is_none() {
                    return Err(bad("format"));
                }
                (u16::from_be_bytes([b[2], b[3]]), at, key)
            }
            _ => return Err(bad("format")),
        };
        // v2 is only for a maximum below the default (one encoding per policy).
        if head == 4 && max == MAX_MEMBERS {
            return Err(bad("format"));
        }
        if b.len() < head + 2 {
            return Err(bad("format"));
        }
        let n = u16::from_be_bytes([b[head], b[head + 1]]) as usize;
        let mut at = head + 2;
        let mut roles = Vec::with_capacity(n.min(MAX_ROLES));
        for _ in 0..n {
            if at + 2 > b.len() {
                return Err(bad("truncated"));
            }
            let (role, len) = (b[at], b[at + 1] as usize);
            at += 2;
            if at + len > b.len() {
                return Err(bad("truncated"));
            }
            roles.push((b[at..at + len].to_vec(), role));
            at += len;
        }
        if at != b.len() {
            return Err(bad("trailing bytes"));
        }
        let p = Policy { mode: b[1], roles, max, password_key, retention, offer };
        p.validate()?;
        Ok(p)
    }
}

/// What a commit changes, as seen by the policy check.
pub struct CommitView<'a> {
    /// Committer identity, or None for an external (self-join) commit.
    pub committer: Option<&'a [u8]>,
    /// Identity of the joiner for an external commit.
    pub joiner: Option<&'a [u8]>,
    pub adds: usize,
    /// (identity of the member who proposed the removal, identity removed).
    pub removes: Vec<(&'a [u8], &'a [u8])>,
    /// Set when the commit changes the group context extensions (owner only).
    pub new_policy: Option<Policy>,
    /// Proposal types other than add/remove/group-context-extensions (and external init for
    /// self-joins). Update proposals are refused: members refresh keys by committing.
    pub other_proposals: usize,
    /// External commit by an existing member rejoining with its own signing key (it replaces its
    /// old leaf). Used to recover when a member cannot apply a commit.
    pub resync: bool,
    /// Members in the group once this commit applies.
    pub members_after: usize,
    /// E03: a self-join carries a valid password proof for the group's current password key.
    pub password_proof: bool,
}

/// May `actor` remove `target`? Members may always remove themselves (leaving).
pub fn may_remove(p: &Policy, actor: &[u8], target: &[u8]) -> bool {
    if actor == target {
        return p.role(target) != ROLE_OWNER; // the owner transfers ownership before leaving
    }
    let (a, t) = (p.role(actor), p.role(target));
    match t {
        ROLE_OWNER => false,
        ROLE_ADMIN => a == ROLE_OWNER,
        ROLE_MODERATOR => a >= ROLE_ADMIN,
        _ => a >= ROLE_MODERATOR,
    }
}

pub fn check_commit(p: &Policy, c: &CommitView) -> Result<(), Error> {
    if c.other_proposals > 0 {
        return Err(bad("unsupported proposal type"));
    }
    if let Some(np) = &c.new_policy {
        if c.members_after > np.max as usize {
            return Err(bad("maximum below the current members"));
        }
    }
    if c.members_after > c.new_policy.as_ref().unwrap_or(p).max as usize {
        return Err(bad("group is full"));
    }
    match c.committer {
        None => {
            let joiner = c.joiner.ok_or_else(|| bad("external commit without joiner"))?;
            if c.resync {
                // Rejoining is not a new admission: allowed in any mode, for anyone with a role,
                // but it may only replace the joiner's own leaf and change nothing else.
                if c.adds > 0 || c.new_policy.is_some() || c.removes != [(joiner, joiner)] {
                    return Err(bad("a rejoin may only replace the member's own leaf"));
                }
                return Ok(());
            }
            match p.mode {
                MODE_OPEN => {}
                MODE_PASSWORD if c.password_proof => {}
                MODE_PASSWORD => return Err(bad("password proof missing or wrong")),
                _ => return Err(bad("group does not allow self-join")),
            }
            if c.adds > 0 || c.new_policy.is_some() {
                return Err(bad("external commit may only add the joiner"));
            }
            // No other removals. (A member who lost its signing key too is re-added by an admin.)
            if !c.removes.is_empty() {
                return Err(bad("external commit removes a member"));
            }
            let _ = joiner;
        }
        Some(who) => {
            if c.adds > 0 && p.role(who) < ROLE_ADMIN {
                return Err(bad("only admins add members"));
            }
            for (actor, target) in &c.removes {
                if !may_remove(p, actor, target) {
                    return Err(bad("removal not permitted"));
                }
                // A removal proposed by someone else is committed on their authority only if
                // the committer could also have made it; a member's own leave needs no rights.
                if actor != target && *actor != who {
                    return Err(bad("removal proposed by another member"));
                }
            }
            if let Some(np) = &c.new_policy {
                np.validate()?;
                if p.role(who) == ROLE_OWNER {
                    // Stage 4 (§7): ownership moves only when the offered member accepts.
                    if np.owner() != p.owner() {
                        return Err(bad("ownership moves only when the offered member accepts"));
                    }
                } else if p.offer.as_deref() == Some(who) {
                    // The offered member may only accept (exactly the accepted policy) or decline.
                    if Some(np) != p.accepted_offer().as_ref() && *np != p.with_offer(None) {
                        return Err(bad("an offered member may only accept or decline"));
                    }
                } else {
                    return Err(bad("only the owner changes roles or joining mode"));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_is_canonical() {
        let p = Policy::new(b"owner", MODE_OPEN).with_role(b"adm", ROLE_ADMIN).with_role(b"mod", ROLE_MODERATOR);
        let e = p.encode().unwrap();
        assert_eq!(Policy::decode(&e).unwrap(), p);
        let mut t = e.clone();
        t.push(0);
        assert!(Policy::decode(&t).is_err());
        // Two owners, unsorted, role 1 entries and bad mode are all refused.
        let two = Policy { mode: 1, roles: vec![(b"a".to_vec(), 4), (b"b".to_vec(), 4)], max: MAX_MEMBERS, password_key: None, retention: 0, offer: None };
        assert!(two.encode().is_err());
        let unsorted = Policy { mode: 1, roles: vec![(b"b".to_vec(), 4), (b"a".to_vec(), 3)], max: MAX_MEMBERS, password_key: None, retention: 0, offer: None };
        assert!(unsorted.encode().is_err());
        let member = Policy { mode: 1, roles: vec![(b"a".to_vec(), 4), (b"b".to_vec(), 1)], max: MAX_MEMBERS, password_key: None, retention: 0, offer: None };
        assert!(member.encode().is_err());
        assert!(Policy { mode: 9, roles: vec![(b"a".to_vec(), 4)], max: MAX_MEMBERS, password_key: None, retention: 0, offer: None }.encode().is_err());
    }

    #[test]
    fn maximum_is_encoded_canonically() {
        let p = Policy::new(b"owner", MODE_CLOSED);
        assert_eq!(p.encode().unwrap()[0], 1, "default maximum keeps the v1 encoding");
        let small = p.with_max(20);
        let e = small.encode().unwrap();
        assert_eq!(e[0], 2);
        assert_eq!(Policy::decode(&e).unwrap(), small);
        let mut alt = e.clone();
        alt[2..4].copy_from_slice(&MAX_MEMBERS.to_be_bytes());
        assert!(Policy::decode(&alt).is_err(), "v2 cannot carry the default maximum");
        assert!(p.with_max(1).encode().is_err());
        assert!(p.with_max(1001).encode().is_err());
    }

    #[test]
    fn password_policy_is_encoded_canonically() {
        let p = Policy::new(b"owner", MODE_CLOSED).with_password([7; 32]).with_max(50);
        let e = p.encode().unwrap();
        assert_eq!((e[0], e[1]), (3, MODE_PASSWORD));
        assert_eq!(Policy::decode(&e).unwrap(), p);
        assert_eq!(Policy::decode(&e).unwrap().with_mode(MODE_OPEN).password_key, None);
        let no_key = Policy { password_key: None, ..p.clone() };
        assert!(no_key.encode().is_err(), "password mode needs a key");
        let key_open = Policy { mode: MODE_OPEN, ..p.clone() };
        assert!(key_open.encode().is_err(), "a key only in password mode");
    }

    #[test]
    fn stage4_retention_and_offer_encoding() {
        let p = Policy::new(b"owner", MODE_CLOSED);
        assert_eq!(p.encode().unwrap()[0], 1, "no retention and no offer keep the earlier encodings");
        for q in [p.with_retention(3), p.with_offer(Some(b"bob")), p.with_password([7; 32]).with_max(9).with_retention(9).with_offer(Some(b"bob"))] {
            let e = q.encode().unwrap();
            assert_eq!(e[0], 4);
            assert_eq!(Policy::decode(&e).unwrap(), q);
            let mut t = e.clone();
            t.push(0);
            assert!(Policy::decode(&t).is_err());
        }
        assert!(p.with_retention(10).encode().is_err());
        assert!(p.with_offer(Some(b"owner")).encode().is_err(), "the owner cannot be offered ownership");
        // v4 that v1 could express is refused (one encoding per policy).
        let mut alt = p.with_retention(1).encode().unwrap();
        alt[4] = 0;
        assert!(Policy::decode(&alt).is_err());
        let mut flags = p.with_retention(1).encode().unwrap();
        flags[5] = 4;
        assert!(Policy::decode(&flags).is_err());
        assert_eq!(p.with_password([1; 32]).with_retention(0).encode().unwrap()[0], 3);
    }

    #[test]
    fn stage4_offer_rules() {
        let p = Policy::new(b"o", MODE_OPEN).with_role(b"a", ROLE_ADMIN);
        let view = |who: &'static [u8], np: Policy| CommitView { committer: Some(who), joiner: None, adds: 0, removes: vec![], new_policy: Some(np),
            other_proposals: 0, resync: false, members_after: 3, password_proof: false };
        // The owner cannot hand over directly; it may offer and withdraw.
        assert!(check_commit(&p, &view(b"o", p.with_role(b"o", ROLE_ADMIN).with_role(b"b", ROLE_OWNER))).is_err());
        let offered = p.with_offer(Some(b"b"));
        assert!(check_commit(&p, &view(b"o", offered.clone())).is_ok());
        assert!(check_commit(&offered, &view(b"o", offered.with_offer(None))).is_ok());
        // Only the offered member accepts, and only with exactly the accepted policy.
        let accepted = offered.accepted_offer().unwrap();
        assert_eq!(accepted.owner(), Some(b"b".as_slice()));
        assert_eq!(accepted.role(b"o"), ROLE_MEMBER);
        assert!(check_commit(&offered, &view(b"b", accepted.clone())).is_ok());
        assert!(check_commit(&offered, &view(b"b", offered.with_offer(None))).is_ok(), "decline");
        assert!(check_commit(&offered, &view(b"a", accepted.clone())).is_err(), "not the offered member");
        assert!(check_commit(&offered, &view(b"b", accepted.with_role(b"o", ROLE_ADMIN))).is_err(), "anything else");
        assert!(check_commit(&offered, &view(b"b", accepted.with_retention(3))).is_err());
        assert!(check_commit(&offered, &view(b"b", offered.with_retention(3))).is_err());
        // Retention: owner only.
        assert!(check_commit(&p, &view(b"o", p.with_retention(4))).is_ok());
        assert!(check_commit(&p, &view(b"a", p.with_retention(4))).is_err());
    }

    #[test]
    fn removal_rights() {
        let p = Policy::new(b"o", MODE_OPEN).with_role(b"a", ROLE_ADMIN).with_role(b"m", ROLE_MODERATOR);
        assert!(may_remove(&p, b"m", b"x"));
        assert!(!may_remove(&p, b"m", b"a"));
        assert!(!may_remove(&p, b"a", b"o"));
        assert!(may_remove(&p, b"o", b"a"));
        assert!(!may_remove(&p, b"x", b"y"));
        assert!(may_remove(&p, b"x", b"x"));
        assert!(!may_remove(&p, b"o", b"o"));
    }
}
