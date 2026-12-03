//! Delivery-service checks (prototype, not deployed). The service holds no group secrets. It
//! rebuilds the group's public state (members, roles, tree) from the signed group info it already
//! publishes, verifies a submitted commit or leave request with OpenMLS, and runs exactly the
//! membership checks members run (`authorize`, `check_standalone_proposal`). A commit that members
//! would refuse is therefore refused before it is accepted for an epoch, so it cannot freeze the
//! group.
//!
//! Not covered (the service cannot see them): the encrypted path secrets in a commit and the
//! encrypted key material of a self-join, the membership tag, the confirmation tag and the
//! external-join key published in group info. A member or joiner who deliberately breaks one can
//! still produce a commit the service accepts and members cannot apply. Members recover by
//! `Client::rejoin` (their own leaf, same signing key), which these checks accept.

use crate::*;

/// Largest group the service accepts (the product cap is staged 100 -> 500 -> 1,000).
pub const MAX_MEMBERS: usize = 1000;

fn public_group(provider: &Provider, info: &[u8]) -> R<PublicGroup> {
    let vgi = match parse(info)? {
        MlsMessageBodyIn::GroupInfo(g) => g,
        _ => return Err(Error("not group info".into())),
    };
    let tree = vgi.extensions().ratchet_tree().ctx("ratchet tree in group info")?.ratchet_tree().clone();
    let (pg, _) = PublicGroup::from_external(provider.crypto(), provider.storage(), tree, vgi, ProposalStore::new())
        .ctx("group info")?;
    read_policy(pg.group_context().extensions())?;
    if pg.members().count() > MAX_MEMBERS {
        return Err(Error("group is larger than the service allows".into()));
    }
    Ok(pg)
}

fn view(pg: &PublicGroup) -> R<View> {
    View::new(pg.group_context().extensions(), pg.members().map(|m| (m.index.u32(), m.credential.serialized_content().to_vec(), m.signature_key)))
}

fn public_message(bytes: &[u8]) -> R<ProtocolMessage> {
    let p = MlsMessageIn::tls_deserialize_exact(bytes).ctx("message")?.try_into_protocol_message().ctx("not a group message")?;
    match p {
        ProtocolMessage::PublicMessage(_) => Ok(p),
        ProtocolMessage::PrivateMessage(_) => Err(Error("commits and leave requests must be signed public messages".into())),
    }
}

/// What an accepted commit changes that the service needs for access control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    pub epoch: u64,
    /// Identity of a self-joining (or rejoining) member; None for a member's commit.
    pub joiner: Option<Vec<u8>>,
    /// Identities the commit adds (a Welcome may only go to these).
    pub added: Vec<Vec<u8>>,
    /// Joining mode after the commit (true: anyone with the group code may self-join).
    pub open: bool,
    /// E03: password mode after the commit (self-join with a password proof).
    pub password: bool,
    /// E01-c3: the committer's identity (member commits and self-joins alike) and its role in the
    /// policy before the commit, and the members this committer itself removed (not leave requests
    /// applied by it): only these can be banned with the commit.
    pub committer: Vec<u8>,
    pub committer_role: u8,
    pub removed_by_committer: Vec<Vec<u8>>,
    /// Stage 4: message retention code in the policy after the commit.
    pub retention: u8,
}

impl Accepted {
    /// u8 mode (0 closed, 1 open, 3 password; checkers before E03 send only 0/1) | u8 joiner length | joiner | u16 count | count x (u8 length | identity)
    /// then (E01-c3) u8 committer role | u8 length | committer | u16 count | count x (u8 length | identity)
    /// then (Stage 4) u8 retention code
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![mode_byte(self.open, self.password)];
        let j = self.joiner.as_deref().unwrap_or(&[]);
        out.push(j.len() as u8);
        out.extend_from_slice(j);
        let list = |out: &mut Vec<u8>, ids: &[Vec<u8>]| {
            out.extend_from_slice(&(ids.len() as u16).to_be_bytes());
            for a in ids {
                out.push(a.len() as u8);
                out.extend_from_slice(a);
            }
        };
        list(&mut out, &self.added);
        out.push(self.committer_role);
        out.push(self.committer.len() as u8);
        out.extend_from_slice(&self.committer);
        list(&mut out, &self.removed_by_committer);
        out.push(self.retention);
        out
    }
}

/// Identity (the credential's label, e.g. a Hat code) of a published key package, after verifying
/// its signature. The service checks that it belongs to the publishing account.
pub fn key_package_identity(kp: &[u8]) -> R<Vec<u8>> {
    let p = Provider::default();
    let kp = match parse(kp)? {
        MlsMessageBodyIn::KeyPackage(k) => k,
        _ => return Err(Error("not a key package".into())),
    };
    let kp = kp.validate(p.crypto(), ProtocolVersion::Mls10).ctx("key package invalid")?;
    Ok(kp.leaf_node().credential().serialized_content().to_vec())
}

/// A new group: valid signed group info at epoch 0 with one member, who holds the owner role.
/// Returns the creator's identity and whether the group is open.
/// Mode byte the service stores: 0 closed, 1 open, 3 password.
pub fn mode_byte(open: bool, password: bool) -> u8 {
    if password { 3 } else { open as u8 }
}

/// The second value is the mode byte (see `mode_byte`).
pub fn check_create_details(info: &[u8]) -> R<(Vec<u8>, u8)> {
    check_create_full(info).map(|(c, m, _)| (c, m))
}

/// Creator, mode byte and (Stage 4) retention code.
pub fn check_create_full(info: &[u8]) -> R<(Vec<u8>, u8, u8)> {
    let p = Provider::default();
    let pg = public_group(&p, info)?;
    let v = view(&pg)?;
    if pg.group_context().epoch().as_u64() != 0 || v.members.len() != 1 {
        return Err(Error("a new group has exactly its owner at epoch 0".into()));
    }
    if v.policy.owner() != Some(v.members[0].1.as_slice()) {
        return Err(Error("policy: the creator must be the owner".into()));
    }
    Ok((v.members[0].1.clone(), mode_byte(v.policy.mode == MODE_OPEN, v.policy.mode == MODE_PASSWORD), v.policy.retention))
}

pub fn check_create(info: &[u8]) -> R<()> {
    check_create_details(info).map(|_| ())
}

/// E01-b2: checks an access-key registration against the group info the service stores for the
/// current epoch: `member` (its identity) is a current member and signed (group, epoch, key) with
/// its MLS signature key, and `epoch` is that group info's epoch. Grants nothing by itself; the
/// service then accepts requests signed with `key` for this epoch.
pub fn check_access_registration(info: &[u8], member: &[u8], epoch: u64, key: &[u8], signature: &[u8]) -> R<()> {
    let p = Provider::default();
    let pg = public_group(&p, info)?;
    if pg.group_context().epoch().as_u64() != epoch {
        return Err(Error("registration is not for the current epoch".into()));
    }
    if key.len() != 32 {
        return Err(Error("access key length".into()));
    }
    let gid = pg.group_context().group_id().as_slice().to_vec();
    let signer = view(&pg)?
        .members
        .into_iter()
        .find(|m| m.1 == member)
        .ok_or_else(|| Error("not a member".into()))?;
    let scheme = pg.group_context().ciphersuite().signature_algorithm();
    p.crypto()
        .verify_signature(scheme, &crate::access::registration_message(&gid, epoch, key), &signer.2, signature)
        .map_err(|_| Error("registration signature".into()))
}

/// Identities (member ids) of the current members, from the group info the service stores.
/// Used only to address content-free push notifications; it grants nothing.
pub fn group_members(info: &[u8]) -> R<Vec<Vec<u8>>> {
    let p = Provider::default();
    let pg = public_group(&p, info)?;
    Ok(view(&pg)?.members.into_iter().map(|m| m.1).collect())
}

/// E01-f: the group's owner (member id) in this group info, as its policy states it.
pub fn group_owner(info: &[u8]) -> R<Vec<u8>> {
    let p = Provider::default();
    let pg = public_group(&p, info)?;
    let v = view(&pg)?;
    let owner = v.policy.owner().ok_or_else(|| Error("policy: no owner".into()))?.to_vec();
    if !v.members.iter().any(|m| m.1 == owner) {
        return Err(Error("policy: owner is not a member".into()));
    }
    Ok(owner)
}

/// Stage 4: `member`'s role in this group info's policy (0 when it is not a current member). The
/// service uses it to allow a moderator's message removal; it grants nothing else.
pub fn group_role(info: &[u8], member: &[u8]) -> R<u8> {
    let p = Provider::default();
    let pg = public_group(&p, info)?;
    let v = view(&pg)?;
    Ok(if v.members.iter().any(|m| m.1 == member) { v.policy.role(member) } else { 0 })
}

/// Stage 4: the policy in a signed group info (verified like the service verifies it). A joiner
/// shows the retention before joining from this; joining itself verifies everything again.
pub fn group_policy(info: &[u8]) -> R<Policy> {
    let p = Provider::default();
    let pg = public_group(&p, info)?;
    read_policy(pg.group_context().extensions())
}

/// u16 count | count x (u8 length | identity)
pub fn encode_identities(ids: &[Vec<u8>]) -> R<Vec<u8>> {
    let mut out = (ids.len() as u16).to_be_bytes().to_vec();
    for id in ids {
        if id.is_empty() || id.len() > 255 {
            return Err(Error("identity length".into()));
        }
        out.push(id.len() as u8);
        out.extend_from_slice(id);
    }
    Ok(out)
}


fn add_proposal(p: &Provider, pg: &mut PublicGroup, wire: &[u8]) -> R<()> {
    let processed = pg.process_message(p.crypto(), public_message(wire)?).ctx("proposal")?;
    let sender = processed.credential().serialized_content().to_vec();
    match processed.into_content() {
        ProcessedMessageContent::ProposalMessage(q) => {
            check_standalone_proposal(&view(pg)?, &q, &sender)?;
            pg.add_proposal(p.storage(), *q).ctx("store proposal")
        }
        _ => Err(Error("not a proposal".into())),
    }
}

/// A leave request for the current epoch (`info` is the current group info).
pub fn check_proposal(info: &[u8], wire: &[u8]) -> R<()> {
    let p = Provider::default();
    let mut pg = public_group(&p, info)?;
    add_proposal(&p, &mut pg, wire)
}

/// A commit for the current epoch. `proposals` are the leave requests already accepted in this
/// epoch (a commit may include them by reference). `next_info` is the group info the committer
/// publishes for the new epoch: it must describe exactly the state the commit creates. Returns
/// the new epoch.
pub fn check_commit(info: &[u8], proposals: &[&[u8]], commit: &[u8], next_info: &[u8]) -> R<u64> {
    check_commit_details(info, proposals, commit, next_info).map(|a| a.epoch)
}

pub fn check_commit_details(info: &[u8], proposals: &[&[u8]], commit: &[u8], next_info: &[u8]) -> R<Accepted> {
    let p = Provider::default();
    let mut pg = public_group(&p, info)?;
    for w in proposals {
        add_proposal(&p, &mut pg, w)?;
    }
    let msg = public_message(commit)?;
    if msg.content_type() != ContentType::Commit {
        return Err(Error("not a commit".into()));
    }
    let processed = pg.process_message(p.crypto(), msg).ctx("commit")?;
    let committer = match processed.sender() {
        Sender::Member(l) => Some(l.u32()),
        Sender::NewMemberCommit => None,
        _ => return Err(Error("commit from a non-member".into())),
    };
    let identity = processed.credential().serialized_content().to_vec();
    let (aad, msg_epoch, gid) = (processed.aad().to_vec(), processed.epoch().as_u64(), pg.group_id().as_slice().to_vec());
    let staged = match processed.into_content() {
        ProcessedMessageContent::StagedCommitMessage(s) => s,
        _ => return Err(Error("not a commit".into())),
    };
    let before = view(&pg)?;
    let join = committer.is_none().then_some(JoinContext { gid: &gid, epoch: msg_epoch, aad: &aad });
    authorize(&before, &staged, committer.is_none().then_some(identity.as_slice()), committer, join)?;
    let committer_role = before.policy.role(&identity);
    let mut removed_by_committer = Vec::new();
    if let Some(c) = committer {
        for r in staged.remove_proposals() {
            if let Sender::Member(l) = r.sender() {
                let target = before.ident(r.remove_proposal().removed())?;
                if l.u32() == c && target != identity {
                    removed_by_committer.push(target);
                }
            }
        }
    }
    let added: Vec<Vec<u8>> = staged
        .add_proposals()
        .map(|a| a.add_proposal().key_package().leaf_node().credential().serialized_content().to_vec())
        .collect();
    pg.merge_commit(p.storage(), *staged).ctx("apply commit")?;

    let p2 = Provider::default();
    let next = public_group(&p2, next_info)?;
    let ctx = |g: &PublicGroup| g.group_context().tls_serialize_detached().ctx("group context");
    let tag = |g: &PublicGroup| g.confirmation_tag().tls_serialize_detached().ctx("confirmation tag");
    if ctx(&next)? != ctx(&pg)? || tag(&next)? != tag(&pg)? {
        return Err(Error("group info does not match the commit".into()));
    }
    let after = read_policy(pg.group_context().extensions())?;
    let (open, password) = (after.mode == MODE_OPEN, after.mode == MODE_PASSWORD);
    Ok(Accepted {
        epoch: pg.group_context().epoch().as_u64(),
        joiner: committer.is_none().then_some(identity.clone()),
        added,
        open,
        password,
        committer: identity,
        committer_role,
        removed_by_committer,
        retention: after.retention,
    })
}
