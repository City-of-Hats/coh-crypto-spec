//! Groups v2 MLS core: a thin, typed wrapper over OpenMLS (RFC 9420).
//!
//! Prototype, not activated. One `Client` is one group-specific identity (GP02): callers create a
//! fresh client per membership. All state lives in an in-memory OpenMLS store that the caller can
//! export as bytes and keep in its own owner-encrypted storage; this crate never writes to disk and
//! holds no City of Hats account keys (GP07).
//!
//! Commit flow: `add`/`remove`/`update` stage a commit and return it. The caller submits it to the
//! delivery service; only when the service accepts it does the caller call `confirm`. If another
//! commit won the epoch, the caller calls `discard`, processes the winner, and retries. If the
//! service's reply is lost, the caller resubmits the same bytes; it never discards on a network
//! error.

use std::collections::HashMap;

use openmls::messages::group_info::GroupInfo;
use openmls::prelude::{tls_codec::*, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;

pub mod password;
pub mod policy;
pub mod server;
#[cfg(feature = "server-ffi")]
mod server_ffi;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub use policy::{Policy, MAX_MEMBERS, MODE_CLOSED, MODE_OPEN, MODE_PASSWORD, ROLE_ADMIN, ROLE_MEMBER, ROLE_MODERATOR, ROLE_OWNER};
use policy::{check_commit, CommitView, POLICY_EXTENSION};

#[cfg(not(feature = "pq"))]
type Provider = openmls_rust_crypto::OpenMlsRustCrypto;
#[cfg(feature = "pq")]
type Provider = openmls_libcrux_crypto::Provider;

/// Classical suite used unless the caller picks another (see `Client::new_with_suite`).
pub const DEFAULT_SUITE: u16 = 0x0001;
/// Keys for this many earlier epochs are kept, so messages sent just before a commit still open.
pub const MAX_PAST_EPOCHS: usize = 3;
const STATE_MAGIC: &[u8; 8] = b"COHMLS01";
const MAX_IDENTITY: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}

type R<T> = Result<T, Error>;

trait Ctx<T> {
    fn ctx(self, what: &str) -> R<T>;
}
impl<T, E: std::fmt::Debug> Ctx<T> for Result<T, E> {
    fn ctx(self, what: &str) -> R<T> {
        self.map_err(|e| Error(format!("{what}: {e:?}")))
    }
}
impl<T> Ctx<T> for Option<T> {
    fn ctx(self, what: &str) -> R<T> {
        self.ok_or_else(|| Error(format!("{what}: missing")))
    }
}

/// A commit (or external join) ready to submit to the delivery service.
#[derive(Debug, Clone)]
pub struct Outgoing {
    pub commit: Vec<u8>,
    /// Present when members were added: deliver to each new member.
    pub welcome: Option<Vec<u8>>,
    /// Signed group info (with the ratchet tree) for the epoch this commit creates; the service
    /// publishes it for later joiners when it accepts the commit.
    pub group_info: Option<Vec<u8>>,
    /// Epoch the commit applies to (the service accepts one commit per epoch).
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    Message { sender_leaf: u32, sender_identity: Vec<u8>, plaintext: Vec<u8> },
    /// A commit was applied. `removed_self` is true when this client was removed by it.
    Commit { epoch: u64, removed_self: bool },
    /// A proposal was stored for a later commit.
    Proposal,
    /// Our own application message or leave proposal echoed back by the service (nothing to do).
    Own,
    /// Our own commit, read back from the service log (it cannot be decrypted by its author).
    /// If `pending` and the service accepted our submission, call `confirm`. Without a pending
    /// commit the client lost track of an accepted commit and must be re-added by an admin.
    /// Avoid this by resubmitting the same bytes after a lost response (the service answers
    /// idempotently) and calling `discard` only after the service reports a stale epoch. Before
    /// `confirm`, compare the log entry with the `Outgoing.commit` bytes you submitted.
    OwnCommit { epoch: u64, pending: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub leaf: u32,
    pub identity: Vec<u8>,
    pub signature_key: Vec<u8>,
}

pub struct Client {
    provider: Provider,
    signer: SignatureKeyPair,
    identity: Vec<u8>,
    suite: Ciphersuite,
}

fn suite(id: u16) -> R<Ciphersuite> {
    let s = Ciphersuite::try_from(id).ctx("ciphersuite")?;
    Provider::default().crypto().supports(s).ctx("ciphersuite not supported")?;
    Ok(s)
}

fn caps() -> Capabilities {
    Capabilities::new(None, None, Some(&[ExtensionType::Unknown(POLICY_EXTENSION)]), None, None)
}

fn leaf_params() -> LeafNodeParameters {
    LeafNodeParameters::builder().with_capabilities(caps()).build()
}

fn policy_extensions(p: &Policy) -> R<Extensions<GroupContext>> {
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(POLICY_EXTENSION)],
            &[],
            &[],
        )),
        Extension::Unknown(POLICY_EXTENSION, UnknownExtension(p.encode()?)),
    ])
    .ctx("extensions")
}

pub(crate) fn read_policy(ext: &Extensions<GroupContext>) -> R<Policy> {
    Policy::decode(&ext.unknown(POLICY_EXTENSION).ctx("group policy")?.0)
}

/// Commits and proposals are signed but not encrypted (PublicMessage), so the delivery service can
/// run the same membership checks as members and refuse a commit before it can freeze the group.
/// Path secrets inside commits stay encrypted; application messages are always encrypted.
const WIRE_POLICY: WireFormatPolicy = PURE_PLAINTEXT_WIRE_FORMAT_POLICY;

fn create_config(s: Ciphersuite, p: &Policy) -> R<MlsGroupCreateConfig> {
    Ok(MlsGroupCreateConfig::builder()
        .ciphersuite(s)
        .capabilities(caps())
        .with_group_context_extensions(policy_extensions(p)?)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(WIRE_POLICY)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(20, 1000))
        .build())
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(WIRE_POLICY)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(20, 1000))
        .build()
}

fn wire(m: &MlsMessageOut) -> R<Vec<u8>> {
    m.tls_serialize_detached().ctx("serialize")
}

pub(crate) fn parse(bytes: &[u8]) -> R<MlsMessageBodyIn> {
    Ok(MlsMessageIn::tls_deserialize_exact(bytes).ctx("message")?.extract())
}

/// Reads group id and epoch from the public header of a commit or application message.
/// The delivery service uses the same fields to order commits (one per epoch).
pub fn message_header(bytes: &[u8]) -> R<(Vec<u8>, u64)> {
    let msg = MlsMessageIn::tls_deserialize_exact(bytes).ctx("message")?;
    let p = msg.try_into_protocol_message().ctx("not a group message")?;
    Ok((p.group_id().as_slice().to_vec(), p.epoch().as_u64()))
}

/// Our own marker in the client store (OpenMLS keys never start with this prefix).
fn heal_key(gid: &[u8]) -> Vec<u8> {
    [b"coh-groups-mls/heal/".as_slice(), gid].concat()
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take(&mut self, n: usize) -> R<&[u8]> {
        if self.0.len() < n {
            return Err(Error("state truncated".into()));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> R<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
    fn chunk(&mut self) -> R<Vec<u8>> {
        let n = self.u32()?;
        Ok(self.take(n)?.to_vec())
    }
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

/// What the membership checks need to know about a group, from a member's own state or from the
/// service's public view of it (same checks on both sides).
pub(crate) struct View {
    pub(crate) policy: Policy,
    /// (leaf, identity, signature key)
    pub(crate) members: Vec<(u32, Vec<u8>, Vec<u8>)>,
}

impl View {
    pub(crate) fn new(ext: &Extensions<GroupContext>, members: impl Iterator<Item = (u32, Vec<u8>, Vec<u8>)>) -> R<Self> {
        Ok(View { policy: read_policy(ext)?, members: members.collect() })
    }
    fn of_group(g: &MlsGroup) -> R<Self> {
        Self::new(g.extensions(), g.members().map(|m| (m.index.u32(), m.credential.serialized_content().to_vec(), m.signature_key)))
    }
    pub(crate) fn ident(&self, l: LeafNodeIndex) -> R<Vec<u8>> {
        self.member(l).map(|m| m.1.clone())
    }
    fn member(&self, l: LeafNodeIndex) -> R<&(u32, Vec<u8>, Vec<u8>)> {
        self.members.iter().find(|m| m.0 == l.u32()).ctx("unknown leaf")
    }
}

/// Only a member's own leave request is accepted as a standalone proposal, and never the owner's:
/// an owner's leave would make every later honest commit (which includes stored proposals)
/// unacceptable to peers. The owner transfers ownership first.
pub(crate) fn check_standalone_proposal(v: &View, p: &QueuedProposal, sender_identity: &[u8]) -> R<()> {
    let own_leave = match (p.proposal(), p.sender()) {
        (Proposal::Remove(r), Sender::Member(l)) => r.removed() == *l,
        _ => false,
    };
    if !own_leave {
        return Err(Error("policy: only leave proposals are accepted".into()));
    }
    if v.policy.role(sender_identity) == ROLE_OWNER {
        return Err(Error("policy: the owner cannot leave without a transfer".into()));
    }
    Ok(())
}

/// For a self-join: the group, the epoch the commit applies to and the commit's authenticated data
/// (where a password join proof travels).
pub(crate) struct JoinContext<'a> {
    pub(crate) gid: &'a [u8],
    pub(crate) epoch: u64,
    pub(crate) aad: &'a [u8],
}

pub(crate) fn authorize(v: &View, staged: &StagedCommit, joiner: Option<&[u8]>, committer: Option<u32>, join: Option<JoinContext<'_>>) -> R<()> {
    let deny = |w: &str| Err(Error(format!("policy: {w}")));
    let current = &v.policy;
    let ident = |l: LeafNodeIndex| v.ident(l);
    let members: Vec<Vec<u8>> = v.members.iter().map(|m| m.1.clone()).collect();
    let committer_id = match committer {
        Some(l) => Some(ident(LeafNodeIndex::new(l))?),
        None => None,
    };
    // Roles are keyed by identity, so identities must stay unique and never change: a path
    // leaf keeps its member's identity, and a newcomer may not reuse a current member's
    // identity or one that still holds a role.
    if let Some(leaf) = staged.update_path_leaf_node() {
        let expected = committer_id.as_deref().or(joiner).ctx("committer")?;
        if leaf.credential().serialized_content() != expected {
            return deny("a member's identity cannot change");
        }
    }
    // Removals first: a rejoin (external commit with the joiner's own signing key) replaces the
    // joiner's old leaf, which is the only removal an external commit may carry.
    let mut removes = Vec::new();
    let mut removed = Vec::new();
    let mut resync = false;
    for r in staged.remove_proposals() {
        let target_leaf = r.remove_proposal().removed();
        let target = ident(target_leaf)?;
        let actor = match (r.sender(), joiner) {
            (Sender::Member(l), _) => ident(*l)?,
            (Sender::NewMemberCommit, Some(j)) => {
                let new_key = staged.update_path_leaf_node().map(|l| l.signature_key().as_slice().to_vec());
                if target.as_slice() != j || new_key.as_deref() != Some(v.member(target_leaf)?.2.as_slice()) {
                    return deny("a self-join may only replace the joiner's own leaf");
                }
                resync = true;
                j.to_vec()
            }
            _ => return deny("removal from a non-member"),
        };
        removed.push(target.clone());
        removes.push((actor, target));
    }
    let staying: Vec<&Vec<u8>> = members.iter().filter(|m| !removed.contains(m)).collect();
    let mut newcomers: Vec<Vec<u8>> = Vec::new();
    for a in staged.add_proposals() {
        newcomers.push(a.add_proposal().key_package().leaf_node().credential().serialized_content().to_vec());
    }
    if let Some(j) = joiner {
        newcomers.push(j.to_vec());
    }
    for (i, n) in newcomers.iter().enumerate() {
        // A rejoining member keeps its identity and therefore its role.
        let keeps_role = resync && Some(n.as_slice()) == joiner;
        let offered = current.offer.as_deref() == Some(n.as_slice());
        if staying.contains(&n) || newcomers[..i].contains(n) || ((current.role(n) != ROLE_MEMBER || offered) && !keeps_role) {
            return deny("identity already in use");
        }
    }
    let mut other = 0;
    let mut context_change = false;
    for q in staged.queued_proposals() {
        match q.proposal().proposal_type() {
            ProposalType::Add | ProposalType::Remove => {}
            ProposalType::GroupContextExtensions => context_change = true,
            ProposalType::ExternalInit if joiner.is_some() => {}
            _ => other += 1,
        }
    }
    let next = read_policy(staged.group_context().extensions())?;
    if context_change {
        // Every role must belong to someone still in the group after this commit.
        let present = |id: &Vec<u8>| (members.contains(id) && !removed.contains(id)) || newcomers.contains(id);
        for (id, _) in &next.roles {
            if !present(id) {
                return deny("role for a non-member");
            }
        }
        // Stage 4: ownership can be offered only to someone already in the group and staying.
        if let Some(o) = &next.offer {
            if !present(o) || newcomers.contains(o) {
                return deny("ownership offered to a non-member");
            }
        }
    }
    let view = CommitView {
        committer: committer_id.as_deref(),
        joiner,
        adds: staged.add_proposals().count(),
        removes: removes.iter().map(|(a, t)| (a.as_slice(), t.as_slice())).collect(),
        new_policy: context_change.then_some(next),
        other_proposals: other,
        resync,
        members_after: staying.len() + newcomers.len(),
        password_proof: match (current.password_key, joiner, join, staged.update_path_leaf_node()) {
            (Some(pk), Some(j), Some(jc), Some(leaf)) => password::verify_join(&pk, jc.aad, jc.gid, jc.epoch, j, leaf.signature_key().as_slice()),
            _ => false,
        },
    };
    check_commit(current, &view)
}

impl Client {
    /// New group-specific identity. `identity` is the opaque label other members see
    /// (for example a random membership id, plus a Hat proof elsewhere in visible-Hat mode).
    pub fn new(identity: &[u8]) -> R<Self> {
        Self::new_with_suite(identity, DEFAULT_SUITE)
    }

    pub fn new_with_suite(identity: &[u8], suite_id: u16) -> R<Self> {
        if identity.is_empty() || identity.len() > MAX_IDENTITY {
            return Err(Error("identity length".into()));
        }
        let suite = suite(suite_id)?;
        let provider = Provider::default();
        let signer = SignatureKeyPair::new(suite.signature_algorithm()).ctx("signature key")?;
        signer.store(provider.storage()).ctx("store signature key")?;
        Ok(Client { provider, signer, identity: identity.to_vec(), suite })
    }

    /// Exports the complete client state (keys and all groups) for the caller to encrypt and keep.
    pub fn export_state(&self) -> Vec<u8> {
        let mut out = STATE_MAGIC.to_vec();
        out.extend_from_slice(&u16::from(self.suite).to_be_bytes());
        put(&mut out, &self.identity);
        put(&mut out, self.signer.public());
        let values = self.provider.storage().values.read().unwrap();
        let mut entries: Vec<_> = values.iter().collect();
        entries.sort();
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (k, v) in entries {
            put(&mut out, k);
            put(&mut out, v);
        }
        out
    }

    pub fn import_state(bytes: &[u8]) -> R<Self> {
        let mut r = Reader(bytes);
        if r.take(8)? != STATE_MAGIC {
            return Err(Error("state format".into()));
        }
        let suite = suite(u16::from_be_bytes(r.take(2)?.try_into().unwrap()))?;
        let identity = r.chunk()?;
        let public = r.chunk()?;
        let n = r.u32()?;
        let mut map = HashMap::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            let k = r.chunk()?;
            let v = r.chunk()?;
            map.insert(k, v);
        }
        if !r.0.is_empty() {
            return Err(Error("state trailing bytes".into()));
        }
        let provider = Provider::default();
        *provider.storage().values.write().unwrap() = map;
        let signer = SignatureKeyPair::read(provider.storage(), &public, suite.signature_algorithm())
            .ctx("signature key in state")?;
        Ok(Client { provider, signer, identity, suite })
    }

    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    pub fn signature_key(&self) -> &[u8] {
        self.signer.public()
    }

    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.identity.clone()).into(),
            signature_key: self.signer.public().to_vec().into(),
        }
    }

    fn group(&self, gid: &[u8]) -> R<MlsGroup> {
        MlsGroup::load(self.provider.storage(), &GroupId::from_slice(gid))
            .ctx("load group")?
            .ctx("unknown group")
    }

    /// A key package for an admin to add this client (one per add; it is consumed on join).
    pub fn key_package(&self) -> R<Vec<u8>> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(caps())
            .build(self.suite, &self.provider, &self.signer, self.credential())
            .ctx("key package")?;
        let msg: MlsMessageOut = bundle.key_package().clone().into();
        wire(&msg)
    }

    /// Creates a group with this client as owner. `mode`: MODE_OPEN (self-join) or MODE_CLOSED.
    pub fn create_group(&self, gid: &[u8], mode: u8) -> R<()> {
        self.create_group_with(gid, Policy::new(&self.identity, mode))
    }

    /// E03: a new password group; `password_key` is `password::public_key(K)`.
    pub fn create_group_password(&self, gid: &[u8], password_key: [u8; 32]) -> R<()> {
        self.create_group_with(gid, Policy::new(&self.identity, MODE_CLOSED).with_password(password_key))
    }

    fn create_group_with(&self, gid: &[u8], policy: Policy) -> R<()> {
        if gid.is_empty() || gid.len() > 64 {
            return Err(Error("group id length".into()));
        }
        MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &create_config(self.suite, &policy)?,
            GroupId::from_slice(gid),
            self.credential(),
        )
        .ctx("create group")?;
        Ok(())
    }

    /// Wraps a freshly staged commit. With `check`, first applies exactly the rules peers will
    /// apply (`authorize`) to our own pending commit and drops it if they would refuse it, so an
    /// honest client never submits a commit that splits the group.
    fn outgoing(
        &self,
        g: &mut MlsGroup,
        commit: MlsMessageOut,
        welcome: Option<MlsMessageOut>,
        info: Option<GroupInfo>,
        check: bool,
    ) -> R<Outgoing> {
        if check {
            let own = g.own_leaf_index().u32();
            let verdict = match g.pending_commit() {
                Some(pc) => View::of_group(g).and_then(|v| authorize(&v, pc, None, Some(own), None)),
                None => Err(Error("no pending commit".into())),
            };
            if let Err(e) = verdict {
                g.clear_pending_commit(self.provider.storage()).ctx("discard")?;
                return Err(e);
            }
        }
        let info: MlsMessageOut = info.ctx("group info for the new epoch")?.into();
        Ok(Outgoing {
            commit: wire(&commit)?,
            welcome: welcome.as_ref().map(wire).transpose()?,
            group_info: Some(wire(&info)?),
            epoch: g.epoch().as_u64(),
        })
    }

    pub fn add(&self, gid: &[u8], key_packages: &[Vec<u8>]) -> R<Outgoing> {
        self.add_inner(gid, key_packages, true)
    }

    /// Test only: builds an add commit without the local role check, to prove peers refuse it.
    #[cfg(feature = "testing")]
    pub fn add_unchecked(&self, gid: &[u8], key_packages: &[Vec<u8>]) -> R<Outgoing> {
        self.add_inner(gid, key_packages, false)
    }

    fn add_inner(&self, gid: &[u8], key_packages: &[Vec<u8>], check: bool) -> R<Outgoing> {
        let mut g = self.group(gid)?;
        if check && read_policy(g.extensions())?.role(&self.identity) < ROLE_ADMIN {
            return Err(Error("policy: only admins add members".into()));
        }
        let mut kps = Vec::new();
        for kp in key_packages {
            let kp = match parse(kp)? {
                MlsMessageBodyIn::KeyPackage(k) => k,
                _ => return Err(Error("not a key package".into())),
            };
            kps.push(kp.validate(self.provider.crypto(), ProtocolVersion::Mls10).ctx("key package invalid")?);
        }
        let (commit, welcome, info) = g.add_members(&self.provider, &self.signer, &kps).ctx("add")?;
        self.outgoing(&mut g, commit, Some(welcome), info, check)
    }

    pub fn remove(&self, gid: &[u8], leaves: &[u32]) -> R<Outgoing> {
        self.remove_inner(gid, leaves, true)
    }

    #[cfg(feature = "testing")]
    pub fn remove_unchecked(&self, gid: &[u8], leaves: &[u32]) -> R<Outgoing> {
        self.remove_inner(gid, leaves, false)
    }

    fn remove_inner(&self, gid: &[u8], leaves: &[u32], check: bool) -> R<Outgoing> {
        let mut g = self.group(gid)?;
        let p = read_policy(g.extensions())?;
        for l in leaves.iter().filter(|_| check) {
            let target = g.member(LeafNodeIndex::new(*l)).ctx("no such member")?;
            if !policy::may_remove(&p, &self.identity, target.serialized_content()) || target.serialized_content() == self.identity.as_slice() {
                return Err(Error("policy: removal not permitted (use leave to leave)".into()));
            }
        }
        let leaves: Vec<_> = leaves.iter().map(|l| LeafNodeIndex::new(*l)).collect();
        let (commit, _, info) = g.remove_members(&self.provider, &self.signer, &leaves).ctx("remove")?;
        self.outgoing(&mut g, commit, None, info, check)
    }

    /// Fresh keys for this member (post-compromise healing; fills blank tree nodes on its path).
    pub fn update(&self, gid: &[u8]) -> R<Outgoing> {
        let mut g = self.group(gid)?;
        let bundle = g
            .self_update(&self.provider, &self.signer, leaf_params())
            .ctx("update")?;
        let (commit, _, info) = bundle.into_contents();
        self.outgoing(&mut g, commit, None, info, true)
    }

    /// Test only: a key update whose leaf claims another identity, to prove peers refuse it.
    #[cfg(feature = "testing")]
    pub fn update_as_unchecked(&self, gid: &[u8], identity: &[u8]) -> R<Outgoing> {
        let mut g = self.group(gid)?;
        let signer = SignatureKeyPair::new(self.suite.signature_algorithm()).ctx("key")?;
        signer.store(self.provider.storage()).ctx("store key")?;
        let credential_with_key = CredentialWithKey {
            credential: BasicCredential::new(identity.to_vec()).into(),
            signature_key: signer.public().to_vec().into(),
        };
        let epoch = g.epoch().as_u64();
        let bundle = g
            .commit_builder()
            .leaf_node_parameters(leaf_params())
            .load_psks(self.provider.storage())
            .ctx("psks")?
            .build_with_new_signer(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                NewSignerBundle { signer: &signer, credential_with_key },
                |_| true,
            )
            .ctx("build")?
            .stage_commit(&self.provider)
            .ctx("stage")?;
        let (commit, _, info) = bundle.into_contents();
        let info: MlsMessageOut = info.ctx("info")?.into();
        Ok(Outgoing { commit: wire(&commit)?, welcome: None, group_info: Some(wire(&info)?), epoch })
    }

    /// The service accepted our staged commit: move to the next epoch.
    pub fn confirm(&self, gid: &[u8]) -> R<u64> {
        let mut g = self.group(gid)?;
        g.merge_pending_commit(&self.provider).ctx("merge")?;
        // Every commit we make carries an update path, which refreshes our own branch.
        self.set_heal(gid, false);
        Ok(g.epoch().as_u64())
    }

    /// Another commit won this epoch: drop our staged commit (retry after processing the winner).
    pub fn discard(&self, gid: &[u8]) -> R<()> {
        let mut g = self.group(gid)?;
        g.clear_pending_commit(self.provider.storage()).ctx("discard")
    }

    pub fn has_pending(&self, gid: &[u8]) -> R<bool> {
        Ok(self.group(gid)?.pending_commit().is_some())
    }

    pub fn join_welcome(&self, welcome: &[u8]) -> R<Vec<u8>> {
        let w = match parse(welcome)? {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(Error("not a welcome".into())),
        };
        let g = StagedWelcome::new_from_welcome(&self.provider, &join_config(), w, None)
            .ctx("welcome")?
            .into_group(&self.provider)
            .ctx("join")?;
        let gid = g.group_id().as_slice().to_vec();
        // A Welcome joiner's path in the tree is blank until it commits once; blank nodes make
        // everyone's later commits larger (up to 40x after a bulk add), so it should update soon.
        self.set_heal(&gid, true);
        Ok(gid)
    }

    /// Self-service join from published group info (P04). The group is created locally; if the
    /// service rejects the commit, call `forget` and try again with fresh group info. A member who
    /// lost its state cannot rejoin this way under the same identity: a moderator removes the stale
    /// leaf and an admin re-adds the member (external commits may not remove anyone).
    pub fn join_external(&self, group_info: &[u8]) -> R<(Vec<u8>, Outgoing)> {
        self.join_external_inner(group_info, None, false)
    }

    /// E03: self-join a password group with the group password key K (see `password`). The
    /// commit carries a proof members and the service verify against the policy's password key.
    pub fn join_external_password(&self, group_info: &[u8], k: &[u8; 32]) -> R<(Vec<u8>, Outgoing)> {
        self.join_external_inner(group_info, Some(k), false)
    }

    /// Testing: a self-join with arbitrary authenticated data and no local checks, so tests can
    /// prove members and the service refuse a missing, wrong or copied password proof.
    #[cfg(feature = "testing")]
    pub fn join_external_with_aad_unchecked(&self, group_info: &[u8], aad: Vec<u8>) -> R<(Vec<u8>, Outgoing)> {
        let gi = match parse(group_info)? {
            MlsMessageBodyIn::GroupInfo(g) => g,
            _ => return Err(Error("not group info".into())),
        };
        let epoch = gi.epoch().as_u64();
        let (g, bundle) = MlsGroup::external_commit_builder()
            .with_aad(aad)
            .with_config(join_config())
            .build_group(&self.provider, gi, self.credential())
            .ctx("external join")?
            .leaf_node_parameters(leaf_params())
            .load_psks(self.provider.storage())
            .ctx("external join psks")?
            .build(self.provider.rand(), self.provider.crypto(), &self.signer, |_| true)
            .ctx("external join commit")?
            .finalize(&self.provider)
            .ctx("external join finalize")?;
        let (commit, _, info) = bundle.into_contents();
        let info = match info {
            Some(i) => wire(&MlsMessageOut::from(i))?,
            None => wire(&g.export_group_info(self.provider.crypto(), &self.signer, true).ctx("group info")?)?,
        };
        Ok((g.group_id().as_slice().to_vec(), Outgoing { commit: wire(&commit)?, welcome: None, group_info: Some(info), epoch }))
    }

    fn join_external_inner(&self, group_info: &[u8], k: Option<&[u8; 32]>, rejoin: bool) -> R<(Vec<u8>, Outgoing)> {
        let gi = match parse(group_info)? {
            MlsMessageBodyIn::GroupInfo(g) => g,
            _ => return Err(Error("not group info".into())),
        };
        let epoch = gi.epoch().as_u64();
        let aad = match k {
            Some(k) => password::join_proof(k, gi.group_id().as_slice(), epoch, &self.identity, self.signer.public()),
            None => vec![],
        };
        let (g, bundle) = MlsGroup::external_commit_builder()
            .with_aad(aad)
            .with_config(join_config())
            .build_group(&self.provider, gi, self.credential())
            .ctx("external join")?
            .leaf_node_parameters(leaf_params())
            .load_psks(self.provider.storage())
            .ctx("external join psks")?
            .build(self.provider.rand(), self.provider.crypto(), &self.signer, |_| true)
            .ctx("external join commit")?
            .finalize(&self.provider)
            .ctx("external join finalize")?;
        // Do not produce a join members would refuse (group full, closed, or no password proof).
        let mut g = g;
        let p = read_policy(g.extensions())?;
        let refuse = if g.members().count() > p.max as usize {
            Some("policy: group is full")
        } else if !rejoin && p.mode == MODE_PASSWORD && k.map(password::public_key) != p.password_key {
            Some("policy: password proof missing or wrong")
        } else {
            None
        };
        if let Some(why) = refuse {
            g.delete(self.provider.storage()).ctx("delete group")?;
            return Err(Error(why.into()));
        }
        let (commit, _, info) = bundle.into_contents();
        let info = match info {
            Some(i) => wire(&MlsMessageOut::from(i))?,
            None => wire(&g.export_group_info(self.provider.crypto(), &self.signer, true).ctx("group info")?)?,
        };
        Ok((
            g.group_id().as_slice().to_vec(),
            Outgoing { commit: wire(&commit)?, welcome: None, group_info: Some(info), epoch },
        ))
    }

    /// Recovery when `receive` reports `stuck:`. Replaces this member's own leaf using the latest
    /// group info from the service, keeping identity, signing key and role (members and the
    /// service accept a self-join that removes only the joiner's own leaf with the same signing
    /// key). Local state for this group is dropped first, so messages from the broken epoch on
    /// cannot be read. Submit `Outgoing` like an external join; on a stale epoch, call again
    /// with fresh group info.
    pub fn rejoin(&self, group_info: &[u8]) -> R<(Vec<u8>, Outgoing)> {
        let gid = match parse(group_info)? {
            MlsMessageBodyIn::GroupInfo(g) => g.group_id().as_slice().to_vec(),
            _ => return Err(Error("not group info".into())),
        };
        if self.group(&gid).is_ok() {
            self.forget(&gid)?;
        }
        // A rejoin replaces the member's own leaf: no new admission, so no password proof.
        let out = self.join_external_inner(group_info, None, true)?;
        Ok(out)
    }

    /// Applies one message from the service log.
    pub fn receive(&self, gid: &[u8], bytes: &[u8]) -> R<Received> {
        let mut g = self.group(gid)?;
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).ctx("message")?;
        let p = msg.try_into_protocol_message().ctx("not a group message")?;
        if p.group_id().as_slice() != gid {
            return Err(Error("wrong group".into()));
        }
        let is_commit = p.content_type() == ContentType::Commit;
        let is_application = p.content_type() == ContentType::Application;
        // Our own signed commits and leave requests come back from the service log.
        if let ProtocolMessage::PublicMessage(pm) = &p {
            if matches!(pm.sender(), Sender::Member(l) if *l == g.own_leaf_index()) {
                let (e, now) = (pm.epoch().as_u64(), g.epoch().as_u64());
                if is_commit && e == now {
                    return Ok(Received::OwnCommit { epoch: now, pending: g.pending_commit().is_some() });
                }
                if e <= now {
                    return Ok(Received::Own);
                }
            }
        }
        let (msg_epoch, now) = (p.epoch().as_u64(), g.epoch().as_u64());
        let processed = match g.process_message(&self.provider, p) {
            Ok(m) => m,
            // The service checks every commit's signature and membership rules, so an accepted
            // commit for our epoch that still cannot be applied has broken encrypted parts (or
            // our state is damaged). Waiting cannot fix it: the caller rejoins (`rejoin`).
            // A commit from a later epoch means we missed history: rejoin too.
            Err(e) if is_commit && msg_epoch >= now && g.is_active() => {
                return Err(Error(format!("stuck: cannot apply this commit, call rejoin ({e:?})")))
            }
            // An application message for our own current epoch that we cannot open: honest
            // members of the same history always can, so our history may have split from the
            // sender's (a service delivering different commits to different members). Reported
            // separately so the app can tell the member and offer a rejoin. No state changes.
            Err(e) if is_application && msg_epoch == now && g.is_active() => {
                return Err(Error(format!("split: a message for our epoch cannot be opened ({e:?})")))
            }
            // Anything else (an unreadable message or leave request, an old entry) changes no
            // group state: the caller logs it and continues with the next log entry. Honest
            // commits never depend on a proposal a member could not store.
            Err(e) => return Err(Error(format!("skip: {e:?}"))),
        };
        let sender_leaf = match processed.sender() {
            Sender::Member(l) => Some(l.u32()),
            _ => None,
        };
        let external = matches!(processed.sender(), Sender::NewMemberCommit);
        let sender_identity = processed.credential().serialized_content().to_vec();
        let (aad, msg_epoch) = (processed.aad().to_vec(), processed.epoch().as_u64());
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => Ok(Received::Message {
                sender_leaf: sender_leaf.ctx("sender")?,
                sender_identity,
                plaintext: m.into_bytes(),
            }),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let join = external.then_some(JoinContext { gid, epoch: msg_epoch, aad: &aad });
                authorize(&View::of_group(&g)?, &staged, external.then_some(sender_identity.as_slice()), sender_leaf, join)?;
                g.merge_staged_commit(&self.provider, *staged).ctx("merge")?;
                Ok(Received::Commit { epoch: g.epoch().as_u64(), removed_self: !g.is_active() })
            }
            ProcessedMessageContent::ProposalMessage(p) => {
                check_standalone_proposal(&View::of_group(&g)?, &p, &sender_identity)?;
                g.store_pending_proposal(self.provider.storage(), *p).ctx("proposal")?;
                Ok(Received::Proposal)
            }
            ProcessedMessageContent::OwnPendingCommit => {
                g.merge_pending_commit(&self.provider).ctx("merge own")?;
                Ok(Received::Commit { epoch: g.epoch().as_u64(), removed_self: false })
            }
            ProcessedMessageContent::OwnPrivateMessage if is_commit => {
                Ok(Received::OwnCommit { epoch: g.epoch().as_u64(), pending: g.pending_commit().is_some() })
            }
            ProcessedMessageContent::OwnPrivateMessage => Ok(Received::Own),
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                Err(Error("policy: external proposals are not accepted".into()))
            }
        }
    }

    /// The group's current roles and joining mode.
    pub fn policy(&self, gid: &[u8]) -> R<Policy> {
        read_policy(self.group(gid)?.extensions())
    }

    /// Owner only: changes roles or joining mode (a commit like any other).
    pub fn set_policy(&self, gid: &[u8], policy: &Policy) -> R<Outgoing> {
        self.set_policy_inner(gid, policy, true)
    }

    #[cfg(feature = "testing")]
    pub fn set_policy_unchecked(&self, gid: &[u8], policy: &Policy) -> R<Outgoing> {
        self.set_policy_inner(gid, policy, false)
    }

    fn set_policy_inner(&self, gid: &[u8], policy: &Policy, check: bool) -> R<Outgoing> {
        let mut g = self.group(gid)?;
        // The owner, or (Stage 4) the member offered ownership accepting or declining; the full
        // check runs on the staged commit below, as for every commit.
        let current = read_policy(g.extensions())?;
        if check && current.role(&self.identity) != ROLE_OWNER && current.offer.as_deref() != Some(self.identity.as_slice()) {
            return Err(Error("policy: only the owner changes roles or joining mode".into()));
        }
        let (commit, _, info) = g
            .update_group_context_extensions(&self.provider, policy_extensions(policy)?, &self.signer)
            .ctx("set policy")?;
        self.outgoing(&mut g, commit, None, info, check)
    }

    /// Leave request: a proposal any other member's next commit includes. The owner must transfer
    /// ownership first.
    pub fn leave(&self, gid: &[u8]) -> R<Vec<u8>> {
        self.leave_inner(gid, true)
    }

    #[cfg(feature = "testing")]
    pub fn leave_unchecked(&self, gid: &[u8]) -> R<Vec<u8>> {
        self.leave_inner(gid, false)
    }

    fn leave_inner(&self, gid: &[u8], check: bool) -> R<Vec<u8>> {
        let mut g = self.group(gid)?;
        if check && read_policy(g.extensions())?.role(&self.identity) == ROLE_OWNER {
            return Err(Error("policy: transfer ownership before leaving".into()));
        }
        wire(&g.leave_group(&self.provider, &self.signer).ctx("leave")?)
    }

    pub fn send(&self, gid: &[u8], plaintext: &[u8]) -> R<Vec<u8>> {
        let mut g = self.group(gid)?;
        if g.pending_commit().is_some() {
            return Err(Error("commit pending: confirm or discard first".into()));
        }
        let m = g.create_message(&self.provider, &self.signer, plaintext).ctx("encrypt")?;
        wire(&m)
    }

    /// Signed group info including the ratchet tree, for the service to publish to joiners.
    pub fn group_info(&self, gid: &[u8]) -> R<Vec<u8>> {
        let g = self.group(gid)?;
        let gi = g
            .export_group_info(self.provider.crypto(), &self.signer, true)
            .ctx("group info")?;
        wire(&gi)
    }

    pub fn epoch(&self, gid: &[u8]) -> R<u64> {
        Ok(self.group(gid)?.epoch().as_u64())
    }

    pub fn is_active(&self, gid: &[u8]) -> R<bool> {
        Ok(self.group(gid)?.is_active())
    }

    pub fn own_leaf(&self, gid: &[u8]) -> R<u32> {
        Ok(self.group(gid)?.own_leaf_index().u32())
    }

    pub fn members(&self, gid: &[u8]) -> R<Vec<Member>> {
        Ok(self
            .group(gid)?
            .members()
            .map(|m| Member {
                leaf: m.index.u32(),
                identity: m.credential.serialized_content().to_vec(),
                signature_key: m.signature_key,
            })
            .collect())
    }

    /// True when this member should send a key update (`update`) soon: it joined from a Welcome
    /// and has not committed since. Callers spread these updates out (for example a random delay
    /// of up to a few minutes after joining) so a bulk add does not cause a burst of commits.
    pub fn needs_update(&self, gid: &[u8]) -> bool {
        self.provider.storage().values.read().unwrap().contains_key(&heal_key(gid))
    }

    /// Leaves of members whose leave requests wait for a commit (any other member's next commit
    /// applies them; a leaving member cannot commit its own removal).
    pub fn pending_leaves(&self, gid: &[u8]) -> R<Vec<u32>> {
        let g = self.group(gid)?;
        let mut out: Vec<u32> = g
            .pending_proposals()
            .filter_map(|q| match q.proposal() {
                Proposal::Remove(r) => Some(r.removed().u32()),
                _ => None,
            })
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }

    fn set_heal(&self, gid: &[u8], on: bool) {
        let mut v = self.provider.storage().values.write().unwrap();
        if on {
            v.insert(heal_key(gid), vec![1]);
        } else {
            v.remove(&heal_key(gid));
        }
    }

    /// Erases a group's local state (after leaving, removal, or a rejected external join).
    pub fn forget(&self, gid: &[u8]) -> R<()> {
        self.set_heal(gid, false);
        let mut g = self.group(gid)?;
        g.delete(self.provider.storage()).ctx("delete group")
    }

    /// Value both sides can compare out of band to confirm they share the same group state.
    pub fn epoch_authenticator(&self, gid: &[u8]) -> R<Vec<u8>> {
        Ok(self.group(gid)?.epoch_authenticator().as_slice().to_vec())
    }

    // ---- E01-b2: group access keys ----------------------------------------------------------
    // Every member of an epoch derives the same Ed25519 access key from the epoch's exporter
    // secret. The service stores only public access keys (registered per epoch by members, signed
    // with their MLS signature key) and accepts a request for a group only when it is signed with
    // one of them: proof of current membership that names no member.

    fn access_signing_key(&self, gid: &[u8]) -> R<ed25519_dalek::SigningKey> {
        let g = self.group(gid)?;
        let seed = g.export_secret(self.provider.crypto(), access::EXPORTER_LABEL, gid, 32).ctx("access key")?;
        let seed: [u8; 32] = seed.as_slice().try_into().map_err(|_| Error("access key length".into()))?;
        Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
    }

    /// The group's access public key for the current epoch (32 bytes).
    pub fn access_public(&self, gid: &[u8]) -> R<Vec<u8>> {
        Ok(self.access_signing_key(gid)?.verifying_key().to_bytes().to_vec())
    }

    /// Signs a request for this group with the current epoch's access key (64 bytes).
    pub fn access_sign(&self, gid: &[u8], message: &[u8]) -> R<Vec<u8>> {
        use ed25519_dalek::Signer as _;
        Ok(self.access_signing_key(gid)?.sign(&access::request_message(gid, message)).to_bytes().to_vec())
    }

    /// Registration of the current epoch's access key, signed with this member's MLS signature key:
    /// (epoch, access public key, signature). The service checks the signature against the member
    /// with this identity in the group info it stores for that epoch.
    pub fn access_registration(&self, gid: &[u8]) -> R<(u64, Vec<u8>, Vec<u8>)> {
        let epoch = self.epoch(gid)?;
        let key = self.access_public(gid)?;
        let sig = openmls_traits::signatures::Signer::sign(&self.signer, &access::registration_message(gid, epoch, &key))
            .map_err(|_| Error("sign registration".into()))?;
        Ok((epoch, key, sig))
    }
}

/// Wire forms shared by members and the service for access keys.
pub mod access {
    pub const EXPORTER_LABEL: &str = "coh-gv2-access";

    fn framed(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut out = label.to_vec();
        for p in parts {
            out.extend_from_slice(&(p.len() as u32).to_be_bytes());
            out.extend_from_slice(p);
        }
        out
    }

    /// What a member signs to register an access key for an epoch.
    pub fn registration_message(gid: &[u8], epoch: u64, key: &[u8]) -> Vec<u8> {
        framed(b"coh-gv2-register-access-key/v1", &[gid, &epoch.to_be_bytes(), key])
    }

    /// What an access key signs for a request (`message` is the request's canonical form).
    pub fn request_message(gid: &[u8], message: &[u8]) -> Vec<u8> {
        framed(b"coh-gv2-access-request/v1", &[gid, message])
    }
}
