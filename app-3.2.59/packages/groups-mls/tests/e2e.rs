//! End-to-end behaviour of the MLS core through a minimal in-memory delivery service.
//! The service only sees ciphertext plus the public (group id, epoch) header, and accepts exactly
//! one commit per epoch, as the planned server will.

use std::collections::{HashMap, HashSet};

use coh_groups_mls::{message_header, password, server, Client, Outgoing, Policy, Received, MODE_CLOSED, MODE_OPEN, ROLE_ADMIN, ROLE_MEMBER, ROLE_MODERATOR, ROLE_OWNER};

/// In-memory delivery service. It runs the real server checks (`server::check_*`) on every commit
/// and leave request and records refusals, but still accepts refused commits so the tests can also
/// prove that members refuse them (defence in depth). Every refusal must be claimed by the test
/// with `server_refused`; an unclaimed one (an honest commit the server would refuse) fails it.
#[derive(Default)]
struct Ds {
    groups: HashMap<Vec<u8>, G>,
    refused: Vec<String>,
}

#[derive(Default)]
struct G {
    epoch: u64,
    log: Vec<Vec<u8>>,
    /// Group info per epoch (index = epoch).
    infos: Vec<Vec<u8>>,
    /// Leave requests the server accepted in the current epoch.
    proposals: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq)]
enum DsError {
    StaleEpoch,
    UnknownGroup,
}

impl Drop for Ds {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(self.refused.is_empty(), "server refused commits the test did not expect: {:?}", self.refused);
        }
    }
}

impl Ds {
    fn open(&mut self, gid: &[u8], group_info: Vec<u8>) {
        server::check_create(&group_info).expect("server accepts the new group");
        self.groups.insert(gid.to_vec(), G { epoch: 0, log: vec![], infos: vec![group_info], proposals: vec![] });
    }
    /// One accepted commit per epoch; returns its log position.
    fn commit(&mut self, bytes: &[u8], next_info: &[u8]) -> Result<usize, DsError> {
        let (gid, epoch) = message_header(bytes).unwrap();
        let g = self.groups.get_mut(&gid).ok_or(DsError::UnknownGroup)?;
        if epoch != g.epoch {
            return Err(DsError::StaleEpoch);
        }
        let props: Vec<&[u8]> = g.proposals.iter().map(|p| p.as_slice()).collect();
        if let Err(e) = server::check_commit(&g.infos[epoch as usize], &props, bytes, next_info) {
            self.refused.push(e.0);
        }
        g.epoch += 1;
        g.log.push(bytes.to_vec());
        g.infos.push(next_info.to_vec());
        g.proposals.clear();
        Ok(g.log.len() - 1)
    }
    fn submit(&mut self, out: &Outgoing) -> Result<usize, DsError> {
        self.commit(&out.commit, out.group_info.as_ref().unwrap())
    }
    fn message(&mut self, bytes: &[u8]) -> Result<usize, DsError> {
        let (gid, epoch) = message_header(bytes).unwrap();
        let g = self.groups.get_mut(&gid).ok_or(DsError::UnknownGroup)?;
        if epoch != g.epoch {
            return Err(DsError::StaleEpoch);
        }
        // Wire format 1 = signed public message: only leave requests travel this way.
        if bytes[2..4] == [0, 1] {
            match server::check_proposal(g.infos.last().unwrap(), bytes) {
                Ok(()) => g.proposals.push(bytes.to_vec()),
                Err(e) => self.refused.push(e.0),
            }
        }
        g.log.push(bytes.to_vec());
        Ok(g.log.len() - 1)
    }
    /// Takes the oldest recorded server refusal (the test expected it).
    fn server_refused(&mut self) -> String {
        assert!(!self.refused.is_empty(), "server accepted a commit it should refuse");
        self.refused.remove(0)
    }
    /// Removes the last accepted commit (test only: undo a refused commit).
    fn rollback(&mut self, gid: &[u8]) {
        let g = self.groups.get_mut(gid).unwrap();
        g.log.pop();
        g.infos.pop();
        g.epoch -= 1;
    }
    fn info(&self, gid: &[u8]) -> Vec<u8> {
        self.groups[gid].infos.last().unwrap().clone()
    }
    fn len(&self, gid: &[u8]) -> usize {
        self.groups[gid].log.len()
    }
}

struct Member {
    c: Client,
    gid: Vec<u8>,
    cursor: usize,
    own: HashSet<usize>,
}

impl Member {
    fn new(name: &str) -> Self {
        Member { c: Client::new(name.as_bytes()).unwrap(), gid: vec![], cursor: 0, own: HashSet::new() }
    }

    /// Reads everything new from the log; returns decrypted texts and whether we were removed.
    fn sync(&mut self, ds: &Ds) -> (Vec<String>, bool) {
        let mut texts = vec![];
        let mut removed = false;
        let log = ds.groups[&self.gid].log.clone();
        while self.cursor < log.len() {
            let i = self.cursor;
            self.cursor += 1;
            if self.own.contains(&i) || removed {
                continue;
            }
            match self.c.receive(&self.gid, &log[i]).unwrap() {
                Received::Message { plaintext, .. } => texts.push(String::from_utf8(plaintext).unwrap()),
                Received::Commit { removed_self, .. } => removed |= removed_self,
                Received::Proposal | Received::Own | Received::OwnCommit { .. } => {}
            }
        }
        (texts, removed)
    }

    fn say(&mut self, ds: &mut Ds, text: &str) {
        let m = self.c.send(&self.gid, text.as_bytes()).unwrap();
        let i = ds.message(&m).unwrap();
        self.own.insert(i);
    }

    /// Submits a staged commit; on acceptance confirms it.
    fn submit(&mut self, ds: &mut Ds, out: &Outgoing) -> Result<(), DsError> {
        match ds.submit(out) {
            Ok(i) => {
                self.own.insert(i);
                self.c.confirm(&self.gid).unwrap();
                Ok(())
            }
            Err(e) => {
                self.c.discard(&self.gid).unwrap();
                Err(e)
            }
        }
    }

    fn join_welcome(&mut self, ds: &Ds, welcome: &[u8]) {
        self.gid = self.c.join_welcome(welcome).unwrap();
        // A Welcome brings the member to the current epoch: start reading after the add commit.
        self.cursor = ds.len(&self.gid);
    }

    fn join_external(&mut self, ds: &mut Ds, gid: &[u8]) {
        let (g, out) = self.c.join_external(&ds.info(gid)).unwrap();
        assert_eq!(g, gid);
        self.gid = g;
        self.cursor = ds.len(gid);
        let i = ds.submit(&out).unwrap();
        self.own.insert(i);
    }
}

fn group_of_three(ds: &mut Ds) -> (Member, Member, Member) {
    let gid = b"group-1".to_vec();
    let mut alice = Member::new("alice");
    alice.c.create_group(&gid, MODE_OPEN).unwrap();
    alice.gid = gid.clone();
    ds.open(&gid, alice.c.group_info(&gid).unwrap());
    let mut bob = Member::new("bob");
    let mut carol = Member::new("carol");
    let out = alice
        .c
        .add(&gid, &[bob.c.key_package().unwrap(), carol.c.key_package().unwrap()])
        .unwrap();
    alice.submit(ds, &out).unwrap();
    let welcome = out.welcome.unwrap();
    bob.join_welcome(ds, &welcome);
    carol.join_welcome(ds, &welcome);
    (alice, bob, carol)
}

#[test]
fn members_exchange_messages() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    alice.say(&mut ds, "hello");
    bob.say(&mut ds, "hi alice");
    assert_eq!(bob.sync(&ds).0, vec!["hello"]);
    assert_eq!(carol.sync(&ds).0, vec!["hello", "hi alice"]);
    assert_eq!(alice.sync(&ds).0, vec!["hi alice"]);
    let ids: Vec<_> = alice.c.members(&alice.gid).unwrap().into_iter().map(|m| m.identity).collect();
    assert_eq!(ids, vec![b"alice".to_vec(), b"bob".to_vec(), b"carol".to_vec()]);
    // Everyone agrees on the group state.
    let a = alice.c.epoch_authenticator(&alice.gid).unwrap();
    assert_eq!(a, bob.c.epoch_authenticator(&bob.gid).unwrap());
    assert_eq!(a, carol.c.epoch_authenticator(&carol.gid).unwrap());
}

#[test]
fn self_service_join_sees_only_later_messages() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    alice.say(&mut ds, "before dave");
    let mut dave = Member::new("dave");
    dave.join_external(&mut ds, &alice.gid.clone());
    for m in [&mut alice, &mut bob, &mut carol] {
        m.sync(&ds);
    }
    bob.say(&mut ds, "welcome dave");
    dave.say(&mut ds, "thanks");
    let (texts, _) = dave.sync(&ds);
    assert_eq!(texts, vec!["welcome dave"], "joiner must not read earlier messages (GD03)");
    assert_eq!(alice.sync(&ds).0, vec!["welcome dave", "thanks"]);
    assert_eq!(alice.c.members(&alice.gid).unwrap().len(), 4);
}

#[test]
fn removed_member_cannot_read_new_messages() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let carol_leaf = carol.c.own_leaf(&carol.gid).unwrap();
    let out = alice.c.remove(&alice.gid, &[carol_leaf]).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    let (_, removed) = carol.sync(&ds);
    assert!(removed, "carol learns she was removed");
    assert!(!carol.c.is_active(&carol.gid).unwrap());

    alice.say(&mut ds, "after carol left");
    assert_eq!(bob.sync(&ds).0, vec!["after carol left"]);
    // Carol still has her old state but cannot open the new epoch's message (GD06).
    let last = ds.groups[&alice.gid].log.last().unwrap().clone();
    assert!(carol.c.receive(&carol.gid, &last).is_err());
    assert_eq!(alice.c.members(&alice.gid).unwrap().len(), 2);
}

#[test]
fn concurrent_commits_one_wins_other_retries() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let a = alice.c.update(&alice.gid).unwrap();
    let b = bob.c.update(&bob.gid).unwrap();
    assert_eq!(a.epoch, b.epoch);
    alice.submit(&mut ds, &a).unwrap();
    assert_eq!(bob.submit(&mut ds, &b), Err(DsError::StaleEpoch));
    // Bob processes the winner, then retries at the new epoch.
    bob.sync(&ds);
    carol.sync(&ds);
    let b2 = bob.c.update(&bob.gid).unwrap();
    bob.submit(&mut ds, &b2).unwrap();
    alice.sync(&ds);
    carol.sync(&ds);
    let e = alice.c.epoch(&alice.gid).unwrap();
    assert_eq!(e, bob.c.epoch(&bob.gid).unwrap());
    assert_eq!(e, carol.c.epoch(&carol.gid).unwrap());
    carol.say(&mut ds, "still in sync");
    assert_eq!(alice.sync(&ds).0, vec!["still in sync"]);
    assert_eq!(bob.sync(&ds).0, vec!["still in sync"]);
}

#[test]
fn message_sent_just_before_a_commit_still_opens() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    bob.say(&mut ds, "in flight");
    let out = alice.c.update(&alice.gid).unwrap();
    // Alice commits without having read Bob's message yet.
    alice.submit(&mut ds, &out).unwrap();
    assert_eq!(alice.sync(&ds).0, vec!["in flight"]);
    assert_eq!(carol.sync(&ds).0, vec!["in flight"]);
    bob.sync(&ds);
}

#[test]
fn sending_is_blocked_while_a_commit_is_pending() {
    let mut ds = Ds::default();
    let (alice, _bob, _carol) = group_of_three(&mut ds);
    alice.c.update(&alice.gid).unwrap();
    assert!(alice.c.has_pending(&alice.gid).unwrap());
    assert!(alice.c.send(&alice.gid, b"x").is_err());
    alice.c.discard(&alice.gid).unwrap();
    assert!(alice.c.send(&alice.gid, b"x").is_ok());
}

#[test]
fn state_survives_export_and_import() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, _carol) = group_of_three(&mut ds);
    alice.say(&mut ds, "one");
    let saved = bob.c.export_state();
    bob.c = Client::import_state(&saved).unwrap();
    assert_eq!(bob.sync(&ds).0, vec!["one"]);
    bob.say(&mut ds, "two");
    assert_eq!(alice.sync(&ds).0, vec!["two"]);
    assert!(Client::import_state(&saved[..saved.len() - 1]).is_err());
    let mut bad = saved.clone();
    bad[0] ^= 1;
    assert!(Client::import_state(&bad).is_err());
}

#[test]
fn tampered_and_foreign_messages_are_rejected() {
    let mut ds = Ds::default();
    let (mut alice, bob, _carol) = group_of_three(&mut ds);
    let m = alice.c.send(&alice.gid, b"secret").unwrap();
    let mut t = m.clone();
    let n = t.len();
    t[n - 5] ^= 0x40;
    let e = bob.c.receive(&bob.gid, &t).unwrap_err().0;
    // Not a reason to rejoin by itself; for the current epoch it is reported as a possible split
    // (the app warns only after more than one such message).
    assert!(e.starts_with("split:") && !e.starts_with("stuck:"), "an unreadable message is not a rejoin by itself: {e}");
    // A different group's message is refused even if the bytes are valid.
    let mut other = Member::new("mallory");
    other.c.create_group(b"group-2", MODE_OPEN).unwrap();
    other.gid = b"group-2".to_vec();
    let foreign = other.c.send(&other.gid, b"hi").unwrap();
    assert!(bob.c.receive(&bob.gid, &foreign).is_err());
    assert!(bob.c.receive(&bob.gid, &m).is_ok());
    alice.say(&mut ds, "done");
}

#[test]
fn larger_group_grown_by_joins() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let gid = alice.gid.clone();
    let mut others: Vec<Member> = (0..30).map(|i| Member::new(&format!("m{i}"))).collect();
    for i in 0..others.len() {
        others[i].join_external(&mut ds, &gid);
    }
    for m in [&mut alice, &mut bob, &mut carol] {
        m.sync(&ds);
    }
    for m in others.iter_mut() {
        m.sync(&ds);
    }
    others[7].say(&mut ds, "from a joiner");
    assert_eq!(alice.sync(&ds).0, vec!["from a joiner"]);
    assert_eq!(others[29].sync(&ds).0, vec!["from a joiner"]);
    assert_eq!(others[0].sync(&ds).0, vec!["from a joiner"]);
    assert_eq!(alice.c.members(&gid).unwrap().len(), 33);
}

// ---- Roles and joining policy (GP03): every member checks every commit. ----

fn last(ds: &Ds, gid: &[u8]) -> Vec<u8> {
    ds.groups[gid].log.last().unwrap().clone()
}

fn expect_refused(m: &Member, ds: &Ds) -> String {
    let err = m.c.receive(&m.gid, &last(ds, &m.gid)).unwrap_err().0;
    assert!(err.starts_with("policy:"), "{err}");
    err
}

#[test]
fn only_admins_add_members() {
    let mut ds = Ds::default();
    let (alice, bob, carol) = group_of_three(&mut ds);
    let dave = Member::new("dave");
    assert!(bob.c.add(&bob.gid, &[dave.c.key_package().unwrap()]).unwrap_err().0.starts_with("policy:"));
    // A forged add (skipping bob's local check) is refused by every other member.
    let epoch = alice.c.epoch(&alice.gid).unwrap();
    let out = bob.c.add_unchecked(&bob.gid, &[dave.c.key_package().unwrap()]).unwrap();
    ds.submit(&out).unwrap();
    assert!(ds.server_refused().contains("only admins add members"));
    expect_refused(&alice, &ds);
    expect_refused(&carol, &ds);
    assert_eq!(alice.c.epoch(&alice.gid).unwrap(), epoch, "refused commit leaves state unchanged");
    bob.c.discard(&bob.gid).unwrap();
}

#[test]
fn owner_promotes_an_admin_who_can_then_add() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let p = alice.c.policy(&alice.gid).unwrap().with_role(b"bob", ROLE_ADMIN);
    let out = alice.c.set_policy(&alice.gid, &p).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    carol.sync(&ds);
    assert_eq!(carol.c.policy(&carol.gid).unwrap().role(b"bob"), ROLE_ADMIN);
    let mut dave = Member::new("dave");
    let out = bob.c.add(&bob.gid, &[dave.c.key_package().unwrap()]).unwrap();
    bob.submit(&mut ds, &out).unwrap();
    dave.join_welcome(&ds, &out.welcome.unwrap());
    alice.sync(&ds);
    carol.sync(&ds);
    assert_eq!(carol.c.members(&carol.gid).unwrap().len(), 4);
    // A non-owner cannot change roles, even by forging the commit.
    let forged = carol.c.policy(&carol.gid).unwrap().with_role(b"carol", ROLE_ADMIN);
    assert!(carol.c.set_policy(&carol.gid, &forged).is_err());
    let out = carol.c.set_policy_unchecked(&carol.gid, &forged).unwrap();
    ds.submit(&out).unwrap();
    assert!(ds.server_refused().contains("only the owner changes roles"));
    expect_refused(&alice, &ds);
    expect_refused(&bob, &ds);
}

#[test]
fn moderators_remove_members_but_not_admins() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let mut dave = Member::new("dave");
    dave.join_external(&mut ds, &alice.gid.clone());
    let p = alice.c.policy(&alice.gid).unwrap().with_role(b"bob", ROLE_MODERATOR).with_role(b"carol", ROLE_ADMIN);
    alice.sync(&ds);
    let out = alice.c.set_policy(&alice.gid, &p).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    for m in [&mut bob, &mut carol, &mut dave] {
        m.sync(&ds);
    }
    let carol_leaf = carol.c.own_leaf(&carol.gid).unwrap();
    assert!(bob.c.remove(&bob.gid, &[carol_leaf]).is_err());
    let out = bob.c.remove_unchecked(&bob.gid, &[carol_leaf]).unwrap();
    ds.submit(&out).unwrap();
    assert!(ds.server_refused().contains("removal not permitted"));
    expect_refused(&alice, &ds);
    expect_refused(&dave, &ds);
    bob.c.discard(&bob.gid).unwrap();
    ds.rollback(&alice.gid);
    bob.cursor = ds.len(&bob.gid);
    // Removing an ordinary member is fine.
    let out = bob.c.remove(&bob.gid, &[dave.c.own_leaf(&dave.gid).unwrap()]).unwrap();
    bob.submit(&mut ds, &out).unwrap();
    assert!(dave.sync(&ds).1);
    alice.sync(&ds);
    carol.sync(&ds);
    assert_eq!(alice.c.members(&alice.gid).unwrap().len(), 3);
}

#[test]
fn closed_group_refuses_self_join() {
    let mut ds = Ds::default();
    let gid = b"closed".to_vec();
    let mut alice = Member::new("alice");
    alice.c.create_group(&gid, MODE_CLOSED).unwrap();
    alice.gid = gid.clone();
    ds.open(&gid, alice.c.group_info(&gid).unwrap());
    let mut bob = Member::new("bob");
    let out = alice.c.add(&gid, &[bob.c.key_package().unwrap()]).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.join_welcome(&ds, &out.welcome.unwrap());
    let mut eve = Member::new("eve");
    eve.join_external(&mut ds, &gid);
    assert!(ds.server_refused().contains("does not allow self-join"));
    expect_refused(&alice, &ds);
    expect_refused(&bob, &ds);
    assert_eq!(alice.c.members(&gid).unwrap().len(), 2);
}

#[test]
fn member_leaves_by_proposal_and_owner_must_transfer_first() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    assert!(alice.c.leave(&alice.gid).is_err(), "owner must transfer first");
    let proposal = carol.c.leave(&carol.gid).unwrap();
    let i = ds.message(&proposal).unwrap();
    carol.own.insert(i);
    alice.sync(&ds);
    bob.sync(&ds);
    let carol_leaf = carol.c.own_leaf(&carol.gid).unwrap();
    assert_eq!(bob.c.pending_leaves(&bob.gid).unwrap(), vec![carol_leaf], "bob sees carol's waiting leave");
    // Bob's next commit (any update) carries carol's leave.
    let out = bob.c.update(&bob.gid).unwrap();
    bob.submit(&mut ds, &out).unwrap();
    alice.sync(&ds);
    assert!(alice.c.pending_leaves(&alice.gid).unwrap().is_empty(), "applied by bob's commit");
    assert!(carol.sync(&ds).1, "carol is out");
    assert_eq!(alice.c.members(&alice.gid).unwrap().len(), 2);
    // Ownership transfer (Stage 4: offer, then the member accepts), then the old owner can leave.
    let p = alice.c.policy(&alice.gid).unwrap().with_offer(Some(b"bob"));
    let out = alice.c.set_policy(&alice.gid, &p).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    let out = bob.c.set_policy(&bob.gid, &p.accepted_offer().unwrap()).unwrap();
    bob.submit(&mut ds, &out).unwrap();
    alice.sync(&ds);
    assert_eq!(bob.c.policy(&bob.gid).unwrap().owner(), Some(&b"bob"[..]));
    let proposal = alice.c.leave(&alice.gid).unwrap();
    let i = ds.message(&proposal).unwrap();
    alice.own.insert(i);
    bob.sync(&ds);
    let out = bob.c.update(&bob.gid).unwrap();
    bob.submit(&mut ds, &out).unwrap();
    assert!(alice.sync(&ds).1);
    assert_eq!(bob.c.members(&bob.gid).unwrap().len(), 1);
}

// ---- Identity binding (review finding 1): roles follow identities, so identities must stay
// unique and unchanged. ----

#[test]
fn member_cannot_take_the_owners_identity_by_update() {
    let mut ds = Ds::default();
    let gid = b"closed-impostor".to_vec();
    let mut alice = Member::new("alice");
    alice.c.create_group(&gid, MODE_CLOSED).unwrap();
    alice.gid = gid.clone();
    ds.open(&gid, alice.c.group_info(&gid).unwrap());
    let mut bob = Member::new("bob");
    let mut carol = Member::new("carol");
    let out = alice.c.add(&gid, &[bob.c.key_package().unwrap(), carol.c.key_package().unwrap()]).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    let w = out.welcome.unwrap();
    bob.join_welcome(&ds, &w);
    carol.join_welcome(&ds, &w);
    let out = bob.c.update_as_unchecked(&gid, b"alice").unwrap();
    ds.submit(&out).unwrap();
    assert!(ds.server_refused().contains("identity cannot change"));
    assert!(expect_refused(&alice, &ds).contains("identity cannot change"));
    assert!(expect_refused(&carol, &ds).contains("identity cannot change"));
}

#[test]
fn self_join_with_an_existing_identity_is_refused() {
    let mut ds = Ds::default();
    let (alice, bob, _carol) = group_of_three(&mut ds);
    let mut fake = Member::new("alice");
    fake.join_external(&mut ds, &alice.gid.clone());
    assert!(ds.server_refused().contains("identity already in use"));
    assert!(expect_refused(&alice, &ds).contains("identity already in use"));
    assert!(expect_refused(&bob, &ds).contains("identity already in use"));
}

#[test]
fn admin_cannot_add_a_second_copy_of_an_identity() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let p = alice.c.policy(&alice.gid).unwrap().with_role(b"bob", ROLE_ADMIN);
    let out = alice.c.set_policy(&alice.gid, &p).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    carol.sync(&ds);
    let twin = Client::new(b"alice").unwrap();
    assert!(bob.c.add(&bob.gid, &[twin.key_package().unwrap()]).is_err(), "refused locally");
    let out = bob.c.add_unchecked(&bob.gid, &[twin.key_package().unwrap()]).unwrap();
    ds.submit(&out).unwrap();
    assert!(ds.server_refused().contains("identity already in use"));
    assert!(expect_refused(&carol, &ds).contains("identity already in use"));
}

#[test]
fn owner_leave_proposal_is_not_stored_and_roles_need_members() {
    let mut ds = Ds::default();
    let (alice, bob, _carol) = group_of_three(&mut ds);
    // An owner's leave proposal (forged past the local check) is not stored by peers, so it
    // cannot poison their later commits.
    let leave = alice.c.leave_unchecked(&alice.gid).unwrap();
    assert!(server::check_proposal(&ds.info(&alice.gid), &leave).unwrap_err().0.contains("owner cannot leave"), "server refuses it too");
    let err = bob.c.receive(&bob.gid, &leave).unwrap_err().0;
    assert!(err.contains("owner cannot leave"), "{err}");
    let out = bob.c.update(&bob.gid).unwrap();
    assert!(out.commit.len() > 0);
    bob.c.discard(&bob.gid).unwrap();
}

#[test]
fn roles_can_only_be_given_to_members() {
    let mut ds = Ds::default();
    let (alice, bob, carol) = group_of_three(&mut ds);
    let p = alice.c.policy(&alice.gid).unwrap();
    // Granting a role to someone who is not a member is refused.
    let ghost = p.with_role(b"ghost", ROLE_ADMIN);
    assert!(alice.c.set_policy(&alice.gid, &ghost).is_err(), "refused locally");
    let out = alice.c.set_policy_unchecked(&alice.gid, &ghost).unwrap();
    ds.submit(&out).unwrap();
    assert!(ds.server_refused().contains("role for a non-member"));
    assert!(expect_refused(&bob, &ds).contains("role for a non-member"));
    assert!(expect_refused(&carol, &ds).contains("role for a non-member"));
}

// ---- Local pre-check mirrors peers (re-review finding): never submit what peers refuse. ----

#[test]
fn commits_peers_would_refuse_are_never_produced() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    // Admin bob (promoted), then owner removes bob without dropping his role.
    let p = alice.c.policy(&alice.gid).unwrap().with_role(b"bob", ROLE_ADMIN);
    let out = alice.c.set_policy(&alice.gid, &p).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    carol.sync(&ds);
    let out = alice.c.remove(&alice.gid, &[bob.c.own_leaf(&bob.gid).unwrap()]).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    carol.sync(&ds);
    // Re-adding bob's identity while it still holds a role: refused locally, nothing staged.
    let twin = Client::new(b"bob").unwrap();
    assert!(alice.c.add(&alice.gid, &[twin.key_package().unwrap()]).unwrap_err().0.contains("identity already in use"));
    assert!(!alice.c.has_pending(&alice.gid).unwrap());
    // A policy change that keeps a departed member's role is refused locally too.
    let keep = alice.c.policy(&alice.gid).unwrap().with_role(b"carol", ROLE_MODERATOR);
    assert!(alice.c.set_policy(&alice.gid, &keep).unwrap_err().0.contains("role for a non-member"));
    assert!(!alice.c.has_pending(&alice.gid).unwrap());
    // Dropping the stale role works and peers accept it; then bob can be re-added.
    let fixed = keep.with_role(b"bob", ROLE_MEMBER);
    let out = alice.c.set_policy(&alice.gid, &fixed).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    carol.sync(&ds);
    assert_eq!(carol.c.policy(&carol.gid).unwrap().role(b"carol"), ROLE_MODERATOR);
    let out = alice.c.add(&alice.gid, &[twin.key_package().unwrap()]).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    carol.sync(&ds);
    assert_eq!(carol.c.members(&carol.gid).unwrap().len(), 3);
}

/// Hybrid post-quantum suite (ML-KEM-768 + X25519, IETF draft). Only with `--features pq`.
#[cfg(feature = "pq")]
#[test]
fn hybrid_post_quantum_group_works() {
    const PQ: u16 = 0x004F;
    let mut ds = Ds::default();
    let gid = b"pq-group".to_vec();
    let mut alice = Member { c: Client::new_with_suite(b"alice", PQ).unwrap(), gid: gid.clone(), cursor: 0, own: HashSet::new() };
    alice.c.create_group(&gid, MODE_OPEN).unwrap();
    ds.open(&gid, alice.c.group_info(&gid).unwrap());
    let mut bob = Member { c: Client::new_with_suite(b"bob", PQ).unwrap(), gid: vec![], cursor: 0, own: HashSet::new() };
    let out = alice.c.add(&gid, &[bob.c.key_package().unwrap()]).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.join_welcome(&ds, &out.welcome.unwrap());
    let mut carol = Member { c: Client::new_with_suite(b"carol", PQ).unwrap(), gid: vec![], cursor: 0, own: HashSet::new() };
    carol.join_external(&mut ds, &gid);
    bob.sync(&ds);
    alice.sync(&ds);
    carol.say(&mut ds, "quantum-resistant hello");
    assert_eq!(alice.sync(&ds).0, vec!["quantum-resistant hello"]);
    assert_eq!(bob.sync(&ds).0, vec!["quantum-resistant hello"]);
    // A classical client cannot join a PQ group's key package flow (suite mismatch).
    let classical = Client::new(b"dave").unwrap();
    assert!(alice.c.add(&gid, &[classical.key_package().unwrap()]).is_err());
}

/// Tree healing: after a bulk add, commits are large until the Welcome joiners update once.
#[test]
fn updates_after_a_bulk_add_shrink_commits() {
    let n = 60;
    let mut ds = Ds::default();
    let gid = b"heal".to_vec();
    let mut owner = Member::new("owner");
    owner.c.create_group(&gid, MODE_CLOSED).unwrap();
    owner.gid = gid.clone();
    ds.open(&gid, owner.c.group_info(&gid).unwrap());
    let mut ms: Vec<Member> = (0..n).map(|i| Member::new(&format!("m{i:02}"))).collect();
    let kps: Vec<_> = ms.iter().map(|m| m.c.key_package().unwrap()).collect();
    let out = owner.c.add(&gid, &kps).unwrap();
    owner.submit(&mut ds, &out).unwrap();
    let w = out.welcome.unwrap();
    for m in ms.iter_mut() {
        m.join_welcome(&ds, &w);
        assert!(m.c.needs_update(&gid));
    }
    assert!(!owner.c.needs_update(&gid));
    // The marker is part of the exported state.
    assert!(Client::import_state(&ms[0].c.export_state()).unwrap().needs_update(&gid));
    let before = owner.c.update(&gid).unwrap().commit.len();
    owner.c.discard(&gid).unwrap();
    for i in 0..n {
        let out = ms[i].c.update(&gid).unwrap();
        ms[i].submit(&mut ds, &out).unwrap();
        assert!(!ms[i].c.needs_update(&gid));
        owner.sync(&ds);
        for j in 0..n {
            if j != i {
                ms[j].sync(&ds);
            }
        }
    }
    let after = owner.c.update(&gid).unwrap().commit.len();
    assert!(after * 4 < before, "commit {before} bytes before healing, {after} after");
    eprintln!("bulk-add commit {before} bytes; after every joiner updated once {after} bytes");
    assert!(!Client::import_state(&ms[0].c.export_state()).unwrap().needs_update(&gid));
}

// ---- Server checks (decision 10 Nov: the delivery service refuses commits members would refuse). ----

#[test]
fn server_refuses_mismatched_group_info_tampering_and_old_epochs() {
    let mut ds = Ds::default();
    let (alice, bob, _carol) = group_of_three(&mut ds);
    let gid = alice.gid.clone();
    let current = ds.info(&gid);
    let out = alice.c.update(&gid).unwrap();
    let next = out.group_info.clone().unwrap();
    assert_eq!(server::check_commit(&current, &[], &out.commit, &next), Ok(2));
    // Group info that does not describe the state the commit creates (here: the current info, or
    // another member's honest commit for the same epoch).
    let e = server::check_commit(&current, &[], &out.commit, &current).unwrap_err().0;
    assert!(e.contains("group info"), "{e}");
    let other = bob.c.update(&gid).unwrap();
    let e = server::check_commit(&current, &[], &out.commit, other.group_info.as_ref().unwrap()).unwrap_err().0;
    assert!(e.contains("does not match"), "{e}");
    // A flipped byte in the signed part of the commit is refused. (The trailing membership tag
    // needs a member's key; see members_stuck_behind_a_broken_commit_rejoin_and_continue.)
    for at in [20, out.commit.len() / 3, out.commit.len() / 2] {
        let mut t = out.commit.clone();
        t[at] ^= 1;
        assert!(server::check_commit(&current, &[], &t, &next).is_err(), "tamper at {at}");
    }
    // An application message is not a commit, and encrypted messages cannot be checked.
    let msg = alice.c.send(&gid, b"x");
    assert!(msg.is_err(), "send is blocked while a commit is pending");
    alice.c.discard(&gid).unwrap();
    bob.c.discard(&gid).unwrap();
    let msg = alice.c.send(&gid, b"x").unwrap();
    assert!(server::check_commit(&current, &[], &msg, &next).unwrap_err().0.contains("signed public"));
    assert!(server::check_proposal(&current, &msg).unwrap_err().0.contains("signed public"));
    // A commit for an older epoch is refused against the current group info.
    let old = ds.groups[&gid].infos[0].clone();
    assert!(server::check_commit(&old, &[], &out.commit, &next).is_err());
    // A group whose creator is not its owner, or with more than one member, is not created.
    assert!(server::check_create(&current).is_err());
}

/// Server time to check one commit in a group grown by self-joins. `COH_SERVER_N` sets the size
/// (default 100). Run: COH_SERVER_N=1000 cargo test --release server_check_time -- --nocapture
#[test]
fn server_check_time() {
    let n: usize = std::env::var("COH_SERVER_N").ok().and_then(|v| v.parse().ok()).unwrap_or(100);
    let gid = b"timed".to_vec();
    let owner = Client::new(b"owner").unwrap();
    owner.create_group(&gid, MODE_OPEN).unwrap();
    let mut info = owner.group_info(&gid).unwrap();
    server::check_create(&info).unwrap();
    let mut last = None;
    for i in 1..n {
        let c = Client::new(format!("m{i:04}").as_bytes()).unwrap();
        let (_, out) = c.join_external(&info).unwrap();
        let next = out.group_info.clone().unwrap();
        server::check_commit(&info, &[], &out.commit, &next).unwrap();
        info = next;
        last = Some(c);
    }
    let c = last.unwrap();
    let out = c.update(&gid).unwrap();
    let next = out.group_info.unwrap();
    let mut ms = vec![];
    for _ in 0..5 {
        let t = std::time::Instant::now();
        server::check_commit(&info, &[], &out.commit, &next).unwrap();
        ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    eprintln!("server check of a key update at {n} members: median {:.1} ms, group info {} bytes", ms[2], info.len());
}

/// A rogue member breaks the part of its commit only members can check (the membership tag). The
/// server accepts it (it cannot check that part), members cannot apply it and report `stuck`, and
/// each rejoins at the newest state with its own key. The group continues with everyone in it, and
/// the owner can then remove the rogue member.
#[test]
fn members_stuck_behind_a_broken_commit_rejoin_and_continue() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let gid = alice.gid.clone();
    // Carol is the rogue member here: she corrupts the trailing membership tag of her update.
    let mut out = carol.c.update(&gid).unwrap();
    let n = out.commit.len();
    out.commit[n - 5] ^= 1;
    carol.submit(&mut ds, &out).unwrap(); // the server accepts: the tag needs a member's key
    for m in [&alice, &bob] {
        let e = m.c.receive(&gid, &last(&ds, &gid)).unwrap_err().0;
        assert!(e.starts_with("stuck:"), "{e}");
    }
    // Each stuck member rejoins from the latest group info; the server checks the rejoin.
    for m in [&mut alice, &mut bob] {
        let (g, out) = m.c.rejoin(&ds.info(&gid)).unwrap();
        assert_eq!(g, gid);
        m.cursor = ds.len(&gid);
        let i = ds.submit(&out).unwrap();
        m.own.insert(i);
    }
    for m in [&mut alice, &mut bob, &mut carol] {
        m.sync(&ds);
    }
    let e = alice.c.epoch(&gid).unwrap();
    assert_eq!((bob.c.epoch(&gid).unwrap(), carol.c.epoch(&gid).unwrap()), (e, e));
    assert_eq!(alice.c.policy(&gid).unwrap().owner(), Some(&b"alice"[..]), "roles survive a rejoin");
    alice.say(&mut ds, "back in business");
    assert_eq!(bob.sync(&ds).0, vec!["back in business"]);
    // The owner removes the rogue member.
    let rogue = carol.c.own_leaf(&gid).unwrap();
    let out = alice.c.remove(&gid, &[rogue]).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    assert!(carol.sync(&ds).1);
    bob.sync(&ds);
    assert_eq!(bob.c.members(&gid).unwrap().len(), 2);
}

/// A rejoin must use the member's own signing key: a different client with the same identity in a
/// closed group is refused by the server and by members.
#[test]
fn rejoin_needs_the_members_own_key() {
    let mut ds = Ds::default();
    let gid = b"closed-rejoin".to_vec();
    let mut alice = Member::new("alice");
    alice.c.create_group(&gid, MODE_CLOSED).unwrap();
    alice.gid = gid.clone();
    ds.open(&gid, alice.c.group_info(&gid).unwrap());
    let mut bob = Member::new("bob");
    let out = alice.c.add(&gid, &[bob.c.key_package().unwrap()]).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.join_welcome(&ds, &out.welcome.unwrap());
    // An impostor with bob's name but its own key.
    let impostor = Client::new(b"bob").unwrap();
    let (_, out) = impostor.rejoin(&ds.info(&gid)).unwrap();
    ds.submit(&out).unwrap();
    assert!(ds.server_refused().starts_with("policy:"));
    expect_refused(&alice, &ds);
    ds.rollback(&gid);
    // Bob's own rejoin works in the closed group and keeps him a single member.
    let (_, out) = bob.c.rejoin(&ds.info(&gid)).unwrap();
    bob.cursor = ds.len(&gid);
    let i = ds.submit(&out).unwrap();
    bob.own.insert(i);
    alice.sync(&ds);
    assert_eq!(alice.c.members(&gid).unwrap().len(), 2);
    bob.say(&mut ds, "rejoined");
    assert_eq!(alice.sync(&ds).0, vec!["rejoined"]);
}

// ---- E02: forward secrecy and post-compromise security, as stated in E02 FINDINGS ----------

/// Forward secrecy for messages: once read, a message's key is gone, so a copy of the member's
/// state taken afterwards cannot open it again, in the same epoch or later.
#[test]
fn e02_read_message_cannot_be_reopened_from_later_state() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, _carol) = group_of_three(&mut ds);
    alice.say(&mut ds, "secret");
    let m0 = ds.groups[&alice.gid].log.last().unwrap().clone();
    assert_eq!(bob.sync(&ds).0, vec!["secret"]);
    // Same epoch: a stolen copy of Bob's state cannot reopen it.
    let stolen = Client::import_state(&bob.c.export_state()).unwrap();
    assert!(stolen.receive(&bob.gid, &m0).is_err(), "message key must be deleted after reading");
    // After more epochs than are kept, the epoch secrets themselves are gone.
    for _ in 0..(coh_groups_mls::MAX_PAST_EPOCHS + 1) {
        let out = alice.c.update(&alice.gid).unwrap();
        alice.submit(&mut ds, &out).unwrap();
        bob.sync(&ds);
    }
    let stolen = Client::import_state(&bob.c.export_state()).unwrap();
    assert!(stolen.receive(&bob.gid, &m0).is_err());
}

/// The stated forward-secrecy window: an unread message stays readable for MAX_PAST_EPOCHS
/// commits (so a message sent just before a commit still opens) and is lost after that.
#[test]
fn e02_unread_message_window_is_max_past_epochs() {
    let mut ds = Ds::default();
    let (mut alice, bob, mut carol) = group_of_three(&mut ds);
    carol.say(&mut ds, "late reader");
    let m = ds.groups[&alice.gid].log.last().unwrap().clone();
    let start = bob.cursor;
    let advance = |alice: &mut Member, ds: &mut Ds, n: usize| {
        for _ in 0..n {
            alice.sync(ds);
            let out = alice.c.update(&alice.gid).unwrap();
            alice.submit(ds, &out).unwrap();
        }
    };
    // Within the window: Bob processes the commits first, then still opens the older message.
    advance(&mut alice, &mut ds, coh_groups_mls::MAX_PAST_EPOCHS);
    let within = Client::import_state(&bob.c.export_state()).unwrap();
    for e in &ds.groups[&alice.gid].log[start + 1..] {
        within.receive(&bob.gid, e).unwrap();
    }
    assert!(matches!(within.receive(&bob.gid, &m).unwrap(), Received::Message { .. }));
    // Past the window: one more commit and the epoch is forgotten.
    advance(&mut alice, &mut ds, 1);
    for e in &ds.groups[&alice.gid].log[start + 1..] {
        bob.c.receive(&bob.gid, e).unwrap();
    }
    assert!(bob.c.receive(&bob.gid, &m).is_err(), "epochs older than MAX_PAST_EPOCHS are erased");
}

/// Post-compromise security: an attacker with a copy of Bob's state (and the server's log)
/// reads new messages only until Bob sends a key update; after it, it reads nothing new.
#[test]
fn e02_stolen_state_heals_after_the_victims_update() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let attacker = Client::import_state(&bob.c.export_state()).unwrap();
    let mut seen = ds.len(&bob.gid);
    // Without an update the stolen copy keeps up (why periodic updates are required).
    alice.say(&mut ds, "before heal");
    let m1 = ds.groups[&alice.gid].log.last().unwrap().clone();
    assert!(matches!(attacker.receive(&bob.gid, &m1).unwrap(), Received::Message { .. }));
    seen += 1;
    bob.sync(&ds);
    carol.sync(&ds);
    // Bob updates his leaf (fresh path secrets the attacker never sees).
    let out = bob.c.update(&bob.gid).unwrap();
    bob.submit(&mut ds, &out).unwrap();
    alice.sync(&ds);
    carol.sync(&ds);
    // The attacker cannot process Bob's commit as Bob: it has no pending commit for it.
    let commit = ds.groups[&alice.gid].log[seen].clone();
    assert!(matches!(attacker.receive(&bob.gid, &commit), Ok(Received::OwnCommit { pending: false, .. }) | Err(_)));
    alice.say(&mut ds, "after heal");
    let m2 = ds.groups[&alice.gid].log.last().unwrap().clone();
    assert!(attacker.receive(&bob.gid, &m2).is_err(), "healed: stolen state cannot read new messages");
    assert_eq!(bob.sync(&ds).0, vec!["after heal"]);
}

/// Only the compromised member's own update replaces its leaf secret: an update by another member
/// does not heal Bob's stolen state (so each member must update periodically).
#[test]
fn e02_another_members_update_does_not_heal_a_stolen_leaf() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, _carol) = group_of_three(&mut ds);
    let attacker = Client::import_state(&bob.c.export_state()).unwrap();
    let start = ds.len(&bob.gid);
    let out = alice.c.update(&alice.gid).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    alice.say(&mut ds, "after alice update");
    bob.sync(&ds);
    let log = ds.groups[&alice.gid].log.clone();
    attacker.receive(&bob.gid, &log[start]).unwrap();
    assert!(matches!(attacker.receive(&bob.gid, &log[start + 1]).unwrap(), Received::Message { .. }),
        "an attacker holding Bob's leaf secret follows other members' commits");
}

// ---- E03: member maximum (plan §11.1) ---------------------------------------------------------

/// Owner sets a maximum of 3 (alice, bob, carol): a 4th cannot join or be added, a forged add is
/// refused by members and the service, lowering the maximum below the members is refused, and
/// after someone leaves there is room again.
#[test]
fn e03_full_group_refuses_joins_and_adds() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let p = alice.c.policy(&alice.gid).unwrap().with_max(3);
    let out = alice.c.set_policy(&alice.gid, &p).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    carol.sync(&ds);
    assert_eq!(bob.c.policy(&bob.gid).unwrap().max, 3, "members read the maximum");
    let dave = Member::new("dave");
    let e = dave.c.join_external(&ds.info(&alice.gid)).unwrap_err();
    assert!(e.0.contains("group is full"), "{e:?}");
    let e = alice.c.add(&alice.gid, &[dave.c.key_package().unwrap()]).unwrap_err();
    assert!(e.0.contains("group is full"), "{e:?}");
    let e = alice.c.set_policy(&alice.gid, &p.with_max(2)).unwrap_err();
    assert!(e.0.contains("maximum below the current members"), "{e:?}");
    // A forged over-maximum add: members and the service refuse it.
    let forged = alice.c.add_unchecked(&alice.gid, &[dave.c.key_package().unwrap()]).unwrap();
    ds.submit(&forged).unwrap();
    assert!(ds.server_refused().contains("group is full"));
    let last = ds.groups[&alice.gid].log.last().unwrap().clone();
    assert!(bob.c.receive(&bob.gid, &last).unwrap_err().0.contains("group is full"));
    ds.rollback(&alice.gid);
    alice.c.discard(&alice.gid).unwrap();
    // After someone leaves there is room again.
    let leaf = carol.c.own_leaf(&carol.gid).unwrap();
    let out = alice.c.remove(&alice.gid, &[leaf]).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    let mut dave = dave;
    dave.join_external(&mut ds, &alice.gid.clone());
    assert_eq!(alice.sync(&ds).1, false);
    assert_eq!(alice.c.members(&alice.gid).unwrap().len(), 3);
}

/// Two joiners race for the last slot: both build a join against the same epoch, the service takes
/// one, the other is stale and, after refreshing, is refused as full. Never four members.
#[test]
fn e03_two_joiners_race_for_the_last_slot() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let p = alice.c.policy(&alice.gid).unwrap().with_max(4);
    let out = alice.c.set_policy(&alice.gid, &p).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    carol.sync(&ds);
    let (dave, erin) = (Client::new(b"dave").unwrap(), Client::new(b"erin").unwrap());
    let info = ds.info(&alice.gid);
    let (_, d) = dave.join_external(&info).unwrap();
    let (_, e) = erin.join_external(&info).unwrap();
    ds.submit(&d).unwrap();
    assert_eq!(ds.submit(&e), Err(DsError::StaleEpoch));
    let e = Client::new(b"erin").unwrap().join_external(&ds.info(&alice.gid)).unwrap_err();
    assert!(e.0.contains("group is full"), "{e:?}");
    alice.sync(&ds);
    assert_eq!(alice.c.members(&alice.gid).unwrap().len(), 4);
}

// ---- E03: password groups (plan §5.1–5.2) -------------------------------------------------------

fn password_group(ds: &mut Ds, k: &[u8; 32]) -> (Member, Member) {
    let gid = b"pw-group".to_vec();
    let mut alice = Member::new("alice");
    alice.c.create_group(&gid, MODE_CLOSED).unwrap();
    alice.gid = gid.clone();
    ds.open(&gid, alice.c.group_info(&gid).unwrap());
    let p = alice.c.policy(&gid).unwrap().with_password(password::public_key(k));
    let out = alice.c.set_policy(&gid, &p).unwrap();
    alice.submit(ds, &out).unwrap();
    let mut bob = Member::new("bob");
    let out = alice.c.add(&gid, &[bob.c.key_package().unwrap()]).unwrap();
    alice.submit(ds, &out).unwrap();
    bob.join_welcome(ds, &out.welcome.unwrap());
    (alice, bob)
}

#[test]
fn e03_password_join_with_the_right_password_only() {
    let k = password::derive_key(b"correct horse battery", b"book club").unwrap();
    let mut ds = Ds::default();
    let (mut alice, mut bob) = password_group(&mut ds, &k);
    // Right password: the join carries a valid proof; the service and members accept it.
    let mut dave = Member::new("dave");
    let (g, out) = dave.c.join_external_password(&ds.info(&alice.gid), &k).unwrap();
    dave.gid = g;
    dave.cursor = ds.len(&alice.gid);
    let i = ds.submit(&out).unwrap();
    dave.own.insert(i);
    assert_eq!(alice.sync(&ds).1, false);
    bob.sync(&ds);
    dave.say(&mut ds, "hi from dave");
    assert_eq!(bob.sync(&ds).0, vec!["hi from dave"]);
    // Wrong password or none: the app does not even produce the join.
    let wrong = password::derive_key(b"correct horse batterz", b"book club").unwrap();
    let erin = Client::new(b"erin").unwrap();
    assert!(erin.join_external_password(&ds.info(&alice.gid), &wrong).unwrap_err().0.contains("password proof"));
    assert!(erin.join_external(&ds.info(&alice.gid)).unwrap_err().0.contains("password proof"));
}

#[test]
fn e03_service_and_members_refuse_joins_without_a_valid_proof() {
    let k = password::derive_key(b"correct horse battery", b"book club").unwrap();
    let mut ds = Ds::default();
    let (alice, bob) = password_group(&mut ds, &k);
    let info = ds.info(&alice.gid);
    let epoch = alice.c.epoch(&alice.gid).unwrap();
    let mallory = Client::new(b"mallory").unwrap();
    // Forged joins: no proof; a proof made for another joiner's leaf key (copied); a proof for an
    // earlier epoch; a proof from a wrong password. Each is refused by the service and by members.
    let other = Client::new(b"mallory").unwrap();
    let copied = password::join_proof(&k, &alice.gid, epoch, b"mallory", other.signature_key());
    let stale = password::join_proof(&k, &alice.gid, epoch - 1, b"mallory", mallory.signature_key());
    let wrong = password::join_proof(&[1; 32], &alice.gid, epoch, b"mallory", mallory.signature_key());
    for aad in [vec![], copied, stale, wrong] {
        let (_, out) = mallory.join_external_with_aad_unchecked(&info, aad).unwrap();
        ds.submit(&out).unwrap();
        assert!(ds.server_refused().contains("password proof missing or wrong"));
        let last = ds.groups[&alice.gid].log.last().unwrap().clone();
        assert!(bob.c.receive(&bob.gid, &last).unwrap_err().0.contains("password proof"));
        ds.rollback(&alice.gid);
        mallory.forget(&alice.gid).unwrap();
    }
}

#[test]
fn e03_new_password_stops_the_old_one_and_rejoin_needs_none() {
    let k = password::derive_key(b"correct horse battery", b"book club").unwrap();
    let mut ds = Ds::default();
    let (mut alice, mut bob) = password_group(&mut ds, &k);
    let k2 = password::derive_key(b"a brand new passphrase", b"book club").unwrap();
    let p = alice.c.policy(&alice.gid).unwrap().with_password(password::public_key(&k2));
    // Only the owner changes the password.
    assert!(bob.c.set_policy(&bob.gid, &p).is_err());
    let out = alice.c.set_policy(&alice.gid, &p).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    let dave = Client::new(b"dave").unwrap();
    assert!(dave.join_external_password(&ds.info(&alice.gid), &k).is_err(), "old password no longer works");
    let (_, out) = dave.join_external_password(&ds.info(&alice.gid), &k2).unwrap();
    ds.submit(&out).unwrap();
    alice.sync(&ds);
    bob.sync(&ds);
    // A member recovering (rejoin with its own key) needs no password.
    let (_, out) = bob.c.rejoin(&ds.info(&alice.gid)).unwrap();
    let i = ds.submit(&out).unwrap();
    bob.own.insert(i);
    bob.cursor = ds.len(&alice.gid);
    alice.sync(&ds);
    alice.say(&mut ds, "still here");
    assert_eq!(bob.sync(&ds).0, vec!["still here"]);
}

// ---- E03 step 5: the service cannot add members; racing joins end with one outcome ------------

/// What the service itself holds (group info, the log) is not enough to add anyone to an
/// invitation-only or password group: an outsider's self-join, a "rejoin" claiming the owner's
/// identity with a new key, and an old join replayed later are each refused by members (and the
/// checks the service runs).
#[test]
fn e03_service_cannot_add_members_to_private_groups() {
    let k = password::derive_key(b"correct horse battery", b"book club").unwrap();
    let mut ds = Ds::default();
    let (mut alice, mut bob) = password_group(&mut ds, &k);
    // A real join by dave (with the password), kept to replay later.
    let dave = Client::new(b"dave").unwrap();
    let (_, real) = dave.join_external_password(&ds.info(&alice.gid), &k).unwrap();
    ds.submit(&real).unwrap();
    alice.sync(&ds);
    bob.sync(&ds);
    // 1. Replaying dave's accepted join one epoch later: refused (bound to its epoch).
    assert_eq!(ds.commit(&real.commit, real.group_info.as_ref().unwrap()), Err(DsError::StaleEpoch));
    assert!(bob.c.receive(&bob.gid, &real.commit).is_err(), "members refuse the replay too");
    // 2. A "rejoin" claiming alice's (the owner's) identity with a key the service made.
    let fake_alice = Client::new(b"alice").unwrap();
    let (_, out) = fake_alice.rejoin(&ds.info(&alice.gid)).unwrap();
    ds.submit(&out).unwrap();
    let refused = ds.server_refused();
    assert!(refused.contains("only replace the joiner's own leaf") || refused.contains("identity already in use"), "{refused}");
    let last = ds.groups[&alice.gid].log.last().unwrap().clone();
    assert!(bob.c.receive(&bob.gid, &last).is_err());
    ds.rollback(&alice.gid);
    // 3. Switch to invitation only: an outsider's self-join (no admin, no password) is refused.
    let p = alice.c.policy(&alice.gid).unwrap().with_mode(MODE_CLOSED);
    let out = alice.c.set_policy(&alice.gid, &p).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    let mallory = Client::new(b"mallory").unwrap();
    let (_, out) = mallory.join_external_with_aad_unchecked(&ds.info(&alice.gid), password::join_proof(&k, &alice.gid, alice.c.epoch(&alice.gid).unwrap(), b"mallory", mallory.signature_key())).unwrap();
    ds.submit(&out).unwrap();
    assert!(ds.server_refused().contains("does not allow self-join"), "even with a proof from the old password");
    let last = ds.groups[&alice.gid].log.last().unwrap().clone();
    assert!(bob.c.receive(&bob.gid, &last).unwrap_err().0.contains("does not allow self-join"));
    ds.rollback(&alice.gid);
    assert_eq!(alice.c.members(&alice.gid).unwrap().len(), 3, "alice, bob, dave");
}

/// Two people join a password group at the same moment: the service takes one, the other is stale
/// and succeeds on a fresh try (room left); a fifth person is then refused as full.
#[test]
fn e03_racing_password_joins_each_end_once() {
    let k = password::derive_key(b"correct horse battery", b"book club").unwrap();
    let mut ds = Ds::default();
    let (mut alice, mut bob) = password_group(&mut ds, &k);
    let p = alice.c.policy(&alice.gid).unwrap().with_max(4);
    let out = alice.c.set_policy(&alice.gid, &p).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    let info = ds.info(&alice.gid);
    let (carol, dave) = (Client::new(b"carol").unwrap(), Client::new(b"dave").unwrap());
    let (_, c1) = carol.join_external_password(&info, &k).unwrap();
    let (_, d1) = dave.join_external_password(&info, &k).unwrap();
    ds.submit(&c1).unwrap();
    assert_eq!(ds.submit(&d1), Err(DsError::StaleEpoch), "only one join per epoch");
    let dave = Client::new(b"dave").unwrap();
    let (_, d2) = dave.join_external_password(&ds.info(&alice.gid), &k).unwrap();
    ds.submit(&d2).unwrap();
    let e = Client::new(b"erin").unwrap().join_external_password(&ds.info(&alice.gid), &k).unwrap_err();
    assert!(e.0.contains("group is full"));
    alice.sync(&ds);
    bob.sync(&ds);
    assert_eq!(alice.c.members(&alice.gid).unwrap().len(), 4);
    assert_eq!(alice.c.epoch_authenticator(&alice.gid).unwrap(), bob.c.epoch_authenticator(&bob.gid).unwrap());
}

// ---- Stage 4: ownership transfer with acceptance, retention in the policy ----

#[test]
fn stage4_ownership_moves_only_when_the_offered_member_accepts() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let p = alice.c.policy(&alice.gid).unwrap();
    // A direct handover is refused locally, by the service and by members.
    let direct = p.with_role(b"alice", ROLE_ADMIN).with_role(b"bob", ROLE_OWNER);
    assert!(alice.c.set_policy(&alice.gid, &direct).unwrap_err().0.contains("offered member accepts"));
    let forged = alice.c.set_policy_unchecked(&alice.gid, &direct).unwrap();
    ds.submit(&forged).unwrap();
    assert!(ds.server_refused().contains("offered member accepts"));
    let last = ds.groups[&alice.gid].log.last().unwrap().clone();
    assert!(bob.c.receive(&bob.gid, &last).unwrap_err().0.contains("offered member accepts"));
    ds.rollback(&alice.gid);
    alice.c.discard(&alice.gid).unwrap();
    // Only members can be offered ownership.
    assert!(alice.c.set_policy(&alice.gid, &p.with_offer(Some(b"zed"))).unwrap_err().0.contains("non-member"));
    // Offer to bob: alice stays owner and still cannot leave.
    let offered = p.with_offer(Some(b"bob"));
    let out = alice.c.set_policy(&alice.gid, &offered).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    carol.sync(&ds);
    assert_eq!(bob.c.policy(&bob.gid).unwrap().offer.as_deref(), Some(&b"bob"[..]));
    assert!(alice.c.leave(&alice.gid).is_err());
    // Carol cannot take the offer; a forged acceptance by her is refused everywhere.
    let accepted = offered.accepted_offer().unwrap();
    let stolen = Policy { roles: offered.with_role(b"carol", ROLE_OWNER).with_role(b"alice", ROLE_MEMBER).roles, offer: None, ..offered.clone() };
    assert!(carol.c.set_policy(&carol.gid, &stolen).is_err());
    let forged = carol.c.set_policy_unchecked(&carol.gid, &stolen).unwrap();
    ds.submit(&forged).unwrap();
    assert!(ds.server_refused().contains("only the owner"));
    ds.rollback(&carol.gid);
    carol.c.discard(&carol.gid).unwrap();
    // Bob may not accept with anything extra (here: also changing retention).
    assert!(bob.c.set_policy(&bob.gid, &accepted.with_retention(3)).is_err());
    // Bob accepts: he is the owner, alice an ordinary member who may now leave.
    let out = bob.c.set_policy(&bob.gid, &accepted).unwrap();
    bob.submit(&mut ds, &out).unwrap();
    alice.sync(&ds);
    carol.sync(&ds);
    for m in [&alice, &bob, &carol] {
        let q = m.c.policy(&m.gid).unwrap();
        assert_eq!((q.owner(), q.role(b"alice"), q.offer.clone()), (Some(&b"bob"[..]), ROLE_MEMBER, None));
    }
    assert!(alice.c.leave(&alice.gid).is_ok());
}

#[test]
fn stage4_offered_member_declines_or_owner_withdraws() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let p = alice.c.policy(&alice.gid).unwrap();
    let out = alice.c.set_policy(&alice.gid, &p.with_offer(Some(b"carol"))).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    carol.sync(&ds);
    bob.sync(&ds);
    // Carol declines: the offer is cleared, alice remains the owner.
    let out = carol.c.set_policy(&carol.gid, &p).unwrap();
    carol.submit(&mut ds, &out).unwrap();
    alice.sync(&ds);
    bob.sync(&ds);
    assert_eq!(alice.c.policy(&alice.gid).unwrap(), p);
    // Without an offer carol cannot change the policy at all.
    assert!(carol.c.set_policy(&carol.gid, &p.with_offer(None).with_retention(1)).is_err());
    // The owner offers again and withdraws.
    let out = alice.c.set_policy(&alice.gid, &p.with_offer(Some(b"bob"))).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    let out = alice.c.set_policy(&alice.gid, &p).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    carol.sync(&ds);
    assert!(bob.c.set_policy(&bob.gid, &p.with_offer(Some(b"bob")).accepted_offer().unwrap()).is_err(), "offer withdrawn");
}

#[test]
fn stage4_retention_is_owner_only_and_reported_to_the_service() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, mut carol) = group_of_three(&mut ds);
    let p = alice.c.policy(&alice.gid).unwrap();
    // Make bob an admin: admins still cannot change retention.
    let out = alice.c.set_policy(&alice.gid, &p.with_role(b"bob", ROLE_ADMIN)).unwrap();
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    carol.sync(&ds);
    let p = alice.c.policy(&alice.gid).unwrap();
    assert!(bob.c.set_policy(&bob.gid, &p.with_retention(3)).unwrap_err().0.contains("only the owner"));
    let info = ds.info(&alice.gid);
    let out = alice.c.set_policy(&alice.gid, &p.with_retention(3)).unwrap();
    let accepted = server::check_commit_details(&info, &[], &out.commit, out.group_info.as_ref().unwrap()).unwrap();
    assert_eq!(accepted.retention, 3);
    alice.submit(&mut ds, &out).unwrap();
    bob.sync(&ds);
    assert_eq!(bob.c.policy(&bob.gid).unwrap().retention, 3);
    // The service reads a member's role (moderator removal) and 0 for non-members.
    let info = ds.info(&alice.gid);
    assert_eq!(server::group_role(&info, b"alice").unwrap(), ROLE_OWNER);
    assert_eq!(server::group_role(&info, b"bob").unwrap(), ROLE_ADMIN);
    assert_eq!(server::group_role(&info, b"carol").unwrap(), ROLE_MEMBER);
    assert_eq!(server::group_role(&info, b"zed").unwrap(), 0);
}

/// Stage 6: a split history (here: carol applied her own commit that the service never accepted,
/// while bob's commit won the epoch) shows up as a message for the receiver's current epoch that it
/// cannot open, reported as "split" so the app can offer a rejoin; nothing in state changes.
#[test]
fn stage6_a_split_history_is_reported_as_split() {
    let mut ds = Ds::default();
    let (mut alice, mut bob, carol) = group_of_three(&mut ds);
    let epoch = alice.c.epoch(&alice.gid).unwrap();
    // Carol's branch: her own update, applied locally only.
    carol.c.update(&carol.gid).unwrap();
    carol.c.confirm(&carol.gid).unwrap();
    // The accepted branch: bob's update.
    let out = bob.c.update(&bob.gid).unwrap();
    bob.submit(&mut ds, &out).unwrap();
    alice.sync(&ds);
    assert_eq!(alice.c.epoch(&alice.gid).unwrap(), epoch + 1);
    assert_eq!(carol.c.epoch(&carol.gid).unwrap(), epoch + 1, "same epoch number, different history");
    let m = carol.c.send(&carol.gid, b"from the other branch").unwrap();
    let e = alice.c.receive(&alice.gid, &m).unwrap_err();
    assert!(e.0.starts_with("split:"), "{e:?}");
    assert_eq!(alice.c.epoch(&alice.gid).unwrap(), epoch + 1, "state unchanged");
    // An honest message on the shared branch still opens.
    let ok = bob.c.send(&bob.gid, b"same branch").unwrap();
    assert!(matches!(alice.c.receive(&alice.gid, &ok).unwrap(), Received::Message { .. }));
}
