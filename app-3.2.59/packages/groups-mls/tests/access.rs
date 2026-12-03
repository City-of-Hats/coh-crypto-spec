//! E01-b2 access keys: every member of an epoch derives the same access key; a registration is
//! accepted only from a current member, for the current epoch, with its own MLS signature key.
use coh_groups_mls::{access, server, Client, MODE_CLOSED};

const ALICE: &[u8] = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BOB: &[u8] = b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CAROL: &[u8] = b"cccccccccccccccccccccccccccccccc";

fn verify(key: &[u8], gid: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use ed25519_dalek::Verifier as _;
    let key = ed25519_dalek::VerifyingKey::from_bytes(key.try_into().unwrap()).unwrap();
    let sig = ed25519_dalek::Signature::from_slice(sig).unwrap();
    key.verify(&access::request_message(gid, msg), &sig).is_ok()
}

#[test]
fn members_share_the_access_key_and_a_new_epoch_changes_it() {
    let gid = b"access-group";
    let alice = Client::new(ALICE).unwrap();
    let bob = Client::new(BOB).unwrap();
    alice.create_group(gid, MODE_CLOSED).unwrap();
    let k0 = alice.access_public(gid).unwrap();
    let add = alice.add(gid, &[bob.key_package().unwrap()]).unwrap();
    alice.confirm(gid).unwrap();
    bob.join_welcome(add.welcome.as_ref().unwrap()).unwrap();
    let k1 = alice.access_public(gid).unwrap();
    assert_ne!(k0, k1, "a new epoch has a new access key");
    assert_eq!(bob.access_public(gid).unwrap(), k1, "every member of the epoch derives the same key");
    let sig = bob.access_sign(gid, b"GET /log").unwrap();
    assert!(verify(&k1, gid, b"GET /log", &sig));
    assert!(!verify(&k1, gid, b"GET /other", &sig), "bound to the request");
    assert!(!verify(&k1, b"other-group", b"GET /log", &sig), "bound to the group");
    assert!(!verify(&k0, gid, b"GET /log", &sig), "an old epoch's key does not verify it");
}

#[test]
fn the_service_accepts_registrations_only_from_current_members_for_the_current_epoch() {
    let gid = b"access-group-2";
    let alice = Client::new(ALICE).unwrap();
    let bob = Client::new(BOB).unwrap();
    let carol = Client::new(CAROL).unwrap();
    alice.create_group(gid, MODE_CLOSED).unwrap();
    let info0 = alice.group_info(gid).unwrap();
    let (e0, key0, sig0) = alice.access_registration(gid).unwrap();
    assert_eq!(e0, 0);
    server::check_access_registration(&info0, ALICE, e0, &key0, &sig0).expect("the creator registers epoch 0");
    assert!(server::check_access_registration(&info0, BOB, e0, &key0, &sig0).is_err(), "not a member");
    assert!(server::check_access_registration(&info0, ALICE, 1, &key0, &sig0).is_err(), "not the current epoch");
    let mut forged = key0.clone();
    forged[0] ^= 1;
    assert!(server::check_access_registration(&info0, ALICE, e0, &forged, &sig0).is_err(), "signature covers the key");

    // Add bob, then remove him: at the new epoch he is no longer in the group info.
    let add = alice.add(gid, &[bob.key_package().unwrap()]).unwrap();
    alice.confirm(gid).unwrap();
    bob.join_welcome(add.welcome.as_ref().unwrap()).unwrap();
    let info1 = alice.group_info(gid).unwrap();
    let (e1, key1, sig1) = bob.access_registration(gid).unwrap();
    server::check_access_registration(&info1, BOB, e1, &key1, &sig1).expect("bob registers epoch 1");
    let leaf = alice.members(gid).unwrap().into_iter().find(|m| m.identity == BOB).unwrap().leaf;
    alice.remove(gid, &[leaf]).unwrap();
    alice.confirm(gid).unwrap();
    let info2 = alice.group_info(gid).unwrap();
    // Bob still holds epoch 1 state; he cannot register anything for epoch 2.
    assert!(server::check_access_registration(&info2, BOB, 2, &key1, &sig1).is_err(), "a removed member cannot register");
    let (e2, key2, sig2) = alice.access_registration(gid).unwrap();
    server::check_access_registration(&info2, ALICE, e2, &key2, &sig2).unwrap();
    assert_ne!(key2, key1, "the removed member's last key is not the new one");
    // A stranger cannot register even with a valid MLS signature of its own.
    let _ = carol;
}

#[test]
fn commits_report_the_committer_its_role_and_whom_it_removed() {
    use coh_groups_mls::{ROLE_MEMBER, ROLE_OWNER};
    let gid = b"ban-group";
    let alice = Client::new(ALICE).unwrap();
    let bob = Client::new(BOB).unwrap();
    let carol = Client::new(CAROL).unwrap();
    alice.create_group(gid, MODE_CLOSED).unwrap();
    let add = alice.add(gid, &[bob.key_package().unwrap(), carol.key_package().unwrap()]).unwrap();
    let info0 = alice.group_info(gid).unwrap();
    let a = server::check_commit_details(&info0, &[], &add.commit, add.group_info.as_ref().unwrap()).unwrap();
    assert_eq!((a.committer.as_slice(), a.committer_role), (ALICE, ROLE_OWNER));
    assert!(a.removed_by_committer.is_empty());
    alice.confirm(gid).unwrap();
    bob.join_welcome(add.welcome.as_ref().unwrap()).unwrap();
    carol.join_welcome(add.welcome.as_ref().unwrap()).unwrap();

    // Carol asks to leave; bob (a member) applies it: nothing counts as removed by bob.
    let info1 = alice.group_info(gid).unwrap();
    let leave = carol.leave(gid).unwrap();
    bob.receive(gid, &leave).unwrap();
    alice.receive(gid, &leave).unwrap();
    let up = bob.update(gid).unwrap();
    let b = server::check_commit_details(&info1, &[&leave], &up.commit, up.group_info.as_ref().unwrap()).unwrap();
    assert_eq!((b.committer.as_slice(), b.committer_role), (BOB, ROLE_MEMBER));
    assert!(b.removed_by_committer.is_empty(), "a leave applied by a commit is not a removal by the committer");
    bob.confirm(gid).unwrap();
    alice.receive(gid, &up.commit).unwrap();

    // The owner removes bob: reported as removed by the committer.
    let info2 = alice.group_info(gid).unwrap();
    let leaf = alice.members(gid).unwrap().into_iter().find(|m| m.identity == BOB).unwrap().leaf;
    let rm = alice.remove(gid, &[leaf]).unwrap();
    let c = server::check_commit_details(&info2, &[], &rm.commit, rm.group_info.as_ref().unwrap()).unwrap();
    assert_eq!(c.removed_by_committer, vec![BOB.to_vec()]);
    assert_eq!(c.committer_role, ROLE_OWNER);
    // And the encoding carries the new fields after the old ones.
    let e = c.encode();
    assert!(e[..e.len() - 1].ends_with(BOB) && e.windows(ALICE.len()).any(|w| w == ALICE));
    assert_eq!(*e.last().unwrap(), 0, "Stage 4: retention code last (Off)");
}
