//! E01-a spike tests: what the eligibility credential must allow and refuse.
#![allow(non_snake_case)]

use coh_groups_credential::*;
use std::time::Instant;

const NOW: u64 = 29_400_000; // minutes since the Unix epoch (Nov 2025-ish); any value works

fn issued(issuer: &Issuer, now: u64) -> Client {
    let mut rng = rand::rng();
    let mut c = Client::new(issuer.pubkey().clone());
    let (req, pending) = c.request_first(&mut rng).unwrap();
    let reply = issuer.issue_first(&mut rng, &req, now, 0).unwrap();
    c.finish_first(pending, &reply).unwrap();
    c
}

fn renewed(issuer: &Issuer, c: &mut Client, now: u64) {
    let mut rng = rand::rng();
    let (req, pending) = c.request_renew(&mut rng).unwrap();
    let reply = issuer.renew(&mut rng, &req, now, 0).unwrap();
    c.finish_renew(pending, &reply).unwrap();
}

#[test]
fn an_issued_credential_proves_eligibility_for_its_own_request_only() {
    let mut rng = rand::rng();
    let issuer = Issuer::generate(&mut rng);
    let c = issued(&issuer, NOW);
    let p = c.present(&mut rng, b"GET /groups/abc/log nonce=1", NOW).unwrap();
    assert_eq!(issuer.verify(&mut rng, b"GET /groups/abc/log nonce=1", NOW, &p), Ok(()));
    assert_eq!(issuer.verify(&mut rng, b"GET /groups/abc/log nonce=2", NOW, &p), Err(CredError::Refused), "bound to its context");
    assert_eq!(issuer.verify(&mut rng, b"GET /groups/abc/log nonce=1", NOW + 1, &p), Ok(()), "accepted with a minute of clock difference");
    assert_eq!(issuer.verify(&mut rng, b"GET /groups/abc/log nonce=1", NOW + 3, &p), Err(CredError::Refused), "a presentation is short-lived (stale minute)");
    let p = c.present(&mut rng, b"ctx", NOW + VALIDITY_MIN).unwrap();
    assert_eq!(issuer.verify(&mut rng, b"ctx", NOW + VALIDITY_MIN, &p), Ok(()), "the credential itself is still valid at its expiry minute");
}

#[test]
fn an_expired_credential_is_refused() {
    let mut rng = rand::rng();
    let issuer = Issuer::generate(&mut rng);
    let c = issued(&issuer, NOW);
    // Valid until NOW + VALIDITY_MIN (+ clock margin). The client cannot claim a later "now".
    let late = NOW + VALIDITY_MIN + CLOCK_MARGIN_MIN + 1;
    let p = c.present(&mut rng, b"ctx", NOW).unwrap();
    assert_eq!(issuer.verify(&mut rng, b"ctx", late, &p), Err(CredError::Refused), "server time decides");
    // Nor can the client claim the current minute: its hidden expiry is outside the window.
    let p = c.present(&mut rng, b"ctx", late);
    assert!(p.map(|p| issuer.verify(&mut rng, b"ctx", late, &p)).map_or(true, |r| r.is_err()), "past its expiry");
}

#[test]
fn a_credential_from_another_issuer_or_tampered_bytes_are_refused() {
    let mut rng = rand::rng();
    let issuer = Issuer::generate(&mut rng);
    let other = Issuer::generate(&mut rng);
    let c = issued(&other, NOW);
    let p = c.present(&mut rng, b"ctx", NOW).unwrap();
    assert_eq!(issuer.verify(&mut rng, b"ctx", NOW, &p), Err(CredError::Refused), "not our credential");
    let c = issued(&issuer, NOW);
    let mut p = c.present(&mut rng, b"ctx", NOW).unwrap();
    for i in [0, p.len() / 3, p.len() / 2, p.len() - 1] {
        p[i] ^= 1;
        assert_eq!(issuer.verify(&mut rng, b"ctx", NOW, &p), Err(CredError::Refused), "byte {i} flipped");
        p[i] ^= 1;
    }
    assert_eq!(issuer.verify(&mut rng, b"ctx", NOW, &p), Ok(()));
    assert_eq!(issuer.verify(&mut rng, b"ctx", NOW, &[]), Err(CredError::Refused));
}

#[test]
fn the_group_pseudonym_is_stable_per_group_and_differs_across_groups() {
    let mut rng = rand::rng();
    let issuer = Issuer::generate(&mut rng);
    let mut alice = issued(&issuer, NOW);
    let bob = issued(&issuer, NOW);
    let (g1, g2) = (b"group-one".as_slice(), b"group-two".as_slice());

    let p = alice.present_with_nym(&mut rng, b"join", g1, NOW).unwrap();
    let n1 = issuer.verify_with_nym(&mut rng, b"join", g1, NOW, &p).unwrap();
    assert_eq!(n1, alice.nym(g1).unwrap(), "the server sees exactly the client's pseudonym");
    let p = alice.present_with_nym(&mut rng, b"join", g1, NOW).unwrap();
    assert_eq!(issuer.verify_with_nym(&mut rng, b"join", g1, NOW, &p).unwrap(), n1, "same account, same group: same pseudonym");

    let p = alice.present_with_nym(&mut rng, b"join", g2, NOW).unwrap();
    let n2 = issuer.verify_with_nym(&mut rng, b"join", g2, NOW, &p).unwrap();
    assert_ne!(n1, n2, "different groups: different pseudonyms");
    assert_ne!(bob.nym(g1).unwrap(), n1, "different accounts: different pseudonyms");

    // After renewal (new credential, same hidden k) the pseudonym does not change: no ban evasion.
    renewed(&issuer, &mut alice, NOW + 4);
    let p = alice.present_with_nym(&mut rng, b"join", g1, NOW + 4).unwrap();
    assert_eq!(issuer.verify_with_nym(&mut rng, b"join", g1, NOW + 4, &p).unwrap(), n1, "stable across renewal");
}

#[test]
fn a_pseudonym_cannot_be_claimed_for_another_group_or_borrowed_from_another_account() {
    let mut rng = rand::rng();
    let issuer = Issuer::generate(&mut rng);
    let alice = issued(&issuer, NOW);
    let bob = issued(&issuer, NOW);
    let g = b"group".as_slice();
    let p = alice.present_with_nym(&mut rng, b"join", g, NOW).unwrap();
    assert_eq!(issuer.verify_with_nym(&mut rng, b"join", b"other-group", NOW, &p), Err(CredError::Refused), "made for another group");
    // Bob presents his own credential but claims Alice's pseudonym (e.g. to impersonate her or to
    // dodge his own ban): the proof that H(group) = k * Nym fails.
    let mut q = bob.present_with_nym(&mut rng, b"join", g, NOW).unwrap();
    q[8..40].copy_from_slice(&alice.nym(g).unwrap());
    assert_eq!(issuer.verify_with_nym(&mut rng, b"join", g, NOW, &q), Err(CredError::Refused), "borrowed pseudonym");
    assert_eq!(issuer.verify_with_nym(&mut rng, b"join", g, NOW, &q[..20]), Err(CredError::Refused), "truncated");
}

#[test]
fn renewal_keeps_the_hidden_secret_and_works_after_expiry() {
    let mut rng = rand::rng();
    let issuer = Issuer::generate(&mut rng);
    let mut c = issued(&issuer, NOW);
    let before = c.nym(b"g").unwrap();
    // Offline for an hour: the old credential is expired, but renewal (account authenticated by
    // the account service) still works and keeps k.
    renewed(&issuer, &mut c, NOW + 60);
    assert_eq!(c.nym(b"g").unwrap(), before);
    let p = c.present(&mut rng, b"ctx", NOW + 60).unwrap();
    assert_eq!(issuer.verify(&mut rng, b"ctx", NOW + 60, &p), Ok(()));
    // A renewal request built over a credential from another issuer is refused.
    let other = Issuer::generate(&mut rng);
    let stranger = issued(&other, NOW);
    let (req, _) = stranger.request_renew(&mut rng).unwrap();
    assert_eq!(issuer.renew(&mut rng, &req, NOW, 0).map(|_| ()), Err(CredError::Refused));
}

#[test]
fn a_renewal_cannot_swap_in_a_different_secret() {
    let mut rng = rand::rng();
    let issuer = Issuer::generate(&mut rng);
    let mut c = issued(&issuer, NOW);
    let other = issued(&issuer, NOW);
    let original = c.nym(b"g").unwrap();
    // Forge: keep the shown credential but try to carry another k into the new one.
    let cred = c.credential_mut().unwrap();
    let saved = cred.k;
    let bad = other.nym(b"g").unwrap(); // just to show the two differ
    assert_ne!(bad, original);
    cred.k = Some(curve25519_dalek::scalar::Scalar::from(12345u64));
    // The shown credential's MAC no longer matches its (changed) k, so the proof cannot verify.
    let res = c.request_renew(&mut rng).ok().map(|(req, _)| issuer.renew(&mut rng, &req, NOW, 0));
    assert!(matches!(res, None | Some(Err(CredError::Refused))), "renewal with a swapped secret is refused");
    c.credential_mut().unwrap().k = saved;
    assert_eq!(c.nym(b"g").unwrap(), original);
}

#[test]
fn presentations_are_fresh_each_time() {
    let mut rng = rand::rng();
    let issuer = Issuer::generate(&mut rng);
    let c = issued(&issuer, NOW);
    let a = c.present(&mut rng, b"ctx", NOW).unwrap();
    let b = c.present(&mut rng, b"ctx", NOW).unwrap();
    assert_ne!(a, b, "two presentations of one credential share no bytes pattern to link them");
    // The same presentation verifies twice under the same context: the server's per-request nonce
    // (part of the context) is what stops replay, not the credential.
    assert_eq!(issuer.verify(&mut rng, b"ctx", NOW, &a), Ok(()));
    assert_eq!(issuer.verify(&mut rng, b"ctx", NOW, &a), Ok(()));
}

#[test]
#[ignore]
fn timings() {
    let mut rng = rand::rng();
    let issuer = Issuer::generate(&mut rng);
    let n = 50;
    let t = Instant::now();
    let mut c = issued(&issuer, NOW);
    for _ in 1..n {
        c = issued(&issuer, NOW);
    }
    let issue = t.elapsed() / n;
    let t = Instant::now();
    for _ in 0..n {
        renewed(&issuer, &mut c, NOW);
    }
    let renew = t.elapsed() / n;
    let t = Instant::now();
    let mut p = Vec::new();
    for _ in 0..n {
        p = c.present(&mut rng, b"ctx", NOW).unwrap();
    }
    let present = t.elapsed() / n;
    let t = Instant::now();
    for _ in 0..n {
        issuer.verify(&mut rng, b"ctx", NOW, &p).unwrap();
    }
    let verify = t.elapsed() / n;
    let t = Instant::now();
    let mut q = Vec::new();
    for _ in 0..n {
        q = c.present_with_nym(&mut rng, b"ctx", b"group", NOW).unwrap();
    }
    let present_nym = t.elapsed() / n;
    let t = Instant::now();
    for _ in 0..n {
        issuer.verify_with_nym(&mut rng, b"ctx", b"group", NOW, &q).unwrap();
    }
    let verify_nym = t.elapsed() / n;
    let (req, _) = c.request_renew(&mut rng).unwrap();
    println!("TIMING issue_roundtrip={issue:?} renew_roundtrip={renew:?} present={present:?} verify={verify:?} present_nym={present_nym:?} verify_nym={verify_nym:?} presentation_bytes={} presentation_nym_bytes={} renew_request_bytes={}",
             p.len(), q.len(), req.len());
}

/// E04 (plan P05): a credential renewed just before the account is revoked must stop being
/// accepted within five minutes. Worst case: it was issued at the very start of server minute
/// NOW and the client picks the most favourable minute to claim. The last server minute that
/// accepts it is `last`; it is accepted until the end of that minute, i.e. up to `last - NOW + 1`
/// minutes after issue (and therefore after the revocation that followed it).
#[test]
fn e04_cutoff_is_within_five_minutes_of_the_last_renewal() {
    let mut rng = rand::rng();
    let issuer = Issuer::generate(&mut rng);
    let c = issued(&issuer, NOW);
    let mut last = None;
    for server in NOW..NOW + 12 {
        let accepted = (server.saturating_sub(1)..=server + 1).any(|claimed| {
            c.present(&mut rng, b"ctx", claimed).map_or(false, |p| issuer.verify(&mut rng, b"ctx", server, &p).is_ok())
        });
        if accepted {
            last = Some(server);
        }
    }
    let minutes_after_issue = last.unwrap() - NOW + 1;
    assert!(minutes_after_issue <= 5, "still accepted {minutes_after_issue} minutes after issue");
}
