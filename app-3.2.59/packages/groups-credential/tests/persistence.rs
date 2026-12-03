//! E01-c1: the issuer key and the device state survive export/import, and nothing else changes.
use coh_groups_credential::{Client, Issuer, VALIDITY_MIN};

#[test]
fn issuer_key_and_client_state_round_trip() {
    let mut rng = rand::rng();
    let now = 29_000_000u64;
    let issuer = Issuer::from_secret(&Issuer::generate(&mut rng).export_secret()).unwrap();
    assert!(Issuer::from_secret(b"not a key").is_err());
    let mut c = Client::from_pubkey_bytes(&issuer.pubkey_bytes()).unwrap();
    assert_eq!(c.expires_min(), None);
    let (req, pending) = c.request_first(&mut rng).unwrap();
    c.finish_first(pending, &issuer.issue_first(&mut rng, &req, now, 0).unwrap()).unwrap();
    assert_eq!(c.expires_min(), Some(now + VALIDITY_MIN));

    // A restarted device: same pseudonym, presentations verify.
    let restored = Client::import_state(&c.export_state()).unwrap();
    assert_eq!(restored.nym(b"g").unwrap(), c.nym(b"g").unwrap());
    let p = restored.present(&mut rng, b"ctx", now).unwrap();
    issuer.verify(&mut rng, b"ctx", now, &p).unwrap();
    let pn = restored.present_with_nym(&mut rng, b"ctx", b"g", now).unwrap();
    assert_eq!(issuer.verify_with_nym(&mut rng, b"ctx", b"g", now, &pn).unwrap(), c.nym(b"g").unwrap());

    // Renewal after restart keeps k (same pseudonym) and moves the expiry.
    let mut r = restored;
    let (req, pending) = r.request_renew(&mut rng).unwrap();
    r.finish_renew(pending, &issuer.renew(&mut rng, &req, now + 3, 0).unwrap()).unwrap();
    assert_eq!(r.expires_min(), Some(now + 3 + VALIDITY_MIN));
    assert_eq!(r.nym(b"g").unwrap(), c.nym(b"g").unwrap());

    // A credential from another issuer key does not verify.
    let other = Issuer::generate(&mut rng);
    assert!(other.verify(&mut rng, b"ctx", now, &p).is_err());
    assert!(Client::import_state(b"garbage").is_err());
}
