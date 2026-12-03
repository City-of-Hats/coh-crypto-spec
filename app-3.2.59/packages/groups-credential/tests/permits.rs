//! E01-f ownership permits: blind issue, one-request spend, wallet persistence.
use coh_groups_credential::{CredError, PermitIssuer, PermitWallet};

#[test]
fn issue_spend_and_refusals() {
    let mut rng = rand::rng();
    let issuer = PermitIssuer::generate(&mut rng);
    let mut wallet = PermitWallet::from_pubkey_bytes(&issuer.pubkey_bytes()).unwrap();
    for _ in 0..2 {
        let (req, pending) = wallet.request(&mut rng).unwrap();
        let reply = issuer.issue(&mut rng, &req).unwrap();
        wallet.finish(pending, &reply).unwrap();
    }
    assert_eq!(wallet.count(), 2);

    let (spend, serial) = wallet.spend_first(&mut rng, b"create group A").unwrap();
    assert_eq!(issuer.verify_spend(&mut rng, b"create group A", &spend).unwrap(), serial, "the spend reveals its serial");
    assert_eq!(issuer.verify_spend(&mut rng, b"create group B", &spend), Err(CredError::Refused), "bound to its request");
    let mut bad = spend.clone();
    let i = bad.len() / 2;
    bad[i] ^= 1;
    assert_eq!(issuer.verify_spend(&mut rng, b"create group A", &bad), Err(CredError::Refused), "tampering refused");
    let other = PermitIssuer::generate(&mut rng);
    assert_eq!(other.verify_spend(&mut rng, b"create group A", &spend), Err(CredError::Refused), "another key refuses it");

    // A fresh spend of the same permit reveals the same serial (so the service refuses a second use).
    let (spend2, serial2) = wallet.spend_first(&mut rng, b"create group C").unwrap();
    assert_eq!(serial2, serial);
    assert_ne!(spend2, spend, "spends are re-randomised");
    wallet.discard_first();
    let (_, serial3) = wallet.spend_first(&mut rng, b"x").unwrap();
    assert_ne!(serial3, serial, "two permits have different serials");

    // Persistence: the wallet survives a restart; the issuer key survives export/import.
    let restored = PermitWallet::import_state(&wallet.export_state()).unwrap();
    assert_eq!(restored.count(), 1);
    let issuer2 = PermitIssuer::from_secret(&issuer.export_secret()).unwrap();
    let (s, ser) = restored.spend_first(&mut rng, b"y").unwrap();
    assert_eq!(issuer2.verify_spend(&mut rng, b"y", &s).unwrap(), ser);
    assert!(PermitWallet::import_state(b"junk").is_err());
}

#[test]
fn empty_wallet_cannot_spend() {
    let mut rng = rand::rng();
    let issuer = PermitIssuer::generate(&mut rng);
    let wallet = PermitWallet::from_pubkey_bytes(&issuer.pubkey_bytes()).unwrap();
    assert!(wallet.spend_first(&mut rng, b"x").is_err());
    assert!(issuer.issue(&mut rng, b"not a request").is_err());
}
