//! E03 password groups (plan §5.2). The owner picks a password; every device derives the same
//! 32-byte group password key K = Argon2id(password, salt from the joining name). K never leaves a
//! device. From K come (domain-separated SHA-256):
//! - an Ed25519 key pair whose public half is in the group policy. A self-join in password mode
//!   carries, in the commit's authenticated data, a signature over (group, epoch, joiner identity,
//!   joiner leaf signature key). Members and the service verify it against the policy key, so no
//!   one without the password (the service included) can make a join members accept;
//! - the same key signs name lookups and group-info reads for the service;
//! - a preview key the app uses to encrypt the pre-join preview the service stores.
//! Someone holding the policy key (members, the service, a database copy) can try passwords
//! offline; Argon2id at 64 MiB and the 12-character minimum make that slow, not impossible.

use argon2::{Algorithm, Argon2, Params, Version};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::Error;

/// Argon2id cost: 64 MiB, 3 passes, one lane.
pub const ARGON_MEMORY_KIB: u32 = 64 * 1024;
pub const ARGON_PASSES: u32 = 3;
pub const MIN_PASSWORD_CHARS: usize = 12;
pub const MAX_PASSWORD_BYTES: usize = 1024;
/// Marks a password join proof in a commit's authenticated data.
pub const PROOF_TAG: &[u8; 6] = b"COHPW1";

fn h(label: &[u8], data: &[u8]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(label);
    d.update(data);
    d.finalize().into()
}

/// framed(label, parts) = label || (u32 BE length || part)*
pub fn framed(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = label.to_vec();
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

/// K from the password and the group's joining name (already normalised by the app).
pub fn derive_key(password: &[u8], name: &[u8]) -> Result<[u8; 32], Error> {
    let chars = std::str::from_utf8(password).map_err(|_| Error("password: not text".into()))?.chars().count();
    if chars < MIN_PASSWORD_CHARS || password.len() > MAX_PASSWORD_BYTES {
        return Err(Error("password: length".into()));
    }
    let salt = h(b"coh-gv2/pw-salt/v1", name);
    let params = Params::new(ARGON_MEMORY_KIB, ARGON_PASSES, 1, Some(32)).map_err(|e| Error(format!("password: {e}")))?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, &salt, &mut out)
        .map_err(|e| Error(format!("password: {e}")))?;
    Ok(out)
}

fn signing(k: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&h(b"coh-gv2/pw-sign/v1", k))
}

/// The public key placed in the group policy.
pub fn public_key(k: &[u8; 32]) -> [u8; 32] {
    signing(k).verifying_key().to_bytes()
}

/// Signs `message` with the password key (lookups, info reads, join proofs).
pub fn sign(k: &[u8; 32], message: &[u8]) -> [u8; 64] {
    signing(k).sign(message).to_bytes()
}

/// Key for the encrypted pre-join preview (AES-256-GCM in the app).
pub fn preview_key(k: &[u8; 32]) -> [u8; 32] {
    h(b"coh-gv2/pw-preview/v1", k)
}

pub fn join_message(gid: &[u8], epoch: u64, identity: &[u8], leaf_signature_key: &[u8]) -> Vec<u8> {
    framed(b"coh-gv2/pw-join/v1", &[gid, &epoch.to_be_bytes(), identity, leaf_signature_key])
}

/// The authenticated data a joiner attaches to its external commit.
pub fn join_proof(k: &[u8; 32], gid: &[u8], epoch: u64, identity: &[u8], leaf_signature_key: &[u8]) -> Vec<u8> {
    let mut aad = PROOF_TAG.to_vec();
    aad.extend_from_slice(&sign(k, &join_message(gid, epoch, identity, leaf_signature_key)));
    aad
}

/// True when `aad` is a valid join proof for the policy's password key.
pub fn verify_join(policy_key: &[u8; 32], aad: &[u8], gid: &[u8], epoch: u64, identity: &[u8], leaf_signature_key: &[u8]) -> bool {
    if aad.len() != PROOF_TAG.len() + 64 || &aad[..PROOF_TAG.len()] != PROOF_TAG {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(policy_key) else { return false };
    let sig = ed25519_dalek::Signature::from_bytes(aad[PROOF_TAG.len()..].try_into().unwrap());
    vk.verify(&join_message(gid, epoch, identity, leaf_signature_key), &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_password_and_name_give_the_same_key() {
        let a = derive_key(b"correct horse battery", b"book club").unwrap();
        assert_eq!(a, derive_key(b"correct horse battery", b"book club").unwrap());
        assert_ne!(a, derive_key(b"correct horse batterz", b"book club").unwrap());
        assert_ne!(a, derive_key(b"correct horse battery", b"book clubs").unwrap(), "the name salts the key");
        assert!(derive_key(b"short pass", b"x").is_err(), "at least 12 characters");
    }

    #[test]
    fn join_proof_binds_group_epoch_and_joiner() {
        let k = [9u8; 32];
        let pk = public_key(&k);
        let aad = join_proof(&k, b"g", 4, b"id", b"leafkey");
        assert!(verify_join(&pk, &aad, b"g", 4, b"id", b"leafkey"));
        assert!(!verify_join(&pk, &aad, b"g", 5, b"id", b"leafkey"), "another epoch");
        assert!(!verify_join(&pk, &aad, b"g", 4, b"id", b"otherkey"), "another joiner's leaf");
        assert!(!verify_join(&public_key(&[8; 32]), &aad, b"g", 4, b"id", b"leafkey"), "another password");
        assert!(!verify_join(&pk, &aad[1..], b"g", 4, b"id", b"leafkey"));
    }
}
