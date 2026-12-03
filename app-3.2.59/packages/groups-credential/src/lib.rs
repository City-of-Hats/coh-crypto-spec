//! E01-a spike: anonymous eligibility credential for Groups v2 (design: E01-PRIVATE-MEMBERSHIP-DESIGN.md).
//!
//! Keyed-verification anonymous credentials (muCMZ, `cmz` crate). CoH issues and verifies with the
//! same secret key. A credential has three hidden attributes:
//!   - `k`: the account's private group secret, created jointly at first issue (the issuer never
//!     learns it) and carried unchanged into every renewal (proved in zero knowledge);
//!   - `expires`: minutes since the Unix epoch, set by the issuer (issue time + VALIDITY_MIN, 2);
//!   - `tier`: set by the issuer (0 free, 1 premium), for later allowance work (P06).
//!
//! Presentations prove "valid and unexpired" without revealing any attribute and are unlinkable to
//! each other and to issuance. A presentation for a group adds the group pseudonym
//! `Nym = k^{-1} * H(group)` with a proof that `H(group) = k * Nym`: stable for one account in one
//! group (also across renewals), unlinkable across groups. Same construction as the `cmz`
//! rate-limiting example (a Dodis–Yampolskiy-style VRF on the hidden key).
//!
//! Every presentation is bound to a caller-chosen context (method, path, server nonce...), so it
//! cannot be replayed for another request. Spike only: not reviewed, not deployed.
#![allow(non_snake_case)]

use cmz::*;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use group::{Group, GroupEncoding};
use hash2group::{rfc9380::ExpandMsgXmd, FromHash};
use rand::{CryptoRng, Rng};
use sha2::Sha512;

type G = RistrettoPoint;

#[cfg(target_arch = "wasm32")]
mod wasm;

/// Minutes a credential is valid after issue. P05: service access stops within 5 minutes of
/// account revocation. The verifier also accepts a minute of clock difference on each side and
/// works in whole minutes, so a credential issued at the start of minute I is accepted until the
/// end of minute I + VALIDITY_MIN + 2: 2 here gives at most 5 minutes (E04; test
/// `e04_cutoff_is_within_five_minutes_of_the_last_renewal`). Was 5, which allowed up to 8.
pub const VALIDITY_MIN: u64 = 2;
/// Validity used in the proven statement (the presentation's expiry range). Kept at the original
/// 5 so presentations from earlier app builds stay valid; the issuer never issues beyond
/// VALIDITY_MIN, so the wider upper bound grants nothing.
const STATEMENT_VALIDITY_MIN: u64 = 5;
/// Clock margin accepted by verifiers, in minutes.
pub const CLOCK_MARGIN_MIN: u64 = 1;

const NYM_DST: &[u8] = b"COH_GROUPS_V2_NYM_RISTRETTO_XMD:SHA-512_RO_V1_";
const S_FIRST: &[u8] = b"coh-groups-v2/eligibility/first/v1";
const S_RENEW: &[u8] = b"coh-groups-v2/eligibility/renew/v1";
const S_PRESENT: &[u8] = b"coh-groups-v2/eligibility/present/v1";
const S_PRESENT_NYM: &[u8] = b"coh-groups-v2/eligibility/present-nym/v1";

CMZ! { Elig: k, expires, tier }

muCMZProtocol! { issue_first,
    ,
    N: Elig { k: J, expires: S, tier: S },
}

muCMZProtocol! { renew,
    O: Elig { k: H, expires: H, tier: H },
    N: Elig { k: H, expires: S, tier: S },
    N.k = O.k,
}

muCMZProtocol! { present<now, limit>,
    C: Elig { k: H, expires: H, tier: H },
    ,
    (now..limit).contains(C.expires),
}

muCMZProtocol! { present_nym<now, limit, @Base, @Nym>,
    C: Elig { k: H, expires: H, tier: H },
    ,
    (now..limit).contains(C.expires),
    Base = C.k * Nym,
}

// E01-f ownership permits (P06): a one-attribute credential under its own key. The serial is created
// jointly at issue, so the issuer (account service) never learns it; spending reveals it once, bound to
// one request, so the group service can refuse a second spend but cannot link it to the issuance.
CMZ! { Permit: serial }

muCMZProtocol! { permit_issue,
    ,
    N: Permit { serial: J },
}

muCMZProtocol! { permit_spend,
    C: Permit { serial: R },
    ,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CredError {
    /// Malformed bytes, failed proof, invalid MAC, expired credential, wrong context or group.
    Refused,
}

impl From<CMZError> for CredError {
    fn from(_: CMZError) -> Self {
        CredError::Refused
    }
}

type R<T> = Result<T, CredError>;

/// Hash of a group id to the pseudonym base point.
pub fn group_base(group_id: &[u8]) -> G {
    <G as FromHash<ExpandMsgXmd<Sha512>>>::from_hash(NYM_DST, group_id)
}

fn scalar(v: u64) -> Scalar {
    Scalar::from(v)
}

/// Presentation session ids: a fixed label, then the caller's context (length-prefixed).
fn session(label: &[u8], context: &[u8]) -> Vec<u8> {
    let mut s = label.to_vec();
    s.extend_from_slice(&(context.len() as u64).to_be_bytes());
    s.extend_from_slice(context);
    s
}

/// A presentation starts with the minute the client proved against (8 bytes, big-endian). It is
/// coarse and shared by everyone presenting in that minute. The verifier accepts it only within
/// CLOCK_MARGIN_MIN of its own clock and checks the proof against exactly that minute.
fn claimed_minute(presentation: &[u8], server_now: u64) -> R<(u64, &[u8])> {
    if presentation.len() < 8 {
        return Err(CredError::Refused);
    }
    let claimed = u64::from_be_bytes(presentation[..8].try_into().unwrap());
    if claimed.abs_diff(server_now) > CLOCK_MARGIN_MIN {
        return Err(CredError::Refused);
    }
    Ok((claimed, &presentation[8..]))
}

/// Accepted expiry window for a verifier at `now_min`: [now - margin, now + VALIDITY + margin].
fn window(now_min: u64) -> (Scalar, Scalar) {
    (scalar(now_min.saturating_sub(CLOCK_MARGIN_MIN)), scalar(now_min + STATEMENT_VALIDITY_MIN + CLOCK_MARGIN_MIN + 1))
}

// ---------------------------------------------------------------------------------------------
// Issuer / verifier (CoH). Holds the secret key; never sees `k`.

pub struct Issuer {
    privkey: CMZPrivkey<G>,
    pubkey: CMZPubkey<G>,
}

impl Issuer {
    pub fn generate(rng: &mut (impl CryptoRng + Rng)) -> Self {
        let (privkey, pubkey) = Elig::mucmz_gen_keys(rng);
        Issuer { privkey, pubkey }
    }

    pub fn pubkey(&self) -> &CMZPubkey<G> {
        &self.pubkey
    }

    /// First credential for an account. The caller (account service) must allow this once per
    /// account (otherwise a banned account could take a fresh `k`).
    pub fn issue_first(&self, rng: &mut (impl CryptoRng + Rng), request: &[u8], now_min: u64, tier: u64) -> R<Vec<u8>> {
        let req = issue_first::Request::try_from(request).map_err(|_| CredError::Refused)?;
        let (reply, _) = issue_first::handle(
            rng,
            S_FIRST,
            req,
            |N: &mut Elig| {
                N.set_privkey(&self.privkey);
                N.expires = Some(scalar(now_min + VALIDITY_MIN));
                N.tier = Some(scalar(tier));
                Ok(())
            },
            |_N: &Elig| Ok(()),
        )?;
        Ok(reply.as_bytes())
    }

    /// Renewal: the client shows its previous credential (expired or not; the account itself is
    /// authenticated by the account service) and receives a new one with the same hidden `k`.
    pub fn renew(&self, rng: &mut (impl CryptoRng + Rng), request: &[u8], now_min: u64, tier: u64) -> R<Vec<u8>> {
        let req = renew::Request::try_from(request).map_err(|_| CredError::Refused)?;
        let (reply, _) = renew::handle(
            rng,
            S_RENEW,
            req,
            |O: &mut Elig, N: &mut Elig| {
                O.set_privkey(&self.privkey);
                N.set_privkey(&self.privkey);
                N.expires = Some(scalar(now_min + VALIDITY_MIN));
                N.tier = Some(scalar(tier));
                Ok(())
            },
            |_O: &Elig, _N: &Elig| Ok(()),
        )?;
        Ok(reply.as_bytes())
    }

    /// "An eligible account" for one request. `context` must equal the client's.
    pub fn verify(&self, rng: &mut (impl CryptoRng + Rng), context: &[u8], now_min: u64, presentation: &[u8]) -> R<()> {
        let (claimed, rest) = claimed_minute(presentation, now_min)?;
        let req = present::Request::try_from(rest).map_err(|_| CredError::Refused)?;
        let (now, limit) = window(claimed);
        present::handle(
            rng,
            &session(S_PRESENT, context),
            req,
            |C: &mut Elig| {
                C.set_privkey(&self.privkey);
                Ok(present::Params { now, limit })
            },
            |_C: &Elig| Ok(()),
        )?;
        Ok(())
    }

    /// As `verify`, and returns the account's pseudonym for `group_id` (32 bytes).
    pub fn verify_with_nym(&self, rng: &mut (impl CryptoRng + Rng), context: &[u8], group_id: &[u8], now_min: u64, presentation: &[u8]) -> R<[u8; 32]> {
        let (claimed, presentation) = claimed_minute(presentation, now_min)?;
        if presentation.len() < 32 {
            return Err(CredError::Refused);
        }
        let mut nym_bytes = [0u8; 32];
        nym_bytes.copy_from_slice(&presentation[..32]);
        let Nym = Option::<G>::from(G::from_bytes(&nym_bytes)).ok_or(CredError::Refused)?;
        let req = present_nym::Request::try_from(&presentation[32..]).map_err(|_| CredError::Refused)?;
        let (now, limit) = window(claimed);
        let Base = group_base(group_id);
        present_nym::handle(
            rng,
            &session(S_PRESENT_NYM, context),
            req,
            |C: &mut Elig| {
                C.set_privkey(&self.privkey);
                Ok(present_nym::Params { now, limit, Base, Nym })
            },
            |_C: &Elig| Ok(()),
        )?;
        Ok(nym_bytes)
    }
}

// ---------------------------------------------------------------------------------------------
// Ownership permits (E01-f). Issued blindly by the account service against the account's allowance,
// or returned by the group service when an owner hands over or closes a group (reconciliation);
// spent once at group creation or when claiming ownership.

const S_PERMIT_ISSUE: &[u8] = b"coh-groups-v2/permit/issue/v1";
const S_PERMIT_SPEND: &[u8] = b"coh-groups-v2/permit/spend/v1";

pub struct PermitIssuer {
    privkey: CMZPrivkey<G>,
    pubkey: CMZPubkey<G>,
}

impl PermitIssuer {
    pub fn generate(rng: &mut (impl CryptoRng + Rng)) -> Self {
        let (privkey, pubkey) = Permit::mucmz_gen_keys(rng);
        PermitIssuer { privkey, pubkey }
    }

    /// One permit with a serial the issuer does not see.
    pub fn issue(&self, rng: &mut (impl CryptoRng + Rng), request: &[u8]) -> R<Vec<u8>> {
        let req = permit_issue::Request::try_from(request).map_err(|_| CredError::Refused)?;
        let (reply, _) = permit_issue::handle(
            rng,
            S_PERMIT_ISSUE,
            req,
            |N: &mut Permit| {
                N.set_privkey(&self.privkey);
                Ok(())
            },
            |_N: &Permit| Ok(()),
        )?;
        Ok(reply.as_bytes())
    }

    /// Checks a spend for this `context`; returns the permit's serial (32 bytes). The caller must
    /// refuse a serial it has seen before.
    pub fn verify_spend(&self, rng: &mut (impl CryptoRng + Rng), context: &[u8], spend: &[u8]) -> R<[u8; 32]> {
        let req = permit_spend::Request::try_from(spend).map_err(|_| CredError::Refused)?;
        let mut serial = None;
        permit_spend::handle(
            rng,
            &session(S_PERMIT_SPEND, context),
            req,
            |C: &mut Permit| {
                C.set_privkey(&self.privkey);
                Ok(())
            },
            |C: &Permit| {
                serial = C.serial;
                Ok(())
            },
        )?;
        Ok(serial.ok_or(CredError::Refused)?.to_bytes())
    }

    pub fn export_secret(&self) -> Vec<u8> {
        postcard::to_allocvec(&(&self.privkey, &self.pubkey)).expect("serialize permit key")
    }

    pub fn from_secret(bytes: &[u8]) -> R<Self> {
        let (privkey, pubkey): (CMZPrivkey<G>, CMZPubkey<G>) = refused(postcard::from_bytes(bytes))?;
        Ok(PermitIssuer { privkey, pubkey })
    }

    pub fn pubkey_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&self.pubkey).expect("serialize permit public key")
    }
}

/// The device's unspent permits (keep in protected storage).
pub struct PermitWallet {
    pubkey: CMZPubkey<G>,
    permits: Vec<Permit>,
}

impl PermitWallet {
    pub fn from_pubkey_bytes(bytes: &[u8]) -> R<Self> {
        Ok(PermitWallet { pubkey: refused(postcard::from_bytes(bytes))?, permits: Vec::new() })
    }

    pub fn pubkey_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&self.pubkey).expect("serialize permit public key")
    }

    pub fn count(&self) -> usize {
        self.permits.len()
    }

    pub fn request(&self, rng: &mut (impl CryptoRng + Rng)) -> R<(Vec<u8>, Pending<permit_issue::ClientState>)> {
        let (req, state) = permit_issue::prepare(rng, S_PERMIT_ISSUE, Permit::using_pubkey(&self.pubkey))?;
        Ok((req.as_bytes(), Pending(state)))
    }

    pub fn finish(&mut self, pending: Pending<permit_issue::ClientState>, reply: &[u8]) -> R<()> {
        let reply = permit_issue::Reply::try_from(reply).map_err(|_| CredError::Refused)?;
        let permit = pending.0.finalize(reply).map_err(|(e, _)| CredError::from(e))?;
        self.permits.push(permit);
        Ok(())
    }

    /// A spend of the oldest permit for `context`. The permit is kept until `discard_first` (call it
    /// once the service has accepted, so a lost reply does not lose the permit: re-spending the same
    /// serial for the same operation is refused only if the first one succeeded).
    pub fn spend_first(&self, rng: &mut (impl CryptoRng + Rng), context: &[u8]) -> R<(Vec<u8>, [u8; 32])> {
        let p = self.permits.first().ok_or(CredError::Refused)?;
        let serial = p.serial.ok_or(CredError::Refused)?.to_bytes();
        let (req, _) = permit_spend::prepare(rng, &session(S_PERMIT_SPEND, context), p)?;
        Ok((req.as_bytes(), serial))
    }

    pub fn discard_first(&mut self) {
        if !self.permits.is_empty() {
            self.permits.remove(0);
        }
    }

    pub fn export_state(&self) -> Vec<u8> {
        postcard::to_allocvec(&(&self.pubkey, &self.permits)).expect("serialize permits")
    }

    pub fn import_state(bytes: &[u8]) -> R<Self> {
        let (pubkey, permits): (CMZPubkey<G>, Vec<Permit>) = refused(postcard::from_bytes(bytes))?;
        Ok(PermitWallet { pubkey, permits })
    }
}

// ---------------------------------------------------------------------------------------------
// Persistence (E01-c1). Keys and client state as postcard bytes; the issuer secret lives only in a
// root-owned file on the server, the client state in the device's protected storage.

fn refused<T, E>(r: Result<T, E>) -> R<T> {
    r.map_err(|_| CredError::Refused)
}

impl Issuer {
    pub fn export_secret(&self) -> Vec<u8> {
        postcard::to_allocvec(&(&self.privkey, &self.pubkey)).expect("serialize issuer key")
    }

    pub fn from_secret(bytes: &[u8]) -> R<Self> {
        let (privkey, pubkey): (CMZPrivkey<G>, CMZPubkey<G>) = refused(postcard::from_bytes(bytes))?;
        Ok(Issuer { privkey, pubkey })
    }

    /// Public key as sent to (and pinned by) clients.
    pub fn pubkey_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&self.pubkey).expect("serialize public key")
    }
}

/// Minutes value of a small scalar (as set by the issuer), if it fits in 64 bits.
fn scalar_u64(s: &Scalar) -> Option<u64> {
    let b = s.to_bytes();
    if b[8..].iter().any(|x| *x != 0) {
        return None;
    }
    Some(u64::from_le_bytes(b[..8].try_into().ok()?))
}

impl Client {
    pub fn from_pubkey_bytes(bytes: &[u8]) -> R<Self> {
        Ok(Client::new(refused(postcard::from_bytes(bytes))?))
    }

    pub fn pubkey_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&self.pubkey).expect("serialize public key")
    }

    /// Public key and credential (including the hidden `k`): keep in protected storage only.
    pub fn export_state(&self) -> Vec<u8> {
        postcard::to_allocvec(&(&self.pubkey, &self.cred)).expect("serialize client state")
    }

    pub fn import_state(bytes: &[u8]) -> R<Self> {
        let (pubkey, cred): (CMZPubkey<G>, Option<Elig>) = refused(postcard::from_bytes(bytes))?;
        Ok(Client { pubkey, cred })
    }

    /// Minute (since the Unix epoch) the held credential expires, if any.
    pub fn expires_min(&self) -> Option<u64> {
        self.cred.as_ref().and_then(|c| c.expires).and_then(|e| scalar_u64(&e))
    }
}

// ---------------------------------------------------------------------------------------------
// Client (device). Holds the credential, including the hidden `k`, in protected storage.

pub struct Client {
    pubkey: CMZPubkey<G>,
    cred: Option<Elig>,
}

pub struct Pending<S>(S);

impl Client {
    pub fn new(pubkey: CMZPubkey<G>) -> Self {
        Client { pubkey, cred: None }
    }

    pub fn has_credential(&self) -> bool {
        self.cred.is_some()
    }

    pub fn request_first(&self, rng: &mut (impl CryptoRng + Rng)) -> R<(Vec<u8>, Pending<issue_first::ClientState>)> {
        let (req, state) = issue_first::prepare(rng, S_FIRST, Elig::using_pubkey(&self.pubkey))?;
        Ok((req.as_bytes(), Pending(state)))
    }

    pub fn finish_first(&mut self, pending: Pending<issue_first::ClientState>, reply: &[u8]) -> R<()> {
        let reply = issue_first::Reply::try_from(reply).map_err(|_| CredError::Refused)?;
        let cred = pending.0.finalize(reply).map_err(|(e, _)| CredError::from(e))?;
        self.cred = Some(cred);
        Ok(())
    }

    pub fn request_renew(&self, rng: &mut (impl CryptoRng + Rng)) -> R<(Vec<u8>, Pending<renew::ClientState>)> {
        let old = self.cred.as_ref().ok_or(CredError::Refused)?;
        let mut n = Elig::using_pubkey(&self.pubkey);
        n.k = old.k;
        let (req, state) = renew::prepare(rng, S_RENEW, old, n)?;
        Ok((req.as_bytes(), Pending(state)))
    }

    pub fn finish_renew(&mut self, pending: Pending<renew::ClientState>, reply: &[u8]) -> R<()> {
        let reply = renew::Reply::try_from(reply).map_err(|_| CredError::Refused)?;
        let cred = pending.0.finalize(reply).map_err(|(e, _)| CredError::from(e))?;
        self.cred = Some(cred);
        Ok(())
    }

    pub fn present(&self, rng: &mut (impl CryptoRng + Rng), context: &[u8], now_min: u64) -> R<Vec<u8>> {
        let c = self.cred.as_ref().ok_or(CredError::Refused)?;
        let (now, limit) = window(now_min);
        let (req, _) = present::prepare(rng, &session(S_PRESENT, context), c, &present::Params { now, limit })?;
        let mut out = now_min.to_be_bytes().to_vec();
        out.extend(req.as_bytes());
        Ok(out)
    }

    /// The account's pseudonym in `group_id` (what the server sees at join and for bans).
    pub fn nym(&self, group_id: &[u8]) -> R<[u8; 32]> {
        let k = self.cred.as_ref().and_then(|c| c.k).ok_or(CredError::Refused)?;
        Ok((k.invert() * group_base(group_id)).to_bytes())
    }

    pub fn present_with_nym(&self, rng: &mut (impl CryptoRng + Rng), context: &[u8], group_id: &[u8], now_min: u64) -> R<Vec<u8>> {
        let c = self.cred.as_ref().ok_or(CredError::Refused)?;
        let k = c.k.ok_or(CredError::Refused)?;
        let Base = group_base(group_id);
        let Nym = k.invert() * Base;
        let (now, limit) = window(now_min);
        let (req, _) = present_nym::prepare(rng, &session(S_PRESENT_NYM, context), c, &present_nym::Params { now, limit, Base, Nym })?;
        let mut out = now_min.to_be_bytes().to_vec();
        out.extend(Nym.to_bytes());
        out.extend(req.as_bytes());
        Ok(out)
    }

    /// Test hook: direct access to the held credential (to build forged inputs).
    #[doc(hidden)]
    pub fn credential_mut(&mut self) -> Option<&mut Elig> {
        self.cred.as_mut()
    }
}
