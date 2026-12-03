//! Eligibility credential issuer/verifier as a small process (E01-c1), like coh-groups-mls-check.
//! Started with the path of the issuer secret key file (root-owned, readable by the service); the
//! key is read once and never written out. No network. Requests on stdin, answers on stdout.
//!
//! Request:  u8 op | u32 count | count x (u32 length | bytes)      (big-endian lengths)
//!   op 1 issue first   parts: request, now minute (8 BE), tier (8 BE)        -> reply
//!   op 2 renew         parts: request, now minute (8 BE), tier (8 BE)        -> reply
//!   op 3 verify        parts: context, now minute (8 BE), presentation       -> empty
//!   op 4 verify + nym  parts: context, group id, now minute (8 BE), presentation -> pseudonym (32)
//!   op 5 public key    parts: none                                            -> public key bytes
//! E01-f ownership permits (only when started with a permit key file as the second argument):
//!   op 6 permit issue  parts: request                                         -> reply
//!   op 7 permit spend  parts: context, spend                                  -> serial (32)
//!   op 8 permit key    parts: none                                            -> permit public key bytes
//! Answer:   u8 status (0 accepted, 1 refused, 2 internal fault) | u32 length | bytes
use std::io::{self, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};

use coh_groups_credential::{Issuer, PermitIssuer};

const MAX_PART: usize = 64 * 1024;
const MAX_PARTS: usize = 8;

fn u32_from(r: &mut impl Read) -> io::Result<usize> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b) as usize)
}

fn minute(b: &[u8]) -> Result<u64, ()> {
    Ok(u64::from_be_bytes(b.try_into().map_err(|_| ())?))
}

fn run(issuer: &Issuer, permits: Option<&PermitIssuer>, op: u8, p: &[Vec<u8>]) -> Result<Vec<u8>, ()> {
    let mut rng = rand::rng();
    let refused = |_| ();
    match (op, p.len()) {
        (1, 3) => issuer.issue_first(&mut rng, &p[0], minute(&p[1])?, minute(&p[2])?).map_err(refused),
        (2, 3) => issuer.renew(&mut rng, &p[0], minute(&p[1])?, minute(&p[2])?).map_err(refused),
        (3, 3) => issuer.verify(&mut rng, &p[0], minute(&p[1])?, &p[2]).map(|_| Vec::new()).map_err(refused),
        (4, 4) => issuer.verify_with_nym(&mut rng, &p[0], &p[1], minute(&p[2])?, &p[3]).map(|n| n.to_vec()).map_err(refused),
        (5, 0) => Ok(issuer.pubkey_bytes()),
        (6, 1) => permits.ok_or(())?.issue(&mut rng, &p[0]).map_err(refused),
        (7, 2) => permits.ok_or(())?.verify_spend(&mut rng, &p[0], &p[1]).map(|s| s.to_vec()).map_err(refused),
        (8, 0) => Ok(permits.ok_or(())?.pubkey_bytes()),
        _ => Err(()),
    }
}

fn main() -> io::Result<()> {
    let path = std::env::args().nth(1).ok_or(io::ErrorKind::InvalidInput)?;
    let issuer = Issuer::from_secret(&std::fs::read(path)?).map_err(|_| io::ErrorKind::InvalidData)?;
    let permits = match std::env::args().nth(2) {
        Some(p) => Some(PermitIssuer::from_secret(&std::fs::read(p)?).map_err(|_| io::ErrorKind::InvalidData)?),
        None => None,
    };
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut op = [0u8; 1];
        match input.read(&mut op)? {
            0 => return Ok(()),
            _ => {}
        }
        let count = u32_from(&mut input)?;
        if count > MAX_PARTS {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut parts = Vec::with_capacity(count);
        for _ in 0..count {
            let n = u32_from(&mut input)?;
            if n > MAX_PART {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut v = vec![0u8; n];
            input.read_exact(&mut v)?;
            parts.push(v);
        }
        let (status, body) = match catch_unwind(AssertUnwindSafe(|| run(&issuer, permits.as_ref(), op[0], &parts))) {
            Ok(Ok(b)) => (0u8, b),
            Ok(Err(())) => (1u8, b"refused".to_vec()),
            Err(_) => (2u8, b"internal fault".to_vec()),
        };
        output.write_all(&[status])?;
        output.write_all(&(body.len() as u32).to_be_bytes())?;
        output.write_all(&body)?;
        output.flush()?;
    }
}
