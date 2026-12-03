//! Delivery-service checks as a small process (for servers where a static executable is simpler to
//! ship than a native library). Same checks as `server_ffi`. No files, no network: requests on
//! stdin, answers on stdout, until stdin closes.
//!
//! Request:  u8 op | u32 count | count x (u32 length | bytes)      (big-endian lengths)
//!   op 1 create   parts: info
//!   op 2 proposal parts: info, wire
//!   op 3 commit   parts: info, commit, next_info, proposals...
//!   op 4 key package identity  parts: key package
//!   op 5 current members       parts: info   (u16 count | (u8 length | identity)*)
//!   op 6 access-key registration parts: info, member, epoch (8 bytes BE), key, signature (empty result)
//!   op 7 group owner            parts: info   (the owner's member id)
//!   op 8 member role (Stage 4)   parts: info, member   (one byte: role, 0 when not a member)
//! op 1 answers u8 mode | u8 length | creator | (Stage 4) u8 retention.
//! Answer:   u8 status (0 accepted, 1 refused, 2 internal fault) | u32 length | bytes
//!   accepted: the same result bytes as the C interface (see server_ffi.rs); otherwise a reason.
use std::io::{self, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};

use coh_groups_mls::{server, Error};

const MAX_PART: usize = 16 * 1024 * 1024;
const MAX_TOTAL: usize = 48 * 1024 * 1024;
const MAX_PARTS: usize = 1003;

fn read_exact_or_eof(r: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    let mut at = 0;
    while at < buf.len() {
        match r.read(&mut buf[at..])? {
            0 if at == 0 => return Ok(false),
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            n => at += n,
        }
    }
    Ok(true)
}

fn u32_from(r: &mut impl Read) -> io::Result<usize> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b) as usize)
}

fn run(op: u8, parts: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    let p = |i: usize| parts.get(i).map(|v| v.as_slice()).ok_or_else(|| Error("request shape".into()));
    match op {
        1 if parts.len() == 1 => {
            let (creator, mode, retention) = server::check_create_full(p(0)?)?;
            Ok([vec![mode, creator.len() as u8], creator, vec![retention]].concat())
        }
        2 if parts.len() == 2 => server::check_proposal(p(0)?, p(1)?).map(|_| Vec::new()),
        3 if parts.len() >= 3 => {
            let props: Vec<&[u8]> = parts[3..].iter().map(|v| v.as_slice()).collect();
            server::check_commit_details(p(0)?, &props, p(1)?, p(2)?).map(|a| a.encode())
        }
        4 if parts.len() == 1 => server::key_package_identity(p(0)?),
        5 if parts.len() == 1 => server::encode_identities(&server::group_members(p(0)?)?),
        6 if parts.len() == 5 => {
            let e: [u8; 8] = p(2)?.try_into().map_err(|_| Error("epoch".into()))?;
            server::check_access_registration(p(0)?, p(1)?, u64::from_be_bytes(e), p(3)?, p(4)?).map(|_| Vec::new())
        }
        7 if parts.len() == 1 => server::group_owner(p(0)?),
        8 if parts.len() == 2 => server::group_role(p(0)?, p(1)?).map(|r| vec![r]),
        _ => Err(Error("request shape".into())),
    }
}

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut op = [0u8; 1];
        if !read_exact_or_eof(&mut input, &mut op)? {
            return Ok(());
        }
        let count = u32_from(&mut input)?;
        if count > MAX_PARTS {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut parts = Vec::with_capacity(count);
        let mut total = 0usize;
        for _ in 0..count {
            let n = u32_from(&mut input)?;
            total += n;
            if n > MAX_PART || total > MAX_TOTAL {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut v = vec![0u8; n];
            input.read_exact(&mut v)?;
            parts.push(v);
        }
        let (status, body) = match catch_unwind(AssertUnwindSafe(|| run(op[0], &parts))) {
            Ok(Ok(payload)) => (0u8, payload),
            Ok(Err(e)) => (1u8, e.0.into_bytes()),
            Err(_) => (2u8, b"internal fault".to_vec()),
        };
        let reason = if status == 0 { &body[..] } else { &body[..body.len().min(500)] };
        output.write_all(&[status])?;
        output.write_all(&(reason.len() as u32).to_be_bytes())?;
        output.write_all(reason)?;
        output.flush()?;
    }
}
