//! C interface for the delivery service (feature `server-ffi`). No callbacks, global state or I/O;
//! the caller owns every buffer. Returns the length (>= 0) of the result written to `out` when
//! accepted, -1 when refused (a short reason, NUL-terminated, is written to `out`), -2 on an
//! internal fault or when `out` is too small.
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

use crate::{server, Error};

const MAX_INPUT: usize = 16 * 1024 * 1024;

unsafe fn input<'a>(p: *const u8, n: usize) -> Result<&'a [u8], Error> {
    if p.is_null() || n == 0 || n > MAX_INPUT {
        return Err(Error("input size".into()));
    }
    Ok(slice::from_raw_parts(p, n))
}

/// Proposals arrive as consecutive (u32 big-endian length, bytes) records.
fn records(mut b: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < 4 || out.len() >= 1000 {
            return Err(Error("proposal list".into()));
        }
        let n = u32::from_be_bytes(b[..4].try_into().unwrap()) as usize;
        if n == 0 || b.len() < 4 + n {
            return Err(Error("proposal list".into()));
        }
        out.push(&b[4..4 + n]);
        b = &b[4 + n..];
    }
    Ok(out)
}

unsafe fn finish(r: std::thread::Result<Result<Vec<u8>, Error>>, out: *mut u8, cap: usize) -> i32 {
    if out.is_null() || cap < 512 {
        return -2;
    }
    let buf = slice::from_raw_parts_mut(out, cap);
    match r {
        Ok(Ok(payload)) if payload.len() <= cap => {
            buf[..payload.len()].copy_from_slice(&payload);
            payload.len() as i32
        }
        Ok(Ok(_)) => -2,
        Ok(Err(e)) => {
            let msg = e.0.as_bytes();
            let n = msg.len().min(cap - 1);
            buf[..n].copy_from_slice(&msg[..n]);
            buf[n] = 0;
            -1
        }
        Err(_) => -2,
    }
}

/// Result: u8 mode (0 closed, 1 open, 3 password) | u8 creator length | creator identity | u8 retention.
#[no_mangle]
pub unsafe extern "C" fn coh_groups_mls_check_create(info: *const u8, info_len: usize, out: *mut u8, cap: usize) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| {
        let (creator, mode, retention) = server::check_create_full(input(info, info_len)?)?;
        Ok([vec![mode, creator.len() as u8], creator, vec![retention]].concat())
    }));
    finish(r, out, cap)
}

/// Result: empty.
#[no_mangle]
pub unsafe extern "C" fn coh_groups_mls_check_proposal(
    info: *const u8, info_len: usize, wire: *const u8, wire_len: usize, out: *mut u8, cap: usize,
) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| server::check_proposal(input(info, info_len)?, input(wire, wire_len)?).map(|_| Vec::new())));
    finish(r, out, cap)
}

/// `proposals` may be null with length 0. Result: `server::Accepted::encode`.
#[no_mangle]
pub unsafe extern "C" fn coh_groups_mls_check_commit(
    info: *const u8, info_len: usize, proposals: *const u8, proposals_len: usize,
    commit: *const u8, commit_len: usize, next_info: *const u8, next_info_len: usize,
    out: *mut u8, cap: usize,
) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| {
        let list = if proposals_len == 0 { Vec::new() } else { records(input(proposals, proposals_len)?)? };
        server::check_commit_details(input(info, info_len)?, &list, input(commit, commit_len)?, input(next_info, next_info_len)?).map(|a| a.encode())
    }));
    finish(r, out, cap)
}

/// Result: `server::encode_identities` of the current members (for content-free push only).
#[no_mangle]
pub unsafe extern "C" fn coh_groups_mls_group_members(info: *const u8, info_len: usize, out: *mut u8, cap: usize) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| server::encode_identities(&server::group_members(input(info, info_len)?)?)));
    finish(r, out, cap)
}

/// Result: one byte, `member`'s role in the group info (0 when not a member). Stage 4.
#[no_mangle]
pub unsafe extern "C" fn coh_groups_mls_group_role(info: *const u8, info_len: usize, member: *const u8, member_len: usize, out: *mut u8, cap: usize) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| server::group_role(input(info, info_len)?, input(member, member_len)?).map(|r| vec![r])));
    finish(r, out, cap)
}

/// Result: the owner's member id (E01-f ownership permits).
#[no_mangle]
pub unsafe extern "C" fn coh_groups_mls_group_owner(info: *const u8, info_len: usize, out: *mut u8, cap: usize) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| server::group_owner(input(info, info_len)?)));
    finish(r, out, cap)
}

/// Result: empty when `signature` registers `key` for `epoch` by `member` (see
/// `server::check_access_registration`).
#[no_mangle]
pub unsafe extern "C" fn coh_groups_mls_check_access_registration(
    info: *const u8, info_len: usize, member: *const u8, member_len: usize, epoch: u64,
    key: *const u8, key_len: usize, signature: *const u8, signature_len: usize, out: *mut u8, cap: usize,
) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| {
        server::check_access_registration(input(info, info_len)?, input(member, member_len)?, epoch, input(key, key_len)?, input(signature, signature_len)?)
            .map(|_| Vec::new())
    }));
    finish(r, out, cap)
}

/// Result: the key package's identity.
#[no_mangle]
pub unsafe extern "C" fn coh_groups_mls_key_package_identity(kp: *const u8, kp_len: usize, out: *mut u8, cap: usize) -> i32 {
    let r = catch_unwind(AssertUnwindSafe(|| server::key_package_identity(input(kp, kp_len)?)));
    finish(r, out, cap)
}
