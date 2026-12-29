//! Multicall / batch helper.
//!
//! Bundles up to `MAX_CALLS` contract calls in one transaction. The call
//! `value` must equal the sum of sub-call values. Any failed sub-call reverts
//! the whole batch (atomic). Useful until native transaction batching lands.
//!
//! Args: `n u8 ‖ n × (to[32] ‖ value u128 ‖ entry_len u8 ‖ entry ‖ args_len u16 ‖ args)`.
//!
//! Threats:
//! * T-MC-1 value mismatch (skim or lock leftover BBC): sum must equal `value`.
//! * T-MC-2 too many calls: `n` in `1..=MAX_CALLS`.
//! * T-MC-3 call into self (re-enter the helper).
//! * T-MC-4 failed sub-call still applying later calls: first error aborts.
//! * T-MC-5 zero target.
//!
//! Security warning (MC-2): every inner sub-call runs with `caller() == multicall`,
//! NOT the transaction sender. Never call caller-authenticated or credit-owning
//! functions (such as `pay_request::deposit` or `job_board::post`) through
//! `multicall`, because ownership would accrue to `multicall` where anyone could
//! spend it. Never allowlist `multicall` in `policy_account`.
//!
//! Limits: `MAX_CALLS = 8`; entry 1..=`MAX_ENTRY` (64); args <= `MAX_ARGS` (1024)
//! per call (max total input 9,113 bytes <= 9,216-byte buffer). No admin.
//! Sub-calls use the 63/64 gas rule (`gas = 0`).

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common as c;
use bbc_contract_sdk::codec::Reader;
use bbc_contract_sdk::{Error, Host, Result, Topic, topic};

/// `Batched(caller ‖ n)`.
pub const BATCHED: Topic = topic("Batched");

/// Max calls per batch.
pub const MAX_CALLS: u8 = 8;
/// Max entry name bytes per sub-call.
pub const MAX_ENTRY: usize = 64;
/// Max args per sub-call.
pub const MAX_ARGS: usize = 1024;

/// `batch(...)`.
pub fn batch(h: &mut impl Host) -> Result<()> {
    let mut buf = [0u8; 9216];
    let nread = h.input(&mut buf)?;
    let mut r = Reader::new(buf.get(..nread).ok_or(Error::Decode)?);
    let n = r.u8()?;
    if n == 0 || n > MAX_CALLS {
        return Err(Error::InvalidArgument);
    }
    let mut total = 0u128;
    // First pass: parse and sum values (fail before any call if malformed).
    {
        let mut tmp = Reader::new(buf.get(..nread).ok_or(Error::Decode)?);
        let _ = tmp.u8()?;
        for _ in 0..n {
            let to = tmp.addr()?;
            let value = tmp.u128()?;
            let entry_len = tmp.u8()?;
            let _ = tmp.take(usize::from(entry_len))?;
            let args_len = u16::from_le_bytes([tmp.u8()?, tmp.u8()?]);
            let _ = tmp.take(usize::from(args_len))?;
            c::check_party(h, &to)?;
            if entry_len == 0
                || usize::from(entry_len) > MAX_ENTRY
                || usize::from(args_len) > MAX_ARGS
            {
                return Err(Error::InvalidArgument);
            }
            total = total.checked_add(value).ok_or(Error::Overflow)?;
        }
        tmp.finish()?;
    }
    if total != h.value() {
        return Err(Error::InvalidArgument);
    }
    for _ in 0..n {
        let to = r.addr()?;
        let value = r.u128()?;
        let entry_len = r.u8()?;
        let entry = r.take(usize::from(entry_len))?;
        let args_len = u16::from_le_bytes([r.u8()?, r.u8()?]);
        let args = r.take(usize::from(args_len))?;
        h.call(&to, value, entry, args, 0)?;
    }
    r.finish()?;
    c::emit_parts::<33>(h, &BATCHED, &[&h.caller(), &[n]])
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(batch);

#[cfg(test)]
mod tests;
