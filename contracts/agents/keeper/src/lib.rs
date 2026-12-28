//! Keeper / scheduler registry.
//!
//! A user registers a future call `(target, entry, args)` with a BBC bounty
//! (`value`). After `due_height`, any keeper may `execute`. The job is marked
//! done **before** the sub-call (CEI) so it cannot run twice. If the target
//! reverts, the keeper is still paid: otherwise a malicious target could grief
//! every keeper. The owner may cancel only while `height < due_height`.
//!
//! Optional condition: if `cond_target` is non-zero, `execute` first calls
//! `cond_entry(cond_args)` and requires the first return byte to be `1`.
//!
//! Entry points:
//! * `register(target[32] due u64 expiry u64 entry_len u8 entry[entry_len]
//!   args_len u16 args[args_len] cond_target[32] cond_entry_len u8 ...
//!   cond_args_len u16 ...) -> id[32]` payable, `value` is the bounty.
//! * `execute(id)`, `cancel(id)`, `get(id) -> record`.
//!
//! Threats:
//! * T-KP-1 double execution: done flag written before the call.
//! * T-KP-2 execute before due: refused.
//! * T-KP-3 owner front-runs the keeper after due: cancel refused at/after due.
//! * T-KP-4 reverting target griefs keepers: keeper paid even if the call fails.
//! * T-KP-5 bounty theft by cancel after execute: cancelled/done jobs are gone.
//! * T-KP-6 oversized args grief storage: caps `MAX_ENTRY` / `MAX_ARGS`.
//! * T-KP-7 self-call / zero target: refused.
//! * T-KP-8 condition not met: execute refused, job stays live.
//!
//! Limits: bounty `>= MIN_BOUNTY`; `due < expiry`; lifetime `<= MAX_LIFE`;
//! entry 1..=`MAX_ENTRY`; args `<= MAX_ARGS`. Sub-call gas is `CALL_GAS`.
//! Anyone may execute; the bounty is the only payment (keepers also pay tx gas).

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common as c;
use bbc_contract_sdk::codec::{Reader, Writer};
use bbc_contract_sdk::storage::{get_u64, set_u64};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `Registered(id ‖ owner ‖ due ‖ bounty)`.
pub const REGISTERED: Topic = topic("Registered");
/// `Executed(id ‖ keeper ‖ call_ok u8)`.
pub const EXECUTED: Topic = topic("Executed");
/// `Cancelled(id)`.
pub const CANCELLED: Topic = topic("Cancelled");

/// Minimum bounty (base units).
pub const MIN_BOUNTY: u128 = 1;
/// Max entry name.
pub const MAX_ENTRY: usize = 64;
/// Max call args stored.
pub const MAX_ARGS: usize = 1024;
/// Max lifetime in blocks.
pub const MAX_LIFE: u64 = 86_400;
/// Gas forwarded to the target / condition call.
pub const CALL_GAS: u64 = 1_000_000;

const ID_TAG: &[u8] = b"BBC/keeper/v1/id";
/// Fixed header of a stored job, followed by entry/args/cond blobs.
pub const HEAD_LEN: usize = 32 + 32 + 8 + 8 + 16 + 1 + 2 + 32 + 1 + 2;

/// Decoded job header plus payload slices handled separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// Owner (refund on cancel).
    pub owner: Addr,
    /// Call target.
    pub target: Addr,
    /// First height at which execute is allowed.
    pub due: u64,
    /// After this height the job can be expired (anyone, refund owner).
    pub expiry: u64,
    /// Keeper bounty.
    pub bounty: u128,
    /// Entry length.
    pub entry_len: u8,
    /// Args length.
    pub args_len: u16,
    /// Condition target (zero = none).
    pub cond_target: Addr,
    /// Condition entry length.
    pub cond_entry_len: u8,
    /// Condition args length.
    pub cond_args_len: u16,
}

impl Head {
    fn encode(&self) -> Result<[u8; HEAD_LEN]> {
        let mut out = [0u8; HEAD_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.owner)?;
        w.put(&self.target)?;
        w.u64(self.due)?;
        w.u64(self.expiry)?;
        w.u128(self.bounty)?;
        w.u8(self.entry_len)?;
        w.put(&self.args_len.to_le_bytes())?;
        w.put(&self.cond_target)?;
        w.u8(self.cond_entry_len)?;
        w.put(&self.cond_args_len.to_le_bytes())?;
        Ok(out)
    }
    fn decode(b: &[u8]) -> Result<Head> {
        let mut r = Reader::new(b);
        let h = Head {
            owner: r.addr()?,
            target: r.addr()?,
            due: r.u64()?,
            expiry: r.u64()?,
            bounty: r.u128()?,
            entry_len: r.u8()?,
            args_len: u16::from_le_bytes([r.u8()?, r.u8()?]),
            cond_target: r.addr()?,
            cond_entry_len: r.u8()?,
            cond_args_len: u16::from_le_bytes([r.u8()?, r.u8()?]),
        };
        r.finish()?;
        Ok(h)
    }
    fn payload_len(&self) -> Result<usize> {
        usize::from(self.entry_len)
            .checked_add(usize::from(self.args_len))
            .and_then(|x| x.checked_add(usize::from(self.cond_entry_len)))
            .and_then(|x| x.checked_add(usize::from(self.cond_args_len)))
            .ok_or(Error::Overflow)
    }
}

fn job_key(id: &[u8; 32]) -> Result<[u8; 33]> {
    c::skey(b'J', &[id])
}
fn nonce_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'N', &[a])
}

fn load_raw(h: &impl Host, id: &[u8; 32]) -> Result<([u8; 2048], usize)> {
    let mut buf = [0u8; 2048];
    let n = h
        .storage_read(&job_key(id)?, &mut buf)?
        .ok_or(Error::NotFound)?;
    Ok((buf, n))
}

fn parse_job(raw: &[u8]) -> Result<(Head, usize)> {
    let head = Head::decode(raw.get(..HEAD_LEN).ok_or(Error::Decode)?)?;
    let need = HEAD_LEN
        .checked_add(head.payload_len()?)
        .ok_or(Error::Overflow)?;
    if raw.len() != need {
        return Err(Error::Decode);
    }
    Ok((head, need))
}

/// `register(...) -> id`.
pub fn register(h: &mut impl Host) -> Result<()> {
    let bounty = h.value();
    if bounty < MIN_BOUNTY {
        return Err(Error::InvalidArgument);
    }
    let mut buf = [0u8; 2048];
    let n = h.input(&mut buf)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let target = r.addr()?;
    let due = r.u64()?;
    let expiry = r.u64()?;
    let entry_len = r.u8()?;
    let entry = r.take(usize::from(entry_len))?;
    let args_len = u16::from_le_bytes([r.u8()?, r.u8()?]);
    let args = r.take(usize::from(args_len))?;
    let cond_target = r.addr()?;
    let cond_entry_len = r.u8()?;
    let cond_entry = r.take(usize::from(cond_entry_len))?;
    let cond_args_len = u16::from_le_bytes([r.u8()?, r.u8()?]);
    let cond_args = r.take(usize::from(cond_args_len))?;
    r.finish()?;
    c::check_party(h, &target)?;
    if usize::from(entry_len) == 0 || usize::from(entry_len) > MAX_ENTRY {
        return Err(Error::InvalidArgument);
    }
    if usize::from(args_len) > MAX_ARGS {
        return Err(Error::InvalidArgument);
    }
    let now = h.block_height();
    if due < now || expiry <= due {
        return Err(Error::InvalidArgument);
    }
    if expiry.checked_sub(now).ok_or(Error::Overflow)? > MAX_LIFE {
        return Err(Error::InvalidArgument);
    }
    if cond_target != c::ZERO {
        c::check_party(h, &cond_target)?;
        if cond_entry_len == 0 || usize::from(cond_entry_len) > MAX_ENTRY {
            return Err(Error::InvalidArgument);
        }
        if usize::from(cond_args_len) > MAX_ARGS {
            return Err(Error::InvalidArgument);
        }
    } else if cond_entry_len != 0 || cond_args_len != 0 {
        return Err(Error::InvalidArgument);
    }
    let owner = h.caller();
    let nk = nonce_key(&owner)?;
    let nonce = get_u64(h, &nk)?;
    set_u64(h, &nk, nonce.checked_add(1).ok_or(Error::Overflow)?);
    let id = c::keyed_id(h, ID_TAG, &owner, nonce)?;
    let mut probe = [0u8; 2048];
    match h.storage_read(&job_key(&id)?, &mut probe) {
        Ok(Some(_)) => return Err(Error::AlreadyExists),
        Ok(None) => {}
        Err(Error::BufferTooSmall) => return Err(Error::AlreadyExists),
        Err(e) => return Err(e),
    }
    let head = Head {
        owner,
        target,
        due,
        expiry,
        bounty,
        entry_len,
        args_len,
        cond_target,
        cond_entry_len,
        cond_args_len,
    };
    let mut rec = [0u8; 2048];
    let mut w = Writer::new(&mut rec);
    w.put(&head.encode()?)?;
    w.put(entry)?;
    w.put(args)?;
    w.put(cond_entry)?;
    w.put(cond_args)?;
    h.storage_write(&job_key(&id)?, w.written());
    c::emit_parts::<88>(
        h,
        &REGISTERED,
        &[&id, &owner, &due.to_le_bytes(), &bounty.to_le_bytes()],
    )?;
    h.set_return(&id);
    Ok(())
}

fn read_id(h: &impl Host) -> Result<[u8; 32]> {
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.addr()?;
    r.finish()?;
    Ok(id)
}

/// `execute(id)`.
pub fn execute(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let (raw, n) = load_raw(h, &id)?;
    let slice = raw.get(..n).ok_or(Error::Decode)?;
    let (head, _) = parse_job(slice)?;
    let now = h.block_height();
    if now < head.due {
        return Err(Error::InvalidState);
    }
    if now >= head.expiry {
        return Err(Error::InvalidState);
    }
    let mut off = HEAD_LEN;
    let entry_end = off
        .checked_add(usize::from(head.entry_len))
        .ok_or(Error::Overflow)?;
    let entry = slice.get(off..entry_end).ok_or(Error::Decode)?;
    off = entry_end;
    let args_end = off
        .checked_add(usize::from(head.args_len))
        .ok_or(Error::Overflow)?;
    let args = slice.get(off..args_end).ok_or(Error::Decode)?;
    off = args_end;
    let cond_entry_end = off
        .checked_add(usize::from(head.cond_entry_len))
        .ok_or(Error::Overflow)?;
    let cond_entry = slice.get(off..cond_entry_end).ok_or(Error::Decode)?;
    off = cond_entry_end;
    let cond_args_end = off
        .checked_add(usize::from(head.cond_args_len))
        .ok_or(Error::Overflow)?;
    let cond_args = slice.get(off..cond_args_end).ok_or(Error::Decode)?;

    if head.cond_target != c::ZERO {
        h.call(&head.cond_target, 0, cond_entry, cond_args, CALL_GAS)?;
        let mut ret = [0u8; 8];
        let rn = h.return_data(&mut ret)?;
        if rn == 0 || ret.first().copied() != Some(1) {
            return Err(Error::InvalidState);
        }
    }

    // Effects before interactions.
    h.storage_remove(&job_key(&id)?);
    let keeper = h.caller();
    let call_ok = match h.call(&head.target, 0, entry, args, CALL_GAS) {
        Ok(()) => 1u8,
        Err(_) => 0u8,
    };
    c::emit_parts::<65>(h, &EXECUTED, &[&id, &keeper, &[call_ok]])?;
    h.transfer(&keeper, head.bounty)
}

/// `cancel(id)`: owner, only before due.
pub fn cancel(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let (raw, n) = load_raw(h, &id)?;
    let (head, _) = parse_job(raw.get(..n).ok_or(Error::Decode)?)?;
    if h.caller() != head.owner {
        return Err(Error::Unauthorized);
    }
    if h.block_height() >= head.due {
        return Err(Error::InvalidState);
    }
    h.storage_remove(&job_key(&id)?);
    c::emit_parts::<32>(h, &CANCELLED, &[&id])?;
    h.transfer(&head.owner, head.bounty)
}

/// `expire(id)`: anyone at/after expiry; refund owner.
pub fn expire(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let (raw, n) = load_raw(h, &id)?;
    let (head, _) = parse_job(raw.get(..n).ok_or(Error::Decode)?)?;
    if h.block_height() < head.expiry {
        return Err(Error::InvalidState);
    }
    h.storage_remove(&job_key(&id)?);
    c::emit_parts::<32>(h, &CANCELLED, &[&id])?;
    h.transfer(&head.owner, head.bounty)
}

/// `get(id) -> stored bytes`.
pub fn get(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let (raw, n) = load_raw(h, &id)?;
    h.set_return(raw.get(..n).ok_or(Error::Decode)?);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(register, execute, cancel, expire, get);

#[cfg(test)]
mod tests;
