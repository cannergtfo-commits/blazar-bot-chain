//! Keeper / scheduler registry.
//!
//! A user registers a future call `(target, entry, args)` with a BBC bounty
//! (`value`). After `due_height`, any keeper may `execute`. The job is marked
//! done **before** the sub-call (CEI) so it cannot run twice. If the target
//! reverts, the keeper receives `floor(bounty / 2)` and the owner receives the
//! rest; the job is marked failed and cannot be executed again until the owner
//! `reschedule`s it with a new bounty. The owner may cancel only while
//! `height < due_height`.
//!
//! Optional condition: if `cond_target` is non-zero, `execute` first calls
//! `cond_entry(cond_args)` and requires the first return byte to be `1`.
//!
//! Entry points:
//! * `register(target[32] due u64 expiry u64 entry_len u8 entry[entry_len]
//!   args_len u16 args[args_len] cond_target[32] cond_entry_len u8 ...
//!   cond_args_len u16 ...) -> id[32]` payable, `value` is the bounty.
//! * `execute(id)`, `cancel(id)`, `expire(id)`, `get(id) -> record`.
//! * `list_due(limit u8) -> n u8 ‖ n × id[32]` (open jobs with `due <= height < expiry`).
//! * `reschedule(id[32] due u64 expiry u64)` payable: owner only, failed jobs;
//!   `value` is the new bounty.
//!
//! Threats:
//! * T-KP-1 double execution: done flag written before the call.
//! * T-KP-2 execute before due: refused.
//! * T-KP-3 owner front-runs the keeper after due: cancel refused at/after due.
//! * T-KP-4 reverting target: 50/50 split, job failed, no second execute.
//! * T-KP-5 bounty theft by cancel after execute: cancelled/done jobs are gone.
//! * T-KP-9 reschedule by a stranger, or of a live job, is refused.
//! * T-KP-10 list_due never returns failed, cancelled, or not-yet-due jobs.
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
/// `Executed(id ‖ keeper ‖ call_ok u8 ‖ keeper_paid u128 ‖ owner_paid u128)`.
pub const EXECUTED: Topic = topic("Executed");
/// `Cancelled(id)`.
pub const CANCELLED: Topic = topic("Cancelled");
/// `Failed(id ‖ keeper ‖ keeper_paid ‖ owner_paid)`.
pub const FAILED: Topic = topic("Failed");
/// `Rescheduled(id ‖ due ‖ bounty)`.
pub const RESCHEDULED: Topic = topic("Rescheduled");

/// Job is open and executable when due.
pub const ST_OPEN: u8 = 0;
/// Target reverted; waiting for owner reschedule.
pub const ST_FAILED: u8 = 1;
/// Max open jobs in the on-chain index.
pub const MAX_OPEN: u64 = 64;

/// Minimum bounty (0.001 BBC in base units).
pub const MIN_BOUNTY: u128 = 1_000_000_000_000_000;
/// Max entry name.
pub const MAX_ENTRY: usize = 64;
/// Max call args stored.
pub const MAX_ARGS: usize = 1024;
/// Max lifetime in blocks.
pub const MAX_LIFE: u64 = 86_400;
/// Gas forwarded to the target / condition call.
pub const CALL_GAS: u64 = 1_000_000;
/// Extra gas required beyond `CALL_GAS` so the 63/64 rule delivers full `CALL_GAS` plus settlement.
pub const GAS_RESERVE: u64 = 150_000;
/// Stack buffer size for a stored job (`HEAD_LEN + 2*MAX_ENTRY + 2*MAX_ARGS = 2311 <= 2400`).
const MAX_RECORD: usize = 2400;

const ID_TAG: &[u8] = b"BBC/keeper/v1/id";
/// Fixed header of a stored job, followed by entry/args/cond blobs.
pub const HEAD_LEN: usize = 32 + 32 + 8 + 8 + 16 + 1 + 2 + 32 + 1 + 2 + 1;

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
    /// [`ST_OPEN`] or [`ST_FAILED`].
    pub status: u8,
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
        w.u8(self.status)?;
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
            status: r.u8()?,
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
fn open_count_key() -> &'static [u8] {
    b"C"
}
fn open_slot_key(i: u64) -> Result<[u8; 9]> {
    c::skey(b'D', &[&i.to_le_bytes()])
}

fn open_count(h: &impl Host) -> Result<u64> {
    get_u64(h, open_count_key())
}

fn index_add(h: &mut impl Host, id: &[u8; 32]) -> Result<()> {
    let n = open_count(h)?;
    if n < MAX_OPEN {
        h.storage_write(&open_slot_key(n)?, id);
        set_u64(
            h,
            open_count_key(),
            n.checked_add(1).ok_or(Error::Overflow)?,
        );
        return Ok(());
    }
    // Index is full: evict the first expired or non-open slot if any; otherwise
    // succeed without indexing (keepers still discover the job via `Registered`).
    let now = h.block_height();
    let mut i = 0u64;
    while i < n {
        let sk = open_slot_key(i)?;
        let stale = match bbc_contract_sdk::storage::get_array::<32>(h, &sk)? {
            None => true,
            Some(old_id) => match load_raw(h, &old_id) {
                Ok((raw, rn)) => match raw.get(..rn).ok_or(Error::Decode).and_then(parse_job) {
                    Ok((head, _)) => head.status != ST_OPEN || now >= head.expiry,
                    Err(_) => true,
                },
                Err(_) => true,
            },
        };
        if stale {
            h.storage_write(&sk, id);
            return Ok(());
        }
        i = i.checked_add(1).ok_or(Error::Overflow)?;
    }
    Ok(())
}

fn index_remove(h: &mut impl Host, id: &[u8; 32]) -> Result<()> {
    let n = open_count(h)?;
    let mut found = None;
    let mut i = 0u64;
    while i < n {
        if bbc_contract_sdk::storage::get_array::<32>(h, &open_slot_key(i)?)? == Some(*id) {
            found = Some(i);
            break;
        }
        i = i.checked_add(1).ok_or(Error::Overflow)?;
    }
    let Some(at) = found else {
        return Ok(());
    };
    let last = n.checked_sub(1).ok_or(Error::Overflow)?;
    if at != last
        && let Some(moved) = bbc_contract_sdk::storage::get_array::<32>(h, &open_slot_key(last)?)?
    {
        h.storage_write(&open_slot_key(at)?, &moved);
    }
    h.storage_remove(&open_slot_key(last)?);
    set_u64(h, open_count_key(), last);
    Ok(())
}

fn load_raw(h: &impl Host, id: &[u8; 32]) -> Result<([u8; MAX_RECORD], usize)> {
    let mut buf = [0u8; MAX_RECORD];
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
    let mut buf = [0u8; MAX_RECORD];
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
    let mut probe = [0u8; MAX_RECORD];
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
        status: ST_OPEN,
    };
    index_add(h, &id)?;
    let mut rec = [0u8; MAX_RECORD];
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
    if head.status != ST_OPEN {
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

    // KP-2: require enough remaining gas so the keeper cannot starve the target.
    let min_gas = CALL_GAS.checked_add(GAS_RESERVE).ok_or(Error::Overflow)?;
    if h.gas_left() < min_gas {
        return Err(Error::Insufficient);
    }

    // Effects before interactions (KP-4): remove from open index and mark ST_FAILED
    // with bounty = 0 before the sub-call so the job can never execute or pay twice.
    index_remove(h, &id)?;
    let mut failed = head;
    failed.status = ST_FAILED;
    failed.bounty = 0;
    let mut rec = [0u8; MAX_RECORD];
    let mut w = Writer::new(&mut rec);
    w.put(&failed.encode()?)?;
    let payload = slice.get(HEAD_LEN..).ok_or(Error::Decode)?;
    w.put(payload)?;
    h.storage_write(&job_key(&id)?, w.written());

    let keeper = h.caller();
    let call_ok = match h.call(&head.target, 0, entry, args, CALL_GAS) {
        Ok(()) => 1u8,
        Err(Error::Host(s)) if s == bbc_contract_sdk::abi::status::OUT_OF_GAS => {
            return Err(Error::Host(s));
        }
        Err(_) => 0u8,
    };
    if call_ok == 1 {
        h.storage_remove(&job_key(&id)?);
        c::emit_parts::<97>(
            h,
            &EXECUTED,
            &[
                &id,
                &keeper,
                &[1],
                &head.bounty.to_le_bytes(),
                &0u128.to_le_bytes(),
            ],
        )?;
        h.transfer(&keeper, head.bounty)
    } else {
        let keeper_paid = head.bounty.checked_div(2).ok_or(Error::Overflow)?;
        let owner_paid = head
            .bounty
            .checked_sub(keeper_paid)
            .ok_or(Error::Overflow)?;
        c::emit_parts::<96>(
            h,
            &FAILED,
            &[
                &id,
                &keeper,
                &keeper_paid.to_le_bytes(),
                &owner_paid.to_le_bytes(),
            ],
        )?;
        if keeper_paid != 0 {
            h.transfer(&keeper, keeper_paid)?;
        }
        if owner_paid != 0 {
            h.transfer(&head.owner, owner_paid)?;
        }
        Ok(())
    }
}

/// `cancel(id)`: owner, before due if open, or at any height if failed (reclaims storage deposit).
pub fn cancel(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let (raw, n) = load_raw(h, &id)?;
    let (head, _) = parse_job(raw.get(..n).ok_or(Error::Decode)?)?;
    if h.caller() != head.owner {
        return Err(Error::Unauthorized);
    }
    if head.status == ST_FAILED {
        h.storage_remove(&job_key(&id)?);
        return c::emit_parts::<32>(h, &CANCELLED, &[&id]);
    }
    if head.status != ST_OPEN {
        return Err(Error::InvalidState);
    }
    if h.block_height() >= head.due {
        return Err(Error::InvalidState);
    }
    index_remove(h, &id)?;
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
    if head.status == ST_OPEN {
        index_remove(h, &id)?;
    }
    let refund = head.bounty;
    h.storage_remove(&job_key(&id)?);
    c::emit_parts::<32>(h, &CANCELLED, &[&id])?;
    if refund != 0 {
        h.transfer(&head.owner, refund)?;
    }
    Ok(())
}

/// `list_due(limit) -> n ‖ ids`.
pub fn list_due(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<1>(h)?;
    let mut r = c::reader(&buf, n)?;
    let limit = r.u8()?;
    r.finish()?;
    let cap = if limit == 0 { 16 } else { limit };
    let now = h.block_height();
    let total = open_count(h)?;
    let mut out = [0u8; 1 + 32 * 64];
    let mut w = Writer::new(&mut out);
    w.u8(0)?; // placeholder count
    let mut listed = 0u8;
    let mut i = 0u64;
    while i < total && listed < cap {
        if let Some(id) = bbc_contract_sdk::storage::get_array::<32>(h, &open_slot_key(i)?)?
            && let Ok((raw, rn)) = load_raw(h, &id)
            && let Ok((head, _)) = parse_job(raw.get(..rn).ok_or(Error::Decode)?)
            && head.status == ST_OPEN
            && now >= head.due
            && now < head.expiry
        {
            w.put(&id)?;
            listed = listed.checked_add(1).ok_or(Error::Overflow)?;
        }
        i = i.checked_add(1).ok_or(Error::Overflow)?;
    }
    let written = w.written();
    let mut result = [0u8; 1 + 32 * 64];
    result
        .get_mut(..written.len())
        .ok_or(Error::BufferTooSmall)?
        .copy_from_slice(written);
    if let Some(slot) = result.first_mut() {
        *slot = listed;
    }
    h.set_return(result.get(..written.len()).ok_or(Error::Decode)?);
    Ok(())
}

/// `reschedule(id, due, expiry)` payable.
pub fn reschedule(h: &mut impl Host) -> Result<()> {
    let bounty = h.value();
    if bounty < MIN_BOUNTY {
        return Err(Error::InvalidArgument);
    }
    let (buf, n) = c::args::<48>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.addr()?;
    let due = r.u64()?;
    let expiry = r.u64()?;
    r.finish()?;
    let (raw, rn) = load_raw(h, &id)?;
    let slice = raw.get(..rn).ok_or(Error::Decode)?;
    let (mut head, _) = parse_job(slice)?;
    if h.caller() != head.owner {
        return Err(Error::Unauthorized);
    }
    if head.status != ST_FAILED {
        return Err(Error::InvalidState);
    }
    let now = h.block_height();
    if due < now || expiry <= due {
        return Err(Error::InvalidArgument);
    }
    if expiry.checked_sub(now).ok_or(Error::Overflow)? > MAX_LIFE {
        return Err(Error::InvalidArgument);
    }
    head.due = due;
    head.expiry = expiry;
    head.bounty = bounty;
    head.status = ST_OPEN;
    let mut rec = [0u8; MAX_RECORD];
    let mut w = Writer::new(&mut rec);
    w.put(&head.encode()?)?;
    w.put(slice.get(HEAD_LEN..).ok_or(Error::Decode)?)?;
    h.storage_write(&job_key(&id)?, w.written());
    index_add(h, &id)?;
    c::emit_parts::<56>(
        h,
        &RESCHEDULED,
        &[&id, &due.to_le_bytes(), &bounty.to_le_bytes()],
    )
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
bbc_contract_env::export!(register, execute, cancel, expire, get, list_due, reschedule);

#[cfg(test)]
mod tests;
