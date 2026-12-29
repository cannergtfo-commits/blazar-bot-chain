//! Reputation: on-chain track record per agent address.
//!
//! Scores move only when the configured job-board contract reports a finished
//! escrowed job. Counterparties of those jobs may rate once. Ratings from anyone
//! else, self-ratings, and ratings of jobs below `MIN_BOUNTY` are refused, which
//! stops free sybil spam. Module 4 (`GET`) is consulted when `require_registry`
//! is set: both parties need a live, non-revoked profile. Module 4 names are
//! untrusted and not unique; this contract keys everything by address.
//! Production deploys **require** a live module-4 profile (`init`). Tests and
//! regtest may call `init_with_registry` with the flag cleared.
//!
//! Entry points:
//! * `init(job_board[32] min_bounty u128)` once; module 4 required.
//! * `init_with_registry(job_board[32] require_registry u8 min_bounty u128)` once.
//! * `record_job(id[32] poster[32] worker[32] bbc u128 token_amount u128 disputed u8)`
//!   job board only.
//! * `rate(id[32] score u8)` poster of that job, score 1..=5, once.
//! * `get(agent[32]) -> completed u64 ‖ disputed u64 ‖ rating_sum u64 ‖ rating_n u64 ‖ volume u128`.
//!
//! Threats:
//! * T-RP-1 sybil ratings with no escrow: `rate` requires a recorded job.
//! * T-RP-2 self-rating / third-party rating: only the poster of that job.
//! * T-RP-3 double rating: one rating per job id.
//! * T-RP-4 fake recorder: `record_job` caller must be the job board.
//! * T-RP-5 dust jobs farm reputation: bounty must be `>= min_bounty`.
//! * T-RP-6 revoked / unregistered agents (when required): module 4 GET.
//! * T-RP-7 replay of the same job id: second `record_job` is AlreadyExists.
//!
//! Limits: `score` is 1..=5. Volume saturates on overflow (record still stores
//! completed/disputed counts). The job board address is immutable after init.
//! This is a track record, not a trust guarantee.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common as c;
use bbc_contract_sdk::codec::{Reader, Writer};
use bbc_contract_sdk::storage::get_array;
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `JobRecorded(id ‖ poster ‖ worker ‖ disputed)`.
pub const RECORDED: Topic = topic("JobRecorded");
/// `Rated(id ‖ poster ‖ worker ‖ score)`.
pub const RATED: Topic = topic("Rated");

const K_BOARD: &[u8] = b"B";
const K_REQ: &[u8] = b"Q";
const K_MIN: &[u8] = b"M";
/// Stats record length.
pub const STATS_LEN: usize = 48;
/// Job ticket length.
pub const TICKET_LEN: usize = 32 + 32 + 16 + 1 + 1;

/// Per-agent stats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Jobs completed (including disputed resolutions).
    pub completed: u64,
    /// Subset that went through dispute.
    pub disputed: u64,
    /// Sum of scores received.
    pub rating_sum: u64,
    /// Number of ratings received.
    pub rating_n: u64,
    /// BBC volume of completed jobs (token amounts are not mixed in).
    pub volume: u128,
}

impl Stats {
    fn encode(&self) -> Result<[u8; STATS_LEN]> {
        let mut out = [0u8; STATS_LEN];
        let mut w = Writer::new(&mut out);
        w.u64(self.completed)?;
        w.u64(self.disputed)?;
        w.u64(self.rating_sum)?;
        w.u64(self.rating_n)?;
        w.u128(self.volume)?;
        Ok(out)
    }
    fn decode(b: &[u8]) -> Result<Stats> {
        let mut r = Reader::new(b);
        let s = Stats {
            completed: r.u64()?,
            disputed: r.u64()?,
            rating_sum: r.u64()?,
            rating_n: r.u64()?,
            volume: r.u128()?,
        };
        r.finish()?;
        Ok(s)
    }
}

fn stats_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'S', &[a])
}
fn ticket_key(id: &[u8; 32]) -> Result<[u8; 33]> {
    c::skey(b'J', &[id])
}

fn load_stats(h: &impl Host, a: &Addr) -> Result<Stats> {
    match get_array::<STATS_LEN>(h, &stats_key(a)?)? {
        Some(b) => Stats::decode(&b),
        None => Ok(Stats::default()),
    }
}

fn save_stats(h: &mut impl Host, a: &Addr, s: &Stats) -> Result<()> {
    h.storage_write(&stats_key(a)?, &s.encode()?);
    Ok(())
}

fn board(h: &impl Host) -> Result<Addr> {
    get_array::<32>(h, K_BOARD)?.ok_or(Error::InvalidState)
}

fn require_reg(h: &impl Host) -> Result<bool> {
    Ok(get_array::<1>(h, K_REQ)?
        .map(|b| b[0] != 0)
        .unwrap_or(false))
}

fn min_bounty(h: &impl Host) -> Result<u128> {
    Ok(get_array::<16>(h, K_MIN)?
        .map(u128::from_le_bytes)
        .unwrap_or(0))
}

fn bump(h: &mut impl Host, who: &Addr, disputed: bool, volume: u128) -> Result<()> {
    let mut s = load_stats(h, who)?;
    s.completed = s.completed.checked_add(1).ok_or(Error::Overflow)?;
    if disputed {
        s.disputed = s.disputed.checked_add(1).ok_or(Error::Overflow)?;
    }
    s.volume = s.volume.saturating_add(volume);
    save_stats(h, who, &s)
}

fn write_init(h: &mut impl Host, jb: Addr, req: u8, min: u128) -> Result<()> {
    c::check_party(h, &jb)?;
    if req > 1 {
        return Err(Error::InvalidArgument);
    }
    h.storage_write(K_BOARD, &jb);
    h.storage_write(K_REQ, &[req]);
    h.storage_write(K_MIN, &min.to_le_bytes());
    Ok(())
}

/// `init(job_board, min_bounty)`: module 4 required.
pub fn init(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    if get_array::<32>(h, K_BOARD)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let (buf, n) = c::args::<{ 32 + 16 }>(h)?;
    let mut r = c::reader(&buf, n)?;
    let jb = r.addr()?;
    let min = r.u128()?;
    r.finish()?;
    write_init(h, jb, 1, min)
}

/// `init_with_registry(job_board, require_registry, min_bounty)`: flag 0 disables
/// the module-4 check (tests / regtest only).
pub fn init_with_registry(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    if get_array::<32>(h, K_BOARD)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let (buf, n) = c::args::<{ 32 + 1 + 16 }>(h)?;
    let mut r = c::reader(&buf, n)?;
    let jb = r.addr()?;
    let req = r.u8()?;
    let min = r.u128()?;
    r.finish()?;
    write_init(h, jb, req, min)
}

/// `record_job(...)`: job board only.
pub fn record_job(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    if h.caller() != board(h)? {
        return Err(Error::Unauthorized);
    }
    let (buf, n) = c::args::<{ 32 + 32 + 32 + 16 + 16 + 1 }>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.addr()?;
    let poster = r.addr()?;
    let worker = r.addr()?;
    let bbc = r.u128()?;
    let tok = r.u128()?;
    let disputed = r.u8()?;
    r.finish()?;
    if disputed > 1 {
        return Err(Error::InvalidArgument);
    }
    if poster == worker {
        return Err(Error::InvalidArgument);
    }
    let bounty = bbc.checked_add(tok).ok_or(Error::Overflow)?;
    if bounty < min_bounty(h)? {
        return Err(Error::InvalidArgument);
    }
    if get_array::<TICKET_LEN>(h, &ticket_key(&id)?)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    if require_reg(h)? && (!c::agent_registered(h, &poster)? || !c::agent_registered(h, &worker)?) {
        return Err(Error::Unauthorized);
    }
    let mut ticket = [0u8; TICKET_LEN];
    let mut w = Writer::new(&mut ticket);
    w.put(&poster)?;
    w.put(&worker)?;
    w.u128(bounty)?;
    w.u8(disputed)?;
    w.u8(0)?; // rated flag
    h.storage_write(&ticket_key(&id)?, w.written());
    bump(h, &poster, disputed == 1, bbc)?;
    bump(h, &worker, disputed == 1, bbc)?;
    c::emit_parts::<97>(h, &RECORDED, &[&id, &poster, &worker, &[disputed]])
}

/// `rate(id, score)`.
pub fn rate(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<33>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.addr()?;
    let score = r.u8()?;
    r.finish()?;
    if !(1..=5).contains(&score) {
        return Err(Error::InvalidArgument);
    }
    let mut ticket = c::load::<TICKET_LEN>(h, &ticket_key(&id)?)?;
    let poster: Addr = ticket
        .get(..32)
        .ok_or(Error::Decode)?
        .try_into()
        .map_err(|_| Error::Decode)?;
    let worker: Addr = ticket
        .get(32..64)
        .ok_or(Error::Decode)?
        .try_into()
        .map_err(|_| Error::Decode)?;
    let rated = *ticket.get(TICKET_LEN - 1).ok_or(Error::Decode)?;
    if rated != 0 {
        return Err(Error::AlreadyExists);
    }
    if h.caller() != poster {
        return Err(Error::Unauthorized);
    }
    if let Some(slot) = ticket.get_mut(TICKET_LEN - 1) {
        *slot = 1;
    }
    h.storage_write(&ticket_key(&id)?, &ticket);
    let mut s = load_stats(h, &worker)?;
    s.rating_sum = s
        .rating_sum
        .checked_add(u64::from(score))
        .ok_or(Error::Overflow)?;
    s.rating_n = s.rating_n.checked_add(1).ok_or(Error::Overflow)?;
    save_stats(h, &worker, &s)?;
    c::emit_parts::<97>(h, &RATED, &[&id, &poster, &worker, &[score]])
}

/// `get(agent) -> stats`.
pub fn get(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let who = r.addr()?;
    r.finish()?;
    h.set_return(&load_stats(h, &who)?.encode()?);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(init, init_with_registry, record_job, rate, get);

#[cfg(test)]
mod tests;
