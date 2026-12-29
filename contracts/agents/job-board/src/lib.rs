//! Agent job board with escrow.
//!
//! A poster locks a BBC bounty (`value`) and/or a module-1 token bounty. A worker
//! accepts, submits a deliverable hash, and is paid when the poster approves or when
//! the review window expires (auto-release). An optional arbiter can split a dispute.
//! There is no admin, pause, fee, or upgrade path.
//!
//! Native modules: token bounties use module 1 (`APPROVE` + `TRANSFER_FROM` /
//! `TRANSFER`). Freezable tokens are refused. Module 2 NFT offers are the right tool
//! for swapping items; this board escrows fungible bounties only.
//!
//! Entry points (little-endian, no trailing bytes):
//! * `init(reputation[32])`: once. Zero address disables reputation callbacks.
//! * `post(spec[32] worker[32] arbiter[32] deadline u64 review_blocks u64
//!   bbc u128 token[32] token_amount u128) -> id[32]`. `worker = 0` means anyone.
//! * `accept(id)`, `submit(id, deliverable[32])`, `approve(id)`, `auto_release(id)`,
//! * `dispute(id)`, `resolve(id, worker_bps u16)` (arbiter; 0..=10_000),
//! * `cancel(id)` (poster, Open only), `abandon(id)` (worker, Accepted, no submit),
//! * `expire(id)` (Open past deadline, or Accepted past deadline with no submit:
//!   refunds the poster; Disputed past `MAX_DISPUTE_BLOCKS`: pays the worker),
//! * `get(id) -> record`, `next_nonce(poster) -> u64`.
//!
//! Threats:
//! * T-JB-1 reentrancy on payout: CEI, record deleted before transfer; VM denies re-entry.
//! * T-JB-2 poster steals after submit: auto-release after `review_blocks`; dispute freezes,
//!   and a dispute the arbiter never resolves pays the worker after `MAX_DISPUTE_BLOCKS`.
//! * T-JB-3 worker never delivers: poster reclaims after `deadline` if still Accepted.
//! * T-JB-4 double pay / double cancel: terminal jobs are deleted; a second call is NotFound.
//! * T-JB-5 freezable token locks escrow: INFO freeze flag refused at post.
//! * T-JB-6 arbiter takes funds: arbiter can only split between poster and worker.
//! * T-JB-7 grief open jobs: poster can cancel while Open; anyone can expire after deadline.
//! * T-JB-8 wrong worker: designated `worker` (if set) is the only acceptor.
//!
//! Limits: `deadline` at most `MAX_LIFE` blocks after post; `review_blocks` in
//! `1..=MAX_REVIEW`; spec hash must be non-zero; at least one of BBC / token bounty
//! must be non-zero; token and token_amount are both zero or both set. Timeouts use
//! block height (miner timestamps are not used). Auto-release pays the worker in full
//! if the poster neither approved nor disputed in the review window.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_agent_common as c;
use bbc_contract_sdk::codec::Writer;
use bbc_contract_sdk::storage::{get_u64, set_u64};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `JobPosted(id ‖ record)`.
pub const POSTED: Topic = topic("JobPosted");
/// `JobAccepted(id ‖ worker)`.
pub const ACCEPTED: Topic = topic("JobAccepted");
/// `JobSubmitted(id ‖ deliverable)`.
pub const SUBMITTED: Topic = topic("JobSubmitted");
/// `JobReleased(id ‖ worker ‖ bbc ‖ token_amount)`.
pub const RELEASED: Topic = topic("JobReleased");
/// `JobDisputed(id ‖ caller)`.
pub const DISPUTED: Topic = topic("JobDisputed");
/// `JobResolved(id ‖ worker_bps ‖ worker_bbc ‖ poster_bbc)`.
pub const RESOLVED: Topic = topic("JobResolved");
/// `JobCancelled(id ‖ reason u8)` reason: 1 cancel, 2 abandon, 3 expire.
pub const CANCELLED: Topic = topic("JobCancelled");
/// `JobRepFailed(id)`: emitted when the best-effort reputation callback fails.
pub const REP_FAILED: Topic = topic("JobRepFailed");

/// Open, waiting for a worker.
pub const ST_OPEN: u8 = 0;
/// Worker accepted, no deliverable yet.
pub const ST_ACCEPTED: u8 = 1;
/// Deliverable submitted, in review.
pub const ST_SUBMITTED: u8 = 2;
/// Frozen pending arbiter.
pub const ST_DISPUTED: u8 = 3;

/// Longest job life in blocks (~30 days).
pub const MAX_LIFE: u64 = 86_400;
/// Longest review window in blocks (~7 days).
pub const MAX_REVIEW: u64 = 20_160;
/// Dispute timeout in blocks (~7 days) after which `expire` pays the worker in full.
pub const MAX_DISPUTE_BLOCKS: u64 = MAX_REVIEW;
/// Gas cap forwarded to the best-effort `reputation.record_job` callback.
const REP_GAS: u64 = 500_000;
/// Encoded job record length.
pub const RECORD_LEN: usize = 281;
const POST_ARGS: usize = 32 + 32 + 32 + 8 + 8 + 16 + 32 + 16;
const ID_TAG: &[u8] = b"BBC/job-board/v1/id";
const K_REP: &[u8] = b"R";

/// One live job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Job {
    /// Poster (refund recipient).
    pub poster: Addr,
    /// Designated worker, or zero for anyone.
    pub designated: Addr,
    /// Assigned worker (zero until accept).
    pub worker: Addr,
    /// Optional arbiter (zero = disputes disabled).
    pub arbiter: Addr,
    /// Off-chain spec hash.
    pub spec: [u8; 32],
    /// Deliverable hash (zero until submit).
    pub deliverable: [u8; 32],
    /// Work deadline (height).
    pub deadline: u64,
    /// Review window in blocks after submit.
    pub review_blocks: u64,
    /// Height of submit (0 if none), or height of dispute when `ST_DISPUTED`.
    pub submitted_at: u64,
    /// BBC bounty.
    pub bbc: u128,
    /// Token id (zero = none).
    pub token: [u8; 32],
    /// Token bounty.
    pub token_amount: u128,
    /// Status.
    pub status: u8,
}

impl Job {
    /// Canonical encoding.
    pub fn encode(&self) -> Result<[u8; RECORD_LEN]> {
        let mut out = [0u8; RECORD_LEN];
        let mut w = Writer::new(&mut out);
        w.put(&self.poster)?;
        w.put(&self.designated)?;
        w.put(&self.worker)?;
        w.put(&self.arbiter)?;
        w.put(&self.spec)?;
        w.put(&self.deliverable)?;
        w.u64(self.deadline)?;
        w.u64(self.review_blocks)?;
        w.u64(self.submitted_at)?;
        w.u128(self.bbc)?;
        w.put(&self.token)?;
        w.u128(self.token_amount)?;
        w.u8(self.status)?;
        Ok(out)
    }

    /// Strict decode.
    pub fn decode(b: &[u8]) -> Result<Job> {
        let mut r = bbc_contract_sdk::codec::Reader::new(b);
        let j = Job {
            poster: r.addr()?,
            designated: r.addr()?,
            worker: r.addr()?,
            arbiter: r.addr()?,
            spec: r.addr()?,
            deliverable: r.addr()?,
            deadline: r.u64()?,
            review_blocks: r.u64()?,
            submitted_at: r.u64()?,
            bbc: r.u128()?,
            token: r.addr()?,
            token_amount: r.u128()?,
            status: r.u8()?,
        };
        r.finish()?;
        Ok(j)
    }
}

fn job_key(id: &[u8; 32]) -> Result<[u8; 33]> {
    c::skey(b'J', &[id])
}
fn nonce_key(a: &Addr) -> Result<[u8; 33]> {
    c::skey(b'N', &[a])
}

fn load_job(h: &impl Host, id: &[u8; 32]) -> Result<Job> {
    Job::decode(&c::load::<RECORD_LEN>(h, &job_key(id)?)?)
}

fn save_job(h: &mut impl Host, id: &[u8; 32], j: &Job) -> Result<()> {
    h.storage_write(&job_key(id)?, &j.encode()?);
    Ok(())
}

fn reputation(h: &impl Host) -> Result<Option<Addr>> {
    match bbc_contract_sdk::storage::get_array::<32>(h, K_REP)? {
        Some(a) if a != c::ZERO => Ok(Some(a)),
        _ => Ok(None),
    }
}

fn notify_complete(h: &mut impl Host, id: &[u8; 32], j: &Job, disputed: u8) -> Result<()> {
    let Some(rep) = reputation(h)? else {
        return Ok(());
    };
    let (args, n) = c::cat::<{ 32 + 32 + 32 + 16 + 16 + 1 }>(&[
        id,
        &j.poster,
        &j.worker,
        &j.bbc.to_le_bytes(),
        &j.token_amount.to_le_bytes(),
        &[disputed],
    ])?;
    if h.call(
        &rep,
        0,
        b"record_job",
        args.get(..n).ok_or(Error::Decode)?,
        REP_GAS,
    )
    .is_err()
    {
        let _ = c::emit_parts::<32>(h, &REP_FAILED, &[id]);
    }
    Ok(())
}

fn split(amount: u128, worker_bps: u16) -> Result<(u128, u128)> {
    if worker_bps > 10_000 {
        return Err(Error::InvalidArgument);
    }
    let w = bbc_contract_sdk::math::mul_div(amount, u128::from(worker_bps), 10_000)?;
    let p = amount.checked_sub(w).ok_or(Error::Overflow)?;
    Ok((w, p))
}

/// `init(reputation)`.
pub fn init(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    if bbc_contract_sdk::storage::get_array::<32>(h, K_REP)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let rep = r.addr()?;
    r.finish()?;
    if rep == h.self_address() {
        return Err(Error::InvalidArgument);
    }
    h.storage_write(K_REP, &rep);
    Ok(())
}

/// `post(...) -> id`.
pub fn post(h: &mut impl Host) -> Result<()> {
    let (buf, n) = c::args::<POST_ARGS>(h)?;
    let mut r = c::reader(&buf, n)?;
    let spec = r.addr()?;
    let designated = r.addr()?;
    let arbiter = r.addr()?;
    let deadline = r.u64()?;
    let review_blocks = r.u64()?;
    let bbc = r.u128()?;
    let token = r.addr()?;
    let token_amount = r.u128()?;
    r.finish()?;
    let poster = h.caller();
    c::exact_value(h, bbc)?;
    if spec == c::ZERO {
        return Err(Error::InvalidArgument);
    }
    if bbc == 0 && token_amount == 0 {
        return Err(Error::InvalidArgument);
    }
    if (token == c::ZERO) != (token_amount == 0) {
        return Err(Error::InvalidArgument);
    }
    if designated != c::ZERO {
        c::check_party(h, &designated)?;
        if designated == poster {
            return Err(Error::InvalidArgument);
        }
    }
    if arbiter != c::ZERO {
        c::check_party(h, &arbiter)?;
        if arbiter == poster || (designated != c::ZERO && arbiter == designated) {
            return Err(Error::InvalidArgument);
        }
    }
    let now = h.block_height();
    if deadline <= now || deadline.checked_sub(now).ok_or(Error::Overflow)? > MAX_LIFE {
        return Err(Error::InvalidArgument);
    }
    if review_blocks == 0 || review_blocks > MAX_REVIEW {
        return Err(Error::InvalidArgument);
    }
    let nk = nonce_key(&poster)?;
    let nonce = get_u64(h, &nk)?;
    set_u64(h, &nk, nonce.checked_add(1).ok_or(Error::Overflow)?);
    let id = c::keyed_id(h, ID_TAG, &poster, nonce)?;
    if bbc_contract_sdk::storage::get_array::<RECORD_LEN>(h, &job_key(&id)?)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let job = Job {
        poster,
        designated,
        worker: c::ZERO,
        arbiter,
        spec,
        deliverable: c::ZERO,
        deadline,
        review_blocks,
        submitted_at: 0,
        bbc,
        token,
        token_amount,
        status: ST_OPEN,
    };
    save_job(h, &id, &job)?;
    let rec = job.encode()?;
    c::emit_parts::<{ 32 + RECORD_LEN }>(h, &POSTED, &[&id, &rec])?;
    if token_amount != 0 {
        c::pull_token(h, &token, &poster, token_amount)?;
    }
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

/// `accept(id)`.
pub fn accept(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let mut j = load_job(h, &id)?;
    if j.status != ST_OPEN {
        return Err(Error::InvalidState);
    }
    if h.block_height() >= j.deadline {
        return Err(Error::InvalidState);
    }
    let worker = h.caller();
    if worker == j.poster {
        return Err(Error::Unauthorized);
    }
    if j.arbiter != c::ZERO && worker == j.arbiter {
        return Err(Error::Unauthorized);
    }
    if j.designated != c::ZERO && worker != j.designated {
        return Err(Error::Unauthorized);
    }
    c::check_party(h, &worker)?;
    j.worker = worker;
    j.status = ST_ACCEPTED;
    save_job(h, &id, &j)?;
    c::emit_parts::<64>(h, &ACCEPTED, &[&id, &worker])
}

/// `submit(id, deliverable)`.
pub fn submit(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<64>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.addr()?;
    let deliverable = r.addr()?;
    r.finish()?;
    if deliverable == c::ZERO {
        return Err(Error::InvalidArgument);
    }
    let mut j = load_job(h, &id)?;
    if j.status != ST_ACCEPTED {
        return Err(Error::InvalidState);
    }
    if h.caller() != j.worker {
        return Err(Error::Unauthorized);
    }
    if h.block_height() >= j.deadline {
        return Err(Error::InvalidState);
    }
    j.deliverable = deliverable;
    j.submitted_at = h.block_height();
    j.status = ST_SUBMITTED;
    save_job(h, &id, &j)?;
    c::emit_parts::<64>(h, &SUBMITTED, &[&id, &deliverable])
}

fn pay_worker(h: &mut impl Host, id: &[u8; 32], j: &Job) -> Result<()> {
    // R3-JB-1: a disputed job that times out is still a disputed job for reputation.
    let disputed = u8::from(j.status == ST_DISPUTED);
    h.storage_remove(&job_key(id)?);
    c::emit_parts::<96>(
        h,
        &RELEASED,
        &[
            &id[..],
            &j.worker,
            &j.bbc.to_le_bytes(),
            &j.token_amount.to_le_bytes(),
        ],
    )?;
    notify_complete(h, id, j, disputed)?;
    c::pay_out(h, &j.worker, j.bbc, &j.token, j.token_amount)
}

/// `approve(id)`: poster, after submit, not disputed.
pub fn approve(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let j = load_job(h, &id)?;
    if j.status != ST_SUBMITTED {
        return Err(Error::InvalidState);
    }
    if h.caller() != j.poster {
        return Err(Error::Unauthorized);
    }
    pay_worker(h, &id, &j)
}

/// `auto_release(id)`: anyone, after the review window, if still Submitted.
pub fn auto_release(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let j = load_job(h, &id)?;
    if j.status != ST_SUBMITTED {
        return Err(Error::InvalidState);
    }
    let end = j
        .submitted_at
        .checked_add(j.review_blocks)
        .ok_or(Error::Overflow)?;
    if h.block_height() < end {
        return Err(Error::InvalidState);
    }
    pay_worker(h, &id, &j)
}

/// `dispute(id)`: poster or worker, after submit, arbiter required.
pub fn dispute(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let mut j = load_job(h, &id)?;
    if j.status != ST_SUBMITTED {
        return Err(Error::InvalidState);
    }
    if j.arbiter == c::ZERO {
        return Err(Error::InvalidState);
    }
    let who = h.caller();
    if who != j.poster && who != j.worker {
        return Err(Error::Unauthorized);
    }
    let end = j
        .submitted_at
        .checked_add(j.review_blocks)
        .ok_or(Error::Overflow)?;
    if h.block_height() >= end {
        return Err(Error::InvalidState);
    }
    j.submitted_at = h.block_height();
    j.status = ST_DISPUTED;
    save_job(h, &id, &j)?;
    c::emit_parts::<64>(h, &DISPUTED, &[&id, &who])
}

/// `resolve(id, worker_bps)`: arbiter only.
pub fn resolve(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<34>(h)?;
    let mut r = c::reader(&buf, n)?;
    let id = r.addr()?;
    let bps = u16::from_le_bytes([r.u8()?, r.u8()?]);
    r.finish()?;
    let j = load_job(h, &id)?;
    if j.status != ST_DISPUTED {
        return Err(Error::InvalidState);
    }
    if h.caller() != j.arbiter {
        return Err(Error::Unauthorized);
    }
    let (w_bbc, p_bbc) = split(j.bbc, bps)?;
    let (w_tok, p_tok) = split(j.token_amount, bps)?;
    h.storage_remove(&job_key(&id)?);
    c::emit_parts::<66>(
        h,
        &RESOLVED,
        &[
            &id,
            &bps.to_le_bytes(),
            &w_bbc.to_le_bytes(),
            &p_bbc.to_le_bytes(),
        ],
    )?;
    notify_complete(h, &id, &j, 1)?;
    c::pay_out(h, &j.worker, w_bbc, &j.token, w_tok)?;
    c::pay_out(h, &j.poster, p_bbc, &j.token, p_tok)
}

fn refund_poster(h: &mut impl Host, id: &[u8; 32], j: &Job, reason: u8) -> Result<()> {
    h.storage_remove(&job_key(id)?);
    c::emit_parts::<33>(h, &CANCELLED, &[id, &[reason]])?;
    c::pay_out(h, &j.poster, j.bbc, &j.token, j.token_amount)
}

/// `cancel(id)`: poster, Open only.
pub fn cancel(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let j = load_job(h, &id)?;
    if j.status != ST_OPEN {
        return Err(Error::InvalidState);
    }
    if h.caller() != j.poster {
        return Err(Error::Unauthorized);
    }
    refund_poster(h, &id, &j, 1)
}

/// `abandon(id)`: worker, Accepted, refunds poster.
pub fn abandon(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let j = load_job(h, &id)?;
    if j.status != ST_ACCEPTED {
        return Err(Error::InvalidState);
    }
    if h.caller() != j.worker {
        return Err(Error::Unauthorized);
    }
    refund_poster(h, &id, &j, 2)
}

/// `expire(id)`: anyone after deadline if Open/Accepted (refunds poster), or after
/// `MAX_DISPUTE_BLOCKS` if Disputed (pays the worker, as `auto_release` does).
pub fn expire(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    let j = load_job(h, &id)?;
    if j.status == ST_DISPUTED {
        let end = j
            .submitted_at
            .checked_add(MAX_DISPUTE_BLOCKS)
            .ok_or(Error::Overflow)?;
        if h.block_height() < end {
            return Err(Error::InvalidState);
        }
        // R2-JB-1: the poster picks the arbiter, so a silent arbiter must not let the
        // poster reclaim a delivered bounty. Pay the worker in full, as auto_release does.
        return pay_worker(h, &id, &j);
    }
    if h.block_height() < j.deadline {
        return Err(Error::InvalidState);
    }
    if j.status != ST_OPEN && j.status != ST_ACCEPTED {
        return Err(Error::InvalidState);
    }
    refund_poster(h, &id, &j, 3)
}

/// `get(id) -> record`.
pub fn get(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let id = read_id(h)?;
    h.set_return(&load_job(h, &id)?.encode()?);
    Ok(())
}

/// `next_nonce(poster) -> u64`.
pub fn next_nonce(h: &mut impl Host) -> Result<()> {
    c::no_value(h)?;
    let (buf, n) = c::args::<32>(h)?;
    let mut r = c::reader(&buf, n)?;
    let who = r.addr()?;
    r.finish()?;
    h.set_return(&get_u64(h, &nonce_key(&who)?)?.to_le_bytes());
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(
    init,
    post,
    accept,
    submit,
    approve,
    auto_release,
    dispute,
    resolve,
    cancel,
    abandon,
    expire,
    get,
    next_nonce
);

#[cfg(test)]
mod tests;
