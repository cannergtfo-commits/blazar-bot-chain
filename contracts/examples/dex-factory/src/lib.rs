//! Example constant-product DEX **factory** (Uniswap-v2 style pools, singleton design).
//!
//! BBC contracts cannot deploy other contracts, so instead of one pair contract per pool
//! this factory *is* every pool: it keeps each pair's reserves and LP-share ledger in its
//! own storage, keyed by `pair_id = H(token0 ‖ token1)` (`token0 < token1`). Tokens are
//! the example `token` contract interface (`balance_of`, `transfer`, `transfer_from`).
//!
//! Deposits follow the v2 "transfer, then call" pattern: the input of `add_liquidity` and
//! `swap` is the factory's token balance above what it already accounts for
//! (`held[token]`, the sum of that token's reserves over all pools). Only use it through
//! a contract that transfers and calls in the same transaction (the example router);
//! tokens sent to the factory on their own can be taken by the next caller.
//! Reentrancy is denied by the VM (this module carries no `bbc.reentrancy` section).
//!
//! # Limits and supported tokens
//! * **Standard tokens only.** Supported tokens must move exactly the amount asked on
//!   `transfer`/`transfer_from` and never change a balance on their own. Fee-on-transfer
//!   and rebasing tokens are NOT supported: the slippage minimums (`min_out`, `min_a`,
//!   `min_b`) are checked against the amounts *sent*, not what the recipient receives, and a
//!   balance that falls below the booked reserves (a negative rebase, or a fee taken from
//!   the factory) makes every swap and deposit in every pool of that token revert. A token
//!   can only ever misprice or freeze the pools it is a member of.
//! * **Non-payable.** Every entry rejects a non-zero call value (native BBC cannot be
//!   traded here and would be locked forever).
//! * **Reserve cap.** Each reserve is capped at `dex_math::MAX_RESERVE = u128::MAX / 1000`
//!   (~3.4e35 base units); a deposit or swap that would exceed it reverts with `Overflow`.
//! * **Recipients.** `to` must not be the factory itself (`swap` accepts it, because that is
//!   how router hops chain; call `swap` through the router) for `add_liquidity`, `remove_liquidity` and `transfer_shares`.
//! * **No price oracle.** `reserves` is the instantaneous spot reserve ratio and can be
//!   moved by anyone inside one transaction. There are no TWAP accumulators. Never use it
//!   as an oracle for lending, liquidation or any value decision.
//!
//! Entry points (little-endian args, no trailing bytes):
//! * `create_pair(a [32], b [32]) -> pair_id [32]`
//! * `add_liquidity(a [32], b [32], to [32]) -> shares u128`
//! * `remove_liquidity(a, b, shares u128, min_a u128, min_b u128, to [32]) -> (out_a u128, out_b u128)`
//!   (burns the caller's own shares)
//! * `swap(token_in [32], token_out [32], min_out u128, to [32]) -> out u128`; `to` = the
//!   factory itself leaves the output in the factory as the next hop's input (router).
//! * `transfer_shares(a, b, to [32], shares u128)`
//! * views: `reserves(a, b) -> (exists u8, ra u128, rb u128, total u128)`,
//!   `shares_of(a, b, owner [32]) -> u128`, `held(token [32]) -> u128`, `pair_count() -> u64`,
//!   `pair_at(i u64) -> (token0 [32], token1 [32])`.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_contract_sdk::codec::{Reader, Writer, key};
use bbc_contract_sdk::math::{add, mul_div, sub};
use bbc_contract_sdk::storage::{get_array, get_u64, get_u128, set_u64, set_u128};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};
use bbc_example_dex_math as m;

/// `PairCreated(token0, token1, pair_id)`.
pub const PAIR_CREATED: Topic = topic("PairCreated");
/// `Mint(pair_id, to, amount0, amount1, shares)`.
pub const MINT: Topic = topic("Mint");
/// `Burn(pair_id, owner, amount0, amount1, shares)`.
pub const BURN: Topic = topic("Burn");
/// `Swap(pair_id, token_in, amount_in, amount_out, to)`.
pub const SWAP: Topic = topic("Swap");

const K_COUNT: &[u8] = b"N";
const REC: usize = 112; // token0 ‖ token1 ‖ r0 ‖ r1 ‖ total
/// Owner of the permanently locked first-deposit shares.
pub const ZERO: Addr = [0; 32];

#[derive(Clone, Copy, Debug)]
struct Pair {
    t0: Addr,
    t1: Addr,
    r0: u128,
    r1: u128,
    total: u128,
}

impl Pair {
    fn encode(&self) -> Result<[u8; REC]> {
        let mut b = [0u8; REC];
        let mut w = Writer::new(&mut b);
        w.put(&self.t0)?;
        w.put(&self.t1)?;
        w.u128(self.r0)?;
        w.u128(self.r1)?;
        w.u128(self.total)?;
        Ok(b)
    }
    fn decode(b: &[u8]) -> Result<Pair> {
        let mut r = Reader::new(b);
        let p = Pair {
            t0: r.addr()?,
            t1: r.addr()?,
            r0: r.u128()?,
            r1: r.u128()?,
            total: r.u128()?,
        };
        r.finish()?;
        Ok(p)
    }
}

/// Every entry is non-payable: native BBC sent with a call would be locked forever (no
/// entry can send native value out), so it is refused up front (DX-01).
fn no_value(h: &impl Host) -> Result<()> {
    if h.value() != 0 {
        return Err(Error::InvalidArgument);
    }
    Ok(())
}

fn args<const N: usize>(h: &impl Host) -> Result<([u8; N], usize)> {
    let mut buf = [0u8; N];
    let n = h.input(&mut buf)?;
    Ok((buf, n))
}

fn pair_id(h: &impl Host, t0: &Addr, t1: &Addr) -> [u8; 32] {
    let mut b = [0u8; 64];
    let (x, y) = b.split_at_mut(32);
    x.copy_from_slice(t0);
    y.copy_from_slice(t1);
    h.hash(&b)
}

fn pair_key(id: &[u8; 32]) -> Result<[u8; 33]> {
    let mut k = [0u8; 33];
    key(&mut k, b'P', &[id])?;
    Ok(k)
}
fn held_key(t: &Addr) -> Result<[u8; 33]> {
    let mut k = [0u8; 33];
    key(&mut k, b'H', &[t])?;
    Ok(k)
}
fn share_key(id: &[u8; 32], who: &Addr) -> Result<[u8; 65]> {
    let mut k = [0u8; 65];
    key(&mut k, b'L', &[id, who])?;
    Ok(k)
}
fn index_key(i: u64) -> Result<[u8; 9]> {
    let mut k = [0u8; 9];
    key(&mut k, b'I', &[&i.to_le_bytes()])?;
    Ok(k)
}

fn load(h: &impl Host, id: &[u8; 32]) -> Result<Option<Pair>> {
    match get_array::<REC>(h, &pair_key(id)?)? {
        None => Ok(None),
        Some(b) => Pair::decode(&b).map(Some),
    }
}
fn store(h: &mut impl Host, id: &[u8; 32], p: &Pair) -> Result<()> {
    h.storage_write(&pair_key(id)?, &p.encode()?);
    Ok(())
}
fn pair_of(h: &impl Host, a: &Addr, b: &Addr) -> Result<([u8; 32], Pair)> {
    let (t0, t1) = m::sort(a, b)?;
    let id = pair_id(h, &t0, &t1);
    let p = load(h, &id)?.ok_or(Error::NotFound)?;
    Ok((id, p))
}

fn held(h: &impl Host, t: &Addr) -> Result<u128> {
    get_u128(h, &held_key(t)?)
}
fn set_held(h: &mut impl Host, t: &Addr, v: u128) -> Result<()> {
    set_u128(h, &held_key(t)?, v);
    Ok(())
}
fn shares(h: &impl Host, id: &[u8; 32], who: &Addr) -> Result<u128> {
    get_u128(h, &share_key(id, who)?)
}
fn set_shares(h: &mut impl Host, id: &[u8; 32], who: &Addr, v: u128) -> Result<()> {
    set_u128(h, &share_key(id, who)?, v);
    Ok(())
}

/// `token.balance_of(who)` through a sub-call.
fn token_balance(h: &mut impl Host, token: &Addr, who: &Addr) -> Result<u128> {
    h.call(token, 0, b"balance_of", who, 0)?;
    let mut out = [0u8; 16];
    let n = h.return_data(&mut out)?;
    if n != 16 {
        return Err(Error::Decode);
    }
    Ok(u128::from_le_bytes(out))
}

/// `token.transfer(to, amount)` from this contract.
fn token_transfer(h: &mut impl Host, token: &Addr, to: &Addr, amount: u128) -> Result<()> {
    let mut a = [0u8; 48];
    let mut w = Writer::new(&mut a);
    w.put(to)?;
    w.u128(amount)?;
    h.call(token, 0, b"transfer", &a, 0)
}

/// Tokens the factory holds above its books (the pending deposit).
fn pending(h: &mut impl Host, token: &Addr) -> Result<u128> {
    let me = h.self_address();
    let bal = token_balance(h, token, &me)?;
    let booked = held(h, token)?;
    // A token that reports less than the booked reserves is broken: refuse to trade it.
    sub(bal, booked)
}

fn emit_words(h: &mut impl Host, t: &Topic, parts: &[&[u8]]) -> Result<()> {
    let mut d = [0u8; 160];
    let mut w = Writer::new(&mut d);
    for p in parts {
        w.put(p)?;
    }
    let n = w.written().len();
    h.emit(t, d.get(..n).ok_or(Error::Decode)?);
    Ok(())
}

/// `create_pair(a, b) -> pair_id`.
pub fn create_pair(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<64>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (a, b) = (r.addr()?, r.addr()?);
    r.finish()?;
    let (t0, t1) = m::sort(&a, &b)?;
    let id = pair_id(h, &t0, &t1);
    if load(h, &id)?.is_some() {
        return Err(Error::AlreadyExists);
    }
    let p = Pair {
        t0,
        t1,
        r0: 0,
        r1: 0,
        total: 0,
    };
    store(h, &id, &p)?;
    let i = get_u64(h, K_COUNT)?;
    h.storage_write(&index_key(i)?, &id);
    set_u64(h, K_COUNT, i.checked_add(1).ok_or(Error::Overflow)?);
    emit_words(h, &PAIR_CREATED, &[&t0, &t1, &id])?;
    h.set_return(&id);
    Ok(())
}

/// `add_liquidity(a, b, to) -> shares`: deposits whatever was transferred in.
pub fn add_liquidity(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<96>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (a, b, to) = (r.addr()?, r.addr()?, r.addr()?);
    r.finish()?;
    // Shares credited to the factory itself could never be redeemed (DX-03).
    if to == h.self_address() {
        return Err(Error::InvalidArgument);
    }
    let (id, mut p) = pair_of(h, &a, &b)?;
    let in0 = pending(h, &p.t0)?;
    let in1 = pending(h, &p.t1)?;
    let (liq, locked) = m::mint_shares(in0, in1, p.r0, p.r1, p.total)?;
    // Explicit reserve cap: see `m::MAX_RESERVE` (DX-04).
    p.r0 = m::check_reserve(add(p.r0, in0)?)?;
    p.r1 = m::check_reserve(add(p.r1, in1)?)?;
    p.total = add(add(p.total, liq)?, locked)?;
    store(h, &id, &p)?;
    let h0 = add(held(h, &p.t0)?, in0)?;
    set_held(h, &p.t0, h0)?;
    let h1 = add(held(h, &p.t1)?, in1)?;
    set_held(h, &p.t1, h1)?;
    if locked != 0 {
        let z = add(shares(h, &id, &ZERO)?, locked)?;
        set_shares(h, &id, &ZERO, z)?;
    }
    let s = add(shares(h, &id, &to)?, liq)?;
    set_shares(h, &id, &to, s)?;
    emit_words(
        h,
        &MINT,
        &[
            &id,
            &to,
            &in0.to_le_bytes(),
            &in1.to_le_bytes(),
            &liq.to_le_bytes(),
        ],
    )?;
    h.set_return(&liq.to_le_bytes());
    Ok(())
}

/// `remove_liquidity(a, b, shares, min_a, min_b, to) -> (out_a, out_b)`.
pub fn remove_liquidity(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<144>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (a, b) = (r.addr()?, r.addr()?);
    let (liq, min_a, min_b) = (r.u128()?, r.u128()?, r.u128()?);
    let to = r.addr()?;
    r.finish()?;
    if liq == 0 {
        return Err(Error::InvalidArgument);
    }
    // Paying out to the factory itself would leave the tokens unbooked and claimable by
    // the next caller (DX-03).
    if to == h.self_address() {
        return Err(Error::InvalidArgument);
    }
    let owner = h.caller();
    let (id, mut p) = pair_of(h, &a, &b)?;
    let have = shares(h, &id, &owner)?;
    let left = have.checked_sub(liq).ok_or(Error::Insufficient)?;
    let out0 = mul_div(liq, p.r0, p.total)?;
    let out1 = mul_div(liq, p.r1, p.total)?;
    if out0 == 0 || out1 == 0 {
        return Err(Error::Insufficient);
    }
    let (out_a, out_b) = if a == p.t0 {
        (out0, out1)
    } else {
        (out1, out0)
    };
    if out_a < min_a || out_b < min_b {
        return Err(Error::Insufficient);
    }
    // Effects first, then the token transfers.
    set_shares(h, &id, &owner, left)?;
    p.r0 = sub(p.r0, out0)?;
    p.r1 = sub(p.r1, out1)?;
    p.total = sub(p.total, liq)?;
    store(h, &id, &p)?;
    let h0 = sub(held(h, &p.t0)?, out0)?;
    set_held(h, &p.t0, h0)?;
    let h1 = sub(held(h, &p.t1)?, out1)?;
    set_held(h, &p.t1, h1)?;
    emit_words(
        h,
        &BURN,
        &[
            &id,
            &owner,
            &out0.to_le_bytes(),
            &out1.to_le_bytes(),
            &liq.to_le_bytes(),
        ],
    )?;
    token_transfer(h, &p.t0, &to, out0)?;
    token_transfer(h, &p.t1, &to, out1)?;
    let mut ret = [0u8; 32];
    let (x, y) = ret.split_at_mut(16);
    x.copy_from_slice(&out_a.to_le_bytes());
    y.copy_from_slice(&out_b.to_le_bytes());
    h.set_return(&ret);
    Ok(())
}

/// `swap(token_in, token_out, min_out, to) -> out`.
pub fn swap(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<112>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (tin, tout, min_out, to) = (r.addr()?, r.addr()?, r.u128()?, r.addr()?);
    r.finish()?;
    let (id, mut p) = pair_of(h, &tin, &tout)?;
    let amount_in = pending(h, &tin)?;
    let forward = tin == p.t0;
    let (rin, rout) = if forward { (p.r0, p.r1) } else { (p.r1, p.r0) };
    let out = m::amount_out(amount_in, rin, rout)?;
    if out == 0 || out < min_out || out >= rout {
        return Err(Error::Insufficient);
    }
    // Explicit reserve cap: see `m::MAX_RESERVE` (DX-04). The input side only grows.
    let nin = m::check_reserve(add(rin, amount_in)?)?;
    let nout = sub(rout, out)?;
    // Invariant guard: k never decreases (the fee makes it grow).
    if m::mul_wide(nin, nout) < m::mul_wide(rin, rout) {
        return Err(Error::InvalidState);
    }
    if forward {
        (p.r0, p.r1) = (nin, nout);
    } else {
        (p.r1, p.r0) = (nin, nout);
    }
    store(h, &id, &p)?;
    let hi = add(held(h, &tin)?, amount_in)?;
    set_held(h, &tin, hi)?;
    let ho = sub(held(h, &tout)?, out)?;
    set_held(h, &tout, ho)?;
    emit_words(
        h,
        &SWAP,
        &[&id, &tin, &amount_in.to_le_bytes(), &out.to_le_bytes(), &to],
    )?;
    if to != h.self_address() {
        token_transfer(h, &tout, &to, out)?;
    }
    h.set_return(&out.to_le_bytes());
    Ok(())
}

/// `transfer_shares(a, b, to, shares)`.
pub fn transfer_shares(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<112>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (a, b, to, amount) = (r.addr()?, r.addr()?, r.addr()?, r.u128()?);
    r.finish()?;
    // Shares sent to the factory itself could never be redeemed (DX-03).
    if to == h.self_address() {
        return Err(Error::InvalidArgument);
    }
    let from = h.caller();
    let (id, _) = pair_of(h, &a, &b)?;
    let fb = shares(h, &id, &from)?
        .checked_sub(amount)
        .ok_or(Error::Insufficient)?;
    set_shares(h, &id, &from, fb)?;
    let tb = add(shares(h, &id, &to)?, amount)?; // read after the debit (self-transfer)
    set_shares(h, &id, &to, tb)?;
    Ok(())
}

/// `reserves(a, b) -> (exists u8, ra, rb, total)`, oriented to the argument order.
pub fn reserves(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<64>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (a, b) = (r.addr()?, r.addr()?);
    r.finish()?;
    let (t0, t1) = m::sort(&a, &b)?;
    let id = pair_id(h, &t0, &t1);
    let mut out = [0u8; 49];
    if let Some(p) = load(h, &id)? {
        let (ra, rb) = if a == t0 { (p.r0, p.r1) } else { (p.r1, p.r0) };
        let mut w = Writer::new(&mut out);
        w.u8(1)?;
        w.u128(ra)?;
        w.u128(rb)?;
        w.u128(p.total)?;
    }
    h.set_return(&out);
    Ok(())
}

/// `shares_of(a, b, owner) -> u128`.
pub fn shares_of(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<96>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (a, b, who) = (r.addr()?, r.addr()?, r.addr()?);
    r.finish()?;
    let (id, _) = pair_of(h, &a, &b)?;
    let v = shares(h, &id, &who)?;
    h.set_return(&v.to_le_bytes());
    Ok(())
}

/// `held(token) -> u128`: sum of this token's reserves over all pools.
pub fn held_of(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<32>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let t = r.addr()?;
    r.finish()?;
    let v = held(h, &t)?;
    h.set_return(&v.to_le_bytes());
    Ok(())
}

/// `pair_count() -> u64`.
pub fn pair_count(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    if h.input_len() != 0 {
        return Err(Error::Decode);
    }
    let v = get_u64(h, K_COUNT)?;
    h.set_return(&v.to_le_bytes());
    Ok(())
}

/// `pair_at(i) -> (token0, token1)`.
pub fn pair_at(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<8>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let i = r.u64()?;
    r.finish()?;
    let id = get_array::<32>(h, &index_key(i)?)?.ok_or(Error::NotFound)?;
    let p = load(h, &id)?.ok_or(Error::NotFound)?;
    let mut out = [0u8; 64];
    let (x, y) = out.split_at_mut(32);
    x.copy_from_slice(&p.t0);
    y.copy_from_slice(&p.t1);
    h.set_return(&out);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
mod wasm_names {
    use bbc_contract_sdk::{Host, Result};
    /// `held(token)`.
    pub fn held(h: &mut impl Host) -> Result<()> {
        super::held_of(h)
    }
    pub use super::{
        add_liquidity, create_pair, pair_at, pair_count, remove_liquidity, reserves, shares_of,
        swap, transfer_shares,
    };
    bbc_contract_env::export!(
        create_pair,
        add_liquidity,
        remove_liquidity,
        swap,
        transfer_shares,
        reserves,
        shares_of,
        held,
        pair_count,
        pair_at,
    );
}
