//! Example DEX **router** for the singleton [factory](../bbc_example_dex_factory): the
//! entry point users and agents call. Each router call transfers the user's tokens to the
//! factory and calls the factory in the same transaction, so no deposit can be taken by
//! someone else, and enforces the user's slippage limits and deadline.
//!
//! Users approve the router on each token (`token.approve(router, amount)`). Liquidity
//! shares live in the factory; remove liquidity by calling the factory's
//! `remove_liquidity` directly (it burns the caller's own shares).
//!
//! Standard tokens only (no fee-on-transfer or rebasing tokens), non-payable (a non-zero
//! call value is rejected on every entry), and `to` may not be the factory or the router.
//! `amounts_out` and the factory's `reserves` are spot values, not an oracle (see the
//! factory docs). Removing liquidity has no router entry (hence no router deadline): the
//! factory burns the caller's own shares.
//!
//! Entry points (little-endian args, no trailing bytes):
//! * `init(factory [32])`: once, at deploy.
//! * `add_liquidity(a [32], b [32], want_a u128, want_b u128, min_a u128, min_b u128,
//!   to [32], deadline u64) -> (used_a u128, used_b u128, shares u128)`: creates the pair
//!   if needed; otherwise deposits at the pool price.
//! * `swap_exact_in(amount_in u128, min_out u128, to [32], deadline u64, n u8,
//!   path [32; n]) -> out u128`, `2 <= n <= 4`.
//! * `amounts_out(amount_in u128, n u8, path [32; n]) -> [u128; n]` (view).
//! * `factory() -> [32]` (view).
//!
//! `deadline` is a block height: the call fails once `block_height > deadline`.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_contract_sdk::codec::{Reader, Writer};
use bbc_contract_sdk::storage::get_array;
use bbc_contract_sdk::{Addr, Error, Host, Result};
use bbc_example_dex_math as m;

const K_FACTORY: &[u8] = b"F";

/// Every entry is non-payable: native BBC sent with a call would be locked forever (no
/// entry can send native value out), so it is refused up front (DX-01).
fn no_value(h: &impl Host) -> Result<()> {
    if h.value() != 0 {
        return Err(Error::InvalidArgument);
    }
    Ok(())
}

/// Refuse the factory and the router itself as a recipient. Tokens (or LP shares) sent
/// there are not delivered to anyone: the factory books what it holds above its reserves
/// as the *next caller's* input, and the router has no way to forward anything (DX-03).
fn check_recipient(h: &impl Host, factory: &Addr, to: &Addr) -> Result<()> {
    if to == factory || *to == h.self_address() {
        return Err(Error::InvalidArgument);
    }
    Ok(())
}

fn args<const N: usize>(h: &impl Host) -> Result<([u8; N], usize)> {
    let mut buf = [0u8; N];
    let n = h.input(&mut buf)?;
    Ok((buf, n))
}

fn factory_addr(h: &impl Host) -> Result<Addr> {
    get_array::<32>(h, K_FACTORY)?.ok_or(Error::InvalidState)
}

fn check_deadline(h: &impl Host, deadline: u64) -> Result<()> {
    if h.block_height() > deadline {
        return Err(Error::InvalidState);
    }
    Ok(())
}

fn ret_u128(h: &impl Host) -> Result<u128> {
    let mut out = [0u8; 16];
    if h.return_data(&mut out)? != 16 {
        return Err(Error::Decode);
    }
    Ok(u128::from_le_bytes(out))
}

/// `(exists, ra, rb)` from the factory, oriented to `(a, b)`.
fn reserves(h: &mut impl Host, f: &Addr, a: &Addr, b: &Addr) -> Result<(bool, u128, u128)> {
    let mut q = [0u8; 64];
    let (x, y) = q.split_at_mut(32);
    x.copy_from_slice(a);
    y.copy_from_slice(b);
    h.call(f, 0, b"reserves", &q, 0)?;
    let mut out = [0u8; 49];
    if h.return_data(&mut out)? != 49 {
        return Err(Error::Decode);
    }
    let mut r = Reader::new(&out);
    let exists = r.u8()? == 1;
    let (ra, rb, _total) = (r.u128()?, r.u128()?, r.u128()?);
    Ok((exists, ra, rb))
}

/// `token.transfer_from(owner, to, amount)` as this router (the approved spender).
fn pull(h: &mut impl Host, token: &Addr, owner: &Addr, to: &Addr, amount: u128) -> Result<()> {
    let mut a = [0u8; 80];
    let mut w = Writer::new(&mut a);
    w.put(owner)?;
    w.put(to)?;
    w.u128(amount)?;
    h.call(token, 0, b"transfer_from", &a, 0)
}

fn read_path<'a>(r: &mut Reader<'a>) -> Result<([Addr; m::MAX_PATH], usize)> {
    let n = usize::from(r.u8()?);
    if !(2..=m::MAX_PATH).contains(&n) {
        return Err(Error::InvalidArgument);
    }
    let mut path = [[0u8; 32]; m::MAX_PATH];
    for slot in path.iter_mut().take(n) {
        *slot = r.addr()?;
    }
    Ok((path, n))
}

/// `init(factory)`.
pub fn init(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    if get_array::<32>(h, K_FACTORY)?.is_some() {
        return Err(Error::InvalidState);
    }
    let (buf, n) = args::<32>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let f = r.addr()?;
    r.finish()?;
    h.storage_write(K_FACTORY, &f);
    Ok(())
}

/// `factory() -> [32]`.
pub fn factory(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let f = factory_addr(h)?;
    h.set_return(&f);
    Ok(())
}

/// `add_liquidity(a, b, want_a, want_b, min_a, min_b, to, deadline) -> (used_a, used_b, shares)`.
pub fn add_liquidity(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<168>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (a, b) = (r.addr()?, r.addr()?);
    let (want_a, want_b, min_a, min_b) = (r.u128()?, r.u128()?, r.u128()?, r.u128()?);
    let (to, deadline) = (r.addr()?, r.u64()?);
    r.finish()?;
    check_deadline(h, deadline)?;
    let f = factory_addr(h)?;
    check_recipient(h, &f, &to)?;
    let user = h.caller();
    let (exists, ra, rb) = reserves(h, &f, &a, &b)?;
    if !exists {
        let mut q = [0u8; 64];
        let (x, y) = q.split_at_mut(32);
        x.copy_from_slice(&a);
        y.copy_from_slice(&b);
        h.call(&f, 0, b"create_pair", &q, 0)?;
    }
    let (use_a, use_b) = if ra == 0 && rb == 0 {
        (want_a, want_b)
    } else {
        let b_opt = m::quote(want_a, ra, rb)?;
        if b_opt <= want_b {
            if b_opt < min_b {
                return Err(Error::Insufficient);
            }
            (want_a, b_opt)
        } else {
            let a_opt = m::quote(want_b, rb, ra)?;
            if a_opt > want_a || a_opt < min_a {
                return Err(Error::Insufficient);
            }
            (a_opt, want_b)
        }
    };
    if use_a < min_a || use_b < min_b {
        return Err(Error::Insufficient);
    }
    pull(h, &a, &user, &f, use_a)?;
    pull(h, &b, &user, &f, use_b)?;
    let mut q = [0u8; 96];
    let mut w = Writer::new(&mut q);
    w.put(&a)?;
    w.put(&b)?;
    w.put(&to)?;
    h.call(&f, 0, b"add_liquidity", &q, 0)?;
    let shares = ret_u128(h)?;
    let mut out = [0u8; 48];
    let mut w = Writer::new(&mut out);
    w.u128(use_a)?;
    w.u128(use_b)?;
    w.u128(shares)?;
    h.set_return(&out);
    Ok(())
}

/// `swap_exact_in(amount_in, min_out, to, deadline, n, path) -> out`.
pub fn swap_exact_in(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<{ 16 + 16 + 32 + 8 + 1 + 32 * m::MAX_PATH }>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (amount_in, min_out, to, deadline) = (r.u128()?, r.u128()?, r.addr()?, r.u64()?);
    let (path, len) = read_path(&mut r)?;
    r.finish()?;
    check_deadline(h, deadline)?;
    if amount_in == 0 {
        return Err(Error::InvalidArgument);
    }
    let f = factory_addr(h)?;
    check_recipient(h, &f, &to)?;
    let user = h.caller();
    let first = path.first().ok_or(Error::Decode)?;
    pull(h, first, &user, &f, amount_in)?;
    let hops = len.checked_sub(1).ok_or(Error::Decode)?;
    let mut out = 0u128;
    for i in 0..hops {
        let tin = path.get(i).ok_or(Error::Decode)?;
        let tout = path.get(i.wrapping_add(1)).ok_or(Error::Decode)?;
        let last = i.wrapping_add(1) == hops;
        let (dest, min) = if last { (to, min_out) } else { (f, 0) };
        let mut q = [0u8; 112];
        let mut w = Writer::new(&mut q);
        w.put(tin)?;
        w.put(tout)?;
        w.u128(min)?;
        w.put(&dest)?;
        h.call(&f, 0, b"swap", &q, 0)?;
        out = ret_u128(h)?;
    }
    if out < min_out {
        return Err(Error::Insufficient);
    }
    h.set_return(&out.to_le_bytes());
    Ok(())
}

/// `amounts_out(amount_in, n, path) -> [u128; n]`.
pub fn amounts_out(h: &mut impl Host) -> Result<()> {
    no_value(h)?;
    let (buf, n) = args::<{ 16 + 1 + 32 * m::MAX_PATH }>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let amount_in = r.u128()?;
    let (path, len) = read_path(&mut r)?;
    r.finish()?;
    let f = factory_addr(h)?;
    let mut out = [0u8; 16 * m::MAX_PATH];
    let mut w = Writer::new(&mut out);
    w.u128(amount_in)?;
    let mut amt = amount_in;
    for i in 0..len.saturating_sub(1) {
        let tin = path.get(i).ok_or(Error::Decode)?;
        let tout = path.get(i.wrapping_add(1)).ok_or(Error::Decode)?;
        let (exists, rin, rout) = reserves(h, &f, tin, tout)?;
        if !exists {
            return Err(Error::NotFound);
        }
        amt = m::amount_out(amt, rin, rout)?;
        w.u128(amt)?;
    }
    let used = w.written().len();
    h.set_return(out.get(..used).ok_or(Error::Decode)?);
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(init, factory, add_liquidity, swap_exact_in, amounts_out);
