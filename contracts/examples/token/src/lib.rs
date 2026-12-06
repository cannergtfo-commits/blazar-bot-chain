//! Example fungible token contract (a BBC-20-style token implemented as a contract).
//!
//! Most projects should use the protocol-native token module (module 1) instead; this
//! example shows the safe patterns for custom logic: checked math, exact-amount
//! approvals that must be reset to zero before changing (no approve front-run), a supply
//! cap fixed at init, and an owner-only mint.
//!
//! Entry points (args are little-endian, no trailing bytes allowed):
//! * `init(supply u128, cap u128)`: once; caller becomes owner and receives `supply`.
//! * `transfer(to [32], amount u128)`
//! * `approve(spender [32], amount u128)`: current allowance must be 0, or `amount` 0.
//! * `transfer_from(owner [32], to [32], amount u128)`
//! * `mint(to [32], amount u128)`: owner only, `total_supply + amount <= cap`.
//! * `balance_of(who [32]) -> u128`, `allowance(owner [32], spender [32]) -> u128`,
//!   `total_supply() -> u128`.

#![cfg_attr(target_arch = "wasm32", no_std)]

use bbc_contract_sdk::codec::{Reader, key};
use bbc_contract_sdk::math::add;
use bbc_contract_sdk::storage::{get_array, get_u128, set_u128};
use bbc_contract_sdk::{Addr, Error, Host, Result, Topic, topic};

/// `Transfer(from, to, amount)` event topic.
pub const TRANSFER: Topic = topic("Transfer");
/// `Approval(owner, spender, amount)` event topic.
pub const APPROVAL: Topic = topic("Approval");

const K_OWNER: &[u8] = b"O";
const K_SUPPLY: &[u8] = b"S";
const K_CAP: &[u8] = b"C";

fn args<const N: usize>(h: &impl Host) -> Result<([u8; N], usize)> {
    let mut buf = [0u8; N];
    let n = h.input(&mut buf)?;
    Ok((buf, n))
}

fn bal_key(a: &Addr) -> Result<([u8; 33], usize)> {
    let mut k = [0u8; 33];
    let n = key(&mut k, b'B', &[a])?;
    Ok((k, n))
}

fn balance(h: &impl Host, a: &Addr) -> Result<u128> {
    let (k, _) = bal_key(a)?;
    get_u128(h, &k)
}

fn set_balance(h: &mut impl Host, a: &Addr, v: u128) -> Result<()> {
    let (k, _) = bal_key(a)?;
    set_u128(h, &k, v);
    Ok(())
}

fn allowance_key(o: &Addr, s: &Addr) -> Result<[u8; 65]> {
    let mut k = [0u8; 65];
    key(&mut k, b'A', &[o, s])?;
    Ok(k)
}

fn emit3(h: &mut impl Host, t: &Topic, a: &Addr, b: &Addr, v: u128) {
    let mut d = [0u8; 80];
    let (x, rest) = d.split_at_mut(32);
    let (y, z) = rest.split_at_mut(32);
    x.copy_from_slice(a);
    y.copy_from_slice(b);
    z.copy_from_slice(&v.to_le_bytes());
    h.emit(t, &d);
}

fn move_tokens(h: &mut impl Host, from: &Addr, to: &Addr, amount: u128) -> Result<()> {
    let fb = balance(h, from)?;
    let new_from = fb.checked_sub(amount).ok_or(Error::Insufficient)?;
    set_balance(h, from, new_from)?;
    let tb = balance(h, to)?; // read after the debit: self-transfers stay correct
    set_balance(h, to, add(tb, amount)?)?;
    emit3(h, &TRANSFER, from, to, amount);
    Ok(())
}

/// `init(supply, cap)`.
pub fn init(h: &mut impl Host) -> Result<()> {
    if get_array::<32>(h, K_OWNER)?.is_some() {
        return Err(Error::InvalidState);
    }
    let (buf, n) = args::<32>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (supply, cap) = (r.u128()?, r.u128()?);
    r.finish()?;
    if supply > cap {
        return Err(Error::InvalidArgument);
    }
    let owner = h.caller();
    h.storage_write(K_OWNER, &owner);
    h.storage_write(K_CAP, &cap.to_le_bytes());
    set_u128(h, K_SUPPLY, supply);
    set_balance(h, &owner, supply)?;
    emit3(h, &TRANSFER, &[0; 32], &owner, supply);
    Ok(())
}

/// `transfer(to, amount)`.
pub fn transfer(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<48>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (to, amount) = (r.addr()?, r.u128()?);
    r.finish()?;
    let from = h.caller();
    move_tokens(h, &from, &to, amount)
}

/// `approve(spender, amount)`.
pub fn approve(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<48>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (spender, amount) = (r.addr()?, r.u128()?);
    r.finish()?;
    let owner = h.caller();
    let k = allowance_key(&owner, &spender)?;
    if amount != 0 && get_u128(h, &k)? != 0 {
        return Err(Error::InvalidState); // reset to 0 first
    }
    set_u128(h, &k, amount);
    emit3(h, &APPROVAL, &owner, &spender, amount);
    Ok(())
}

/// `transfer_from(owner, to, amount)`.
pub fn transfer_from(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<80>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (owner, to, amount) = (r.addr()?, r.addr()?, r.u128()?);
    r.finish()?;
    let spender = h.caller();
    let k = allowance_key(&owner, &spender)?;
    let left = get_u128(h, &k)?
        .checked_sub(amount)
        .ok_or(Error::Insufficient)?;
    set_u128(h, &k, left);
    move_tokens(h, &owner, &to, amount)
}

/// `mint(to, amount)`: owner only, capped.
pub fn mint(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<48>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (to, amount) = (r.addr()?, r.u128()?);
    r.finish()?;
    let owner = get_array::<32>(h, K_OWNER)?.ok_or(Error::InvalidState)?;
    if h.caller() != owner {
        return Err(Error::Unauthorized);
    }
    let supply = add(get_u128(h, K_SUPPLY)?, amount)?;
    if supply > get_u128(h, K_CAP)? {
        return Err(Error::Overflow);
    }
    set_u128(h, K_SUPPLY, supply);
    let b = balance(h, &to)?;
    set_balance(h, &to, add(b, amount)?)?;
    emit3(h, &TRANSFER, &[0; 32], &to, amount);
    Ok(())
}

/// `balance_of(who) -> u128`.
pub fn balance_of(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<32>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let who = r.addr()?;
    r.finish()?;
    let b = balance(h, &who)?;
    h.set_return(&b.to_le_bytes());
    Ok(())
}

/// `allowance(owner, spender) -> u128`.
pub fn allowance(h: &mut impl Host) -> Result<()> {
    let (buf, n) = args::<64>(h)?;
    let mut r = Reader::new(buf.get(..n).ok_or(Error::Decode)?);
    let (o, s) = (r.addr()?, r.addr()?);
    r.finish()?;
    let v = get_u128(h, &allowance_key(&o, &s)?)?;
    h.set_return(&v.to_le_bytes());
    Ok(())
}

/// `total_supply() -> u128`.
pub fn total_supply(h: &mut impl Host) -> Result<()> {
    if h.input_len() != 0 {
        return Err(Error::Decode);
    }
    let v = get_u128(h, K_SUPPLY)?;
    h.set_return(&v.to_le_bytes());
    Ok(())
}

#[cfg(target_arch = "wasm32")]
bbc_contract_env::export!(
    init,
    transfer,
    approve,
    transfer_from,
    mint,
    balance_of,
    allowance,
    total_supply,
);

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use bbc_contract_sdk::mock::MockHost;

    const A: Addr = [1; 32];
    const B: Addr = [2; 32];
    const C: Addr = [3; 32];

    fn enc(parts: &[&[u8]]) -> alloc_free::Buf {
        alloc_free::Buf::new(parts)
    }

    mod alloc_free {
        pub struct Buf(pub [u8; 128], pub usize);
        impl Buf {
            pub fn new(parts: &[&[u8]]) -> Self {
                let mut b = [0u8; 128];
                let mut n = 0;
                for p in parts {
                    b[n..n + p.len()].copy_from_slice(p);
                    n += p.len();
                }
                Buf(b, n)
            }
            pub fn s(&self) -> &[u8] {
                &self.0[..self.1]
            }
        }
    }

    fn setup() -> MockHost {
        let mut h = MockHost::default();
        let a = enc(&[&100u128.to_le_bytes(), &1000u128.to_le_bytes()]);
        h.run(A, a.s(), init).unwrap();
        h
    }

    fn bal(h: &mut MockHost, who: &Addr) -> u128 {
        let out = h.run(C, who, balance_of).unwrap();
        u128::from_le_bytes(out[..16].try_into().unwrap())
    }

    #[test]
    fn transfer_and_overdraft() {
        let mut h = setup();
        assert_eq!(h.run(A, &[0; 32], init), Err(Error::InvalidState));
        h.run(A, enc(&[&B, &30u128.to_le_bytes()]).s(), transfer)
            .unwrap();
        assert_eq!((bal(&mut h, &A), bal(&mut h, &B)), (70, 30));
        assert_eq!(
            h.run(B, enc(&[&A, &31u128.to_le_bytes()]).s(), transfer),
            Err(Error::Insufficient)
        );
        // self transfer keeps the balance
        h.run(A, enc(&[&A, &70u128.to_le_bytes()]).s(), transfer)
            .unwrap();
        assert_eq!(bal(&mut h, &A), 70);
        // trailing bytes rejected (input longer than the fixed argument buffer)
        assert_eq!(
            h.run(A, enc(&[&B, &1u128.to_le_bytes(), &[0]]).s(), transfer),
            Err(Error::BufferTooSmall)
        );
        // short input rejected
        assert_eq!(h.run(A, enc(&[&B]).s(), transfer), Err(Error::Decode));
    }

    #[test]
    fn approvals_are_exact_and_reset_first() {
        let mut h = setup();
        h.run(A, enc(&[&B, &10u128.to_le_bytes()]).s(), approve)
            .unwrap();
        assert_eq!(
            h.run(A, enc(&[&B, &20u128.to_le_bytes()]).s(), approve),
            Err(Error::InvalidState)
        );
        h.run(B, enc(&[&A, &C, &10u128.to_le_bytes()]).s(), transfer_from)
            .unwrap();
        assert_eq!(bal(&mut h, &C), 10);
        assert_eq!(
            h.run(B, enc(&[&A, &C, &1u128.to_le_bytes()]).s(), transfer_from),
            Err(Error::Insufficient)
        );
    }

    #[test]
    fn mint_is_owner_only_and_capped() {
        let mut h = setup();
        assert_eq!(
            h.run(B, enc(&[&B, &1u128.to_le_bytes()]).s(), mint),
            Err(Error::Unauthorized)
        );
        h.run(A, enc(&[&B, &900u128.to_le_bytes()]).s(), mint)
            .unwrap();
        assert_eq!(
            h.run(A, enc(&[&B, &1u128.to_le_bytes()]).s(), mint),
            Err(Error::Overflow)
        );
        assert_eq!(
            h.run(A, enc(&[&B, &u128::MAX.to_le_bytes()]).s(), mint),
            Err(Error::Overflow)
        );
    }
}
