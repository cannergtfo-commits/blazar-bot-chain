//! Constant-product AMM math (Uniswap-v2 style, `x * y = k`) for the example DEX.
//!
//! Pure functions, no host access, all arithmetic checked or provably in range, so the
//! factory and the router compute exactly the same numbers.
//!
//! * Swap fee: 0.30 % of the input stays in the pool (`FEE_NUM / FEE_DEN = 997 / 1000`).
//! * First liquidity mints `floor(sqrt(a * b)) - MIN_LIQUIDITY` shares; `MIN_LIQUIDITY`
//!   shares are locked forever to the zero address so the share price cannot be inflated
//!   from an empty pool.

#![no_std]

use bbc_contract_sdk::math::{add, mul, mul_div, sub};
use bbc_contract_sdk::{Addr, Error, Result};

/// Fee numerator: the input amount counted after the 0.30 % fee.
pub const FEE_NUM: u128 = 997;
/// Fee denominator.
pub const FEE_DEN: u128 = 1000;
/// Shares locked to the zero address on the first deposit.
pub const MIN_LIQUIDITY: u128 = 1000;
/// Most tokens in one router path (3 hops).
pub const MAX_PATH: usize = 4;
/// Largest reserve a pool may hold of either token: `u128::MAX / FEE_DEN` (~3.4e35 base
/// units). `amount_out` needs `reserve_in * 1000 + amount_in * 997` to fit in u128; with
/// both the old reserve and the new reserve (`reserve_in + amount_in`) at most this cap,
/// that sum is at most `1000 * (reserve_in + amount_in)` and always fits. The factory
/// enforces the cap on every deposit and swap, so a pool can never reach a state where one
/// swap direction is frozen by overflow (DX-04).
pub const MAX_RESERVE: u128 = u128::MAX / FEE_DEN;

/// `Ok(v)` if `v <= MAX_RESERVE`, else `Overflow`.
pub fn check_reserve(v: u128) -> Result<u128> {
    if v > MAX_RESERVE {
        return Err(Error::Overflow);
    }
    Ok(v)
}

/// Full 128x128 -> 256-bit product as `(hi, lo)`.
pub fn mul_wide(a: u128, b: u128) -> (u128, u128) {
    const MASK: u128 = u64::MAX as u128;
    let (a1, a0) = (a >> 64, a & MASK);
    let (b1, b0) = (b >> 64, b & MASK);
    // Each partial product fits in u128 because each factor is < 2^64.
    let p00 = a0.wrapping_mul(b0);
    let p01 = a0.wrapping_mul(b1);
    let p10 = a1.wrapping_mul(b0);
    let p11 = a1.wrapping_mul(b1);
    let mid = (p00 >> 64)
        .wrapping_add(p01 & MASK)
        .wrapping_add(p10 & MASK);
    let lo = (p00 & MASK) | (mid << 64);
    let hi = p11
        .wrapping_add(p01 >> 64)
        .wrapping_add(p10 >> 64)
        .wrapping_add(mid >> 64);
    (hi, lo)
}

/// `floor(sqrt(a * b))` without overflow (the result always fits in u128).
pub fn sqrt_mul(a: u128, b: u128) -> u128 {
    let target = mul_wide(a, b);
    let mut r: u128 = 0;
    let mut bit = 128u32;
    while bit > 0 {
        bit = bit.wrapping_sub(1);
        let cand = r | (1u128 << bit);
        if mul_wide(cand, cand) <= target {
            r = cand;
        }
    }
    r
}

/// Output for an exact input: `in*997*rout / (rin*1000 + in*997)`, rounded down.
pub fn amount_out(amount_in: u128, reserve_in: u128, reserve_out: u128) -> Result<u128> {
    if amount_in == 0 {
        return Err(Error::InvalidArgument);
    }
    if reserve_in == 0 || reserve_out == 0 {
        return Err(Error::Insufficient);
    }
    let in_fee = mul(amount_in, FEE_NUM)?;
    let den = add(mul(reserve_in, FEE_DEN)?, in_fee)?;
    mul_div(in_fee, reserve_out, den)
}

/// Input needed for an exact output, rounded up (`+1`, as Uniswap v2).
pub fn amount_in(amount_out: u128, reserve_in: u128, reserve_out: u128) -> Result<u128> {
    if amount_out == 0 {
        return Err(Error::InvalidArgument);
    }
    if reserve_in == 0 || amount_out >= reserve_out {
        return Err(Error::Insufficient);
    }
    let num = mul(reserve_in, FEE_DEN)?;
    let den = mul(sub(reserve_out, amount_out)?, FEE_NUM)?;
    add(mul_div(num, amount_out, den)?, 1)
}

/// `a * rb / ra`: the amount of B worth `a` of A at the pool price.
pub fn quote(a: u128, ra: u128, rb: u128) -> Result<u128> {
    if a == 0 {
        return Err(Error::InvalidArgument);
    }
    if ra == 0 || rb == 0 {
        return Err(Error::Insufficient);
    }
    mul_div(a, rb, ra)
}

/// Shares minted for depositing `(a0, a1)` into a pool `(r0, r1, total)`.
/// Returns `(to_depositor, locked)`; `locked` is non-zero only on the first deposit.
pub fn mint_shares(a0: u128, a1: u128, r0: u128, r1: u128, total: u128) -> Result<(u128, u128)> {
    if a0 == 0 || a1 == 0 {
        return Err(Error::InvalidArgument);
    }
    if total == 0 {
        let s = sqrt_mul(a0, a1);
        let liq = s.checked_sub(MIN_LIQUIDITY).ok_or(Error::Insufficient)?;
        if liq == 0 {
            return Err(Error::Insufficient);
        }
        return Ok((liq, MIN_LIQUIDITY));
    }
    let l0 = mul_div(a0, total, r0)?;
    let l1 = mul_div(a1, total, r1)?;
    let liq = l0.min(l1);
    if liq == 0 {
        return Err(Error::Insufficient);
    }
    Ok((liq, 0))
}

/// Order two distinct token addresses (`token0 < token1`).
pub fn sort(a: &Addr, b: &Addr) -> Result<(Addr, Addr)> {
    match a.cmp(b) {
        core::cmp::Ordering::Less => Ok((*a, *b)),
        core::cmp::Ordering::Greater => Ok((*b, *a)),
        core::cmp::Ordering::Equal => Err(Error::InvalidArgument),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[test]
    fn sqrt_is_floor() {
        for (a, b, s) in [
            (0u128, 5u128, 0u128),
            (1, 1, 1),
            (2, 2, 2),
            (3, 5, 3),
            (4, 4, 4),
            (10, 1000, 100),
        ] {
            assert_eq!(sqrt_mul(a, b), s);
        }
        assert_eq!(sqrt_mul(u128::MAX, u128::MAX), u128::MAX);
        let s = sqrt_mul(u128::MAX, 7);
        assert!(mul_wide(s, s) <= mul_wide(u128::MAX, 7));
        assert!(mul_wide(s + 1, s + 1) > mul_wide(u128::MAX, 7));
    }

    #[test]
    fn swap_matches_uniswap_v2_and_keeps_k() {
        // Uniswap v2 reference: getAmountOut(1e18, 100e18, 100e18) = 987158034397061298
        let e = 1_000_000_000_000_000_000u128;
        assert_eq!(
            amount_out(e, 100 * e, 100 * e).unwrap(),
            987_158_034_397_061_298
        );
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..2000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let rin = u128::from(seed % 1_000_000_000) + 1;
            let rout = u128::from((seed >> 20) % 1_000_000_000) + 1;
            let ain = u128::from((seed >> 33) % 10_000_000) + 1;
            let Ok(out) = amount_out(ain, rin, rout) else {
                continue;
            };
            assert!(out < rout);
            // k with the fee-adjusted balance never decreases
            let bal_in_adj = (rin + ain) * 1000 - ain * 3;
            let bal_out = rout - out;
            assert!(bal_in_adj * bal_out >= rin * rout * 1000);
            // exact-out inverse covers the same output
            if out > 0 {
                let need = amount_in(out, rin, rout).unwrap();
                assert!(need <= ain);
                assert!(amount_out(need, rin, rout).unwrap() >= out);
            }
        }
    }

    #[test]
    fn reserve_cap_keeps_amount_out_in_range() {
        assert_eq!(MAX_RESERVE, u128::MAX / 1000);
        assert_eq!(check_reserve(MAX_RESERVE), Ok(MAX_RESERVE));
        assert_eq!(check_reserve(MAX_RESERVE + 1), Err(Error::Overflow));
        // A swap whose input and new reserve both respect the cap never overflows, even
        // with the input reserve at the cap and the largest input that keeps it there.
        assert!(amount_out(1, MAX_RESERVE - 1, 10u128.pow(20)).is_ok());
        assert!(amount_out(MAX_RESERVE / 2, MAX_RESERVE / 2, u128::MAX / 2).is_ok());
        assert!(amount_out(MAX_RESERVE, 1, u128::MAX / 2).is_ok());
        // Past the cap the raw math overflows: this is what the factory refuses up front.
        assert_eq!(
            amount_out(1000, MAX_RESERVE + 1, 10u128.pow(20)),
            Err(Error::Overflow)
        );
    }

    #[test]
    fn shares() {
        assert_eq!(mint_shares(1000, 1000, 0, 0, 0), Err(Error::Insufficient));
        assert_eq!(mint_shares(4000, 1000, 0, 0, 0).unwrap(), (1000, 1000));
        assert_eq!(mint_shares(100, 300, 1000, 2000, 500).unwrap(), (50, 0));
        assert_eq!(sort(&[1; 32], &[1; 32]), Err(Error::InvalidArgument));
        assert_eq!(sort(&[2; 32], &[1; 32]).unwrap(), ([1; 32], [2; 32]));
    }
}
