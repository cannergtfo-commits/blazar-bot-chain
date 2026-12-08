#![no_main]
//! Example DEX AMM math (contracts/examples/dex-math, review-0646f31.md) against a
//! big-integer reference over the full u128 range: `mul_div` exact or refused, `sqrt_mul`
//! exact floor, `amount_out` = v2 formula rounded down with the fee-adjusted invariant
//! never decreasing, `amount_in` rounds up, `mint_shares` never above pro rata, `quote`
//! rounds down, and no function panics.

use bbc_contract_sdk::math::mul_div;
use bbc_example_dex_math as m;
use libfuzzer_sys::fuzz_target;
use num_bigint::BigUint;

fn b(v: u128) -> BigUint {
    BigUint::from(v)
}

fuzz_target!(|x: (u128, u128, u128, u128, u128)| {
    let (p, q, r, s, t) = x;
    let max = b(u128::MAX);
    // mul_div
    match mul_div(p, q, r) {
        Ok(v) => assert!(r != 0 && b(v) == b(p) * b(q) / b(r)),
        Err(_) => assert!(r == 0 || b(p) * b(q) / b(r) > max),
    }
    // sqrt_mul
    let sq = b(m::sqrt_mul(p, q));
    let prod = b(p) * b(q);
    assert!(&sq * &sq <= prod && (&sq + 1u32) * (&sq + 1u32) > prod);
    // amount_out
    if let Ok(out) = m::amount_out(p, q, r) {
        let den = b(q) * 1000u32 + b(p) * 997u32;
        assert!(den <= max);
        assert_eq!(b(out), b(p) * 997u32 * b(r) / den);
        assert!(out < r);
        let adj_in = (b(q) + b(p)) * 1000u32 - b(p) * 3u32;
        let adj_out = (b(r) - b(out)) * 1000u32;
        assert!(adj_in * adj_out >= b(q) * b(r) * 1_000_000u32);
        // inverse
        if out > 0 {
            if let Ok(need) = m::amount_in(out, q, r) {
                if let Ok(got) = m::amount_out(need, q, r) {
                    assert!(got >= out);
                }
            }
        }
    } else if p != 0 && q != 0 && r != 0 {
        assert!(b(q) * 1000u32 + b(p) * 997u32 > max || b(p) * 997u32 > max);
    }
    // amount_in
    if let Ok(need) = m::amount_in(p, q, r) {
        assert!(p > 0 && p < r && need > 0);
        if let Ok(got) = m::amount_out(need, q, r) {
            assert!(got >= p);
        }
    }
    // mint_shares
    if let Ok((liq, locked)) = m::mint_shares(p, q, r, s, t) {
        assert!(liq > 0);
        if t == 0 {
            assert_eq!(locked, m::MIN_LIQUIDITY);
            assert_eq!(liq + locked, m::sqrt_mul(p, q));
        } else {
            assert_eq!(locked, 0);
            assert!(b(liq) * b(r) <= b(p) * b(t) && b(liq) * b(s) <= b(q) * b(t));
        }
    }
    // quote
    if let Ok(v) = m::quote(p, q, r) {
        assert!(b(v) * b(q) <= b(p) * b(r));
    }
});
