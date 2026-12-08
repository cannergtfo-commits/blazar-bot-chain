//! Review of the example Uniswap-v2-style DEX (dex-test @ 0646f31): AMM math against a
//! big-integer reference (proptest), pool-favouring rounding, first-depositor inflation,
//! stray-deposit and donation behaviour of the singleton factory, pool isolation, multi-hop
//! atomicity, reserve-size limits, reentrancy policy of the fixtures, gas of every router
//! operation through the real runtime, and the dex-driver's 300k funding-transfer bound.
//!
//! Tests named `finding_*` pin a reviewed behaviour (DX- IDs in review-0646f31.md) as it was
//! on 0646f31. DX-01, DX-03 and DX-04 are fixed on dex-test, and their tests were flipped to
//! assert the fixed behaviour (`native_value_sent_to_dex_is_refused`,
//! `router_refuses_factory_and_itself_as_final_recipient`,
//! `reserve_cap_is_enforced_on_deposits_and_swaps`). Defense-in-depth only: no exploit
//! payloads.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use bbc_adversarial::*;
use bbc_contract_sdk::Error as CErr;
use bbc_contract_sdk::math::mul_div;
use bbc_example_dex_math as m;
use bbc_runtime::{BlockEnv, Receipt, TxStatus, apply_tx, intrinsic_gas, view_call};
use bbc_state::{MemoryState, StateView};
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, Amount, SignedTx, TxBody};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{
    CallContext, CallRequest, GasMeter, HostApi, Reentrancy, Vm, VmError, VmLimits, WasmiVm,
    validate,
};
use num_bigint::BigUint;
use proptest::prelude::*;

const TOKEN: &[u8] = include_bytes!("../../../crates/bbc-vm/tests/fixtures/token.wasm");
const FACTORY: &[u8] = include_bytes!("../../../crates/bbc-vm/tests/fixtures/dex_factory.wasm");
const ROUTER: &[u8] = include_bytes!("../../../crates/bbc-vm/tests/fixtures/dex_router.wasm");

/// dex-driver constants on 0646f31 (tools/dex-driver/src/main.rs).
const DRIVER_CALL_GAS: u64 = 3_000_000;
const DRIVER_DEPLOY_GAS: u64 = 4_000_000;
const DRIVER_FUND_GAS: u64 = 300_000;
const DRIVER_FUND_GAS_OLD: u64 = 100_000;

const E_OVERFLOW: u32 = 2;
const E_INSUFFICIENT: u32 = 6;
/// `Error::Host(status::REVERTED)`: the router reports any reverted sub-call (factory or
/// token) with this code; the inner error code is not propagated (DX-09).
const E_SUBCALL_REVERTED: u32 = 0x1001;

fn big(v: u128) -> BigUint {
    BigUint::from(v)
}
fn le(v: u128) -> [u8; 16] {
    v.to_le_bytes()
}
fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}
fn u(b: &[u8]) -> u128 {
    u128::from_le_bytes(b[..16].try_into().unwrap())
}
fn path(tokens: &[Address]) -> Vec<u8> {
    let mut v = vec![tokens.len() as u8];
    for t in tokens {
        v.extend_from_slice(&t.0);
    }
    v
}

// ---------------------------------------------------------------------------------------
// A. AMM math (the code both contracts compile in) against a big-integer reference
// ---------------------------------------------------------------------------------------

fn any_u128() -> impl Strategy<Value = u128> {
    prop_oneof![
        any::<u128>(),
        0u128..=u128::from(u64::MAX),
        0u128..1_000_000u128,
        (0u32..128).prop_map(|s| 1u128 << s),
        (0u32..128).prop_map(|s| (1u128 << s).wrapping_sub(1)),
        Just(u128::MAX),
        Just(u128::MAX / 1000),
        Just(u128::MAX / 997),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 20_000, ..ProptestConfig::default() })]

    /// `mul_div` is exact floor(a*b/d) whenever the result fits, and refuses otherwise.
    #[test]
    fn mul_div_matches_bigint(a in any_u128(), b in any_u128(), d in any_u128()) {
        let r = mul_div(a, b, d);
        if d == 0 {
            prop_assert_eq!(r, Err(CErr::Overflow));
        } else {
            let want = big(a) * big(b) / big(d);
            if want > big(u128::MAX) {
                prop_assert_eq!(r, Err(CErr::Overflow));
            } else {
                prop_assert_eq!(big(r.unwrap()), want);
            }
        }
    }

    /// `sqrt_mul` is exactly floor(sqrt(a*b)) over the full u128 x u128 range.
    #[test]
    fn sqrt_mul_is_exact_floor(a in any_u128(), b in any_u128()) {
        let s = big(m::sqrt_mul(a, b));
        let p = big(a) * big(b);
        prop_assert!(&s * &s <= p);
        let s1 = &s + 1u32;
        prop_assert!(&s1 * &s1 > p);
    }

    /// Exact-in swap: matches the v2 formula, rounds down (pool-favouring), never empties
    /// the pool, and the fee-adjusted invariant (v2's `balance0Adjusted * balance1Adjusted
    /// >= r0 * r1 * 1000^2`) and the raw invariant never decrease. It refuses exactly when
    /// `rin*1000 + ain*997` would not fit in u128 (the implicit reserve cap, DX-04).
    #[test]
    fn amount_out_rounds_down_and_k_never_decreases(ain in any_u128(), rin in any_u128(), rout in any_u128()) {
        let r = m::amount_out(ain, rin, rout);
        if ain == 0 { prop_assert_eq!(r, Err(CErr::InvalidArgument)); return Ok(()); }
        if rin == 0 || rout == 0 { prop_assert_eq!(r, Err(CErr::Insufficient)); return Ok(()); }
        let den = big(rin) * 1000u32 + big(ain) * 997u32;
        if den > big(u128::MAX) {
            prop_assert_eq!(r, Err(CErr::Overflow));
            return Ok(());
        }
        let out = r.unwrap();
        prop_assert_eq!(big(out), big(ain) * 997u32 * big(rout) / &den);
        prop_assert!(out < rout);
        let bal_in = big(rin) + big(ain);
        let bal_out = big(rout) - big(out);
        let adj_in = &bal_in * 1000u32 - big(ain) * 3u32;
        let adj_out = &bal_out * 1000u32;
        prop_assert!(adj_in * adj_out >= big(rin) * big(rout) * 1_000_000u32);
        prop_assert!(bal_in * bal_out >= big(rin) * big(rout));
    }

    /// Exact-out quote rounds up: paying `amount_in(o)` always buys at least `o`.
    #[test]
    fn amount_in_rounds_up(o in any_u128(), rin in any_u128(), rout in any_u128()) {
        if let Ok(need) = m::amount_in(o, rin, rout) {
            prop_assert!(o > 0 && o < rout);
            if let Ok(got) = m::amount_out(need, rin, rout) {
                prop_assert!(got >= o, "paid {need} for {o}, got {got}");
            }
        }
    }

    /// Deposits mint at most the pro-rata share (rounded down) on both sides, and the first
    /// deposit locks exactly MIN_LIQUIDITY out of floor(sqrt(a*b)).
    #[test]
    fn mint_shares_favour_the_pool(a0 in any_u128(), a1 in any_u128(), r0 in any_u128(), r1 in any_u128(), total in any_u128()) {
        if let Ok((liq, locked)) = m::mint_shares(a0, a1, r0, r1, total) {
            prop_assert!(liq > 0);
            if total == 0 {
                prop_assert_eq!(locked, m::MIN_LIQUIDITY);
                prop_assert_eq!(liq + locked, m::sqrt_mul(a0, a1));
            } else {
                prop_assert_eq!(locked, 0);
                prop_assert!(big(liq) * big(r0) <= big(a0) * big(total));
                prop_assert!(big(liq) * big(r1) <= big(a1) * big(total));
            }
        }
    }

    /// Add then remove in the same pool never returns more than was deposited (no
    /// round-trip profit from rounding), on either token.
    #[test]
    fn deposit_then_withdraw_is_never_profitable(
        r0 in 1_000u128..1u128 << 100, r1 in 1_000u128..1u128 << 100,
        a0 in 1u128..1u128 << 100, a1 in 1u128..1u128 << 100,
    ) {
        let total = m::sqrt_mul(r0, r1);
        prop_assume!(total > m::MIN_LIQUIDITY);
        let Ok((liq, _)) = m::mint_shares(a0, a1, r0, r1, total) else { return Ok(()); };
        let (n0, n1, nt) = (r0 + a0, r1 + a1, total + liq);
        let out0 = mul_div(liq, n0, nt).unwrap();
        let out1 = mul_div(liq, n1, nt).unwrap();
        prop_assert!(out0 <= a0 && out1 <= a1, "deposit ({a0},{a1}) withdrew ({out0},{out1})");
    }

    /// A swap there and straight back never returns more than was put in.
    #[test]
    fn swap_round_trip_is_never_profitable(r0 in 1u128..1u128 << 100, r1 in 1u128..1u128 << 100, ain in 1u128..1u128 << 100) {
        let Ok(out) = m::amount_out(ain, r0, r1) else { return Ok(()); };
        if out == 0 { return Ok(()); }
        let Ok(back) = m::amount_out(out, r1 - out, r0 + ain) else { return Ok(()); };
        prop_assert!(back <= ain);
    }

    /// The router's `quote` (used to size the second side of a deposit) rounds down.
    #[test]
    fn quote_rounds_down(a in any_u128(), ra in any_u128(), rb in any_u128()) {
        if let Ok(q) = m::quote(a, ra, rb) {
            prop_assert!(big(q) * big(ra) <= big(a) * big(rb));
        }
    }
}

#[test]
fn sort_is_strict_total_order() {
    assert_eq!(m::sort(&[5; 32], &[5; 32]), Err(CErr::InvalidArgument));
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a[31] = 1;
    b[0] = 1;
    assert_eq!(m::sort(&b, &a).unwrap(), (a, b));
    assert_eq!(m::sort(&a, &b).unwrap(), (a, b));
}

// ---------------------------------------------------------------------------------------
// B. Contracts through the real VM on the journaled in-memory host
// ---------------------------------------------------------------------------------------

const TA: Address = Address([0xA0; 32]);
const TB: Address = Address([0xB0; 32]);
const TC: Address = Address([0x0C; 32]);
const TD: Address = Address([0xD0; 32]);
const F: Address = Address([0xF0; 32]);
const R: Address = Address([0xE0; 32]);
const ALICE: Address = Address([1; 32]);
const BOB: Address = Address([2; 32]);
const EVE: Address = Address([3; 32]);

struct Dex {
    h: MemoryHost,
    height: u64,
}

impl Dex {
    fn with_supply(supply: u128) -> Dex {
        let mut h = MemoryHost::new();
        for t in [TA, TB, TC, TD] {
            h.deploy(t, TOKEN.to_vec());
        }
        h.deploy(F, FACTORY.to_vec());
        h.deploy(R, ROUTER.to_vec());
        let mut d = Dex { h, height: 10 };
        for t in [TA, TB, TC, TD] {
            d.ok(ALICE, t, "init", &cat(&[&le(supply), &le(supply)]));
            for who in [BOB, EVE] {
                d.ok(ALICE, t, "transfer", &cat(&[&who.0, &le(supply / 10)]));
            }
            for who in [ALICE, BOB, EVE] {
                d.ok(who, t, "approve", &cat(&[&R.0, &le(u128::MAX)]));
            }
        }
        d.ok(ALICE, R, "init", &F.0);
        d
    }
    fn new() -> Dex {
        Dex::with_supply(10u128.pow(30))
    }
    fn call(
        &mut self,
        who: Address,
        to: Address,
        entry: &str,
        args: &[u8],
    ) -> Result<(Vec<u8>, u64), VmError> {
        let code = self.h.contracts.get(&to).cloned().unwrap();
        let vm = WasmiVm::new(VmLimits::default()).unwrap();
        let ctx = CallContext {
            caller: who,
            contract: to,
            value: Amount(0),
            height: self.height,
            timestamp: self.height,
            depth: 0,
        };
        let mut gas = GasMeter::new(30_000_000);
        let cp = self.h.checkpoint();
        let r = vm.call(
            &CallRequest {
                code: &code,
                entry,
                args,
            },
            &ctx,
            &mut self.h,
            &mut gas,
            &VmLimits::default(),
        );
        match r {
            Ok(o) => {
                self.h.commit(cp);
                Ok((o.output, o.gas_used))
            }
            Err(e) => {
                self.h.rollback(cp);
                Err(e)
            }
        }
    }
    fn ok(&mut self, who: Address, to: Address, entry: &str, args: &[u8]) -> Vec<u8> {
        self.call(who, to, entry, args)
            .unwrap_or_else(|e| panic!("{entry}: {e:?}"))
            .0
    }
    fn bal(&mut self, t: Address, who: Address) -> u128 {
        u(&self.ok(ALICE, t, "balance_of", &who.0))
    }
    fn held(&mut self, t: Address) -> u128 {
        u(&self.ok(ALICE, F, "held", &t.0))
    }
    fn reserves(&mut self, a: Address, b: Address) -> (bool, u128, u128, u128) {
        let o = self.ok(ALICE, F, "reserves", &cat(&[&a.0, &b.0]));
        (o[0] == 1, u(&o[1..17]), u(&o[17..33]), u(&o[33..49]))
    }
    fn shares(&mut self, a: Address, b: Address, who: Address) -> u128 {
        u(&self.ok(ALICE, F, "shares_of", &cat(&[&a.0, &b.0, &who.0])))
    }
    fn add_args(a: Address, b: Address, x: u128, y: u128, to: Address) -> Vec<u8> {
        cat(&[
            &a.0,
            &b.0,
            &le(x),
            &le(y),
            &le(0),
            &le(0),
            &to.0,
            &1000u64.to_le_bytes(),
        ])
    }
    fn add(
        &mut self,
        who: Address,
        a: Address,
        b: Address,
        x: u128,
        y: u128,
    ) -> (u128, u128, u128) {
        let o = self.ok(who, R, "add_liquidity", &Self::add_args(a, b, x, y, who));
        (u(&o[0..16]), u(&o[16..32]), u(&o[32..48]))
    }
    fn swap_args(amount: u128, min: u128, to: Address, p: &[Address]) -> Vec<u8> {
        cat(&[
            &le(amount),
            &le(min),
            &to.0,
            &1000u64.to_le_bytes(),
            &path(p),
        ])
    }
    fn swap(&mut self, who: Address, amount: u128, p: &[Address]) -> Result<(u128, u64), VmError> {
        self.call(who, R, "swap_exact_in", &Self::swap_args(amount, 0, who, p))
            .map(|(o, g)| (u(&o), g))
    }
    fn books_balance(&mut self, t: Address) {
        let held = self.held(t);
        assert_eq!(self.bal(t, F), held, "factory books for token {:x}", t.0[0]);
    }
}

fn revert(r: Result<(Vec<u8>, u64), VmError>) -> u32 {
    match r {
        Err(VmError::Revert(d)) => u32::from_le_bytes(d[..4].try_into().unwrap()),
        other => panic!("expected revert, got {other:?}"),
    }
}

/// No fixture opts in to reentrancy (no `bbc.reentrancy = allow` section), so a token
/// called by the factory cannot call back into the factory or the router mid-swap.
#[test]
fn dex_fixtures_deny_reentrancy() {
    for (n, c) in [("factory", FACTORY), ("router", ROUTER), ("token", TOKEN)] {
        let info = validate(c, &VmLimits::default()).unwrap();
        assert_eq!(info.reentrancy, Reentrancy::Deny, "{n}");
        // there are no flash-swap / callback entry points
        for e in [
            "uniswapV2Call",
            "flash",
            "flash_swap",
            "callback",
            "sync",
            "skim",
            "set_fee_to",
        ] {
            assert!(!info.entries.iter().any(|x| x == e), "{n} exports {e}");
        }
    }
}

/// First-depositor / share-price inflation: an attacker who seeds a pool with the minimum
/// and then inflates the share price by an imbalanced deposit loses ~99.9% of what it adds
/// to the 1000 locked shares; a victim's rounding loss is bounded by one share, and a
/// deposit worth less than one share is refused rather than minting zero.
#[test]
fn first_depositor_inflation_is_unprofitable_and_bounded() {
    let mut d = Dex::new();
    let (_, _, s) = d.add(EVE, TA, TB, 1001, 1001);
    assert_eq!(s, 1);
    let eve_a0 = d.bal(TA, EVE);
    // inflate: deposit a huge amount of A with 1 B directly (transfer, then call)
    let pump = 10u128.pow(24);
    d.ok(EVE, TA, "transfer", &cat(&[&F.0, &le(pump)]));
    d.ok(EVE, TB, "transfer", &cat(&[&F.0, &le(1)]));
    d.ok(EVE, F, "add_liquidity", &cat(&[&TA.0, &TB.0, &EVE.0]));
    let (_, ra, rb, total) = d.reserves(TA, TB);
    assert_eq!(total, 1002);
    // victim deposits 1.5 "shares worth" of A at the pool price
    let want_a = ra / total * 3 / 2;
    let want_b = rb; // generous; the router sizes B by quote
    let (ua, _ub, vs) = d.add(BOB, TA, TB, want_a, want_b);
    assert_eq!(vs, 1, "victim gets floor(1.5) = 1 share");
    let (_, ra2, _, total2) = d.reserves(TA, TB);
    let victim_value = ra2 * vs / total2;
    let victim_loss = ua - victim_value;
    // attacker exits and measures its own result in A
    let eve_s = d.shares(TA, TB, EVE);
    d.ok(
        EVE,
        F,
        "remove_liquidity",
        &cat(&[&TA.0, &TB.0, &le(eve_s), &le(0), &le(0), &EVE.0]),
    );
    let eve_loss = eve_a0 - d.bal(TA, EVE);
    assert!(
        eve_loss > 900 * victim_loss,
        "attacker loss {eve_loss} vs victim loss {victim_loss}"
    );
    // a deposit worth less than one share reverts, it never mints 0: through the router
    // (wrapped code) and, directly at the factory, with Insufficient
    let (_, ra, rb, total) = d.reserves(TA, TB);
    let tiny = ra / total / 2;
    assert_eq!(
        revert(d.call(
            BOB,
            R,
            "add_liquidity",
            &Dex::add_args(TA, TB, tiny, u128::MAX / 4, BOB)
        )),
        E_SUBCALL_REVERTED
    );
    for t in [TA, TB] {
        d.books_balance(t);
    }
    d.ok(BOB, TA, "transfer", &cat(&[&F.0, &le(tiny)]));
    d.ok(BOB, TB, "transfer", &cat(&[&F.0, &le(rb)]));
    assert_eq!(
        revert(d.call(BOB, F, "add_liquidity", &cat(&[&TA.0, &TB.0, &BOB.0]))),
        E_INSUFFICIENT
    );
}

/// DX-02 (documented in the factory): tokens transferred to the factory outside a router
/// call are booked by whoever calls next, here via `add_liquidity` to another account.
/// There is no `sync`, so a donation can never move a pool's price either.
#[test]
fn stray_deposits_are_taken_by_the_next_caller_and_never_move_reserves() {
    let mut d = Dex::new();
    d.add(ALICE, TA, TB, 4_000_000, 1_000_000);
    let before = d.reserves(TA, TB);
    // a donation of one side only: reserves (the price) do not change
    d.ok(ALICE, TA, "transfer", &cat(&[&F.0, &le(500_000)]));
    assert_eq!(d.reserves(TA, TB), before);
    assert_eq!(d.bal(TA, F) - d.held(TA), 500_000);
    // the next swapper's input silently includes it
    let (out_with, _) = d.swap(EVE, 1, &[TA, TB]).unwrap();
    let (_, ra, rb, _) = before;
    assert_eq!(out_with, m::amount_out(500_001, ra, rb).unwrap());
    d.books_balance(TA);
}

/// DX-03 (fixed): the router refuses the factory (and itself) as the final recipient, so a
/// client bug or address mix-up can no longer leave the output unbooked in the factory for
/// the next caller. The call reverts and nothing moves. A multi-hop path is refused too.
#[test]
fn router_refuses_factory_and_itself_as_final_recipient() {
    const INVALID_ARGUMENT: u32 = 9;
    let mut d = Dex::new();
    d.add(ALICE, TA, TB, 4_000_000, 4_000_000);
    d.add(ALICE, TB, TC, 4_000_000, 4_000_000);
    let b_bob = (d.bal(TA, BOB), d.bal(TB, BOB), d.bal(TC, BOB));
    let reserves = (d.reserves(TA, TB), d.reserves(TB, TC));
    for to in [F, R] {
        for p in [&[TA, TB][..], &[TA, TB, TC][..]] {
            assert_eq!(
                revert(d.call(BOB, R, "swap_exact_in", &Dex::swap_args(10_000, 1, to, p))),
                INVALID_ARGUMENT
            );
        }
    }
    assert_eq!(b_bob, (d.bal(TA, BOB), d.bal(TB, BOB), d.bal(TC, BOB)));
    assert_eq!(reserves, (d.reserves(TA, TB), d.reserves(TB, TC)));
    for t in [TA, TB, TC] {
        assert_eq!(d.bal(t, F), d.held(t), "nothing unbooked in the factory");
        d.books_balance(t);
    }
    // a normal swap to the user still works
    assert!(d.swap(BOB, 10_000, &[TA, TB]).is_ok());
}

/// Pools are isolated by per-pool reserves even though `held[token]` is shared: draining
/// the A side of A/C by swaps never touches A/B's A, and `held[A] == rAB + rAC` throughout.
#[test]
fn pools_sharing_a_token_are_isolated() {
    let mut d = Dex::new();
    d.add(ALICE, TA, TB, 1_000_000_000, 1_000_000_000);
    d.add(ALICE, TA, TC, 50_000, 50_000);
    let ab = d.reserves(TA, TB);
    let mut drained = 0;
    for _ in 0..6 {
        // swaps C -> A until the A side of A/C is exhausted to rounding (out == 0 reverts)
        if d.swap(EVE, 10u128.pow(12), &[TC, TA]).is_ok() {
            drained += 1;
        }
        let (_, ra_ab, _, _) = d.reserves(TA, TB);
        let (_, ra_ac, _, _) = d.reserves(TA, TC);
        assert_eq!(d.held(TA), ra_ab + ra_ac);
        assert!(ra_ac >= 1);
    }
    assert!(drained >= 1);
    assert_eq!(d.reserves(TA, TB), ab);
    for t in [TA, TB, TC] {
        d.books_balance(t);
    }
}

/// A multi-hop swap that fails on its last hop (min_out) reverts every hop: balances,
/// reserves and books are exactly as before; no intermediate token is left stranded.
#[test]
fn failed_multi_hop_swap_leaves_no_trace() {
    let mut d = Dex::new();
    d.add(ALICE, TA, TB, 10_000_000, 20_000_000);
    d.add(ALICE, TB, TC, 30_000_000, 10_000_000);
    d.add(ALICE, TC, TD, 10_000_000, 10_000_000);
    let p = [TA, TB, TC, TD];
    let q = d.ok(BOB, R, "amounts_out", &cat(&[&le(1_000_000), &path(&p)]));
    let want = u(&q[48..64]);
    let snap = |d: &mut Dex| {
        (
            [TA, TB, TC, TD].map(|t| d.bal(t, BOB)),
            [TA, TB, TC, TD].map(|t| d.held(t)),
            d.reserves(TA, TB),
            d.reserves(TB, TC),
            d.reserves(TC, TD),
        )
    };
    let before = snap(&mut d);
    let r = d.call(
        BOB,
        R,
        "swap_exact_in",
        &Dex::swap_args(1_000_000, want + 1, BOB, &p),
    );
    assert_eq!(revert(r), E_SUBCALL_REVERTED);
    assert_eq!(snap(&mut d), before);
    let (out, gas) = d.swap(BOB, 1_000_000, &p).unwrap();
    assert_eq!(out, want);
    eprintln!("3-hop swap VM gas (no intrinsic): {gas}");
    assert!(gas < DRIVER_CALL_GAS, "3-hop swap gas {gas}");
    for t in [TA, TB, TC, TD] {
        d.books_balance(t);
    }
}

/// Paths: identical consecutive tokens, a missing pair, a 5-token path, and the zero
/// address as a token all fail as a whole.
#[test]
fn bad_paths_and_pairs_are_refused() {
    let mut d = Dex::new();
    d.add(ALICE, TA, TB, 1_000_000, 1_000_000);
    let a0 = d.bal(TA, BOB);
    assert!(d.swap(BOB, 1000, &[TA, TA]).is_err());
    assert!(d.swap(BOB, 1000, &[TA, TC]).is_err());
    assert!(d.swap(BOB, 1000, &[TA, TB, TA, TB, TA]).is_err());
    assert!(
        d.swap(BOB, 1000, &[TA, TB, TA, TB]).is_ok(),
        "a 3-hop cycle is a legal path"
    );
    assert!(d.bal(TA, BOB) < a0);
    // the zero address (or any non-contract) can be registered as a token, but nothing can
    // be deposited into such a pair
    let z = Address([0; 32]);
    d.ok(EVE, F, "create_pair", &cat(&[&z.0, &TA.0]));
    assert!(
        d.call(
            EVE,
            R,
            "add_liquidity",
            &Dex::add_args(z, TA, 5000, 5000, EVE)
        )
        .is_err()
    );
    // the factory or router as a "token" is unusable too (reentrancy / no entry)
    d.ok(EVE, F, "create_pair", &cat(&[&F.0, &TA.0]));
    assert!(
        d.call(
            EVE,
            R,
            "add_liquidity",
            &Dex::add_args(F, TA, 5000, 5000, EVE)
        )
        .is_err()
    );
}

/// DX-04 (fixed): the reserve cap `u128::MAX / 1000` (`m::MAX_RESERVE`) is explicit and
/// enforced on every deposit and swap, so a pool can never reach the state where one swap
/// direction is frozen by overflow. A deposit past the cap reverts up front (router: 0x1001,
/// factory direct: Overflow) and leaves the books untouched; a pool at the cap still
/// trades out of the capped side and rejects only the swaps that would push it over.
#[test]
fn reserve_cap_is_enforced_on_deposits_and_swaps() {
    let mut d = Dex::with_supply(u128::MAX);
    // one unit over the cap: refused by the router (inner Overflow collapses to 0x1001)
    let over = m::MAX_RESERVE + 1;
    assert_eq!(
        revert(d.call(
            ALICE,
            R,
            "add_liquidity",
            &Dex::add_args(TA, TB, over, 10u128.pow(20), ALICE)
        )),
        E_SUBCALL_REVERTED
    );
    assert!(!d.reserves(TA, TB).0, "the failed add left no pair behind");
    // exactly at the cap is fine
    d.add(ALICE, TC, TD, m::MAX_RESERVE, 10u128.pow(20));
    let (_, rc, rd, _) = d.reserves(TC, TD);
    assert_eq!((rc, rd), (m::MAX_RESERVE, 10u128.pow(20)));
    // at the cap, swapping more C in would exceed it: refused (inner Overflow)
    assert_eq!(
        revert(d.call(
            ALICE,
            R,
            "swap_exact_in",
            &Dex::swap_args(1000, 0, ALICE, &[TC, TD])
        )),
        E_SUBCALL_REVERTED
    );
    // the other direction works and brings the pool back under the cap; then both
    // directions trade: no direction is frozen
    let (out, _) = d.swap(ALICE, 10u128.pow(10), &[TD, TC]).unwrap();
    assert!(out > 0);
    let (_, rc2, _, _) = d.reserves(TC, TD);
    assert!(rc2 < m::MAX_RESERVE);
    assert!(d.swap(ALICE, 10u128.pow(25), &[TC, TD]).is_ok());
    // a pool just under the cap keeps trading in the capped direction (no overflow inside
    // `amount_out`)
    d.add(BOB, TA, TB, m::MAX_RESERVE - 10u128.pow(30), 10u128.pow(20));
    assert!(d.swap(BOB, 10u128.pow(29), &[TA, TB]).is_ok());
    // removal always works
    let s = d.shares(TC, TD, ALICE);
    d.ok(
        ALICE,
        F,
        "remove_liquidity",
        &cat(&[&TC.0, &TD.0, &le(s), &le(1), &le(1), &ALICE.0]),
    );
    for t in [TA, TB, TC, TD] {
        d.books_balance(t);
    }

    // The factory itself (transfer-then-call, no router) refuses an over-cap deposit with
    // the inner cause, Overflow, and books nothing.
    let mut d = Dex::with_supply(u128::MAX);
    d.ok(ALICE, TA, "transfer", &cat(&[&F.0, &le(over)]));
    d.ok(ALICE, TB, "transfer", &cat(&[&F.0, &le(10u128.pow(20))]));
    d.ok(ALICE, F, "create_pair", &cat(&[&TA.0, &TB.0]));
    assert_eq!(
        revert(d.call(ALICE, F, "add_liquidity", &cat(&[&TA.0, &TB.0, &ALICE.0]))),
        E_OVERFLOW
    );
    assert_eq!(d.held(TA), 0);
    assert_eq!(d.held(TB), 0);
    assert_eq!(d.reserves(TA, TB), (true, 0, 0, 0));
}

/// Deadline is inclusive (`height > deadline` fails) and applies to adds and swaps.
#[test]
fn deadline_is_inclusive_on_add_and_swap() {
    let mut d = Dex::new();
    d.height = 1000;
    d.add(ALICE, TA, TB, 1_000_000, 1_000_000);
    assert!(d.swap(BOB, 1000, &[TA, TB]).is_ok());
    d.height = 1001;
    assert_eq!(
        revert(d.call(
            BOB,
            R,
            "swap_exact_in",
            &Dex::swap_args(1000, 0, BOB, &[TA, TB])
        )),
        7
    );
    assert_eq!(
        revert(d.call(
            BOB,
            R,
            "add_liquidity",
            &Dex::add_args(TA, TB, 1000, 1000, BOB)
        )),
        7
    );
}

/// LP shares: transfer to self is a no-op, the locked zero-address shares can never be
/// burned (no one is the zero address), and sum(shares) == total after a mixed sequence.
#[test]
fn share_ledger_is_conserved() {
    let mut d = Dex::new();
    d.add(ALICE, TA, TB, 9_000_000, 4_000_000);
    d.add(BOB, TA, TB, 900_000, 900_000);
    let s = d.shares(TA, TB, BOB);
    d.ok(
        BOB,
        F,
        "transfer_shares",
        &cat(&[&TA.0, &TB.0, &BOB.0, &le(s)]),
    );
    assert_eq!(d.shares(TA, TB, BOB), s);
    d.ok(
        BOB,
        F,
        "transfer_shares",
        &cat(&[&TA.0, &TB.0, &EVE.0, &le(s / 3)]),
    );
    d.swap(EVE, 123_456, &[TB, TA]).unwrap();
    let e = d.shares(TA, TB, EVE);
    d.ok(
        EVE,
        F,
        "remove_liquidity",
        &cat(&[&TB.0, &TA.0, &le(e), &le(1), &le(1), &EVE.0]),
    );
    let total = d.reserves(TA, TB).3;
    let sum: u128 = [ALICE, BOB, EVE, Address([0; 32])]
        .iter()
        .map(|w| d.shares(TA, TB, *w))
        .sum();
    assert_eq!(sum, total);
    assert_eq!(d.shares(TA, TB, Address([0; 32])), m::MIN_LIQUIDITY);
    assert!(
        d.call(
            EVE,
            F,
            "transfer_shares",
            &cat(&[&TA.0, &TB.0, &EVE.0, &le(1)])
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------------------
// C. Real runtime: gas of every driver step, native value, and the 300k funding bound
// ---------------------------------------------------------------------------------------

struct Chain {
    s: MemoryState,
    h: u64,
}

impl Chain {
    fn send(&mut self, who: &User, action: Action, gas_limit: u64) -> Receipt {
        let tx = self.signed(who, action, gas_limit);
        self.h += 1;
        apply_tx(&mut self.s, &env(self.h), &tx).expect("includable")
    }
    fn signed(&self, who: &User, action: Action, gas_limit: u64) -> SignedTx {
        let a = self.s.account(&who.addr);
        let b = TxBody {
            gas_limit,
            valid_until: u64::MAX,
            ..body(who.addr, a.nonce, action)
        };
        sign(who, &b, a.auth_key.is_none())
    }
    fn view(&mut self, c: &Address, entry: &str, args: &[u8]) -> Vec<u8> {
        let e: BlockEnv = env(self.h);
        view_call(&mut self.s, &e, &MINER, c, entry, args, 10_000_000)
            .unwrap()
            .result
            .unwrap()
    }
}

fn deploy(code: &[u8], init: Vec<u8>, salt: u8) -> Action {
    Action::DeployContract {
        code: code.to_vec(),
        init_args: init,
        salt: [salt; 32],
    }
}
fn callc(c: Address, value: u128, entry: &str, args: Vec<u8>) -> Action {
    Action::CallContract {
        contract: c,
        value: Amount(value),
        entry: entry.as_bytes().to_vec(),
        args,
    }
}

/// The whole driver flow through `apply_tx`: every step's gas_used stays well under the
/// driver's limits (3M calls, 4M deploys) and the 30M block limit; the router's `init`
/// runs atomically inside its deploy, so it cannot be front-run, and a router deployed
/// without a factory argument fails to deploy at all.
#[test]
fn driver_flow_gas_fits_the_driver_limits() {
    let a = user(0xD1);
    let mut c = Chain {
        s: funded(&[&a]),
        h: 0,
    };
    let supply = 10u128.pow(27);
    let mut gas = Vec::new();
    let dep = |c: &mut Chain,
               code: &[u8],
               init: Vec<u8>,
               salt: u8,
               label: &str,
               gas: &mut Vec<(String, u64)>| {
        let r = c.send(&a, deploy(code, init, salt), DRIVER_DEPLOY_GAS);
        assert_eq!(r.status, TxStatus::Success, "{label}: {r:?}");
        gas.push((label.to_string(), r.gas_used));
        // driver's deposit cap: code + 128 + 2048 bytes at 1e13
        let cap = (code.len() as u128 + 128 + 2048) * 10_000_000_000_000;
        assert!(
            r.storage_deposit_charged <= cap,
            "{label}: deposit {} > driver cap {cap}",
            r.storage_deposit_charged
        );
        r.contract_address.unwrap()
    };
    let ta = dep(
        &mut c,
        TOKEN,
        cat(&[&le(supply), &le(supply)]),
        1,
        "deploy token A",
        &mut gas,
    );
    let tb = dep(
        &mut c,
        TOKEN,
        cat(&[&le(supply), &le(supply)]),
        2,
        "deploy token B",
        &mut gas,
    );
    let f = dep(&mut c, FACTORY, vec![], 3, "deploy factory", &mut gas);
    // router without its init argument cannot be deployed (init runs inside the deploy)
    let bad = c.send(&a, deploy(ROUTER, vec![], 9), DRIVER_DEPLOY_GAS);
    assert!(matches!(bad.status, TxStatus::Failed(_)), "{bad:?}");
    let rt = dep(&mut c, ROUTER, f.0.to_vec(), 4, "deploy router", &mut gas);
    assert_eq!(c.view(&rt, "factory", &[]), f.0.to_vec());
    let run = |c: &mut Chain, action: Action, label: &str, gas: &mut Vec<(String, u64)>| {
        let r = c.send(&a, action, DRIVER_CALL_GAS);
        assert_eq!(r.status, TxStatus::Success, "{label}: {r:?}");
        gas.push((label.to_string(), r.gas_used));
    };
    for t in [ta, tb] {
        run(
            &mut c,
            callc(t, 0, "approve", cat(&[&rt.0, &le(u128::MAX)])),
            "approve",
            &mut gas,
        );
    }
    let e18 = 10u128.pow(18);
    let add = cat(&[
        &ta.0,
        &tb.0,
        &le(100_000 * e18),
        &le(50_000 * e18),
        &le(0),
        &le(0),
        &a.addr.0,
        &u64::MAX.to_le_bytes(),
    ]);
    run(
        &mut c,
        callc(rt, 0, "add_liquidity", add.clone()),
        "add liquidity (creates pair)",
        &mut gas,
    );
    run(
        &mut c,
        callc(rt, 0, "add_liquidity", add),
        "add liquidity (existing)",
        &mut gas,
    );
    for (i, (x, y)) in [(ta, tb), (tb, ta)].iter().enumerate() {
        let args = cat(&[
            &le(1000 * e18),
            &le(1),
            &a.addr.0,
            &u64::MAX.to_le_bytes(),
            &path(&[*x, *y]),
        ]);
        run(
            &mut c,
            callc(rt, 0, "swap_exact_in", args),
            &format!("swap {i}"),
            &mut gas,
        );
    }
    let sh = u(&c.view(&f, "shares_of", &cat(&[&ta.0, &tb.0, &a.addr.0])));
    run(
        &mut c,
        callc(
            f,
            0,
            "remove_liquidity",
            cat(&[&ta.0, &tb.0, &le(sh / 2), &le(1), &le(1), &a.addr.0]),
        ),
        "remove liquidity",
        &mut gas,
    );
    for (l, g) in &gas {
        eprintln!("gas {l}: {g}");
        assert!(*g < 30_000_000);
    }
    let max_call = gas
        .iter()
        .filter(|(l, _)| !l.starts_with("deploy"))
        .map(|x| x.1)
        .max()
        .unwrap();
    let max_deploy = gas
        .iter()
        .filter(|(l, _)| l.starts_with("deploy"))
        .map(|x| x.1)
        .max()
        .unwrap();
    eprintln!("max call gas {max_call} (driver 3M), max deploy gas {max_deploy} (driver 4M)");
    // DX-08: the heaviest call (first add, which creates the pair) uses ~57% of the
    // driver's 3M; a single-hop swap ~1M (sub-call instantiation dominates)
    assert!(
        max_call < DRIVER_CALL_GAS,
        "call gas {max_call} over the driver's 3M"
    );
    assert!(max_deploy < DRIVER_DEPLOY_GAS);
}

/// DX-01 (fixed): every factory and router entry is non-payable, so native BBC sent with a
/// call (a wallet or UI "swap 1 BBC") fails and is refunded, instead of being locked on the
/// contract for good. Through the real runtime: the tx reverts, the contract balance is
/// unchanged, and the same calls with value 0 succeed.
#[test]
fn native_value_sent_to_dex_is_refused() {
    let a = user(0xD2);
    let mut c = Chain {
        s: funded(&[&a]),
        h: 0,
    };
    let r = c.send(&a, deploy(FACTORY, vec![], 3), DRIVER_DEPLOY_GAS);
    let f = r.contract_address.unwrap();
    let r = c.send(&a, deploy(ROUTER, f.0.to_vec(), 4), DRIVER_DEPLOY_GAS);
    let rt = r.contract_address.unwrap();
    let one = 10u128.pow(18);
    for (t, entry, args) in [(f, "pair_count", vec![]), (rt, "factory", vec![])] {
        let before = c.s.account(&t).balance.0;
        let r = c.send(&a, callc(t, one, entry, args.clone()), DRIVER_CALL_GAS);
        assert!(
            matches!(r.status, TxStatus::Failed(_)),
            "{entry} must refuse value: {r:?}"
        );
        assert_eq!(c.s.account(&t).balance.0, before, "{entry} kept no value");
        let r = c.send(&a, callc(t, 0, entry, args), DRIVER_CALL_GAS);
        assert_eq!(r.status, TxStatus::Success, "{entry} with value 0: {r:?}");
    }
}

/// The driver's funding transfer: an ML-DSA-65 witness (3309-byte signature) costs ~16 gas
/// per byte, so a key-registering Transfer needs ~180k intrinsic gas and even a plain one
/// ~106k: the old 100k limit could not work, 300k covers both with margin, and unused gas
/// is refunded, so the higher limit costs nothing and hides no DEX cost (no contract runs).
#[test]
fn driver_funding_transfer_gas_bound_is_sound() {
    let a = user(0xD3);
    let b = user(0xD4);
    let mut c = Chain {
        s: funded(&[&a]),
        h: 0,
    };
    let with_pk = c.signed(&a, transfer(b.addr, 10u128.pow(18)), DRIVER_FUND_GAS);
    let g_pk = intrinsic_gas(&with_pk, with_pk.to_canonical_bytes().len()).unwrap();
    let bal0 = c.s.account(&a.addr).balance.0;
    let r = c.send(&a, transfer(b.addr, 10u128.pow(18)), DRIVER_FUND_GAS);
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    assert_eq!(
        r.gas_used, g_pk,
        "a transfer uses exactly its intrinsic gas"
    );
    let spent = bal0 - c.s.account(&a.addr).balance.0 - 10u128.pow(18);
    assert!(
        spent <= u128::from(r.gas_used) * 150,
        "unused gas refunded (paid {spent})"
    );
    let no_pk = c.signed(&a, transfer(b.addr, 1), DRIVER_FUND_GAS);
    let g = intrinsic_gas(&no_pk, no_pk.to_canonical_bytes().len()).unwrap();
    eprintln!("funding transfer intrinsic gas: {g_pk} (registers key), {g} (key known)");
    assert!(
        g > DRIVER_FUND_GAS_OLD,
        "plain transfer {g} fits the old 100k"
    );
    assert!(
        g_pk > g && g_pk < DRIVER_FUND_GAS / 3 * 2,
        "key-registering transfer {g_pk}"
    );
    // the old limit is refused up front (never executes), not a silent failure
    let mut c2 = Chain {
        s: funded(&[&a]),
        h: 0,
    };
    let tx = c2.signed(&a, transfer(b.addr, 1), DRIVER_FUND_GAS_OLD);
    assert!(apply_tx(&mut c2.s, &env(1), &tx).is_err());
}

// ---------------------------------------------------------------------------------------
// D. Stateful random sequences (uninstrumented complement to fuzz/dex_ops)
// ---------------------------------------------------------------------------------------

fn pools_now(d: &mut Dex) -> Vec<(u128, u128, u128)> {
    let mut v = Vec::new();
    for (a, b) in [(TA, TB), (TA, TC), (TB, TC)] {
        let (_, ra, rb, t) = d.reserves(a, b);
        v.push((ra, rb, t));
    }
    v
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// Random router/factory sequences by three actors over three pools sharing tokens:
    /// a failed call changes no storage or balance; per token the factory's balance equals
    /// its books and the books equal the sum of reserves; per pool sum(shares) == total;
    /// swaps never decrease k and adds/removes never decrease k / total^2.
    #[test]
    fn random_op_sequences_keep_books_shares_and_k(
        ops in proptest::collection::vec((0u8..6, 0u8..3, 0u8..3, 0u8..3, 1u64.., 0u8..40, any::<bool>()), 1..14)
    ) {
        let mut d = Dex::new();
        let toks = [TA, TB, TC];
        let users = [ALICE, BOB, EVE];
        let mut prev = pools_now(&mut d);
        for (op, who, a, b, amt, sh, flag) in ops {
            let w = users[usize::from(who)];
            let (ta, tb) = (toks[usize::from(a)], toks[usize::from(b)]);
            let x = u128::from(amt) << sh;
            let snap = (d.h.storage.clone(), d.h.balances.clone());
            let r = match op {
                0 => d.call(w, R, "add_liquidity", &Dex::add_args(ta, tb, x, x.rotate_left(7) | 1, w)),
                1 => {
                    let mid = toks[(usize::from(a) + 1 + usize::from(flag)) % 3];
                    let p: Vec<Address> = if flag { vec![ta, mid, tb] } else { vec![ta, tb] };
                    d.call(w, R, "swap_exact_in", &Dex::swap_args(x, 0, w, &p))
                }
                2 => {
                    let have = d.call(ALICE, F, "shares_of", &cat(&[&ta.0, &tb.0, &w.0])).map(|o| u(&o.0)).unwrap_or(0);
                    let liq = have / (1 + u128::from(sh % 4));
                    d.call(w, F, "remove_liquidity", &cat(&[&ta.0, &tb.0, &le(liq), &le(0), &le(0), &w.0]))
                }
                3 => d.call(w, ta, "transfer", &cat(&[&F.0, &le(x % 1_000_000)])),
                4 => d.call(w, F, "add_liquidity", &cat(&[&ta.0, &tb.0, &w.0])),
                _ => d.call(w, F, "transfer_shares", &cat(&[&ta.0, &tb.0, &users[usize::from(b)].0, &le(x % 100_000)])),
            };
            if r.is_err() {
                prop_assert!((d.h.storage.clone(), d.h.balances.clone()) == snap, "failed op {op} changed state");
            }
            let now = pools_now(&mut d);
            for t in toks {
                let held = d.held(t);
                prop_assert!(d.bal(t, F) >= held);
            }
            let ab = now[0]; let ac = now[1]; let bc = now[2];
            prop_assert_eq!(d.held(TA), ab.0 + ac.0);
            prop_assert_eq!(d.held(TB), ab.1 + bc.0);
            prop_assert_eq!(d.held(TC), ac.1 + bc.1);
            for (i, (pa, pb)) in [(TA, TB), (TA, TC), (TB, TC)].iter().enumerate() {
                let (r0, r1, t) = now[i];
                if t > 0 {
                    let sum: u128 = [ALICE, BOB, EVE, Address([0; 32])].iter().map(|x| d.shares(*pa, *pb, *x)).sum();
                    prop_assert_eq!(sum, t);
                    prop_assert!(r0 > 0 && r1 > 0);
                }
                let (q0, q1, qt) = prev[i];
                if qt > 0 {
                    let (kn, ko) = (big(r0) * big(r1), big(q0) * big(q1));
                    if t == qt {
                        prop_assert!(kn >= ko, "k decreased (op {op})");
                    } else {
                        prop_assert!(kn * big(qt) * big(qt) >= ko * big(t) * big(t), "k/total^2 decreased (op {op})");
                    }
                }
            }
            prev = now;
        }
    }
}
