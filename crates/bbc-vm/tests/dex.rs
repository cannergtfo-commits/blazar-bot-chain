//! Example constant-product DEX (contracts/examples/dex-*) executed through the real VM
//! and the journaled host: example tokens, the singleton factory and the router.
//! Checks x*y=k with the 0.30 % fee against an independent reference, slippage and
//! deadline guards, multi-hop routing, LP accounting, and that a failed swap leaves no
//! trace.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use bbc_types::{Address, Amount};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{
    CallContext, CallRequest, GasMeter, HostApi, Vm, VmError, VmLimits, WasmiVm, validate,
};

const TOKEN: &[u8] = include_bytes!("fixtures/token.wasm");
const FACTORY: &[u8] = include_bytes!("fixtures/dex_factory.wasm");
const ROUTER: &[u8] = include_bytes!("fixtures/dex_router.wasm");

const TA: Address = Address([0xA0; 32]);
const TB: Address = Address([0xB0; 32]);
const TC: Address = Address([0x0C; 32]);
const F: Address = Address([0xF0; 32]);
const R: Address = Address([0xE0; 32]);
const ALICE: Address = Address([1; 32]);
const BOB: Address = Address([2; 32]);
const SUPPLY: u128 = 1_000_000_000_000;

struct Dex {
    h: MemoryHost,
    height: u64,
}

fn u(b: &[u8]) -> u128 {
    u128::from_le_bytes(b[..16].try_into().unwrap())
}
fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}
fn le(v: u128) -> [u8; 16] {
    v.to_le_bytes()
}
fn revert_code(r: Result<(Vec<u8>, u64), VmError>) -> u32 {
    match r {
        Err(VmError::Revert(d)) => u32::from_le_bytes(d.try_into().unwrap()),
        other => panic!("expected revert, got {other:?}"),
    }
}
/// Independent Uniswap-v2 reference (test magnitudes keep products below 2^128).
fn ref_out(a: u128, rin: u128, rout: u128) -> u128 {
    a * 997 * rout / (rin * 1000 + a * 997)
}
fn path(tokens: &[Address]) -> Vec<u8> {
    let mut v = vec![tokens.len() as u8];
    for t in tokens {
        v.extend_from_slice(&t.0);
    }
    v
}

impl Dex {
    fn new() -> Dex {
        let mut h = MemoryHost::new();
        for t in [TA, TB, TC] {
            h.deploy(t, TOKEN.to_vec());
        }
        h.deploy(F, FACTORY.to_vec());
        h.deploy(R, ROUTER.to_vec());
        let mut d = Dex { h, height: 10 };
        for t in [TA, TB, TC] {
            d.ok(ALICE, t, "init", &cat(&[&le(SUPPLY), &le(SUPPLY)]));
            d.ok(ALICE, t, "transfer", &cat(&[&BOB.0, &le(SUPPLY / 10)]));
            for who in [ALICE, BOB] {
                d.ok(who, t, "approve", &cat(&[&R.0, &le(u128::MAX)]));
            }
        }
        d.ok(ALICE, R, "init", &F.0);
        d
    }
    fn call(
        &mut self,
        who: Address,
        to: Address,
        entry: &str,
        args: &[u8],
    ) -> Result<(Vec<u8>, u64), VmError> {
        self.call_v(who, to, entry, args, 0)
    }
    /// Like `call`, with a native call value attached.
    fn call_v(
        &mut self,
        who: Address,
        to: Address,
        entry: &str,
        args: &[u8],
        value: u128,
    ) -> Result<(Vec<u8>, u64), VmError> {
        let code = self.h.contracts.get(&to).cloned().unwrap();
        let vm = WasmiVm::new(VmLimits::default()).unwrap();
        let ctx = CallContext {
            caller: who,
            contract: to,
            value: Amount(value),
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
    fn bal(&mut self, token: Address, who: Address) -> u128 {
        u(&self.ok(ALICE, token, "balance_of", &who.0))
    }
    fn reserves(&mut self, a: Address, b: Address) -> (bool, u128, u128, u128) {
        let o = self.ok(ALICE, F, "reserves", &cat(&[&a.0, &b.0]));
        (o[0] == 1, u(&o[1..17]), u(&o[17..33]), u(&o[33..49]))
    }
    fn add(
        &mut self,
        who: Address,
        a: Address,
        b: Address,
        x: u128,
        y: u128,
    ) -> (u128, u128, u128) {
        let o = self.ok(
            who,
            R,
            "add_liquidity",
            &cat(&[
                &a.0,
                &b.0,
                &le(x),
                &le(y),
                &le(0),
                &le(0),
                &who.0,
                &1000u64.to_le_bytes(),
            ]),
        );
        (u(&o[0..16]), u(&o[16..32]), u(&o[32..48]))
    }
    fn swap_args(amount: u128, min: u128, to: Address, deadline: u64, p: &[Address]) -> Vec<u8> {
        cat(&[
            &le(amount),
            &le(min),
            &to.0,
            &deadline.to_le_bytes(),
            &path(p),
        ])
    }
    fn swap(&mut self, who: Address, amount: u128, min: u128, p: &[Address]) -> (u128, u64) {
        let (o, g) = self
            .call(
                who,
                R,
                "swap_exact_in",
                &Self::swap_args(amount, min, who, 1000, p),
            )
            .unwrap_or_else(|e| panic!("swap: {e:?}"));
        (u(&o), g)
    }
    /// The factory's token balance equals its books (no stray deposits left behind).
    fn assert_books(&mut self, t: Address) {
        let held = u(&self.ok(ALICE, F, "held", &t.0));
        assert_eq!(self.bal(t, F), held, "factory books for token {:x}", t.0[0]);
    }
}

#[test]
fn dex_fixtures_pass_the_validator() {
    for (name, code, entries) in [
        (
            "dex_factory",
            FACTORY,
            &[
                "create_pair",
                "add_liquidity",
                "remove_liquidity",
                "swap",
                "transfer_shares",
                "reserves",
                "shares_of",
                "held",
                "pair_count",
                "pair_at",
            ][..],
        ),
        (
            "dex_router",
            ROUTER,
            &[
                "init",
                "factory",
                "add_liquidity",
                "swap_exact_in",
                "amounts_out",
            ][..],
        ),
    ] {
        let info = validate(code, &VmLimits::default()).unwrap_or_else(|e| panic!("{name}: {e}"));
        for e in entries {
            assert!(info.entries.iter().any(|x| x == e), "{name} missing {e}");
        }
    }
}

#[test]
fn liquidity_swaps_both_ways_and_removal() {
    let mut d = Dex::new();
    assert!(!d.reserves(TA, TB).0);
    // first deposit: 400k A + 100k B -> sqrt = 200k shares, 1000 locked
    let (ua, ub, s) = d.add(ALICE, TA, TB, 400_000_000, 100_000_000);
    assert_eq!((ua, ub), (400_000_000, 100_000_000));
    assert_eq!(s, 200_000_000 - 1000);
    let (ex, ra, rb, total) = d.reserves(TA, TB);
    assert!(ex);
    assert_eq!((ra, rb, total), (400_000_000, 100_000_000, 200_000_000));
    // reserves are oriented to the argument order
    assert_eq!(d.reserves(TB, TA).1, 100_000_000);
    assert_eq!(d.ok(ALICE, F, "pair_count", &[]), 1u64.to_le_bytes());
    // second deposit at the pool price: wants 1000 A + 1000 B, uses 1000 A + 250 B
    let (ua, ub, s2) = d.add(BOB, TA, TB, 1_000_000, 1_000_000);
    assert_eq!((ua, ub), (1_000_000, 250_000));
    assert_eq!(s2, 500_000);
    // swaps both directions, each checked against the reference formula and k
    let mut k = ra * rb;
    for (i, amt) in [10_000u128, 2_500_000, 777, 9_999_999, 123_456]
        .iter()
        .enumerate()
    {
        let (tin, tout) = if i % 2 == 0 { (TA, TB) } else { (TB, TA) };
        let (_, rin, rout, _) = d.reserves(tin, tout);
        let quote = u(&d.ok(
            ALICE,
            R,
            "amounts_out",
            &cat(&[&le(*amt), &path(&[tin, tout])]),
        )[16..]);
        let before = d.bal(tout, BOB);
        let (out, gas) = d.swap(BOB, *amt, quote, &[tin, tout]);
        assert_eq!(out, ref_out(*amt, rin, rout));
        assert_eq!(out, quote);
        assert_eq!(d.bal(tout, BOB) - before, out);
        let (_, nin, nout, _) = d.reserves(tin, tout);
        assert_eq!((nin, nout), (rin + amt, rout - out));
        assert!(nin * nout > k, "k must grow with the fee");
        k = nin * nout;
        assert!(gas < 1_500_000, "swap gas {gas}");
    }
    d.assert_books(TA);
    d.assert_books(TB);
    // slippage: asking for more than the quote reverts with Insufficient (code 6) and
    // leaves balances untouched
    let (a0, b0) = (d.bal(TA, BOB), d.bal(TB, BOB));
    let (_, rin, rout, _) = d.reserves(TA, TB);
    let q = ref_out(5_000, rin, rout);
    let r = d.call(
        BOB,
        R,
        "swap_exact_in",
        &Dex::swap_args(5_000, q + 1, BOB, 1000, &[TA, TB]),
    );
    assert!(matches!(r, Err(VmError::Revert(_))), "{r:?}");
    assert_eq!((d.bal(TA, BOB), d.bal(TB, BOB)), (a0, b0));
    assert_eq!(d.reserves(TA, TB).1, rin);
    // deadline in the past
    d.height = 2000;
    assert_eq!(
        revert_code(d.call(
            BOB,
            R,
            "swap_exact_in",
            &Dex::swap_args(5_000, 0, BOB, 1000, &[TA, TB])
        )),
        7
    );
    d.height = 10;
    // remove half of Bob's shares directly at the factory, pro rata
    let (_, ra, rb, total) = d.reserves(TA, TB);
    let half = s2 / 2;
    let (a1, b1) = (d.bal(TA, BOB), d.bal(TB, BOB));
    let o = d.ok(
        BOB,
        F,
        "remove_liquidity",
        &cat(&[&TA.0, &TB.0, &le(half), &le(1), &le(1), &BOB.0]),
    );
    let (oa, ob) = (u(&o[..16]), u(&o[16..]));
    assert_eq!((oa, ob), (half * ra / total, half * rb / total));
    assert_eq!((d.bal(TA, BOB) - a1, d.bal(TB, BOB) - b1), (oa, ob));
    assert_eq!(
        u(&d.ok(BOB, F, "shares_of", &cat(&[&TA.0, &TB.0, &BOB.0]))),
        s2 - half
    );
    // cannot burn shares you do not have, or more than you have
    assert_eq!(
        revert_code(d.call(
            BOB,
            F,
            "remove_liquidity",
            &cat(&[&TA.0, &TB.0, &le(s2), &le(0), &le(0), &BOB.0])
        )),
        6
    );
    // locked minimum liquidity stays with the zero address
    assert_eq!(
        u(&d.ok(BOB, F, "shares_of", &cat(&[&TA.0, &TB.0, &[0; 32]]))),
        1000
    );
    d.assert_books(TA);
    d.assert_books(TB);
}

#[test]
fn multi_hop_and_guards() {
    let mut d = Dex::new();
    d.add(ALICE, TA, TB, 1_000_000_000, 2_000_000_000);
    d.add(ALICE, TB, TC, 3_000_000_000, 1_000_000_000);
    let (_, rab_a, rab_b, _) = d.reserves(TA, TB);
    let (_, rbc_b, rbc_c, _) = d.reserves(TB, TC);
    let mid = ref_out(50_000_000, rab_a, rab_b);
    let want = ref_out(mid, rbc_b, rbc_c);
    let q = d.ok(
        ALICE,
        R,
        "amounts_out",
        &cat(&[&le(50_000_000), &path(&[TA, TB, TC])]),
    );
    assert_eq!((u(&q[16..32]), u(&q[32..48])), (mid, want));
    let c0 = d.bal(TC, BOB);
    let b0 = d.bal(TB, BOB);
    let (out, _) = d.swap(BOB, 50_000_000, want, &[TA, TB, TC]);
    assert_eq!(out, want);
    assert_eq!(d.bal(TC, BOB) - c0, want);
    assert_eq!(
        d.bal(TB, BOB),
        b0,
        "the intermediate token never leaves the factory"
    );
    for t in [TA, TB, TC] {
        d.assert_books(t);
    }
    // a pair of the same token is refused
    assert!(
        d.call(ALICE, F, "create_pair", &cat(&[&TA.0, &TA.0]))
            .is_err()
    );
    // creating an existing pair (either order) is refused
    assert!(
        d.call(ALICE, F, "create_pair", &cat(&[&TB.0, &TA.0]))
            .is_err()
    );
    // the router cannot be re-initialised
    assert!(d.call(BOB, R, "init", &BOB.0).is_err());
    // path too long / too short
    let six = [TA, TB, TC, TA, TB];
    assert!(
        d.call(
            BOB,
            R,
            "swap_exact_in",
            &Dex::swap_args(1, 0, BOB, 1000, &six)
        )
        .is_err()
    );
    assert!(
        d.call(
            BOB,
            R,
            "swap_exact_in",
            &Dex::swap_args(1, 0, BOB, 1000, &[TA])
        )
        .is_err()
    );
    // a swap with no approval fails as a whole (token transfer_from fails)
    let carol = Address([3; 32]);
    d.ok(ALICE, TA, "transfer", &cat(&[&carol.0, &le(1_000)]));
    assert!(
        d.call(
            carol,
            R,
            "swap_exact_in",
            &Dex::swap_args(1_000, 0, carol, 1000, &[TA, TB])
        )
        .is_err()
    );
    assert_eq!(d.bal(TA, carol), 1_000);
    // nobody can swap tokens they did not pay in: a direct factory swap with no deposit
    assert!(
        d.call(BOB, F, "swap", &cat(&[&TA.0, &TB.0, &le(0), &BOB.0]))
            .is_err()
    );
    // LP shares are transferable
    let s = u(&d.ok(ALICE, F, "shares_of", &cat(&[&TA.0, &TB.0, &ALICE.0])));
    d.ok(
        ALICE,
        F,
        "transfer_shares",
        &cat(&[&TA.0, &TB.0, &BOB.0, &le(10)]),
    );
    assert_eq!(
        u(&d.ok(ALICE, F, "shares_of", &cat(&[&TA.0, &TB.0, &ALICE.0]))),
        s - 10
    );
    assert_eq!(
        u(&d.ok(ALICE, F, "shares_of", &cat(&[&TA.0, &TB.0, &BOB.0]))),
        10
    );
}

/// DX-01: every factory and router entry is non-payable. A non-zero call value reverts with
/// `InvalidArgument` (9), so native BBC can never be locked in the DEX; the same calls with
/// value 0 still work.
#[test]
fn every_entry_rejects_native_call_value() {
    const INVALID_ARGUMENT: u32 = 9;
    let mut d = Dex::new();
    d.add(ALICE, TA, TB, 1_000_000, 1_000_000);
    let ab = cat(&[&TA.0, &TB.0]);
    let sh = d.ok(ALICE, F, "shares_of", &cat(&[&TA.0, &TB.0, &ALICE.0]));
    let calls: Vec<(Address, &str, Vec<u8>)> = vec![
        (F, "create_pair", cat(&[&TA.0, &TC.0])),
        (F, "add_liquidity", cat(&[&TA.0, &TB.0, &ALICE.0])),
        (
            F,
            "remove_liquidity",
            cat(&[&TA.0, &TB.0, &le(10), &le(0), &le(0), &ALICE.0]),
        ),
        (F, "swap", cat(&[&TA.0, &TB.0, &le(0), &ALICE.0])),
        (F, "transfer_shares", cat(&[&TA.0, &TB.0, &BOB.0, &le(1)])),
        (F, "reserves", ab.clone()),
        (F, "shares_of", cat(&[&TA.0, &TB.0, &ALICE.0])),
        (F, "held", TA.0.to_vec()),
        (F, "pair_count", vec![]),
        (F, "pair_at", 0u64.to_le_bytes().to_vec()),
        (R, "init", BOB.0.to_vec()),
        (R, "factory", vec![]),
        (
            R,
            "add_liquidity",
            cat(&[
                &TA.0,
                &TB.0,
                &le(1000),
                &le(1000),
                &le(0),
                &le(0),
                &ALICE.0,
                &1000u64.to_le_bytes(),
            ]),
        ),
        (
            R,
            "swap_exact_in",
            Dex::swap_args(1000, 0, ALICE, 1000, &[TA, TB]),
        ),
        (R, "amounts_out", cat(&[&le(1000), &path(&[TA, TB])])),
    ];
    assert!(!sh.is_empty());
    for (to, entry, args) in calls {
        let before = d.reserves(TA, TB);
        assert_eq!(
            revert_code(d.call_v(ALICE, to, entry, &args, 1)),
            INVALID_ARGUMENT,
            "{entry} must reject value"
        );
        assert_eq!(d.reserves(TA, TB), before, "{entry}: no state change");
    }
    // value 0 is unaffected: the same router swap and view work
    d.swap(BOB, 1000, 0, &[TA, TB]);
    d.ok(ALICE, R, "factory", &[]);
}

/// DX-03: the factory and the router are never valid recipients: tokens or shares sent
/// there would be unbooked (claimable by the next caller) or stuck. Everything reverts with
/// `InvalidArgument` and leaves balances and books untouched.
#[test]
fn factory_and_router_are_refused_as_recipients() {
    const INVALID_ARGUMENT: u32 = 9;
    let mut d = Dex::new();
    d.add(ALICE, TA, TB, 4_000_000, 4_000_000);
    for to in [F, R] {
        let b_before = (d.bal(TA, BOB), d.bal(TB, BOB), d.bal(TB, F), d.bal(TA, F));
        // router swap, single and multi hop
        assert_eq!(
            revert_code(d.call(
                BOB,
                R,
                "swap_exact_in",
                &Dex::swap_args(10_000, 1, to, 1000, &[TA, TB])
            )),
            INVALID_ARGUMENT
        );
        // router add_liquidity credits shares to `to`
        let add = cat(&[
            &TA.0,
            &TB.0,
            &le(1000),
            &le(1000),
            &le(0),
            &le(0),
            &to.0,
            &1000u64.to_le_bytes(),
        ]);
        assert_eq!(
            revert_code(d.call(BOB, R, "add_liquidity", &add)),
            INVALID_ARGUMENT
        );
        assert_eq!(
            b_before,
            (d.bal(TA, BOB), d.bal(TB, BOB), d.bal(TB, F), d.bal(TA, F))
        );
    }
    // factory: remove_liquidity / add_liquidity / transfer_shares to itself
    let before = d.reserves(TA, TB);
    let held_b = u(&d.ok(ALICE, F, "held", &TB.0));
    assert_eq!(
        revert_code(d.call(
            ALICE,
            F,
            "remove_liquidity",
            &cat(&[&TA.0, &TB.0, &le(1000), &le(0), &le(0), &F.0])
        )),
        INVALID_ARGUMENT
    );
    assert_eq!(
        revert_code(d.call(ALICE, F, "add_liquidity", &cat(&[&TA.0, &TB.0, &F.0]))),
        INVALID_ARGUMENT
    );
    assert_eq!(
        revert_code(d.call(
            ALICE,
            F,
            "transfer_shares",
            &cat(&[&TA.0, &TB.0, &F.0, &le(1)])
        )),
        INVALID_ARGUMENT
    );
    assert_eq!(d.reserves(TA, TB), before);
    assert_eq!(u(&d.ok(ALICE, F, "held", &TB.0)), held_b);
    d.assert_books(TA);
    d.assert_books(TB);
    // a normal removal to a user still works
    d.ok(
        ALICE,
        F,
        "remove_liquidity",
        &cat(&[&TA.0, &TB.0, &le(1000), &le(1), &le(1), &BOB.0]),
    );
    d.assert_books(TA);
}
