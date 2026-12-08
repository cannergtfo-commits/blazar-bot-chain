#![no_main]
//! Example DEX entry points (factory + router fixtures, review-0646f31.md) driven by fuzzed
//! operation sequences on the real VM and journaled in-memory host. After every call:
//! * the VM never reports a host fault and never panics;
//! * a failed call leaves all contract storage and native balances byte-identical;
//! * per token, the factory's balance >= its books, and books == sum of that token's
//!   reserves over all pools (the singleton's cross-pool isolation);
//! * per pool, sum of all share balances == total, and once seeded the 1000 locked shares
//!   stay with the zero address and both reserves stay > 0;
//! * a swap never decreases the pool's x*y, and an add/remove never changes the price
//!   in the depositor's favour (sqrt(k) per share never decreases: rounding favours LPs);
//! * factory storage only ever holds the five documented key kinds, pairs sorted.

use arbitrary::Arbitrary;
use bbc_types::{Address, Amount};
use bbc_vm::memory_host::MemoryHost;
use bbc_vm::{CallContext, CallRequest, GasMeter, HostApi, Vm, VmError, VmLimits, WasmiVm};
use libfuzzer_sys::fuzz_target;
use num_bigint::BigUint;
use std::collections::BTreeMap;
use std::sync::OnceLock;

const TOKEN: &[u8] = include_bytes!("../../crates/bbc-vm/tests/fixtures/token.wasm");
const FACTORY: &[u8] = include_bytes!("../../crates/bbc-vm/tests/fixtures/dex_factory.wasm");
const ROUTER: &[u8] = include_bytes!("../../crates/bbc-vm/tests/fixtures/dex_router.wasm");
const TOKENS: [Address; 3] = [
    Address([0xA0; 32]),
    Address([0xB0; 32]),
    Address([0x0C; 32]),
];
const F: Address = Address([0xF0; 32]);
const R: Address = Address([0xE0; 32]);
const USERS: [Address; 3] = [Address([1; 32]), Address([2; 32]), Address([3; 32])];
const ZERO: Address = Address([0; 32]);
const SUPPLY: u128 = 1u128 << 100;

#[derive(Arbitrary, Debug)]
enum Op {
    Add {
        who: u8,
        a: u8,
        b: u8,
        x: u64,
        y: u64,
        sx: u8,
        sy: u8,
        min_a: u64,
        min_b: u64,
    },
    Swap {
        who: u8,
        n: u8,
        p: [u8; 4],
        amt: u64,
        sh: u8,
        min: u64,
        to_factory: bool,
    },
    Remove {
        who: u8,
        a: u8,
        b: u8,
        num: u8,
        min_a: u64,
        min_b: u64,
    },
    Donate {
        who: u8,
        t: u8,
        amt: u64,
    },
    DirectAdd {
        who: u8,
        a: u8,
        b: u8,
    },
    DirectSwap {
        who: u8,
        a: u8,
        b: u8,
        min: u64,
    },
    Shares {
        who: u8,
        a: u8,
        b: u8,
        to: u8,
        num: u8,
    },
    Create {
        a: u8,
        b: u8,
    },
    Raw {
        who: u8,
        router: bool,
        entry: u8,
        args: Vec<u8>,
    },
}

fn vm() -> &'static WasmiVm {
    static V: OnceLock<WasmiVm> = OnceLock::new();
    V.get_or_init(|| WasmiVm::new(VmLimits::default()).expect("vm"))
}

fn le(v: u128) -> [u8; 16] {
    v.to_le_bytes()
}
fn u(b: &[u8]) -> u128 {
    u128::from_le_bytes(b[..16].try_into().unwrap())
}
fn tok(i: u8) -> Address {
    TOKENS[usize::from(i) % 3]
}
fn usr(i: u8) -> Address {
    USERS[usize::from(i) % 3]
}
fn scaled(v: u64, s: u8) -> u128 {
    u128::from(v) << (u32::from(s) % 40)
}

fn call(
    h: &mut MemoryHost,
    who: Address,
    to: Address,
    entry: &str,
    args: &[u8],
) -> Result<Vec<u8>, VmError> {
    let code = h.contracts.get(&to).cloned().unwrap();
    let ctx = CallContext {
        caller: who,
        contract: to,
        value: Amount(0),
        height: 10,
        timestamp: 10,
        depth: 0,
    };
    let mut gas = GasMeter::new(30_000_000);
    let cp = h.checkpoint();
    let r = vm().call(
        &CallRequest {
            code: &code,
            entry,
            args,
        },
        &ctx,
        h,
        &mut gas,
        &VmLimits::default(),
    );
    match r {
        Ok(o) => {
            h.commit(cp);
            Ok(o.output)
        }
        Err(e) => {
            h.rollback(cp);
            assert!(
                !matches!(e, VmError::Host | VmError::NotImplemented),
                "host fault {e:?}"
            );
            Err(e)
        }
    }
}
/// `shares_of` for a possibly invalid pair (identical tokens, no pool): 0 on revert.
fn shares_or_zero(h: &mut MemoryHost, to: Address, entry: &str, args: &[u8]) -> Vec<u8> {
    call(h, USERS[0], to, entry, args).unwrap_or_else(|_| vec![0; 16])
}
fn view(h: &mut MemoryHost, to: Address, entry: &str, args: &[u8]) -> Vec<u8> {
    call(h, USERS[0], to, entry, args).unwrap_or_else(|e| panic!("view {entry}: {e:?}"))
}

type Pools = BTreeMap<[u8; 32], (u128, u128, u128)>;

/// Factory books read straight from its storage: pools by id `(r0, r1, total)`, per-token
/// `held`, per-pool share sums, and the zero address's (locked) shares.
fn books(
    h: &MemoryHost,
) -> (
    Pools,
    BTreeMap<[u8; 32], u128>,
    BTreeMap<[u8; 32], u128>,
    BTreeMap<[u8; 32], u128>,
) {
    let (mut pools, mut held, mut sums, mut locked) = (
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    let mut tokens_of = BTreeMap::new();
    for ((a, k), v) in &h.storage {
        if *a != F || k.is_empty() {
            continue;
        }
        match (k[0], k.len()) {
            (b'P', 33) => {
                let id: [u8; 32] = k[1..33].try_into().unwrap();
                assert_eq!(v.len(), 112);
                let t0: [u8; 32] = v[0..32].try_into().unwrap();
                let t1: [u8; 32] = v[32..64].try_into().unwrap();
                assert!(t0 < t1, "pair tokens not sorted");
                pools.insert(id, (u(&v[64..80]), u(&v[80..96]), u(&v[96..112])));
                tokens_of.insert(id, (t0, t1));
            }
            (b'H', 33) => {
                held.insert(k[1..33].try_into().unwrap(), u(v));
            }
            (b'L', 65) => {
                let id: [u8; 32] = k[1..33].try_into().unwrap();
                let who: [u8; 32] = k[33..65].try_into().unwrap();
                *sums.entry(id).or_insert(0u128) += u(v);
                if who == ZERO.0 {
                    locked.insert(id, u(v));
                }
            }
            (b'N', 1) | (b'I', 9) => {}
            other => panic!("unexpected factory key {other:?}"),
        }
    }
    // per-token: books == sum of that token's reserves over all pools
    let mut want: BTreeMap<[u8; 32], u128> = BTreeMap::new();
    for (id, (r0, r1, _)) in &pools {
        let (t0, t1) = tokens_of[id];
        *want.entry(t0).or_insert(0) += r0;
        *want.entry(t1).or_insert(0) += r1;
    }
    for (t, w) in &want {
        assert_eq!(
            held.get(t).copied().unwrap_or(0),
            *w,
            "books != sum of reserves"
        );
    }
    for (t, hv) in &held {
        assert_eq!(
            want.get(t).copied().unwrap_or(0),
            *hv,
            "books for a token in no pool"
        );
    }
    (pools, held, sums, locked)
}

type State = (
    BTreeMap<(Address, Vec<u8>), Vec<u8>>,
    BTreeMap<Address, u128>,
);
fn state(h: &MemoryHost) -> State {
    (h.storage.clone(), h.balances.clone())
}

fn check(h: &mut MemoryHost, prev: &Pools, kind: u8) -> Pools {
    let (pools, held, sums, locked) = books(h);
    for t in TOKENS {
        let bal = u(&view(h, t, "balance_of", &F.0));
        let hv = held.get(&t.0).copied().unwrap_or(0);
        assert!(bal >= hv, "factory balance {bal} < books {hv}");
    }
    for (id, (r0, r1, total)) in &pools {
        assert_eq!(
            sums.get(id).copied().unwrap_or(0),
            *total,
            "shares != total"
        );
        if *total > 0 {
            assert!(
                locked.get(id).copied().unwrap_or(0) >= 1000,
                "locked shares moved"
            );
            assert!(*r0 > 0 && *r1 > 0, "pool emptied");
        } else {
            assert!(*r0 == 0 && *r1 == 0, "reserves without shares");
        }
        if let Some((q0, q1, qt)) = prev.get(id) {
            if *qt == 0 {
                continue;
            }
            let k_new = BigUint::from(*r0) * BigUint::from(*r1);
            let k_old = BigUint::from(*q0) * BigUint::from(*q1);
            if total == qt {
                assert!(k_new >= k_old, "k decreased on a swap (op {kind})");
            } else {
                let lhs = k_new * BigUint::from(*qt) * BigUint::from(*qt);
                let rhs = k_old * BigUint::from(*total) * BigUint::from(*total);
                assert!(lhs >= rhs, "k/share^2 decreased (op {kind})");
            }
        }
    }
    pools
}

fn base() -> &'static MemoryHost {
    static B: OnceLock<MemoryHost> = OnceLock::new();
    B.get_or_init(|| {
        let mut h = MemoryHost::new();
        for t in TOKENS {
            h.deploy(t, TOKEN.to_vec());
        }
        h.deploy(F, FACTORY.to_vec());
        h.deploy(R, ROUTER.to_vec());
        for t in TOKENS {
            call(
                &mut h,
                USERS[0],
                t,
                "init",
                &[le(SUPPLY), le(SUPPLY)].concat(),
            )
            .unwrap();
            for w in &USERS[1..] {
                call(
                    &mut h,
                    USERS[0],
                    t,
                    "transfer",
                    &[&w.0[..], &le(SUPPLY / 3)].concat(),
                )
                .unwrap();
            }
            for w in USERS {
                call(
                    &mut h,
                    w,
                    t,
                    "approve",
                    &[&R.0[..], &le(u128::MAX)].concat(),
                )
                .unwrap();
            }
        }
        call(&mut h, USERS[0], R, "init", &F.0).unwrap();
        h
    })
}

fuzz_target!(|ops: Vec<Op>| {
    let mut h = base().clone();
    let mut prev = books(&h).0;
    for op in ops.into_iter().take(16) {
        let before = state(&h);
        let (kind, r) = match op {
            Op::Add {
                who,
                a,
                b,
                x,
                y,
                sx,
                sy,
                min_a,
                min_b,
            } => {
                let w = usr(who);
                let args = [
                    &tok(a).0[..],
                    &tok(b).0,
                    &le(scaled(x, sx)),
                    &le(scaled(y, sy)),
                    &le(u128::from(min_a)),
                    &le(u128::from(min_b)),
                    &w.0,
                    &100u64.to_le_bytes(),
                ]
                .concat();
                (0, call(&mut h, w, R, "add_liquidity", &args))
            }
            Op::Swap {
                who,
                n,
                p,
                amt,
                sh,
                min,
                to_factory,
            } => {
                let w = usr(who);
                let n = 2 + usize::from(n) % 3;
                let mut args = [
                    &le(scaled(amt, sh))[..],
                    &le(u128::from(min)),
                    &(if to_factory { F } else { w }).0,
                    &100u64.to_le_bytes(),
                    &[n as u8],
                ]
                .concat();
                for i in p.iter().take(n) {
                    args.extend_from_slice(&tok(*i).0);
                }
                (1, call(&mut h, w, R, "swap_exact_in", &args))
            }
            Op::Remove {
                who,
                a,
                b,
                num,
                min_a,
                min_b,
            } => {
                let w = usr(who);
                let have = u(&shares_or_zero(
                    &mut h,
                    F,
                    "shares_of",
                    &[tok(a).0, tok(b).0, w.0].concat(),
                )
                .get(..16)
                .map(<[u8]>::to_vec)
                .unwrap_or(vec![0; 16]));
                let liq = have * u128::from(num) / 255;
                let args = [
                    &tok(a).0[..],
                    &tok(b).0,
                    &le(liq),
                    &le(u128::from(min_a)),
                    &le(u128::from(min_b)),
                    &w.0,
                ]
                .concat();
                (2, call(&mut h, w, F, "remove_liquidity", &args))
            }
            Op::Donate { who, t, amt } => {
                let w = usr(who);
                (
                    3,
                    call(
                        &mut h,
                        w,
                        tok(t),
                        "transfer",
                        &[&F.0[..], &le(u128::from(amt))].concat(),
                    ),
                )
            }
            Op::DirectAdd { who, a, b } => {
                let w = usr(who);
                (
                    4,
                    call(
                        &mut h,
                        w,
                        F,
                        "add_liquidity",
                        &[tok(a).0, tok(b).0, w.0].concat(),
                    ),
                )
            }
            Op::DirectSwap { who, a, b, min } => {
                let w = usr(who);
                (
                    5,
                    call(
                        &mut h,
                        w,
                        F,
                        "swap",
                        &[&tok(a).0[..], &tok(b).0, &le(u128::from(min)), &w.0].concat(),
                    ),
                )
            }
            Op::Shares { who, a, b, to, num } => {
                let w = usr(who);
                let have = u(&shares_or_zero(
                    &mut h,
                    F,
                    "shares_of",
                    &[tok(a).0, tok(b).0, w.0].concat(),
                )
                .get(..16)
                .map(<[u8]>::to_vec)
                .unwrap_or(vec![0; 16]));
                let amt = have * u128::from(num) / 200; // may exceed `have`
                (
                    6,
                    call(
                        &mut h,
                        w,
                        F,
                        "transfer_shares",
                        &[&tok(a).0[..], &tok(b).0, &usr(to).0, &le(amt)].concat(),
                    ),
                )
            }
            Op::Create { a, b } => (
                7,
                call(
                    &mut h,
                    USERS[0],
                    F,
                    "create_pair",
                    &[tok(a).0, tok(b).0].concat(),
                ),
            ),
            Op::Raw {
                who,
                router,
                entry,
                args,
            } => {
                let fe = [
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
                ];
                let re = [
                    "init",
                    "factory",
                    "add_liquidity",
                    "swap_exact_in",
                    "amounts_out",
                ];
                let (to, e) = if router {
                    (R, re[usize::from(entry) % re.len()])
                } else {
                    (F, fe[usize::from(entry) % fe.len()])
                };
                (8, call(&mut h, usr(who), to, e, &args))
            }
        };
        if r.is_err() {
            assert!(state(&h) == before, "failed op {kind} changed state");
        }
        prev = check(&mut h, &prev, kind);
    }
});
