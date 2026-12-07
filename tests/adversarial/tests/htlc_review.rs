//! Review of the HTLC atomic-swap contract (htlc-swaps @ ff2e983) on the real runtime
//! with the committed fixture: claim/refund boundaries (height and timestamp), lock-time
//! argument checks, hash-algorithm confusion, id derivation and revert hygiene, token-leg
//! allowance isolation, issuer powers after lock, and event payloads a watcher relies on.
//! Defense-in-depth only (no exploit payloads); every test passes on ff2e983.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use bbc_adversarial::*;
use bbc_runtime::native::tokens;
use bbc_runtime::{BlockEnv, ExecFailure, Receipt, TxStatus, apply_tx, modules};
use bbc_state::{MemoryState, StateView};
use bbc_types::{Action, Address, Amount, SignedTx, TxBody};

const HTLC: &[u8] = include_bytes!("../../../crates/bbc-vm/tests/fixtures/htlc.wasm");
const SECRET: [u8; 32] = [0; 32];
/// SHA3-256(0^32) (Python `hashlib.sha3_256`).
const SHA3_ZERO: [u8; 32] = [
    158, 98, 145, 151, 12, 180, 77, 217, 64, 8, 199, 155, 202, 249, 216, 111, 24, 180, 180, 155,
    165, 178, 160, 71, 129, 219, 113, 153, 237, 59, 158, 78,
];
/// Keccak-256(0^32) = EVM `keccak256(abi.encode(uint256(0)))`, the well-known
/// `0x290decd9…e563` mapping-slot constant.
const KECCAK_ZERO: [u8; 32] = [
    0x29, 0x0d, 0xec, 0xd9, 0x54, 0x8b, 0x62, 0xa8, 0xd6, 0x03, 0x45, 0xa9, 0x88, 0x38, 0x6f, 0xc8,
    0x4b, 0xa6, 0xbc, 0x95, 0x48, 0x40, 0x08, 0xf6, 0x36, 0x2f, 0x93, 0x16, 0x0e, 0xf3, 0xe5, 0x63,
];
const MAX_LOCK_BLOCKS: u64 = 172_800;
const MAX_LOCK_SECS: u64 = 5_184_000;
const E_UNAUTH: u32 = 3;
const E_NOTFOUND: u32 = 4;
const E_STATE: u32 = 7;
const E_ARG: u32 = 9;

fn tx(s: &MemoryState, u: &User, action: Action) -> SignedTx {
    let a = s.account(&u.addr);
    let b = TxBody {
        gas_limit: 20_000_000,
        valid_until: u64::MAX,
        ..body(u.addr, a.nonce, action)
    };
    sign(u, &b, a.auth_key.is_none())
}

fn run(s: &mut MemoryState, e: &BlockEnv, u: &User, action: Action) -> Receipt {
    let t = tx(s, u, action);
    apply_tx(s, e, &t).expect("includable")
}

fn call(c: Address, value: u128, entry: &str, args: Vec<u8>) -> Action {
    Action::CallContract {
        contract: c,
        value: Amount(value),
        entry: entry.as_bytes().to_vec(),
        args,
    }
}

fn at(h: u64, ts: u64) -> BlockEnv {
    BlockEnv {
        timestamp: ts,
        ..env(h)
    }
}

fn revert_code(r: &Receipt) -> u32 {
    match &r.status {
        TxStatus::Failed(ExecFailure::Revert(d)) => u32::from_le_bytes(d[..4].try_into().unwrap()),
        other => panic!("expected revert, got {other:?}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn lock_args(
    recipient: &Address,
    hashlock: [u8; 32],
    alg: u8,
    kind: u8,
    timeout: u64,
    bbc: u128,
    token: [u8; 32],
    tamount: u128,
) -> Vec<u8> {
    let mut v = recipient.0.to_vec();
    v.extend(hashlock);
    v.push(alg);
    v.push(kind);
    v.extend(timeout.to_le_bytes());
    v.extend(bbc.to_le_bytes());
    v.extend(token);
    v.extend(tamount.to_le_bytes());
    v
}

fn bbc_lock(recipient: &Address, alg: u8, kind: u8, timeout: u64, amount: u128) -> Vec<u8> {
    let h = if alg == 1 { KECCAK_ZERO } else { SHA3_ZERO };
    lock_args(recipient, h, alg, kind, timeout, amount, [0; 32], 0)
}

fn locked_id(r: &Receipt) -> Vec<u8> {
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    let ev = r
        .events
        .iter()
        .find(|e| e.topic.0[..10] == *b"HtlcLocked")
        .expect("HtlcLocked");
    ev.data[..32].to_vec()
}

fn claim_args(id: &[u8], pre: &[u8; 32]) -> Vec<u8> {
    [id, &pre[..]].concat()
}

struct Fx {
    a: User,
    b: User,
    e: User,
    s: MemoryState,
    c: Address,
}

fn fx() -> Fx {
    let (a, b, e) = (user(1), user(2), user(3));
    let mut s = funded(&[&a, &b, &e]);
    let r = run(
        &mut s,
        &env(1),
        &a,
        Action::DeployContract {
            code: HTLC.to_vec(),
            init_args: vec![],
            salt: [1; 32],
        },
    );
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    let c = r.contract_address.unwrap();
    Fx { a, b, e, s, c }
}

/// Height timeouts: claim at `timeout - 1` works, claim at `timeout` and refund at
/// `timeout - 1` are refused, refund at `timeout` works; after settlement every further
/// claim/refund is `NotFound` and only the right party is ever accepted.
#[test]
fn height_boundaries_and_settlement_are_exclusive() {
    let mut f = fx();
    let (c, b_addr) = (f.c, f.b.addr);
    let r = run(
        &mut f.s,
        &env(1),
        &f.a,
        call(c, 10, "lock", bbc_lock(&b_addr, 0, 0, 50, 10)),
    );
    let id1 = locked_id(&r);
    let r = run(
        &mut f.s,
        &env(1),
        &f.a,
        call(c, 10, "lock", bbc_lock(&b_addr, 0, 0, 50, 10)),
    );
    let id2 = locked_id(&r);
    assert_ne!(id1, id2);
    // Wrong parties, any time.
    let r = run(
        &mut f.s,
        &env(10),
        &f.e,
        call(c, 0, "claim", claim_args(&id1, &SECRET)),
    );
    assert_eq!(revert_code(&r), E_UNAUTH);
    let r = run(
        &mut f.s,
        &env(10),
        &f.a,
        call(c, 0, "claim", claim_args(&id1, &SECRET)),
    );
    assert_eq!(
        revert_code(&r),
        E_UNAUTH,
        "the sender cannot claim its own lock"
    );
    let r = run(&mut f.s, &env(60), &f.e, call(c, 0, "refund", id1.clone()));
    assert_eq!(revert_code(&r), E_UNAUTH);
    let r = run(&mut f.s, &env(60), &f.b, call(c, 0, "refund", id1.clone()));
    assert_eq!(revert_code(&r), E_UNAUTH, "the recipient cannot refund");
    // Boundary.
    let r = run(&mut f.s, &env(49), &f.a, call(c, 0, "refund", id1.clone()));
    assert_eq!(revert_code(&r), E_STATE);
    let r = run(
        &mut f.s,
        &env(50),
        &f.b,
        call(c, 0, "claim", claim_args(&id1, &SECRET)),
    );
    assert_eq!(revert_code(&r), E_STATE);
    let r = run(
        &mut f.s,
        &env(49),
        &f.b,
        call(c, 0, "claim", claim_args(&id2, &SECRET)),
    );
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    let r = run(&mut f.s, &env(50), &f.a, call(c, 0, "refund", id1.clone()));
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    // Settled: nothing left to take, in any order.
    for (u, entry, args) in [
        (&f.b, "claim", claim_args(&id2, &SECRET)),
        (&f.a, "refund", id2.clone()),
        (&f.b, "claim", claim_args(&id1, &SECRET)),
        (&f.a, "refund", id1.clone()),
    ] {
        let r = run(&mut f.s, &env(49), u, call(c, 0, entry, args.clone()));
        assert_eq!(revert_code(&r), E_NOTFOUND, "{entry}");
        let r = run(&mut f.s, &env(60), u, call(c, 0, entry, args));
        assert_eq!(revert_code(&r), E_NOTFOUND, "{entry}");
    }
    assert_eq!(f.s.account(&c).balance.0, 0);
}

/// Timestamp timeouts use the block timestamp with the same `<` / `>=` split, so a
/// miner's legal skew (+120 s / MTP) only moves the boundary in wall time, never opens a
/// window where both or neither side can act.
#[test]
fn timestamp_boundaries_are_disjoint_and_gapless() {
    let mut f = fx();
    let (c, b_addr) = (f.c, f.b.addr);
    let t0 = 1_000_000u64;
    let lock = |f: &mut Fx| {
        let r = run(
            &mut f.s,
            &at(2, t0),
            &f.a,
            call(c, 7, "lock", bbc_lock(&b_addr, 0, 1, t0 + 600, 7)),
        );
        locked_id(&r)
    };
    let id = lock(&mut f);
    for ts in [t0 + 599, t0] {
        let r = run(&mut f.s, &at(3, ts), &f.a, call(c, 0, "refund", id.clone()));
        assert_eq!(revert_code(&r), E_STATE, "ts {ts}");
    }
    let r = run(
        &mut f.s,
        &at(3, t0 + 600),
        &f.b,
        call(c, 0, "claim", claim_args(&id, &SECRET)),
    );
    assert_eq!(revert_code(&r), E_STATE);
    let r = run(&mut f.s, &at(3, t0 + 600), &f.a, call(c, 0, "refund", id));
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    let id = lock(&mut f);
    let r = run(
        &mut f.s,
        &at(3, t0 + 599),
        &f.b,
        call(c, 0, "claim", claim_args(&id, &SECRET)),
    );
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    // The height of the block is irrelevant for a timestamp lock.
    let id = lock(&mut f);
    let r = run(
        &mut f.s,
        &at(1_000_000, t0 + 1),
        &f.b,
        call(c, 0, "claim", claim_args(&id, &SECRET)),
    );
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
}

/// Lock-time checks: timeout in (now, now + max], known alg/kind, non-zero hashlock,
/// sane recipient, `value == bbc_amount`, token id iff token amount, exact arg length.
/// A refused lock moves nothing and leaves no record or event.
#[test]
fn lock_argument_checks() {
    let mut f = fx();
    let (c, b, a) = (f.c, f.b.addr, f.a.addr);
    let h = 100u64;
    let ts = env(h).timestamp;
    let mut tail = bbc_lock(&b, 0, 0, h + 10, 5);
    tail.push(0);
    let short = bbc_lock(&b, 0, 0, h + 10, 5)[..137].to_vec();
    let cases: Vec<(&str, u128, Vec<u8>)> = vec![
        ("timeout = now", 5, bbc_lock(&b, 0, 0, h, 5)),
        ("timeout past", 5, bbc_lock(&b, 0, 0, h - 1, 5)),
        (
            "height > max",
            5,
            bbc_lock(&b, 0, 0, h + MAX_LOCK_BLOCKS + 1, 5),
        ),
        (
            "secs > max",
            5,
            bbc_lock(&b, 0, 1, ts + MAX_LOCK_SECS + 1, 5),
        ),
        ("ts timeout = now", 5, bbc_lock(&b, 0, 1, ts, 5)),
        ("timeout u64::MAX", 5, bbc_lock(&b, 0, 0, u64::MAX, 5)),
        ("alg 2", 5, bbc_lock(&b, 2, 0, h + 10, 5)),
        ("kind 2", 5, bbc_lock(&b, 0, 2, h + 10, 5)),
        (
            "zero hashlock",
            5,
            lock_args(&b, [0; 32], 0, 0, h + 10, 5, [0; 32], 0),
        ),
        (
            "recipient 0",
            5,
            bbc_lock(&Address([0; 32]), 0, 0, h + 10, 5),
        ),
        ("recipient = sender", 5, bbc_lock(&a, 0, 0, h + 10, 5)),
        ("recipient = contract", 5, bbc_lock(&c, 0, 0, h + 10, 5)),
        ("value > amount", 6, bbc_lock(&b, 0, 0, h + 10, 5)),
        ("value < amount", 4, bbc_lock(&b, 0, 0, h + 10, 5)),
        ("nothing locked", 0, bbc_lock(&b, 0, 0, h + 10, 0)),
        (
            "token amount w/o id",
            5,
            lock_args(&b, SHA3_ZERO, 0, 0, h + 10, 5, [0; 32], 1),
        ),
        (
            "token id w/o amount",
            5,
            lock_args(&b, SHA3_ZERO, 0, 0, h + 10, 5, [9; 32], 0),
        ),
        (
            "unknown token",
            0,
            lock_args(&b, SHA3_ZERO, 0, 0, h + 10, 0, [9; 32], 1),
        ),
        ("trailing byte", 5, tail),
        ("short args", 5, short),
    ];
    for (name, value, args) in cases {
        let bal_a = f.s.account(&a).balance.0;
        let r = run(&mut f.s, &env(h), &f.a, call(c, value, "lock", args));
        assert!(matches!(r.status, TxStatus::Failed(_)), "{name}: {r:?}");
        assert!(r.events.is_empty(), "{name}: events survived a revert");
        assert_eq!(f.s.account(&c).balance.0, 0, "{name}");
        assert_eq!(
            f.s.account(&a).balance.0,
            bal_a - r.base_fee - r.tip,
            "{name}: more than fees left the sender"
        );
    }
    // Upper bounds are inclusive.
    let r = run(
        &mut f.s,
        &env(h),
        &f.a,
        call(c, 5, "lock", bbc_lock(&b, 0, 0, h + MAX_LOCK_BLOCKS, 5)),
    );
    locked_id(&r);
    let r = run(
        &mut f.s,
        &env(h),
        &f.a,
        call(c, 5, "lock", bbc_lock(&b, 0, 1, ts + MAX_LOCK_SECS, 5)),
    );
    locked_id(&r);
}

/// Each leg checks the algorithm stored in its own record: a Keccak lock claims with the
/// Keccak preimage, and a SHA3 lock carrying a Keccak digest cannot be claimed with that
/// preimage (so a responder must check `hash_alg` in `get(id)`, as the doc says).
#[test]
fn hash_algorithm_is_bound_per_record() {
    let mut f = fx();
    let (c, b) = (f.c, f.b.addr);
    let r = run(
        &mut f.s,
        &env(2),
        &f.a,
        call(c, 3, "lock", bbc_lock(&b, 1, 0, 40, 3)),
    );
    let k = locked_id(&r);
    let r = run(
        &mut f.s,
        &env(2),
        &f.a,
        call(
            c,
            3,
            "lock",
            lock_args(&b, KECCAK_ZERO, 0, 0, 40, 3, [0; 32], 0),
        ),
    );
    let confused = locked_id(&r);
    let r = run(
        &mut f.s,
        &env(3),
        &f.b,
        call(c, 0, "claim", claim_args(&confused, &SECRET)),
    );
    assert_eq!(revert_code(&r), E_ARG);
    let r = run(
        &mut f.s,
        &env(3),
        &f.b,
        call(c, 0, "claim", claim_args(&k, &SECRET)),
    );
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    // Preimage is fixed at 32 bytes: a 31- or 33-byte claim is refused outright.
    let r = run(
        &mut f.s,
        &env(2),
        &f.a,
        call(c, 3, "lock", bbc_lock(&b, 0, 0, 40, 3)),
    );
    let s = locked_id(&r);
    for pre in [vec![0u8; 31], vec![0u8; 33]] {
        let r = run(
            &mut f.s,
            &env(3),
            &f.b,
            call(c, 0, "claim", [&s[..], &pre[..]].concat()),
        );
        assert!(matches!(r.status, TxStatus::Failed(_)), "{r:?}");
    }
}

/// Ids depend only on (contract, sender, sender's nonce): a reverted lock does not
/// consume a nonce, and another sender's activity never changes the id sequence.
#[test]
fn ids_are_per_sender_and_reverts_do_not_consume_nonces() {
    let ids = |noise: bool| {
        let mut f = fx();
        let (c, b) = (f.c, f.b.addr);
        if noise {
            let r = run(
                &mut f.s,
                &env(2),
                &f.a,
                call(c, 6, "lock", bbc_lock(&b, 0, 0, 40, 5)),
            );
            assert!(matches!(r.status, TxStatus::Failed(_)));
            let r = run(
                &mut f.s,
                &env(2),
                &f.e,
                call(c, 5, "lock", bbc_lock(&b, 0, 0, 40, 5)),
            );
            locked_id(&r);
        }
        let mut out = Vec::new();
        for _ in 0..2 {
            let r = run(
                &mut f.s,
                &env(2),
                &f.a,
                call(c, 5, "lock", bbc_lock(&b, 0, 0, 40, 5)),
            );
            out.push(locked_id(&r));
        }
        out
    };
    let (clean, noisy) = (ids(false), ids(true));
    assert_eq!(clean, noisy);
    assert_ne!(clean[0], clean[1]);
}

fn create_token(s: &mut MemoryState, u: &User, salt: u8, flags: u8) -> [u8; 32] {
    let mut v = vec![salt; 32];
    v.push(0);
    v.extend(1_000u128.to_le_bytes());
    v.extend(1_000u128.to_le_bytes());
    v.push(flags);
    v.extend(0u64.to_le_bytes());
    v.extend(0u128.to_le_bytes());
    v.extend([3, b'B', b'o', b't']);
    v.extend([3, b'B', b'O', b'T']);
    let r = run(
        s,
        &env(2),
        u,
        Action::Native {
            module: modules::TOKENS,
            method: tokens::methods::CREATE,
            args: v,
        },
    );
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    tokens::token_id(&u.addr, &[salt; 32])
}

fn approve(s: &mut MemoryState, u: &User, t: &[u8; 32], spender: &Address, amount: u128) {
    let mut ap = t.to_vec();
    ap.extend(spender.0);
    ap.extend(amount.to_le_bytes());
    ap.extend(10_000u64.to_le_bytes());
    let r = run(
        s,
        &env(2),
        u,
        Action::Native {
            module: modules::TOKENS,
            method: tokens::methods::APPROVE,
            args: ap,
        },
    );
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
}

/// Token leg: a third party cannot lock (pull) another account's approval, the approval
/// is consumed exactly, and the issuer of a non-freezable token cannot freeze the escrow
/// or the claimer after the lock.
#[test]
fn token_leg_allowance_is_isolated_and_issuer_cannot_freeze() {
    let mut f = fx();
    let (c, b, a) = (f.c, f.b.addr, f.a.addr);
    let t = create_token(&mut f.s, &f.a, 4, 0);
    // Give E a balance too, but no approval.
    let mut tr = t.to_vec();
    tr.extend(f.e.addr.0);
    tr.extend(100u128.to_le_bytes());
    let r = run(
        &mut f.s,
        &env(2),
        &f.a,
        Action::Native {
            module: modules::TOKENS,
            method: tokens::methods::TRANSFER,
            args: tr,
        },
    );
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    approve(&mut f.s, &f.a, &t, &c, 300);
    let tl = |amt: u128| lock_args(&b, SHA3_ZERO, 0, 0, 40, 0, t, amt);
    // E tries to use A's approval: the contract pulls from E (its caller) and fails.
    let r = run(&mut f.s, &env(2), &f.e, call(c, 0, "lock", tl(50)));
    assert!(matches!(r.status, TxStatus::Failed(_)), "{r:?}");
    assert_eq!(tokens::balance(&f.s, &t, &a).unwrap(), 900);
    assert_eq!(tokens::balance(&f.s, &t, &f.e.addr).unwrap(), 100);
    // A locks 200 then 100 (exactly the approval), a further 1 fails.
    let id = locked_id(&run(&mut f.s, &env(2), &f.a, call(c, 0, "lock", tl(200))));
    locked_id(&run(&mut f.s, &env(2), &f.a, call(c, 0, "lock", tl(100))));
    let r = run(&mut f.s, &env(2), &f.a, call(c, 0, "lock", tl(1)));
    assert!(matches!(r.status, TxStatus::Failed(_)), "{r:?}");
    assert_eq!(tokens::balance(&f.s, &t, &c).unwrap(), 300);
    // Issuer powers after lock: SET_FROZEN on a non-freezable token is refused.
    for who in [c, b] {
        let mut fz = t.to_vec();
        fz.extend(who.0);
        fz.push(1);
        let r = run(
            &mut f.s,
            &env(3),
            &f.a,
            Action::Native {
                module: modules::TOKENS,
                method: tokens::methods::SET_FROZEN,
                args: fz,
            },
        );
        assert!(matches!(r.status, TxStatus::Failed(_)), "{r:?}");
    }
    let r = run(
        &mut f.s,
        &env(3),
        &f.b,
        call(c, 0, "claim", claim_args(&id, &SECRET)),
    );
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    assert_eq!(tokens::balance(&f.s, &t, &b).unwrap(), 200);
    assert_eq!(tokens::balance(&f.s, &t, &c).unwrap(), 100);
}

/// Watcher view: `HtlcLocked` carries id ‖ full 170-byte record (so a responder needs
/// no extra read), `HtlcClaimed` id ‖ recipient ‖ preimage, `HtlcRefunded` id ‖ sender;
/// each settlement emits exactly one event from the HTLC address.
#[test]
fn event_payloads_are_complete_for_a_watcher() {
    let mut f = fx();
    let (c, b, a) = (f.c, f.b.addr, f.a.addr);
    let args = bbc_lock(&b, 1, 0, 40, 11);
    let r = run(&mut f.s, &env(2), &f.a, call(c, 11, "lock", args.clone()));
    let id = locked_id(&r);
    let ev: Vec<_> = r.events.iter().filter(|e| e.contract == c).collect();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].data, [&id[..], &a.0[..], &args[..]].concat());
    let r = run(
        &mut f.s,
        &env(3),
        &f.b,
        call(c, 0, "claim", claim_args(&id, &SECRET)),
    );
    let ev: Vec<_> = r.events.iter().filter(|e| e.contract == c).collect();
    assert_eq!(ev.len(), 1);
    assert_eq!(&ev[0].topic.0[..11], b"HtlcClaimed");
    assert_eq!(ev[0].data, [&id[..], &b.0[..], &SECRET[..]].concat());
    let r = run(&mut f.s, &env(2), &f.a, call(c, 11, "lock", args));
    let id = locked_id(&r);
    let r = run(&mut f.s, &env(40), &f.a, call(c, 0, "refund", id.clone()));
    let ev: Vec<_> = r.events.iter().filter(|e| e.contract == c).collect();
    assert_eq!(ev.len(), 1);
    assert_eq!(&ev[0].topic.0[..12], b"HtlcRefunded");
    assert_eq!(ev[0].data, [&id[..], &a.0[..]].concat());
}
