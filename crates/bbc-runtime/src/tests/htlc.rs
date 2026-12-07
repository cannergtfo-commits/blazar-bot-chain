//! The HTLC example contract (`contracts/examples/htlc`, docs/ATOMIC-SWAPS.md) on the real
//! runtime: value accounting and supply conservation, storage-deposit refunds to the
//! locker, coinbase maturity, and the native-token leg (including the freezable refusal,
//! which pins the contract's reading of the module-1 `INFO` record layout).

use super::*;

const HTLC: &[u8] = include_bytes!("../../../bbc-vm/tests/fixtures/htlc.wasm");
const SECRET: [u8; 32] = [0x5e; 32];
/// FIPS 202 SHA3-256 of `SECRET` (Python `hashlib.sha3_256`, an independent implementation).
const HASHLOCK: [u8; 32] = [
    157, 240, 21, 214, 180, 2, 201, 251, 232, 169, 101, 20, 221, 249, 34, 208, 143, 173, 71, 52,
    29, 18, 91, 155, 5, 78, 5, 144, 0, 74, 203, 221,
];
/// Swap record: key `S‖id` (33 bytes), value 170 bytes.
const RECORD: (usize, usize) = (33, 170);

fn lock_args(
    recipient: &Address,
    timeout: u64,
    bbc: u128,
    token: [u8; 32],
    tamount: u128,
) -> Vec<u8> {
    let mut v = recipient.0.to_vec();
    v.extend(HASHLOCK);
    v.push(0); // SHA3-256
    v.push(0); // height timeout
    v.extend(timeout.to_le_bytes());
    v.extend(bbc.to_le_bytes());
    v.extend(token);
    v.extend(tamount.to_le_bytes());
    v
}

fn claim_args(id: &[u8], pre: &[u8; 32]) -> Vec<u8> {
    [id, &pre[..]].concat()
}

fn revert_code(r: &Receipt) -> u32 {
    match &r.status {
        TxStatus::Failed(ExecFailure::Revert(d)) => u32::from_le_bytes(d[..4].try_into().unwrap()),
        other => panic!("expected revert, got {other:?}"),
    }
}

fn swap_id_of(r: &Receipt) -> Vec<u8> {
    let ev = r
        .events
        .iter()
        .find(|e| e.topic.0[..10] == *b"HtlcLocked")
        .expect("HtlcLocked");
    ev.data[..32].to_vec()
}

fn deploy(s: &mut MemoryState, a: &User) -> Address {
    deploy_with_tip(s, a).0
}

fn deploy_with_tip(s: &mut MemoryState, a: &User) -> (Address, u128) {
    let r = apply_tx(s, &env(), &deploy_tx(a, 0, HTLC.to_vec(), vec![], true)).unwrap();
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    (r.contract_address.unwrap(), r.tip)
}

#[test]
fn htlc_claim_conserves_supply_and_refunds_the_record_deposit_to_the_locker() {
    let (a, b) = (user(1), user(2));
    let mut s = funded(&[&a, &b]);
    let total = s.total_native().unwrap();
    let (c, deploy_tip) = deploy_with_tip(&mut s, &a);
    let base_dep = s.account(&c).storage_deposit.0;
    let a0 = bal(&s, &a.addr);
    let lock = apply_tx(
        &mut s,
        &env(),
        &call_tx(
            &a,
            1,
            c,
            5_000,
            "lock",
            lock_args(&b.addr, 60, 5_000, [0; 32], 0),
        ),
    )
    .unwrap();
    assert_eq!(lock.status, TxStatus::Success, "{lock:?}");
    let id = swap_id_of(&lock);
    let rec_dep = deposit::for_bytes(deposit::slot_bytes(RECORD.0, RECORD.1).unwrap()).unwrap();
    let nonce_dep = deposit::for_bytes(deposit::slot_bytes(33, 8).unwrap()).unwrap();
    assert_eq!(lock.storage_deposit_charged, rec_dep + nonce_dep);
    assert_eq!(
        bal(&s, &a.addr),
        a0 - lock.base_fee - lock.tip - 5_000 - rec_dep - nonce_dep
    );
    assert_eq!(bal(&s, &c), 5_000);
    deposit_invariant(&s, &c, HTLC.len());

    // Wrong preimage, wrong caller: reverted, nothing moves.
    let bad = apply_tx(
        &mut s,
        &env(),
        &call_tx(&b, 0, c, 0, "claim", claim_args(&id, &[1; 32])).with_pk(&b),
    )
    .unwrap();
    assert_eq!(revert_code(&bad), 9);
    let wrong = apply_tx(
        &mut s,
        &env(),
        &call_tx(&a, 2, c, 0, "claim", claim_args(&id, &SECRET)),
    )
    .unwrap();
    assert_eq!(revert_code(&wrong), 3);
    assert_eq!(bal(&s, &c), 5_000);

    let (a1, b1) = (bal(&s, &a.addr), bal(&s, &b.addr));
    let ok = apply_tx(
        &mut s,
        &env(),
        &call_tx(&b, 1, c, 0, "claim", claim_args(&id, &SECRET)),
    )
    .unwrap();
    assert_eq!(ok.status, TxStatus::Success, "{ok:?}");
    // Claim (SHA3 in wasm) stays cheap.
    assert!(ok.gas_used < 1_000_000, "claim gas {}", ok.gas_used);
    assert_eq!(bal(&s, &b.addr), b1 - ok.base_fee - ok.tip + 5_000);
    // The record deposit goes back to its payer (the locker), not to the claimer.
    assert_eq!(
        (ok.storage_deposit_charged, ok.storage_deposit_refunded),
        (0, rec_dep)
    );
    assert_eq!(bal(&s, &a.addr), a1 + rec_dep);
    assert_eq!(bal(&s, &c), 0);
    assert_eq!(s.account(&c).storage_deposit.0, base_dep + nonce_dep);
    deposit_invariant(&s, &c, HTLC.len());
    let ev = ok
        .events
        .iter()
        .find(|e| e.topic.0[..11] == *b"HtlcClaimed")
        .unwrap();
    assert_eq!(ev.data, [&id[..], &b.addr.0[..], &SECRET[..]].concat());

    // Double claim: NotFound, still nothing moves.
    let again = apply_tx(
        &mut s,
        &env(),
        &call_tx(&b, 2, c, 0, "claim", claim_args(&id, &SECRET)),
    )
    .unwrap();
    assert_eq!(revert_code(&again), 4);
    // Supply: only tips left the state (they belong to the coinbase).
    let all_tips: u128 = [deploy_tip, lock.tip, bad.tip, wrong.tip, ok.tip, again.tip]
        .iter()
        .sum();
    assert_eq!(s.total_native().unwrap() + all_tips, total);
}

#[test]
fn htlc_refund_only_from_the_timeout_height() {
    let (a, b) = (user(1), user(2));
    let mut s = funded(&[&a, &b]);
    let c = deploy(&mut s, &a);
    let lock = apply_tx(
        &mut s,
        &env(),
        &call_tx(
            &a,
            1,
            c,
            777,
            "lock",
            lock_args(&b.addr, 20, 777, [0; 32], 0),
        ),
    )
    .unwrap();
    assert_eq!(lock.status, TxStatus::Success, "{lock:?}");
    let id = swap_id_of(&lock);
    let early = apply_tx(
        &mut s,
        &benv(19),
        &call_tx(&a, 2, c, 0, "refund", id.clone()),
    )
    .unwrap();
    assert_eq!(revert_code(&early), 7);
    // From the timeout on the recipient can no longer claim, even with the secret.
    let late = apply_tx(
        &mut s,
        &benv(20),
        &call_tx(&b, 0, c, 0, "claim", claim_args(&id, &SECRET)).with_pk(&b),
    )
    .unwrap();
    assert_eq!(revert_code(&late), 7);
    let a0 = bal(&s, &a.addr);
    let r = apply_tx(&mut s, &benv(20), &call_tx(&a, 3, c, 0, "refund", id)).unwrap();
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    let rec_dep = deposit::for_bytes(deposit::slot_bytes(RECORD.0, RECORD.1).unwrap()).unwrap();
    assert_eq!(bal(&s, &a.addr), a0 - r.base_fee - r.tip + 777 + rec_dep);
    assert_eq!(bal(&s, &c), 0);
}

#[test]
fn htlc_and_coinbase_maturity() {
    let p = params();
    let (a, b, m) = (user(1), user(2), user(3));
    let mut s = genesis(&[&a, &b]);
    let blk = |s: &mut MemoryState, h: u64, txs: &[SignedTx]| {
        let out = apply_block(s, &p, &benv(h), &[], txs).unwrap();
        for r in &out.receipts {
            assert_eq!(r.status, TxStatus::Success, "h={h} {r:?}");
        }
        out
    };
    let out = blk(&mut s, 1, &[deploy_tx(&a, 0, HTLC.to_vec(), vec![], true)]);
    let c = out.receipts[0].contract_address.unwrap();
    let out = blk(
        &mut s,
        2,
        &[call_tx(
            &a,
            1,
            c,
            9_000,
            "lock",
            lock_args(&b.addr, 40, 9_000, [0; 32], 0),
        )],
    );
    let id = swap_id_of(&out.receipts[0]);
    // A miner pays a block reward to the HTLC address: that coinbase is immature there.
    let cb = mine_to(&mut s, &p, 3, c);
    assert_eq!(maturity::locked_at(&s, &c, 4), cb);
    assert_eq!(bal(&s, &c), 9_000 + cb);
    // Claiming the escrow while the contract holds an immature coinbase still works:
    // escrow is always the spendable remainder above the locked amount.
    blk(
        &mut s,
        4,
        &[call_tx(&b, 0, c, 0, "claim", claim_args(&id, &SECRET)).with_pk(&b)],
    );
    assert_eq!(bal(&s, &c), cb);
    assert!(bal(&s, &c) >= maturity::locked_at(&s, &c, 5));
    // A fresh miner whose only funds are an immature coinbase cannot lock them.
    let mcb = mine_to(&mut s, &p, 5, m.addr);
    let spend = call_tx(
        &m,
        0,
        c,
        mcb / 2,
        "lock",
        lock_args(&b.addr, 40, mcb / 2, [0; 32], 0),
    )
    .with_pk(&m);
    let mut probe = s.clone();
    assert!(
        matches!(
            apply_tx(&mut probe, &benv(6), &spend),
            Err(TxError::ImmatureCoinbase { .. })
        ),
        "immature value must not reach the escrow"
    );
    for h in 6..15 {
        mine_to(&mut s, &p, h, MINER);
    }
    // Matured (5 + 10): the same lock is accepted.
    blk(&mut s, 15, &[spend]);
    assert_eq!(bal(&s, &c), cb + mcb / 2);
}

#[test]
fn htlc_native_token_leg_and_freezable_tokens_refused() {
    let (a, b) = (user(1), user(2));
    let mut s = funded(&[&a, &b]);
    let c = deploy(&mut s, &a);
    let create = |salt: u8, flags: u8| {
        let mut v = vec![salt; 32];
        v.push(0);
        v.extend(1_000u128.to_le_bytes());
        v.extend(1_000u128.to_le_bytes());
        v.push(flags);
        v.extend(0u64.to_le_bytes());
        v.extend(0u128.to_le_bytes());
        v.extend([3, b'B', b'o', b't']);
        v.extend([3, b'B', b'O', b'T']);
        v
    };
    let mut n = 1;
    let mut next = || {
        n += 1;
        n - 1
    };
    for (salt, flags) in [(4u8, 0u8), (5, native::tokens::FLAG_FREEZABLE)] {
        let r = apply_tx(
            &mut s,
            &env(),
            &native_tx(&a, next(), modules::TOKENS, 1, create(salt, flags), false),
        )
        .unwrap();
        assert_eq!(r.status, TxStatus::Success, "{r:?}");
    }
    let plain = native::tokens::token_id(&a.addr, &[4; 32]);
    let frz = native::tokens::token_id(&a.addr, &[5; 32]);
    for t in [plain, frz] {
        let mut ap = t.to_vec();
        ap.extend(c.0);
        ap.extend(300u128.to_le_bytes());
        ap.extend(1_000u64.to_le_bytes());
        let r = apply_tx(
            &mut s,
            &env(),
            &native_tx(&a, next(), modules::TOKENS, 5, ap, false),
        )
        .unwrap();
        assert_eq!(r.status, TxStatus::Success, "{r:?}");
    }
    let r = apply_tx(
        &mut s,
        &env(),
        &call_tx(
            &a,
            next(),
            c,
            0,
            "lock",
            lock_args(&b.addr, 60, 0, frz, 300),
        ),
    )
    .unwrap();
    assert_eq!(revert_code(&r), 9, "freezable token refused");
    let r = apply_tx(
        &mut s,
        &env(),
        &call_tx(
            &a,
            next(),
            c,
            0,
            "lock",
            lock_args(&b.addr, 60, 0, plain, 301),
        ),
    )
    .unwrap();
    assert!(
        matches!(r.status, TxStatus::Failed(_)),
        "over the allowance: {r:?}"
    );
    let r = apply_tx(
        &mut s,
        &env(),
        &call_tx(
            &a,
            next(),
            c,
            0,
            "lock",
            lock_args(&b.addr, 60, 0, plain, 300),
        ),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    let id = swap_id_of(&r);
    assert_eq!(native::tokens::balance(&s, &plain, &c).unwrap(), 300);
    assert_eq!(native::tokens::balance(&s, &plain, &a.addr).unwrap(), 700);
    let r = apply_tx(
        &mut s,
        &env(),
        &call_tx(&b, 0, c, 0, "claim", claim_args(&id, &SECRET)).with_pk(&b),
    )
    .unwrap();
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    assert_eq!(native::tokens::balance(&s, &plain, &b.addr).unwrap(), 300);
    assert_eq!(native::tokens::balance(&s, &plain, &c).unwrap(), 0);
}

/// Review HT-a: the fixture's BBC code hash is pinned (docs/ATOMIC-SWAPS.md "Contract
/// identity"). A rebuilt or different wasm changes it, and with it every contract address
/// derived from it, so integrators' pins and the doc must change together.
#[test]
fn htlc_fixture_code_hash_is_pinned() {
    let info = bbc_vm::validate(HTLC, &bbc_vm::VmLimits::default()).unwrap();
    assert_eq!(HTLC.len(), 28_081);
    assert_eq!(
        info.code_hash.to_hex(),
        "6507177f382e1c469c1c6004f23e258621f63736d577801440c8dfd4ca6b1b7e"
    );
}
