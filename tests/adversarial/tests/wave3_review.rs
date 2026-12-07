//! Security review of wave3-features @ 03e28a6 (events root, 63/64 sub-call gas, native
//! modules 1-4, session keys, live-node MCP). Defense-in-depth checks only, no exploit
//! payloads. `finding_*` tests PASS while the documented gap exists; flip them when fixed.
//! Flipped by the builder after the fixes: W3-B (`session_token_scope_*`), W3-E (re-GRANT
//! after REVOKE), W3-A (`get_logs_*`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss
)]

use bbc_adversarial::*;
use bbc_consensus::miner_pool::native_module_address;
use bbc_crypto::sig::contexts;
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_runtime::native::{NativeError, nfts, tokens};
use bbc_runtime::session::{self, SessionError};
use bbc_runtime::{Event, TxError, TxStatus, apply_tx, modules};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, Hash32, SignedTx, TxBody, Witness};
use std::time::Instant;

const EVE: Address = Address([0xee; 32]);
const BOB: Address = Address([0xb0; 32]);

fn native(module: u32, method: u32, args: Vec<u8>) -> Action {
    Action::Native {
        module,
        method,
        args,
    }
}

fn scope_module(m: u32, f: u32) -> Vec<u8> {
    let mut v = vec![2];
    v.extend(m.to_le_bytes());
    v.extend(f.to_le_bytes());
    v
}

fn scope_recipient(a: &Address) -> Vec<u8> {
    let mut v = vec![3];
    v.extend(a.0);
    v
}

fn scope_token_cap(id: &[u8; 32], cap: u128) -> Vec<u8> {
    let mut v = vec![4];
    v.extend(id);
    v.extend(cap.to_le_bytes());
    v
}

/// The fixture token id ([`fx`] creates it as alice with salt 9).
fn gld() -> [u8; 32] {
    tokens::token_id(&user(1).addr, &[9; 32])
}

fn grant_args(
    salt: u8,
    pk: &[u8],
    expires: u64,
    uses: u32,
    cap: u128,
    scopes: &[Vec<u8>],
) -> Vec<u8> {
    let mut v = vec![salt; 32];
    v.push(1);
    v.extend(u16::try_from(pk.len()).unwrap().to_le_bytes());
    v.extend(pk);
    v.extend(expires.to_le_bytes());
    v.extend(uses.to_le_bytes());
    v.extend(100u64.to_le_bytes()); // period
    v.extend(cap.to_le_bytes());
    v.push(u8::try_from(scopes.len()).unwrap());
    for s in scopes {
        v.extend(s);
    }
    v
}

/// Body with a small storage-deposit cap so the session's worst-case spend is ~gas only.
fn lean(sender: Address, nonce: u64, action: Action) -> TxBody {
    TxBody {
        max_storage_deposit: 10u128.pow(17),
        ..body(sender, nonce, action)
    }
}

fn session_tx(b: TxBody, key: &MlDsa65Keypair) -> SignedTx {
    let signature = key
        .sign_deterministic(b.signing_message(&GENESIS).as_bytes(), contexts::SESSION_TX)
        .unwrap_or_default();
    SignedTx {
        body: b,
        witness: Witness {
            scheme: 1,
            public_key: None,
            signature,
        },
    }
}

fn execute(
    owner: Address,
    nonce: u64,
    key: &MlDsa65Keypair,
    sid: &[u8; 32],
    inner: &Action,
) -> SignedTx {
    let mut p = sid.to_vec();
    p.extend(inner.to_canonical_bytes());
    session_tx(
        lean(
            owner,
            nonce,
            native(modules::AUTH, session::methods::EXECUTE, p),
        ),
        key,
    )
}

fn create_token_args(salt: u8, supply: u128) -> Vec<u8> {
    let mut v = vec![salt; 32];
    v.push(0); // decimals
    v.extend(supply.to_le_bytes()); // max
    v.extend(supply.to_le_bytes()); // initial
    v.push(0); // flags
    v.extend(0u64.to_le_bytes());
    v.extend(0u128.to_le_bytes());
    v.push(4);
    v.extend(b"Gold");
    v.push(3);
    v.extend(b"GLD");
    v
}

fn token_transfer(id: &[u8; 32], to: &Address, amount: u128) -> Action {
    let mut v = id.to_vec();
    v.extend(to.0);
    v.extend(amount.to_le_bytes());
    native(modules::TOKENS, tokens::methods::TRANSFER, v)
}

fn token_balance(s: &MemoryState, owner: &Address, id: &[u8; 32]) -> u128 {
    let mut k = vec![b'B'];
    k.extend(owner.0);
    k.extend(id);
    s.storage(&native_module_address(modules::TOKENS), &k)
        .map(|b| u128::from_le_bytes(b[..16].try_into().unwrap()))
        .unwrap_or(0)
}

fn ok(s: &mut MemoryState, h: u64, t: &SignedTx) -> bbc_runtime::Receipt {
    let r = apply_tx(s, &env(h), t).expect("included");
    assert_eq!(r.status, TxStatus::Success, "{r:?}");
    r
}

fn rejected(s: &mut MemoryState, h: u64, t: &SignedTx) -> TxError {
    let root = s.state_root();
    let e = apply_tx(s, &env(h), t).expect_err("must be invalid (not includable)");
    assert_eq!(
        s.state_root(),
        root,
        "an invalid tx changed state (fee/griefing)"
    );
    e
}

/// Alice holds 1e9 GLD and grants a session key with `scopes`.
struct Fx {
    a: User,
    key: MlDsa65Keypair,
    s: MemoryState,
    sid: [u8; 32],
    tok: [u8; 32],
}

fn fx(expires: u64, uses: u32, cap: u128, scopes: &[Vec<u8>]) -> Fx {
    let a = user(1);
    let key = MlDsa65Keypair::from_seed(&[0x5f; 32]);
    let mut s = funded(&[&a, &user(2)]);
    ok(
        &mut s,
        1,
        &sign(
            &a,
            &body(
                a.addr,
                0,
                native(
                    modules::TOKENS,
                    tokens::methods::CREATE,
                    create_token_args(9, 1_000_000_000),
                ),
            ),
            true,
        ),
    );
    let tok = tokens::token_id(&a.addr, &[9; 32]);
    assert_eq!(token_balance(&s, &a.addr, &tok), 1_000_000_000);
    let g = native(
        modules::AUTH,
        session::methods::GRANT,
        grant_args(1, &key.public_key(), expires, uses, cap, scopes),
    );
    ok(&mut s, 1, &sign(&a, &body(a.addr, 1, g), false));
    let sid = session::session_id(&a.addr, &[1; 32]);
    Fx {
        a,
        key,
        s,
        sid,
        tok,
    }
}

/// One EXECUTE's worst-case BBC spend for a [`lean`] body.
fn lean_spend() -> u128 {
    let b = lean(Address([0; 32]), 0, transfer(BOB, 0));
    u128::from(b.gas_limit) * b.max_fee_per_gas + b.max_storage_deposit
}

/// W3-B fixed: a token method in scope is not enough. Every counterparty (`to`, `spender`,
/// `taker`) must be an allowed `Recipient`, and the token amount is capped per period by a
/// `TokenCap` scope (none = the token is untouchable).
#[test]
fn session_token_scope_needs_recipient_and_token_cap() {
    let transfer_scope = scope_module(modules::TOKENS, tokens::methods::TRANSFER);
    // Module scope only: the whole-balance drain to EVE is now invalid.
    let mut f = fx(500, 10, lean_spend() * 10, &[transfer_scope.clone()]);
    let all = token_balance(&f.s, &f.a.addr, &f.tok);
    let t = execute(
        f.a.addr,
        2,
        &f.key,
        &f.sid,
        &token_transfer(&f.tok, &EVE, all),
    );
    assert_eq!(
        rejected(&mut f.s, 2, &t),
        TxError::Session(SessionError::OutOfScope)
    );
    // Recipient but no TokenCap: still untouchable.
    let mut f = fx(
        500,
        10,
        lean_spend() * 10,
        &[transfer_scope.clone(), scope_recipient(&BOB)],
    );
    let t = execute(
        f.a.addr,
        2,
        &f.key,
        &f.sid,
        &token_transfer(&f.tok, &BOB, 1),
    );
    assert_eq!(
        rejected(&mut f.s, 2, &t),
        TxError::Session(SessionError::OutOfScope)
    );
    // Recipient + TokenCap(100 per period): 100 to BOB works, the 101st unit does not,
    // EVE never; an approval to EVE needs its own scope and recipient.
    let mut f = fx(
        500,
        10,
        lean_spend() * 10,
        &[
            transfer_scope,
            scope_module(modules::TOKENS, tokens::methods::APPROVE),
            scope_recipient(&BOB),
            scope_token_cap(&gld(), 100),
        ],
    );
    ok(
        &mut f.s,
        2,
        &execute(
            f.a.addr,
            2,
            &f.key,
            &f.sid,
            &token_transfer(&f.tok, &BOB, 60),
        ),
    );
    ok(
        &mut f.s,
        2,
        &execute(
            f.a.addr,
            3,
            &f.key,
            &f.sid,
            &token_transfer(&f.tok, &BOB, 40),
        ),
    );
    assert_eq!(token_balance(&f.s, &BOB, &f.tok), 100);
    let t = execute(
        f.a.addr,
        4,
        &f.key,
        &f.sid,
        &token_transfer(&f.tok, &BOB, 1),
    );
    assert_eq!(
        rejected(&mut f.s, 2, &t),
        TxError::Session(SessionError::CapExceeded)
    );
    let t = execute(
        f.a.addr,
        4,
        &f.key,
        &f.sid,
        &token_transfer(&f.tok, &EVE, 1),
    );
    assert_eq!(
        rejected(&mut f.s, 2, &t),
        TxError::Session(SessionError::OutOfScope)
    );
    let approve = |spender: &Address, amount: u128| {
        let mut v = f.tok.to_vec();
        v.extend(spender.0);
        v.extend(amount.to_le_bytes());
        v.extend(400u64.to_le_bytes());
        native(modules::TOKENS, tokens::methods::APPROVE, v)
    };
    let t = execute(f.a.addr, 4, &f.key, &f.sid, &approve(&EVE, 1));
    assert_eq!(
        rejected(&mut f.s, 2, &t),
        TxError::Session(SessionError::OutOfScope)
    );
    // Approvals count against the same cap (exhausted this period).
    let t = execute(f.a.addr, 4, &f.key, &f.sid, &approve(&BOB, 1));
    assert_eq!(
        rejected(&mut f.s, 2, &t),
        TxError::Session(SessionError::CapExceeded)
    );
    // Next period: the token cap resets.
    ok(
        &mut f.s,
        100,
        &execute(f.a.addr, 4, &f.key, &f.sid, &approve(&BOB, 100)),
    );
    // The same key cannot move BBC to EVE (no Recipient scope).
    let e = rejected(
        &mut f.s,
        100,
        &execute(f.a.addr, 5, &f.key, &f.sid, &transfer(EVE, 1)),
    );
    assert_eq!(e, TxError::Session(SessionError::OutOfScope));
}

/// W3-9: an included EXECUTE whose inner action fails (state-dependent) pays gas and
/// consumes one use and its worst-case spend; nothing else changes.
#[test]
fn session_failed_inner_pays_gas_and_consumes_use_and_spend() {
    let cap = lean_spend() * 3;
    let mut f = fx(
        500,
        5,
        cap,
        &[
            scope_module(modules::TOKENS, tokens::methods::TRANSFER),
            scope_recipient(&BOB),
            scope_token_cap(&gld(), u128::MAX),
        ],
    );
    let bal0 = f.s.account(&f.a.addr).balance.0;
    let too_much = token_transfer(&f.tok, &BOB, 1_000_000_001);
    let r = apply_tx(
        &mut f.s,
        &env(2),
        &execute(f.a.addr, 2, &f.key, &f.sid, &too_much),
    )
    .expect("included");
    assert!(matches!(r.status, TxStatus::Failed(_)), "{r:?}");
    assert!(
        f.s.account(&f.a.addr).balance.0 < bal0,
        "failed tx must pay gas"
    );
    assert_eq!(token_balance(&f.s, &BOB, &f.tok), 0);
    let rec = session::load(&f.s, &f.a.addr, &f.sid).unwrap().unwrap();
    assert_eq!(rec.uses_left, 4);
    assert_eq!(rec.spent, lean_spend());
    // Spend accounting: 3 × worst case fits the cap; the 4th in the same period is invalid.
    ok(
        &mut f.s,
        2,
        &execute(
            f.a.addr,
            3,
            &f.key,
            &f.sid,
            &token_transfer(&f.tok, &BOB, 1),
        ),
    );
    ok(
        &mut f.s,
        2,
        &execute(
            f.a.addr,
            4,
            &f.key,
            &f.sid,
            &token_transfer(&f.tok, &BOB, 1),
        ),
    );
    let e = rejected(
        &mut f.s,
        2,
        &execute(
            f.a.addr,
            5,
            &f.key,
            &f.sid,
            &token_transfer(&f.tok, &BOB, 1),
        ),
    );
    assert_eq!(e, TxError::Session(SessionError::CapExceeded));
    // Next period (period = 100 blocks): the cap resets.
    ok(
        &mut f.s,
        100,
        &execute(
            f.a.addr,
            5,
            &f.key,
            &f.sid,
            &token_transfer(&f.tok, &BOB, 1),
        ),
    );
}

/// Expiry boundary, use count, revocation and out-of-scope: all invalid, no fee, no
/// state change (a miner cannot include them to grief the account).
#[test]
fn session_invalid_cases_are_not_includable() {
    let scopes = [
        scope_recipient(&BOB),
        scope_module(modules::TOKENS, tokens::methods::TRANSFER),
    ];
    let mut f = fx(50, 2, u128::MAX, &scopes);
    // height == expires_at is still valid, > is expired.
    ok(
        &mut f.s,
        50,
        &execute(f.a.addr, 2, &f.key, &f.sid, &transfer(BOB, 1)),
    );
    assert_eq!(
        rejected(
            &mut f.s,
            51,
            &execute(f.a.addr, 3, &f.key, &f.sid, &transfer(BOB, 1))
        ),
        TxError::Session(SessionError::Expired)
    );
    ok(
        &mut f.s,
        10,
        &execute(f.a.addr, 3, &f.key, &f.sid, &transfer(BOB, 1)),
    );
    assert_eq!(
        rejected(
            &mut f.s,
            10,
            &execute(f.a.addr, 4, &f.key, &f.sid, &transfer(BOB, 1))
        ),
        TxError::Session(SessionError::NoUsesLeft)
    );
    // Out of scope: other module methods, the vault, auth itself, rotate, deploy.
    let mut f = fx(500, 10, u128::MAX, &scopes);
    let approve = {
        let mut v = f.tok.to_vec();
        v.extend(EVE.0);
        v.extend(1u128.to_le_bytes());
        v.extend(400u64.to_le_bytes());
        native(modules::TOKENS, tokens::methods::APPROVE, v)
    };
    let revoke_self = native(modules::AUTH, session::methods::REVOKE, f.sid.to_vec());
    let deploy = Action::DeployContract {
        code: vec![0, 97, 115, 109],
        init_args: vec![],
        salt: [0; 32],
    };
    for inner in [approve, revoke_self, deploy, transfer(EVE, 1)] {
        let e = rejected(&mut f.s, 2, &execute(f.a.addr, 2, &f.key, &f.sid, &inner));
        assert!(
            matches!(
                e,
                TxError::Session(SessionError::OutOfScope | SessionError::BadArgs)
            ),
            "{inner:?}: {e:?}"
        );
    }
    // Revocation (by the account key) makes every pending EXECUTE invalid.
    let pending = execute(f.a.addr, 3, &f.key, &f.sid, &transfer(BOB, 1));
    ok(
        &mut f.s,
        2,
        &sign(
            &f.a,
            &body(
                f.a.addr,
                2,
                native(modules::AUTH, session::methods::REVOKE, f.sid.to_vec()),
            ),
            false,
        ),
    );
    assert_eq!(
        rejected(&mut f.s, 2, &pending),
        TxError::Session(SessionError::NotFound)
    );
    // W3-E fixed: a revoked id is tombstoned. A re-GRANT with the same salt (any key,
    // including the revoked one) is included as failed, and pending EXECUTEs stay dead.
    for k in [&f.key, &MlDsa65Keypair::from_seed(&[0x60; 32])] {
        let nonce = f.s.account(&f.a.addr).nonce;
        let g = native(
            modules::AUTH,
            session::methods::GRANT,
            grant_args(1, &k.public_key(), 500, 10, u128::MAX, &scopes),
        );
        let r = apply_tx(
            &mut f.s,
            &env(2),
            &sign(&f.a, &body(f.a.addr, nonce, g), false),
        )
        .expect("included");
        assert!(matches!(r.status, TxStatus::Failed(_)), "{r:?}");
    }
    assert!(session::is_revoked(&f.s, &f.a.addr, &f.sid));
    let nonce = f.s.account(&f.a.addr).nonce;
    let stale = execute(f.a.addr, nonce, &f.key, &f.sid, &transfer(BOB, 1));
    assert_eq!(
        rejected(&mut f.s, 2, &stale),
        TxError::Session(SessionError::NotFound)
    );
}

/// Unknown native method ids (and modules) are rejected identically every time, before
/// any write; the reject is `Native(UnknownMethod)` for modules 1-4.
#[test]
fn unknown_native_methods_reject_deterministically() {
    let a = user(3);
    let mut s = funded(&[&a]);
    for m in [
        modules::TOKENS,
        modules::NFTS,
        modules::CHANNELS,
        modules::AGENTS,
    ] {
        for meth in [0u32, 16, 1000, u32::MAX] {
            let t = sign(&a, &body(a.addr, 0, native(m, meth, vec![0; 40])), true);
            let e1 = rejected(&mut s, 1, &t);
            let e2 = rejected(&mut s, 1, &t);
            assert_eq!(e1, e2);
            assert_eq!(
                e1,
                TxError::Native(NativeError::UnknownMethod),
                "module {m} method {meth}"
            );
        }
    }
    for m in [0u32, 7, 99, u32::MAX] {
        let t = sign(&a, &body(a.addr, 0, native(m, 1, vec![])), true);
        let e1 = rejected(&mut s, 1, &t);
        assert_eq!(e1, rejected(&mut s, 1, &t), "module {m}");
    }
    let t = sign(&a, &body(a.addr, 0, native(modules::AUTH, 9, vec![])), true);
    assert_eq!(
        rejected(&mut s, 1, &t),
        TxError::Session(SessionError::UnknownMethod)
    );
}

/// Module accounts (1, 2, 3, 4, 6) and the zero address are never a party: token
/// transfer/mint target, NFT mint target, swap taker, or channel participant.
#[test]
fn module_accounts_are_never_a_party() {
    let a = user(4);
    let mut s = funded(&[&a]);
    ok(
        &mut s,
        1,
        &sign(
            &a,
            &body(
                a.addr,
                0,
                native(
                    modules::TOKENS,
                    tokens::methods::CREATE,
                    create_token_args(2, 100),
                ),
            ),
            true,
        ),
    );
    let tok = tokens::token_id(&a.addr, &[2; 32]);
    let mut n = 1;
    // Module 5 (vault) has its own reserved address; `native_module_address(5)` is not
    // a protocol account (INFO: a keyless sink like any unknown hash).
    let reserved = [
        (1u32, native_module_address(1)),
        (2, native_module_address(2)),
        (3, native_module_address(3)),
        (4, native_module_address(4)),
        (6, native_module_address(6)),
        (5, bbc_consensus::vault::vault_address()),
        (0, bbc_consensus::miner_pool_address()),
    ];
    for (m, ma) in reserved {
        for target in [ma, Address([0; 32])] {
            let mut mint = target.0.to_vec();
            mint.extend(7u64.to_le_bytes());
            let mut offer = vec![1u8; 32];
            offer.push(3);
            offer.extend(5u128.to_le_bytes());
            offer.push(1);
            offer.extend(tok);
            offer.extend(1u128.to_le_bytes());
            offer.extend(target.0);
            offer.extend(900u64.to_le_bytes());
            let mut open = vec![3u8; 32];
            open.extend([0u8; 32]);
            open.extend(100u64.to_le_bytes());
            open.push(2);
            open.extend(a.addr.0);
            open.extend(1u128.to_le_bytes());
            open.extend(target.0);
            open.extend(1u128.to_le_bytes());
            for act in [
                token_transfer(&tok, &target, 1),
                native(modules::NFTS, nfts::methods::MINT, mint),
                native(modules::NFTS, nfts::methods::OFFER, offer),
                native(
                    modules::CHANNELS,
                    bbc_runtime::native::channels::methods::OPEN,
                    open,
                ),
            ] {
                let t = sign(&a, &body(a.addr, n, act.clone()), false);
                let root = s.state_root();
                match apply_tx(&mut s, &env(1), &t) {
                    Err(_) => assert_eq!(s.state_root(), root),
                    Ok(r) => {
                        // Zero taker on an offer means "anyone"; everything else must fail.
                        let anyone = target == Address([0; 32])
                            && matches!(&act, Action::Native { method, module, .. } if *module == modules::NFTS && *method == nfts::methods::OFFER);
                        assert!(
                            anyone || matches!(r.status, TxStatus::Failed(_)),
                            "module {m} {act:?}: {r:?}"
                        );
                        n += 1;
                    }
                }
                assert_eq!(token_balance(&s, &ma, &tok), 0);
                // The vault (5) and miner pool (0) receive base fees by design.
                assert!(
                    s.account(&ma).balance.0 == 0 || matches!(m, 0 | 5),
                    "module {m} received BBC"
                );
            }
        }
    }
}

/// Native-op gas vs. wall time: each op's full `apply_tx` time per gas unit, against the
/// ~33 ns/gas budget (30M gas per block in ~1 s). Printed for the review; asserts a
/// generous 10× ceiling so a mispriced op is caught without making CI flaky.
#[test]
fn native_op_time_per_gas() {
    let a = user(5);
    let b = user(6);
    let base = funded(&[&a, &b]);
    let mut s = base.clone();
    ok(
        &mut s,
        1,
        &sign(&b, &body(b.addr, 0, transfer(MINER, 1)), true),
    );
    let mut ops: Vec<(&str, Action)> = Vec::new();
    ops.push((
        "tokens.CREATE",
        native(
            modules::TOKENS,
            tokens::methods::CREATE,
            create_token_args(5, 1000),
        ),
    ));
    ok(
        &mut s,
        1,
        &sign(&a, &body(a.addr, 0, ops[0].1.clone()), true),
    );
    let tok = tokens::token_id(&a.addr, &[5; 32]);
    ops.push(("tokens.TRANSFER", token_transfer(&tok, &b.addr, 1)));
    let mut mint = b.addr.0.to_vec();
    mint.extend(1u64.to_le_bytes());
    ops.push((
        "nfts.MINT",
        native(modules::NFTS, nfts::methods::MINT, mint),
    ));
    let mut offer = vec![8u8; 32];
    offer.push(1);
    offer.extend(tok);
    offer.extend(1u128.to_le_bytes());
    offer.push(3);
    offer.extend(1u128.to_le_bytes());
    offer.extend(b.addr.0);
    offer.extend(900u64.to_le_bytes());
    ops.push((
        "nfts.OFFER",
        native(modules::NFTS, nfts::methods::OFFER, offer),
    ));
    let mut worst = 0f64;
    for (name, act) in &ops[1..] {
        let t = sign(&a, &body(a.addr, 1, act.clone()), false);
        let n = 20u32;
        let t0 = Instant::now();
        let mut gas = 0;
        for _ in 0..n {
            let mut p = s.clone();
            let r = apply_tx(&mut p, &env(2), &t).expect(name);
            assert_eq!(r.status, TxStatus::Success, "{name}: {r:?}");
            gas = r.gas_used;
        }
        let ns = t0.elapsed().as_nanos() as f64 / f64::from(n);
        let per = ns / gas as f64;
        eprintln!(
            "{name}: gas {gas}, {ns:.0} ns/tx (incl. state clone + sig verify), {per:.2} ns/gas"
        );
        worst = worst.max(per);
    }
    assert!(
        worst < 330.0,
        "a native op costs > 10x its gas budget: {worst:.1} ns/gas"
    );
}

/// `bbc_getLogs` verification cost per scanned block, for a block filled with maximum-size
/// events (≈ 30M gas / (1500 + 8·4096) ≈ 875 events, 3.5 MiB). Unbounded, a non-matching
/// filter would scan 1000 such blocks (~3.5 GB). W3-A fixed: each call stops after
/// `LOGS_EVENT_BYTES_BUDGET` (64 MiB) or `LOGS_TIME_BUDGET` (100 ms) plus at most one
/// block, outside the chain lock, and returns a resume cursor.
#[test]
fn get_logs_scan_is_bounded_per_call() {
    assert!(bbc_node::rpc::LOGS_EVENT_BYTES_BUDGET <= 64 << 20);
    assert!(bbc_node::rpc::LOGS_TIME_BUDGET <= std::time::Duration::from_millis(100));
    let per_block_events = 30_000_000u64 / (1_500 + 8 * 4096);
    let data_bytes = per_block_events * 4096;
    let range = 1000u64;
    let per_call = range * data_bytes;
    eprintln!(
        "worst events/block {per_block_events}, {} MiB/block, {} MiB per 1000-block call",
        data_bytes >> 20,
        per_call >> 20
    );
    assert!(
        per_call > (1u64 << 30),
        "the unbounded scan would hash > 1 GiB"
    );
    let bounded = bbc_node::rpc::LOGS_EVENT_BYTES_BUDGET as u64 + data_bytes;
    assert!(bounded < (80u64 << 20), "per-call bound {bounded} bytes");
    // Measure decode + events_root for one such block (256 events per tx).
    let ev = Event {
        contract: Address([1; 32]),
        topic: Hash32([2; 32]),
        data: vec![0x5a; 4096],
    };
    let mut per_tx = Vec::new();
    let mut left = per_block_events as usize;
    while left > 0 {
        let k = left.min(256);
        per_tx.push(vec![ev.clone(); k]);
        left -= k;
    }
    let raw = bbc_node::events::encode(&per_tx);
    let n = 5u32;
    let t0 = Instant::now();
    for _ in 0..n {
        let d = bbc_node::events::decode(&raw).unwrap();
        let roots: Vec<_> = d
            .iter()
            .map(|e| bbc_runtime::block::events_root(e))
            .collect();
        assert_eq!(roots.len(), per_tx.len());
    }
    let ms = t0.elapsed().as_secs_f64() * 1000.0 / f64::from(n);
    eprintln!(
        "decode+events_root per worst block: {ms:.2} ms -> {:.2} s per 1000-block call (excl. disk + block read)",
        ms * range as f64 / 1000.0
    );
}
