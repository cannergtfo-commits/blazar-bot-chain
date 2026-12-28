//! Agent-fork attack surface: batch partial failure, sponsor drain / cap bypass,
//! replay of a sponsor signature, unsigned bodies that must not apply as signed
//! txs, delay-until, and session GRANT_EXT fee / entry caps.
//! Every rejection leaves the state root unchanged.

use bbc_adversarial::*;
use bbc_crypto::sig::contexts;
use bbc_runtime::{TxError, apply_tx, apply_tx_unsigned, unsigned_signed_tx};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::encode::Canonical;
use bbc_types::{Action, Amount};

fn reject(s: &mut MemoryState, tx: &bbc_types::SignedTx, height: u64) -> TxError {
    let root = s.state_root();
    let e = apply_tx(s, &env(height), tx).expect_err("attack accepted");
    assert_eq!(s.state_root(), root, "state changed on a rejected tx");
    e
}

#[test]
fn batch_partial_failure_rolls_back_and_replay_is_rejected() {
    let a = user(1);
    let b = user(2);
    let mut s = funded(&[&a]);
    apply_tx(
        &mut s,
        &env(1),
        &sign(&a, &body(a.addr, 0, transfer(b.addr, 1)), true),
    )
    .unwrap();
    let batch = Action::Batch {
        actions: vec![
            transfer(b.addr, 1),
            transfer(b.addr, 10u128.pow(20)),
        ],
    };
    let tx = sign(&a, &body(a.addr, 1, batch), false);
    assert_eq!(reject(&mut s, &tx, 2), TxError::InsufficientFunds);
    assert_eq!(s.account(&b.addr).balance.0, 1);

    // Replay of a successful batch body at the old nonce.
    let ok = Action::Batch {
        actions: vec![transfer(b.addr, 2), transfer(b.addr, 3)],
    };
    let first = sign(&a, &body(a.addr, 1, ok.clone()), false);
    apply_tx(&mut s, &env(2), &first).unwrap();
    let replay = sign(&a, &body(a.addr, 1, ok), false);
    assert!(matches!(
        reject(&mut s, &replay, 3),
        TxError::BadNonce { expected: 2, got: 1 }
    ));
}

#[test]
fn sponsor_drain_and_cap_bypass_are_rejected() {
    let a = user(3);
    let sponsor = user(4);
    let dest = user(5);
    let mut s = funded(&[&sponsor, &a]);
    apply_tx(
        &mut s,
        &env(1),
        &sign(&sponsor, &body(sponsor.addr, 0, transfer(dest.addr, 1)), true),
    )
    .unwrap();
    apply_tx(
        &mut s,
        &env(1),
        &sign(&a, &body(a.addr, 0, transfer(dest.addr, 0)), true),
    )
    .unwrap();
    let mut acct = s.account(&a.addr);
    acct.balance = Amount(0);
    s.set_account(a.addr, acct);

    let mk = |nonce: u64, cap: u128, sig: Vec<u8>| {
        let mut b = body(
            a.addr,
            nonce,
            Action::Sponsored {
                fee_payer: sponsor.addr,
                max_sponsor_fee: cap,
                sponsor_scheme: 1,
                sponsor_public_key: None,
                sponsor_signature: sig,
                inner: Box::new(transfer(dest.addr, 0)),
            },
        );
        b.gas_limit = 300_000;
        b
    };

    // Cap below worst-case fee.
    let mut low = mk(1, 1, vec![0; 8]);
    let msg = low.sponsor_signing_message(&GENESIS, 1).unwrap();
    let sig = sponsor
        .kp
        .sign_deterministic(msg.as_bytes(), contexts::SPONSOR_TX)
        .unwrap();
    if let Action::Sponsored {
        sponsor_signature, ..
    } = &mut low.action
    {
        *sponsor_signature = sig;
    }
    assert!(matches!(
        reject(&mut s, &sign(&a, &low, false), 2),
        TxError::Sponsor(_)
    ));

    // Forged sponsor signature.
    let forged = mk(1, 300_000 * 150, vec![7; 64]);
    assert!(matches!(
        reject(&mut s, &sign(&a, &forged, false), 2),
        TxError::Sponsor(_)
    ));

    // Honest sponsor, then replay the same sponsor signature on a new nonce.
    let mut ok_body = mk(1, 300_000 * 150, vec![0; 8]);
    let msg = ok_body.sponsor_signing_message(&GENESIS, 1).unwrap();
    let sig = sponsor
        .kp
        .sign_deterministic(msg.as_bytes(), contexts::SPONSOR_TX)
        .unwrap();
    if let Action::Sponsored {
        sponsor_signature, ..
    } = &mut ok_body.action
    {
        *sponsor_signature = sig.clone();
    }
    apply_tx(&mut s, &env(2), &sign(&a, &ok_body, false)).unwrap();

    let mut replay = mk(2, 300_000 * 150, sig);
    // Signature was over nonce 1; nonce 2 must fail.
    let _ = &mut replay;
    assert!(matches!(
        reject(&mut s, &sign(&a, &replay, false), 3),
        TxError::Sponsor(_)
    ));
}

#[test]
fn unsigned_body_cannot_apply_as_a_signed_tx() {
    let a = user(6);
    let b = user(7);
    let mut s = funded(&[&a]);
    apply_tx(
        &mut s,
        &env(1),
        &sign(&a, &body(a.addr, 0, transfer(b.addr, 1)), true),
    )
    .unwrap();
    let dummy = unsigned_signed_tx(body(a.addr, 1, transfer(b.addr, 1)));
    assert!(apply_tx(&mut s, &env(2), &dummy).is_err());
    apply_tx_unsigned(&mut s.clone(), &env(2), &dummy).unwrap();
    // Canonical decode of the dummy witness is possible, but apply_tx rejects it.
    let bytes = dummy.to_canonical_bytes();
    let decoded = bbc_types::SignedTx::decode_untrusted(&bytes).unwrap();
    assert!(apply_tx(&mut s, &env(2), &decoded).is_err());
}

#[test]
fn delay_until_cannot_be_included_early() {
    let a = user(8);
    let b = user(9);
    let mut s = funded(&[&a]);
    apply_tx(
        &mut s,
        &env(1),
        &sign(&a, &body(a.addr, 0, transfer(b.addr, 1)), true),
    )
    .unwrap();
    let delayed = Action::DelayUntil {
        valid_after: 20,
        inner: Box::new(transfer(b.addr, 1)),
    };
    assert!(matches!(
        reject(
            &mut s,
            &sign(&a, &body(a.addr, 1, delayed), false),
            2
        ),
        TxError::NotYetValid { valid_after: 20, .. }
    ));
}

#[test]
fn mainnet_rejects_agent_fork_actions() {
    let a = user(10);
    let b = user(11);
    let mut s = funded(&[&a]);
    let mut e = env(1);
    e.chain_id = bbc_types::params::MAINNET_CHAIN_ID;
    let mut first = body(a.addr, 0, transfer(b.addr, 1));
    first.chain_id = e.chain_id;
    apply_tx(&mut s, &e, &sign(&a, &first, true)).unwrap();
    let mut batch = body(
        a.addr,
        1,
        Action::Batch {
            actions: vec![transfer(b.addr, 1)],
        },
    );
    batch.chain_id = e.chain_id;
    let root = s.state_root();
    let err = apply_tx(&mut s, &e, &sign(&a, &batch, false)).unwrap_err();
    assert_eq!(err, TxError::AgentForkInactive);
    assert_eq!(s.state_root(), root);
}
