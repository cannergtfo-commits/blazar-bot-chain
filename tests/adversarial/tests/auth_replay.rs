//! Authorization and replay attacks against `apply_tx`. Every rejection must leave state
//! byte-identical (checked through the state root).

use bbc_adversarial::*;
use bbc_crypto::sig::{SigScheme, contexts};
use bbc_runtime::{TxError, apply_tx};
use bbc_state::{StateView, StateWrite};
use bbc_types::tx::AuthError;
use bbc_types::{Action, Hash32};

fn rejected(state: &mut bbc_state::MemoryState, tx: &bbc_types::SignedTx, height: u64) -> TxError {
    let root = state.state_root();
    let e = apply_tx(state, &env(height), tx).expect_err("attack tx was accepted");
    assert_eq!(state.state_root(), root, "state changed on rejected tx");
    e
}

#[test]
fn cross_chain_and_cross_genesis_replay_rejected() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let b = body(a.addr, 0, transfer(MINER, 1));
    // Signed for another genesis (fork that kept the chain id).
    let tx = sign_with(&a, &b, &Hash32([8; 32]), contexts::TX, true);
    assert!(matches!(rejected(&mut s, &tx, 1), TxError::Auth(_)));
    // Body says another chain id.
    let mut b2 = b.clone();
    b2.chain_id ^= 1;
    let tx = sign(&a, &b2, true);
    assert_eq!(rejected(&mut s, &tx, 1), TxError::WrongChain);
}

#[test]
fn cross_context_signature_rejected() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let b = body(a.addr, 0, transfer(MINER, 1));
    for ctx in [
        contexts::CHANNEL_STATE,
        contexts::P2P_HANDSHAKE,
        b"" as &[u8],
    ] {
        let tx = sign_with(&a, &b, &GENESIS, ctx, true);
        assert!(matches!(rejected(&mut s, &tx, 1), TxError::Auth(_)));
    }
}

#[test]
fn in_chain_nonce_replay_rejected() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let tx = sign(&a, &body(a.addr, 0, transfer(MINER, 5)), true);
    apply_tx(&mut s, &env(1), &tx).expect("first spend");
    // Exact replay (key now registered, so the witness key also mismatches; strip it too).
    let e = rejected(&mut s, &tx, 2);
    assert!(matches!(e, TxError::BadNonce { .. }));
    let mut stripped = tx.clone();
    stripped.witness.public_key = None;
    assert!(matches!(
        rejected(&mut s, &stripped, 2),
        TxError::BadNonce { .. }
    ));
}

#[test]
fn first_spend_key_substitution_rejected() {
    // Attacker B tries to spend A's funds with B's key (B's key does not hash to A).
    let (a, b) = (user(1), user(2));
    let mut s = funded(&[&a]);
    let bd = body(a.addr, 0, transfer(b.addr, 1_000));
    let mut tx = sign(&b, &bd, true);
    assert_eq!(rejected(&mut s, &tx, 1), TxError::KeyMismatch);
    // A's key in the witness but B's signature.
    tx.witness.public_key = Some(a.pk.clone());
    assert!(matches!(rejected(&mut s, &tx, 1), TxError::Auth(_)));
    // No key at all on first spend.
    tx.witness.public_key = None;
    assert_eq!(rejected(&mut s, &tx, 1), TxError::MissingKey);
}

#[test]
fn witness_scheme_games_rejected() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let mut tx = sign(&a, &body(a.addr, 0, transfer(MINER, 1)), true);
    for scheme in [0u8, 2, 3, 255] {
        tx.witness.scheme = scheme;
        let e = rejected(&mut s, &tx, 1);
        assert!(
            matches!(e, TxError::Auth(_) | TxError::KeyMismatch),
            "scheme {scheme}: {e:?}"
        );
    }
}

#[test]
fn rotate_key_locks_out_old_key_and_cannot_be_replayed() {
    let (a, n) = (user(1), user(9));
    let mut s = funded(&[&a]);
    let rot = sign(&a, &body(a.addr, 0, rotate_to(&n, &a.addr, 1)), true);
    apply_tx(&mut s, &env(1), &rot).expect("rotate");
    assert_eq!(s.account(&a.addr).auth_key, Some((1, n.pk.clone())));
    // Old key, next nonce.
    let old = sign(&a, &body(a.addr, 1, transfer(MINER, 1)), false);
    assert!(matches!(
        rejected(&mut s, &old, 2),
        TxError::Auth(AuthError::Crypto(_))
    ));
    // Replay of the rotation.
    let mut replay = rot.clone();
    replay.witness.public_key = None;
    assert!(matches!(
        rejected(&mut s, &replay, 2),
        TxError::BadNonce { .. }
    ));
    // New key works for the original address.
    let ok = sign(&n, &body(a.addr, 1, transfer(MINER, 1)), false);
    apply_tx(&mut s, &env(2), &ok).expect("new key spends");
}

#[test]
fn rotate_without_valid_pop_rejected_without_side_effects() {
    let (a, n, m) = (user(1), user(9), user(8));
    let mut s = funded(&[&a]);
    let bad_pops = [
        Vec::new(),
        rotation_pop(&m, &a.addr, 1), // signed by a different key
        rotation_pop(&n, &a.addr, 2), // wrong epoch
        rotation_pop(&n, &MINER, 1),  // wrong address
        rotation_pop(&a, &a.addr, 1), // signed by the old key
    ];
    for pop in bad_pops {
        let tx = sign(
            &a,
            &body(
                a.addr,
                0,
                Action::RotateKey {
                    scheme: 1,
                    public_key: n.pk.clone(),
                    pop,
                },
            ),
            true,
        );
        rejected(&mut s, &tx, 1);
    }
    assert_eq!(s.account(&a.addr).auth_key, None);
    // A PoP is not replayable after the epoch moved: rotate once, then rotating back to
    // the same key with the epoch-1 proof fails.
    apply_tx(
        &mut s,
        &env(1),
        &sign(&a, &body(a.addr, 0, rotate_to(&n, &a.addr, 1)), true),
    )
    .expect("rotate");
    let replay = sign(&n, &body(a.addr, 1, rotate_to(&m, &a.addr, 1)), false);
    rejected(&mut s, &replay, 2);
    let ok = sign(&n, &body(a.addr, 1, rotate_to(&m, &a.addr, 2)), false);
    apply_tx(&mut s, &env(2), &ok).expect("epoch-2 rotation");
}

#[test]
fn rotate_to_inactive_or_malformed_key_rejected_without_side_effects() {
    let a = user(1);
    let mut s = funded(&[&a]);
    for (scheme, len) in [(2u8, 32usize), (0, 1952), (1, 1951), (1, 0), (1, 4096)] {
        let tx = sign(
            &a,
            &body(
                a.addr,
                0,
                Action::RotateKey {
                    scheme,
                    public_key: vec![1; len],
                    pop: rotation_pop(&a, &a.addr, 1),
                },
            ),
            true,
        );
        rejected(&mut s, &tx, 1);
    }
    assert_eq!(
        s.account(&a.addr).auth_key,
        None,
        "failed rotation registered a key"
    );
}

#[test]
fn expired_tx_rejected_at_boundary() {
    let a = user(1);
    let mut s = funded(&[&a]);
    let mut b = body(a.addr, 0, transfer(MINER, 1));
    b.valid_until = 10;
    let tx = sign(&a, &b, true);
    assert_eq!(rejected(&mut s, &tx, 11), TxError::Expired);
    apply_tx(&mut s, &env(10), &tx).expect("valid at valid_until");
}

#[test]
fn txid_is_witness_independent_but_wtxid_is_not() {
    let a = user(1);
    let b = body(a.addr, 0, transfer(MINER, 1));
    let t1 = sign(&a, &b, true);
    let mut t2 = t1.clone();
    t2.witness.public_key = None;
    t2.witness.signature[0] ^= 1;
    assert_eq!(t1.body.txid(), t2.body.txid());
    assert_ne!(t1.wtxid(), t2.wtxid());
}

#[test]
fn address_binds_scheme_id() {
    let a = user(1);
    assert_ne!(
        bbc_crypto::Address::from_public_key(SigScheme::MlDsa65, &a.pk),
        bbc_crypto::Address::from_public_key(SigScheme::SlhDsaSha2_128s, &a.pk)
    );
}

#[test]
fn funds_sent_to_unregistered_address_need_owner_key() {
    // Receiving funds must not register a key; only the owner's first spend does.
    let (a, b) = (user(1), user(2));
    let mut s = funded(&[&a]);
    apply_tx(
        &mut s,
        &env(1),
        &sign(&a, &body(a.addr, 0, transfer(b.addr, 10u128.pow(18))), true),
    )
    .expect("pay b");
    assert_eq!(s.account(&b.addr).auth_key, None);
    let mut steal = sign(&a, &body(b.addr, 0, transfer(a.addr, 1)), false);
    steal.witness.public_key = Some(a.pk.clone());
    assert_eq!(rejected(&mut s, &steal, 2), TxError::KeyMismatch);
}
