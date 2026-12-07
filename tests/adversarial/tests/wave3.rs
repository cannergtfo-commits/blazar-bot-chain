//! Wave 3 attack surface: session keys (escalation, cross-account and cross-genesis
//! replay, garbage EXECUTE payloads), native-module reserved accounts, and malformed
//! native-module transactions. Every rejection must leave the state root unchanged.

use bbc_adversarial::*;
use bbc_crypto::sig::contexts;
use bbc_crypto::sig::signing::MlDsa65Keypair;
use bbc_runtime::session::{self, SessionError};
use bbc_runtime::{TxError, apply_tx, modules};
use bbc_state::{MemoryState, StateView, StateWrite};
use bbc_types::encode::Canonical;
use bbc_types::{Action, Address, Hash32, SignedTx, Witness};
use proptest::prelude::*;

fn grant_args(salt: u8, pk: &[u8], scopes: &[Vec<u8>]) -> Vec<u8> {
    let mut v = vec![salt; 32];
    v.push(1);
    v.extend(u16::try_from(pk.len()).unwrap().to_le_bytes());
    v.extend(pk);
    v.extend(500u64.to_le_bytes()); // expires_at
    v.extend(1_000u32.to_le_bytes()); // uses
    v.extend(100u64.to_le_bytes()); // period
    v.extend(u128::MAX.to_le_bytes()); // cap
    v.push(u8::try_from(scopes.len()).unwrap());
    for s in scopes {
        v.extend(s);
    }
    v
}

fn recipient(a: &Address) -> Vec<u8> {
    let mut v = vec![3];
    v.extend(a.0);
    v
}

fn native(module: u32, method: u32, args: Vec<u8>) -> Action {
    Action::Native {
        module,
        method,
        args,
    }
}

fn execute(
    owner: Address,
    nonce: u64,
    key: &MlDsa65Keypair,
    genesis: &Hash32,
    payload: Vec<u8>,
) -> SignedTx {
    let b = body(
        owner,
        nonce,
        native(modules::AUTH, session::methods::EXECUTE, payload),
    );
    let signature = key
        .sign_deterministic(b.signing_message(genesis).as_bytes(), contexts::SESSION_TX)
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

fn payload(sid: &[u8; 32], inner: &Action) -> Vec<u8> {
    let mut p = sid.to_vec();
    p.extend(inner.to_canonical_bytes());
    p
}

const BOB: Address = Address([0xb0; 32]);

/// Alice (key registered) grants a session key scoped to transfers to BOB.
fn setup() -> (User, MlDsa65Keypair, MemoryState, [u8; 32]) {
    let a = user(1);
    let key = MlDsa65Keypair::from_seed(&[0x5e; 32]);
    let mut s = funded(&[&a, &user(2)]);
    let g = native(
        modules::AUTH,
        session::methods::GRANT,
        grant_args(1, &key.public_key(), &[recipient(&BOB)]),
    );
    let r = apply_tx(&mut s, &env(1), &sign(&a, &body(a.addr, 0, g), true)).unwrap();
    assert_eq!(r.status, bbc_runtime::TxStatus::Success, "{r:?}");
    let sid = session::session_id(&a.addr, &[1; 32]);
    (a, key, s, sid)
}

fn rejected(s: &mut MemoryState, tx: &SignedTx) -> TxError {
    let root = s.state_root();
    let e = apply_tx(s, &env(2), tx).expect_err("attack accepted");
    assert_eq!(s.state_root(), root, "state changed on a rejected tx");
    e
}

#[test]
fn session_key_is_bound_to_account_genesis_and_signer() {
    let (a, key, mut s, sid) = setup();
    let ok = payload(&sid, &transfer(BOB, 1));
    // Another account replaying the session id: no such record there.
    let b = user(2);
    // Keyless account: refused before any record lookup.
    assert_eq!(
        rejected(&mut s, &execute(b.addr, 0, &key, &GENESIS, ok.clone())),
        TxError::Session(SessionError::BadWitness)
    );
    // Once b's key is registered: still no such record under b.
    apply_tx(
        &mut s,
        &env(2),
        &sign(&b, &body(b.addr, 0, transfer(MINER, 1)), true),
    )
    .unwrap();
    assert_eq!(
        rejected(&mut s, &execute(b.addr, 1, &key, &GENESIS, ok.clone())),
        TxError::Session(SessionError::NotFound)
    );
    // Signed for another genesis.
    assert_eq!(
        rejected(
            &mut s,
            &execute(a.addr, 1, &key, &Hash32([8; 32]), ok.clone())
        ),
        TxError::Session(SessionError::BadSignature)
    );
    // An attacker's own key.
    assert_eq!(
        rejected(&mut s, &execute(a.addr, 1, &b.kp, &GENESIS, ok.clone())),
        TxError::Session(SessionError::BadSignature)
    );
    // A witness carrying a public key is never a session witness.
    let mut t = execute(a.addr, 1, &key, &GENESIS, ok.clone());
    t.witness.public_key = Some(key.public_key());
    assert!(matches!(rejected(&mut s, &t), TxError::Session(_)));
    // The genuine tx works once; its replay fails on the shared nonce.
    let t = execute(a.addr, 1, &key, &GENESIS, ok);
    apply_tx(&mut s, &env(2), &t).unwrap();
    assert!(matches!(rejected(&mut s, &t), TxError::BadNonce { .. }));
}

#[test]
fn session_key_cannot_reach_reserved_accounts() {
    let (a, key, mut s, sid) = setup();
    for m in [1u32, 2, 3, 4, 6] {
        let to = bbc_consensus::miner_pool::native_module_address(m);
        let t = execute(a.addr, 1, &key, &GENESIS, payload(&sid, &transfer(to, 1)));
        let e = rejected(&mut s, &t);
        assert!(
            matches!(
                e,
                TxError::ReservedAddress | TxError::Session(SessionError::OutOfScope)
            ),
            "{m}: {e:?}"
        );
        // And directly with the account key.
        let t = sign(&a, &body(a.addr, 1, transfer(to, 1)), false);
        assert_eq!(rejected(&mut s, &t), TxError::ReservedAddress);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Arbitrary EXECUTE payloads under the real session key: never a panic, and either
    /// rejected with no state change or an in-scope transfer to BOB.
    #[test]
    fn arbitrary_execute_payloads_never_escalate(tail in proptest::collection::vec(any::<u8>(), 0..160), raw in any::<bool>()) {
        let (a, key, mut s, sid) = setup();
        let p = if raw { tail.clone() } else { let mut p = sid.to_vec(); p.extend(&tail); p };
        let t = execute(a.addr, 1, &key, &GENESIS, p);
        let root = s.state_root();
        let bob_before = s.account(&BOB).balance;
        match apply_tx(&mut s, &env(2), &t) {
            Err(_) => prop_assert_eq!(s.state_root(), root),
            Ok(_) => {
                // Only an in-scope transfer can be included.
                prop_assert!(!raw, "a random session id matched");
                let inner = Action::from_canonical_bytes(&tail);
                prop_assert!(matches!(inner, Ok(Action::Transfer { to, .. }) if to == BOB), "{:?}", inner);
                prop_assert!(s.account(&BOB).balance >= bob_before);
            }
        }
    }

    /// Arbitrary native-module transactions (modules 1-6 and beyond, any method, any
    /// args) with the account key: never a panic; a rejection never changes state.
    #[test]
    fn arbitrary_native_txs_fail_closed(module in 0u32..9, method in 0u32..20, args in proptest::collection::vec(any::<u8>(), 0..200)) {
        let a = user(3);
        let mut s = funded(&[&a]);
        let root = s.state_root();
        let t = sign(&a, &body(a.addr, 0, native(module, method, args)), true);
        if apply_tx(&mut s, &env(1), &t).is_err() {
            prop_assert_eq!(s.state_root(), root);
        }
    }
}

#[test]
fn node_mcp_is_loopback_only() {
    let bad = bbc_node::NodeConfig {
        mcp_bind: Some("0.0.0.0:8650".parse().unwrap()),
        ..Default::default()
    };
    assert!(bad.validate().is_err());
    let w = bbc_node::NodeConfig {
        mcp_bind: Some("127.0.0.1:8650".parse().unwrap()),
        mcp_allow_writes: true,
        ..Default::default()
    };
    assert!(w.validate().is_err(), "MCP writes without RPC writes");
}
