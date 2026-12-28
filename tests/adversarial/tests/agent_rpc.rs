//! Non-consensus agent RPC: unsigned bodies must not apply as signed txs,
//! and unknown action tags stay rejected (consensus encoding unchanged).

use bbc_adversarial::*;
use bbc_runtime::{apply_tx, apply_tx_unsigned, unsigned_signed_tx};
use bbc_state::StateWrite;
use bbc_types::encode::Canonical;
use bbc_types::SignedTx;

#[test]
fn unsigned_body_cannot_apply_as_a_signed_tx() {
    let a = user(1);
    let b = user(2);
    let mut s = funded(&[&a]);
    apply_tx(
        &mut s,
        &env(1),
        &sign(&a, &body(a.addr, 0, transfer(b.addr, 1)), true),
    )
    .unwrap();
    let dummy = unsigned_signed_tx(body(a.addr, 1, transfer(b.addr, 1)));
    let root = s.state_root();
    assert!(apply_tx(&mut s, &env(2), &dummy).is_err());
    assert_eq!(s.state_root(), root);
    apply_tx_unsigned(&mut s.clone(), &env(2), &dummy).unwrap();
    let decoded = SignedTx::decode_untrusted(&dummy.to_canonical_bytes()).unwrap();
    assert!(apply_tx(&mut s, &env(2), &decoded).is_err());
    assert_eq!(s.state_root(), root);
}

#[test]
fn consensus_action_tags_five_to_seven_stay_unknown() {
    let a = user(3);
    let mut bytes = sign(&a, &body(a.addr, 0, transfer(a.addr, 1)), true).to_canonical_bytes();
    // action tag sits after chain_id, sender, nonce, valid_until, gas, fees.
    let tag_at = 4 + 32 + 8 + 8 + 8 + 16 + 16;
    for tag in [5u8, 6, 7, 9] {
        if let Some(slot) = bytes.get_mut(tag_at) {
            *slot = tag;
        }
        assert!(SignedTx::decode_untrusted(&bytes).is_err(), "tag {tag}");
    }
}
