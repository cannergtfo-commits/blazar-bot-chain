#![no_main]
//! Security review 5c6527c: block body decode + tx_root commitment (leaf 0 = coinbase).
//!
//! Properties (defense in depth): `Block::decode_untrusted` never panics; a decoded block
//! re-encodes to the exact input (one byte string per block); leaf 0 is the coinbase
//! commitment and the leaf count is `1 + txs`; changing any coinbase amount or address
//! changes `tx_root`; duplicating the last leaf (CVE-2012-2459 shape) changes the root.
use bbc_crypto::hash::merkle_root;
use bbc_types::block::{Block, coinbase_commitment, tx_root_leaves};
use bbc_types::encode::Canonical;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(b) = Block::decode_untrusted(data) else {
        return;
    };
    assert_eq!(b.to_canonical_bytes(), data, "non-canonical block accepted");
    let h = &b.header;
    let leaves = tx_root_leaves(h.chain_id, h.height, &b.coinbase, &b.txs);
    assert_eq!(leaves.len(), b.txs.len() + 1);
    assert_eq!(leaves[0], coinbase_commitment(h.chain_id, h.height, &b.coinbase));
    let root = b.computed_tx_root();
    assert_eq!(root, merkle_root(&leaves));

    // Coinbase binding: any change to a paid output changes the root.
    if !b.coinbase.is_empty() {
        let mut m = b.clone();
        m.coinbase[0].amount = m.coinbase[0].amount.wrapping_add(1);
        assert_ne!(m.computed_tx_root(), root, "coinbase amount not committed");
        let mut m = b.clone();
        m.coinbase[0].address.0[0] ^= 1;
        assert_ne!(m.computed_tx_root(), root, "coinbase address not committed");
        let mut m = b.clone();
        m.coinbase.pop();
        assert_ne!(m.computed_tx_root(), root, "coinbase length not committed");
    }
    // Height / chain id are bound into leaf 0 (no cross-height coinbase replay).
    let mut m = b.clone();
    m.header.height = m.header.height.wrapping_add(1);
    assert_ne!(m.computed_tx_root(), root, "height not committed");

    // Duplicate-leaf malleability: [.., x] and [.., x, x] must differ.
    let mut dup = leaves.clone();
    dup.push(*leaves.last().expect("leaf 0 always present"));
    assert_ne!(merkle_root(&dup), root, "duplicate last leaf collides");
});
