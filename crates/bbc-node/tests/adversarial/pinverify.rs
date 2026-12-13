//! Pin verify at 3f741b9 (security/pin-verify): rebuild the mainnet genesis header from the
//! library (no node is started, nothing is bound) and dump what an independent
//! implementation needs to recompute the id.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use bbc_node::chain::genesis_header;
use bbc_state::MemoryState;
use bbc_types::encode::Canonical;
use bbc_types::params::{self, ChainParams};

#[test]
fn mainnet_genesis_id_matches_the_pin_and_dumps_header_bytes() {
    assert!(
        params::mainnet_launched(),
        "this test is for the pinned build"
    );
    let p = ChainParams::mainnet();
    let mut st = MemoryState::default();
    bbc_runtime::genesis::apply_genesis(&mut st, &p, &[]).unwrap();
    let ts = params::MAINNET_GENESIS_TIMESTAMP.unwrap();
    assert_eq!(ts, 1_797_206_400);
    let g = genesis_header(&p, ts, &st);
    let msg = params::MAINNET_GENESIS_MESSAGE.unwrap();
    assert_eq!(g.mix_hash, params::genesis_message_commitment(msg));
    assert_eq!(g.id(), params::mainnet_genesis_id().unwrap());
    assert_eq!(g.timestamp, ts);
    println!("HEADER_HEX={}", hex::encode(g.to_canonical_bytes()));
    println!("MESSAGE={msg}");
    println!("ID={}", g.id().to_hex());
    println!("MIX={}", g.mix_hash.to_hex());
}
