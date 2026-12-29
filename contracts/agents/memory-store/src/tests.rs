//! Memory-store tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use bbc_agent_testhost::Chain;

const C: Addr = [0xC7; 32];
const ALICE: Addr = [1; 32];
const BOB: Addr = [2; 32];
const KEY: [u8; 32] = [0x11; 32];
const VAL: [u8; 32] = [0x22; 32];

fn append_args() -> Vec<u8> {
    let mut v = KEY.to_vec();
    v.extend(VAL);
    v
}

#[test]
fn append_and_attest() {
    let mut c = Chain::new(C);
    let id: [u8; 32] = c
        .run(ALICE, 0, &append_args(), append)
        .unwrap()
        .try_into()
        .unwrap();
    c.run(BOB, 0, &id, attest).unwrap();
    let f = Fact::decode(&c.run(ALICE, 0, &id, get).unwrap()).unwrap();
    assert_eq!(f.attests, 1);
    assert_eq!(f.author, ALICE);
}

#[test]
fn t_ms_1_zero_key_refused() {
    let mut c = Chain::new(C);
    let mut v = [0u8; 32].to_vec();
    v.extend(VAL);
    assert_eq!(c.run(ALICE, 0, &v, append), Err(Error::InvalidArgument));
}

#[test]
fn t_ms_2_attest_missing() {
    let mut c = Chain::new(C);
    assert_eq!(c.run(BOB, 0, &[9u8; 32], attest), Err(Error::NotFound));
}

#[test]
fn t_ms_3_double_attest() {
    let mut c = Chain::new(C);
    let id: [u8; 32] = c
        .run(ALICE, 0, &append_args(), append)
        .unwrap()
        .try_into()
        .unwrap();
    c.run(BOB, 0, &id, attest).unwrap();
    assert_eq!(c.run(BOB, 0, &id, attest), Err(Error::AlreadyExists));
}

#[test]
fn t_ms_6_prune_only_after_ttl() {
    let mut c = Chain::new(C);
    let id: [u8; 32] = c
        .run(ALICE, 0, &append_args(), append)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(c.run(BOB, 0, &id, prune), Err(Error::InvalidState));
    c.m.height = 100 + TTL_BLOCKS;
    c.run(BOB, 0, &id, prune).unwrap();
    assert_eq!(c.run(ALICE, 0, &id, get), Err(Error::NotFound));
    assert_eq!(c.run(BOB, 0, &id, prune), Err(Error::NotFound));
}

#[test]
fn t_ms_5_ids_differ_per_nonce() {
    let mut c = Chain::new(C);
    let a: [u8; 32] = c
        .run(ALICE, 0, &append_args(), append)
        .unwrap()
        .try_into()
        .unwrap();
    let b: [u8; 32] = c
        .run(ALICE, 0, &append_args(), append)
        .unwrap()
        .try_into()
        .unwrap();
    assert_ne!(a, b);
}

#[test]
fn ms_1_prune_attest_after_fact_pruned() {
    let mut c = Chain::new(C);
    let id: [u8; 32] = c
        .run(ALICE, 0, &append_args(), append)
        .unwrap()
        .try_into()
        .unwrap();
    c.run(BOB, 0, &id, attest).unwrap();
    let mut pa = id.to_vec();
    pa.extend(BOB);
    // Cannot prune attestation while fact is still live.
    assert_eq!(c.run(ALICE, 0, &pa, prune_attest), Err(Error::InvalidState));
    c.m.height = 100 + TTL_BLOCKS;
    c.run(ALICE, 0, &id, prune).unwrap();
    // Now anyone can prune the attestation marker slot to reclaim storage deposit.
    c.run(ALICE, 0, &pa, prune_attest).unwrap();
    // Second prune_attest is NotFound.
    assert_eq!(c.run(ALICE, 0, &pa, prune_attest), Err(Error::NotFound));
}
