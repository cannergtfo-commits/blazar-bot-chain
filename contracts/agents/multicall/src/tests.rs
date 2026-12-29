//! Multicall tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use bbc_agent_testhost::Chain;
use bbc_contract_sdk::{Addr, Host};

const C: Addr = [0xC8; 32];
const ALICE: Addr = [1; 32];
const T1: Addr = [0xA1; 32];
const T2: Addr = [0xA2; 32];

fn ok(h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    h.set_return(&[1]);
    Ok(())
}
fn boom(_h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    Err(bbc_contract_sdk::Error::InvalidState)
}

fn one(to: bbc_contract_sdk::Addr, value: u128) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(to);
    v.extend(value.to_le_bytes());
    v.push(3);
    v.extend(b"run");
    v.extend(0u16.to_le_bytes());
    v
}

#[test]
fn two_calls_atomic_ok() {
    let mut c = Chain::new(C);
    c.fund(ALICE, 1000);
    c.callees.insert(T1, ok);
    c.callees.insert(T2, ok);
    let mut args = vec![2u8];
    args.extend(one(T1, 10));
    args.extend(one(T2, 5));
    c.run(ALICE, 15, &args, batch).unwrap();
    assert_eq!(c.bal(&T1), 10);
    assert_eq!(c.bal(&T2), 5);
    assert_eq!(c.bal(&C), 0);
}

#[test]
fn t_mc_1_value_mismatch() {
    let mut c = Chain::new(C);
    c.fund(ALICE, 1000);
    c.callees.insert(T1, ok);
    let mut args = vec![1u8];
    args.extend(one(T1, 10));
    assert_eq!(c.run(ALICE, 9, &args, batch), Err(Error::InvalidArgument));
}

#[test]
fn t_mc_2_too_many() {
    let mut c = Chain::new(C);
    c.fund(ALICE, 1000);
    let args = vec![9u8];
    assert_eq!(c.run(ALICE, 0, &args, batch), Err(Error::InvalidArgument));
}

#[test]
fn t_mc_3_cannot_call_self() {
    let mut c = Chain::new(C);
    c.fund(ALICE, 1000);
    let mut args = vec![1u8];
    args.extend(one(C, 0));
    assert_eq!(c.run(ALICE, 0, &args, batch), Err(Error::InvalidArgument));
}

#[test]
fn t_mc_4_failed_subcall_reverts_batch() {
    let mut c = Chain::new(C);
    c.fund(ALICE, 1000);
    c.callees.insert(T1, ok);
    c.callees.insert(T2, boom);
    let mut args = vec![2u8];
    args.extend(one(T1, 10));
    args.extend(one(T2, 0));
    assert!(c.run(ALICE, 10, &args, batch).is_err());
    assert_eq!(c.bal(&T1), 0);
    assert_eq!(c.bal(&ALICE), 1000);
}

#[test]
fn t_mc_5_zero_target() {
    let mut c = Chain::new(C);
    c.fund(ALICE, 1000);
    let mut args = vec![1u8];
    args.extend(one([0; 32], 0));
    assert_eq!(c.run(ALICE, 0, &args, batch), Err(Error::InvalidArgument));
}
