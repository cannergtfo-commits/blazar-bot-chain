//! Keeper registry tests, one adversarial case per threat, bounty conservation.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use bbc_agent_testhost::Chain;
use bbc_contract_sdk::Host;

const C: Addr = [0xC3; 32];
const OWNER: Addr = [1; 32];
const KEEPER: Addr = [2; 32];
const TARGET: Addr = [0xAA; 32];
const COND: Addr = [0xBB; 32];
const EVE: Addr = [4; 32];

fn ok_target(h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    h.set_return(&[1]);
    Ok(())
}
fn fail_target(_h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    Err(bbc_contract_sdk::Error::InvalidState)
}
fn cond_yes(h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    h.set_return(&[1]);
    Ok(())
}
fn cond_no(h: &mut Chain) -> bbc_contract_sdk::Result<()> {
    h.set_return(&[0]);
    Ok(())
}

fn setup() -> Chain {
    let mut c = Chain::new(C);
    c.fund(OWNER, 1_000_000);
    c.fund(KEEPER, 1_000);
    c.fund(EVE, 1_000);
    c.callees.insert(TARGET, ok_target);
    c.callees.insert(COND, cond_yes);
    c
}

fn reg_args(due: u64, expiry: u64, cond: bool) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(TARGET);
    v.extend(due.to_le_bytes());
    v.extend(expiry.to_le_bytes());
    v.push(3);
    v.extend(b"run");
    v.extend(0u16.to_le_bytes());
    if cond {
        v.extend(COND);
        v.push(2);
        v.extend(b"ok");
        v.extend(0u16.to_le_bytes());
    } else {
        v.extend(c::ZERO);
        v.push(0);
        v.extend(0u16.to_le_bytes());
    }
    v
}

fn register_job(c: &mut Chain, due: u64, expiry: u64, bounty: u128) -> [u8; 32] {
    c.run(OWNER, bounty, &reg_args(due, expiry, false), register)
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn execute_pays_keeper() {
    let mut c = setup();
    let id = register_job(&mut c, 100, 200, 50);
    c.run(KEEPER, 0, &id, execute).unwrap();
    assert_eq!(c.bal(&KEEPER), 1_050);
    assert_eq!(c.bal(&C), 0);
}

#[test]
fn t_kp_1_double_execute_not_found() {
    let mut c = setup();
    let id = register_job(&mut c, 100, 200, 50);
    c.run(KEEPER, 0, &id, execute).unwrap();
    assert_eq!(c.run(KEEPER, 0, &id, execute), Err(Error::NotFound));
}

#[test]
fn t_kp_2_execute_before_due() {
    let mut c = setup();
    let id = register_job(&mut c, 150, 200, 50);
    assert_eq!(c.run(KEEPER, 0, &id, execute), Err(Error::InvalidState));
}

#[test]
fn t_kp_3_cancel_after_due_refused() {
    let mut c = setup();
    let id = register_job(&mut c, 100, 200, 50);
    assert_eq!(c.run(OWNER, 0, &id, cancel), Err(Error::InvalidState));
}

#[test]
fn t_kp_4_reverting_target_still_pays_keeper() {
    let mut c = setup();
    c.callees.insert(TARGET, fail_target);
    let id = register_job(&mut c, 100, 200, 50);
    c.run(KEEPER, 0, &id, execute).unwrap();
    assert_eq!(c.bal(&KEEPER), 1_050);
}

#[test]
fn t_kp_5_cancel_after_execute_not_found() {
    let mut c = setup();
    let id = register_job(&mut c, 100, 200, 50);
    c.run(KEEPER, 0, &id, execute).unwrap();
    assert_eq!(c.run(OWNER, 0, &id, cancel), Err(Error::NotFound));
}

#[test]
fn t_kp_6_oversized_args_refused() {
    let mut c = setup();
    let mut v = Vec::new();
    v.extend(TARGET);
    v.extend(100u64.to_le_bytes());
    v.extend(200u64.to_le_bytes());
    v.push(3);
    v.extend(b"run");
    v.extend(1025u16.to_le_bytes());
    v.extend(vec![0u8; 1025]);
    v.extend(c::ZERO);
    v.push(0);
    v.extend(0u16.to_le_bytes());
    assert_eq!(c.run(OWNER, 10, &v, register), Err(Error::InvalidArgument));
}

#[test]
fn t_kp_7_zero_target_refused() {
    let mut c = setup();
    let mut v = reg_args(100, 200, false);
    v[..32].copy_from_slice(&c::ZERO);
    assert_eq!(c.run(OWNER, 10, &v, register), Err(Error::InvalidArgument));
}

#[test]
fn t_kp_8_condition_not_met() {
    let mut c = setup();
    c.callees.insert(COND, cond_no);
    let id: [u8; 32] = c
        .run(OWNER, 40, &reg_args(100, 200, true), register)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(c.run(KEEPER, 0, &id, execute), Err(Error::InvalidState));
    assert_eq!(c.bal(&C), 40);
}

#[test]
fn cancel_before_due_refunds() {
    let mut c = setup();
    let id = register_job(&mut c, 150, 200, 25);
    c.run(OWNER, 0, &id, cancel).unwrap();
    assert_eq!(c.bal(&OWNER), 1_000_000);
}

mod prop {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn bounty_conserved(bounty in 1u16..80, do_cancel in any::<bool>()) {
            let mut c = setup();
            let b = u128::from(bounty);
            let total: u128 = c.bbc.values().sum();
            let id = register_job(&mut c, 150, 220, b);
            if do_cancel {
                c.run(OWNER, 0, &id, cancel).unwrap();
            } else {
                c.m.height = 150;
                c.run(KEEPER, 0, &id, execute).unwrap();
            }
            prop_assert_eq!(c.bbc.values().sum::<u128>(), total);
            prop_assert_eq!(c.bal(&C), 0);
        }
    }
}
